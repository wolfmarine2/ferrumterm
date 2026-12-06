use anyhow::{anyhow, Context, Result};
use core_types::{LocalShellProfile, ProtocolKind};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct PtySessionHandle {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl PtySessionHandle {
    pub fn spawn(
        program: &str,
        args: &[String],
        cwd: Option<&str>,
        cols: u16,
        rows: u16,
        output_tx: mpsc::Sender<Vec<u8>>,
        exit_cb: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.max(4),
                cols: cols.max(10),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| anyhow!("openpty failed: {e}"))?;

        let mut cmd = CommandBuilder::new(program);
        for a in args {
            cmd.arg(a);
        }
        if let Some(dir) = cwd.filter(|d| !d.is_empty()) {
            cmd.cwd(dir);
        } else if let Ok(home) = std::env::var("USERPROFILE") {
            cmd.cwd(home);
        }
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .with_context(|| format!("failed to spawn PTY process: {program}"))?;
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| anyhow!("clone pty reader failed: {e}"))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| anyhow!("take pty writer failed: {e}"))?;

        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<()>();

        // Blocking reader thread -> async channel
        std::thread::Builder::new()
            .name(format!("pty-read-{program}"))
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if output_tx.blocking_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = child.wait();
                exit_cb(None);
            })?;

        // Watcher for explicit disconnect
        tokio::spawn(async move {
            let _ = (&mut kill_rx).await;
        });

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            master: Arc::new(Mutex::new(pair.master)),
            kill_tx: Some(kill_tx),
        })
    }

    pub fn write(&self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let m = self.master.lock().unwrap();
        m.resize(PtySize {
            rows: rows.max(4),
            cols: cols.max(10),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| anyhow!("pty resize failed: {e}"))
    }

    pub fn close(&mut self) {
        if let Some(tx) = self.kill_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Auto-discovers available Windows shells (PowerShell 7, Windows PowerShell, CMD, Git Bash)
/// and installed WSL2 Linux distributions.
pub fn discover_local_shells() -> Vec<LocalShellProfile> {
    let mut list = Vec::new();

    // 1. PowerShell 7 (pwsh)
    if which_exists("pwsh.exe") {
        list.push(LocalShellProfile {
            id: "local-pwsh".to_string(),
            name: "PowerShell 7".to_string(),
            protocol: ProtocolKind::LocalShell,
            program: "pwsh.exe".to_string(),
            args: vec!["-NoLogo".to_string()],
            wsl_distro: None,
            icon: "terminal".to_string(),
        });
    }

    // 2. Windows PowerShell 5.1
    list.push(LocalShellProfile {
        id: "local-powershell".to_string(),
        name: "Windows PowerShell".to_string(),
        protocol: ProtocolKind::LocalShell,
        program: "powershell.exe".to_string(),
        args: vec!["-NoLogo".to_string()],
        wsl_distro: None,
        icon: "terminal".to_string(),
    });

    // 3. Command Prompt
    list.push(LocalShellProfile {
        id: "local-cmd".to_string(),
        name: "Command Prompt (CMD)".to_string(),
        protocol: ProtocolKind::LocalShell,
        program: "cmd.exe".to_string(),
        args: Vec::new(),
        wsl_distro: None,
        icon: "square-terminal".to_string(),
    });

    // 4. Git Bash if installed
    let git_bash_candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ];
    for candidate in git_bash_candidates {
        if Path::new(candidate).exists() {
            list.push(LocalShellProfile {
                id: "local-git-bash".to_string(),
                name: "Git Bash".to_string(),
                protocol: ProtocolKind::LocalShell,
                program: candidate.to_string(),
                args: vec!["--login".to_string(), "-i".to_string()],
                wsl_distro: None,
                icon: "bash".to_string(),
            });
            break;
        }
    }

    // 5. WSL2 Distributions
    for distro in list_wsl_distros() {
        list.push(LocalShellProfile {
            id: format!("wsl-{}", distro.to_lowercase()),
            name: format!("WSL: {distro}"),
            protocol: ProtocolKind::Wsl,
            program: "wsl.exe".to_string(),
            args: vec!["-d".to_string(), distro.clone()],
            wsl_distro: Some(distro),
            icon: "linux".to_string(),
        });
    }

    list
}

fn which_exists(exe: &str) -> bool {
    Command::new("where")
        .arg(exe)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn list_wsl_distros() -> Vec<String> {
    let output = match Command::new("wsl.exe").args(["--list", "--quiet"]).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Vec::new(),
    };

    // wsl.exe outputs UTF-16LE on Windows
    let decoded = if output.len() >= 2 && output[1] == 0 {
        let u16s: Vec<u16> = output
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(&output).into_owned()
    };

    decoded
        .lines()
        .map(|l| l.trim().trim_matches('\0').trim_matches('\u{feff}'))
        .filter(|l| !l.is_empty() && !l.starts_with("docker-desktop"))
        .map(|s| s.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_windows_shells_and_wsl() {
        let shells = discover_local_shells();
        assert!(shells.iter().any(|s| s.program.eq_ignore_ascii_case("powershell.exe")));
        assert!(shells.iter().any(|s| s.program.eq_ignore_ascii_case("cmd.exe")));
    }
}
