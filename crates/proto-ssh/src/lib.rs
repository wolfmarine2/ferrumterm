use anyhow::{anyhow, Context, Result};
use base64::Engine;
use core_types::{
    AuthKind, ProxyType, RemoteFileEntry, RemoteSystemMetrics, ResolvedCredential, SessionConfig,
    TunnelMode, TunnelRule, TunnelRuntimeStatus,
};
use rand::RngCore;
use russh::client::{self, AuthResult, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg};
use russh::{Channel, ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};

// ============================================================================
// Client Handler (supports X11 reverse channel & -R Remote Port Forwarding)
// ============================================================================

#[derive(Clone, Default)]
struct ForwardRegistry {
    /// Map of server bound port -> (local_target_host, local_target_port)
    remote_forwards: Arc<Mutex<HashMap<u32, (String, u16)>>>,
    x11_local_port: u16,
}

struct SshClientHandler {
    registry: ForwardRegistry,
}

impl Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        // Accept host keys (known_hosts TOFU verification can be layered on top)
        Ok(true)
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let port = self.registry.x11_local_port;
        tokio::spawn(async move {
            if let Ok(mut local_x) = TcpStream::connect(("127.0.0.1", port)).await {
                let mut ch_stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut local_x).await;
            }
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let target = {
            let map = self.registry.remote_forwards.lock().await;
            map.get(&connected_port).cloned()
        };
        if let Some((host, port)) = target {
            tokio::spawn(async move {
                if let Ok(mut local_tcp) = TcpStream::connect((host.as_str(), port)).await {
                    let mut ch_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut local_tcp).await;
                }
            });
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct SshConnectTarget {
    pub config: SessionConfig,
    pub credential: Option<ResolvedCredential>,
    pub proxy_password: Option<String>,
}

async fn establish_authenticated_handle(
    target: &SshConnectTarget,
    jump_chain: &[SshConnectTarget],
    x11_local_port: u16,
) -> Result<(Handle<SshClientHandler>, ForwardRegistry)> {
    let mut cfg = client::Config {
        nodelay: true,
        keepalive_interval: if target.config.options.keepalive_secs > 0 {
            Some(Duration::from_secs(
                target.config.options.keepalive_secs as u64,
            ))
        } else {
            Some(Duration::from_secs(30))
        },
        keepalive_max: 4,
        ..Default::default()
    };
    cfg.window_size = 4 * 1024 * 1024;
    let cfg = Arc::new(cfg);

    let registry = ForwardRegistry {
        remote_forwards: Arc::new(Mutex::new(HashMap::new())),
        x11_local_port,
    };
    let handler = SshClientHandler {
        registry: registry.clone(),
    };

    let mut handle = if let Some((first_jump, rest)) = jump_chain.split_first() {
        // If the outermost jump host does not specify its own proxy, inherit target's proxy settings
        let mut effective_jump = first_jump.clone();
        if rest.is_empty()
            && effective_jump.config.options.proxy_type == ProxyType::None
            && target.config.options.proxy_type != ProxyType::None
        {
            effective_jump.config.options.proxy_type = target.config.options.proxy_type;
            effective_jump.config.options.proxy_host = target.config.options.proxy_host.clone();
            effective_jump.config.options.proxy_port = target.config.options.proxy_port;
            effective_jump.config.options.proxy_username =
                target.config.options.proxy_username.clone();
            effective_jump.proxy_password = target.proxy_password.clone();
        }
        // Recursively establish bastion jump host connection and tunnel target through direct-tcpip
        let (jump_handle, _) =
            Box::pin(establish_authenticated_handle(&effective_jump, rest, x11_local_port)).await?;
        let tunnel_ch = jump_handle
            .channel_open_direct_tcpip(
                target.config.host.clone(),
                target.config.port as u32,
                "127.0.0.1",
                0,
            )
            .await
            .with_context(|| {
                format!(
                    "JumpHost {} failed to forward to {}:{}",
                    first_jump.config.host, target.config.host, target.config.port
                )
            })?;
        // Keep jump handle alive in background while stream lives
        let stream = tunnel_ch.into_stream();
        tokio::spawn(async move {
            let _keep = jump_handle;
            futures_pending().await;
        });
        client::connect_stream(cfg, stream, handler)
            .await
            .context("SSH handshake over JumpHost failed")?
    } else {
        let port = if target.config.port == 0 {
            22
        } else {
            target.config.port
        };
        let stream = connect_tcp_maybe_via_proxy(
            &target.config.host,
            port,
            target.config.options.proxy_type,
            target.config.options.proxy_host.as_deref(),
            target.config.options.proxy_port,
            target.config.options.proxy_username.as_deref(),
            target.proxy_password.as_deref(),
        )
        .await?;
        tokio::time::timeout(
            Duration::from_secs(15),
            client::connect_stream(cfg, stream, handler),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "SSH handshake timeout to {}:{}",
                target.config.host,
                port
            )
        })?
        .with_context(|| {
            format!(
                "SSH handshake failed to {}:{}",
                target.config.host,
                port
            )
        })?
    };

    let username = target
        .config
        .username
        .clone()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| {
            target
                .credential
                .as_ref()
                .map(|c| c.username.trim().to_string())
                .filter(|u| !u.is_empty())
        })
        .unwrap_or_else(|| "root".to_string());

    authenticate_handle(&mut handle, &username, target.credential.as_ref()).await?;
    Ok((handle, registry))
}

async fn futures_pending() {
    std::future::pending::<()>().await
}

async fn authenticate_handle(
    handle: &mut Handle<SshClientHandler>,
    username: &str,
    cred: Option<&ResolvedCredential>,
) -> Result<()> {
    // 1. Private key if specified
    if let Some(c) = cred {
        if let Some(ref key_path) = c.key_path.as_deref().filter(|s| !s.is_empty()) {
            let key = load_secret_key(key_path, c.secret.as_deref())
                .with_context(|| format!("failed to load SSH private key: {key_path}"))?;
            let rsa_hash = handle.best_supported_rsa_hash().await?.flatten();
            let auth = handle
                .authenticate_publickey(
                    username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash),
                )
                .await?;
            if matches!(auth, AuthResult::Success) {
                return Ok(());
            }
        }

        // 2. Password or keyboard-interactive fallback
        if let Some(ref secret) = c.secret.as_deref().filter(|s| !s.is_empty()) {
            if matches!(
                c.auth_type,
                AuthKind::Password | AuthKind::KeyboardInteractive | AuthKind::None
            ) || c.key_path.is_none()
            {
                let auth = handle.authenticate_password(username, *secret).await?;
                if matches!(auth, AuthResult::Success) {
                    return Ok(());
                }
                // Try keyboard-interactive (many PAM/Ubuntu/CentOS servers require this)
                let kb = handle
                    .authenticate_keyboard_interactive_start(username, None)
                    .await?;
                if let KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } = kb {
                    let answers = vec![secret.to_string(); prompts.len()];
                    let r2 = handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await?;
                    if matches!(r2, KeyboardInteractiveAuthResponse::Success) {
                        return Ok(());
                    }
                } else if matches!(kb, KeyboardInteractiveAuthResponse::Success) {
                    return Ok(());
                }
            }
        }
    }

    // 3. Fallback: try default user ~/.ssh keys (id_ed25519, id_rsa)
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        for key_name in ["id_ed25519", "id_rsa", "id_ecdsa"] {
            let p = Path::new(&home).join(".ssh").join(key_name);
            if p.exists() {
                if let Ok(key) = load_secret_key(&p, None) {
                    let rsa_hash = handle.best_supported_rsa_hash().await?.flatten();
                    if let Ok(AuthResult::Success) = handle
                        .authenticate_publickey(
                            username,
                            PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash),
                        )
                        .await
                    {
                        return Ok(());
                    }
                }
            }
        }
    }

    // 4. Try "none" auth as last resort
    if let Ok(AuthResult::Success) = handle.authenticate_none(username).await {
        return Ok(());
    }

    Err(anyhow!(
        "SSH authentication failed for user '{username}'. Check password or private key."
    ))
}

// ============================================================================
// Active SSH Interactive Session + Multiplexed SFTP/SCP + Remote System Monitor
// ============================================================================

enum SshShellCmd {
    Data(Vec<u8>),
    Resize(u16, u16),
    Close,
}

enum FileBackend {
    Sftp(Arc<SftpSession>),
    ScpFallback,
}

pub struct SshSessionHandle {
    handle: Arc<Handle<SshClientHandler>>,
    shell_tx: mpsc::Sender<SshShellCmd>,
    file_backend: Option<FileBackend>,
    pub sftp_available: bool,
    pub scp_fallback: bool,
    pub x11_active: bool,
    pub initial_cwd: String,
    monitor_stop: Option<oneshot::Sender<()>>,
}

impl SshSessionHandle {
    pub async fn connect(
        runtime_id: String,
        target: SshConnectTarget,
        jump_chain: Vec<SshConnectTarget>,
        cols: u16,
        rows: u16,
        x11_local_port: u16,
        output_tx: mpsc::Sender<Vec<u8>>,
        metrics_tx: mpsc::Sender<RemoteSystemMetrics>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let (handle, _registry) =
            establish_authenticated_handle(&target, &jump_chain, x11_local_port).await?;
        let handle = Arc::new(handle);

        // 1. Open interactive PTY shell channel
        let mut channel = handle
            .channel_open_session()
            .await
            .context("failed to open SSH session channel")?;

        let mut x11_active = false;
        if target.config.options.x11_forwarding {
            let mut cookie_bytes = [0u8; 16];
            rand::rng().fill_bytes(&mut cookie_bytes);
            let cookie_hex: String = cookie_bytes.iter().map(|b| format!("{b:02x}")).collect();
            if channel
                .request_x11(false, false, "MIT-MAGIC-COOKIE-1", cookie_hex, 0)
                .await
                .is_ok()
            {
                x11_active = true;
            }
        }

        channel
            .request_pty(
                false,
                "xterm-256color",
                cols.max(10) as u32,
                rows.max(4) as u32,
                0,
                0,
                &[],
            )
            .await
            .context("SSH request_pty failed")?;
        channel
            .request_shell(false)
            .await
            .context("SSH request_shell failed")?;

        let (shell_tx, mut shell_rx) = mpsc::channel::<SshShellCmd>(256);

        // Drive interactive shell I/O
        tokio::spawn(async move {
            let mut err_msg = None;
            loop {
                tokio::select! {
                    Some(cmd) = shell_rx.recv() => {
                        match cmd {
                            SshShellCmd::Data(bytes) => {
                                if channel.data(&bytes[..]).await.is_err() {
                                    break;
                                }
                            }
                            SshShellCmd::Resize(c, r) => {
                                let _ = channel.window_change(c.max(10) as u32, r.max(4) as u32, 0, 0).await;
                            }
                            SshShellCmd::Close => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                if output_tx.send(data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if output_tx.send(data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                }
            }
            on_close(err_msg.take());
        });

        // 2. Open multiplexed SFTP subsystem channel (automatic fallback to SCP exec mode)
        let (file_backend, sftp_available, scp_fallback, initial_cwd) =
            match open_sftp_subsystem(&handle).await {
                Ok((sftp, cwd)) => (Some(FileBackend::Sftp(Arc::new(sftp))), true, false, cwd),
                Err(_) => {
                    // Fallback to SCP/exec mode for OpenWrt/BusyBox servers without sftp-server
                    let cwd = exec_command_capture(&handle, "pwd")
                        .await
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| s.starts_with('/'))
                        .unwrap_or_else(|| "/".to_string());
                    (Some(FileBackend::ScpFallback), true, true, cwd)
                }
            };

        // 3. Optional multiplexed Remote Linux Resource Monitor
        let monitor_stop = if target.config.options.remote_monitor {
            let (stop_tx, stop_rx) = oneshot::channel();
            let h_mon = handle.clone();
            tokio::spawn(run_remote_monitor_loop(
                runtime_id, h_mon, metrics_tx, stop_rx,
            ));
            Some(stop_tx)
        } else {
            None
        };

        Ok(Self {
            handle,
            shell_tx,
            file_backend,
            sftp_available,
            scp_fallback,
            x11_active,
            initial_cwd,
            monitor_stop,
        })
    }

    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.shell_tx
            .send(SshShellCmd::Data(data))
            .await
            .map_err(|_| anyhow!("SSH shell channel closed"))
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let _ = self.shell_tx.send(SshShellCmd::Resize(cols, rows)).await;
        Ok(())
    }

    pub async fn close(&mut self) {
        if let Some(tx) = self.monitor_stop.take() {
            let _ = tx.send(());
        }
        let _ = self.shell_tx.send(SshShellCmd::Close).await;
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "Closed by user", "en")
            .await;
    }

    // --- SFTP / SCP Operations ---

    pub async fn sftp_list_dir(&self, path: &str) -> Result<Vec<RemoteFileEntry>> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => {
                let resolved = sftp
                    .canonicalize(path)
                    .await
                    .unwrap_or_else(|_| path.to_string());
                let entries = sftp.read_dir(&resolved).await?;
                let mut out = Vec::new();
                for entry in entries {
                    let name = entry.file_name();
                    if name == "." || name == ".." {
                        continue;
                    }
                    let meta = entry.metadata();
                    let mode = meta.permissions.unwrap_or(0);
                    let is_dir = meta.is_dir();
                    let is_symlink = meta.is_symlink();
                    let full_path = if resolved == "/" {
                        format!("/{name}")
                    } else {
                        format!("{}/{name}", resolved.trim_end_matches('/'))
                    };
                    out.push(RemoteFileEntry {
                        name,
                        path: full_path,
                        is_dir,
                        is_symlink,
                        size: meta.size.unwrap_or(0),
                        permissions: format_unix_mode(mode, is_dir, is_symlink),
                        mode,
                        modified: meta.mtime.map(|m| m as i64),
                    });
                }
                Ok(out)
            }
            Some(FileBackend::ScpFallback) => {
                let escaped = shell_quote(path);
                let cmd = format!("ls -la --color=never {escaped} 2>/dev/null || ls -la {escaped}");
                let output = exec_command_capture(&self.handle, &cmd).await?;
                Ok(parse_ls_la(&output, path))
            }
            None => Err(anyhow!("SFTP/SCP not available on this session")),
        }
    }

    pub async fn sftp_mkdir(&self, path: &str) -> Result<()> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => {
                sftp.create_dir(path).await?;
                Ok(())
            }
            Some(FileBackend::ScpFallback) => {
                let _ = exec_command_capture(
                    &self.handle,
                    &format!("mkdir -p {}", shell_quote(path)),
                )
                .await?;
                Ok(())
            }
            None => Err(anyhow!("SFTP not available")),
        }
    }

    pub async fn sftp_delete(&self, path: &str, is_dir: bool) -> Result<()> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => {
                if is_dir {
                    sftp.remove_dir(path).await?;
                } else {
                    sftp.remove_file(path).await?;
                }
                Ok(())
            }
            Some(FileBackend::ScpFallback) => {
                let flag = if is_dir { "-rf" } else { "-f" };
                let _ = exec_command_capture(
                    &self.handle,
                    &format!("rm {flag} {}", shell_quote(path)),
                )
                .await?;
                Ok(())
            }
            None => Err(anyhow!("SFTP not available")),
        }
    }

    pub async fn sftp_rename(&self, old_path: &str, new_path: &str) -> Result<()> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => {
                sftp.rename(old_path, new_path).await?;
                Ok(())
            }
            Some(FileBackend::ScpFallback) => {
                let _ = exec_command_capture(
                    &self.handle,
                    &format!("mv {} {}", shell_quote(old_path), shell_quote(new_path)),
                )
                .await?;
                Ok(())
            }
            None => Err(anyhow!("SFTP not available")),
        }
    }

    pub async fn sftp_chmod(&self, path: &str, mode: u32) -> Result<()> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => {
                let mut attrs = FileAttributes::empty();
                attrs.permissions = Some(mode);
                sftp.set_metadata(path, attrs).await?;
                Ok(())
            }
            Some(FileBackend::ScpFallback) => {
                let _ = exec_command_capture(
                    &self.handle,
                    &format!("chmod {:o} {}", mode & 0o7777, shell_quote(path)),
                )
                .await?;
                Ok(())
            }
            None => Err(anyhow!("SFTP not available")),
        }
    }

    pub async fn sftp_upload_file(&self, local_path: &str, remote_path: &str) -> Result<u64> {
        let data = tokio::fs::read(local_path)
            .await
            .with_context(|| format!("failed to read local file {local_path}"))?;
        let len = data.len() as u64;
        self.write_remote_bytes(remote_path, &data).await?;
        Ok(len)
    }

    pub async fn sftp_download_file(&self, remote_path: &str, local_path: &str) -> Result<u64> {
        let data = self.read_remote_bytes(remote_path).await?;
        let len = data.len() as u64;
        tokio::fs::write(local_path, &data)
            .await
            .with_context(|| format!("failed to write local file {local_path}"))?;
        Ok(len)
    }

    pub async fn sftp_read_text(&self, remote_path: &str) -> Result<String> {
        let bytes = self.read_remote_bytes(remote_path).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub async fn sftp_write_text(&self, remote_path: &str, content: &str) -> Result<()> {
        self.write_remote_bytes(remote_path, content.as_bytes()).await
    }

    async fn read_remote_bytes(&self, remote_path: &str) -> Result<Vec<u8>> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => Ok(sftp.read(remote_path).await?),
            Some(FileBackend::ScpFallback) => {
                let b64 = exec_command_capture(
                    &self.handle,
                    &format!("base64 < {}", shell_quote(remote_path)),
                )
                .await?;
                let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                let decoded = base64::engine::general_purpose::STANDARD.decode(compact)?;
                Ok(decoded)
            }
            None => Err(anyhow!("SFTP not available")),
        }
    }

    async fn write_remote_bytes(&self, remote_path: &str, data: &[u8]) -> Result<()> {
        match self.file_backend.as_ref() {
            Some(FileBackend::Sftp(sftp)) => {
                let mut f = sftp.create(remote_path).await?;
                f.write_all(data).await?;
                f.shutdown().await?;
                Ok(())
            }
            Some(FileBackend::ScpFallback) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(data);
                let ch = self.handle.channel_open_session().await?;
                ch.exec(true, format!("base64 -d > {}", shell_quote(remote_path)))
                    .await?;
                for chunk in b64.as_bytes().chunks(16384) {
                    ch.data(chunk).await?;
                }
                ch.eof().await?;
                let _ = ch.close().await;
                Ok(())
            }
            None => Err(anyhow!("SFTP not available")),
        }
    }
}

async fn open_sftp_subsystem(handle: &Handle<SshClientHandler>) -> Result<(SftpSession, String)> {
    let ch = handle.channel_open_session().await?;
    ch.request_subsystem(true, "sftp").await?;
    let sftp = SftpSession::new(ch.into_stream()).await?;
    let cwd = sftp
        .canonicalize(".")
        .await
        .unwrap_or_else(|_| "/".to_string());
    Ok((sftp, cwd))
}

async fn exec_command_capture(handle: &Handle<SshClientHandler>, command: &str) -> Result<String> {
    let mut ch = handle.channel_open_session().await?;
    ch.exec(true, command).await?;
    let mut out = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

// ============================================================================
// Remote Linux System Monitor (Multiplexed over Main SSH Connection)
// ============================================================================

const LINUX_MONITOR_SCRIPT: &str = r#"sh -c '
echo "H:$(hostname 2>/dev/null)"
echo "C:$(head -n1 /proc/stat 2>/dev/null)"
echo "M:$(awk "/MemTotal|MemAvailable/{print \$1,\$2}" /proc/meminfo 2>/dev/null | tr "\n" ";")"
echo "D:$(df -kP / 2>/dev/null | tail -n1)"
echo "N:$(awk "NR>2 && \$1!~/lo:/{rx+=\$2;tx+=\$10} END{print rx,tx}" /proc/net/dev 2>/dev/null)"
echo "L:$(cat /proc/loadavg 2>/dev/null | awk "{print \$1,\$2,\$3}")"
echo "U:$(cat /proc/uptime 2>/dev/null | awk "{print int(\$1)}")"
'"#;

async fn run_remote_monitor_loop(
    runtime_id: String,
    handle: Arc<Handle<SshClientHandler>>,
    metrics_tx: mpsc::Sender<RemoteSystemMetrics>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let mut prev_cpu: Option<(u64, u64)> = None;
    let mut prev_net: Option<(u64, u64, std::time::Instant)> = None;
    let mut fail_streak = 0u32;

    // Wait briefly so initial login completes smoothly
    tokio::select! {
        _ = &mut stop_rx => return,
        _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
    }

    loop {
        match tokio::time::timeout(
            Duration::from_secs(4),
            exec_command_capture(&handle, LINUX_MONITOR_SCRIPT),
        )
        .await
        {
            Ok(Ok(raw)) if raw.contains("C:cpu") => {
                fail_streak = 0;
                let mut m = RemoteSystemMetrics {
                    runtime_id: runtime_id.clone(),
                    os_name: "Linux".to_string(),
                    ..Default::default()
                };
                for line in raw.lines() {
                    if let Some(v) = line.strip_prefix("H:") {
                        m.hostname = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("C:") {
                        let nums: Vec<u64> = v
                            .split_whitespace()
                            .skip(1)
                            .filter_map(|n| n.parse().ok())
                            .collect();
                        if nums.len() >= 4 {
                            let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
                            let total: u64 = nums.iter().sum();
                            if let Some((p_idle, p_total)) = prev_cpu {
                                let dt = total.saturating_sub(p_total);
                                let di = idle.saturating_sub(p_idle);
                                if dt > 0 {
                                    m.cpu_percent =
                                        ((dt.saturating_sub(di)) as f32 / dt as f32) * 100.0;
                                }
                            }
                            prev_cpu = Some((idle, total));
                        }
                    } else if let Some(v) = line.strip_prefix("M:") {
                        let mut total_kb = 0u64;
                        let mut avail_kb = 0u64;
                        for part in v.split(';') {
                            let kv: Vec<&str> = part.split_whitespace().collect();
                            if kv.len() >= 2 {
                                if kv[0].starts_with("MemTotal") {
                                    total_kb = kv[1].parse().unwrap_or(0);
                                } else if kv[0].starts_with("MemAvailable") {
                                    avail_kb = kv[1].parse().unwrap_or(0);
                                }
                            }
                        }
                        m.mem_total_mb = total_kb / 1024;
                        m.mem_used_mb = total_kb.saturating_sub(avail_kb) / 1024;
                    } else if let Some(v) = line.strip_prefix("D:") {
                        let cols: Vec<&str> = v.split_whitespace().collect();
                        if cols.len() >= 5 {
                            let total_kb: f32 = cols[1].parse().unwrap_or(0.0);
                            let used_kb: f32 = cols[2].parse().unwrap_or(0.0);
                            m.disk_total_gb = total_kb / (1024.0 * 1024.0);
                            m.disk_used_gb = used_kb / (1024.0 * 1024.0);
                            m.disk_percent = cols[4].trim_end_matches('%').parse().unwrap_or(0.0);
                        }
                    } else if let Some(v) = line.strip_prefix("N:") {
                        let cols: Vec<u64> =
                            v.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                        if cols.len() >= 2 {
                            let now = std::time::Instant::now();
                            if let Some((prx, ptx, ptime)) = prev_net {
                                let secs = now.duration_since(ptime).as_secs_f32().max(0.1);
                                m.net_rx_kbps =
                                    (cols[0].saturating_sub(prx) as f32 / 1024.0) / secs;
                                m.net_tx_kbps =
                                    (cols[1].saturating_sub(ptx) as f32 / 1024.0) / secs;
                            }
                            prev_net = Some((cols[0], cols[1], now));
                        }
                    } else if let Some(v) = line.strip_prefix("L:") {
                        m.load_avg = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("U:") {
                        if let Ok(secs) = v.trim().parse::<u64>() {
                            let days = secs / 86400;
                            let hrs = (secs % 86400) / 3600;
                            let mins = (secs % 3600) / 60;
                            m.uptime = if days > 0 {
                                format!("{days}d {hrs}h {mins}m")
                            } else {
                                format!("{hrs}h {mins}m")
                            };
                        }
                    }
                }
                if metrics_tx.send(m).await.is_err() {
                    return;
                }
            }
            _ => {
                // Target may be a network switch or non-Linux OS; disable silently after 2 misses
                fail_streak += 1;
                if fail_streak >= 2 {
                    return;
                }
            }
        }

        tokio::select! {
            _ = &mut stop_rx => return,
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
}

// ============================================================================
// Live SSH Tunnel Engine (-L Local, -R Remote, -D Dynamic SOCKS5)
// ============================================================================

pub struct SshTunnelHandle {
    rule_id: String,
    active: Arc<AtomicBool>,
    active_conns: Arc<AtomicU32>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl SshTunnelHandle {
    pub async fn start(
        rule: TunnelRule,
        target: SshConnectTarget,
        jump_chain: Vec<SshConnectTarget>,
    ) -> Result<Self> {
        let (mut handle, registry) = establish_authenticated_handle(&target, &jump_chain, 6000).await?;
        let active = Arc::new(AtomicBool::new(true));
        let active_conns = Arc::new(AtomicU32::new(0));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

        match rule.mode {
            TunnelMode::Local | TunnelMode::DynamicSocks5 => {
                let listener = TcpListener::bind((rule.bind_host.as_str(), rule.bind_port))
                    .await
                    .with_context(|| {
                        format!("failed to bind local port {}:{}", rule.bind_host, rule.bind_port)
                    })?;
                let handle = Arc::new(handle);
                let active_c = active.clone();
                let conns_c = active_conns.clone();
                let sent_c = bytes_sent.clone();
                let recv_c = bytes_recv.clone();
                let is_socks = rule.mode == TunnelMode::DynamicSocks5;
                let target_host = rule.target_host.clone();
                let target_port = rule.target_port;

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = &mut stop_rx => break,
                            res = listener.accept() => {
                                if let Ok((mut tcp, peer)) = res {
                                    let h = handle.clone();
                                    let cc = conns_c.clone();
                                    let sc = sent_c.clone();
                                    let rc = recv_c.clone();
                                    let th = target_host.clone();
                                    tokio::spawn(async move {
                                        cc.fetch_add(1, Ordering::Relaxed);
                                        let dest = if is_socks {
                                            socks5_handshake(&mut tcp).await.ok()
                                        } else {
                                            Some((th, target_port))
                                        };
                                        if let Some((dh, dp)) = dest {
                                            if let Ok(ch) = h.channel_open_direct_tcpip(
                                                dh,
                                                dp as u32,
                                                peer.ip().to_string(),
                                                peer.port() as u32,
                                            ).await {
                                                let mut stream = ch.into_stream();
                                                if let Ok((tx, rx)) = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await {
                                                    sc.fetch_add(tx, Ordering::Relaxed);
                                                    rc.fetch_add(rx, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                        cc.fetch_sub(1, Ordering::Relaxed);
                                    });
                                }
                            }
                        }
                    }
                    active_c.store(false, Ordering::SeqCst);
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "Tunnel stopped", "en")
                        .await;
                });
            }
            TunnelMode::Remote => {
                let bound_port = handle
                    .tcpip_forward(rule.bind_host.clone(), rule.bind_port as u32)
                    .await
                    .context("remote tcpip_forward rejected by SSH server")?;
                let actual_port = if bound_port == 0 {
                    rule.bind_port as u32
                } else {
                    bound_port
                };
                registry
                    .remote_forwards
                    .lock()
                    .await
                    .insert(actual_port, (rule.target_host.clone(), rule.target_port));

                let active_c = active.clone();
                let bind_host = rule.bind_host.clone();
                tokio::spawn(async move {
                    let _ = (&mut stop_rx).await;
                    let _ = handle.cancel_tcpip_forward(bind_host, actual_port).await;
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "Remote tunnel stopped", "en")
                        .await;
                    active_c.store(false, Ordering::SeqCst);
                });
            }
        }

        Ok(Self {
            rule_id: rule.id,
            active,
            active_conns,
            bytes_sent,
            bytes_recv,
            stop_tx: Some(stop_tx),
        })
    }

    pub fn status(&self) -> TunnelRuntimeStatus {
        TunnelRuntimeStatus {
            rule_id: self.rule_id.clone(),
            active: self.active.load(Ordering::SeqCst),
            active_connections: self.active_conns.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_recv.load(Ordering::Relaxed),
            last_error: None,
        }
    }

    pub fn stop(&mut self) {
        self.active.store(false, Ordering::SeqCst);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Minimal RFC 1928 SOCKS5 CONNECT handshake for Dynamic (-D) SSH Proxy
async fn socks5_handshake(tcp: &mut TcpStream) -> Result<(String, u16)> {
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(anyhow!("not SOCKS5"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    tcp.read_exact(&mut methods).await?;
    // Reply: No authentication required
    tcp.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    if req[1] != 0x01 {
        let _ = tcp.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Err(anyhow!("only SOCKS5 CONNECT supported"));
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let len = tcp.read_u8().await? as usize;
            let mut dom = vec![0u8; len];
            tcp.read_exact(&mut dom).await?;
            String::from_utf8_lossy(&dom).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => return Err(anyhow!("unsupported SOCKS5 address type")),
    };
    let port = tcp.read_u16().await?;

    // Reply success
    tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok((host, port))
}

// ============================================================================
// Helpers
// ============================================================================

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn format_unix_mode(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let mut s = String::with_capacity(10);
    s.push(if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    });
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

fn parse_ls_la(output: &str, base: &str) -> Vec<RemoteFileEntry> {
    let mut res = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 || line.starts_with("total ") {
            continue;
        }
        let perms = parts[0];
        let name = parts[8..].join(" ");
        let clean_name = name.split(" -> ").next().unwrap_or(&name).to_string();
        if clean_name == "." || clean_name == ".." {
            continue;
        }
        let is_dir = perms.starts_with('d');
        let is_symlink = perms.starts_with('l');
        let size = parts[4].parse::<u64>().unwrap_or(0);
        let full_path = if base == "/" {
            format!("/{clean_name}")
        } else {
            format!("{}/{clean_name}", base.trim_end_matches('/'))
        };
        res.push(RemoteFileEntry {
            name: clean_name,
            path: full_path,
            is_dir,
            is_symlink,
            size,
            permissions: perms.to_string(),
            mode: 0o644,
            modified: None,
        });
    }
    res
}

// ============================================================================
// Pure-Rust SSH Proxy Dialer (SOCKS5 RFC 1928/1929, SOCKS4/4a, HTTP CONNECT)
// ============================================================================

pub async fn connect_tcp_maybe_via_proxy(
    target_host: &str,
    target_port: u16,
    proxy_type: ProxyType,
    proxy_host: Option<&str>,
    proxy_port: u16,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
) -> Result<TcpStream> {
    let p_host = proxy_host.map(|s| s.trim()).filter(|s| !s.is_empty());
    if proxy_type == ProxyType::None || p_host.is_none() {
        let stream = tokio::time::timeout(
            Duration::from_secs(15),
            TcpStream::connect((target_host, target_port)),
        )
        .await
        .map_err(|_| anyhow!("SSH TCP connect timeout to {target_host}:{target_port}"))?
        .with_context(|| format!("SSH TCP connect failed to {target_host}:{target_port}"))?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let ph = p_host.unwrap();
    let pp = if proxy_port == 0 {
        match proxy_type {
            ProxyType::Http => 8080,
            ProxyType::Socks4 | ProxyType::Socks5 | ProxyType::None => 1080,
        }
    } else {
        proxy_port
    };

    let mut stream = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect((ph, pp)))
        .await
        .map_err(|_| anyhow!("代理服务器连接超时: {ph}:{pp}"))?
        .with_context(|| format!("无法连接代理服务器 {ph}:{pp}"))?;
    let _ = stream.set_nodelay(true);

    let handshake_res = tokio::time::timeout(Duration::from_secs(12), async {
        match proxy_type {
            ProxyType::Socks5 => {
                socks5_client_connect(&mut stream, target_host, target_port, proxy_user, proxy_pass)
                    .await
            }
            ProxyType::Socks4 => {
                socks4_client_connect(&mut stream, target_host, target_port, proxy_user).await
            }
            ProxyType::Http => {
                http_proxy_connect(&mut stream, target_host, target_port, proxy_user, proxy_pass)
                    .await
            }
            ProxyType::None => Ok(()),
        }
    })
    .await
    .map_err(|_| anyhow!("代理握手超时 ({ph}:{pp} -> {target_host}:{target_port})"))?;

    handshake_res?;
    Ok(stream)
}

async fn socks5_client_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let user = username.map(|s| s.trim()).filter(|s| !s.is_empty());
    let pass = password.unwrap_or("");
    let has_auth = user.is_some();

    // 1. Greeting: VER=5, NMETHODS, METHODS
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .context("SOCKS5 代理握手响应读取失败")?;
    if resp[0] != 0x05 {
        return Err(anyhow!("非法的 SOCKS5 协议版本: {}", resp[0]));
    }

    match resp[1] {
        0x00 => { /* No authentication required */ }
        0x02 => {
            let u = user.ok_or_else(|| anyhow!("SOCKS5 代理需要用户名/密码认证"))?;
            if u.len() > 255 || pass.len() > 255 {
                return Err(anyhow!("SOCKS5 代理用户名或密码过长 (上限 255 字节)"));
            }
            let mut auth_req = Vec::with_capacity(3 + u.len() + pass.len());
            auth_req.push(0x01); // RFC 1929 subnegotiation version
            auth_req.push(u.len() as u8);
            auth_req.extend_from_slice(u.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            stream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .context("SOCKS5 认证响应读取失败")?;
            if auth_resp[1] != 0x00 {
                return Err(anyhow!(
                    "SOCKS5 代理用户名/密码认证失败 (status={})",
                    auth_resp[1]
                ));
            }
        }
        0xFF => {
            return Err(anyhow!(
                "SOCKS5 代理拒绝认证方式（请检查是否需要填写代理用户名/密码）"
            ));
        }
        other => {
            return Err(anyhow!("SOCKS5 代理返回不支持的认证方式: 0x{other:02x}"));
        }
    }

    // 2. CONNECT Request
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    if let Ok(ip4) = target_host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip4.octets());
    } else if let Ok(ip6) = target_host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip6.octets());
    } else {
        if target_host.len() > 255 {
            return Err(anyhow!("目标主机名过长 (>255 字节)"));
        }
        req.push(0x03); // Domain name (remote DNS resolution)
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    // 3. CONNECT Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .context("SOCKS5 CONNECT 响应读取失败")?;
    if hdr[0] != 0x05 {
        return Err(anyhow!("SOCKS5 响应版本异常: {}", hdr[0]));
    }
    if hdr[1] != 0x00 {
        let reason = match hdr[1] {
            0x01 => "代理服务器内部错误",
            0x02 => "代理规则禁止访问该目标",
            0x03 => "目标网络不可达",
            0x04 => "目标主机不可达",
            0x05 => "目标主机拒绝连接",
            0x06 => "TTL 过期",
            0x07 => "不支持的命令",
            0x08 => "不支持的地址类型",
            _ => "未知错误",
        };
        return Err(anyhow!(
            "SOCKS5 代理连接 {target_host}:{target_port} 失败: {reason} (code={})",
            hdr[1]
        ));
    }

    // Drain BND.ADDR + BND.PORT cleanly so SSH banner starts at byte 0
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let dlen = stream.read_u8().await? as usize;
            let mut skip = vec![0u8; dlen + 2];
            stream.read_exact(&mut skip).await?;
        }
        atyp => return Err(anyhow!("SOCKS5 响应 ATYP 非法: 0x{atyp:02x}")),
    }

    Ok(())
}

async fn socks4_client_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
) -> Result<()> {
    let userid = username.map(|s| s.trim()).unwrap_or("");
    let mut req = Vec::with_capacity(16 + userid.len() + target_host.len());
    req.push(0x04); // VN = 4
    req.push(0x01); // CD = CONNECT
    req.extend_from_slice(&target_port.to_be_bytes());

    if let Ok(ip4) = target_host.parse::<std::net::Ipv4Addr>() {
        req.extend_from_slice(&ip4.octets());
        req.extend_from_slice(userid.as_bytes());
        req.push(0x00);
    } else {
        // SOCKS4a extension: 0.0.0.1 + domain\0
        req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        req.extend_from_slice(userid.as_bytes());
        req.push(0x00);
        req.extend_from_slice(target_host.as_bytes());
        req.push(0x00);
    }

    stream.write_all(&req).await?;

    let mut reply = [0u8; 8];
    stream
        .read_exact(&mut reply)
        .await
        .context("SOCKS4 代理响应读取失败")?;
    if reply[1] != 0x5A {
        return Err(anyhow!(
            "SOCKS4 代理拒绝连接到 {target_host}:{target_port} (code=0x{:02x})",
            reply[1]
        ));
    }
    Ok(())
}

async fn http_proxy_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(u) = username.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let p = password.unwrap_or("");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    // Read byte-by-byte until exact "\r\n\r\n" so ZERO SSH server banner bytes are swallowed!
    let mut header_buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    loop {
        if header_buf.len() >= 16_384 {
            return Err(anyhow!("HTTP 代理响应头过大 (>16KB)"));
        }
        stream
            .read_exact(&mut b)
            .await
            .context("HTTP 代理响应读取失败（连接被过早关闭）")?;
        header_buf.push(b[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&header_buf);
    let status_line = header_str.lines().next().unwrap_or("").trim();
    let code_ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);

    if !code_ok {
        return Err(anyhow!("HTTP 代理 CONNECT 失败: {status_line}"));
    }

    Ok(())
}

// ============================================================================
// Pure-Binary SSH Exec Stdio Tunnel (for FerrumDesk `ferrumd --stdio`, etc.)
// ============================================================================

/// Pure 8-bit binary `AsyncRead + AsyncWrite` stream over an SSH `exec` channel (no PTY!).
/// Separates SSH `Data` (stdout) cleanly from `ExtendedData` (stderr) so binary protocols
/// such as FerrumDesk (`FDP1`) are never corrupted by remote log lines, while preserving
/// recent stderr diagnostics in `stderr_tail` for clear error reporting.
pub struct SshExecStdioStream {
    reader: tokio::io::DuplexStream,
    writer: tokio::io::DuplexStream,
}

impl tokio::io::AsyncRead for SshExecStdioStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SshExecStdioStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

async fn run_ssh_exec_capture(handle: &Handle<SshClientHandler>, cmd: &str) -> Result<String> {
    let mut ch = handle.channel_open_session().await?;
    ch.exec(true, cmd).await?;
    let mut out = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

async fn ensure_remote_binary_uploaded(
    handle: &Handle<SshClientHandler>,
    local_path: &str,
    remote_path: &str,
) -> Result<()> {
    let bytes = tokio::fs::read(local_path)
        .await
        .with_context(|| format!("无法读取本地 ferrumd 文件: {local_path}"))?;
    let expected_len = bytes.len() as u64;
    let escaped = remote_path.replace('\'', "'\"'\"'");

    // Skip upload if remote executable already exists with exact byte length
    let check_cmd = format!(
        "if [ -x '{escaped}' ]; then (stat -c%s '{escaped}' 2>/dev/null || wc -c < '{escaped}' 2>/dev/null); fi"
    );
    if let Ok(out) = run_ssh_exec_capture(handle, &check_cmd).await {
        if out.trim().parse::<u64>().ok() == Some(expected_len) {
            return Ok(());
        }
    }

    let tmp_remote = format!("{remote_path}.tmp.{}", std::process::id());
    let tmp_escaped = tmp_remote.replace('\'', "'\"'\"'");

    // Prefer SFTP binary upload; fall back to raw SSH exec `cat > tmp` if SFTP subsystem disabled
    let mut uploaded = false;
    if let Ok(sftp_ch) = handle.channel_open_session().await {
        if sftp_ch.request_subsystem(true, "sftp").await.is_ok() {
            if let Ok(sftp) = SftpSession::new(sftp_ch.into_stream()).await {
                if let Ok(mut f) = sftp.create(&tmp_remote).await {
                    if f.write_all(&bytes).await.is_ok() && f.flush().await.is_ok() {
                        uploaded = true;
                    }
                }
            }
        }
    }

    if !uploaded {
        let mut ch = handle
            .channel_open_session()
            .await
            .context("打开 SSH 上传通道失败")?;
        ch.exec(true, format!("cat > '{tmp_escaped}'")).await?;
        for chunk in bytes.chunks(32 * 1024) {
            ch.data(chunk).await?;
        }
        ch.eof().await?;
        while let Some(msg) = ch.wait().await {
            if matches!(msg, ChannelMsg::Eof | ChannelMsg::Close) {
                break;
            }
        }
    }

    let finalize = format!("chmod 0700 '{tmp_escaped}' && mv -f '{tmp_escaped}' '{escaped}'");
    let _ = run_ssh_exec_capture(handle, &finalize).await?;
    Ok(())
}

/// Connects via authenticated SSH (inheriting Password/Key/JumpHost/SOCKS/HTTP Proxy),
/// optionally uploads a local binary (e.g. `ferrumd` -> `/tmp/ferrumd`), and launches
/// a raw binary `exec` channel returning `(SshExecStdioStream, stderr_tail)`.
pub async fn open_ssh_exec_stdio(
    target: SshConnectTarget,
    jump_chain: Vec<SshConnectTarget>,
    exec_cmd: String,
    upload_local_bin: Option<(String, String)>,
) -> Result<(SshExecStdioStream, Arc<Mutex<String>>)> {
    let (handle, _registry) = establish_authenticated_handle(&target, &jump_chain, 0).await?;
    let handle = Arc::new(handle);

    if let Some((local_bin, remote_bin)) = upload_local_bin {
        ensure_remote_binary_uploaded(&handle, &local_bin, &remote_bin).await?;
    }

    let mut channel = handle
        .channel_open_session()
        .await
        .context("打开 SSH exec 通道失败")?;
    channel
        .exec(true, exec_cmd)
        .await
        .context("启动远端 SSH exec 命令失败")?;

    let (app_read, mut pump_stdout_write) = tokio::io::duplex(2 * 1024 * 1024);
    let (mut pump_stdin_read, app_write) = tokio::io::duplex(512 * 1024);
    let stderr_tail = Arc::new(Mutex::new(String::new()));
    let stderr_bg = stderr_tail.clone();
    let handle_keepalive = handle.clone();

    tokio::spawn(async move {
        let _keep = handle_keepalive;
        let mut in_buf = vec![0u8; 32 * 1024];
        let mut stdin_open = true;
        loop {
            tokio::select! {
                res = pump_stdin_read.read(&mut in_buf), if stdin_open => {
                    match res {
                        Ok(0) => {
                            stdin_open = false;
                            let _ = channel.eof().await;
                        }
                        Ok(n) => {
                            if channel.data(&in_buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = channel.close().await;
                            break;
                        }
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            if pump_stdout_write.write_all(&data).await.is_err() {
                                let _ = channel.close().await;
                                break;
                            }
                        }
                        Some(ChannelMsg::ExtendedData { data, .. }) => {
                            let text = String::from_utf8_lossy(&data);
                            let mut tail = stderr_bg.lock().await;
                            tail.push_str(&text);
                            if tail.len() > 4096 {
                                let cut = tail.len() - 4096;
                                let safe_cut = tail.ceil_char_boundary(cut);
                                tail.drain(..safe_cut);
                            }
                        }
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                            let _ = pump_stdout_write.shutdown().await;
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        let _ = _keep
            .disconnect(Disconnect::ByApplication, "FDP closed", "en")
            .await;
    });

    Ok((
        SshExecStdioStream {
            reader: app_read,
            writer: app_write,
        },
        stderr_tail,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn proxy_socks5_with_auth_and_domain_preserves_ssh_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 4];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
            // Require username/password auth (0x02)
            s.write_all(&[0x05, 0x02]).await.unwrap();
            let ver = s.read_u8().await.unwrap();
            assert_eq!(ver, 0x01);
            let ulen = s.read_u8().await.unwrap() as usize;
            let mut ubuf = vec![0u8; ulen];
            s.read_exact(&mut ubuf).await.unwrap();
            let plen = s.read_u8().await.unwrap() as usize;
            let mut pbuf = vec![0u8; plen];
            s.read_exact(&mut pbuf).await.unwrap();
            assert_eq!(ubuf, b"alice");
            assert_eq!(pbuf, b"s3cr3t");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            // Expect CONNECT domain "ssh.example.internal":2222
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x00, 0x03]);
            let dlen = s.read_u8().await.unwrap() as usize;
            let mut dbuf = vec![0u8; dlen];
            s.read_exact(&mut dbuf).await.unwrap();
            assert_eq!(dbuf, b"ssh.example.internal");
            let port = s.read_u16().await.unwrap();
            assert_eq!(port, 2222);

            // Reply OK + immediately send simulated SSH banner
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 22])
                .await
                .unwrap();
            s.write_all(b"SSH-2.0-FerrumTermTest\r\n").await.unwrap();
        });

        let mut stream = connect_tcp_maybe_via_proxy(
            "ssh.example.internal",
            2222,
            ProxyType::Socks5,
            Some("127.0.0.1"),
            proxy_port,
            Some("alice"),
            Some("s3cr3t"),
        )
        .await
        .unwrap();

        let mut banner = [0u8; 24];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-FerrumTermTest\r\n");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn proxy_socks4a_with_domain_preserves_ssh_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut fixed = [0u8; 8];
            s.read_exact(&mut fixed).await.unwrap();
            assert_eq!(&fixed[0..2], &[0x04, 0x01]);
            assert_eq!(u16::from_be_bytes([fixed[2], fixed[3]]), 22);
            assert_eq!(&fixed[4..8], &[0, 0, 0, 1]);
            // Read userid\0 then domain\0
            let mut buf = Vec::new();
            let mut zeros = 0;
            while zeros < 2 {
                let b = s.read_u8().await.unwrap();
                buf.push(b);
                if b == 0 {
                    zeros += 1;
                }
            }
            assert_eq!(buf, b"bob\0prod.lan\0");
            s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await.unwrap();
            s.write_all(b"SSH-2.0-Socks4aOK\r\n").await.unwrap();
        });

        let mut stream = connect_tcp_maybe_via_proxy(
            "prod.lan",
            22,
            ProxyType::Socks4,
            Some("127.0.0.1"),
            proxy_port,
            Some("bob"),
            None,
        )
        .await
        .unwrap();

        let mut banner = [0u8; 19];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-Socks4aOK\r\n");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn proxy_http_connect_with_basic_auth_preserves_ssh_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8(req).unwrap();
            assert!(text.starts_with("CONNECT 10.20.30.40:22 HTTP/1.1\r\n"));
            assert!(text.contains("Proxy-Authorization: Basic "));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-HttpProxyOK\r\n")
                .await
                .unwrap();
        });

        let mut stream = connect_tcp_maybe_via_proxy(
            "10.20.30.40",
            22,
            ProxyType::Http,
            Some("127.0.0.1"),
            proxy_port,
            Some("ops"),
            Some("pw123"),
        )
        .await
        .unwrap();

        let mut banner = [0u8; 21];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-HttpProxyOK\r\n");
        srv.await.unwrap();
    }
}
