use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

// ============================================================================
// 1. SSH Key Generator (built-in SSH keygen: Ed25519 & RSA OpenSSH PEM)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedKeyPair {
    pub algorithm: String,
    pub public_key: String,
    pub private_key_pem: String,
    pub fingerprint: String,
}

pub fn generate_ssh_keypair(algorithm: &str, comment: &str) -> Result<GeneratedKeyPair> {
    use ssh_key::{Algorithm, LineEnding, PrivateKey};

    let algo = match algorithm.to_ascii_lowercase().as_str() {
        "rsa" | "rsa2048" | "rsa4096" => Algorithm::Rsa { hash: None },
        _ => Algorithm::Ed25519,
    };

    // Use rand_core 0.6 compatible OsRng via ssh_key::rand_core::OsRng
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, algo)
        .map_err(|e| anyhow!("SSH key generation failed: {e}"))?;

    let mut pub_key = key.public_key().clone();
    pub_key.set_comment(comment);
    let public_str = pub_key
        .to_openssh()
        .map_err(|e| anyhow!("format public key failed: {e}"))?;
    let private_pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow!("format private key failed: {e}"))?
        .to_string();
    let fingerprint = pub_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();

    Ok(GeneratedKeyPair {
        algorithm: algorithm.to_string(),
        public_key: public_str,
        private_key_pem: private_pem,
        fingerprint,
    })
}

// ============================================================================
// 2. Async TCP Port Scanner (FerrumTerm Network/Port Scanner)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanResult {
    pub host: String,
    pub port: u16,
    pub open: bool,
    pub latency_ms: u64,
    pub service: String,
}

pub async fn scan_tcp_ports(host: &str, ports: Vec<u16>, timeout_ms: u64) -> Vec<PortScanResult> {
    let mut handles = Vec::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(64));

    for port in ports {
        let h = host.to_string();
        let s = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = s.acquire().await.ok();
            let start = std::time::Instant::now();
            let addr = format!("{h}:{port}");
            let res = tokio::time::timeout(
                Duration::from_millis(timeout_ms.clamp(100, 5000)),
                TcpStream::connect(&addr),
            )
            .await;
            let open = matches!(res, Ok(Ok(_)));
            PortScanResult {
                host: h,
                port,
                open,
                latency_ms: start.elapsed().as_millis() as u64,
                service: well_known_service(port).to_string(),
            }
        }));
    }

    let mut results = Vec::new();
    for handle in handles {
        if let Ok(r) = handle.await {
            results.push(r);
        }
    }
    results.sort_by_key(|r| r.port);
    results
}

fn well_known_service(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        143 => "IMAP",
        443 => "HTTPS",
        445 => "SMB",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        8080 => "HTTP-Alt",
        8443 => "HTTPS-Alt",
        _ => "Unknown",
    }
}

// ============================================================================
// 3. Wake-on-LAN (Magic Packet)
// ============================================================================

pub fn send_wake_on_lan(mac_address: &str, broadcast_ip: Option<&str>) -> Result<()> {
    let hex_parts: Vec<&str> = mac_address
        .split(|c| c == ':' || c == '-' || c == '.')
        .filter(|s| !s.is_empty())
        .collect();
    if hex_parts.len() != 6 {
        return Err(anyhow!(
            "Invalid MAC address format (expected AA:BB:CC:DD:EE:FF)"
        ));
    }
    let mut mac = [0u8; 6];
    for (i, part) in hex_parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16)
            .with_context(|| format!("invalid hex byte in MAC: {part}"))?;
    }

    let mut packet = Vec::with_capacity(102);
    packet.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    let target_ip: IpAddr = broadcast_ip
        .unwrap_or("255.255.255.255")
        .parse()
        .unwrap_or(IpAddr::from([255, 255, 255, 255]));
    sock.send_to(&packet, SocketAddr::new(target_ip, 9))?;
    Ok(())
}

// ============================================================================
// 4. Built-in HTTP Static File Server (FerrumTerm Network Daemon)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub name: String,
    pub running: bool,
    pub bind_addr: String,
    pub root_dir: String,
}

pub struct BuiltinHttpServer {
    stop_tx: Option<oneshot::Sender<()>>,
    pub bind_addr: String,
    pub root_dir: PathBuf,
}

impl BuiltinHttpServer {
    pub async fn start(bind_host: &str, port: u16, root_dir: PathBuf) -> Result<Self> {
        if !root_dir.exists() {
            return Err(anyhow!("Root directory does not exist: {}", root_dir.display()));
        }
        let bind_addr = format!("{bind_host}:{port}");
        let listener = TcpListener::bind(&bind_addr)
            .await
            .with_context(|| format!("HTTP server failed to bind {bind_addr}"))?;
        let actual_addr = listener.local_addr()?.to_string();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let root_arc = Arc::new(root_dir.clone());

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accept_res = listener.accept() => {
                        if let Ok((stream, _)) = accept_res {
                            let root = root_arc.clone();
                            tokio::spawn(async move {
                                let _ = handle_http_client(stream, &root).await;
                            });
                        }
                    }
                }
            }
        });

        Ok(Self {
            stop_tx: Some(stop_tx),
            bind_addr: actual_addr,
            root_dir,
        })
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_http_client(mut stream: TcpStream, root: &Path) -> Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let raw_path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let clean_rel = raw_path
        .split('?')
        .next()
        .unwrap_or("/")
        .trim_start_matches('/');

    // Prevent path traversal
    let mut target = root.to_path_buf();
    for seg in clean_rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return write_http_response(&mut stream, "403 Forbidden", "text/plain", b"Forbidden")
                .await;
        }
        target.push(seg);
    }

    if target.is_dir() {
        let mut html = format!(
            "<!doctype html><html><head><meta charset='utf-8'><title>FerrumTerm HTTP - /{clean_rel}</title>\
             <style>body{{font-family:Segoe UI,sans-serif;background:#0d1117;color:#e6edf3;padding:24px}}\
             a{{color:#58a6ff;text-decoration:none}}a:hover{{text-decoration:underline}}li{{margin:6px 0}}</style></head>\
             <body><h2>Index of /{clean_rel}</h2><ul>"
        );
        if !clean_rel.is_empty() {
            html.push_str("<li><a href='..'>../</a></li>");
        }
        if let Ok(entries) = std::fs::read_dir(&target) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                let suffix = if is_dir { "/" } else { "" };
                html.push_str(&format!(
                    "<li><a href='{name}{suffix}'>{name}{suffix}</a></li>"
                ));
            }
        }
        html.push_str("</ul></body></html>");
        write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes())
            .await
    } else if target.is_file() {
        let data = tokio::fs::read(&target).await?;
        let mime = guess_mime(&target);
        write_http_response(&mut stream, "200 OK", mime, &data).await
    } else {
        write_http_response(&mut stream, "404 Not Found", "text/plain", b"404 Not Found").await
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css",
        "js" => "application/javascript",
        "json" => "application/json",
        "txt" | "log" | "md" | "sh" | "py" | "rs" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

// ============================================================================
// 5. X11 Server Sidecar Detector & Manager (VcXsrv / Xming / External)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X11ServerStatus {
    pub running: bool,
    pub display: String,
    pub port: u16,
    pub binary_path: Option<String>,
    pub managed_by_app: bool,
}

pub struct X11SidecarManager {
    child: Mutex<Option<Child>>,
    display_num: u16,
}

impl Default for X11SidecarManager {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            display_num: 0,
        }
    }
}

impl X11SidecarManager {
    pub fn find_xserver_binary() -> Option<String> {
        let candidates = [
            r"C:\Program Files\VcXsrv\vcxsrv.exe",
            r"C:\Program Files (x86)\VcXsrv\vcxsrv.exe",
            r"C:\Program Files (x86)\Xming\Xming.exe",
        ];
        for c in candidates {
            if Path::new(c).exists() {
                return Some(c.to_string());
            }
        }
        // Check bundled sidecar next to executable
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let bundled = dir.join("sidecars").join("vcxsrv").join("vcxsrv.exe");
                if bundled.exists() {
                    return Some(bundled.to_string_lossy().to_string());
                }
            }
        }
        None
    }

    pub async fn status(&self) -> X11ServerStatus {
        let port = 6000 + self.display_num;
        let running = tokio::time::timeout(
            Duration::from_millis(250),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);

        let managed = self.child.lock().unwrap().is_some();
        X11ServerStatus {
            running,
            display: format!("127.0.0.1:{}.0", self.display_num),
            port,
            binary_path: Self::find_xserver_binary(),
            managed_by_app: managed,
        }
    }

    pub fn start(&self) -> Result<()> {
        let bin = Self::find_xserver_binary().ok_or_else(|| {
            anyhow!("VcXsrv / Xming not found. Install VcXsrv (winget install marha.VcXsrv) or place portable VcXsrv in ./sidecars/vcxsrv/.")
        })?;
        let mut guard = self.child.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        let child = Command::new(bin)
            .args([
                &format!(":{}", self.display_num),
                "-multiwindow",
                "-clipboard",
                "-wgl",
                "-ac",
            ])
            .spawn()
            .context("failed to launch X11 server sidecar")?;
        *guard = Some(child);
        Ok(())
    }

    pub fn stop(&self) {
        let mut guard = self.child.lock().unwrap();
        if let Some(mut c) = guard.take() {
            let _ = c.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ed25519_keypair() {
        let kp = generate_ssh_keypair("ed25519", "test@ferrumterm").unwrap();
        assert!(kp.public_key.starts_with("ssh-ed25519 "));
        assert!(kp.private_key_pem.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(kp.fingerprint.starts_with("SHA256:"));
    }

    #[tokio::test]
    async fn http_daemon_and_port_scanner_work_end_to_end() {
        let tmp = std::env::temp_dir().join("ferrumterm-http-test");
        let _ = std::fs::create_dir_all(&tmp);
        std::fs::write(tmp.join("hello.txt"), b"Hello FerrumTerm!").unwrap();

        let mut srv = BuiltinHttpServer::start("127.0.0.1", 0, tmp.clone())
            .await
            .unwrap();
        let port: u16 = srv.bind_addr.split(':').last().unwrap().parse().unwrap();

        // Port scanner should detect our live server as OPEN
        let scan = scan_tcp_ports("127.0.0.1", vec![port], 500).await;
        assert_eq!(scan.len(), 1);
        assert!(scan[0].open);

        // HTTP GET /hello.txt should return 200 OK
        let mut client = TcpStream::connect(&srv.bind_addr).await.unwrap();
        client
            .write_all(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK"));
        assert!(text.contains("Hello FerrumTerm!"));

        srv.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
