use anyhow::{anyhow, Context, Result};
use cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use des::Des;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

// ============================================================================
// 1. Telnet Client (RFC 854 + NAWS RFC 1073)
// ============================================================================

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

pub struct TelnetSessionHandle {
    stdin_tx: mpsc::Sender<Vec<u8>>,
    resize_tx: mpsc::Sender<(u16, u16)>,
    closed: Arc<AtomicBool>,
}

impl TelnetSessionHandle {
    pub async fn connect(
        host: &str,
        port: u16,
        cols: u16,
        rows: u16,
        output_tx: mpsc::Sender<Vec<u8>>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let addr = format!("{host}:{port}");
        let stream = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("Telnet connect timeout: {addr}"))?
            .with_context(|| format!("Telnet connect failed: {addr}"))?;

        let (mut reader, mut writer) = stream.into_split();
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(128);
        let (resize_tx, mut resize_rx) = mpsc::channel::<(u16, u16)>(16);
        let (ctl_tx, mut ctl_rx) = mpsc::channel::<Vec<u8>>(64);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_w = closed.clone();
        let closed_r = closed.clone();

        // Writer task
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(ctl) = ctl_rx.recv() => {
                        if writer.write_all(&ctl).await.is_err() { break; }
                    }
                    Some(data) = stdin_rx.recv() => {
                        // Escape 0xFF as IAC IAC
                        let mut escaped = Vec::with_capacity(data.len());
                        for b in data {
                            escaped.push(b);
                            if b == IAC { escaped.push(IAC); }
                        }
                        if writer.write_all(&escaped).await.is_err() { break; }
                    }
                    Some((c, r)) = resize_rx.recv() => {
                        let pkt = build_naws(c, r);
                        if writer.write_all(&pkt).await.is_err() { break; }
                    }
                    else => break,
                }
            }
            closed_w.store(true, Ordering::SeqCst);
        });

        // Reader + IAC negotiation task
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut cur_cols = cols;
            let mut cur_rows = rows;
            let mut err_msg = None;

            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut clean = Vec::with_capacity(n);
                        let mut i = 0;
                        while i < n {
                            if buf[i] == IAC && i + 1 < n {
                                let cmd = buf[i + 1];
                                match cmd {
                                    IAC => {
                                        clean.push(IAC);
                                        i += 2;
                                    }
                                    DO | DONT | WILL | WONT if i + 2 < n => {
                                        let opt = buf[i + 2];
                                        if let Some(reply) = handle_iac(cmd, opt, &mut cur_cols, &mut cur_rows) {
                                            let _ = ctl_tx.send(reply).await;
                                        }
                                        i += 3;
                                    }
                                    SB => {
                                        let start = i + 2;
                                        let mut end = start;
                                        while end + 1 < n && !(buf[end] == IAC && buf[end + 1] == SE) {
                                            end += 1;
                                        }
                                        if start < end && buf[start] == OPT_TTYPE {
                                            // Reply xterm-256color
                                            let mut resp = vec![IAC, SB, OPT_TTYPE, 0];
                                            resp.extend_from_slice(b"xterm-256color");
                                            resp.extend_from_slice(&[IAC, SE]);
                                            let _ = ctl_tx.send(resp).await;
                                        }
                                        i = (end + 2).min(n);
                                    }
                                    _ => i += 2,
                                }
                            } else {
                                clean.push(buf[i]);
                                i += 1;
                            }
                        }
                        if !clean.is_empty() && output_tx.send(clean).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        if !closed_r.load(Ordering::SeqCst) {
                            err_msg = Some(e.to_string());
                        }
                        break;
                    }
                }
            }
            on_close(err_msg);
        });

        Ok(Self {
            stdin_tx,
            resize_tx,
            closed,
        })
    }

    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.stdin_tx
            .send(data)
            .await
            .map_err(|_| anyhow!("Telnet session closed"))
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        let _ = self.resize_tx.send((cols, rows)).await;
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn handle_iac(cmd: u8, opt: u8, cols: &mut u16, rows: &mut u16) -> Option<Vec<u8>> {
    match (cmd, opt) {
        (DO, OPT_NAWS) => {
            let mut v = vec![IAC, WILL, OPT_NAWS];
            v.extend_from_slice(&build_naws(*cols, *rows));
            Some(v)
        }
        (DO, OPT_TTYPE) => Some(vec![IAC, WILL, OPT_TTYPE]),
        (DO, OPT_SGA) => Some(vec![IAC, WILL, OPT_SGA]),
        (DO, _) => Some(vec![IAC, WONT, opt]),
        (WILL, OPT_ECHO | OPT_SGA) => Some(vec![IAC, DO, opt]),
        (WILL, _) => Some(vec![IAC, DONT, opt]),
        _ => None,
    }
}

fn build_naws(cols: u16, rows: u16) -> Vec<u8> {
    let mut pkt = vec![IAC, SB, OPT_NAWS];
    for b in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        pkt.push(b);
        if b == IAC {
            pkt.push(IAC);
        }
    }
    pkt.extend_from_slice(&[IAC, SE]);
    pkt
}

// ============================================================================
// 2. Serial COM Port Driver (RS-232 / USB-TTL)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialPortEntry {
    pub name: String,
    pub description: String,
}

pub fn list_serial_ports() -> Vec<SerialPortEntry> {
    serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let desc = match p.port_type {
                serialport::SerialPortType::UsbPort(u) => {
                    format!(
                        "{} {}",
                        u.manufacturer.unwrap_or_default(),
                        u.product.unwrap_or_else(|| "USB Serial".to_string())
                    )
                    .trim()
                    .to_string()
                }
                serialport::SerialPortType::BluetoothPort => "Bluetooth Serial".to_string(),
                serialport::SerialPortType::PciPort => "PCI Serial".to_string(),
                serialport::SerialPortType::Unknown => "COM Port".to_string(),
            };
            SerialPortEntry {
                name: p.port_name,
                description: desc,
            }
        })
        .collect()
}

pub struct SerialSessionHandle {
    writer: Arc<Mutex<Box<dyn serialport::SerialPort>>>,
    stop: Arc<AtomicBool>,
}

impl SerialSessionHandle {
    pub fn open(
        port_name: &str,
        baud_rate: u32,
        data_bits: u8,
        stop_bits: u8,
        parity: &str,
        output_tx: mpsc::Sender<Vec<u8>>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let db = match data_bits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        };
        let sb = match stop_bits {
            2 => serialport::StopBits::Two,
            _ => serialport::StopBits::One,
        };
        let par = match parity.to_ascii_lowercase().as_str() {
            "odd" => serialport::Parity::Odd,
            "even" => serialport::Parity::Even,
            _ => serialport::Parity::None,
        };

        let port = serialport::new(port_name, baud_rate)
            .data_bits(db)
            .stop_bits(sb)
            .parity(par)
            .timeout(Duration::from_millis(50))
            .open()
            .with_context(|| format!("failed to open serial port {port_name} @ {baud_rate}"))?;

        let mut reader = port.try_clone()?;
        let writer = Arc::new(Mutex::new(port));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_r = stop.clone();

        std::thread::Builder::new()
            .name(format!("serial-{port_name}"))
            .spawn(move || {
                let mut buf = [0u8; 2048];
                let mut err_msg = None;
                while !stop_r.load(Ordering::SeqCst) {
                    match reader.read(&mut buf) {
                        Ok(0) => {}
                        Ok(n) => {
                            if output_tx.blocking_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
                        Err(e) => {
                            if !stop_r.load(Ordering::SeqCst) {
                                err_msg = Some(e.to_string());
                            }
                            break;
                        }
                    }
                }
                on_close(err_msg);
            })?;

        Ok(Self { writer, stop })
    }

    pub fn write(&self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

// ============================================================================
// 3. Pure Rust VNC (RFB 3.8) Client -> Streams RGBA Dirty Rects to Canvas
// ============================================================================

#[derive(Debug, Clone)]
pub struct GfxRectUpdate {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub desktop_w: u16,
    pub desktop_h: u16,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum VncInputCmd {
    Mouse { x: u16, y: u16, button_mask: u8 },
    Key { pressed: bool, keysym: u32 },
}

pub struct VncSessionHandle {
    input_tx: mpsc::Sender<VncInputCmd>,
    closed: Arc<AtomicBool>,
    pub desktop_width: u16,
    pub desktop_height: u16,
}

impl VncSessionHandle {
    pub async fn connect(
        host: &str,
        port: u16,
        password: Option<String>,
        frame_tx: mpsc::Sender<GfxRectUpdate>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let addr = format!("{host}:{port}");
        let mut stream = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("VNC connect timeout: {addr}"))?
            .with_context(|| format!("VNC connect failed: {addr}"))?;
        stream.set_nodelay(true)?;

        // 1. ProtocolVersion handshake
        let mut ver = [0u8; 12];
        stream.read_exact(&mut ver).await?;
        let ver_str = String::from_utf8_lossy(&ver);
        if !ver_str.starts_with("RFB ") {
            return Err(anyhow!("Invalid VNC server banner: {ver_str}"));
        }
        let is_38 = ver_str.as_ref() >= "RFB 003.008";
        stream
            .write_all(if is_38 { b"RFB 003.008\n" } else { b"RFB 003.003\n" })
            .await?;

        // 2. Security negotiation
        let sec_type: u8 = if is_38 {
            let count = stream.read_u8().await?;
            if count == 0 {
                let len = stream.read_u32().await? as usize;
                let mut reason = vec![0u8; len.min(1024)];
                stream.read_exact(&mut reason).await?;
                return Err(anyhow!("VNC rejected: {}", String::from_utf8_lossy(&reason)));
            }
            let mut types = vec![0u8; count as usize];
            stream.read_exact(&mut types).await?;
            let chosen = if types.contains(&1) && password.as_deref().unwrap_or("").is_empty() {
                1
            } else if types.contains(&2) {
                2
            } else if types.contains(&1) {
                1
            } else {
                return Err(anyhow!("Unsupported VNC security types: {:?}", types));
            };
            stream.write_u8(chosen).await?;
            chosen
        } else {
            stream.read_u32().await? as u8
        };

        if sec_type == 2 {
            let mut challenge = [0u8; 16];
            stream.read_exact(&mut challenge).await?;
            let resp = vnc_des_encrypt(password.as_deref().unwrap_or(""), &challenge);
            stream.write_all(&resp).await?;
        }

        if is_38 || sec_type == 2 {
            let result = stream.read_u32().await?;
            if result != 0 {
                return Err(anyhow!("VNC authentication failed (code {result})"));
            }
        }

        // 3. ClientInit (shared = 1)
        stream.write_u8(1).await?;

        // 4. ServerInit
        let width = stream.read_u16().await?;
        let height = stream.read_u16().await?;
        let mut pf = [0u8; 16];
        stream.read_exact(&mut pf).await?;
        let name_len = stream.read_u32().await? as usize;
        let mut name_buf = vec![0u8; name_len.min(4096)];
        stream.read_exact(&mut name_buf).await?;

        // 5. Request 32-bit RGBA pixel format from server (R=0, G=8, B=16 little-endian)
        let set_pf: [u8; 20] = [
            0, 0, 0, 0, // msg type 0 + padding
            32, 24, 0, 1, // bpp=32, depth=24, big_endian=0, true_color=1
            0, 255, 0, 255, 0, 255, // r/g/b max = 255
            0, 8, 16, // r_shift=0, g_shift=8, b_shift=16 -> direct RGBA!
            0, 0, 0,
        ];
        stream.write_all(&set_pf).await?;

        // SetEncodings: Raw (0) + CopyRect (1)
        let mut set_enc = vec![2, 0, 0, 2];
        set_enc.extend_from_slice(&0i32.to_be_bytes());
        set_enc.extend_from_slice(&1i32.to_be_bytes());
        stream.write_all(&set_enc).await?;

        // Request initial full framebuffer
        let init_req = fb_update_req(false, 0, 0, width, height);
        stream.write_all(&init_req).await?;

        let (mut reader, mut writer) = stream.into_split();
        let (input_tx, mut input_rx) = mpsc::channel::<VncInputCmd>(256);
        let (req_tx, mut req_rx) = mpsc::channel::<Vec<u8>>(32);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_w = closed.clone();
        let closed_r = closed.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(pkt) = req_rx.recv() => {
                        if writer.write_all(&pkt).await.is_err() { break; }
                    }
                    Some(cmd) = input_rx.recv() => {
                        let pkt = match cmd {
                            VncInputCmd::Mouse { x, y, button_mask } => {
                                let mut b = vec![5, button_mask];
                                b.extend_from_slice(&x.to_be_bytes());
                                b.extend_from_slice(&y.to_be_bytes());
                                b
                            }
                            VncInputCmd::Key { pressed, keysym } => {
                                let mut b = vec![4, if pressed { 1 } else { 0 }, 0, 0];
                                b.extend_from_slice(&keysym.to_be_bytes());
                                b
                            }
                        };
                        if writer.write_all(&pkt).await.is_err() { break; }
                    }
                    else => break,
                }
            }
            closed_w.store(true, Ordering::SeqCst);
        });

        tokio::spawn(async move {
            let mut full_fb = vec![0u8; (width as usize) * (height as usize) * 4];
            let mut err_msg = None;
            let mut last_req_sent = std::time::Instant::now();
            const VNC_MIN_FRAME_INTERVAL: Duration = Duration::from_millis(16);

            loop {
                let msg_type = match reader.read_u8().await {
                    Ok(t) => t,
                    Err(e) => {
                        if !closed_r.load(Ordering::SeqCst) {
                            err_msg = Some(e.to_string());
                        }
                        break;
                    }
                };

                match msg_type {
                    0 => {
                        // FramebufferUpdate
                        if reader.read_u8().await.is_err() {
                            break;
                        }
                        let num_rects = match reader.read_u16().await {
                            Ok(n) => n,
                            Err(_) => break,
                        };
                        for _ in 0..num_rects {
                            let rx = match reader.read_u16().await { Ok(v) => v, Err(_) => break };
                            let ry = match reader.read_u16().await { Ok(v) => v, Err(_) => break };
                            let rw = match reader.read_u16().await { Ok(v) => v, Err(_) => break };
                            let rh = match reader.read_u16().await { Ok(v) => v, Err(_) => break };
                            let enc = match reader.read_i32().await { Ok(v) => v, Err(_) => break };

                            match enc {
                                0 => {
                                    // Raw RGBA
                                    let len = (rw as usize) * (rh as usize) * 4;
                                    let mut data = vec![0u8; len];
                                    if reader.read_exact(&mut data).await.is_err() {
                                        break;
                                    }
                                    // Force opaque alpha = 255
                                    for px in data.chunks_exact_mut(4) {
                                        px[3] = 255;
                                    }
                                    if rw > 0 && rh > 0 {
                                        blit_rect(&mut full_fb, width, rx, ry, rw, rh, &data);
                                        let _ = frame_tx
                                            .send(GfxRectUpdate {
                                                x: rx,
                                                y: ry,
                                                width: rw,
                                                height: rh,
                                                desktop_w: width,
                                                desktop_h: height,
                                                rgba: data,
                                            })
                                            .await;
                                    }
                                }
                                1 => {
                                    // CopyRect
                                    let sx = match reader.read_u16().await { Ok(v) => v, Err(_) => break };
                                    let sy = match reader.read_u16().await { Ok(v) => v, Err(_) => break };
                                    if rw > 0 && rh > 0 {
                                        let copied = copy_rect(&mut full_fb, width, sx, sy, rx, ry, rw, rh);
                                        let _ = frame_tx
                                            .send(GfxRectUpdate {
                                                x: rx,
                                                y: ry,
                                                width: rw,
                                                height: rh,
                                                desktop_w: width,
                                                desktop_h: height,
                                                rgba: copied,
                                            })
                                            .await;
                                    }
                                }
                                _ => break,
                            }
                        }
                        // Cap incremental update requests to ~60 FPS so LAN/localhost VNC servers
                        // cannot spin the client OpenGL pipeline at hundreds of FPS.
                        let elapsed = last_req_sent.elapsed();
                        if elapsed < VNC_MIN_FRAME_INTERVAL {
                            tokio::time::sleep(VNC_MIN_FRAME_INTERVAL - elapsed).await;
                        }
                        last_req_sent = std::time::Instant::now();
                        let _ = req_tx.send(fb_update_req(true, 0, 0, width, height)).await;
                    }
                    1 => {
                        // SetColourMapEntries
                        let _ = reader.read_u8().await;
                        let _ = reader.read_u16().await;
                        if let Ok(count) = reader.read_u16().await {
                            let mut skip = vec![0u8; (count as usize) * 6];
                            let _ = reader.read_exact(&mut skip).await;
                        }
                    }
                    2 => {
                        // Bell
                    }
                    3 => {
                        // ServerCutText
                        let mut hdr = [0u8; 3];
                        let _ = reader.read_exact(&mut hdr).await;
                        if let Ok(len) = reader.read_u32().await {
                            let mut txt = vec![0u8; (len as usize).min(1_048_576)];
                            let _ = reader.read_exact(&mut txt).await;
                        }
                    }
                    _ => break,
                }
            }
            on_close(err_msg);
        });

        Ok(Self {
            input_tx,
            closed,
            desktop_width: width,
            desktop_height: height,
        })
    }

    pub async fn send_input(&self, cmd: VncInputCmd) {
        let _ = self.input_tx.send(cmd).await;
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn fb_update_req(incremental: bool, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
    let mut pkt = vec![3, if incremental { 1 } else { 0 }];
    pkt.extend_from_slice(&x.to_be_bytes());
    pkt.extend_from_slice(&y.to_be_bytes());
    pkt.extend_from_slice(&w.to_be_bytes());
    pkt.extend_from_slice(&h.to_be_bytes());
    pkt
}

fn blit_rect(fb: &mut [u8], fb_w: u16, x: u16, y: u16, w: u16, h: u16, src: &[u8]) {
    let stride = fb_w as usize * 4;
    let row_bytes = w as usize * 4;
    for row in 0..h as usize {
        let dst_off = ((y as usize) + row) * stride + (x as usize) * 4;
        let src_off = row * row_bytes;
        if dst_off + row_bytes <= fb.len() && src_off + row_bytes <= src.len() {
            fb[dst_off..dst_off + row_bytes].copy_from_slice(&src[src_off..src_off + row_bytes]);
        }
    }
}

fn copy_rect(
    fb: &mut [u8],
    fb_w: u16,
    sx: u16,
    sy: u16,
    dx: u16,
    dy: u16,
    w: u16,
    h: u16,
) -> Vec<u8> {
    let stride = fb_w as usize * 4;
    let row_bytes = w as usize * 4;
    let mut temp = vec![0u8; row_bytes * h as usize];
    for row in 0..h as usize {
        let src_off = ((sy as usize) + row) * stride + (sx as usize) * 4;
        let dst_off = row * row_bytes;
        if src_off + row_bytes <= fb.len() {
            temp[dst_off..dst_off + row_bytes].copy_from_slice(&fb[src_off..src_off + row_bytes]);
        }
    }
    blit_rect(fb, fb_w, dx, dy, w, h, &temp);
    temp
}

/// RFB VNC Authentication reverses bits of each byte in the 8-byte DES key.
fn vnc_des_encrypt(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = [0u8; 8];
    for (i, b) in password.as_bytes().iter().take(8).enumerate() {
        key[i] = b.reverse_bits();
    }
    let cipher = Des::new(GenericArray::from_slice(&key));
    let mut out = *challenge;
    let mut b1 = GenericArray::clone_from_slice(&out[0..8]);
    let mut b2 = GenericArray::clone_from_slice(&out[8..16]);
    cipher.encrypt_block(&mut b1);
    cipher.encrypt_block(&mut b2);
    out[0..8].copy_from_slice(&b1);
    out[8..16].copy_from_slice(&b2);
    out
}
