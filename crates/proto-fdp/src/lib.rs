//! Pure-Rust FerrumDesk (FDP v1) remote desktop client crate for FerrumTerm.
//!
//! Supports both:
//! - **SSH `--stdio` tunnel** (zero extra firewall ports, inherits FerrumTerm's SSH auth,
//!   JumpHosts, SOCKS5/SOCKS4/HTTP proxies, optional auto-upload of local `ferrumd` binary,
//!   and clean stdout/stderr separation).
//! - **Direct TCP (`--listen`, default port 14900)** with optional **BLAKE3 challenge-response**
//!   authentication and SOCKS5/SOCKS4/HTTP proxy dialing.

use anyhow::{anyhow, bail, Context, Result};
use core_types::ProxyType;
pub use fdp_protocol::keysym::{char_to_keysym, evdev_to_keysym, from_windows_vk, keysym_to_evdev};
pub use fdp_protocol::{
    Capabilities, CodecId, CursorUpdate, DisplayInfo, DisplayTopology, ErrorNotice, FrameUpdate,
    KeyEvent, Modifiers, MouseButton, QualityHint, ServerHello, ServerStats, DEFAULT_TILE_SIZE,
    FDP_VERSION_MAJOR, FDP_VERSION_MINOR,
};
use fdp_protocol::auth::compute_auth_mac;
use fdp_protocol::codec::{decode_tile_bgra, H264Decoder};
use fdp_protocol::wire::{read_message, write_message};
use fdp_protocol::{
    AuthResponse, ClientHello, ClipboardUpdate, FdpMessage, FrameAck, PointerButton, PointerMove,
    PointerScroll, ResizeRequest, SelectDisplay, TextInput,
};
use proto_ssh::{connect_tcp_maybe_via_proxy, open_ssh_exec_stdio, SshConnectTarget};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};

/// Maximum supported FDP target frame rate (covers 144 / 160 / 165 Hz high-refresh displays).
pub const FDP_MAX_FPS: u16 = 165;

/// Decoded RGBA8888 dirty tile rectangle ready for direct blit into FerrumTerm's `GraphicalFramebuffer`.
#[derive(Debug, Clone)]
pub struct FdpTileRect {
    pub display_id: u32,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub desktop_w: u16,
    pub desktop_h: u16,
    pub rgba: Vec<u8>,
}

/// Buffers for decoded whole frames, recycled between the reader task and the UI thread.
///
/// A frame is decoded straight into one of these and handed to the UI thread, which gives it
/// back by dropping the [`FdpFrame`]. On the Windows host, faulting in a fresh 4K buffer costs
/// more (6.3 ms) than copying 31 MiB into a resident one (2.0 ms), so recycling beats both.
#[derive(Debug, Default)]
pub struct FdpFramePool {
    spare: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl FdpFramePool {
    /// One buffer being decoded, one retained as previous frame for dirty-rect diffing, one in
    /// flight to the UI, one pending GPU upload, and one spare so steady-state never reallocates.
    const MAX_SPARE: usize = 5;

    /// Wrap `pixels` as a shared frame of this pool, so that its buffer is recycled once the last
    /// clone is dropped.
    pub fn frame(self: &Arc<Self>, pixels: Vec<u8>) -> FdpFrame {
        FdpFrame(Arc::new(FdpFrameInner {
            pixels,
            pool: Arc::clone(self),
        }))
    }

    fn take_mut(self: &Arc<Self>) -> FdpFrameMut {
        let pixels = self
            .spare
            .lock()
            .ok()
            .and_then(|mut spare| spare.pop())
            .unwrap_or_default();
        FdpFrameMut {
            pixels,
            pool: Arc::clone(self),
        }
    }
}

#[derive(Debug)]
struct FdpFrameInner {
    pixels: Vec<u8>,
    pool: Arc<FdpFramePool>,
}

impl Drop for FdpFrameInner {
    fn drop(&mut self) {
        // A poisoned lock means another thread panicked while recycling. Leaking this one
        // buffer is better than spreading that panic into whatever drops the frame.
        if let Ok(mut spare) = self.pool.spare.lock() {
            if spare.len() < FdpFramePool::MAX_SPARE {
                spare.push(std::mem::take(&mut self.pixels));
            }
        }
    }
}

/// Exclusive writable frame buffer used on the decoder thread before freezing into [`FdpFrame`].
struct FdpFrameMut {
    pixels: Vec<u8>,
    pool: Arc<FdpFramePool>,
}

impl FdpFrameMut {
    fn into_shared(mut self) -> FdpFrame {
        let pixels = std::mem::take(&mut self.pixels);
        let pool = Arc::clone(&self.pool);
        FdpFrame(Arc::new(FdpFrameInner { pixels, pool }))
    }
}

impl Drop for FdpFrameMut {
    fn drop(&mut self) {
        if !self.pixels.is_empty() {
            if let Ok(mut spare) = self.pool.spare.lock() {
                if spare.len() < FdpFramePool::MAX_SPARE {
                    spare.push(std::mem::take(&mut self.pixels));
                }
            }
        }
    }
}

/// One decoded RGBA frame borrowed from its session's [`FdpFramePool`]; cheaply cloneable so the
/// reader can keep a reference for dirty-rect diffing without copying 33 MiB per 4K frame.
/// Dropping the last clone returns the buffer to the pool.
#[derive(Debug, Clone)]
pub struct FdpFrame(Arc<FdpFrameInner>);

impl FdpFrame {
    /// Tightly packed RGBA8888 pixels for this frame.
    #[inline]
    pub fn pixels(&self) -> &[u8] {
        &self.0.pixels
    }
}

/// Rectangular pixel region that changed between two consecutive decoded video frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoDirtyRect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl VideoDirtyRect {
    #[inline]
    pub fn full(width: u16, height: u16) -> Self {
        Self {
            x: 0,
            y: 0,
            width,
            height,
        }
    }

    #[inline]
    pub fn union(self, other: Self) -> Self {
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self
            .x
            .saturating_add(self.width)
            .max(other.x.saturating_add(other.width));
        let y1 = self
            .y
            .saturating_add(self.height)
            .max(other.y.saturating_add(other.height));
        Self {
            x: x0,
            y: y0,
            width: x1.saturating_sub(x0),
            height: y1.saturating_sub(y0),
        }
    }

    #[inline]
    pub fn area(self) -> usize {
        usize::from(self.width) * usize::from(self.height)
    }
}

/// Compute the tight bounding rectangle of pixels that changed between `prev` and `curr`
/// (`width`×`height` RGBA8888).
///
/// Returns `None` when the two frames are byte-identical so the caller can drop redundant static
/// video frames without waking the UI thread or touching the GPU.
pub fn compute_rgba_dirty_rect(
    prev: &[u8],
    curr: &[u8],
    width: u16,
    height: u16,
) -> Option<VideoDirtyRect> {
    let w = usize::from(width);
    let h = usize::from(height);
    if w == 0 || h == 0 {
        return None;
    }
    let stride = w * 4;
    let expected = stride * h;
    if prev.len() != expected || curr.len() != expected {
        return Some(VideoDirtyRect::full(width, height));
    }

    // Fast top-down scan using slice inequality (LLVM lowers `&[u8] == &[u8]` to SIMD memcmp).
    let mut y0 = 0usize;
    while y0 < h {
        let off = y0 * stride;
        if prev[off..off + stride] != curr[off..off + stride] {
            break;
        }
        y0 += 1;
    }
    if y0 == h {
        return None;
    }

    // Bottom-up scan to tighten the bottom edge.
    let mut y1 = h - 1;
    while y1 > y0 {
        let off = y1 * stride;
        if prev[off..off + stride] != curr[off..off + stride] {
            break;
        }
        y1 -= 1;
    }

    // Tighten left/right bounds across only the rows that changed, scanning in 64-byte (16 px)
    // blocks first so unchanged horizontal margins stay at full memory bandwidth.
    const BLOCK_BYTES: usize = 64;
    let mut min_x = w;
    let mut max_x_excl = 0usize;

    for y in y0..=y1 {
        let off = y * stride;
        let pr = &prev[off..off + stride];
        let cr = &curr[off..off + stride];
        if pr == cr {
            continue;
        }

        if min_x > 0 {
            let limit_bytes = min_x * 4;
            let mut b = 0usize;
            while b + BLOCK_BYTES <= limit_bytes
                && pr[b..b + BLOCK_BYTES] == cr[b..b + BLOCK_BYTES]
            {
                b += BLOCK_BYTES;
            }
            while b + 4 <= limit_bytes && pr[b..b + 4] == cr[b..b + 4] {
                b += 4;
            }
            min_x = min_x.min(b / 4);
        }

        if max_x_excl < w {
            let floor_bytes = max_x_excl * 4;
            let mut b = stride;
            while b >= floor_bytes + BLOCK_BYTES
                && pr[b - BLOCK_BYTES..b] == cr[b - BLOCK_BYTES..b]
            {
                b -= BLOCK_BYTES;
            }
            while b >= floor_bytes + 4 && pr[b - 4..b] == cr[b - 4..b] {
                b -= 4;
            }
            max_x_excl = max_x_excl.max(b / 4);
        }

        if min_x == 0 && max_x_excl == w {
            break;
        }
    }

    if min_x >= max_x_excl {
        return None;
    }

    Some(VideoDirtyRect {
        x: min_x as u16,
        y: y0 as u16,
        width: (max_x_excl - min_x) as u16,
        height: (y1 - y0 + 1) as u16,
    })
}

/// Merge two optional dirty rects (where `None` means a full-frame upload is required).
#[inline]
pub fn merge_video_dirty_rects(
    a: Option<VideoDirtyRect>,
    b: Option<VideoDirtyRect>,
) -> Option<VideoDirtyRect> {
    match (a, b) {
        (Some(ra), Some(rb)) => Some(ra.union(rb)),
        _ => None,
    }
}

/// Keep only the newest video frame of `batch`, dropping the older ones while unioning their
/// dirty rectangles into the surviving frame so partial GPU uploads never leave stale pixels.
///
/// The UI can show a single frame per pass, so when frames have queued up behind one another
/// (slow repaint, hidden window, a stream faster than the display) forwarding all of them adds
/// latency without adding anything to look at. Dropped frames return their buffers to the pool.
/// Every other event is passed through unchanged, in order.
pub fn newest_video_only(mut batch: Vec<FdpClientEvent>) -> impl Iterator<Item = FdpClientEvent> {
    let newest = batch
        .iter()
        .rposition(|ev| matches!(ev, FdpClientEvent::VideoFrame { .. }));
    if let Some(newest_idx) = newest {
        let (target_w, target_h, mut merged_dirty) = match &batch[newest_idx] {
            FdpClientEvent::VideoFrame {
                width,
                height,
                dirty_rect,
                ..
            } => (*width, *height, *dirty_rect),
            _ => unreachable!(),
        };
        for ev in &batch[..newest_idx] {
            if let FdpClientEvent::VideoFrame {
                width,
                height,
                dirty_rect,
                ..
            } = ev
            {
                if (*width, *height) != (target_w, target_h) {
                    merged_dirty = None;
                } else {
                    merged_dirty = merge_video_dirty_rects(merged_dirty, *dirty_rect);
                }
            }
        }
        if let FdpClientEvent::VideoFrame { dirty_rect, .. } = &mut batch[newest_idx] {
            *dirty_rect = merged_dirty;
        }
    }
    let keep_idx = newest.unwrap_or(usize::MAX);
    batch
        .into_iter()
        .enumerate()
        .filter_map(move |(index, ev)| match ev {
            FdpClientEvent::VideoFrame { .. } if index != keep_idx => None,
            ev => Some(ev),
        })
}

/// High-level events emitted by an active `FdpSessionHandle` to the UI thread.
#[derive(Debug)]
pub enum FdpClientEvent {
    Connected(ServerHello),
    TileBatch {
        display_id: u32,
        desktop_w: u16,
        desktop_h: u16,
        tiles: Vec<FdpTileRect>,
    },
    /// Decoded H.264 whole frame, ready for the GPU. `frame` belongs to the session's frame
    /// pool and goes back to it as soon as the last reference is dropped.
    /// `dirty_rect` is `Some(r)` when only region `r` changed relative to the previous emitted
    /// video frame, or `None` when a full-frame GPU upload is required.
    VideoFrame {
        display_id: u32,
        width: u16,
        height: u16,
        frame: FdpFrame,
        dirty_rect: Option<VideoDirtyRect>,
    },
    Cursor(CursorUpdate),
    Topology(DisplayTopology),
    ClipboardText(String),
    Stats(ServerStats),
    Notice {
        fatal: bool,
        message: String,
    },
}

/// Outgoing interactive input & control commands sent from the UI to `ferrumd`.
#[derive(Debug, Clone)]
pub enum FdpInputCmd {
    PointerMove {
        display_id: u32,
        x: i16,
        y: i16,
        display_width: u16,
        display_height: u16,
    },
    PointerButton {
        button: MouseButton,
        pressed: bool,
    },
    PointerScroll {
        dx: i16,
        dy: i16,
        smooth: bool,
    },
    Key {
        keysym: u32,
        evdev_keycode: u32,
        pressed: bool,
        modifiers: Modifiers,
    },
    TextInput(String),
    Resize {
        display_id: u32,
        width: u16,
        height: u16,
        scale_millifactor: u32,
    },
    SelectDisplay(Option<u32>),
    QualityHint(QualityHint),
    ClipboardText(String),
    Close,
}

/// Transport configuration for connecting to `ferrumd`.
#[derive(Clone)]
pub enum FdpTransport {
    /// Launch `ferrumd --stdio` over an authenticated SSH `exec` channel (recommended).
    SshStdio {
        target: SshConnectTarget,
        jump_chain: Vec<SshConnectTarget>,
        backend: String,
        geometry: (u16, u16),
        remote_bin: Option<String>,
        local_bin_upload: Option<String>,
        fps: u16,
        quality: u8,
        prefer_zstd: bool,
    },
    /// Connect directly to a `ferrumd --listen` TCP endpoint (supports proxy & BLAKE3 auth token).
    Tcp {
        host: String,
        port: u16,
        auth_token: Option<String>,
        proxy_type: ProxyType,
        proxy_host: Option<String>,
        proxy_port: u16,
        proxy_username: Option<String>,
        proxy_password: Option<String>,
    },
}

#[derive(Clone)]
pub struct FdpConnectConfig {
    pub client_name: String,
    pub transport: FdpTransport,
    pub preferred_fps: u16,
    pub preferred_quality: u8,
    pub initial_width: u16,
    pub initial_height: u16,
}

/// Builds a POSIX-safe shell command for launching `ferrumd --stdio` over SSH `exec`.
pub fn build_ferrumd_exec_command(
    remote_bin: Option<&str>,
    auto_uploaded_tmp: bool,
    backend: &str,
    geometry: (u16, u16),
    fps: u16,
    quality: u8,
    prefer_zstd: bool,
) -> String {
    let mut flags = String::from("--stdio");
    let clean_backend = match backend.trim().to_ascii_lowercase().as_str() {
        "virtual" => "virtual",
        "x11" => "x11",
        "wayland-wlr" | "wayland_wlr" => "wayland-wlr",
        "wayland-portal" | "wayland_portal" => "wayland-portal",
        "drm-kms" | "drm_kms" => "drm-kms",
        _ => "auto",
    };
    if clean_backend == "virtual" {
        flags.push_str(" --virtual-session");
    } else if clean_backend != "auto" {
        flags.push_str(&format!(" --backend {clean_backend}"));
    }
    let gw = geometry.0.clamp(640, 4096);
    let gh = geometry.1.clamp(480, 2160);
    flags.push_str(&format!(
        " --geometry {gw}x{gh} --fps {} --quality {}",
        fps.clamp(5, FDP_MAX_FPS),
        quality.clamp(10, 100)
    ));
    if prefer_zstd {
        flags.push_str(" --prefer-zstd");
    }
    if auto_uploaded_tmp {
        flags.push_str(" --self-cleanup");
    }

    if let Some(bin) = remote_bin.map(str::trim).filter(|s| !s.is_empty()) {
        let esc = bin.replace('\'', "'\"'\"'");
        return format!("exec '{esc}' {flags}");
    }

    // Auto-discover installed `ferrumd` across $PATH, /tmp/ferrumd, ~/.local/bin/ferrumd, /usr/local/bin/ferrumd
    format!(
        "B=$(command -v ferrumd 2>/dev/null || \
         ([ -x /tmp/ferrumd ] && echo /tmp/ferrumd) || \
         ([ -x \"$HOME/.local/bin/ferrumd\" ] && echo \"$HOME/.local/bin/ferrumd\") || \
         ([ -x /usr/local/bin/ferrumd ] && echo /usr/local/bin/ferrumd\") || true); \
         if [ -z \"$B\" ]; then \
           echo '未在远端 Linux 找到 ferrumd 可执行文件（已检查 PATH、/tmp/ferrumd、~/.local/bin/ferrumd、/usr/local/bin/ferrumd），请先安装或在会话设置中指定本地 ferrumd 自动上传' >&2; \
           exit 127; \
         fi; \
         exec \"$B\" {flags}"
    )
}

pub struct FdpSessionHandle {
    cmd_tx: mpsc::Sender<FdpInputCmd>,
    pub server_hello: ServerHello,
    stderr_tail: Option<Arc<Mutex<String>>>,
}

impl FdpSessionHandle {
    pub async fn connect(
        cfg: FdpConnectConfig,
        event_tx: mpsc::Sender<FdpClientEvent>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        match cfg.transport.clone() {
            FdpTransport::SshStdio {
                target,
                jump_chain,
                backend,
                geometry,
                remote_bin,
                local_bin_upload,
                fps,
                quality,
                prefer_zstd,
            } => {
                let local_clean = local_bin_upload
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let auto_upload = local_clean.is_some();
                let effective_remote_bin = if auto_upload {
                    Some(
                        remote_bin
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("/tmp/ferrumd")
                            .to_string(),
                    )
                } else {
                    remote_bin
                };
                let upload_pair = local_clean.map(|l| {
                    let r = effective_remote_bin
                        .clone()
                        .unwrap_or_else(|| "/tmp/ferrumd".to_string());
                    (l, r)
                });
                let exec_cmd = build_ferrumd_exec_command(
                    effective_remote_bin.as_deref(),
                    auto_upload && effective_remote_bin.as_deref() == Some("/tmp/ferrumd"),
                    &backend,
                    geometry,
                    fps,
                    quality,
                    prefer_zstd,
                );
                let (stream, stderr_tail) =
                    open_ssh_exec_stdio(target, jump_chain, exec_cmd, upload_pair).await?;
                Self::connect_stream(stream, cfg, None, Some(stderr_tail), event_tx, on_close).await
            }
            FdpTransport::Tcp {
                host,
                port,
                auth_token,
                proxy_type,
                proxy_host,
                proxy_port,
                proxy_username,
                proxy_password,
            } => {
                let tcp = connect_tcp_maybe_via_proxy(
                    &host,
                    port,
                    proxy_type,
                    proxy_host.as_deref(),
                    proxy_port,
                    proxy_username.as_deref(),
                    proxy_password.as_deref(),
                )
                .await
                .with_context(|| format!("无法连接 FerrumDesk 服务端 {host}:{port}"))?;
                let _ = tcp.set_nodelay(true);
                Self::connect_stream(tcp, cfg, auth_token, None, event_tx, on_close).await
            }
        }
    }

    pub async fn connect_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        cfg: FdpConnectConfig,
        auth_token: Option<String>,
        stderr_tail: Option<Arc<Mutex<String>>>,
        event_tx: mpsc::Sender<FdpClientEvent>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let (mut reader, mut writer) = tokio::io::split(stream);

        let hello = ClientHello {
            protocol_major: FDP_VERSION_MAJOR,
            protocol_minor: FDP_VERSION_MINOR,
            client_name: cfg.client_name,
            supported_codecs: CodecId::default_pure_rust(),
            capabilities: Capabilities::all_standard(),
            preferred_fps: cfg.preferred_fps.clamp(5, FDP_MAX_FPS),
            preferred_quality: cfg.preferred_quality.clamp(10, 100),
            tile_size: DEFAULT_TILE_SIZE,
            initial_width: cfg.initial_width,
            initial_height: cfg.initial_height,
        };

        if let Err(e) = write_message(&mut writer, &FdpMessage::ClientHello(hello)).await {
            return Err(append_stderr(
                anyhow!("发送 FDP ClientHello 失败: {e}"),
                stderr_tail.as_ref(),
            )
            .await);
        }

        let server_hello = match read_message(&mut reader).await {
            Ok(FdpMessage::ServerHello(sh)) => sh,
            Ok(FdpMessage::ErrorNotice(err)) => {
                bail!("FerrumDesk 服务端拒绝握手 ({}): {}", err.code, err.message);
            }
            Ok(other) => {
                bail!("期望 ServerHello，但收到 {:?}", other.msg_type());
            }
            Err(e) => {
                return Err(append_stderr(
                    anyhow!("读取 FDP ServerHello 失败: {e}"),
                    stderr_tail.as_ref(),
                )
                .await);
            }
        };

        if server_hello.auth_required {
            let token = auth_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("FerrumDesk 服务端已启用 --auth-token，请在会话密码/Token 栏填写认证口令"))?;
            let challenge = match read_message(&mut reader).await? {
                FdpMessage::AuthChallenge(c) => c,
                other => bail!("期望 AuthChallenge，但收到 {:?}", other.msg_type()),
            };
            let mac = compute_auth_mac(token, &challenge.nonce);
            write_message(&mut writer, &FdpMessage::AuthResponse(AuthResponse { mac })).await?;
            match read_message(&mut reader).await? {
                FdpMessage::AuthResult(res) if res.accepted => {}
                FdpMessage::AuthResult(res) => {
                    bail!("FerrumDesk BLAKE3 Token 认证失败: {}", res.reason);
                }
                other => bail!("期望 AuthResult，但收到 {:?}", other.msg_type()),
            }
        }

        let _ = event_tx.send(FdpClientEvent::Connected(server_hello.clone())).await;

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<FdpInputCmd>(256);
        let (wire_tx, mut wire_rx) = mpsc::channel::<FdpMessage>(256);
        let (user_close_tx, user_close_rx) = oneshot::channel::<()>();
        let server_hello_ret = server_hello.clone();
        let stderr_tail_handle = stderr_tail.clone();

        // 1. Dedicated writer task: serializes every outbound FDP frame completely without
        //    ever cancelling an in-flight write_all/flush.
        let writer_task = tokio::spawn(async move {
            while let Some(msg) = wire_rx.recv().await {
                let is_disconnect = matches!(msg, FdpMessage::Disconnect { .. });
                if write_message(&mut writer, &msg).await.is_err() {
                    break;
                }
                if is_disconnect {
                    let _ = writer.shutdown().await;
                    break;
                }
            }
        });

        // 2. Dedicated command-to-wire pump: translates UI input commands into FdpMessages.
        let cmd_wire_tx = wire_tx.clone();
        let cmd_task = tokio::spawn(async move {
            let mut clipboard_seq: u64 = 0;
            loop {
                let Some(cmd) = cmd_rx.recv().await else {
                    let _ = cmd_wire_tx
                        .send(FdpMessage::Disconnect {
                            reason: "client closed".into(),
                        })
                        .await;
                    let _ = user_close_tx.send(());
                    break;
                };
                let wire_msg = match cmd {
                    FdpInputCmd::Close => {
                        let _ = cmd_wire_tx
                            .send(FdpMessage::Disconnect {
                                reason: "user disconnect".into(),
                            })
                            .await;
                        let _ = user_close_tx.send(());
                        break;
                    }
                    FdpInputCmd::PointerMove {
                        display_id,
                        x,
                        y,
                        display_width,
                        display_height,
                    } => {
                        let norm_x = if display_width > 1 {
                            ((u32::from(x.max(0) as u16) * 65535) / u32::from(display_width - 1))
                                .min(65535) as u16
                        } else {
                            0
                        };
                        let norm_y = if display_height > 1 {
                            ((u32::from(y.max(0) as u16) * 65535) / u32::from(display_height - 1))
                                .min(65535) as u16
                        } else {
                            0
                        };
                        FdpMessage::PointerMove(PointerMove {
                            display_id,
                            x,
                            y,
                            normalized_x: norm_x,
                            normalized_y: norm_y,
                        })
                    }
                    FdpInputCmd::PointerButton { button, pressed } => {
                        FdpMessage::PointerButton(PointerButton { button, pressed })
                    }
                    FdpInputCmd::PointerScroll { dx, dy, smooth } => {
                        FdpMessage::PointerScroll(PointerScroll { dx, dy, smooth })
                    }
                    FdpInputCmd::Key {
                        keysym,
                        evdev_keycode,
                        pressed,
                        modifiers,
                    } => FdpMessage::KeyEvent(KeyEvent {
                        keysym,
                        evdev_keycode,
                        pressed,
                        modifiers,
                    }),
                    FdpInputCmd::TextInput(text) => {
                        if text.is_empty() {
                            continue;
                        }
                        FdpMessage::TextInput(TextInput { text })
                    }
                    FdpInputCmd::Resize {
                        display_id,
                        width,
                        height,
                        scale_millifactor,
                    } => FdpMessage::ResizeRequest(ResizeRequest {
                        display_id,
                        width,
                        height,
                        scale_millifactor,
                    }),
                    FdpInputCmd::SelectDisplay(display_id) => {
                        FdpMessage::SelectDisplay(SelectDisplay { display_id })
                    }
                    FdpInputCmd::QualityHint(hint) => FdpMessage::QualityHint(hint),
                    FdpInputCmd::ClipboardText(text) => {
                        clipboard_seq += 1;
                        FdpMessage::ClipboardUpdate(ClipboardUpdate {
                            mime_type: "text/plain;charset=utf-8".into(),
                            sequence: clipboard_seq,
                            data: text.into_bytes(),
                        })
                    }
                };
                if cmd_wire_tx.send(wire_msg).await.is_err() {
                    break;
                }
            }
        });

        // 3. Dedicated sequential reader task: `read_message(&mut reader)` uses `read_exact`
        //    which is NOT cancel-safe, so it MUST run in its own uninterrupted loop rather than
        //    inside a `tokio::select!` alongside `cmd_rx.recv()`!
        let reader_wire_tx = wire_tx;
        let reader_task = tokio::spawn(async move {
            let mut close_err: Option<String> = None;
            let mut h264_decoder = H264Decoder::new();
            let frame_pool = Arc::new(FdpFramePool::default());
            let mut prev_video: Option<(u16, u16, FdpFrame)> = None;

            loop {
                match read_message(&mut reader).await {
                    Ok(FdpMessage::FrameUpdate(update)) => {
                        prev_video = None;
                        let t0 = Instant::now();
                        // Decode tiles in parallel: at 4K a full-frame update carries ~1400 JPEG
                        // tiles, and serial decoding cost ~70 ms/frame — the dominant reason for
                        // a 6 FPS ceiling regardless of server-side encode speed. Each tile is
                        // independent, so this maps directly onto rayon workers.
                        use rayon::prelude::*;
                        let decoded: Vec<(u16, u16, u16, u16, Vec<u8>)> = update
                            .tiles
                            .par_iter()
                            .filter_map(|tile| {
                                match decode_tile_bgra(tile) {
                                    Ok(mut px) => {
                                        // BGRA8888 -> straight RGBA8888 in the same pass.
                                        for chunk in px.chunks_exact_mut(4) {
                                            chunk.swap(0, 2);
                                            chunk[3] = 255;
                                        }
                                        Some((tile.x, tile.y, tile.width, tile.height, px))
                                    }
                                    Err(_) => None,
                                }
                            })
                            .collect();
                        let mut tiles = Vec::with_capacity(decoded.len());
                        for (x, y, width, height, rgba) in decoded {
                            tiles.push(FdpTileRect {
                                display_id: update.display_id,
                                x,
                                y,
                                width,
                                height,
                                desktop_w: update.width,
                                desktop_h: update.height,
                                rgba,
                            });
                        }
                        let decode_us = t0.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
                        let _ = reader_wire_tx
                            .send(FdpMessage::FrameAck(FrameAck {
                                frame_id: update.frame_id,
                                decode_time_us: decode_us,
                            }))
                            .await;
                        if !tiles.is_empty() || update.full_frame {
                            if event_tx
                                .send(FdpClientEvent::TileBatch {
                                    display_id: update.display_id,
                                    desktop_w: update.width,
                                    desktop_h: update.height,
                                    tiles,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    Ok(FdpMessage::VideoFrame(vf)) => {
                        let t0 = Instant::now();
                        // Decode into a pooled buffer that travels to the UI thread as is.
                        let mut frame = frame_pool.take_mut();
                        match h264_decoder.decode_into(&vf.data, &mut frame.pixels) {
                            Ok(Some((w, h))) => {
                                let decode_us =
                                    t0.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
                                let _ = reader_wire_tx
                                    .send(FdpMessage::FrameAck(FrameAck {
                                        frame_id: vf.frame_id,
                                        decode_time_us: decode_us,
                                    }))
                                    .await;

                                // Compare against the last emitted frame: ferrumd's H.264 loop
                                // streams continuously even when the desktop is static, so
                                // skipping byte-identical frames keeps GPU usage at 0% on idle
                                // and computing the tight dirty rect cuts cursor/typing GPU
                                // uploads from 33 MiB down to a few kilobytes.
                                let dirty_rect = match &prev_video {
                                    Some((pw, ph, prev)) if *pw == w && *ph == h => {
                                        match compute_rgba_dirty_rect(
                                            prev.pixels(),
                                            &frame.pixels,
                                            w,
                                            h,
                                        ) {
                                            Some(rect) => Some(rect),
                                            None => {
                                                // Static screen: return buffer to pool without
                                                // waking the UI thread or touching OpenGL.
                                                continue;
                                            }
                                        }
                                    }
                                    _ => None,
                                };
                                let shared = frame.into_shared();
                                prev_video = Some((w, h, shared.clone()));
                                if event_tx
                                    .send(FdpClientEvent::VideoFrame {
                                        display_id: vf.display_id,
                                        width: w,
                                        height: h,
                                        frame: shared,
                                        dirty_rect,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(None) => {
                                // SPS/PPS-only packet, no picture yet
                                let _ = reader_wire_tx
                                    .send(FdpMessage::FrameAck(FrameAck {
                                        frame_id: vf.frame_id,
                                        decode_time_us: 0,
                                    }))
                                    .await;
                            }
                            Err(e) => {
                                let _ = event_tx
                                    .send(FdpClientEvent::Notice {
                                        fatal: false,
                                        message: format!("H.264 解码失败: {e}"),
                                    })
                                    .await;
                            }
                        }
                    }
                    Ok(FdpMessage::CursorUpdate(cur)) => {
                        let _ = event_tx.send(FdpClientEvent::Cursor(cur)).await;
                    }
                    Ok(FdpMessage::DisplayTopology(topo)) => {
                        let _ = event_tx.send(FdpClientEvent::Topology(topo)).await;
                    }
                    Ok(FdpMessage::ClipboardUpdate(cb)) => {
                        if cb.mime_type.starts_with("text/") {
                            if let Ok(text) = String::from_utf8(cb.data) {
                                let _ = event_tx.send(FdpClientEvent::ClipboardText(text)).await;
                            }
                        }
                    }
                    Ok(FdpMessage::ServerStats(stats)) => {
                        let _ = event_tx.send(FdpClientEvent::Stats(stats)).await;
                    }
                    Ok(FdpMessage::Ping(p)) => {
                        let _ = reader_wire_tx.send(FdpMessage::Pong(p)).await;
                    }
                    Ok(FdpMessage::ErrorNotice(err)) => {
                        let fatal = err.fatal;
                        let msg = format!("FerrumDesk ({}): {}", err.code, err.message);
                        let _ = event_tx
                            .send(FdpClientEvent::Notice {
                                fatal,
                                message: msg.clone(),
                            })
                            .await;
                        if fatal {
                            close_err = Some(msg);
                            break;
                        }
                    }
                    Ok(FdpMessage::Disconnect { reason }) => {
                        if !reason.is_empty() {
                            close_err = Some(format!("远端已断开: {reason}"));
                        }
                        break;
                    }
                    Ok(_) => {}
                    Err(fdp_protocol::ProtocolError::ConnectionClosed) => {
                        if let Some(ref st) = stderr_tail {
                            let diag = st.lock().await.trim().to_string();
                            if !diag.is_empty() {
                                close_err = Some(format!("连接关闭: {diag}"));
                            }
                        }
                        break;
                    }
                    Err(e) => {
                        close_err = Some(
                            append_stderr(anyhow!("FDP 协议流异常: {e}"), stderr_tail.as_ref())
                                .await
                                .to_string(),
                        );
                        break;
                    }
                }
            }

            close_err
        });

        // 4. Session lifecycle supervisor: waits for the reader to finish (or for an explicit
        //    user Close after the Disconnect frame flushes) and invokes `on_close` exactly once.
        tokio::spawn(async move {
            let reader_abort = reader_task.abort_handle();
            let close_err = tokio::select! {
                res = reader_task => res.ok().flatten(),
                _ = user_close_rx => {
                    let _ = tokio::time::timeout(std::time::Duration::from_millis(250), writer_task).await;
                    reader_abort.abort();
                    None
                }
            };
            cmd_task.abort();
            on_close(close_err);
        });

        Ok(Self {
            cmd_tx,
            server_hello: server_hello_ret,
            stderr_tail: stderr_tail_handle,
        })
    }

    pub fn stderr_snapshot(&self) -> String {
        self.stderr_tail
            .as_ref()
            .and_then(|st| st.try_lock().ok().map(|g| g.clone()))
            .unwrap_or_default()
    }

    pub fn try_send(&self, cmd: FdpInputCmd) {
        let _ = self.cmd_tx.try_send(cmd);
    }

    pub fn command_sender(&self) -> mpsc::Sender<FdpInputCmd> {
        self.cmd_tx.clone()
    }

    pub fn close(&self) {
        let _ = self.cmd_tx.try_send(FdpInputCmd::Close);
    }
}

async fn append_stderr(err: anyhow::Error, stderr_tail: Option<&Arc<Mutex<String>>>) -> anyhow::Error {
    if let Some(st) = stderr_tail {
        // Give stderr pump a brief moment to flush remote error banner if process just exited
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let diag = st.lock().await.trim().to_string();
        if !diag.is_empty() {
            let last_lines: Vec<&str> = diag.lines().rev().take(4).collect();
            let snippet = last_lines.into_iter().rev().collect::<Vec<_>>().join(" | ");
            return anyhow!("{err}\n远端输出: {snippet}");
        }
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;
    use fdp_protocol::auth::verify_auth_mac;
    use fdp_protocol::codec::{HybridEncoderConfig, HybridTileEncoder};
    use fdp_protocol::{AuthChallenge, AuthResult, PixelFormat};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fdp_tcp_client_roundtrip_auth_tiles_clipboard_and_input() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "ferrum-test-secret-2026".to_string();
        let srv_token = token.clone();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hello = read_message(&mut sock).await.unwrap();
            assert!(matches!(hello, FdpMessage::ClientHello(_)));

            let sh = ServerHello {
                protocol_major: FDP_VERSION_MAJOR,
                protocol_minor: FDP_VERSION_MINOR,
                server_name: "ferrumd-mock/0.1".into(),
                backend_name: "x11".into(),
                desktop_env: "GNOME".into(),
                display_server: "x11".into(),
                hostname: "linux-box".into(),
                os_pretty_name: "Ubuntu 24.04".into(),
                negotiated_codecs: CodecId::default_pure_rust(),
                negotiated_capabilities: Capabilities::all_standard(),
                tile_size: 64,
                displays: vec![DisplayInfo {
                    id: 1,
                    name: "DP-1".into(),
                    x: 0,
                    y: 0,
                    width: 128,
                    height: 64,
                    scale_millifactor: 1000,
                    refresh_mhz: 60000,
                    is_primary: true,
                }],
                auth_required: true,
            };
            write_message(&mut sock, &FdpMessage::ServerHello(sh))
                .await
                .unwrap();

            let nonce = [0x42u8; 32];
            write_message(
                &mut sock,
                &FdpMessage::AuthChallenge(AuthChallenge {
                    nonce,
                    realm: "ferrumd".into(),
                }),
            )
            .await
            .unwrap();
            let resp = read_message(&mut sock).await.unwrap();
            let FdpMessage::AuthResponse(ar) = resp else {
                panic!("expected AuthResponse");
            };
            assert!(verify_auth_mac(&srv_token, &nonce, &ar.mac));
            write_message(
                &mut sock,
                &FdpMessage::AuthResult(AuthResult {
                    accepted: true,
                    reason: "ok".into(),
                }),
            )
            .await
            .unwrap();

            // Send a 128x64 BGRA frame (left 64x64 pure red BGRA=[0,0,255,255], right 64x64 pure green BGRA=[0,255,0,255])
            let mut bgra = vec![0u8; 128 * 64 * 4];
            for y in 0..64 {
                for x in 0..128 {
                    let off = (y * 128 + x) * 4;
                    if x < 64 {
                        bgra[off] = 0;
                        bgra[off + 1] = 0;
                        bgra[off + 2] = 255;
                        bgra[off + 3] = 255;
                    } else {
                        bgra[off] = 0;
                        bgra[off + 1] = 255;
                        bgra[off + 2] = 0;
                        bgra[off + 3] = 255;
                    }
                }
            }
            let mut enc = HybridTileEncoder::new(HybridEncoderConfig::default());
            let (tiles, full_frame, _) = enc
                .encode_frame(&bgra, 128, 64, 128 * 4, PixelFormat::Bgra8888, None, true)
                .unwrap();
            write_message(
                &mut sock,
                &FdpMessage::FrameUpdate(FrameUpdate {
                    frame_id: 1,
                    timestamp_us: 1000,
                    display_id: 1,
                    width: 128,
                    height: 64,
                    full_frame,
                    tiles,
                }),
            )
            .await
            .unwrap();

            // Send remote clipboard text
            write_message(
                &mut sock,
                &FdpMessage::ClipboardUpdate(ClipboardUpdate {
                    mime_type: "text/plain;charset=utf-8".into(),
                    sequence: 1,
                    data: "你好 FerrumDesk".as_bytes().to_vec(),
                }),
            )
            .await
            .unwrap();

            // Expect FrameAck + TextInput from client
            let mut got_ack = false;
            let mut got_text = false;
            for _ in 0..4 {
                match read_message(&mut sock).await.unwrap() {
                    FdpMessage::FrameAck(ack) => {
                        assert_eq!(ack.frame_id, 1);
                        got_ack = true;
                    }
                    FdpMessage::TextInput(ti) => {
                        assert_eq!(ti.text, "中文输入");
                        got_text = true;
                    }
                    FdpMessage::Disconnect { .. } => break,
                    _ => {}
                }
                if got_ack && got_text {
                    break;
                }
            }
            assert!(got_ack && got_text);
        });

        let (ev_tx, mut ev_rx) = mpsc::channel(32);
        let handle = FdpSessionHandle::connect(
            FdpConnectConfig {
                client_name: "FerrumTerm-Test/0.1".into(),
                transport: FdpTransport::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                    auth_token: Some(token),
                    proxy_type: ProxyType::None,
                    proxy_host: None,
                    proxy_port: 0,
                    proxy_username: None,
                    proxy_password: None,
                },
                preferred_fps: 30,
                preferred_quality: 85,
                initial_width: 0,
                initial_height: 0,
            },
            ev_tx,
            Box::new(|_| {}),
        )
        .await
        .expect("FDP TCP connect failed");

        assert_eq!(handle.server_hello.hostname, "linux-box");
        assert_eq!(handle.server_hello.backend_name, "x11");

        // Receive Connected, TileBatch, ClipboardText
        let mut got_red = false;
        let mut got_green = false;
        let mut got_clip = false;
        for _ in 0..4 {
            if let Some(ev) = ev_rx.recv().await {
                match ev {
                    FdpClientEvent::TileBatch { tiles, .. } => {
                        for t in tiles {
                            if t.x == 0 && t.rgba.len() >= 4 {
                                // BGRA [0,0,255,255] -> RGBA [255,0,0,255]
                                assert_eq!(&t.rgba[0..4], &[255, 0, 0, 255]);
                                got_red = true;
                            }
                            if t.x == 64 && t.rgba.len() >= 4 {
                                // BGRA [0,255,0,255] -> RGBA [0,255,0,255]
                                assert_eq!(&t.rgba[0..4], &[0, 255, 0, 255]);
                                got_green = true;
                            }
                        }
                    }
                    FdpClientEvent::ClipboardText(s) => {
                        assert_eq!(s, "你好 FerrumDesk");
                        got_clip = true;
                    }
                    _ => {}
                }
            }
            if got_red && got_green && got_clip {
                break;
            }
        }
        assert!(got_red && got_green && got_clip);

        handle.try_send(FdpInputCmd::TextInput("中文输入".into()));
        srv.await.unwrap();
        handle.close();
    }

    #[tokio::test]
    async fn fdp_concurrent_chunked_frames_and_input_never_desyncs_magic() {
        use fdp_protocol::EncodedTile;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = tokio::io::split(sock);
            let hello = read_message(&mut r).await.unwrap();
            assert!(matches!(hello, FdpMessage::ClientHello(_)));

            let sh = ServerHello {
                protocol_major: FDP_VERSION_MAJOR,
                protocol_minor: FDP_VERSION_MINOR,
                server_name: "ferrumd-mock/0.1.2".into(),
                backend_name: "wayland-portal-pipewire".into(),
                desktop_env: "GNOME".into(),
                display_server: "Wayland".into(),
                hostname: "ubuntu-wayland".into(),
                os_pretty_name: "Ubuntu 26.04 LTS".into(),
                negotiated_codecs: CodecId::default_pure_rust(),
                negotiated_capabilities: Capabilities::all_standard(),
                tile_size: 64,
                displays: vec![DisplayInfo {
                    id: 0,
                    name: "Portal-PipeWire-1".into(),
                    x: 0,
                    y: 0,
                    width: 256,
                    height: 256,
                    scale_millifactor: 1000,
                    refresh_mhz: 60000,
                    is_primary: true,
                }],
                auth_required: false,
            };
            write_message(&mut w, &FdpMessage::ServerHello(sh)).await.unwrap();

            // Concurrently drain incoming client PointerMove/FrameAck messages
            let reader_drain = tokio::spawn(async move {
                let mut moves = 0usize;
                while let Ok(msg) = read_message(&mut r).await {
                    match msg {
                        FdpMessage::PointerMove(_) => moves += 1,
                        FdpMessage::Disconnect { .. } => break,
                        _ => {}
                    }
                }
                moves
            });

            // Drip-feed 8 large raw-encoded FrameUpdates in tiny 257-byte TCP chunks with
            // explicit yields so the client's `read_message` suspends mid-payload hundreds of
            // times while concurrent `PointerMove` commands are sent.
            for fid in 1..=8u64 {
                let tile = EncodedTile {
                    x: 0,
                    y: 0,
                    width: 64,
                    height: 64,
                    codec: CodecId::Raw,
                    data: vec![(fid as u8).wrapping_mul(31); 64 * 64 * 4],
                };
                let frame = FdpMessage::FrameUpdate(FrameUpdate {
                    frame_id: fid,
                    timestamp_us: fid * 16_000,
                    display_id: 0,
                    width: 256,
                    height: 256,
                    full_frame: fid == 1,
                    tiles: vec![tile],
                });
                let mut wire = Vec::new();
                write_message(&mut wire, &frame).await.unwrap();
                for chunk in wire.chunks(257) {
                    w.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
                w.flush().await.unwrap();
            }

            let moves = reader_drain.await.unwrap();
            assert!(moves >= 50, "expected >= 50 PointerMove frames, got {moves}");
        });

        let (ev_tx, mut ev_rx) = mpsc::channel(64);
        let close_err_slot = Arc::new(std::sync::Mutex::new(None::<String>));
        let close_err_cb = Arc::clone(&close_err_slot);

        let handle = FdpSessionHandle::connect(
            FdpConnectConfig {
                client_name: "FerrumTerm-Test/0.1.5".into(),
                transport: FdpTransport::Tcp {
                    host: "127.0.0.1".into(),
                    port,
                    auth_token: None,
                    proxy_type: ProxyType::None,
                    proxy_host: None,
                    proxy_port: 0,
                    proxy_username: None,
                    proxy_password: None,
                },
                preferred_fps: 60,
                preferred_quality: 85,
                initial_width: 0,
                initial_height: 0,
            },
            ev_tx,
            Box::new(move |err| {
                *close_err_cb.lock().unwrap() = err;
            }),
        )
        .await
        .expect("FDP TCP connect failed");

        // Spam 120 concurrent PointerMove inputs while chunked frames stream in
        let spam_cmd_tx = handle.cmd_tx.clone();
        let spammer = tokio::spawn(async move {
            for i in 0..120u16 {
                let _ = spam_cmd_tx
                    .send(FdpInputCmd::PointerMove {
                        display_id: 0,
                        x: (i * 2) as i16,
                        y: (i * 2) as i16,
                        display_width: 256,
                        display_height: 256,
                    })
                    .await;
                tokio::task::yield_now().await;
            }
        });

        let mut received_batches = 0usize;
        while received_batches < 8 {
            match tokio::time::timeout(std::time::Duration::from_secs(5), ev_rx.recv())
                .await
                .expect("timed out waiting for chunked FrameUpdate")
            {
                Some(FdpClientEvent::TileBatch { tiles, .. }) => {
                    assert_eq!(tiles.len(), 1);
                    received_batches += 1;
                }
                Some(FdpClientEvent::Notice { fatal: true, message }) => {
                    panic!("unexpected fatal protocol notice: {message}");
                }
                Some(_) => {}
                None => panic!("event channel closed early after {received_batches} frames"),
            }
        }
        spammer.await.unwrap();
        handle.close();
        srv.await.unwrap();

        let final_err = close_err_slot.lock().unwrap().clone();
        assert!(
            final_err.is_none(),
            "expected clean close without protocol desync, got: {final_err:?}"
        );
    }

    #[test]
    fn ferrumd_exec_command_builds_flags_cleanly() {
        let cmd = build_ferrumd_exec_command(
            Some("/tmp/ferrumd"),
            true,
            "virtual",
            (1920, 1080),
            60,
            90,
            true,
        );
        assert!(cmd.contains("exec '/tmp/ferrumd' --stdio"));
        assert!(cmd.contains("--virtual-session"));
        assert!(cmd.contains("--geometry 1920x1080"));
        assert!(cmd.contains("--fps 60"));
        assert!(cmd.contains("--quality 90"));
        assert!(cmd.contains("--prefer-zstd"));
        assert!(cmd.contains("--self-cleanup"));

        let hi_cmd = build_ferrumd_exec_command(
            Some("/usr/local/bin/ferrumd"),
            false,
            "auto",
            (2560, 1440),
            160,
            85,
            false,
        );
        assert!(hi_cmd.contains("--fps 160"));

        let capped_cmd = build_ferrumd_exec_command(
            Some("/usr/local/bin/ferrumd"),
            false,
            "auto",
            (2560, 1440),
            240,
            85,
            false,
        );
        assert!(capped_cmd.contains(&format!("--fps {FDP_MAX_FPS}")));
    }

    #[test]
    fn only_the_newest_video_frame_is_forwarded_and_older_buffers_return_to_the_pool() {
        let pool = Arc::new(FdpFramePool::default());
        let video = |len: usize, dirty_rect: Option<VideoDirtyRect>| FdpClientEvent::VideoFrame {
            display_id: 0,
            width: 640,
            height: 360,
            frame: pool.frame(vec![7u8; len]),
            dirty_rect,
        };
        let notice = |message: &str| FdpClientEvent::Notice {
            fatal: false,
            message: message.into(),
        };
        let batch = vec![
            video(
                1000,
                Some(VideoDirtyRect {
                    x: 10,
                    y: 20,
                    width: 30,
                    height: 40,
                }),
            ),
            notice("a"),
            video(
                2000,
                Some(VideoDirtyRect {
                    x: 100,
                    y: 50,
                    width: 20,
                    height: 25,
                }),
            ),
            video(
                3000,
                Some(VideoDirtyRect {
                    x: 50,
                    y: 10,
                    width: 10,
                    height: 15,
                }),
            ),
            notice("b"),
        ];

        let kept: Vec<FdpClientEvent> = newest_video_only(batch).collect();
        assert_eq!(kept.len(), 3, "two older frames must be dropped");
        assert!(matches!(&kept[0], FdpClientEvent::Notice { message, .. } if message == "a"));
        match &kept[1] {
            FdpClientEvent::VideoFrame {
                frame, dirty_rect, ..
            } => {
                assert_eq!(frame.pixels().len(), 3000, "the newest frame must survive");
                assert_eq!(
                    *dirty_rect,
                    Some(VideoDirtyRect {
                        x: 10,
                        y: 10,
                        width: 110,
                        height: 65,
                    }),
                    "dropped frames' dirty rects must union into the surviving frame"
                );
            }
            other => panic!("expected a video frame, got {other:?}"),
        }
        assert!(matches!(&kept[2], FdpClientEvent::Notice { message, .. } if message == "b"));

        // Dropping a frame is what recycles its buffer, so the reader never allocates again.
        let lengths: Vec<usize> = [pool.take_mut(), pool.take_mut(), pool.take_mut()]
            .iter()
            .map(|frame| frame.pixels.len())
            .collect();
        assert_eq!(lengths, [2000, 1000, 0], "dropped buffers come back, then fresh ones");
    }

    #[test]
    fn rgba_dirty_rect_skips_identical_frames_and_bounds_localized_edits() {
        let (w, h) = (320u16, 180u16);
        let base = vec![42u8; usize::from(w) * usize::from(h) * 4];
        assert_eq!(
            compute_rgba_dirty_rect(&base, &base, w, h),
            None,
            "identical frames must yield None so GPU upload & repaint are skipped"
        );

        let mut edited = base.clone();
        let set_px = |buf: &mut [u8], x: usize, y: usize, val: u8| {
            let off = (y * usize::from(w) + x) * 4;
            buf[off] = val;
        };
        set_px(&mut edited, 73, 41, 200);
        set_px(&mut edited, 128, 99, 150);
        assert_eq!(
            compute_rgba_dirty_rect(&base, &edited, w, h),
            Some(VideoDirtyRect {
                x: 73,
                y: 41,
                width: 56,
                height: 59,
            })
        );
    }
}
