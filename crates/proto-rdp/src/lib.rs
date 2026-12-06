#[cfg(windows)]
pub mod native_win;

use anyhow::{anyhow, Context, Result};
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    BitmapConfig, ClientConnector, Config, ConnectorErrorExt as _, ConnectorResult, Credentials,
    DesktopSize, ServerName,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode};
use ironrdp_pdu::gcc;
use ironrdp_pdu::geometry::{InclusiveRectangle, Rectangle};
use ironrdp_pdu::rdp::capability_sets::{self, BitmapCodecs};
use ironrdp_pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{
    connect_begin, connect_finalize, mark_as_upgraded, FramedWrite as _, NetworkClient, TokioFramed,
};
use proto_legacy::GfxRectUpdate;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub enum RdpInputCmd {
    MouseMove { x: u16, y: u16 },
    MouseDown { x: u16, y: u16, button: u8 },
    MouseUp { x: u16, y: u16, button: u8 },
    MouseWheel { x: u16, y: u16, delta: i16 },
    Key { pressed: bool, scancode: u8, extended: bool },
}

pub struct RdpSessionHandle {
    input_tx: mpsc::Sender<RdpInputCmd>,
    closed: Arc<AtomicBool>,
    pub desktop_width: u16,
    pub desktop_height: u16,
}

struct NoopNetworkClient;

impl NetworkClient for NoopNetworkClient {
    fn send(
        &mut self,
        _network_request: &NetworkRequest,
    ) -> impl std::future::Future<Output = ConnectorResult<Vec<u8>>> {
        async {
            Err(ironrdp_connector::ConnectorError::general(
                "External KDC HTTP proxy is not configured (using NTLM/CredSSP)",
            ))
        }
    }
}

impl RdpSessionHandle {
    pub async fn connect(
        host: String,
        port: u16,
        username: String,
        password: String,
        domain: Option<String>,
        width: u16,
        height: u16,
        frame_tx: mpsc::Sender<GfxRectUpdate>,
        on_close: Box<dyn FnOnce(Option<String>) + Send>,
    ) -> Result<Self> {
        let width = width.clamp(640, 3840) & !1;
        let height = height.clamp(480, 2160);
        let addr = format!("{host}:{port}");

        let tcp = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("RDP TCP connect timeout: {addr}"))?
            .with_context(|| format!("RDP TCP connect failed: {addr}"))?;
        tcp.set_nodelay(true)?;
        let client_addr = tcp.local_addr()?;

        let config = Config {
            desktop_size: DesktopSize { width, height },
            monitor_layout: None,
            desktop_scale_factor: 100,
            desktop_physical_size: None,
            desktop_orientation: None,
            device_scale_factor: None,
            monitor_extended_layout: None,
            relative_mouse_input: false,
            enable_tls: true,
            enable_credssp: true,
            enable_standard_rdp_security: false,
            credentials: Credentials::UsernamePassword {
                username: username.clone(),
                password,
            },
            domain,
            client_build: 0,
            client_name: "FerrumTerm".to_string(),
            keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            keyboard_layout: 0x0409,
            connection_type: gcc::ConnectionType::Lan,
            ime_file_name: String::new(),
            bitmap: Some(BitmapConfig {
                lossy_compression: true,
                color_depth: 32,
                codecs: BitmapCodecs(Vec::new()),
            }),
            dig_product_id: String::new(),
            client_dir: "C:\\Windows\\System32\\mstscax.dll".to_string(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            remote_application_mode: false,
            rail_support_level: capability_sets::RailSupportLevel::empty(),
            platform: capability_sets::MajorPlatformType::WINDOWS,
            hardware_id: None,
            request_data: None,
            autologon: true,
            enable_audio_playback: false,
            enable_audio_capture: false,
            // Disable heavy desktop animations/wallpaper in pure-Rust fallback for higher FPS
            performance_flags: PerformanceFlags::DISABLE_WALLPAPER
                | PerformanceFlags::DISABLE_FULLWINDOWDRAG
                | PerformanceFlags::DISABLE_MENUANIMATIONS,
            license_cache: None,
            timezone_info: TimezoneInfo::default(),
            // Enable RDP 6.1 bulk compression to drastically cut wire bandwidth
            compression_type: Some(CompressionType::Rdp61),
            // FIX #1: Disable software pointer rendering so no duplicate 2nd cursor is drawn!
            enable_server_pointer: false,
            pointer_software_rendering: false,
            multitransport_flags: None,
            support_dyn_vc_gfx_protocol: false,
        };

        let mut framed = TokioFramed::new(tcp);
        let mut connector = ClientConnector::new(config, client_addr);

        let should_upgrade = connect_begin(&mut framed, &mut connector)
            .await
            .map_err(|e| anyhow!("RDP negotiation failed: {e}"))?;

        let initial_stream = framed.into_inner_no_leftover();
        let (tls_stream, server_cert) = ironrdp_tls::upgrade(initial_stream, &host)
            .await
            .map_err(|e| anyhow!("RDP TLS handshake failed: {e}"))?;

        let server_pub_key = ironrdp_tls::extract_tls_server_public_key(&server_cert)
            .ok_or_else(|| anyhow!("failed to extract RDP server TLS public key"))?
            .to_vec();

        let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
        let mut framed = TokioFramed::new(tls_stream);
        let mut net_client = NoopNetworkClient;

        let outcome = connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut net_client,
            ServerName::new(host.clone()),
            server_pub_key,
            None,
        )
        .await
        .map_err(|e| anyhow!("RDP authentication/finalization failed: {e}"))?;

        let conn_result = outcome
            .into_connected()
            .map_err(|e| anyhow!("RDP connection outcome error: {e}"))?;

        let desktop_w = conn_result.desktop_size.width;
        let desktop_h = conn_result.desktop_size.height;

        let mut active_stage = ActiveStageBuilder {
            static_channels: conn_result.static_channels,
            user_channel_id: conn_result.user_channel_id,
            io_channel_id: conn_result.io_channel_id,
            message_channel_id: conn_result.message_channel_id,
            share_id: conn_result.share_id,
            compression_type: conn_result.compression_type,
            enable_server_pointer: false,
            pointer_software_rendering: false,
        }
        .build();

        let mut image = DecodedImage::new(PixelFormat::RgbA32, desktop_w, desktop_h);
        let (input_tx, mut input_rx) = mpsc::channel::<RdpInputCmd>(256);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_bg = closed.clone();

        tokio::spawn(async move {
            let mut input_db = InputDatabase::new();
            let mut err_msg = None;
            // FIX #2: 60 FPS dirty-rect coalescing timer prevents flooding WebSocket with small rects
            let mut flush_tick = tokio::time::interval(Duration::from_millis(16));
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut pending_dirty: Option<InclusiveRectangle> = None;

            loop {
                if closed_bg.load(Ordering::SeqCst) {
                    break;
                }

                tokio::select! {
                    biased;
                    _ = flush_tick.tick(), if pending_dirty.is_some() => {
                        if let Some(rect) = pending_dirty.take() {
                            let rect_rgba = extract_rgba_rect(&image, rect.left, rect.top, rect.width(), rect.height());
                            // Non-blocking try_send drops stale frame instead of stalling RDP decode loop
                            let _ = frame_tx.try_send(GfxRectUpdate {
                                x: rect.left,
                                y: rect.top,
                                width: rect.width(),
                                height: rect.height(),
                                desktop_w: image.width(),
                                desktop_h: image.height(),
                                rgba: rect_rgba,
                            });
                        }
                    }
                    pdu_res = framed.read_pdu() => {
                        match pdu_res {
                            Ok((action, payload)) => {
                                match active_stage.process(&mut image, action, &payload, None) {
                                    Ok(outputs) => {
                                        let mut terminate = false;
                                        for out in outputs {
                                            match out {
                                                ActiveStageOutput::ResponseFrame(frame) => {
                                                    if !frame.is_empty() && framed.write_all(&frame).await.is_err() {
                                                        terminate = true;
                                                        break;
                                                    }
                                                }
                                                ActiveStageOutput::GraphicsUpdate(rect) => {
                                                    pending_dirty = Some(match pending_dirty {
                                                        Some(acc) => acc.union(&rect),
                                                        None => rect,
                                                    });
                                                }
                                                ActiveStageOutput::Terminate(reason) => {
                                                    err_msg = Some(format!("RDP disconnected: {reason:?}"));
                                                    terminate = true;
                                                    break;
                                                }
                                                _ => {}
                                            }
                                        }
                                        if terminate {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        err_msg = Some(format!("RDP decode error: {e}"));
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                if !closed_bg.load(Ordering::SeqCst) {
                                    err_msg = Some(format!("RDP socket closed: {e}"));
                                }
                                break;
                            }
                        }
                    }
                    Some(cmd) = input_rx.recv() => {
                        // Coalesce burst mouse moves already queued in input_rx
                        let mut batch = vec![cmd];
                        while let Ok(next) = input_rx.try_recv() {
                            if matches!(next, RdpInputCmd::MouseMove { .. })
                                && matches!(batch.last(), Some(RdpInputCmd::MouseMove { .. }))
                            {
                                *batch.last_mut().unwrap() = next;
                            } else {
                                batch.push(next);
                            }
                            if batch.len() >= 16 {
                                break;
                            }
                        }

                        let mut ops = Vec::with_capacity(batch.len() * 2);
                        for c in batch {
                            match c {
                                RdpInputCmd::MouseMove { x, y } => {
                                    ops.push(Operation::MouseMove(MousePosition { x, y }));
                                }
                                RdpInputCmd::MouseDown { x, y, button } => {
                                    ops.push(Operation::MouseMove(MousePosition { x, y }));
                                    if let Some(b) = MouseButton::from_web_button(button) {
                                        ops.push(Operation::MouseButtonPressed(b));
                                    }
                                }
                                RdpInputCmd::MouseUp { x, y, button } => {
                                    ops.push(Operation::MouseMove(MousePosition { x, y }));
                                    if let Some(b) = MouseButton::from_web_button(button) {
                                        ops.push(Operation::MouseButtonReleased(b));
                                    }
                                }
                                RdpInputCmd::MouseWheel { x, y, delta } => {
                                    ops.push(Operation::MouseMove(MousePosition { x, y }));
                                    ops.push(Operation::WheelRotations(ironrdp_input::WheelRotations {
                                        is_vertical: true,
                                        rotation_units: delta,
                                    }));
                                }
                                RdpInputCmd::Key { pressed, scancode, extended } => {
                                    let sc = Scancode::from_u8(extended, scancode);
                                    ops.push(if pressed {
                                        Operation::KeyPressed(sc)
                                    } else {
                                        Operation::KeyReleased(sc)
                                    });
                                }
                            }
                        }

                        let fp_events = input_db.apply(ops);
                        if !fp_events.is_empty() {
                            if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fp_events) {
                                for out in outputs {
                                    if let ActiveStageOutput::ResponseFrame(frame) = out {
                                        if !frame.is_empty() {
                                            let _ = framed.write_all(&frame).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            on_close(err_msg);
        });

        Ok(Self {
            input_tx,
            closed,
            desktop_width: desktop_w,
            desktop_height: desktop_h,
        })
    }

    pub async fn send_input(&self, cmd: RdpInputCmd) {
        let _ = self.input_tx.try_send(cmd);
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn extract_rgba_rect(image: &DecodedImage, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
    let data = image.data();
    let stride = image.stride();
    let bpp = image.bytes_per_pixel();
    let row_bytes = (w as usize) * bpp;
    let mut out = vec![0u8; row_bytes * (h as usize)];
    for row in 0..(h as usize) {
        let src_start = ((y as usize) + row) * stride + (x as usize) * bpp;
        let dst_start = row * row_bytes;
        if src_start + row_bytes <= data.len() {
            out[dst_start..dst_start + row_bytes]
                .copy_from_slice(&data[src_start..src_start + row_bytes]);
        }
    }
    for px in out.chunks_exact_mut(4) {
        px[3] = 255;
    }
    out
}

/// Launches Windows native mstsc.exe with generated .rdp connection settings
pub fn launch_native_mstsc(
    host: &str,
    port: u16,
    username: Option<&str>,
    width: u16,
    height: u16,
) -> Result<()> {
    let full_addr = if port == 3389 || port == 0 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let mut content = format!(
        "full address:s:{full_addr}\r\n\
         desktopwidth:i:{width}\r\n\
         desktopheight:i:{height}\r\n\
         session bpp:i:32\r\n\
         smart sizing:i:1\r\n\
         redirectclipboard:i:1\r\n\
         prompt for credentials:i:1\r\n"
    );
    if let Some(u) = username.filter(|s| !s.is_empty()) {
        content.push_str(&format!("username:s:{u}\r\n"));
    }

    let tmp_path = std::env::temp_dir().join(format!(
        "ferrumterm-{}.rdp",
        host.replace(|c: char| !c.is_alphanumeric(), "_")
    ));
    std::fs::write(&tmp_path, content)?;
    Command::new("mstsc.exe")
        .arg(&tmp_path)
        .spawn()
        .context("failed to launch mstsc.exe")?;
    Ok(())
}
