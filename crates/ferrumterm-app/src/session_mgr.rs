use anyhow::{anyhow, Result};
use core_types::{
    AuthKind, CredentialInput, CredentialMeta, LocalShellProfile, MacroDef, MacroStep,
    ProtocolKind, RemoteFileEntry, RemoteSystemMetrics, SessionConfig,
    SessionFolder, SessionOptions, SessionStatus, TunnelRule, TunnelRuntimeStatus, VaultStatus,
};
use eframe::egui;
use net_tools::{
    BuiltinHttpServer, DaemonStatus, GeneratedKeyPair, PortScanResult, X11ServerStatus,
    X11SidecarManager,
};
use proto_legacy::{GfxRectUpdate, SerialSessionHandle, TelnetSessionHandle, VncInputCmd, VncSessionHandle};
use proto_pty::{discover_local_shells, PtySessionHandle};
use proto_rdp::{RdpInputCmd, RdpSessionHandle};
use proto_ssh::{SshConnectTarget, SshSessionHandle, SshTunnelHandle};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use terminal_pipeline::TerminalPipeline;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc as tokio_mpsc, RwLock};
use uuid::Uuid;
use vault_store::VaultStore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionsBundle {
    pub format: String,
    pub version: u32,
    pub folders: Vec<SessionFolder>,
    pub sessions: Vec<SessionConfig>,
}

pub enum SessionBackend {
    Connecting,
    Pty(Arc<Mutex<PtySessionHandle>>),
    Ssh(Arc<RwLock<SshSessionHandle>>),
    Telnet(Arc<TelnetSessionHandle>),
    Serial(Arc<SerialSessionHandle>),
    RdpNative,
    RdpIron(Arc<RdpSessionHandle>),
    Vnc(Arc<VncSessionHandle>),
}

pub struct GraphicalFramebuffer {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
    pub dirty: bool,
    pub texture: Option<egui::TextureHandle>,
}

impl GraphicalFramebuffer {
    pub fn new(width: u16, height: u16) -> Self {
        let w = width.max(1);
        let h = height.max(1);
        let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[0] = 10;
            px[1] = 14;
            px[2] = 22;
            px[3] = 255;
        }
        Self {
            width: w,
            height: h,
            rgba,
            dirty: true,
            texture: None,
        }
    }

    pub fn apply_rect(&mut self, update: &GfxRectUpdate) {
        if update.desktop_w != self.width || update.desktop_h != self.height {
            if update.desktop_w > 0 && update.desktop_h > 0 {
                *self = Self::new(update.desktop_w, update.desktop_h);
            }
        }
        let fb_w = self.width as usize;
        let fb_h = self.height as usize;
        let rw = update.width as usize;
        let rh = update.height as usize;
        let rx = update.x as usize;
        let ry = update.y as usize;
        if rw == 0 || rh == 0 || rx >= fb_w || ry >= fb_h {
            return;
        }
        let copy_w = rw.min(fb_w - rx);
        let copy_h = rh.min(fb_h - ry);
        let src_stride = rw * 4;
        let dst_stride = fb_w * 4;
        let copy_bytes = copy_w * 4;
        for row in 0..copy_h {
            let src_off = row * src_stride;
            let dst_off = (ry + row) * dst_stride + rx * 4;
            if src_off + copy_bytes <= update.rgba.len() && dst_off + copy_bytes <= self.rgba.len()
            {
                self.rgba[dst_off..dst_off + copy_bytes]
                    .copy_from_slice(&update.rgba[src_off..src_off + copy_bytes]);
            }
        }
        self.dirty = true;
    }
}

pub struct TerminalState {
    pub parser: vt100::Parser,
    pub cols: u16,
    pub rows: u16,
    pub pipeline: Arc<Mutex<TerminalPipeline>>,
    pub syntax_highlight: bool,
    pub logging_path: Option<String>,
    pub selection_anchor: Option<(u16, u16)>,
    pub selection_end: Option<(u16, u16)>,
    pub search_open: bool,
    pub search_query: String,
    pub font_size: f32,
}

impl TerminalState {
    pub fn new(cols: u16, rows: u16, syntax_highlight: bool) -> Self {
        let c = NonZeroU16::new(cols.max(10)).unwrap();
        let r = NonZeroU16::new(rows.max(4)).unwrap();
        Self {
            parser: vt100::Parser::new(r, c, 5000),
            cols: c.get(),
            rows: r.get(),
            pipeline: Arc::new(Mutex::new(TerminalPipeline::new(syntax_highlight))),
            syntax_highlight,
            logging_path: None,
            selection_anchor: None,
            selection_end: None,
            search_open: false,
            search_query: String::new(),
            font_size: 14.0,
        }
    }
}

#[allow(dead_code)]
pub struct RdpUiState {
    pub engine: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub detached: bool,
    pub bar_hidden: bool,
    pub auto_fit: bool,
    pub zoom_percent: u32,
    pub desktop_w: u32,
    pub desktop_h: u32,
    pub desktop_scale: u32,
    pub keyboard_hook_mode: i32,
    pub last_modifiers: egui::Modifiers,
    pub last_rect_phys: (i32, i32, i32, i32),
    pub last_monitor_dpi: u32,
    pub last_move_gen: u64,
    pub pending_fit_at: Option<std::time::Instant>,
    pub initial_fit_done: bool,
    pub connected_at: std::time::Instant,
    pub last_mouse_sent: std::time::Instant,
}

pub struct EditorTabState {
    pub ssh_runtime_id: Uuid,
    pub remote_path: String,
    pub original_text: String,
    pub content: String,
    pub show_diff: bool,
    pub saving: bool,
}

pub struct RuntimeTab {
    pub id: Uuid,
    pub session_id: Option<String>,
    pub title: String,
    pub protocol: ProtocolKind,
    pub status: SessionStatus,
    pub error: Option<String>,
    pub cwd: Option<String>,
    pub sftp_available: bool,
    pub scp_fallback: bool,
    pub x11_active: bool,
    pub monitor_metrics: Option<RemoteSystemMetrics>,
    pub backend: SessionBackend,
    pub terminal: Option<TerminalState>,
    pub rdp: Option<RdpUiState>,
    pub gfx: Option<GraphicalFramebuffer>,
    pub editor: Option<EditorTabState>,
}

pub enum AppEvent {
    TerminalBytes {
        runtime_id: Uuid,
        bytes: Vec<u8>,
        detected_cwd: Option<String>,
    },
    SessionReady {
        runtime_id: Uuid,
        backend: SessionBackend,
        sftp_available: bool,
        scp_fallback: bool,
        x11_active: bool,
        initial_cwd: Option<String>,
        desktop_size: Option<(u16, u16)>,
    },
    SessionClosed {
        runtime_id: Uuid,
        error: Option<String>,
    },
    MonitorMetrics {
        runtime_id: Uuid,
        metrics: RemoteSystemMetrics,
    },
    GfxFrame {
        runtime_id: Uuid,
        rect: GfxRectUpdate,
    },
    RdpDetachedChanged {
        runtime_id: Uuid,
        detached: bool,
    },
    SftpListed {
        runtime_id: Uuid,
        path: String,
        result: Result<Vec<RemoteFileEntry>, String>,
    },
    SftpFileLoaded {
        ssh_runtime_id: Uuid,
        remote_path: String,
        result: Result<String, String>,
    },
    SftpFileSaved {
        editor_tab_id: Uuid,
        saved_content: String,
        result: Result<(), String>,
    },
    SftpActionDone {
        runtime_id: Uuid,
        refresh_path: String,
        message: Result<String, String>,
    },
    TunnelStarted {
        rule_id: String,
        result: Result<SshTunnelHandle, String>,
    },
    PortScanFinished {
        results: Vec<PortScanResult>,
    },
    HttpServerChanged {
        result: Result<BuiltinHttpServer, String>,
    },
    X11StatusUpdated(X11ServerStatus),
    Toast {
        level: ToastLevel,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

pub struct SessionManager {
    pub rt: Runtime,
    pub vault: Arc<VaultStore>,
    pub event_tx: std_mpsc::Sender<AppEvent>,
    pub event_rx: std_mpsc::Receiver<AppEvent>,
    pub ctx: egui::Context,
    pub main_hwnd: isize,
    pub local_shells: Vec<LocalShellProfile>,
    pub active_tunnels: HashMap<String, SshTunnelHandle>,
    pub http_server: Option<BuiltinHttpServer>,
    pub x11: Arc<X11SidecarManager>,
    pub x11_status: X11ServerStatus,
}

impl SessionManager {
    pub fn new(ctx: egui::Context, main_hwnd: isize) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        let vault = Arc::new(VaultStore::open_auto()?);
        let (event_tx, event_rx) = std_mpsc::channel();
        let local_shells = discover_local_shells();
        let x11 = Arc::new(X11SidecarManager::default());
        let x11_status = X11ServerStatus {
            running: false,
            display: "127.0.0.1:0.0".to_string(),
            port: 6000,
            binary_path: X11SidecarManager::find_xserver_binary(),
            managed_by_app: false,
        };

        let mgr = Self {
            rt,
            vault,
            event_tx,
            event_rx,
            ctx,
            main_hwnd,
            local_shells,
            active_tunnels: HashMap::new(),
            http_server: None,
            x11,
            x11_status,
        };
        mgr.refresh_x11_status();
        Ok(mgr)
    }

    pub fn emit(&self, ev: AppEvent) {
        let _ = self.event_tx.send(ev);
        self.ctx.request_repaint();
    }

    pub fn emit_toast(&self, level: ToastLevel, message: impl Into<String>) {
        self.emit(AppEvent::Toast {
            level,
            message: message.into(),
        });
    }

    pub fn refresh_x11_status(&self) {
        let x11 = self.x11.clone();
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let st = x11.status().await;
            let _ = tx.send(AppEvent::X11StatusUpdated(st));
            ctx.request_repaint();
        });
    }

    pub fn vault_status(&self) -> VaultStatus {
        self.vault.status().unwrap_or(VaultStatus {
            portable_mode: false,
            data_dir: String::new(),
            has_master_password: false,
            unlocked: false,
        })
    }

    pub fn open_local_shell(&self, profile: &LocalShellProfile, cols: u16, rows: u16) -> Result<RuntimeTab> {
        let id = Uuid::new_v4();
        let term = TerminalState::new(cols, rows, true);
        let pipeline = term.pipeline.clone();
        let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);

        let ev_tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        let exit_tx = self.event_tx.clone();
        let exit_ctx = self.ctx.clone();

        self.rt.spawn(async move {
            while let Some(raw) = out_rx.recv().await {
                let processed = {
                    let mut p = pipeline.lock().unwrap();
                    p.process(&raw)
                };
                let _ = ev_tx.send(AppEvent::TerminalBytes {
                    runtime_id: id,
                    bytes: processed.bytes,
                    detected_cwd: processed.detected_cwd,
                });
                ctx.request_repaint();
            }
        });

        let handle = {
            let _guard = self.rt.enter();
            PtySessionHandle::spawn(
                &profile.program,
                &profile.args,
                None,
                cols,
                rows,
                out_tx,
                Box::new(move |err| {
                    let _ = exit_tx.send(AppEvent::SessionClosed {
                        runtime_id: id,
                        error: err,
                    });
                    exit_ctx.request_repaint();
                }),
            )?
        };

        Ok(RuntimeTab {
            id,
            session_id: None,
            title: profile.name.clone(),
            protocol: profile.protocol,
            status: SessionStatus::Active,
            error: None,
            cwd: None,
            sftp_available: false,
            scp_fallback: false,
            x11_active: false,
            monitor_metrics: None,
            backend: SessionBackend::Pty(Arc::new(Mutex::new(handle))),
            terminal: Some(term),
            rdp: None,
            gfx: None,
            editor: None,
        })
    }

    pub fn open_session(&self, cfg: &SessionConfig, cols: u16, rows: u16, view_rect: (i32, i32, i32, i32)) -> Result<Option<RuntimeTab>> {
        if !cfg.id.is_empty() {
            let _ = self.vault.touch_session_connected(&cfg.id);
        }

        let cred = match cfg.credential_id.as_deref() {
            Some(cid) if !cid.is_empty() => self.vault.resolve_credential(cid).ok().flatten(),
            _ => None,
        };

        match cfg.protocol {
            ProtocolKind::LocalShell | ProtocolKind::Wsl => {
                let (program, args) = if cfg.protocol == ProtocolKind::Wsl {
                    let distro = cfg
                        .options
                        .wsl_distro
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| cfg.host.clone());
                    let a = if distro.is_empty() || distro == "localhost" {
                        Vec::new()
                    } else {
                        vec!["-d".to_string(), distro]
                    };
                    ("wsl.exe".to_string(), a)
                } else {
                    (
                        cfg.options
                            .shell_program
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "powershell.exe".to_string()),
                        cfg.options.shell_args.clone(),
                    )
                };

                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let exit_tx = self.event_tx.clone();
                let exit_ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    while let Some(raw) = out_rx.recv().await {
                        let processed = {
                            let mut p = pipeline.lock().unwrap();
                            p.process(&raw)
                        };
                        let _ = ev_tx.send(AppEvent::TerminalBytes {
                            runtime_id: id,
                            bytes: processed.bytes,
                            detected_cwd: processed.detected_cwd,
                        });
                        ctx.request_repaint();
                    }
                });

                let handle = {
                    let _guard = self.rt.enter();
                    PtySessionHandle::spawn(
                        &program,
                        &args,
                        cfg.options.working_dir.as_deref(),
                        cols,
                        rows,
                        out_tx,
                        Box::new(move |err| {
                            let _ = exit_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            exit_ctx.request_repaint();
                        }),
                    )?
                };

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: cfg.protocol,
                    status: SessionStatus::Active,
                    error: None,
                    cwd: cfg.options.working_dir.clone(),
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Pty(Arc::new(Mutex::new(handle))),
                    terminal: Some(term),
                    rdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Ssh | ProtocolKind::Sftp => {
                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let proxy_password = self.resolve_proxy_password(cfg);
                let target = SshConnectTarget {
                    config: cfg.clone(),
                    credential: cred,
                    proxy_password,
                };
                let jump_chain = self.resolve_jump_chain(cfg);
                let x11_port = self.x11_status.port;
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                    let (mon_tx, mut mon_rx) = tokio_mpsc::channel::<RemoteSystemMetrics>(32);

                    let ev_out = ev_tx.clone();
                    let ctx_out = ctx.clone();
                    let pipe_bg = pipeline.clone();
                    tokio::spawn(async move {
                        while let Some(raw) = out_rx.recv().await {
                            let processed = {
                                let mut p = pipe_bg.lock().unwrap();
                                p.process(&raw)
                            };
                            let _ = ev_out.send(AppEvent::TerminalBytes {
                                runtime_id: id,
                                bytes: processed.bytes,
                                detected_cwd: processed.detected_cwd,
                            });
                            ctx_out.request_repaint();
                        }
                    });

                    let ev_mon = ev_tx.clone();
                    let ctx_mon = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(m) = mon_rx.recv().await {
                            let _ = ev_mon.send(AppEvent::MonitorMetrics {
                                runtime_id: id,
                                metrics: m,
                            });
                            ctx_mon.request_repaint();
                        }
                    });

                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match SshSessionHandle::connect(
                        id.to_string(),
                        target,
                        jump_chain,
                        cols,
                        rows,
                        x11_port,
                        out_tx,
                        mon_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(handle) => {
                            let sftp_avail = handle.sftp_available;
                            let scp_fb = handle.scp_fallback;
                            let x11_act = handle.x11_active;
                            let init_cwd = Some(handle.initial_cwd.clone());
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::Ssh(Arc::new(RwLock::new(handle))),
                                sftp_available: sftp_avail,
                                scp_fallback: scp_fb,
                                x11_active: x11_act,
                                initial_cwd: init_cwd,
                                desktop_size: None,
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: cfg.protocol,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: Some(term),
                    rdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Telnet => {
                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let host = cfg.host.clone();
                let port = if cfg.port == 0 { 23 } else { cfg.port };
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                    let ev_out = ev_tx.clone();
                    let ctx_out = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(raw) = out_rx.recv().await {
                            let processed = {
                                let mut p = pipeline.lock().unwrap();
                                p.process(&raw)
                            };
                            let _ = ev_out.send(AppEvent::TerminalBytes {
                                runtime_id: id,
                                bytes: processed.bytes,
                                detected_cwd: processed.detected_cwd,
                            });
                            ctx_out.request_repaint();
                        }
                    });
                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match TelnetSessionHandle::connect(
                        &host,
                        port,
                        cols,
                        rows,
                        out_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(h) => {
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::Telnet(Arc::new(h)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: None,
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Telnet,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: Some(term),
                    rdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Serial => {
                let id = Uuid::new_v4();
                let term = TerminalState::new(cols, rows, cfg.options.syntax_highlight);
                let pipeline = term.pipeline.clone();
                let port_name = cfg
                    .options
                    .serial_port
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| cfg.host.clone());
                let (out_tx, mut out_rx) = tokio_mpsc::channel::<Vec<u8>>(256);
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();
                let close_tx = self.event_tx.clone();
                let close_ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    while let Some(raw) = out_rx.recv().await {
                        let processed = {
                            let mut p = pipeline.lock().unwrap();
                            p.process(&raw)
                        };
                        let _ = ev_tx.send(AppEvent::TerminalBytes {
                            runtime_id: id,
                            bytes: processed.bytes,
                            detected_cwd: processed.detected_cwd,
                        });
                        ctx.request_repaint();
                    }
                });

                let handle = SerialSessionHandle::open(
                    &port_name,
                    cfg.options.serial_baud.max(9600),
                    cfg.options.serial_data_bits,
                    cfg.options.serial_stop_bits,
                    &cfg.options.serial_parity,
                    out_tx,
                    Box::new(move |err| {
                        let _ = close_tx.send(AppEvent::SessionClosed {
                            runtime_id: id,
                            error: err,
                        });
                        close_ctx.request_repaint();
                    }),
                )?;

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Serial,
                    status: SessionStatus::Active,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Serial(Arc::new(handle)),
                    terminal: Some(term),
                    rdp: None,
                    gfx: None,
                    editor: None,
                }))
            }

            ProtocolKind::Rdp => {
                // CRITICAL USERNAME FIX: Always prefer session.username over credential.username,
                // and never fall back to stale "root" on Windows RDP sessions!
                let raw_user = cfg
                    .username
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        cred.as_ref()
                            .map(|c| c.username.trim().to_string())
                            .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("root"))
                    })
                    .unwrap_or_default();

                let (domain, username) = match cfg
                    .options
                    .rdp_domain
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    Some(d) => (Some(d.to_string()), raw_user),
                    None => {
                        if let Some((d, u)) = raw_user.split_once('\\') {
                            (Some(d.to_string()), u.to_string())
                        } else {
                            (None, raw_user)
                        }
                    }
                };

                let password = cred
                    .as_ref()
                    .and_then(|c| c.secret.clone())
                    .unwrap_or_default();
                let port = if cfg.port == 0 { 3389 } else { cfg.port };
                let engine = if cfg.options.rdp_use_native_mstsc
                    || cfg.options.rdp_engine == "mstsc_external"
                {
                    "mstsc_external"
                } else if cfg.options.rdp_engine == "ironrdp" {
                    "ironrdp"
                } else {
                    "native_embed"
                };

                if engine == "mstsc_external" {
                    let full_user = match &domain {
                        Some(d) if !username.is_empty() => Some(format!("{d}\\{username}")),
                        _ if !username.is_empty() => Some(username.clone()),
                        _ => None,
                    };
                    proto_rdp::launch_native_mstsc(
                        &cfg.host,
                        port,
                        full_user.as_deref(),
                        cfg.options.rdp_width.max(1024),
                        cfg.options.rdp_height.max(720),
                    )?;
                    self.emit_toast(
                        ToastLevel::Success,
                        format!("已通过系统 mstsc.exe 启动 RDP: {}:{}", cfg.host, port),
                    );
                    return Ok(None);
                }

                let id = Uuid::new_v4();

                if engine == "native_embed" {
                    #[cfg(windows)]
                    {
                        let (vx, vy, vw, vh) = view_rect;
                        let init_w = vw.max(800);
                        let init_h = vh.max(560);
                        let hook_mode = cfg.options.rdp_keyboard_hook_mode.clamp(0, 2);
                        let native_cfg = proto_rdp::native_win::NativeRdpConfig {
                            host: cfg.host.clone(),
                            port,
                            username: username.clone(),
                            password,
                            domain: domain.clone(),
                            title: cfg.name.clone(),
                            width: cfg.options.rdp_width.max(1024) as u32,
                            height: cfg.options.rdp_height.max(720) as u32,
                            view_x: vx,
                            view_y: vy,
                            view_w: init_w,
                            view_h: init_h,
                            keyboard_hook_mode: hook_mode,
                        };
                        let ev_det = self.event_tx.clone();
                        let ctx_det = self.ctx.clone();
                        let on_detached = Arc::new(move |detached: bool| {
                            let _ = ev_det.send(AppEvent::RdpDetachedChanged {
                                runtime_id: id,
                                detached,
                            });
                            ctx_det.request_repaint();
                        });

                        let (desk_w, desk_h, desk_scale) =
                            proto_rdp::native_win::create_embedded_rdp_on_ui_thread(
                                id,
                                self.main_hwnd,
                                native_cfg,
                                on_detached,
                            )?;

                        return Ok(Some(RuntimeTab {
                            id,
                            session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                            title: cfg.name.clone(),
                            protocol: ProtocolKind::Rdp,
                            status: SessionStatus::Active,
                            error: None,
                            cwd: None,
                            sftp_available: false,
                            scp_fallback: false,
                            x11_active: false,
                            monitor_metrics: None,
                            backend: SessionBackend::RdpNative,
                            terminal: None,
                            rdp: Some(RdpUiState {
                                engine: "native_embed".to_string(),
                                host: cfg.host.clone(),
                                port,
                                username,
                                domain,
                                detached: false,
                                bar_hidden: false,
                                auto_fit: true,
                                zoom_percent: 100,
                                desktop_w: desk_w,
                                desktop_h: desk_h,
                                desktop_scale: desk_scale,
                                keyboard_hook_mode: hook_mode,
                                last_modifiers: egui::Modifiers::NONE,
                                last_rect_phys: (vx, vy, init_w, init_h),
                                last_monitor_dpi: proto_rdp::native_win::get_window_dpi(self.main_hwnd),
                                last_move_gen: proto_rdp::native_win::main_window_move_generation(),
                                pending_fit_at: Some(
                                    std::time::Instant::now()
                                        + std::time::Duration::from_millis(1600),
                                ),
                                initial_fit_done: false,
                                connected_at: std::time::Instant::now(),
                                last_mouse_sent: std::time::Instant::now(),
                            }),
                            gfx: None,
                            editor: None,
                        }));
                    }
                }

                // Pure-Rust IronRDP fallback engine
                let width = cfg.options.rdp_width.max(1024);
                let height = cfg.options.rdp_height.max(720);
                let host = cfg.host.clone();
                let user_clone = username.clone();
                let dom_clone = domain.clone();
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    let (frame_tx, mut frame_rx) = tokio_mpsc::channel::<GfxRectUpdate>(32);
                    let ev_f = ev_tx.clone();
                    let ctx_f = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(rect) = frame_rx.recv().await {
                            let _ = ev_f.send(AppEvent::GfxFrame {
                                runtime_id: id,
                                rect,
                            });
                            ctx_f.request_repaint();
                        }
                    });
                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match RdpSessionHandle::connect(
                        host,
                        port,
                        user_clone,
                        password,
                        dom_clone,
                        width,
                        height,
                        frame_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(h) => {
                            let dw = h.desktop_width;
                            let dh = h.desktop_height;
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::RdpIron(Arc::new(h)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: Some((dw, dh)),
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Rdp,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: None,
                    rdp: Some(RdpUiState {
                        engine: "ironrdp".to_string(),
                        host: cfg.host.clone(),
                        port,
                        username,
                        domain,
                        detached: false,
                        bar_hidden: false,
                        auto_fit: true,
                        zoom_percent: 100,
                        desktop_w: width as u32,
                        desktop_h: height as u32,
                        desktop_scale: 100,
                        keyboard_hook_mode: 1,
                        last_modifiers: egui::Modifiers::NONE,
                        last_rect_phys: (0, 0, 0, 0),
                        last_monitor_dpi: 96,
                        last_move_gen: 0,
                        pending_fit_at: None,
                        initial_fit_done: true,
                        connected_at: std::time::Instant::now(),
                        last_mouse_sent: std::time::Instant::now(),
                    }),
                    gfx: Some(GraphicalFramebuffer::new(width, height)),
                    editor: None,
                }))
            }

            ProtocolKind::Vnc => {
                let id = Uuid::new_v4();
                let host = cfg.host.clone();
                let port = if cfg.port == 0 { 5900 } else { cfg.port };
                let password = cred.and_then(|c| c.secret.clone());
                let ev_tx = self.event_tx.clone();
                let ctx = self.ctx.clone();

                self.rt.spawn(async move {
                    let (frame_tx, mut frame_rx) = tokio_mpsc::channel::<GfxRectUpdate>(32);
                    let ev_f = ev_tx.clone();
                    let ctx_f = ctx.clone();
                    tokio::spawn(async move {
                        while let Some(rect) = frame_rx.recv().await {
                            let _ = ev_f.send(AppEvent::GfxFrame {
                                runtime_id: id,
                                rect,
                            });
                            ctx_f.request_repaint();
                        }
                    });
                    let close_tx = ev_tx.clone();
                    let close_ctx = ctx.clone();
                    match VncSessionHandle::connect(
                        &host,
                        port,
                        password,
                        frame_tx,
                        Box::new(move |err| {
                            let _ = close_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: err,
                            });
                            close_ctx.request_repaint();
                        }),
                    )
                    .await
                    {
                        Ok(h) => {
                            let dw = h.desktop_width;
                            let dh = h.desktop_height;
                            let _ = ev_tx.send(AppEvent::SessionReady {
                                runtime_id: id,
                                backend: SessionBackend::Vnc(Arc::new(h)),
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                initial_cwd: None,
                                desktop_size: Some((dw, dh)),
                            });
                            ctx.request_repaint();
                        }
                        Err(e) => {
                            let _ = ev_tx.send(AppEvent::SessionClosed {
                                runtime_id: id,
                                error: Some(e.to_string()),
                            });
                            ctx.request_repaint();
                        }
                    }
                });

                Ok(Some(RuntimeTab {
                    id,
                    session_id: if cfg.id.is_empty() { None } else { Some(cfg.id.clone()) },
                    title: cfg.name.clone(),
                    protocol: ProtocolKind::Vnc,
                    status: SessionStatus::Connecting,
                    error: None,
                    cwd: None,
                    sftp_available: false,
                    scp_fallback: false,
                    x11_active: false,
                    monitor_metrics: None,
                    backend: SessionBackend::Connecting,
                    terminal: None,
                    rdp: Some(RdpUiState {
                        engine: "vnc".to_string(),
                        host: cfg.host.clone(),
                        port,
                        username: String::new(),
                        domain: None,
                        detached: false,
                        bar_hidden: false,
                        auto_fit: true,
                        zoom_percent: 100,
                        desktop_w: 1024,
                        desktop_h: 768,
                        desktop_scale: 100,
                        keyboard_hook_mode: 0,
                        last_modifiers: egui::Modifiers::NONE,
                        last_rect_phys: (0, 0, 0, 0),
                        last_monitor_dpi: 96,
                        last_move_gen: 0,
                        pending_fit_at: None,
                        initial_fit_done: true,
                        connected_at: std::time::Instant::now(),
                        last_mouse_sent: std::time::Instant::now(),
                    }),
                    gfx: Some(GraphicalFramebuffer::new(1024, 768)),
                    editor: None,
                }))
            }

            ProtocolKind::Browser => {
                if let Some(url) = cfg.options.browser_url.as_deref().filter(|s| !s.is_empty()) {
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "", url])
                        .spawn();
                }
                Ok(None)
            }
        }
    }

    pub fn write_terminal(&self, tab: &RuntimeTab, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        match &tab.backend {
            SessionBackend::Pty(h) => {
                if let Ok(guard) = h.lock() {
                    let _ = guard.write(&data);
                }
            }
            SessionBackend::Ssh(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let guard = h.read().await;
                    let _ = guard.write(data).await;
                });
            }
            SessionBackend::Telnet(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let _ = h.write(data).await;
                });
            }
            SessionBackend::Serial(h) => {
                let _ = h.write(&data);
            }
            _ => {}
        }
    }

    pub fn resize_terminal(&self, tab: &RuntimeTab, cols: u16, rows: u16) {
        match &tab.backend {
            SessionBackend::Pty(h) => {
                if let Ok(guard) = h.lock() {
                    let _ = guard.resize(cols, rows);
                }
            }
            SessionBackend::Ssh(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let guard = h.read().await;
                    let _ = guard.resize(cols, rows).await;
                });
            }
            SessionBackend::Telnet(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let _ = h.resize(cols, rows).await;
                });
            }
            _ => {}
        }
    }

    pub fn send_ironrdp_input(&self, tab: &RuntimeTab, cmd: RdpInputCmd) {
        if let SessionBackend::RdpIron(h) = &tab.backend {
            let h = h.clone();
            self.rt.spawn(async move {
                h.send_input(cmd).await;
            });
        }
    }

    pub fn send_vnc_input(&self, tab: &RuntimeTab, cmd: VncInputCmd) {
        if let SessionBackend::Vnc(h) = &tab.backend {
            let h = h.clone();
            self.rt.spawn(async move {
                h.send_input(cmd).await;
            });
        }
    }

    pub fn close_tab(&self, tab: &RuntimeTab) {
        match &tab.backend {
            SessionBackend::Pty(h) => {
                if let Ok(mut guard) = h.lock() {
                    guard.close();
                }
            }
            SessionBackend::Ssh(h) => {
                let h = h.clone();
                self.rt.spawn(async move {
                    let mut guard = h.write().await;
                    guard.close().await;
                });
            }
            SessionBackend::Telnet(h) => h.close(),
            SessionBackend::Serial(h) => h.close(),
            SessionBackend::RdpNative => {
                #[cfg(windows)]
                proto_rdp::native_win::destroy_on_ui_thread(tab.id);
            }
            SessionBackend::RdpIron(h) => h.close(),
            SessionBackend::Vnc(h) => h.close(),
            SessionBackend::Connecting => {}
        }
    }

    pub fn run_macro(&self, macro_def: &MacroDef, targets: Vec<&RuntimeTab>) {
        let steps = macro_def.steps.clone();
        // Capture lightweight write closures per backend
        let mut pty_targets = Vec::new();
        let mut ssh_targets = Vec::new();
        let mut telnet_targets = Vec::new();
        let mut serial_targets = Vec::new();

        for t in targets {
            match &t.backend {
                SessionBackend::Pty(h) => pty_targets.push(h.clone()),
                SessionBackend::Ssh(h) => ssh_targets.push(h.clone()),
                SessionBackend::Telnet(h) => telnet_targets.push(h.clone()),
                SessionBackend::Serial(h) => serial_targets.push(h.clone()),
                _ => {}
            }
        }

        self.rt.spawn(async move {
            for step in steps {
                match step {
                    MacroStep::DelayMs { ms } => {
                        tokio::time::sleep(std::time::Duration::from_millis(ms.min(60_000))).await;
                    }
                    MacroStep::SendText { text } => {
                        let bytes = text.into_bytes();
                        for h in &pty_targets {
                            if let Ok(g) = h.lock() {
                                let _ = g.write(&bytes);
                            }
                        }
                        for h in &ssh_targets {
                            let g = h.read().await;
                            let _ = g.write(bytes.clone()).await;
                        }
                        for h in &telnet_targets {
                            let _ = h.write(bytes.clone()).await;
                        }
                        for h in &serial_targets {
                            let _ = h.write(&bytes);
                        }
                    }
                    MacroStep::SendLine { text } => {
                        let mut bytes = text.into_bytes();
                        bytes.push(b'\r');
                        for h in &pty_targets {
                            if let Ok(g) = h.lock() {
                                let _ = g.write(&bytes);
                            }
                        }
                        for h in &ssh_targets {
                            let g = h.read().await;
                            let _ = g.write(bytes.clone()).await;
                        }
                        for h in &telnet_targets {
                            let _ = h.write(bytes.clone()).await;
                        }
                        for h in &serial_targets {
                            let _ = h.write(&bytes);
                        }
                    }
                }
            }
        });
    }

    // --- Async SFTP operations ---

    pub fn sftp_list(&self, tab: &RuntimeTab, path: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_list_dir(&path)
                .await
                .map(|mut list| {
                    list.sort_by(|a, b| {
                        b.is_dir
                            .cmp(&a.is_dir)
                            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    });
                    list
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpListed {
                runtime_id: id,
                path,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_read_text(&self, tab: &RuntimeTab, remote_path: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_read_text(&remote_path)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpFileLoaded {
                ssh_runtime_id: id,
                remote_path,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_write_text(
        &self,
        ssh_tab: &RuntimeTab,
        editor_tab_id: Uuid,
        remote_path: String,
        content: String,
    ) {
        let SessionBackend::Ssh(h) = &ssh_tab.backend else {
            self.emit_toast(ToastLevel::Error, "关联的 SSH 会话已断开，无法保存");
            return;
        };
        let h = h.clone();
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_write_text(&remote_path, &content)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpFileSaved {
                editor_tab_id,
                saved_content: content,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_upload(&self, tab: &RuntimeTab, local_path: String, remote_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let fname = Path::new(&local_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("upload.bin")
            .to_string();
        let remote_path = if remote_dir == "/" {
            format!("/{fname}")
        } else {
            format!("{}/{fname}", remote_dir.trim_end_matches('/'))
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_upload_file(&local_path, &remote_path)
                .await
                .map(|n| format!("上传完成: {fname} ({} B)", n))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: remote_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_download(&self, tab: &RuntimeTab, remote_path: String, local_path: String, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_download_file(&remote_path, &local_path)
                .await
                .map(|n| format!("下载完成: {} ({} B)", local_path, n))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_mkdir(&self, tab: &RuntimeTab, full_path: String, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_mkdir(&full_path)
                .await
                .map(|_| format!("已创建目录: {full_path}"))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_delete(&self, tab: &RuntimeTab, full_path: String, is_dir: bool, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_delete(&full_path, is_dir)
                .await
                .map(|_| format!("已删除: {full_path}"))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_rename(&self, tab: &RuntimeTab, old_path: String, new_path: String, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_rename(&old_path, &new_path)
                .await
                .map(|_| format!("已重命名为: {new_path}"))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn sftp_chmod(&self, tab: &RuntimeTab, path: String, mode: u32, current_dir: String) {
        let SessionBackend::Ssh(h) = &tab.backend else {
            return;
        };
        let h = h.clone();
        let id = tab.id;
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let guard = h.read().await;
            let res = guard
                .sftp_chmod(&path, mode)
                .await
                .map(|_| format!("已修改权限 {:o}: {path}", mode))
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::SftpActionDone {
                runtime_id: id,
                refresh_path: current_dir,
                message: res,
            });
            ctx.request_repaint();
        });
    }

    // --- Tunnels ---

    pub fn start_tunnel(&self, rule: TunnelRule) {
        let Ok(Some(sess)) = self.vault.get_session(&rule.session_id) else {
            self.emit_toast(ToastLevel::Error, "找不到隧道关联的 SSH 会话");
            return;
        };
        let cred = sess
            .credential_id
            .as_deref()
            .and_then(|cid| self.vault.resolve_credential(cid).ok().flatten());
        let proxy_password = self.resolve_proxy_password(&sess);
        let target = SshConnectTarget {
            config: sess.clone(),
            credential: cred,
            proxy_password,
        };
        let jump_chain = self.resolve_jump_chain(&sess);
        let rule_id = rule.id.clone();
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();

        self.rt.spawn(async move {
            let res = SshTunnelHandle::start(rule, target, jump_chain)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::TunnelStarted {
                rule_id,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    pub fn stop_tunnel(&mut self, rule_id: &str) {
        if let Some(mut h) = self.active_tunnels.remove(rule_id) {
            h.stop();
        }
    }

    pub fn tunnel_statuses(&self) -> HashMap<String, TunnelRuntimeStatus> {
        self.active_tunnels
            .iter()
            .map(|(k, v)| (k.clone(), v.status()))
            .collect()
    }

    // --- Net Tools ---

    pub fn run_port_scan(&self, host: String, ports: Vec<u16>, timeout_ms: u64) {
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let results = net_tools::scan_tcp_ports(&host, ports, timeout_ms).await;
            let _ = tx.send(AppEvent::PortScanFinished { results });
            ctx.request_repaint();
        });
    }

    pub fn start_http_server(&self, bind_host: String, port: u16, root_dir: PathBuf) {
        let tx = self.event_tx.clone();
        let ctx = self.ctx.clone();
        self.rt.spawn(async move {
            let res = BuiltinHttpServer::start(&bind_host, port, root_dir)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppEvent::HttpServerChanged { result: res });
            ctx.request_repaint();
        });
    }

    pub fn stop_http_server(&mut self) {
        if let Some(mut srv) = self.http_server.take() {
            srv.stop();
        }
    }

    pub fn http_status(&self) -> DaemonStatus {
        match &self.http_server {
            Some(s) => DaemonStatus {
                name: "HTTP Server".to_string(),
                running: true,
                bind_addr: s.bind_addr.clone(),
                root_dir: s.root_dir.to_string_lossy().to_string(),
            },
            None => DaemonStatus {
                name: "HTTP Server".to_string(),
                running: false,
                bind_addr: String::new(),
                root_dir: String::new(),
            },
        }
    }

    pub fn generate_keypair(&self, algo: &str, comment: &str) -> Result<GeneratedKeyPair> {
        net_tools::generate_ssh_keypair(algo, comment)
    }

    fn resolve_proxy_password(&self, cfg: &SessionConfig) -> Option<String> {
        cfg.options
            .proxy_credential_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|cid| self.vault.resolve_credential(cid).ok().flatten())
            .and_then(|c| c.secret.clone())
    }

    // --- JumpHost Resolution ---

    fn resolve_jump_chain(&self, cfg: &SessionConfig) -> Vec<SshConnectTarget> {
        let mut chain = Vec::new();
        let mut current = cfg.jump_host_id.clone();
        let mut visited = std::collections::HashSet::new();
        visited.insert(cfg.id.clone());

        while let Some(jid) = current {
            if jid.is_empty() || !visited.insert(jid.clone()) || chain.len() >= 5 {
                break;
            }
            if let Ok(Some(j_sess)) = self.vault.get_session(&jid) {
                let cred = j_sess
                    .credential_id
                    .as_deref()
                    .and_then(|cid| self.vault.resolve_credential(cid).ok().flatten());
                let proxy_password = self.resolve_proxy_password(&j_sess);
                current = j_sess.jump_host_id.clone();
                chain.push(SshConnectTarget {
                    config: j_sess,
                    credential: cred,
                    proxy_password,
                });
            } else {
                break;
            }
        }
        chain
    }

    // --- Save Updated RDP Password to Vault ---

    pub fn persist_rdp_password(
        &self,
        session_id: Option<&str>,
        title: &str,
        username: &str,
        password: &str,
    ) -> Result<()> {
        let Some(sid) = session_id else {
            return Ok(());
        };
        let Some(mut sess) = self.vault.get_session(sid)? else {
            return Ok(());
        };
        if !username.trim().is_empty() {
            sess.username = Some(username.trim().to_string());
        }
        let cred = self.vault.save_credential(CredentialInput {
            id: sess.credential_id.clone(),
            name: format!("RDP: {title}"),
            auth_type: AuthKind::Password,
            username: username.trim().to_string(),
            secret: Some(password.to_string()),
            key_path: None,
        })?;
        sess.credential_id = Some(cred.id);
        self.vault.save_session(sess)?;
        Ok(())
    }

    // --- Export / Import Sessions (FerrumTerm JSON & FerrumTerm .mxtsessions INI) ---

    pub fn export_sessions_json(&self, path: &Path) -> Result<usize> {
        let folders = self.vault.list_folders()?;
        let sessions = self.vault.list_sessions()?;
        let count = sessions.len();
        let bundle = SessionsBundle {
            format: "ferrumterm-sessions".to_string(),
            version: 1,
            folders,
            sessions,
        };
        let json = serde_json::to_string_pretty(&bundle)?;
        std::fs::write(path, json)?;
        Ok(count)
    }

    pub fn import_sessions_file(&self, path: &Path) -> Result<(usize, usize)> {
        let raw = std::fs::read_to_string(path)?;
        // 1. Try JSON bundle
        if let Ok(bundle) = serde_json::from_str::<SessionsBundle>(&raw) {
            let mut folder_id_map: HashMap<String, String> = HashMap::new();
            let existing_folders = self.vault.list_folders().unwrap_or_default();
            let mut imported_folders = 0usize;

            // Two passes to resolve parent_id cleanly
            for f in &bundle.folders {
                if let Some(ex) = existing_folders
                    .iter()
                    .find(|ef| ef.name == f.name && ef.parent_id == f.parent_id)
                {
                    folder_id_map.insert(f.id.clone(), ex.id.clone());
                } else {
                    let mut nf = f.clone();
                    nf.id = String::new();
                    nf.parent_id = None;
                    let saved = self.vault.save_folder(nf)?;
                    folder_id_map.insert(f.id.clone(), saved.id);
                    imported_folders += 1;
                }
            }
            for f in &bundle.folders {
                if let (Some(new_id), Some(old_pid)) = (folder_id_map.get(&f.id), &f.parent_id) {
                    if let Some(new_pid) = folder_id_map.get(old_pid) {
                        let mut nf = f.clone();
                        nf.id = new_id.clone();
                        nf.parent_id = Some(new_pid.clone());
                        let _ = self.vault.save_folder(nf);
                    }
                }
            }

            let mut imported_sessions = 0usize;
            for s in bundle.sessions {
                let mut ns = s;
                ns.id = String::new();
                ns.credential_id = None;
                ns.options.proxy_credential_id = None;
                ns.folder_id = ns
                    .folder_id
                    .and_then(|fid| folder_id_map.get(&fid).cloned());
                self.vault.save_session(ns)?;
                imported_sessions += 1;
            }
            return Ok((imported_folders, imported_sessions));
        }

        // 2. Fallback: FerrumTerm .mxtsessions INI parser!
        if raw.contains("[Bookmarks") {
            return self.import_mxtsessions_ini(&raw);
        }

        Err(anyhow!(
            "不支持的文件格式，请选择 FerrumTerm (.json) 或 INI 书签 (.ini / .mxtsessions) 文件"
        ))
    }

    fn import_mxtsessions_ini(&self, raw: &str) -> Result<(usize, usize)> {
        let mut current_folder_id: Option<String> = None;
        let mut folder_cache: HashMap<String, String> = self
            .vault
            .list_folders()
            .unwrap_or_default()
            .into_iter()
            .map(|f| (f.name.clone(), f.id))
            .collect();
        let mut imported_folders = 0usize;
        let mut imported_sessions = 0usize;

        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                current_folder_id = None;
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();

            if key.eq_ignore_ascii_case("SubRep") {
                if !val.is_empty() {
                    let mut parent_id: Option<String> = None;
                    for seg in val.split('\\').filter(|s| !s.is_empty()) {
                        let cache_key = match &parent_id {
                            Some(pid) => format!("{pid}/{seg}"),
                            None => seg.to_string(),
                        };
                        if let Some(existing_id) = folder_cache.get(&cache_key).cloned() {
                            parent_id = Some(existing_id);
                        } else if let Some(existing_id) = folder_cache.get(seg).cloned() {
                            parent_id = Some(existing_id);
                        } else {
                            let saved = self.vault.save_folder(SessionFolder {
                                id: String::new(),
                                parent_id: parent_id.clone(),
                                name: seg.to_string(),
                                icon: None,
                                sort_order: 0,
                            })?;
                            folder_cache.insert(cache_key, saved.id.clone());
                            parent_id = Some(saved.id);
                            imported_folders += 1;
                        }
                    }
                    current_folder_id = parent_id;
                }
                continue;
            }
            if key.eq_ignore_ascii_case("ImgNum") {
                continue;
            }

            // FerrumTerm session format: Name=#Icon#ProtoNum%Host%Port%User%...
            if let Some(rest) = val.strip_prefix('#') {
                if let Some((_, payload)) = rest.split_once('#') {
                    let fields: Vec<&str> = payload.split('%').collect();
                    if fields.len() >= 3 {
                        let proto_code = fields[0];
                        let host = fields.get(1).copied().unwrap_or("").trim();
                        if host.is_empty() {
                            continue;
                        }
                        let (protocol, default_port) = match proto_code {
                            "0" => (ProtocolKind::Ssh, 22u16),
                            "1" => (ProtocolKind::Telnet, 23u16),
                            "4" => (ProtocolKind::Rdp, 3389u16),
                            "5" => (ProtocolKind::Vnc, 5900u16),
                            "7" => (ProtocolKind::Sftp, 22u16),
                            "8" => (ProtocolKind::Serial, 0u16),
                            _ => continue,
                        };
                        let port = fields
                            .get(2)
                            .and_then(|p| p.parse::<u16>().ok())
                            .filter(|&p| p > 0)
                            .unwrap_or(default_port);
                        let user = fields
                            .get(3)
                            .copied()
                            .map(|u| u.trim())
                            .filter(|u| !u.is_empty())
                            .map(|u| u.to_string());

                        let mut opts = SessionOptions::default();
                        if protocol == ProtocolKind::Rdp {
                            opts.rdp_engine = "native_embed".to_string();
                        }
                        self.vault.save_session(SessionConfig {
                            id: String::new(),
                            folder_id: current_folder_id.clone(),
                            name: key.to_string(),
                            protocol,
                            host: host.to_string(),
                            port,
                            username: user,
                            credential_id: None,
                            jump_host_id: None,
                            startup_macro_id: None,
                            options: opts,
                            last_connected_at: None,
                        })?;
                        imported_sessions += 1;
                    }
                }
            }
        }

        Ok((imported_folders, imported_sessions))
    }

    pub fn shutdown_all(&mut self, tabs: &[RuntimeTab]) {
        for tab in tabs {
            self.close_tab(tab);
        }
        for (_, mut tun) in self.active_tunnels.drain() {
            tun.stop();
        }
        self.stop_http_server();
        self.x11.stop();
    }
}

/// Parses a Quick Connect string such as `root@192.168.1.10:2222`, `rdp://Admin@10.0.0.5`, etc.
pub fn parse_quick_connect(input: &str, fallback_proto: ProtocolKind) -> Option<SessionConfig> {
    let raw = input.trim();
    if raw.is_empty() {
        return None;
    }

    let (protocol, rest) = if let Some(r) = raw.strip_prefix("ssh://") {
        (ProtocolKind::Ssh, r)
    } else if let Some(r) = raw.strip_prefix("rdp://") {
        (ProtocolKind::Rdp, r)
    } else if let Some(r) = raw.strip_prefix("vnc://") {
        (ProtocolKind::Vnc, r)
    } else if let Some(r) = raw.strip_prefix("telnet://") {
        (ProtocolKind::Telnet, r)
    } else {
        (fallback_proto, raw)
    };

    let (username, host_port) = match rest.rsplit_once('@') {
        Some((u, hp)) => (Some(u.trim().to_string()).filter(|s| !s.is_empty()), hp.trim()),
        None => (None, rest.trim()),
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.trim().to_string(), p.parse::<u16>().unwrap()),
        _ => (host_port.to_string(), protocol.default_port()),
    };

    if host.is_empty() {
        return None;
    }

    let mut opts = SessionOptions::default();
    if protocol == ProtocolKind::Rdp {
        opts.rdp_engine = "native_embed".to_string();
    }

    Some(SessionConfig {
        id: String::new(),
        folder_id: None,
        name: format!("{} ({})", host, match protocol {
            ProtocolKind::Ssh => "SSH",
            ProtocolKind::Rdp => "RDP",
            ProtocolKind::Vnc => "VNC",
            ProtocolKind::Telnet => "Telnet",
            _ => "Quick",
        }),
        protocol,
        host,
        port,
        username,
        credential_id: None,
        jump_host_id: None,
        startup_macro_id: None,
        options: opts,
        last_connected_at: None,
    })
}

pub fn list_credentials_safe(vault: &VaultStore) -> Vec<CredentialMeta> {
    vault.list_credentials().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_connect_parses_ssh_and_rdp() {
        let ssh = parse_quick_connect("admin@10.0.0.8:2222", ProtocolKind::Ssh).unwrap();
        assert_eq!(ssh.protocol, ProtocolKind::Ssh);
        assert_eq!(ssh.username.as_deref(), Some("admin"));
        assert_eq!(ssh.host, "10.0.0.8");
        assert_eq!(ssh.port, 2222);

        let rdp = parse_quick_connect("rdp://Administrator@192.168.1.50", ProtocolKind::Ssh).unwrap();
        assert_eq!(rdp.protocol, ProtocolKind::Rdp);
        assert_eq!(rdp.username.as_deref(), Some("Administrator"));
        assert_eq!(rdp.host, "192.168.1.50");
        assert_eq!(rdp.port, 3389);
        assert_eq!(rdp.options.rdp_engine, "native_embed");
    }
}
