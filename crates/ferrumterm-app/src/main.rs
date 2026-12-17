#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod editor_view;
mod modals;
mod rdp_view;
mod session_mgr;
mod sidebar_panels;
mod sidebar_sessions;
mod terminal_widget;
mod theme;

use core_types::{
    CredentialMeta, MacroDef, ProtocolKind, SessionConfig, SessionFolder, SessionStatus, TunnelRule,
};
use eframe::egui::{
    self, Color32, CornerRadius, Margin, RichText, Sense, Stroke, Vec2, ViewportBuilder,
};
use editor_view::EditorAction;
use modals::{
    ActiveModal, ExportModalState, FolderFormState, ImportModalState, ModalOutcome,
    RdpPasswordFormState, SessionFormState, SftpInputModalState, SftpPromptKind,
};
use rdp_view::{NativeRdpPlacement, RdpToolbarAction};
use session_mgr::{
    parse_quick_connect, AppEvent, EditorTabState, RuntimeTab, SessionBackend, SessionManager,
    ToastLevel,
};
use sidebar_panels::{
    MacrosPanelState, SftpPanelState, SftpUiAction, ToolboxAction, ToolboxPanelState,
    TunnelsPanelState,
};
use sidebar_sessions::{SessionsSidebarState, SidebarAction};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarTab {
    Sessions,
    Sftp,
    Tunnels,
    Macros,
    Toolbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitMode {
    Single,
    TwoVert,
    TwoHoriz,
    Quad,
}

struct ToastMsg {
    level: ToastLevel,
    message: String,
    expires_at: Instant,
}

/// Software OpenGL frame pacer that prevents uncapped 500–5,000 FPS GPU meltdowns when
/// NVIDIA Control Panel overrides VSync Off or on 240–360 Hz displays with high-polling mice.
/// Adds zero latency on normal VSync-ON displays, single clicks/keypresses, or window drags.
#[derive(Default)]
struct FramePacer {
    last_frame_at: Option<Instant>,
}

impl FramePacer {
    /// Compute the target minimum frame interval for the current window and remote session state.
    fn target_interval(focused: bool, minimized: bool, active_fdp_fps: Option<u16>) -> Duration {
        if minimized {
            return Duration::from_millis(100);
        }
        if !focused {
            // Unfocused visible window (e.g. second monitor while gaming): cap to 30 FPS.
            return Duration::from_micros(33_333);
        }
        if let Some(fps) = active_fdp_fps {
            let clamped = fps.clamp(60, proto_fdp::FDP_MAX_FPS);
            return Duration::from_micros(1_000_000 / u64::from(clamped));
        }
        // Focused normal UI / SSH / RDP / VNC: cap to 60 FPS.
        Duration::from_micros(16_667)
    }

    fn sleep_duration_for(
        &self,
        now: Instant,
        min_interval: Duration,
        has_urgent_input: bool,
        in_sizemove: bool,
    ) -> Option<Duration> {
        if has_urgent_input || in_sizemove {
            return None;
        }
        let prev = self.last_frame_at?;
        let elapsed = now.saturating_duration_since(prev);
        if elapsed < min_interval {
            Some((min_interval - elapsed).min(Duration::from_millis(33)))
        } else {
            None
        }
    }

    fn pace(&mut self, min_interval: Duration, has_urgent_input: bool, in_sizemove: bool) {
        let now = Instant::now();
        if let Some(wait) = self.sleep_duration_for(now, min_interval, has_urgent_input, in_sizemove)
        {
            std::thread::sleep(wait);
        }
        self.last_frame_at = Some(Instant::now());
    }
}

struct FerrumTermApp {
    mgr: SessionManager,
    // Persisted catalog state (loaded from SQLite VaultStore)
    folders: Vec<SessionFolder>,
    sessions: Vec<SessionConfig>,
    credentials: Vec<CredentialMeta>,
    tunnels: Vec<TunnelRule>,
    macros: Vec<MacroDef>,
    // Active tabs & split panes
    tabs: HashMap<Uuid, RuntimeTab>,
    tab_order: Vec<Uuid>,
    split_mode: SplitMode,
    panes: [Option<Uuid>; 4],
    focused_pane: usize,
    multi_exec: bool,
    // UI state
    sidebar_open: bool,
    sidebar_tab: SidebarTab,
    sessions_ui: SessionsSidebarState,
    sftp_ui: SftpPanelState,
    tunnels_ui: TunnelsPanelState,
    macros_ui: MacrosPanelState,
    toolbox_ui: ToolboxPanelState,
    quick_connect_proto: ProtocolKind,
    quick_connect_input: String,
    modal: Option<ActiveModal>,
    toasts: Vec<ToastMsg>,
    is_fullscreen: bool,
    last_central_phys: (i32, i32, i32, i32),
    /// Native GL textures of closed video tabs, handed to the next one that needs them.
    video_textures: session_mgr::VideoTexturePool,
    /// Async PBO ring + sub-rect scratch shared across active FerrumDesk video tabs.
    video_uploader: session_mgr::VideoUploader,
    /// Guards against uncapped OpenGL swap loops when VSync is disabled in GPU driver settings.
    frame_pacer: FramePacer,
    pending_focus_tab: Option<Uuid>,
}

impl FerrumTermApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install_fonts_and_theme(&cc.egui_ctx);
        // Disable egui's global Ctrl+Plus / Ctrl+Minus / Ctrl+0 GUI zoom so SSH terminals
        // receive Ctrl+- / Ctrl+_ / Ctrl+0 cleanly without distorting the window scale.
        cc.egui_ctx.options_mut(|o| o.zoom_with_keyboard = false);

        let main_hwnd = extract_win32_hwnd(cc);
        #[cfg(windows)]
        {
            proto_rdp::native_win::ensure_clip_children_on_ui_thread(main_hwnd);
            let ctx_wake = cc.egui_ctx.clone();
            proto_rdp::native_win::install_main_window_hook(
                main_hwnd,
                std::sync::Arc::new(move || ctx_wake.request_repaint()),
            );
        }

        let mgr = SessionManager::new(cc.egui_ctx.clone(), main_hwnd)
            .expect("Failed to initialize FerrumTerm native session manager");

        let folders = mgr.vault.list_folders().unwrap_or_default();
        let sessions = mgr.vault.list_sessions().unwrap_or_default();
        let credentials = session_mgr::list_credentials_safe(&mgr.vault);
        let tunnels = mgr.vault.list_tunnels().unwrap_or_default();
        let macros = mgr.vault.list_macros().unwrap_or_default();

        Self {
            mgr,
            folders,
            sessions,
            credentials,
            tunnels,
            macros,
            tabs: HashMap::new(),
            tab_order: Vec::new(),
            split_mode: SplitMode::Single,
            panes: [None; 4],
            focused_pane: 0,
            multi_exec: false,
            sidebar_open: true,
            sidebar_tab: SidebarTab::Sessions,
            sessions_ui: SessionsSidebarState::default(),
            sftp_ui: SftpPanelState::default(),
            tunnels_ui: TunnelsPanelState::default(),
            macros_ui: MacrosPanelState::default(),
            toolbox_ui: ToolboxPanelState::default(),
            quick_connect_proto: ProtocolKind::Ssh,
            quick_connect_input: String::new(),
            modal: None,
            toasts: Vec::new(),
            is_fullscreen: false,
            last_central_phys: (340, 96, 1200, 760),
            video_textures: session_mgr::VideoTexturePool::default(),
            video_uploader: session_mgr::VideoUploader::default(),
            frame_pacer: FramePacer::default(),
            pending_focus_tab: None,
        }
    }

    /// Synchronize the shared visible-tab set with background event pumps and automatically
    /// drop hidden/minimized FerrumDesk sessions to 2 FPS (restoring full FPS + keyframe the
    /// instant they become visible again).
    fn sync_visibility_and_fdp_throttling(&mut self) {
        let count = self.active_pane_count();
        let visible_ids: Vec<Uuid> = self.panes[..count].iter().flatten().copied().collect();
        self.mgr.visibility.set_visible_tabs(visible_ids.iter().copied());

        let minimized = self.mgr.visibility.is_minimized();
        let now = Instant::now();
        for tab in self.tabs.values_mut() {
            if tab.protocol != ProtocolKind::FerrumDesk || tab.status != SessionStatus::Active {
                continue;
            }
            let Some(fdp) = tab.fdp.as_mut() else {
                continue;
            };
            let is_vis = !minimized && visible_ids.contains(&tab.id);
            if is_vis {
                fdp.hidden_since = None;
                fdp.throttle.restore_if_throttled();
            } else {
                let since = *fdp.hidden_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= Duration::from_millis(1500) {
                    fdp.throttle.throttle_if_needed();
                }
            }
        }
    }

    /// Highest target FPS among currently visible active FerrumDesk tabs, if any.
    fn active_visible_fdp_fps(&self) -> Option<u16> {
        let count = self.active_pane_count();
        self.panes[..count]
            .iter()
            .flatten()
            .filter_map(|id| self.tabs.get(id))
            .filter(|t| t.protocol == ProtocolKind::FerrumDesk && t.status == SessionStatus::Active)
            .filter_map(|t| t.fdp.as_ref().map(|f| f.target_fps))
            .max()
    }

    /// Pace back-to-back OpenGL frames if a driver VSync override or high-polling mouse drives
    /// swaps faster than the active refresh ceiling.
    fn pace_frame(&mut self, ctx: &egui::Context) {
        let minimized = self.mgr.visibility.is_minimized();
        let focused = self.mgr.visibility.is_foreground();
        #[cfg(windows)]
        let in_sizemove = proto_rdp::native_win::is_main_window_in_sizemove();
        #[cfg(not(windows))]
        let in_sizemove = false;

        let has_urgent_input = ctx.input(|i| {
            i.events.iter().any(|ev| {
                matches!(
                    ev,
                    egui::Event::Key { .. }
                        | egui::Event::Text(_)
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                )
            })
        });
        let active_fdp_fps = if focused && !minimized {
            self.active_visible_fdp_fps()
        } else {
            None
        };
        let min_interval = FramePacer::target_interval(focused, minimized, active_fdp_fps);
        self.frame_pacer
            .pace(min_interval, has_urgent_input, in_sizemove);
    }

    /// Upload every decoded FerrumDesk video frame that arrived since the last pass straight
    /// from the reader's buffer into its tab's inactive double-buffered native GL texture via
    /// async PBO sub-rect upload.
    fn upload_video_frames(&mut self, frame: &mut eframe::Frame) {
        if self.mgr.visibility.is_minimized() {
            return;
        }
        // Only tabs that are on screen get GPU time; a hidden tab keeps its newest frame until
        // it is shown again.
        let count = self.active_pane_count();
        let pending: Vec<Uuid> = self.panes[..count]
            .iter()
            .flatten()
            .filter(|id| {
                self.tabs.get(id).is_some_and(|tab| {
                    tab.gfx
                        .as_ref()
                        .is_some_and(|gfx| gfx.pending_video.is_some())
                })
            })
            .copied()
            .collect();
        if pending.is_empty() {
            return;
        }
        // Without a GL context the frames stay pending and are blitted into the tile framebuffer.
        let Some(gl) = frame.gl().cloned() else {
            return;
        };
        let pool = self.video_textures.clone();
        for id in pending {
            let Some(gfx) = self.tabs.get_mut(&id).and_then(|tab| tab.gfx.as_mut()) else {
                continue;
            };
            gfx.upload_video(&gl, &pool, &mut self.video_uploader, &mut |width, height| {
                let native = session_mgr::create_video_texture(&gl, width, height)?;
                Some((frame.register_native_glow_texture(native), native))
            });
        }
    }

    fn reload_catalog(&mut self) {
        self.folders = self.mgr.vault.list_folders().unwrap_or_default();
        self.sessions = self.mgr.vault.list_sessions().unwrap_or_default();
        self.credentials = session_mgr::list_credentials_safe(&self.mgr.vault);
        self.tunnels = self.mgr.vault.list_tunnels().unwrap_or_default();
        self.macros = self.mgr.vault.list_macros().unwrap_or_default();
    }

    fn push_toast(&mut self, level: ToastLevel, message: impl Into<String>) {
        self.toasts.push(ToastMsg {
            level,
            message: message.into(),
            expires_at: Instant::now() + Duration::from_secs(4),
        });
        if self.toasts.len() > 5 {
            self.toasts.remove(0);
        }
    }

    fn active_pane_count(&self) -> usize {
        match self.split_mode {
            SplitMode::Single => 1,
            SplitMode::TwoVert | SplitMode::TwoHoriz => 2,
            SplitMode::Quad => 4,
        }
    }

    fn active_tab_id(&self) -> Option<Uuid> {
        self.panes
            .get(self.focused_pane)
            .copied()
            .flatten()
            .or_else(|| self.tab_order.last().copied())
    }

    fn insert_and_focus_tab(&mut self, tab: RuntimeTab) {
        let id = tab.id;
        self.tabs.insert(id, tab);
        self.tab_order.push(id);

        let count = self.active_pane_count();
        // Put in first empty pane if split mode, else active pane
        let mut slot = self.focused_pane.min(count - 1);
        for i in 0..count {
            if self.panes[i].is_none() {
                slot = i;
                break;
            }
        }
        self.panes[slot] = Some(id);
        self.focused_pane = slot;
        self.pending_focus_tab = Some(id);
    }

    fn focus_tab(&mut self, id: Uuid) {
        let count = self.active_pane_count();
        for i in 0..count {
            if self.panes[i] == Some(id) {
                self.focused_pane = i;
                self.pending_focus_tab = Some(id);
                return;
            }
        }
        let slot = self.focused_pane.min(count - 1);
        self.panes[slot] = Some(id);
        self.pending_focus_tab = Some(id);
    }

    fn close_tab_by_id(&mut self, id: Uuid) {
        if let Some(tab) = self.tabs.remove(&id) {
            self.mgr.close_tab(&tab);
        }
        self.tab_order.retain(|&x| x != id);
        for pane in &mut self.panes {
            if *pane == Some(id) {
                *pane = self.tab_order.last().copied();
            }
        }
        if self.sftp_ui.active_ssh_id == Some(id) {
            self.sftp_ui.active_ssh_id = None;
            self.sftp_ui.entries.clear();
        }
    }

    fn connect_session_config(&mut self, cfg: &SessionConfig) {
        // In single-pane mode, hide any currently visible embedded RDP in the target pane
        // BEFORE creating a new MsTscAx control so two active controls never overlap during Connect().
        #[cfg(windows)]
        if cfg.protocol == ProtocolKind::Rdp && self.split_mode == SplitMode::Single {
            if let Some(prev_id) = self.panes.get(self.focused_pane).copied().flatten() {
                if let Some(prev_tab) = self.tabs.get(&prev_id) {
                    if matches!(prev_tab.backend, SessionBackend::RdpNative) {
                        proto_rdp::native_win::set_viewport_on_ui_thread(
                            prev_id, 0, 0, 0, 0, false, 100, false, 0,
                        );
                    }
                }
            }
        }
        match self
            .mgr
            .open_session(cfg, 110, 32, self.last_central_phys)
        {
            Ok(Some(tab)) => {
                self.insert_and_focus_tab(tab);
                self.reload_catalog();
            }
            Ok(None) => {}
            Err(e) => {
                self.push_toast(ToastLevel::Error, format!("连接失败: {e}"));
            }
        }
    }

    fn open_default_local_terminal(&mut self) {
        if let Some(prof) = self.mgr.local_shells.first().cloned() {
            match self.mgr.open_local_shell(&prof, 110, 32) {
                Ok(tab) => self.insert_and_focus_tab(tab),
                Err(e) => self.push_toast(ToastLevel::Error, format!("打开本地终端失败: {e}")),
            }
        }
    }

    fn drain_events(&mut self) {
        let mut sftp_follow_req: Option<(Uuid, String)> = None;

        while let Ok(ev) = self.mgr.event_rx.try_recv() {
            match ev {
                AppEvent::TerminalBytes {
                    runtime_id,
                    bytes,
                    detected_cwd,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(term) = tab.terminal.as_mut() {
                            term.parser.process(&bytes);
                        }
                        if let Some(cwd) = detected_cwd {
                            tab.cwd = Some(cwd.clone());
                            if tab.sftp_available
                                && self.sftp_ui.follow_terminal_cwd
                                && self.sftp_ui.active_ssh_id == Some(runtime_id)
                                && self.sftp_ui.current_path != cwd
                            {
                                sftp_follow_req = Some((runtime_id, cwd));
                            }
                        }
                    }
                }
                AppEvent::SessionReady {
                    runtime_id,
                    backend,
                    sftp_available,
                    scp_fallback,
                    x11_active,
                    initial_cwd,
                    desktop_size,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        tab.backend = backend;
                        tab.status = SessionStatus::Active;
                        tab.error = None;
                        tab.sftp_available = sftp_available;
                        tab.scp_fallback = scp_fallback;
                        tab.x11_active = x11_active;
                        if let Some(cwd) = initial_cwd.clone() {
                            tab.cwd = Some(cwd);
                        }
                        if let Some((dw, dh)) = desktop_size {
                            if let Some(rdp) = tab.rdp.as_mut() {
                                rdp.desktop_w = dw as u32;
                                rdp.desktop_h = dh as u32;
                            }
                            if let Some(gfx) = tab.gfx.as_mut() {
                                if gfx.width != dw || gfx.height != dh {
                                    *gfx = session_mgr::GraphicalFramebuffer::new(dw, dh);
                                }
                            }
                        }
                        if sftp_available && self.active_tab_id() == Some(runtime_id) {
                            let p = initial_cwd.unwrap_or_else(|| "/".to_string());
                            sftp_follow_req = Some((runtime_id, p));
                        }
                    }
                }
                AppEvent::SessionClosed { runtime_id, error } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        tab.status = if error.is_some() {
                            SessionStatus::Error
                        } else {
                            SessionStatus::Disconnected
                        };
                        if let Some(ref e) = error {
                            tab.error = Some(e.clone());
                            if let Some(term) = tab.terminal.as_mut() {
                                let msg = format!("\r\n\x1b[1;31m[会话断开] {e}\x1b[0m\r\n");
                                term.parser.process(msg.as_bytes());
                            }
                        } else if let Some(term) = tab.terminal.as_mut() {
                            term.parser.process("\r\n\x1b[33m[会话已关闭]\x1b[0m\r\n".as_bytes());
                        }
                    }
                }
                AppEvent::MonitorMetrics {
                    runtime_id,
                    metrics,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        tab.monitor_metrics = Some(metrics);
                    }
                }
                AppEvent::GfxFrame { runtime_id, rect } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(gfx) = tab.gfx.as_mut() {
                            gfx.apply_rect(&rect);
                        }
                    }
                }
                AppEvent::FdpConnected { runtime_id, hello } => {
                    let mut toast_msg = None;
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        let primary = hello
                            .displays
                            .iter()
                            .find(|d| d.is_primary)
                            .or_else(|| hello.displays.first())
                            .cloned();
                        if let Some(ref d) = primary {
                            if let Some(rdp) = tab.rdp.as_mut() {
                                rdp.desktop_w = u32::from(d.width);
                                rdp.desktop_h = u32::from(d.height);
                            }
                            if let Some(gfx) = tab.gfx.as_mut() {
                                if d.width > 0 && d.height > 0 && (gfx.width != d.width || gfx.height != d.height) {
                                    *gfx = session_mgr::GraphicalFramebuffer::new(d.width, d.height);
                                }
                            }
                        }
                        let supports_resize = hello
                            .negotiated_capabilities
                            .contains(proto_fdp::Capabilities::DYNAMIC_RESIZE);
                        let is_virtual = hello
                            .negotiated_capabilities
                            .contains(proto_fdp::Capabilities::VIRTUAL_DISPLAY)
                            || hello.backend_name.contains("virtual");
                        if let Some(rdp) = tab.rdp.as_mut() {
                            rdp.auto_fit = is_virtual && supports_resize;
                        }
                        if let Some(fdp) = tab.fdp.as_mut() {
                            fdp.backend_name = hello.backend_name.clone();
                            fdp.desktop_env = hello.desktop_env.clone();
                            fdp.display_server = hello.display_server.clone();
                            fdp.hostname = hello.hostname.clone();
                            fdp.os_pretty_name = hello.os_pretty_name.clone();
                            fdp.displays = hello.displays.clone();
                            fdp.active_display_id = primary.map(|d| d.id).unwrap_or(0);
                            fdp.supports_dynamic_resize = supports_resize;
                            fdp.is_virtual_session = is_virtual;
                            fdp.all_black_frames = 0;
                        }
                        toast_msg = Some(format!(
                            "FerrumDesk 已连接: {} ({} · {})",
                            if hello.hostname.is_empty() {
                                tab.title.as_str()
                            } else {
                                hello.hostname.as_str()
                            },
                            hello.backend_name,
                            if hello.desktop_env.is_empty() {
                                hello.display_server.as_str()
                            } else {
                                hello.desktop_env.as_str()
                            }
                        ));
                    }
                    if let Some(msg) = toast_msg {
                        self.push_toast(ToastLevel::Success, msg);
                    }
                }
                AppEvent::FdpTileBatch {
                    runtime_id,
                    display_id,
                    desktop_w,
                    desktop_h,
                    tiles,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(gfx) = tab.gfx.as_mut() {
                            gfx.apply_fdp_tiles(desktop_w, desktop_h, &tiles);
                        }
                        if desktop_w > 0 && desktop_h > 0 {
                            if let Some(rdp) = tab.rdp.as_mut() {
                                rdp.desktop_w = u32::from(desktop_w);
                                rdp.desktop_h = u32::from(desktop_h);
                            }
                        }
                        if let Some(fdp) = tab.fdp.as_mut() {
                            if fdp.active_display_id == 0 && display_id != 0 {
                                fdp.active_display_id = display_id;
                            }
                            if let Some(gfx) = tab.gfx.as_ref() {
                                let has_visible_pixel = gfx
                                    .rgba
                                    .chunks_exact(4)
                                    .step_by(64)
                                    .any(|p| p[0] != 0 || p[1] != 0 || p[2] != 0);
                                if has_visible_pixel {
                                    fdp.all_black_frames = 0;
                                } else {
                                    fdp.all_black_frames = fdp.all_black_frames.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                AppEvent::FdpVideoFrame {
                    runtime_id,
                    display_id,
                    width,
                    height,
                    frame,
                    dirty_rect,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(gfx) = tab.gfx.as_mut() {
                            // Kept for the GPU upload in `upload_video_frames`. A frame that has
                            // not been uploaded yet is replaced, unioning its dirty rect and
                            // returning its buffer.
                            gfx.set_video_frame(width, height, frame, dirty_rect);
                        }
                        if width > 0 && height > 0 {
                            if let Some(rdp) = tab.rdp.as_mut() {
                                rdp.desktop_w = u32::from(width);
                                rdp.desktop_h = u32::from(height);
                            }
                        }
                        if let Some(fdp) = tab.fdp.as_mut() {
                            if fdp.active_display_id == 0 && display_id != 0 {
                                fdp.active_display_id = display_id;
                            }
                            fdp.all_black_frames = 0;
                        }
                    }
                }
                AppEvent::FdpCursor { runtime_id, cursor } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(fdp) = tab.fdp.as_mut() {
                            fdp.cursor_visible = cursor.visible;
                            fdp.cursor_pos = (cursor.x, cursor.y);
                            if !cursor.rgba.is_empty() && cursor.width > 0 && cursor.height > 0 {
                                fdp.cursor_size = (cursor.width, cursor.height);
                                fdp.cursor_hotspot = (cursor.hotspot_x, cursor.hotspot_y);
                                fdp.cursor_rgba = cursor.rgba;
                                fdp.cursor_dirty = true;
                            }
                        }
                    }
                }
                AppEvent::FdpTopology {
                    runtime_id,
                    displays,
                    active_display_id,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(fdp) = tab.fdp.as_mut() {
                            fdp.displays = displays;
                            if let Some(aid) = active_display_id {
                                fdp.active_display_id = aid;
                            }
                        }
                    }
                }
                AppEvent::FdpClipboard { runtime_id, text } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        let should_apply = tab
                            .fdp
                            .as_ref()
                            .map(|f| f.last_remote_clipboard != text)
                            .unwrap_or(true);
                        if should_apply {
                            if let Some(fdp) = tab.fdp.as_mut() {
                                fdp.last_remote_clipboard = text.clone();
                            }
                            if let Ok(mut cb) = arboard::Clipboard::new() {
                                let _ = cb.set_text(text);
                            }
                        }
                    }
                }
                AppEvent::FdpStats { runtime_id, stats } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(fdp) = tab.fdp.as_mut() {
                            fdp.stats_fps_x10 = stats.fps_x10;
                            fdp.stats_kbps = stats.kbps;
                            fdp.stats_capture_us = stats.capture_us;
                            fdp.stats_encode_us = stats.encode_us;
                            fdp.stats_dirty_pct = stats.dirty_tile_ratio_pct;
                            fdp.stats_encoder = stats.encoder_name;
                            if !stats.backend_name.is_empty() {
                                fdp.backend_name = stats.backend_name;
                            }
                        }
                    }
                }
                AppEvent::FdpNotice {
                    runtime_id,
                    fatal,
                    message,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(fdp) = tab.fdp.as_mut() {
                            if fdp.server_notices.len() >= 16 {
                                fdp.server_notices.remove(0);
                            }
                            fdp.server_notices.push(message.clone());
                        }
                        if fatal {
                            tab.error = Some(message.clone());
                        }
                    }
                    if fatal {
                        self.push_toast(ToastLevel::Error, message);
                    } else {
                        self.push_toast(ToastLevel::Warn, message);
                    }
                }
                AppEvent::RdpDetachedChanged {
                    runtime_id,
                    detached,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(rdp) = tab.rdp.as_mut() {
                            rdp.detached = detached;
                        }
                    }
                }
                AppEvent::SftpListed {
                    runtime_id,
                    path,
                    result,
                } => {
                    if self.sftp_ui.active_ssh_id == Some(runtime_id) {
                        self.sftp_ui.loading = false;
                        match result {
                            Ok(entries) => {
                                self.sftp_ui.current_path = path.clone();
                                self.sftp_ui.path_input = path;
                                self.sftp_ui.entries = entries;
                                self.sftp_ui.error = None;
                            }
                            Err(e) => {
                                self.sftp_ui.error = Some(e);
                            }
                        }
                    }
                }
                AppEvent::SftpFileLoaded {
                    ssh_runtime_id,
                    remote_path,
                    result,
                } => match result {
                    Ok(content) => {
                        // Reuse existing editor tab if already open for same file
                        let existing_id = self.tabs.values().find_map(|t| {
                            t.editor.as_ref().and_then(|ed| {
                                if ed.ssh_runtime_id == ssh_runtime_id
                                    && ed.remote_path == remote_path
                                {
                                    Some(t.id)
                                } else {
                                    None
                                }
                            })
                        });
                        if let Some(eid) = existing_id {
                            if let Some(t) = self.tabs.get_mut(&eid) {
                                if let Some(ed) = t.editor.as_mut() {
                                    ed.original_text = content.clone();
                                    ed.content = content;
                                }
                            }
                            self.focus_tab(eid);
                        } else {
                            let fname = remote_path
                                .rsplit('/')
                                .next()
                                .unwrap_or(&remote_path)
                                .to_string();
                            let tab = RuntimeTab {
                                id: Uuid::new_v4(),
                                session_id: None,
                                title: format!("编辑: {fname}"),
                                protocol: ProtocolKind::Sftp,
                                status: SessionStatus::Active,
                                error: None,
                                cwd: None,
                                sftp_available: false,
                                scp_fallback: false,
                                x11_active: false,
                                monitor_metrics: None,
                                backend: SessionBackend::Connecting,
                                terminal: None,
                                rdp: None,
                                fdp: None,
                                gfx: None,
                                editor: Some(EditorTabState {
                                    ssh_runtime_id,
                                    remote_path,
                                    original_text: content.clone(),
                                    content,
                                    show_diff: false,
                                    saving: false,
                                }),
                            };
                            self.insert_and_focus_tab(tab);
                        }
                    }
                    Err(e) => {
                        self.push_toast(ToastLevel::Error, format!("打开远程文件失败: {e}"));
                    }
                },
                AppEvent::SftpFileSaved {
                    editor_tab_id,
                    saved_content,
                    result,
                } => {
                    if let Some(tab) = self.tabs.get_mut(&editor_tab_id) {
                        if let Some(ed) = tab.editor.as_mut() {
                            ed.saving = false;
                            if result.is_ok() {
                                ed.original_text = saved_content;
                            }
                        }
                    }
                    match result {
                        Ok(()) => self.push_toast(ToastLevel::Success, "远程文件已保存"),
                        Err(e) => self.push_toast(ToastLevel::Error, format!("保存失败: {e}")),
                    }
                }
                AppEvent::SftpActionDone {
                    runtime_id,
                    refresh_path,
                    message,
                } => {
                    match message {
                        Ok(msg) => self.push_toast(ToastLevel::Success, msg),
                        Err(e) => self.push_toast(ToastLevel::Error, e),
                    }
                    if let Some(tab) = self.tabs.get(&runtime_id) {
                        self.mgr.sftp_list(tab, refresh_path);
                    }
                }
                AppEvent::TunnelStarted { rule_id, result } => match result {
                    Ok(handle) => {
                        self.mgr.active_tunnels.insert(rule_id, handle);
                        self.push_toast(ToastLevel::Success, "SSH 隧道已启动");
                    }
                    Err(e) => self.push_toast(ToastLevel::Error, format!("启动隧道失败: {e}")),
                },
                AppEvent::PortScanFinished { results } => {
                    self.toolbox_ui.scanning = false;
                    let open_cnt = results.iter().filter(|r| r.open).count();
                    self.toolbox_ui.scan_results = results;
                    self.push_toast(
                        ToastLevel::Info,
                        format!("端口扫描完成，发现 {open_cnt} 个开放端口"),
                    );
                }
                AppEvent::HttpServerChanged { result } => match result {
                    Ok(srv) => {
                        let addr = srv.bind_addr.clone();
                        self.mgr.http_server = Some(srv);
                        self.push_toast(ToastLevel::Success, format!("HTTP 文件服务运行于 http://{addr}"));
                    }
                    Err(e) => self.push_toast(ToastLevel::Error, format!("启动 HTTP 失败: {e}")),
                },
                AppEvent::X11StatusUpdated(st) => {
                    self.mgr.x11_status = st;
                }
                AppEvent::Toast { level, message } => {
                    self.push_toast(level, message);
                }
            }
        }

        if let Some((rid, path)) = sftp_follow_req {
            if let Some(tab) = self.tabs.get(&rid) {
                self.sftp_ui.active_ssh_id = Some(rid);
                self.sftp_ui.current_path = path.clone();
                self.sftp_ui.path_input = path.clone();
                self.sftp_ui.loading = true;
                self.mgr.sftp_list(tab, path);
            }
        }

        let now = Instant::now();
        self.toasts.retain(|t| t.expires_at > now);
    }

    fn handle_sidebar_actions(&mut self, actions: Vec<SidebarAction>) {
        for act in actions {
            match act {
                SidebarAction::ConnectSession(cfg) => self.connect_session_config(&cfg),
                SidebarAction::OpenLocalShell(prof) => {
                    match self.mgr.open_local_shell(&prof, 110, 32) {
                        Ok(tab) => self.insert_and_focus_tab(tab),
                        Err(e) => self.push_toast(ToastLevel::Error, format!("打开终端失败: {e}")),
                    }
                }
                SidebarAction::NewSession { folder_id } => {
                    self.modal = Some(ActiveModal::SessionForm(SessionFormState::new_blank(
                        folder_id,
                    )));
                }
                SidebarAction::EditSession(cfg) => {
                    self.modal = Some(ActiveModal::SessionForm(SessionFormState::from_existing(
                        &cfg,
                    )));
                }
                SidebarAction::DuplicateSession(mut cfg) => {
                    cfg.id = String::new();
                    cfg.name = format!("{} (副本)", cfg.name);
                    if self.mgr.vault.save_session(cfg).is_ok() {
                        self.reload_catalog();
                        self.push_toast(ToastLevel::Success, "会话已复制");
                    }
                }
                SidebarAction::DeleteSession(id) => {
                    if self.mgr.vault.delete_session(&id).is_ok() {
                        self.reload_catalog();
                        self.push_toast(ToastLevel::Info, "会话已删除");
                    }
                }
                SidebarAction::MoveSession {
                    session_id,
                    folder_id,
                } => {
                    if let Ok(Some(mut s)) = self.mgr.vault.get_session(&session_id) {
                        s.folder_id = folder_id;
                        if self.mgr.vault.save_session(s).is_ok() {
                            self.reload_catalog();
                            self.push_toast(ToastLevel::Success, "已移动会话到目标群组");
                        }
                    }
                }
                SidebarAction::NewFolder { parent_id } => {
                    self.modal = Some(ActiveModal::FolderForm(FolderFormState {
                        editing_id: None,
                        parent_id,
                        name: String::new(),
                    }));
                }
                SidebarAction::RenameFolder(f) => {
                    self.modal = Some(ActiveModal::FolderForm(FolderFormState {
                        editing_id: Some(f.id),
                        parent_id: f.parent_id,
                        name: f.name,
                    }));
                }
                SidebarAction::DeleteFolder(id) => {
                    // Also reparent direct child folders to root before deleting
                    let children: Vec<SessionFolder> = self
                        .folders
                        .iter()
                        .filter(|f| f.parent_id.as_deref() == Some(id.as_str()))
                        .cloned()
                        .collect();
                    for mut c in children {
                        c.parent_id = None;
                        let _ = self.mgr.vault.save_folder(c);
                    }
                    if self.mgr.vault.delete_folder(&id).is_ok() {
                        self.reload_catalog();
                        self.push_toast(ToastLevel::Info, "群组已删除（组内主机已保留在根目录）");
                    }
                }
                SidebarAction::ImportSessionsFromFile => {
                    self.modal = Some(ActiveModal::ImportModal(ImportModalState::default()));
                }
                SidebarAction::ExportAllSessionsToFile => {
                    self.modal = Some(ActiveModal::ExportModal(ExportModalState::new(None)));
                }
                SidebarAction::ExportFolderToFile(folder_id) => {
                    self.modal = Some(ActiveModal::ExportModal(ExportModalState::new(Some(
                        folder_id,
                    ))));
                }
                SidebarAction::ImportSshConfig => match self.mgr.vault.import_ssh_config(None) {
                    Ok(list) => {
                        self.reload_catalog();
                        self.push_toast(
                            ToastLevel::Success,
                            format!("从 ~/.ssh/config 导入了 {} 个 SSH 主机", list.len()),
                        );
                    }
                    Err(e) => self.push_toast(ToastLevel::Error, format!("导入失败: {e}")),
                },
            }
        }
    }

    fn handle_sftp_actions(&mut self, actions: Vec<SftpUiAction>) {
        for act in actions {
            match act {
                SftpUiAction::ListDir { runtime_id, path } => {
                    if let Some(tab) = self.tabs.get(&runtime_id) {
                        self.mgr.sftp_list(tab, path);
                    }
                }
                SftpUiAction::OpenEditor {
                    runtime_id,
                    remote_path,
                } => {
                    if let Some(tab) = self.tabs.get(&runtime_id) {
                        self.mgr.sftp_read_text(tab, remote_path);
                    }
                }
                SftpUiAction::UploadFile {
                    runtime_id,
                    remote_dir,
                } => {
                    if let Some(local) = rfd::FileDialog::new().pick_file() {
                        if let Some(tab) = self.tabs.get(&runtime_id) {
                            self.mgr.sftp_upload(
                                tab,
                                local.to_string_lossy().to_string(),
                                remote_dir,
                            );
                        }
                    }
                }
                SftpUiAction::DownloadFile { runtime_id, entry } => {
                    if let Some(local) = rfd::FileDialog::new()
                        .set_file_name(&entry.name)
                        .save_file()
                    {
                        if let Some(tab) = self.tabs.get(&runtime_id) {
                            self.mgr.sftp_download(
                                tab,
                                entry.path,
                                local.to_string_lossy().to_string(),
                                self.sftp_ui.current_path.clone(),
                            );
                        }
                    }
                }
                SftpUiAction::PromptMkdir {
                    runtime_id,
                    current_dir,
                } => {
                    self.modal = Some(ActiveModal::SftpInput(SftpInputModalState {
                        runtime_id,
                        kind: SftpPromptKind::Mkdir { current_dir },
                        value: String::new(),
                    }));
                }
                SftpUiAction::PromptRename {
                    runtime_id,
                    entry,
                    current_dir,
                } => {
                    self.modal = Some(ActiveModal::SftpInput(SftpInputModalState {
                        runtime_id,
                        kind: SftpPromptKind::Rename {
                            old_path: entry.path.clone(),
                            current_dir,
                        },
                        value: entry.path,
                    }));
                }
                SftpUiAction::PromptChmod {
                    runtime_id,
                    entry,
                    current_dir,
                } => {
                    self.modal = Some(ActiveModal::SftpInput(SftpInputModalState {
                        runtime_id,
                        kind: SftpPromptKind::Chmod {
                            path: entry.path,
                            current_dir,
                        },
                        value: format!("{:o}", entry.mode & 0o777),
                    }));
                }
                SftpUiAction::DeleteEntry {
                    runtime_id,
                    entry,
                    current_dir,
                } => {
                    if let Some(tab) = self.tabs.get(&runtime_id) {
                        self.mgr
                            .sftp_delete(tab, entry.path, entry.is_dir, current_dir);
                    }
                }
            }
        }
    }

    fn handle_modal_outcome(&mut self, outcome: ModalOutcome, mut active_modal: ActiveModal) {
        match outcome {
            ModalOutcome::None => {}
            ModalOutcome::Close => {
                self.modal = None;
            }
            ModalOutcome::SaveSession {
                mut config,
                new_cred,
                new_proxy_cred,
                connect_now,
            } => {
                if let Some(cred_in) = new_cred {
                    match self.mgr.vault.save_credential(cred_in) {
                        Ok(meta) => {
                            config.credential_id = Some(meta.id);
                        }
                        Err(e) => {
                            self.push_toast(ToastLevel::Error, format!("保存凭据失败: {e}"));
                            return;
                        }
                    }
                }
                if let Some(p_cred_in) = new_proxy_cred {
                    match self.mgr.vault.save_credential(p_cred_in) {
                        Ok(meta) => {
                            config.options.proxy_credential_id = Some(meta.id);
                        }
                        Err(e) => {
                            self.push_toast(ToastLevel::Error, format!("保存代理密码失败: {e}"));
                            return;
                        }
                    }
                }
                match self.mgr.vault.save_session(config) {
                    Ok(saved) => {
                        self.modal = None;
                        self.reload_catalog();
                        self.push_toast(ToastLevel::Success, format!("会话已保存: {}", saved.name));
                        if connect_now {
                            self.connect_session_config(&saved);
                        }
                    }
                    Err(e) => self.push_toast(ToastLevel::Error, format!("保存会话失败: {e}")),
                }
            }
            ModalOutcome::SaveFolder(folder) => match self.mgr.vault.save_folder(folder) {
                Ok(saved) => {
                    self.modal = None;
                    self.reload_catalog();
                    self.push_toast(ToastLevel::Success, format!("群组已保存: {}", saved.name));
                }
                Err(e) => self.push_toast(ToastLevel::Error, format!("保存群组失败: {e}")),
            },
            ModalOutcome::ApplyRdpPassword {
                runtime_id,
                session_id,
                title,
                username,
                domain,
                password,
                save_to_vault,
            } => {
                self.modal = None;
                if save_to_vault {
                    let _ = self.mgr.persist_rdp_password(
                        session_id.as_deref(),
                        &title,
                        &username,
                        &password,
                    );
                    self.reload_catalog();
                }
                #[cfg(windows)]
                {
                    if let Some(tab) = self.tabs.get_mut(&runtime_id) {
                        if let Some(rdp) = tab.rdp.as_mut() {
                            if !username.is_empty() {
                                rdp.username = username.clone();
                            }
                            rdp.domain = if domain.is_empty() {
                                None
                            } else {
                                Some(domain.clone())
                            };
                        }
                        if matches!(tab.backend, SessionBackend::RdpNative) {
                            match proto_rdp::native_win::reconnect_on_ui_thread(
                                runtime_id,
                                Some(username),
                                Some(password),
                                Some(domain),
                            ) {
                                Ok(()) => self.push_toast(ToastLevel::Success, "已使用新凭据重连 RDP"),
                                Err(e) => self.push_toast(ToastLevel::Error, format!("RDP 重连失败: {e}")),
                            }
                        }
                    }
                }
            }
            ModalOutcome::ApplySftpPrompt {
                runtime_id,
                kind,
                value,
            } => {
                self.modal = None;
                if let Some(tab) = self.tabs.get(&runtime_id) {
                    match kind {
                        SftpPromptKind::Mkdir { current_dir } => {
                            let full = if value.starts_with('/') {
                                value
                            } else if current_dir == "/" {
                                format!("/{value}")
                            } else {
                                format!("{}/{value}", current_dir.trim_end_matches('/'))
                            };
                            self.mgr.sftp_mkdir(tab, full, current_dir);
                        }
                        SftpPromptKind::Rename {
                            old_path,
                            current_dir,
                        } => {
                            let new_path = if value.starts_with('/') {
                                value
                            } else if current_dir == "/" {
                                format!("/{value}")
                            } else {
                                format!("{}/{value}", current_dir.trim_end_matches('/'))
                            };
                            self.mgr.sftp_rename(tab, old_path, new_path, current_dir);
                        }
                        SftpPromptKind::Chmod { path, current_dir } => {
                            if let Ok(mode) = u32::from_str_radix(&value, 8) {
                                self.mgr.sftp_chmod(tab, path, mode, current_dir);
                            } else {
                                self.push_toast(ToastLevel::Error, "请输入有效的八进制权限 (如 755)");
                            }
                        }
                    }
                }
            }
            ModalOutcome::ApplyMasterPassword {
                is_unlock,
                password,
            } => {
                if is_unlock {
                    match self.mgr.vault.unlock_with_master_password(&password) {
                        Ok(true) => {
                            self.modal = None;
                            self.push_toast(ToastLevel::Success, "凭证保险库已解锁");
                        }
                        Ok(false) => {
                            self.modal = Some(active_modal);
                            self.push_toast(ToastLevel::Error, "主密码错误，请重试");
                        }
                        Err(e) => {
                            self.modal = Some(active_modal);
                            self.push_toast(ToastLevel::Error, format!("解锁失败: {e}"));
                        }
                    }
                } else {
                    match self.mgr.vault.set_master_password(&password) {
                        Ok(()) => {
                            self.modal = None;
                            self.push_toast(ToastLevel::Success, "保险库主密码已启用 (Argon2id)");
                        }
                        Err(e) => {
                            self.modal = Some(active_modal);
                            self.push_toast(ToastLevel::Error, format!("设置失败: {e}"));
                        }
                    }
                }
            }
            ModalOutcome::RunExport { options } => {
                let default_name = format!(
                    "ferrumterm-backup-{}.json",
                    chrono::Local::now().format("%Y%m%d")
                );
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name(&default_name)
                    .add_filter("FerrumTerm Backup JSON", &["json"])
                    .save_file()
                {
                    match self.mgr.vault.export_bundle_to_file(&path, &options) {
                        Ok(s) => {
                            self.modal = None;
                            let cred_part = if s.credentials > 0 {
                                format!("、{} 条加密凭据", s.credentials)
                            } else {
                                String::new()
                            };
                            self.push_toast(
                                ToastLevel::Success,
                                format!(
                                    "导出成功：{} 个群组、{} 个会话{cred_part} -> {}",
                                    s.folders,
                                    s.sessions,
                                    path.display()
                                ),
                            );
                        }
                        Err(e) => {
                            if let ActiveModal::ExportModal(ref mut form) = active_modal {
                                form.error_msg = Some(format!("导出失败: {e}"));
                            }
                            self.modal = Some(active_modal);
                        }
                    }
                } else {
                    // User cancelled the Save dialog -> keep modal open with their settings
                    self.modal = Some(active_modal);
                }
            }
            ModalOutcome::RunImport {
                path,
                policy,
                backup_password,
            } => {
                match self.mgr.vault.import_from_file(
                    &path,
                    policy,
                    backup_password.as_deref(),
                ) {
                    Ok(s) => {
                        self.modal = None;
                        self.reload_catalog();
                        let mut parts = vec![
                            format!("新增 {} 个群组", s.folders_created),
                            format!("导入 {} 个会话", s.sessions_imported),
                        ];
                        if s.sessions_updated > 0 {
                            parts.push(format!("更新 {} 个", s.sessions_updated));
                        }
                        if s.sessions_skipped > 0 {
                            parts.push(format!("跳过重复 {} 个", s.sessions_skipped));
                        }
                        if s.credentials_imported > 0 {
                            parts.push(format!("还原 {} 条凭据", s.credentials_imported));
                        }
                        if s.tunnels_imported > 0 {
                            parts.push(format!("{} 条隧道", s.tunnels_imported));
                        }
                        if s.macros_imported > 0 {
                            parts.push(format!("{} 个宏", s.macros_imported));
                        }
                        self.push_toast(
                            ToastLevel::Success,
                            format!("导入完成：{}", parts.join("，")),
                        );
                    }
                    Err(e) => {
                        if let ActiveModal::ImportModal(ref mut form) = active_modal {
                            form.error_msg = Some(format!("{e}"));
                        }
                        self.modal = Some(active_modal);
                    }
                }
            }
            ModalOutcome::RunImportSshConfig => match self.mgr.vault.import_ssh_config(None) {
                Ok(list) => {
                    self.modal = None;
                    self.reload_catalog();
                    self.push_toast(
                        ToastLevel::Success,
                        format!("从 ~/.ssh/config 导入了 {} 个 SSH 主机", list.len()),
                    );
                }
                Err(e) => {
                    if let ActiveModal::ImportModal(ref mut form) = active_modal {
                        form.error_msg = Some(format!("导入 ~/.ssh/config 失败: {e}"));
                    }
                    self.modal = Some(active_modal);
                }
            },
        }
    }

    fn set_fullscreen(&mut self, ctx: &egui::Context, enter: bool) {
        // If active tab is a Native GPU RDP session and entering fullscreen, use the dedicated
        // zero-OpenGL pure-Win32 RDP fullscreen window so it can NEVER black-screen!
        if enter {
            if let Some(tid) = self.active_tab_id() {
                if let Some(tab) = self.tabs.get(&tid) {
                    if matches!(tab.backend, SessionBackend::RdpNative) {
                        #[cfg(windows)]
                        {
                            let _ =
                                proto_rdp::native_win::set_rdp_fullscreen_on_ui_thread(tid, true);
                            ctx.request_repaint();
                            return;
                        }
                    }
                }
            }
        }

        self.is_fullscreen = enter;
        #[cfg(windows)]
        {
            proto_rdp::native_win::request_borderless_fullscreen_async(self.mgr.main_hwnd, enter);
        }
        #[cfg(not(windows))]
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(enter));
        }
        ctx.request_repaint();
    }

    fn sync_native_rdp_hwnds(&self, ctx: &egui::Context, placements: &[NativeRdpPlacement]) {
        #[cfg(windows)]
        {
            if proto_rdp::native_win::is_window_minimized_on_ui_thread(self.mgr.main_hwnd) {
                return;
            }
            proto_rdp::native_win::ensure_clip_children_on_ui_thread(self.mgr.main_hwnd);
            let blocked_by_overlay = self.modal.is_some() || egui::Popup::is_any_open(ctx);
            if blocked_by_overlay {
                proto_rdp::native_win::focus_main_window_on_ui_thread(self.mgr.main_hwnd);
            }
            let mut placed_map: HashMap<Uuid, &NativeRdpPlacement> = HashMap::new();
            for p in placements {
                placed_map.insert(p.runtime_id, p);
            }
            let any_rdp_will_show = !blocked_by_overlay && !placed_map.is_empty();

            // Two-pass synchronization:
            // Pass 1: Hide ALL inactive / overlay-blocked embedded RDP HWNDs FIRST so two
            // overlapping MsTscAx controls NEVER fight over Z-order, activation, or focus.
            for tab in self.tabs.values() {
                if !matches!(tab.backend, SessionBackend::RdpNative) {
                    continue;
                }
                let detached = tab.rdp.as_ref().map(|r| r.detached).unwrap_or(false);
                let in_rdp_fs = proto_rdp::native_win::is_rdp_fullscreen_on_ui_thread(tab.id);
                if detached || in_rdp_fs {
                    continue;
                }
                if blocked_by_overlay || !placed_map.contains_key(&tab.id) {
                    proto_rdp::native_win::set_viewport_on_ui_thread(
                        tab.id,
                        0,
                        0,
                        0,
                        0,
                        false,
                        100,
                        !any_rdp_will_show,
                        0,
                    );
                }
            }

            // Pass 2: Show & place visible embedded RDP HWNDs SECOND.
            if !blocked_by_overlay {
                for p in placements {
                    if let Some(tab) = self.tabs.get(&p.runtime_id) {
                        if !matches!(tab.backend, SessionBackend::RdpNative) {
                            continue;
                        }
                        let detached = tab.rdp.as_ref().map(|r| r.detached).unwrap_or(false);
                        let in_rdp_fs =
                            proto_rdp::native_win::is_rdp_fullscreen_on_ui_thread(tab.id);
                        if detached || in_rdp_fs {
                            continue;
                        }
                        proto_rdp::native_win::set_viewport_on_ui_thread(
                            tab.id,
                            p.phys_x,
                            p.phys_y,
                            p.phys_w,
                            p.phys_h,
                            true,
                            p.zoom_percent,
                            false,
                            0,
                        );
                    }
                }
            }
        }
    }

    fn render_pane_content(
        &mut self,
        ui: &mut egui::Ui,
        pane_idx: usize,
        modal_open: bool,
        placements: &mut Vec<NativeRdpPlacement>,
    ) {
        let Some(tab_id) = self.panes[pane_idx] else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("空窗格 — 双击左侧主机或点击上方标签页在此打开")
                        .color(theme::TEXT_DIM)
                        .size(12.5),
                );
            });
            return;
        };

        let is_focused_pane = self.focused_pane == pane_idx;
        let has_terminal = self.tabs.get(&tab_id).is_some_and(|t| t.terminal.is_some());
        let has_editor = self.tabs.get(&tab_id).is_some_and(|t| t.editor.is_some());

        if has_terminal {
            let force_focus = self.pending_focus_tab == Some(tab_id);
            if force_focus {
                self.pending_focus_tab = None;
            }
            let term_out = if let Some(tab) = self.tabs.get_mut(&tab_id) {
                terminal_widget::render_terminal_pane(
                    ui,
                    tab,
                    is_focused_pane,
                    force_focus,
                    self.multi_exec,
                    modal_open,
                )
            } else {
                return;
            };

            if term_out.focused {
                self.focused_pane = pane_idx;
            }
            let reconnect = term_out.reconnect_clicked;
            let multi_ids: Option<Vec<Uuid>> = if self.multi_exec {
                Some(self.tab_order.clone())
            } else {
                None
            };
            terminal_widget::apply_terminal_output(
                &self.mgr,
                &mut self.tabs,
                tab_id,
                term_out,
                multi_ids.as_deref(),
            );
            if reconnect {
                if let Some(sid) = self.tabs.get(&tab_id).and_then(|t| t.session_id.clone()) {
                    if let Some(cfg) = self.sessions.iter().find(|s| s.id == sid).cloned() {
                        self.close_tab_by_id(tab_id);
                        self.connect_session_config(&cfg);
                    }
                }
            }
        } else if has_editor {
            let ed_action = if let Some(tab) = self.tabs.get_mut(&tab_id) {
                editor_view::render_editor_pane(ui, tab)
            } else {
                None
            };
            if let Some(act) = ed_action {
                match act {
                    EditorAction::Save {
                        editor_tab_id,
                        ssh_runtime_id,
                        remote_path,
                        content,
                    } => {
                        if let Some(ssh_tab) = self.tabs.get(&ssh_runtime_id) {
                            self.mgr
                                .sftp_write_text(ssh_tab, editor_tab_id, remote_path, content);
                        } else {
                            self.push_toast(ToastLevel::Error, "关联的 SSH 会话已关闭");
                        }
                    }
                    EditorAction::Reload {
                        ssh_runtime_id,
                        remote_path,
                    } => {
                        if let Some(ssh_tab) = self.tabs.get(&ssh_runtime_id) {
                            self.mgr.sftp_read_text(ssh_tab, remote_path);
                        }
                    }
                }
            }
        } else {
            let rdp_action = if let Some(tab) = self.tabs.get_mut(&tab_id) {
                rdp_view::render_graphical_pane(
                    ui,
                    tab,
                    &self.mgr,
                    self.is_fullscreen,
                    modal_open,
                    placements,
                    is_focused_pane,
                )
            } else {
                None
            };
            if let Some(act) = rdp_action {
                match act {
                    RdpToolbarAction::PaneFocused => {
                        self.focused_pane = pane_idx;
                    }
                    RdpToolbarAction::OpenPasswordModal {
                        runtime_id,
                        session_id,
                        title,
                        username,
                        domain,
                    } => {
                        self.modal = Some(ActiveModal::RdpPassword(RdpPasswordFormState {
                            runtime_id,
                            session_id,
                            title,
                            username,
                            domain,
                            password: String::new(),
                            save_to_vault: true,
                        }));
                    }
                    RdpToolbarAction::ToggleFullscreen => {
                        let next = !self.is_fullscreen;
                        self.set_fullscreen(ui.ctx(), next);
                    }
                    RdpToolbarAction::ReconnectSession(rid) => {
                        if let Some(sid) = self.tabs.get(&rid).and_then(|t| t.session_id.clone()) {
                            if let Some(cfg) = self.sessions.iter().find(|s| s.id == sid).cloned() {
                                self.close_tab_by_id(rid);
                                self.connect_session_config(&cfg);
                            }
                        }
                    }
                    RdpToolbarAction::PersistKeyboardHookMode { session_id, mode } => {
                        if let Some(sid) = session_id {
                            if let Some(mut cfg) =
                                self.sessions.iter().find(|s| s.id == sid).cloned()
                            {
                                cfg.options.rdp_keyboard_hook_mode = mode;
                                if self.mgr.vault.save_session(cfg).is_ok() {
                                    self.reload_catalog();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn render_welcome_dashboard(&mut self, ui: &mut egui::Ui) {
        ui.centered_and_justified(|ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.label(
                    RichText::new("FerrumTerm Native")
                        .size(28.0)
                        .strong()
                        .color(theme::ACCENT),
                );
                ui.label(
                    RichText::new("100% 纯 Rust 原生 Windows 全能远程运维终端 · 零 WebView · 原生 GPU 渲染")
                        .size(13.0)
                        .color(theme::TEXT_SECONDARY),
                );
                    ui.add_space(28.0);
                    let grid_w = 540.0;
                    ui.horizontal(|ui| {
                        let pad = ((ui.available_width() - grid_w) * 0.5).max(8.0);
                        ui.add_space(pad);
                        egui::Grid::new("welcome_cards_grid")
                            .spacing([16.0, 14.0])
                            .show(ui, |ui| {
                                if welcome_card(ui, "[SSH] 新建 SSH 会话", "跳板机 · SFTP 跟随 · 状态监控")
                                    .clicked()
                                {
                                    let mut f = SessionFormState::new_blank(
                                        self.sessions_ui.selected_folder_id.clone(),
                                    );
                                    f.protocol = ProtocolKind::Ssh;
                                    f.port = "22".to_string();
                                    self.modal = Some(ActiveModal::SessionForm(f));
                                }
                                if welcome_card(ui, "[RDP] 新建 RDP 桌面", "GPU 硬件加速 · 自适应 DPI · 远程快捷键")
                                    .clicked()
                                {
                                    let mut f = SessionFormState::new_blank(
                                        self.sessions_ui.selected_folder_id.clone(),
                                    );
                                    f.protocol = ProtocolKind::Rdp;
                                    f.port = "3389".to_string();
                                    self.modal = Some(ActiveModal::SessionForm(f));
                                }
                                ui.end_row();

                                if welcome_card(ui, "[FDP] 新建 FerrumDesk 桌面", "Linux 高帧率桌面 · SSH 免开端口 · 中文直输")
                                    .clicked()
                                {
                                    let mut f = SessionFormState::new_blank(
                                        self.sessions_ui.selected_folder_id.clone(),
                                    );
                                    f.protocol = ProtocolKind::FerrumDesk;
                                    f.fdp_transport = "ssh_stdio".to_string();
                                    f.port = "22".to_string();
                                    self.modal = Some(ActiveModal::SessionForm(f));
                                }
                                if welcome_card(ui, "[>_] 打开本地终端", "PowerShell / CMD / Git Bash / WSL2")
                                    .clicked()
                                {
                                    self.open_default_local_terminal();
                                }
                                ui.end_row();
                            });
                    });

                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    let btn_w = 240.0;
                    let pad = ((ui.available_width() - btn_w) * 0.5).max(8.0);
                    ui.add_space(pad);
                    if ui.button("↓ 导入会话与备份").clicked() {
                        self.modal = Some(ActiveModal::ImportModal(ImportModalState::default()));
                    }
                    ui.add_space(8.0);
                    if ui.button("↑ 导出配置备份").clicked() {
                        self.modal = Some(ActiveModal::ExportModal(ExportModalState::new(None)));
                    }
                });
                ui.add_space(12.0);
                ui.label(
                    RichText::new("提示：在左侧「主机与群组」空白处或群组/主机上点击鼠标右键，可体验 专业树状原生右键菜单")
                        .size(12.0)
                        .color(theme::TEXT_DIM),
                );
            });
        });
    }
}

impl eframe::App for FerrumTermApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // F11 global fullscreen shortcut (never hijack when native RDP has keyboard focus!)
        #[cfg(windows)]
        let rdp_has_kbd = proto_rdp::native_win::is_rdp_focused();
        #[cfg(not(windows))]
        let rdp_has_kbd = false;
        if !rdp_has_kbd && ctx.input(|i| !i.modifiers.any() && i.key_pressed(egui::Key::F11)) {
            let next = !self.is_fullscreen;
            self.set_fullscreen(&ctx, next);
        }

        // 1. Update visibility/throttling & drain async backend events (PTY/SSH/RDP/VNC/SFTP/Monitor/Tunnels)
        self.sync_visibility_and_fdp_throttling();
        self.drain_events();
        // Decoded FerrumDesk frames go to the GPU before the UI pass that paints them.
        self.upload_video_frames(frame);

        // 2. Top Ribbon Bar (auto-hidden in Fullscreen mode for 100% edge-to-edge workspace!)
        if !self.is_fullscreen {
        egui::Panel::top("top_ribbon")
            .exact_size(40.0)
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_TOOLBAR)
                    .inner_margin(Margin::symmetric(10, 6))
                    .stroke(Stroke::new(1.0, theme::BORDER)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    if ui
                        .selectable_label(self.sidebar_open, "≡")
                        .on_hover_text("展开 / 收起左侧边栏")
                        .clicked()
                    {
                        self.sidebar_open = !self.sidebar_open;
                    }
                    ui.label(
                        RichText::new("FerrumTerm")
                            .strong()
                            .size(14.5)
                            .color(theme::ACCENT),
                    );
                    ui.label(
                        RichText::new("RUST NATIVE")
                            .size(9.5)
                            .strong()
                            .color(theme::GREEN),
                    );

                    ui.separator();

                    if ui.button("＋ 新建会话").clicked() {
                        self.modal = Some(ActiveModal::SessionForm(SessionFormState::new_blank(
                            self.sessions_ui.selected_folder_id.clone(),
                        )));
                    }
                    if ui.button(">_ 本地终端").clicked() {
                        self.open_default_local_terminal();
                    }

                    ui.separator();

                    // Quick Connect Bar
                    let qc_lbl = match self.quick_connect_proto {
                        ProtocolKind::Ssh => "SSH",
                        ProtocolKind::Rdp => "RDP",
                        ProtocolKind::FerrumDesk => "FDP",
                        ProtocolKind::Vnc => "VNC",
                        ProtocolKind::Telnet => "Telnet",
                        _ => "SSH",
                    };
                    egui::ComboBox::from_id_salt("qc_proto")
                        .selected_text(qc_lbl)
                        .width(62.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.quick_connect_proto, ProtocolKind::Ssh, "SSH");
                            ui.selectable_value(&mut self.quick_connect_proto, ProtocolKind::Rdp, "RDP");
                            ui.selectable_value(
                                &mut self.quick_connect_proto,
                                ProtocolKind::FerrumDesk,
                                "FerrumDesk (FDP)",
                            );
                            ui.selectable_value(&mut self.quick_connect_proto, ProtocolKind::Vnc, "VNC");
                            ui.selectable_value(
                                &mut self.quick_connect_proto,
                                ProtocolKind::Telnet,
                                "Telnet",
                            );
                        });
                    let qc_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.quick_connect_input)
                            .hint_text("快速连接: user@host:port ...")
                            .desired_width(210.0),
                    );
                    let qc_enter =
                        qc_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("连接").clicked() || qc_enter {
                        if let Some(cfg) =
                            parse_quick_connect(&self.quick_connect_input, self.quick_connect_proto)
                        {
                            self.connect_session_config(&cfg);
                            self.quick_connect_input.clear();
                        }
                    }

                    // Right-aligned controls: Fullscreen, Split Layout, MultiExec, X11, Vault
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button("全屏")
                            .on_hover_text("进入当前显示器无边框全屏 (F11)")
                            .clicked()
                        {
                            self.set_fullscreen(&ctx, true);
                        }
                        let vs = self.mgr.vault_status();
                        let v_lbl = if vs.unlocked { "Vault" } else { "已锁定" };
                        if ui
                            .small_button(RichText::new(v_lbl).color(if vs.unlocked {
                                theme::GREEN
                            } else {
                                theme::AMBER
                            }))
                            .clicked()
                        {
                            self.sidebar_open = true;
                            self.sidebar_tab = SidebarTab::Toolbox;
                        }

                        let x11_col = if self.mgr.x11_status.running {
                            theme::GREEN
                        } else {
                            theme::TEXT_DIM
                        };
                        if ui
                            .small_button(RichText::new("X11").color(x11_col))
                            .on_hover_text("查看 / 启停 X11 图形转发服务")
                            .clicked()
                        {
                            self.sidebar_open = true;
                            self.sidebar_tab = SidebarTab::Toolbox;
                        }

                        ui.separator();

                        let me_col = if self.multi_exec {
                            theme::AMBER
                        } else {
                            theme::TEXT_SECONDARY
                        };
                        ui.toggle_value(
                            &mut self.multi_exec,
                            RichText::new("群发").color(me_col),
                        )
                        .on_hover_text("MultiExec: 同时向所有已打开的终端标签页广播键盘输入和宏命令");

                        ui.separator();

                        // Split layout switcher
                        for (mode, lbl, tip) in [
                            (SplitMode::Quad, "4格", "四宫格分屏 (4 Panes)"),
                            (SplitMode::TwoHoriz, "2横", "上下分屏 (2 Horizontal)"),
                            (SplitMode::TwoVert, "2竖", "左右分屏 (2 Vertical)"),
                            (SplitMode::Single, "1屏", "单窗格模式 (1 Pane)"),
                        ] {
                            if ui
                                .selectable_label(self.split_mode == mode, lbl)
                                .on_hover_text(tip)
                                .clicked()
                            {
                                self.split_mode = mode;
                                // Auto-populate newly visible panes with existing tabs
                                let cnt = self.active_pane_count();
                                for i in 0..cnt {
                                    if self.panes[i].is_none() {
                                        if let Some(&tid) = self.tab_order.iter().find(|&&tid| {
                                            !self.panes[..cnt].contains(&Some(tid))
                                        }) {
                                            self.panes[i] = Some(tid);
                                        }
                                    }
                                }
                                if self.focused_pane >= cnt {
                                    self.focused_pane = 0;
                                }
                            }
                        }
                    });
                });
            });

        } // end if !self.is_fullscreen (top_ribbon)

        // 3. Left Activity Rail (hidden in Fullscreen)
        if !self.is_fullscreen {
        egui::Panel::left("activity_rail")
            .exact_size(58.0)
            .resizable(false)
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_RAIL)
                    .inner_margin(Margin::symmetric(4, 8))
                    .stroke(Stroke::new(1.0, theme::BORDER)),
            )
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    for (tab, icon, label) in [
                        (SidebarTab::Sessions, "▪▪", "主机"),
                        (SidebarTab::Sftp, "[]", "SFTP"),
                        (SidebarTab::Tunnels, "⇄", "隧道"),
                        (SidebarTab::Macros, "▶", "宏"),
                        (SidebarTab::Toolbox, "⚙", "工具"),
                    ] {
                        let active = self.sidebar_open && self.sidebar_tab == tab;
                        let btn = egui::Button::new(
                            RichText::new(format!("{icon}\n{label}"))
                                .size(11.0)
                                .color(if active { theme::ACCENT } else { theme::TEXT_SECONDARY }),
                        )
                        .fill(if active {
                            theme::BG_ACTIVE_ROW
                        } else {
                            Color32::TRANSPARENT
                        })
                        .min_size(Vec2::new(48.0, 44.0));
                        if ui.add(btn).clicked() {
                            if active {
                                self.sidebar_open = false;
                            } else {
                                self.sidebar_open = true;
                                self.sidebar_tab = tab;
                            }
                        }
                        ui.add_space(4.0);
                    }
                });
            });

        } // end if !self.is_fullscreen (activity_rail)

        // 4. Resizable Left Sidebar Panel (hidden in Fullscreen)
        if !self.is_fullscreen && self.sidebar_open {
            egui::Panel::left("main_sidebar")
                .default_size(275.0)
                .min_size(210.0)
                .max_size(480.0)
                .resizable(true)
                .frame(
                    egui::Frame::NONE
                        .fill(theme::BG_SIDEBAR)
                        .inner_margin(Margin::same(8))
                        .stroke(Stroke::new(1.0, theme::BORDER)),
                )
                .show(ui, |ui| match self.sidebar_tab {
                    SidebarTab::Sessions => {
                        let active_ids: HashSet<String> = self
                            .tabs
                            .values()
                            .filter_map(|t| t.session_id.clone())
                            .collect();
                        let actions = sidebar_sessions::render_sessions_sidebar(
                            ui,
                            &mut self.sessions_ui,
                            &self.folders,
                            &self.sessions,
                            &active_ids,
                            &self.mgr.local_shells,
                        );
                        self.handle_sidebar_actions(actions);
                    }
                    SidebarTab::Sftp => {
                        let active_ssh = self
                            .active_tab_id()
                            .and_then(|id| self.tabs.get(&id))
                            .filter(|t| t.protocol == ProtocolKind::Ssh || t.sftp_available)
                            .or_else(|| self.tabs.values().find(|t| t.sftp_available));
                        let actions =
                            sidebar_panels::render_sftp_panel(ui, &mut self.sftp_ui, active_ssh);
                        self.handle_sftp_actions(actions);
                    }
                    SidebarTab::Tunnels => {
                        sidebar_panels::render_tunnels_panel(
                            ui,
                            &mut self.tunnels_ui,
                            &mut self.tunnels,
                            &self.sessions,
                            &mut self.mgr,
                        );
                    }
                    SidebarTab::Macros => {
                        let targets: Vec<&RuntimeTab> = if self.multi_exec {
                            self.tabs
                                .values()
                                .filter(|t| t.terminal.is_some())
                                .collect()
                        } else {
                            self.active_tab_id()
                                .and_then(|id| self.tabs.get(&id))
                                .filter(|t| t.terminal.is_some())
                                .into_iter()
                                .collect()
                        };
                        sidebar_panels::render_macros_panel(
                            ui,
                            &mut self.macros_ui,
                            &mut self.macros,
                            &self.mgr,
                            targets,
                            self.multi_exec,
                        );
                    }
                    SidebarTab::Toolbox => {
                        let act = sidebar_panels::render_toolbox_panel(
                            ui,
                            &mut self.toolbox_ui,
                            &self.credentials,
                            &mut self.mgr,
                        );
                        if let Some(a) = act {
                            match a {
                                ToolboxAction::OpenMasterPasswordModal { is_unlock } => {
                                    self.modal = Some(ActiveModal::MasterPassword {
                                        is_unlock,
                                        password: String::new(),
                                        confirm: String::new(),
                                    });
                                }
                                ToolboxAction::DeleteCredential(cid) => {
                                    if self.mgr.vault.delete_credential(&cid).is_ok() {
                                        self.reload_catalog();
                                        self.push_toast(ToastLevel::Info, "凭据已删除");
                                    }
                                }
                                ToolboxAction::OpenExportModal => {
                                    self.modal = Some(ActiveModal::ExportModal(
                                        ExportModalState::new(None),
                                    ));
                                }
                                ToolboxAction::OpenImportModal => {
                                    self.modal = Some(ActiveModal::ImportModal(
                                        ImportModalState::default(),
                                    ));
                                }
                            }
                        }
                    }
                });
        }

        // 5. Central Workspace (Tab Bar + Split Panes)
        let mut rdp_placements: Vec<NativeRdpPlacement> = Vec::new();
        let modal_open = self.modal.is_some();

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(theme::BG_ROOT))
            .show(ui, |ui| {
                // Record central workspace rect in physical pixels for initial RDP sizing
                let central = ui.available_rect_before_wrap();
                let content = ctx.content_rect();
                #[cfg(windows)]
                let (sx, sy) = match proto_rdp::native_win::get_client_rect_phys(self.mgr.main_hwnd)
                {
                    Some((cw, ch)) if content.width() > 1.0 && content.height() > 1.0 => {
                        ((cw as f32) / content.width(), (ch as f32) / content.height())
                    }
                    _ => {
                        let p = ctx.pixels_per_point();
                        (p, p)
                    }
                };
                #[cfg(not(windows))]
                let (sx, sy) = {
                    let p = ctx.pixels_per_point();
                    (p, p)
                };
                self.last_central_phys = (
                    ((central.min.x - content.min.x) * sx).round().max(0.0) as i32,
                    ((central.min.y - content.min.y + 64.0) * sy).round().max(0.0) as i32,
                    (central.width() * sx).round().max(640.0) as i32,
                    ((central.height() - 64.0) * sy).round().max(480.0) as i32,
                );

                // In Fullscreen mode, show a slim exit bar ONLY for non-RDP/VNC tabs (RDP/VNC has its own hideable bar!)
                if self.is_fullscreen {
                    let active_is_gfx = self
                        .active_tab_id()
                        .and_then(|id| self.tabs.get(&id))
                        .is_some_and(|t| t.rdp.is_some());
                    if !active_is_gfx {
                        let active_title = self
                            .active_tab_id()
                            .and_then(|id| self.tabs.get(&id))
                            .map(|t| t.title.clone())
                            .unwrap_or_else(|| "FerrumTerm".to_string());
                        let mut exit_fs = false;
                        egui::Frame::NONE
                            .fill(theme::BG_TOOLBAR)
                            .inner_margin(Margin::symmetric(10, 3))
                            .stroke(Stroke::new(1.0, theme::BORDER))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("FerrumTerm 全屏 — {active_title}"))
                                            .size(11.5)
                                            .color(theme::ACCENT),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("退出全屏 (F11)")
                                                            .strong()
                                                            .color(Color32::WHITE),
                                                    )
                                                    .fill(Color32::from_rgb(14, 116, 144))
                                                    .small(),
                                                )
                                                .clicked()
                                            {
                                                exit_fs = true;
                                            }
                                        },
                                    );
                                });
                            });
                        if exit_fs {
                            self.set_fullscreen(&ctx, false);
                        }
                    }
                }

                // Tab Bar (hidden in Fullscreen)
                if !self.is_fullscreen && !self.tab_order.is_empty() {
                    let mut focus_req: Option<Uuid> = None;
                    let mut close_req: Option<Uuid> = None;
                    let mut close_others: Option<Uuid> = None;
                    let active_id = self.active_tab_id();

                    egui::Frame::NONE
                        .fill(theme::BG_RAIL)
                        .inner_margin(Margin::symmetric(6, 4))
                        .stroke(Stroke::new(1.0, theme::BORDER))
                        .show(ui, |ui| {
                            egui::ScrollArea::horizontal()
                                .id_salt("tab_bar_scroll")
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        for &tid in &self.tab_order {
                                            let Some(tab) = self.tabs.get(&tid) else {
                                                continue;
                                            };
                                            let is_active = active_id == Some(tid);
                                            let (badge, col) = theme::protocol_badge(tab.protocol);
                                            let fill = if is_active {
                                                theme::BG_SURFACE
                                            } else {
                                                Color32::TRANSPARENT
                                            };
                                            let stroke = if is_active {
                                                Stroke::new(1.0, theme::ACCENT)
                                            } else {
                                                Stroke::new(1.0, theme::BORDER)
                                            };

                                            let tab_frame = egui::Frame::NONE
                                                .fill(fill)
                                                .stroke(stroke)
                                                .corner_radius(CornerRadius::same(4))
                                                .inner_margin(Margin::symmetric(8, 3))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 5.0;
                                                        let dot_c = match tab.status {
                                                            SessionStatus::Active => theme::GREEN,
                                                            SessionStatus::Connecting
                                                            | SessionStatus::Reconnecting => {
                                                                theme::AMBER
                                                            }
                                                            SessionStatus::Error => theme::RED,
                                                            SessionStatus::Disconnected => {
                                                                theme::TEXT_DIM
                                                            }
                                                        };
                                                        ui.label(
                                                            RichText::new("●")
                                                                .size(8.5)
                                                                .color(dot_c),
                                                        );
                                                        ui.label(
                                                            RichText::new(badge)
                                                                .size(9.5)
                                                                .strong()
                                                                .color(col),
                                                        );
                                                        let lbl_resp = ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&tab.title)
                                                                    .size(12.0)
                                                                    .color(if is_active {
                                                                        Color32::WHITE
                                                                    } else {
                                                                        theme::TEXT_SECONDARY
                                                                    }),
                                                            )
                                                            .sense(Sense::click()),
                                                        );
                                                        if lbl_resp.clicked() {
                                                            focus_req = Some(tid);
                                                        }
                                                        lbl_resp.context_menu(|ui| {
                                                            if ui.button("关闭此标签").clicked() {
                                                                close_req = Some(tid);
                                                                ui.close();
                                                            }
                                                            if ui.button("关闭其他标签").clicked() {
                                                                close_others = Some(tid);
                                                                ui.close();
                                                            }
                                                        });
                                                        if ui
                                                            .small_button(
                                                                RichText::new("×")
                                                                    .size(12.0)
                                                                    .color(theme::TEXT_DIM),
                                                            )
                                                            .clicked()
                                                        {
                                                            close_req = Some(tid);
                                                        }
                                                    });
                                                });
                                            if tab_frame.response.clicked() {
                                                focus_req = Some(tid);
                                            }
                                        }

                                        if ui
                                            .small_button("＋")
                                            .on_hover_text("快速打开本地终端")
                                            .clicked()
                                        {
                                            // handled below
                                            focus_req = Some(Uuid::nil());
                                        }
                                    });
                                });
                        });

                    if let Some(tid) = focus_req {
                        if tid.is_nil() {
                            self.open_default_local_terminal();
                        } else {
                            self.focus_tab(tid);
                        }
                    }
                    if let Some(tid) = close_req {
                        self.close_tab_by_id(tid);
                    }
                    if let Some(keep) = close_others {
                        let others: Vec<Uuid> =
                            self.tab_order.iter().copied().filter(|&x| x != keep).collect();
                        for oid in others {
                            self.close_tab_by_id(oid);
                        }
                    }
                }

                // Panes Area or Welcome Dashboard
                if self.tab_order.is_empty() {
                    self.render_welcome_dashboard(ui);
                } else {
                    let area = ui.available_rect_before_wrap();
                    let gap = 2.0;
                    match self.split_mode {
                        SplitMode::Single => {
                            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(area));
                            self.render_pane_content(&mut child, 0, modal_open, &mut rdp_placements);
                        }
                        SplitMode::TwoVert => {
                            let half_w = (area.width() - gap) * 0.5;
                            let r0 = egui::Rect::from_min_size(area.min, Vec2::new(half_w, area.height()));
                            let r1 = egui::Rect::from_min_size(
                                egui::pos2(area.min.x + half_w + gap, area.min.y),
                                Vec2::new(half_w, area.height()),
                            );
                            let mut c0 = ui.new_child(egui::UiBuilder::new().max_rect(r0));
                            self.render_pane_content(&mut c0, 0, modal_open, &mut rdp_placements);
                            let mut c1 = ui.new_child(egui::UiBuilder::new().max_rect(r1));
                            self.render_pane_content(&mut c1, 1, modal_open, &mut rdp_placements);
                        }
                        SplitMode::TwoHoriz => {
                            let half_h = (area.height() - gap) * 0.5;
                            let r0 = egui::Rect::from_min_size(area.min, Vec2::new(area.width(), half_h));
                            let r1 = egui::Rect::from_min_size(
                                egui::pos2(area.min.x, area.min.y + half_h + gap),
                                Vec2::new(area.width(), half_h),
                            );
                            let mut c0 = ui.new_child(egui::UiBuilder::new().max_rect(r0));
                            self.render_pane_content(&mut c0, 0, modal_open, &mut rdp_placements);
                            let mut c1 = ui.new_child(egui::UiBuilder::new().max_rect(r1));
                            self.render_pane_content(&mut c1, 1, modal_open, &mut rdp_placements);
                        }
                        SplitMode::Quad => {
                            let hw = (area.width() - gap) * 0.5;
                            let hh = (area.height() - gap) * 0.5;
                            let rects = [
                                egui::Rect::from_min_size(area.min, Vec2::new(hw, hh)),
                                egui::Rect::from_min_size(
                                    egui::pos2(area.min.x + hw + gap, area.min.y),
                                    Vec2::new(hw, hh),
                                ),
                                egui::Rect::from_min_size(
                                    egui::pos2(area.min.x, area.min.y + hh + gap),
                                    Vec2::new(hw, hh),
                                ),
                                egui::Rect::from_min_size(
                                    egui::pos2(area.min.x + hw + gap, area.min.y + hh + gap),
                                    Vec2::new(hw, hh),
                                ),
                            ];
                            for (i, r) in rects.into_iter().enumerate() {
                                let mut c = ui.new_child(egui::UiBuilder::new().max_rect(r));
                                self.render_pane_content(&mut c, i, modal_open, &mut rdp_placements);
                            }
                        }
                    }
                }
            });

        // 6. Active Modal Window (Session Edit, New Folder, RDP Password, SFTP Input, Vault Unlock)
        if let Some(mut modal) = self.modal.take() {
            // While a remote pane owns the keyboard, Escape belongs to the guest, not to
            // the modal-close shortcut.
            let remote_owns_keys = self.active_tab_id().is_some_and(|id| {
                self.tabs.get(&id).is_some_and(|t| {
                    t.protocol != ProtocolKind::Rdp
                        && (t.terminal.is_some() || t.gfx.is_some())
                })
            });
            let outcome = modals::render_active_modal(
                &ctx,
                &mut modal,
                &self.folders,
                &self.sessions,
                &self.credentials,
                !remote_owns_keys,
            );
            match outcome {
                ModalOutcome::None => {
                    self.modal = Some(modal);
                }
                other => {
                    self.handle_modal_outcome(other, modal);
                }
            }
        }

        // 7. Synchronize ALL Native Windows GPU RDP HWNDs (auto-hides during modals/popups!)
        self.sync_native_rdp_hwnds(&ctx, &rdp_placements);

        // 8. Native Toast Notifications (bottom-right)
        if !self.toasts.is_empty() {
            let screen = ctx.content_rect();
            egui::Area::new(egui::Id::unique("toast_overlay"))
                .fixed_pos(egui::pos2(screen.right() - 340.0, screen.bottom() - 20.0))
                .pivot(egui::Align2::RIGHT_BOTTOM)
                .order(egui::Order::Tooltip)
                .show(&ctx, |ui| {
                    ui.vertical(|ui| {
                        for t in &self.toasts {
                            let (bg, border, fg) = match t.level {
                                ToastLevel::Success => (
                                    Color32::from_rgb(13, 46, 36),
                                    theme::GREEN,
                                    theme::GREEN,
                                ),
                                ToastLevel::Warn => (
                                    Color32::from_rgb(54, 41, 14),
                                    theme::AMBER,
                                    theme::AMBER,
                                ),
                                ToastLevel::Error => (
                                    Color32::from_rgb(59, 18, 24),
                                    theme::RED,
                                    theme::RED,
                                ),
                                ToastLevel::Info => (
                                    theme::BG_SURFACE,
                                    theme::ACCENT,
                                    theme::TEXT_PRIMARY,
                                ),
                            };
                            egui::Frame::NONE
                                .fill(bg)
                                .stroke(Stroke::new(1.0, border))
                                .corner_radius(CornerRadius::same(5))
                                .inner_margin(Margin::symmetric(12, 7))
                                .show(ui, |ui| {
                                    ui.set_max_width(320.0);
                                    ui.label(RichText::new(&t.message).size(12.0).color(fg));
                                });
                            ui.add_space(4.0);
                        }
                    });
                });
            #[cfg(windows)]
            let allow_toast_timer =
                !proto_rdp::native_win::is_window_minimized_on_ui_thread(self.mgr.main_hwnd);
            #[cfg(not(windows))]
            let allow_toast_timer = true;
            if allow_toast_timer {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }

        // 9. Enforce frame-rate ceiling against NVIDIA VSync-Off overrides & high-Hz mouse storms
        self.pace_frame(&ctx);
    }

    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        if let Some(gl) = gl {
            self.video_uploader.destroy(gl);
        }
        let tabs: Vec<RuntimeTab> = self.tabs.drain().map(|(_, v)| v).collect();
        self.mgr.shutdown_all(&tabs);
    }
}

#[cfg(test)]
mod frame_pacer_tests {
    use super::*;

    #[test]
    fn frame_pacer_caps_unfocused_and_high_refresh_correctly() {
        assert_eq!(
            FramePacer::target_interval(true, false, None),
            Duration::from_micros(16_667)
        );
        assert_eq!(
            FramePacer::target_interval(false, false, Some(160)),
            Duration::from_micros(33_333),
            "unfocused visible window must cap to 30 FPS even with a 160 FPS FDP tab"
        );
        assert_eq!(
            FramePacer::target_interval(true, true, Some(160)),
            Duration::from_millis(100)
        );
        assert_eq!(
            FramePacer::target_interval(true, false, Some(160)),
            Duration::from_micros(1_000_000 / 160)
        );

        let t0 = Instant::now();
        let pacer = FramePacer {
            last_frame_at: Some(t0),
        };
        let fast = t0 + Duration::from_millis(1);
        assert!(
            pacer
                .sleep_duration_for(fast, Duration::from_millis(16), false, false)
                .is_some(),
            "back-to-back <16ms frames must be paced when VSync is bypassed"
        );
        assert!(
            pacer
                .sleep_duration_for(fast, Duration::from_millis(16), true, false)
                .is_none(),
            "urgent clicks/keypresses must bypass pacing with 0ms latency"
        );
        assert!(
            pacer
                .sleep_duration_for(fast, Duration::from_millis(16), false, true)
                .is_none(),
            "live window resize/drag must bypass pacing"
        );
    }
}

fn welcome_card(ui: &mut egui::Ui, title: &str, desc: &str) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(format!("{title}\n{desc}"))
            .size(12.5)
            .color(theme::TEXT_PRIMARY),
    )
    .fill(theme::BG_SURFACE)
    .stroke(Stroke::new(1.0, theme::BORDER))
    .corner_radius(CornerRadius::same(6))
    .min_size(Vec2::new(260.0, 74.0));
    ui.add(btn)
}

fn extract_win32_hwnd(cc: &eframe::CreationContext<'_>) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    if let Ok(handle) = cc.window_handle() {
        if let RawWindowHandle::Win32(h) = handle.as_raw() {
            return h.hwnd.get();
        }
    }
    0
}

fn main() -> eframe::Result<()> {
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title(concat!("FerrumTerm v", env!("CARGO_PKG_VERSION"), " — 纯 Rust 原生远程运维工作台"))
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([640.0, 420.0]),
        // Remote panes forward Ctrl+C/X/V to the guest as real key events (and sync the
        // clipboard themselves); egui's built-in clipboard shortcuts would swallow those
        // presses into Copy/Cut/Paste events that never reach the remote keyboard.
        clipboard_shortcuts: false,
        ..Default::default()
    };

    #[cfg(windows)]
    {
        use winit::platform::windows::EventLoopBuilderExtWindows;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_msg_hook(|msg_ptr| proto_rdp::native_win::rdp_winit_msg_hook(msg_ptr));
        }));
    }

    eframe::run_native(
        "FerrumTerm",
        options,
        Box::new(|cc| Ok(Box::new(FerrumTermApp::new(cc)))),
    )
}
