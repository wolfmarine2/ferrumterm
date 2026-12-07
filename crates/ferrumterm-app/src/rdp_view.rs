use crate::session_mgr::{RuntimeTab, SessionManager};
use crate::theme::{ACCENT, AMBER, BG_ROOT, BG_TOOLBAR, BORDER, GREEN, PURPLE, RED, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use core_types::{ProtocolKind, SessionStatus};
use eframe::egui::{self, Color32, ColorImage, CornerRadius, Key, Margin, RichText, Sense, Stroke, TextureOptions, Vec2};
use proto_legacy::VncInputCmd;
use proto_rdp::RdpInputCmd;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct NativeRdpPlacement {
    pub runtime_id: Uuid,
    pub phys_x: i32,
    pub phys_y: i32,
    pub phys_w: i32,
    pub phys_h: i32,
    pub zoom_percent: u32,
}

pub enum RdpToolbarAction {
    OpenPasswordModal {
        runtime_id: Uuid,
        session_id: Option<String>,
        title: String,
        username: String,
        domain: String,
    },
    ToggleFullscreen,
    ReconnectSession(Uuid),
    PersistKeyboardHookMode {
        session_id: Option<String>,
        mode: i32,
    },
}

/// Renders either Native GPU Embedded RDP (`mstscax`), Pure-Rust IronRDP, or Pure-Rust VNC
/// with the full native RDP top toolbar.
pub fn render_graphical_pane(
    ui: &mut egui::Ui,
    tab: &mut RuntimeTab,
    mgr: &SessionManager,
    is_fullscreen: bool,
    modal_open: bool,
    placements: &mut Vec<NativeRdpPlacement>,
) -> Option<RdpToolbarAction> {
    let mut action = None;
    let tab_id = tab.id;
    let session_id = tab.session_id.clone();
    let title = tab.title.clone();
    let is_native_rdp = matches!(tab.backend, crate::session_mgr::SessionBackend::RdpNative);

    // 1. native RDP/VNC Top Toolbar
    if let Some(rdp) = tab.rdp.as_mut() {
        if rdp.bar_hidden {
            // Subtle 8px reveal strip at the very top
            let (strip_rect, strip_resp) =
                ui.allocate_exact_size(Vec2::new(ui.available_width().max(40.0), 8.0), Sense::click());
            let fill = if strip_resp.hovered() {
                Color32::from_rgb(30, 64, 108)
            } else {
                Color32::from_rgb(18, 26, 40)
            };
            ui.painter().rect_filled(strip_rect, CornerRadius::ZERO, fill);
            if strip_resp.hovered() {
                ui.painter().text(
                    strip_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "▾ 点击展开工具栏",
                    egui::FontId::proportional(9.5),
                    ACCENT,
                );
            }
            if strip_resp.clicked() {
                rdp.bar_hidden = false;
            }
        } else {
            egui::Frame::NONE
                .fill(BG_TOOLBAR)
                .inner_margin(Margin::symmetric(8, 4))
                .stroke(Stroke::new(1.0, BORDER))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        // Detach / Reattach tab (Native GPU RDP)
                        if is_native_rdp {
                            let det_lbl = if rdp.detached { "归位标签" } else { "独立窗口" };
                            if ui
                                .small_button(det_lbl)
                                .on_hover_text("Detach tab: 将远程桌面弹出为独立原生 Windows 窗口（关闭窗口自动归位）")
                                .clicked()
                            {
                                #[cfg(windows)]
                                {
                                    let want = !rdp.detached;
                                    match proto_rdp::native_win::set_detached_on_ui_thread(tab_id, want) {
                                        Ok(now_det) => rdp.detached = now_det,
                                        Err(e) => mgr.emit_toast(
                                            crate::session_mgr::ToastLevel::Error,
                                            format!("切换独立窗口失败: {e}"),
                                        ),
                                    }
                                }
                            }
                            ui.separator();
                        }

                        // Zoom + / % / -
                        if ui
                            .small_button("放大+")
                            .on_hover_text("放大远程桌面 DPI 字体缩放 (+25%)")
                            .clicked()
                        {
                            rdp.zoom_percent = (rdp.zoom_percent + 25).min(250);
                            if is_native_rdp {
                                trigger_native_fit(tab_id, rdp, mgr);
                            }
                        }
                        if ui
                            .small_button(format!("{}%", rdp.zoom_percent))
                            .on_hover_text("点击重置缩放为 100%")
                            .clicked()
                        {
                            rdp.zoom_percent = 100;
                            if is_native_rdp {
                                trigger_native_fit(tab_id, rdp, mgr);
                            }
                        }
                        if ui
                            .small_button("缩小-")
                            .on_hover_text("缩小远程桌面 DPI 字体缩放 (-25%)")
                            .clicked()
                        {
                            rdp.zoom_percent = rdp.zoom_percent.saturating_sub(25).max(50);
                            if is_native_rdp {
                                trigger_native_fit(tab_id, rdp, mgr);
                            }
                        }

                        ui.separator();

                        // Fit to window size + Auto-Fit HiDPI toggle
                        if is_native_rdp {
                            if ui
                                .small_button("自适应窗口")
                                .on_hover_text("Fit to window size: 立即将远程桌面分辨率和 HiDPI 字体适配到当前窗口大小")
                                .clicked()
                            {
                                trigger_native_fit(tab_id, rdp, mgr);
                            }
                            ui.checkbox(&mut rdp.auto_fit, "自动适配")
                                .on_hover_text("窗口大小改变时自动重算远程分辨率和 HiDPI 缩放");
                        }

                        // Fullscreen: Native GPU RDP uses dedicated zero-OpenGL Pure-Win32 fullscreen host!
                        #[cfg(windows)]
                        let rdp_in_fs = is_native_rdp
                            && proto_rdp::native_win::is_rdp_fullscreen_on_ui_thread(tab_id);
                        #[cfg(not(windows))]
                        let rdp_in_fs = false;
                        let active_fs = if is_native_rdp { rdp_in_fs } else { is_fullscreen };
                        let fs_btn = if active_fs {
                            egui::Button::new(RichText::new("退出全屏").strong().color(Color32::WHITE))
                                .fill(Color32::from_rgb(14, 116, 144))
                                .small()
                        } else {
                            egui::Button::new("全屏").small()
                        };
                        if ui
                            .add(fs_btn)
                            .on_hover_text("在当前显示器全屏显示远程桌面")
                            .clicked()
                        {
                            if is_native_rdp {
                                #[cfg(windows)]
                                {
                                    if let Err(e) = proto_rdp::native_win::set_rdp_fullscreen_on_ui_thread(
                                        tab_id,
                                        !rdp_in_fs,
                                    ) {
                                        mgr.emit_toast(
                                            crate::session_mgr::ToastLevel::Error,
                                            format!("切换 RDP 全屏失败: {e}"),
                                        );
                                    }
                                }
                            } else {
                                action = Some(RdpToolbarAction::ToggleFullscreen);
                            }
                        }

                        // Set connection password (RDP)
                        if tab.protocol == ProtocolKind::Rdp {
                            if ui
                                .small_button("设置密码")
                                .on_hover_text("Set connection password: 修改登录用户名/域/密码并立即重连")
                                .clicked()
                            {
                                action = Some(RdpToolbarAction::OpenPasswordModal {
                                    runtime_id: tab_id,
                                    session_id: session_id.clone(),
                                    title: title.clone(),
                                    username: rdp.username.clone(),
                                    domain: rdp.domain.clone().unwrap_or_default(),
                                });
                            }
                        }

                        // Hide bar
                        if ui
                            .small_button("隐藏栏")
                            .on_hover_text("Hide bar: 隐藏顶部工具栏以获得更大远程视野")
                            .clicked()
                        {
                            rdp.bar_hidden = true;
                        }

                        // Reconnect
                        if ui
                            .small_button("重连")
                            .on_hover_text("Reconnect: 重新建立远程连接")
                            .clicked()
                        {
                            if is_native_rdp {
                                #[cfg(windows)]
                                {
                                    if let Err(e) = proto_rdp::native_win::reconnect_on_ui_thread(
                                        tab_id, None, None, None,
                                    ) {
                                        mgr.emit_toast(
                                            crate::session_mgr::ToastLevel::Error,
                                            format!("RDP 重连失败: {e}"),
                                        );
                                    } else {
                                        rdp.initial_fit_done = false;
                                        rdp.connected_at = Instant::now();
                                        rdp.pending_fit_at =
                                            Some(Instant::now() + Duration::from_millis(1600));
                                    }
                                }
                            } else {
                                action = Some(RdpToolbarAction::ReconnectSession(tab_id));
                            }
                        }

                        // Right-aligned live status badges
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let eng_badge = match rdp.engine.as_str() {
                                "native_embed" => ("GPU mstscax", GREEN),
                                "ironrdp" => ("IronRDP", ACCENT),
                                _ => ("VNC RFB", PURPLE),
                            };
                            ui.label(
                                RichText::new(eng_badge.0)
                                    .size(11.0)
                                    .strong()
                                    .color(eng_badge.1),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!(
                                    "{}×{} · {}% DPI",
                                    rdp.desktop_w, rdp.desktop_h, rdp.desktop_scale
                                ))
                                .size(11.0)
                                .color(TEXT_SECONDARY),
                            );
                            if is_native_rdp {
                                ui.separator();
                                if ui
                                    .small_button("重置按键")
                                    .on_hover_text(
                                        "立即释放远程 Shift / Ctrl / Alt / Win 修饰键状态并重新聚焦远程桌面（解决按键卡死/失灵）",
                                    )
                                    .clicked()
                                {
                                    #[cfg(windows)]
                                    {
                                        match proto_rdp::native_win::reset_rdp_modifiers_on_ui_thread(tab_id) {
                                            Ok(()) => mgr.emit_toast(
                                                crate::session_mgr::ToastLevel::Info,
                                                "已重置远程 Shift / Ctrl / Alt / Win 修饰键并重新聚焦",
                                            ),
                                            Err(e) => mgr.emit_toast(
                                                crate::session_mgr::ToastLevel::Warn,
                                                format!("重置修饰键失败: {e}"),
                                            ),
                                        }
                                    }
                                }
                                let (hk_lbl, hk_col, next_mode) = match rdp.keyboard_hook_mode {
                                    1 => ("[快捷键: 全远程]", GREEN, 2),
                                    2 => ("[快捷键: 仅全屏]", ACCENT, 0),
                                    _ => ("[快捷键: 本机兼容]", AMBER, 1),
                                };
                                if ui
                                    .small_button(RichText::new(hk_lbl).size(11.0).color(hk_col))
                                    .on_hover_text(
                                        "点击切换 RDP 键盘钩子模式（自动重连生效）：\n• 全远程 (1)：窗口和全屏时 Win+D / Alt+Tab 等均发往远程\n• 仅全屏 (2)：仅全屏时接管系统快捷键，窗口模式兼容本机输入法\n• 本机兼容 (0)：关闭底层键盘钩子，适合排查 Shift / 第三方输入法冲突",
                                    )
                                    .clicked()
                                {
                                    #[cfg(windows)]
                                    {
                                        match proto_rdp::native_win::set_keyboard_hook_mode_on_ui_thread(
                                            tab_id,
                                            next_mode,
                                        ) {
                                            Ok(applied) => {
                                                rdp.keyboard_hook_mode = applied;
                                                rdp.initial_fit_done = false;
                                                rdp.connected_at = Instant::now();
                                                rdp.pending_fit_at = Some(
                                                    Instant::now() + Duration::from_millis(1600),
                                                );
                                                action = Some(
                                                    RdpToolbarAction::PersistKeyboardHookMode {
                                                        session_id: session_id.clone(),
                                                        mode: applied,
                                                    },
                                                );
                                            }
                                            Err(e) => mgr.emit_toast(
                                                crate::session_mgr::ToastLevel::Error,
                                                format!("切换快捷键模式失败: {e}"),
                                            ),
                                        }
                                    }
                                }
                            }
                        });
                    });
                });
        }
    }

    // Error banner
    if let Some(ref err) = tab.error {
        egui::Frame::NONE
            .fill(Color32::from_rgb(56, 20, 26))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.label(RichText::new(format!("⚠ {err}")).color(RED).size(12.5));
            });
    }

    // 2. Viewport Content
    if is_native_rdp {
        let avail = ui.available_size();
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(avail.x.max(40.0), avail.y.max(40.0)), Sense::click());

        let detached = tab.rdp.as_ref().map(|r| r.detached).unwrap_or(false);
        #[cfg(windows)]
        let rdp_fs = proto_rdp::native_win::is_rdp_fullscreen_on_ui_thread(tab_id);
        #[cfg(not(windows))]
        let rdp_fs = false;
        ui.painter().rect_filled(rect, CornerRadius::ZERO, BG_ROOT);

        if detached || rdp_fs {
            let msg = if rdp_fs {
                "远程桌面正在原生全屏窗口中运行"
            } else {
                "远程桌面已在独立原生窗口中运行"
            };
            let hint = if rdp_fs {
                "点击全屏顶部栏「退出全屏」或上方「退出全屏」按钮即可返回"
            } else {
                "点击上方「归位标签」或关闭独立窗口即可无缝回到此处"
            };
            ui.painter().text(
                rect.center() - Vec2::new(0.0, 14.0),
                egui::Align2::CENTER_CENTER,
                msg,
                egui::FontId::proportional(15.0),
                TEXT_PRIMARY,
            );
            ui.painter().text(
                rect.center() + Vec2::new(0.0, 12.0),
                egui::Align2::CENTER_CENTER,
                hint,
                egui::FontId::proportional(12.0),
                TEXT_DIM,
            );
        } else {
            // Compute Win32 physical coordinates directly from real GetClientRect(main_hwnd) ratio!
            // This is 100% invariant to transient DPI mismatches while dragging across mixed-DPI monitors.
            let content = ui.ctx().content_rect();
            let (px, py, pw, ph) = {
                #[cfg(windows)]
                {
                    if let Some((cw, ch)) = proto_rdp::native_win::get_client_rect_phys(mgr.main_hwnd)
                    {
                        if content.width() > 1.0 && content.height() > 1.0 {
                            let sx = (cw as f32) / content.width();
                            let sy = (ch as f32) / content.height();
                            (
                                ((rect.min.x - content.min.x) * sx).round().max(0.0) as i32,
                                ((rect.min.y - content.min.y) * sy).round().max(0.0) as i32,
                                (rect.width() * sx).round().max(16.0) as i32,
                                (rect.height() * sy).round().max(16.0) as i32,
                            )
                        } else {
                            let ppp = ui.ctx().pixels_per_point();
                            (
                                (rect.min.x * ppp).round().max(0.0) as i32,
                                (rect.min.y * ppp).round().max(0.0) as i32,
                                (rect.width() * ppp).round().max(16.0) as i32,
                                (rect.height() * ppp).round().max(16.0) as i32,
                            )
                        }
                    } else {
                        let ppp = ui.ctx().pixels_per_point();
                        (
                            (rect.min.x * ppp).round().max(0.0) as i32,
                            (rect.min.y * ppp).round().max(0.0) as i32,
                            (rect.width() * ppp).round().max(16.0) as i32,
                            (rect.height() * ppp).round().max(16.0) as i32,
                        )
                    }
                }
                #[cfg(not(windows))]
                {
                    let ppp = ui.ctx().pixels_per_point();
                    (
                        (rect.min.x * ppp).round().max(0.0) as i32,
                        (rect.min.y * ppp).round().max(0.0) as i32,
                        (rect.width() * ppp).round().max(16.0) as i32,
                        (rect.height() * ppp).round().max(16.0) as i32,
                    )
                }
            };

            if let Some(rdp) = tab.rdp.as_mut() {
                let prev = rdp.last_rect_phys;
                let size_changed = (prev.2 - pw).abs() > 6 || (prev.3 - ph).abs() > 6;
                rdp.last_rect_phys = (px, py, pw, ph);

                #[cfg(windows)]
                let (cur_dpi, cur_move_gen, in_sizemove) = (
                    proto_rdp::native_win::get_window_dpi(mgr.main_hwnd),
                    proto_rdp::native_win::main_window_move_generation(),
                    proto_rdp::native_win::is_main_window_in_sizemove(),
                );
                #[cfg(not(windows))]
                let (cur_dpi, cur_move_gen, in_sizemove) = (96u32, 0u64, false);

                let dpi_or_monitor_changed =
                    cur_dpi != rdp.last_monitor_dpi || cur_move_gen != rdp.last_move_gen;
                if dpi_or_monitor_changed {
                    rdp.last_monitor_dpi = cur_dpi;
                    rdp.last_move_gen = cur_move_gen;
                }

                if rdp.auto_fit && (size_changed || dpi_or_monitor_changed) && pw >= 320 && ph >= 240
                {
                    rdp.pending_fit_at = Some(Instant::now() + Duration::from_millis(320));
                }

                // Never call blocking COM UpdateSessionDisplaySettings mid-drag or while a modal/popup hides RDP!
                if in_sizemove || modal_open || egui::Popup::is_any_open(ui.ctx()) {
                    if rdp.pending_fit_at.is_some() {
                        rdp.pending_fit_at = Some(Instant::now() + Duration::from_millis(320));
                    }
                } else if let Some(when) = rdp.pending_fit_at {
                    if Instant::now() >= when {
                        rdp.pending_fit_at = None;
                        if rdp.auto_fit && pw >= 320 && ph >= 240 {
                            #[cfg(windows)]
                            {
                                match proto_rdp::native_win::fit_display_on_ui_thread(
                                    tab_id,
                                    pw as u32,
                                    ph as u32,
                                    rdp.zoom_percent,
                                ) {
                                    Ok((w, h, sc)) => {
                                        rdp.desktop_w = w;
                                        rdp.desktop_h = h;
                                        rdp.desktop_scale = sc;
                                        if !rdp.initial_fit_done
                                            && rdp.connected_at.elapsed() < Duration::from_secs(8)
                                        {
                                            rdp.initial_fit_done = true;
                                            rdp.pending_fit_at =
                                                Some(Instant::now() + Duration::from_millis(2500));
                                        }
                                    }
                                    Err(_) => {
                                        // Remote logon still initializing display channel; retry gently without Reconnect()!
                                        if rdp.connected_at.elapsed() < Duration::from_secs(15) {
                                            rdp.pending_fit_at =
                                                Some(Instant::now() + Duration::from_millis(2000));
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        ui.ctx()
                            .request_repaint_after(when.saturating_duration_since(Instant::now()));
                    }
                }

                placements.push(NativeRdpPlacement {
                    runtime_id: tab_id,
                    phys_x: px,
                    phys_y: py,
                    phys_w: pw,
                    phys_h: ph,
                    zoom_percent: rdp.zoom_percent,
                });
            }
        }
        #[cfg(windows)]
        if !detached && !rdp_fs && !modal_open && !egui::Popup::is_any_open(ui.ctx()) {
            proto_rdp::native_win::focus_rdp_if_connected_on_ui_thread(tab_id);
            if resp.clicked() {
                proto_rdp::native_win::focus_rdp_on_ui_thread(tab_id);
            }
        }
        let _ = resp;
        return action;
    }

    // 3. Pure-Rust IronRDP / VNC Framebuffer Texture Rendering (Zero Double Cursor!)
    if tab.status == SessionStatus::Connecting {
        let avail = ui.available_size();
        let (rect, _) = ui.allocate_exact_size(avail, Sense::hover());
        ui.painter().rect_filled(rect, CornerRadius::ZERO, BG_ROOT);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "正在连接远程桌面...",
            egui::FontId::proportional(15.0),
            AMBER,
        );
        return action;
    }

    let Some(gfx) = tab.gfx.as_mut() else {
        return action;
    };

    if gfx.dirty || gfx.texture.is_none() {
        let img = ColorImage::from_rgba_unmultiplied(
            [gfx.width as usize, gfx.height as usize],
            &gfx.rgba,
        );
        match gfx.texture.as_mut() {
            Some(tex) => tex.set(img, TextureOptions::LINEAR),
            None => {
                gfx.texture = Some(ui.ctx().load_texture(
                    format!("gfx_{tab_id}"),
                    img,
                    TextureOptions::LINEAR,
                ));
            }
        }
        gfx.dirty = false;
    }

    let avail = ui.available_size();
    let (outer_rect, _) =
        ui.allocate_exact_size(Vec2::new(avail.x.max(40.0), avail.y.max(40.0)), Sense::hover());
    ui.painter().rect_filled(outer_rect, CornerRadius::ZERO, BG_ROOT);

    let zoom = tab.rdp.as_ref().map(|r| r.zoom_percent).unwrap_or(100) as f32 / 100.0;
    let src_w = gfx.width.max(1) as f32;
    let src_h = gfx.height.max(1) as f32;
    let fit_scale = (outer_rect.width() / src_w).min(outer_rect.height() / src_h);
    let draw_scale = (fit_scale * zoom).max(0.2);
    let draw_size = Vec2::new(src_w * draw_scale, src_h * draw_scale);
    let img_rect = egui::Rect::from_center_size(outer_rect.center(), draw_size);

    if let Some(ref tex) = gfx.texture {
        ui.painter().image(
            tex.id(),
            img_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    }

    let interact_resp = ui.interact(
        img_rect,
        ui.make_persistent_id(("gfx_input", tab_id)),
        Sense::click_and_drag(),
    );
    let focus_id = ui.make_persistent_id(("gfx_focus", tab_id));
    if interact_resp.clicked() || interact_resp.drag_started() {
        ui.memory_mut(|m| m.request_focus(focus_id));
    }

    let to_remote_xy = |pos: egui::Pos2| -> (u16, u16) {
        let rx = (((pos.x - img_rect.left()) / img_rect.width()) * src_w)
            .clamp(0.0, src_w - 1.0) as u16;
        let ry = (((pos.y - img_rect.top()) / img_rect.height()) * src_h)
            .clamp(0.0, src_h - 1.0) as u16;
        (rx, ry)
    };

    if !modal_open && !egui::Popup::is_any_open(ui.ctx()) {
        // Mouse events
        if let Some(pos) = interact_resp.hover_pos() {
            let (rx, ry) = to_remote_xy(pos);
            let now = Instant::now();
            let allow_move = tab
                .rdp
                .as_ref()
                .map(|r| now.duration_since(r.last_mouse_sent) >= Duration::from_millis(16))
                .unwrap_or(true);

            let (l_down, m_down, r_down, wheel_y, events) = ui.input(|i| {
                (
                    i.pointer.primary_down(),
                    i.pointer.middle_down(),
                    i.pointer.secondary_down(),
                    i.smooth_scroll_delta.y,
                    i.events.clone(),
                )
            });

            if tab.protocol == ProtocolKind::Rdp {
                if allow_move {
                    if let Some(r) = tab.rdp.as_mut() {
                        r.last_mouse_sent = now;
                    }
                    mgr.send_ironrdp_input(tab, RdpInputCmd::MouseMove { x: rx, y: ry });
                }
                for ev in &events {
                    if let egui::Event::PointerButton {
                        button, pressed, ..
                    } = ev
                    {
                        let btn = match button {
                            egui::PointerButton::Primary => 0,
                            egui::PointerButton::Middle => 1,
                            egui::PointerButton::Secondary => 2,
                            _ => continue,
                        };
                        let cmd = if *pressed {
                            RdpInputCmd::MouseDown { x: rx, y: ry, button: btn }
                        } else {
                            RdpInputCmd::MouseUp { x: rx, y: ry, button: btn }
                        };
                        mgr.send_ironrdp_input(tab, cmd);
                    }
                }
                if wheel_y.abs() > 1.0 {
                    mgr.send_ironrdp_input(
                        tab,
                        RdpInputCmd::MouseWheel {
                            x: rx,
                            y: ry,
                            delta: (wheel_y / 24.0).round() as i16,
                        },
                    );
                }
            } else if tab.protocol == ProtocolKind::Vnc {
                let mut mask = 0u8;
                if l_down {
                    mask |= 1;
                }
                if m_down {
                    mask |= 2;
                }
                if r_down {
                    mask |= 4;
                }
                if allow_move || l_down || m_down || r_down {
                    if let Some(r) = tab.rdp.as_mut() {
                        r.last_mouse_sent = now;
                    }
                    mgr.send_vnc_input(
                        tab,
                        VncInputCmd::Mouse {
                            x: rx,
                            y: ry,
                            button_mask: mask,
                        },
                    );
                }
            }
        }

        // Keyboard events when focused (including full Shift / Ctrl / Alt / Win modifier sync!)
        let has_focus = ui.memory(|m| m.has_focus(focus_id));
        if has_focus {
            let (cur_mods, events) = ui.input(|i| (i.modifiers, i.events.clone()));
            let prev_mods = tab
                .rdp
                .as_ref()
                .map(|r| r.last_modifiers)
                .unwrap_or(egui::Modifiers::NONE);

            if prev_mods != cur_mods {
                if tab.protocol == ProtocolKind::Rdp {
                    for (sc, ext, pressed) in diff_modifier_scancodes(prev_mods, cur_mods) {
                        mgr.send_ironrdp_input(
                            tab,
                            RdpInputCmd::Key {
                                pressed,
                                scancode: sc,
                                extended: ext,
                            },
                        );
                    }
                } else if tab.protocol == ProtocolKind::Vnc {
                    for (ks, pressed) in diff_modifier_keysyms(prev_mods, cur_mods) {
                        mgr.send_vnc_input(tab, VncInputCmd::Key { pressed, keysym: ks });
                    }
                }
                if let Some(r) = tab.rdp.as_mut() {
                    r.last_modifiers = cur_mods;
                }
            }

            for ev in events {
                if let egui::Event::Key {
                    key,
                    physical_key,
                    pressed,
                    ..
                } = ev
                {
                    let eff_key = physical_key.unwrap_or(key);
                    if tab.protocol == ProtocolKind::Rdp {
                        if let Some((sc, ext)) = egui_key_to_scancode(eff_key)
                            .or_else(|| egui_key_to_scancode(key))
                        {
                            mgr.send_ironrdp_input(
                                tab,
                                RdpInputCmd::Key {
                                    pressed,
                                    scancode: sc,
                                    extended: ext,
                                },
                            );
                        }
                    } else if tab.protocol == ProtocolKind::Vnc {
                        if let Some(ks) = egui_key_to_x11_keysym(key)
                            .or_else(|| egui_key_to_x11_keysym(eff_key))
                        {
                            mgr.send_vnc_input(tab, VncInputCmd::Key { pressed, keysym: ks });
                        }
                    }
                }
            }
        } else {
            // Release any held remote modifiers cleanly when graphical pane loses focus
            let prev_mods = tab
                .rdp
                .as_ref()
                .map(|r| r.last_modifiers)
                .unwrap_or(egui::Modifiers::NONE);
            if prev_mods != egui::Modifiers::NONE {
                if tab.protocol == ProtocolKind::Rdp {
                    for (sc, ext, pressed) in
                        diff_modifier_scancodes(prev_mods, egui::Modifiers::NONE)
                    {
                        mgr.send_ironrdp_input(
                            tab,
                            RdpInputCmd::Key {
                                pressed,
                                scancode: sc,
                                extended: ext,
                            },
                        );
                    }
                } else if tab.protocol == ProtocolKind::Vnc {
                    for (ks, pressed) in diff_modifier_keysyms(prev_mods, egui::Modifiers::NONE) {
                        mgr.send_vnc_input(tab, VncInputCmd::Key { pressed, keysym: ks });
                    }
                }
                if let Some(r) = tab.rdp.as_mut() {
                    r.last_modifiers = egui::Modifiers::NONE;
                }
            }
        }
    }

    action
}

fn trigger_native_fit(tab_id: Uuid, rdp: &mut crate::session_mgr::RdpUiState, mgr: &SessionManager) {
    #[cfg(windows)]
    {
        let (_, _, pw, ph) = rdp.last_rect_phys;
        let tw = (pw.max(640)) as u32;
        let th = (ph.max(480)) as u32;
        match proto_rdp::native_win::fit_display_on_ui_thread(tab_id, tw, th, rdp.zoom_percent) {
            Ok((w, h, sc)) => {
                rdp.desktop_w = w;
                rdp.desktop_h = h;
                rdp.desktop_scale = sc;
            }
            Err(e) => mgr.emit_toast(
                crate::session_mgr::ToastLevel::Warn,
                format!("自适应分辨率失败: {e}"),
            ),
        }
    }
}

fn egui_key_to_scancode(key: Key) -> Option<(u8, bool)> {
    let pair = match key {
        Key::Escape => (0x01, false),
        Key::Num1 => (0x02, false),
        Key::Num2 => (0x03, false),
        Key::Num3 => (0x04, false),
        Key::Num4 => (0x05, false),
        Key::Num5 => (0x06, false),
        Key::Num6 => (0x07, false),
        Key::Num7 => (0x08, false),
        Key::Num8 => (0x09, false),
        Key::Num9 => (0x0A, false),
        Key::Num0 => (0x0B, false),
        Key::Minus => (0x0C, false),
        Key::Equals | Key::Plus => (0x0D, false),
        Key::Backspace => (0x0E, false),
        Key::Tab => (0x0F, false),
        Key::Q => (0x10, false),
        Key::W => (0x11, false),
        Key::E => (0x12, false),
        Key::R => (0x13, false),
        Key::T => (0x14, false),
        Key::Y => (0x15, false),
        Key::U => (0x16, false),
        Key::I => (0x17, false),
        Key::O => (0x18, false),
        Key::P => (0x19, false),
        Key::OpenBracket => (0x1A, false),
        Key::CloseBracket => (0x1B, false),
        Key::Enter => (0x1C, false),
        Key::A => (0x1E, false),
        Key::S => (0x1F, false),
        Key::D => (0x20, false),
        Key::F => (0x21, false),
        Key::G => (0x22, false),
        Key::H => (0x23, false),
        Key::J => (0x24, false),
        Key::K => (0x25, false),
        Key::L => (0x26, false),
        Key::Semicolon | Key::Colon => (0x27, false),
        Key::Quote => (0x28, false),
        Key::Backtick => (0x29, false),
        Key::Backslash | Key::Pipe => (0x2B, false),
        Key::Z => (0x2C, false),
        Key::X => (0x2D, false),
        Key::C => (0x2E, false),
        Key::V => (0x2F, false),
        Key::B => (0x30, false),
        Key::N => (0x31, false),
        Key::M => (0x32, false),
        Key::Comma => (0x33, false),
        Key::Period => (0x34, false),
        Key::Slash | Key::Questionmark => (0x35, false),
        Key::Space => (0x39, false),
        Key::F1 => (0x3B, false),
        Key::F2 => (0x3C, false),
        Key::F3 => (0x3D, false),
        Key::F4 => (0x3E, false),
        Key::F5 => (0x3F, false),
        Key::F6 => (0x40, false),
        Key::F7 => (0x41, false),
        Key::F8 => (0x42, false),
        Key::F9 => (0x43, false),
        Key::F10 => (0x44, false),
        Key::F11 => (0x57, false),
        Key::F12 => (0x58, false),
        Key::Home => (0x47, true),
        Key::ArrowUp => (0x48, true),
        Key::PageUp => (0x49, true),
        Key::ArrowLeft => (0x4B, true),
        Key::ArrowRight => (0x4D, true),
        Key::End => (0x4F, true),
        Key::ArrowDown => (0x50, true),
        Key::PageDown => (0x51, true),
        Key::Insert => (0x52, true),
        Key::Delete => (0x53, true),
        _ => return None,
    };
    Some(pair)
}

fn egui_key_to_x11_keysym(key: Key) -> Option<u32> {
    let ks = match key {
        Key::Backspace => 0xFF08,
        Key::Tab => 0xFF09,
        Key::Enter => 0xFF0D,
        Key::Escape => 0xFF1B,
        Key::Home => 0xFF50,
        Key::ArrowLeft => 0xFF51,
        Key::ArrowUp => 0xFF52,
        Key::ArrowRight => 0xFF53,
        Key::ArrowDown => 0xFF54,
        Key::PageUp => 0xFF55,
        Key::PageDown => 0xFF56,
        Key::End => 0xFF57,
        Key::Insert => 0xFF63,
        Key::Delete => 0xFFFF,
        Key::Space => 0x0020,
        Key::F1 => 0xFFBE,
        Key::F2 => 0xFFBF,
        Key::F3 => 0xFFC0,
        Key::F4 => 0xFFC1,
        Key::F5 => 0xFFC2,
        Key::F6 => 0xFFC3,
        Key::F7 => 0xFFC4,
        Key::F8 => 0xFFC5,
        Key::F9 => 0xFFC6,
        Key::F10 => 0xFFC7,
        Key::F11 => 0xFFC8,
        Key::F12 => 0xFFC9,
        Key::A => b'a' as u32,
        Key::B => b'b' as u32,
        Key::C => b'c' as u32,
        Key::D => b'd' as u32,
        Key::E => b'e' as u32,
        Key::F => b'f' as u32,
        Key::G => b'g' as u32,
        Key::H => b'h' as u32,
        Key::I => b'i' as u32,
        Key::J => b'j' as u32,
        Key::K => b'k' as u32,
        Key::L => b'l' as u32,
        Key::M => b'm' as u32,
        Key::N => b'n' as u32,
        Key::O => b'o' as u32,
        Key::P => b'p' as u32,
        Key::Q => b'q' as u32,
        Key::R => b'r' as u32,
        Key::S => b's' as u32,
        Key::T => b't' as u32,
        Key::U => b'u' as u32,
        Key::V => b'v' as u32,
        Key::W => b'w' as u32,
        Key::X => b'x' as u32,
        Key::Y => b'y' as u32,
        Key::Z => b'z' as u32,
        Key::Num0 => b'0' as u32,
        Key::Num1 => b'1' as u32,
        Key::Num2 => b'2' as u32,
        Key::Num3 => b'3' as u32,
        Key::Num4 => b'4' as u32,
        Key::Num5 => b'5' as u32,
        Key::Num6 => b'6' as u32,
        Key::Num7 => b'7' as u32,
        Key::Num8 => b'8' as u32,
        Key::Num9 => b'9' as u32,
        Key::Minus => b'-' as u32,
        Key::Equals => b'=' as u32,
        Key::Plus => b'+' as u32,
        Key::OpenBracket => b'[' as u32,
        Key::CloseBracket => b']' as u32,
        Key::Semicolon => b';' as u32,
        Key::Colon => b':' as u32,
        Key::Quote => b'\'' as u32,
        Key::Backtick => b'`' as u32,
        Key::Backslash => b'\\' as u32,
        Key::Pipe => b'|' as u32,
        Key::Comma => b',' as u32,
        Key::Period => b'.' as u32,
        Key::Slash => b'/' as u32,
        Key::Questionmark => b'?' as u32,
        _ => return None,
    };
    Some(ks)
}

/// Computes IronRDP AT scancode transitions `(scancode, extended, pressed)` when modifier
/// keys (`Shift`, `Ctrl`, `Alt`, `Win/Super`) change between frames.
fn diff_modifier_scancodes(
    prev: egui::Modifiers,
    cur: egui::Modifiers,
) -> Vec<(u8, bool, bool)> {
    let mut out = Vec::new();
    let pairs = [
        (prev.shift, cur.shift, 0x2A, false),        // Left Shift
        (prev.ctrl, cur.ctrl, 0x1D, false),          // Left Ctrl
        (prev.alt, cur.alt, 0x38, false),            // Left Alt
        (prev.mac_cmd, cur.mac_cmd, 0x5B, true),     // Super / Left Win
    ];
    for (was, is, sc, ext) in pairs {
        if was != is {
            out.push((sc, ext, is));
        }
    }
    out
}

/// Computes VNC X11 keysym transitions `(keysym, pressed)` when modifier keys change.
fn diff_modifier_keysyms(prev: egui::Modifiers, cur: egui::Modifiers) -> Vec<(u32, bool)> {
    let mut out = Vec::new();
    let pairs = [
        (prev.shift, cur.shift, 0xFFE1),     // XK_Shift_L
        (prev.ctrl, cur.ctrl, 0xFFE3),       // XK_Control_L
        (prev.alt, cur.alt, 0xFFE9),         // XK_Alt_L
        (prev.mac_cmd, cur.mac_cmd, 0xFFEB), // XK_Super_L
    ];
    for (was, is, ks) in pairs {
        if was != is {
            out.push((ks, is));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifier_diff_emits_shift_ctrl_alt_press_and_release() {
        let shift_down = egui::Modifiers {
            shift: true,
            ..egui::Modifiers::NONE
        };
        assert_eq!(
            diff_modifier_scancodes(egui::Modifiers::NONE, shift_down),
            vec![(0x2A, false, true)]
        );
        assert_eq!(
            diff_modifier_keysyms(egui::Modifiers::NONE, shift_down),
            vec![(0xFFE1, true)]
        );

        let ctrl_shift = egui::Modifiers {
            ctrl: true,
            shift: true,
            ..egui::Modifiers::NONE
        };
        assert_eq!(
            diff_modifier_scancodes(shift_down, ctrl_shift),
            vec![(0x1D, false, true)]
        );
        assert_eq!(
            diff_modifier_scancodes(ctrl_shift, egui::Modifiers::NONE),
            vec![(0x2A, false, false), (0x1D, false, false)]
        );
        assert_eq!(egui_key_to_scancode(Key::Plus), Some((0x0D, false)));
        assert_eq!(egui_key_to_scancode(Key::Colon), Some((0x27, false)));
    }
}
