use crate::session_mgr::{RuntimeTab, SessionManager};
use crate::theme::{ACCENT, AMBER, BG_ROOT, BG_TOOLBAR, BORDER, GREEN, PURPLE, RED, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use core_types::{ProtocolKind, SessionStatus};
use eframe::egui::{self, Color32, ColorImage, CornerRadius, EventFilter, Key, Margin, RichText, Sense, Stroke, TextureOptions, Vec2};
use proto_fdp::{
    keysym_to_evdev, FdpInputCmd, Modifiers as FdpModifiers, MouseButton as FdpMouseButton,
    QualityHint,
};
use proto_legacy::VncInputCmd;
use proto_rdp::RdpInputCmd;
use std::time::{Duration, Instant};
use uuid::Uuid;

const FDP_TEAL: Color32 = Color32::from_rgb(20, 184, 166);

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
    /// The graphical canvas was clicked/dragged — the owning pane should become keyboard-active.
    PaneFocused,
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
    is_active_pane: bool,
) -> Option<RdpToolbarAction> {
    let mut action = None;
    let tab_id = tab.id;
    let session_id = tab.session_id.clone();
    let title = tab.title.clone();
    let is_native_rdp = matches!(tab.backend, crate::session_mgr::SessionBackend::RdpNative);
    let is_fdp = tab.protocol == ProtocolKind::FerrumDesk;
    let mut pending_fdp_cmds: Vec<FdpInputCmd> = Vec::new();
    let mut pending_toast: Option<(crate::session_mgr::ToastLevel, String)> = None;

    // 1. native RDP/FDP/VNC Top Toolbar
    if let Some(rdp) = tab.rdp.as_mut() {
        let mut fdp_opt = tab.fdp.as_mut();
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
                        } else if is_fdp {
                            if let Some(fdp) = fdp_opt.as_deref_mut() {
                                if fdp.supports_dynamic_resize {
                                    if ui
                                        .small_button("自适应窗口")
                                        .on_hover_text("立即向远端 FerrumDesk 发送 ResizeRequest 适配当前窗口分辨率")
                                        .clicked()
                                    {
                                        let (pw, ph) = fdp.last_pane_phys;
                                        let tw = ((pw.max(640) as u32) & !1).clamp(640, 3840) as u16;
                                        let th = ((ph.max(480) as u32) & !1).clamp(480, 2160) as u16;
                                        let scale = (ui.ctx().pixels_per_point() * 1000.0).round().clamp(1000.0, 3000.0) as u32;
                                        pending_fdp_cmds.push(FdpInputCmd::Resize {
                                            display_id: fdp.active_display_id,
                                            width: tw,
                                            height: th,
                                            scale_millifactor: scale,
                                        });
                                    }
                                    ui.checkbox(&mut rdp.auto_fit, "自动适配")
                                        .on_hover_text("窗口尺寸改变时自动请求远端动态调整分辨率（虚拟桌面默认开启，物理桌面建议按需手动点击）");
                                }

                                // Multi-monitor switcher when remote reports 2+ displays
                                if fdp.displays.len() > 1 {
                                    let cur_disp_lbl = fdp
                                        .displays
                                        .iter()
                                        .find(|d| d.id == fdp.active_display_id)
                                        .map(|d| format!("{} ({}×{})", d.name, d.width, d.height))
                                        .unwrap_or_else(|| "主显示器".to_string());
                                    egui::ComboBox::from_id_salt(("fdp_disp_pick", tab_id))
                                        .selected_text(cur_disp_lbl)
                                        .width(120.0)
                                        .show_ui(ui, |ui| {
                                            if ui
                                                .selectable_label(fdp.active_display_id == 0, "全部 / 主屏")
                                                .clicked()
                                            {
                                                fdp.active_display_id = 0;
                                                pending_fdp_cmds.push(FdpInputCmd::SelectDisplay(None));
                                            }
                                            for d in &fdp.displays {
                                                let lbl = format!("{} ({}×{})", d.name, d.width, d.height);
                                                if ui
                                                    .selectable_label(fdp.active_display_id == d.id, lbl)
                                                    .clicked()
                                                {
                                                    fdp.active_display_id = d.id;
                                                    pending_fdp_cmds.push(FdpInputCmd::SelectDisplay(Some(d.id)));
                                                }
                                            }
                                        });
                                }

                                // Live Quality preset + FPS toggle + Keyframe refresh
                                let (q_lbl, next_q, next_lossless) = if fdp.quality >= 95 {
                                    ("无损画质", 85u8, true)
                                } else if fdp.quality >= 75 {
                                    ("均衡画质", 65u8, true)
                                } else {
                                    ("省流流畅", 98u8, true)
                                };
                                if ui
                                    .small_button(q_lbl)
                                    .on_hover_text("实时切换 FerrumDesk 混合编码画质：均衡(85) → 省流(65) → 无损(98)")
                                    .clicked()
                                {
                                    fdp.quality = next_q;
                                    fdp.lossless_text = next_lossless;
                                    fdp.throttle
                                        .quality
                                        .store(fdp.quality, std::sync::atomic::Ordering::Relaxed);
                                    fdp.throttle
                                        .lossless_text
                                        .store(fdp.lossless_text, std::sync::atomic::Ordering::Relaxed);
                                    fdp.throttle
                                        .server_throttled
                                        .store(false, std::sync::atomic::Ordering::SeqCst);
                                    pending_fdp_cmds.push(FdpInputCmd::QualityHint(QualityHint {
                                        target_fps: fdp.target_fps,
                                        quality: fdp.quality,
                                        lossless_text: fdp.lossless_text,
                                        request_keyframe: true,
                                    }));
                                }
                                let next_fps = if fdp.target_fps < 60 {
                                    60u16
                                } else if fdp.target_fps < 120 {
                                    120u16
                                } else if fdp.target_fps < 160 {
                                    160u16
                                } else {
                                    30u16
                                };
                                if ui
                                    .small_button(format!("{}FPS", fdp.target_fps))
                                    .on_hover_text("实时切换目标帧率 (30 → 60 → 120 → 160 FPS；会话设置最高支持 165 FPS)")
                                    .clicked()
                                {
                                    fdp.target_fps = next_fps;
                                    fdp.throttle
                                        .target_fps
                                        .store(fdp.target_fps, std::sync::atomic::Ordering::Relaxed);
                                    fdp.throttle
                                        .server_throttled
                                        .store(false, std::sync::atomic::Ordering::SeqCst);
                                    pending_fdp_cmds.push(FdpInputCmd::QualityHint(QualityHint {
                                        target_fps: fdp.target_fps,
                                        quality: fdp.quality,
                                        lossless_text: fdp.lossless_text,
                                        request_keyframe: false,
                                    }));
                                }
                                if ui
                                    .small_button("刷新帧")
                                    .on_hover_text("强制请求远端发送完整关键帧")
                                    .clicked()
                                {
                                    pending_fdp_cmds.push(FdpInputCmd::QualityHint(QualityHint {
                                        target_fps: fdp.target_fps,
                                        quality: fdp.quality,
                                        lossless_text: fdp.lossless_text,
                                        request_keyframe: true,
                                    }));
                                }
                                if ui
                                    .small_button("推剪贴板")
                                    .on_hover_text("将本机 Windows 剪贴板文本立即同步到远端 Linux")
                                    .clicked()
                                {
                                    if let Ok(mut cb) = arboard::Clipboard::new() {
                                        if let Ok(txt) = cb.get_text() {
                                            if !txt.is_empty() {
                                                fdp.last_remote_clipboard = txt.clone();
                                                pending_fdp_cmds.push(FdpInputCmd::ClipboardText(txt));
                                                pending_toast = Some((
                                                    crate::session_mgr::ToastLevel::Info,
                                                    "已将本机剪贴板推送到远端 FerrumDesk".to_string(),
                                                ));
                                            }
                                        }
                                    }
                                }
                                ui.toggle_value(&mut fdp.show_diag_drawer, "诊断")
                                    .on_hover_text("查看远端 ferrumd 后端、桌面环境及实时 stderr 诊断日志");
                            }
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
                                "fdp_ssh_stdio" => ("FDP/SSH", FDP_TEAL),
                                "fdp_tcp" => ("FDP/TCP", FDP_TEAL),
                                _ => ("VNC RFB", PURPLE),
                            };
                            ui.label(
                                RichText::new(eng_badge.0)
                                    .size(11.0)
                                    .strong()
                                    .color(eng_badge.1),
                            );
                            ui.separator();
                            if is_fdp {
                                if let Some(fdp) = fdp_opt.as_deref() {
                                    let mut parts = Vec::new();
                                    if !fdp.backend_name.is_empty() {
                                        if !fdp.desktop_env.is_empty() {
                                            parts.push(format!("{}·{}", fdp.backend_name, fdp.desktop_env));
                                        } else {
                                            parts.push(fdp.backend_name.clone());
                                        }
                                    }
                                    parts.push(format!("{}×{}", rdp.desktop_w, rdp.desktop_h));
                                    if fdp.stats_fps_x10 > 0 || fdp.stats_kbps > 0 {
                                        // Tile mode reports how much of the screen changed; video
                                        // mode reports which encoder is producing the stream.
                                        let tail = if fdp.stats_encoder.is_empty() {
                                            format!("脏{}%", fdp.stats_dirty_pct)
                                        } else {
                                            video_encoder_badge(&fdp.stats_encoder)
                                        };
                                        parts.push(format!(
                                            "{:.1} FPS · {} kbps · 抓{:.1}ms 编{:.1}ms · {tail}",
                                            f32::from(fdp.stats_fps_x10) / 10.0,
                                            fdp.stats_kbps,
                                            f64::from(fdp.stats_capture_us) / 1000.0,
                                            f64::from(fdp.stats_encode_us) / 1000.0,
                                        ));
                                    }
                                    ui.label(
                                        RichText::new(parts.join(" | "))
                                            .size(11.0)
                                            .color(TEXT_SECONDARY),
                                    );
                                }
                            } else {
                                ui.label(
                                    RichText::new(format!(
                                        "{}×{} · {}% DPI",
                                        rdp.desktop_w, rdp.desktop_h, rdp.desktop_scale
                                    ))
                                    .size(11.0)
                                    .color(TEXT_SECONDARY),
                                );
                            }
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
                                        "点击切换 RDP 键盘钩子模式（自动重连生效）：\n• 仅全屏 (2，推荐)：与系统 mstsc 默认一致，仅全屏时接管系统快捷键，避免窗口模式干扰本机游戏与 Alt+Tab\n• 全远程 (1)：窗口和全屏时 Win+D / Alt+Tab 等均发往远程\n• 本机兼容 (0)：关闭 Win 键钩子处理，适合排查 Shift / 第三方输入法冲突",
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

    for cmd in pending_fdp_cmds.drain(..) {
        mgr.send_fdp_input(tab, cmd);
    }
    if let Some((lvl, msg)) = pending_toast.take() {
        mgr.emit_toast(lvl, msg);
    }

    // Error banner
    if let Some(ref err) = tab.error {
        let err_copy = err.clone();
        egui::Frame::NONE
            .fill(Color32::from_rgb(56, 20, 26))
            .inner_margin(Margin::symmetric(10, 6))
            .stroke(Stroke::new(1.0, Color32::from_rgb(138, 42, 54)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("⚠ 连接 / 远端诊断错误").strong().color(RED).size(12.5));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("复制错误").clicked() {
                            ui.ctx().copy_text(err_copy.clone());
                            mgr.emit_toast(crate::session_mgr::ToastLevel::Info, "已复制错误信息");
                        }
                    });
                });
                ui.add_space(2.0);
                egui::ScrollArea::vertical()
                    .id_salt(("tab_err_scroll", tab_id))
                    .max_height(140.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(err.as_str()).color(Color32::from_rgb(252, 180, 180)).size(11.5),
                            )
                            .wrap(),
                        );
                    });
            });
    }

    // FerrumDesk live diagnostics drawer & all-black frame helper banner
    if is_fdp {
        let stderr_text = match &tab.backend {
            crate::session_mgr::SessionBackend::FerrumDesk(h) => h.stderr_snapshot(),
            _ => String::new(),
        };
        if let Some(fdp) = tab.fdp.as_mut() {
            if fdp.all_black_frames >= 1 && tab.status == SessionStatus::Active {
                let hint = if fdp.backend_name.contains("virtual") {
                    format!(
                        "远端当前运行在无头虚拟桌面 ({}) 且画面为纯黑：请检查远端是否已安装桌面环境/终端（如 xfce4 / openbox / xterm），或将远端 ferrumd 升级至最新版。",
                        fdp.backend_name
                    )
                } else if fdp.backend_name.starts_with("x11") {
                    format!(
                        "远端当前后端为 {}（{} / {}）且画面为纯黑：可能是误连到 Wayland 下的 Xwayland，或远端 X11 屏幕锁屏/息屏、旧版 ferrumd 缩放重置了 CRTC。",
                        fdp.backend_name, fdp.display_server, fdp.desktop_env
                    )
                } else {
                    format!(
                        "远端当前后端为 {}（{} / {}）且画面为纯黑，请点击右侧「诊断」查看 ferrumd 日志。",
                        fdp.backend_name, fdp.display_server, fdp.desktop_env
                    )
                };
                egui::Frame::NONE
                    .fill(Color32::from_rgb(52, 38, 12))
                    .inner_margin(Margin::symmetric(10, 5))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(146, 102, 24)))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(format!("ℹ {hint}")).color(AMBER).size(11.5));
                            if !fdp.show_diag_drawer && ui.small_button("查看 ferrumd 日志").clicked() {
                                fdp.show_diag_drawer = true;
                            }
                        });
                    });
            }

            if fdp.show_diag_drawer {
                egui::Frame::NONE
                    .fill(Color32::from_rgb(13, 19, 31))
                    .inner_margin(Margin::symmetric(10, 6))
                    .stroke(Stroke::new(1.0, BORDER))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "FerrumDesk 诊断 — 主机: {} | 系统: {} | 后端: {} | 显示服务: {} | 桌面: {} | 动态缩放: {}",
                                    fdp.hostname,
                                    if fdp.os_pretty_name.is_empty() { "-" } else { fdp.os_pretty_name.as_str() },
                                    fdp.backend_name,
                                    if fdp.display_server.is_empty() { "-" } else { fdp.display_server.as_str() },
                                    if fdp.desktop_env.is_empty() { "-" } else { fdp.desktop_env.as_str() },
                                    if fdp.supports_dynamic_resize { "支持" } else { "不支持" },
                                ))
                                .size(11.5)
                                .color(ACCENT),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("收起").clicked() {
                                    fdp.show_diag_drawer = false;
                                }
                            });
                        });
                        if !fdp.server_notices.is_empty() {
                            ui.add_space(4.0);
                            for notice in &fdp.server_notices {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("• {notice}")).size(11.0).color(AMBER),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                        if !stderr_text.trim().is_empty() {
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical()
                                .id_salt(("fdp_diag_scroll", tab_id))
                                .max_height(110.0)
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(stderr_text.trim())
                                            .monospace()
                                            .size(10.5)
                                            .color(TEXT_SECONDARY),
                                    );
                                });
                        } else if fdp.transport == "tcp" && fdp.server_notices.is_empty() {
                            ui.label(
                                RichText::new("TCP 直连模式无 stderr 日志流；服务端回退/异常信息会直接显示于此，完整调试日志请在 Linux 端查看 ferrumd 控制台输出（可加 --log-level debug）。")
                                    .size(11.0)
                                    .color(TEXT_DIM),
                            );
                        }
                    });
            }
        }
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
                let (cur_dpi, cur_move_gen, in_sizemove, is_main_fg) = (
                    proto_rdp::native_win::get_window_dpi(mgr.main_hwnd),
                    proto_rdp::native_win::main_window_move_generation(),
                    proto_rdp::native_win::is_main_window_in_sizemove(),
                    proto_rdp::native_win::is_window_foreground_on_ui_thread(mgr.main_hwnd),
                );
                #[cfg(not(windows))]
                let (cur_dpi, cur_move_gen, in_sizemove, is_main_fg) = (96u32, 0u64, false, true);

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

                // Never call blocking COM UpdateSessionDisplaySettings mid-drag, while FerrumTerm
                // is in the background (e.g. a fullscreen local game sent WM_DISPLAYCHANGE!), or
                // while a modal/popup hides RDP. When backgrounded, keep pending_fit_at queued
                // with ZERO background repaint timers until FerrumTerm regains foreground!
                if in_sizemove || !is_main_fg || modal_open || egui::Popup::is_any_open(ui.ctx()) {
                    if is_main_fg && rdp.pending_fit_at.is_some() {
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
        if !detached
            && !rdp_fs
            && !modal_open
            && !egui::Popup::is_any_open(ui.ctx())
            && proto_rdp::native_win::is_window_foreground_on_ui_thread(mgr.main_hwnd)
        {
            proto_rdp::native_win::focus_rdp_if_connected_on_ui_thread(tab_id);
            if resp.clicked() {
                proto_rdp::native_win::focus_rdp_on_ui_thread(tab_id);
            }
        }
        let _ = resp;
        return action;
    }

    // 3. Pure-Rust IronRDP / FerrumDesk (FDP) / VNC Framebuffer Texture Rendering
    if tab.status == SessionStatus::Connecting {
        let avail = ui.available_size();
        let (rect, _) = ui.allocate_exact_size(avail, Sense::hover());
        ui.painter().rect_filled(rect, CornerRadius::ZERO, BG_ROOT);
        let conn_msg = if is_fdp {
            let is_ssh = tab
                .fdp
                .as_ref()
                .map(|f| f.transport != "tcp")
                .unwrap_or(true);
            if is_ssh {
                "正在通过 SSH 隧道启动远端 FerrumDesk (ferrumd)..."
            } else {
                "正在连接 FerrumDesk (FDP v1) 服务端..."
            }
        } else {
            "正在连接远程桌面..."
        };
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            conn_msg,
            egui::FontId::proportional(15.0),
            AMBER,
        );
        if is_fdp {
            ui.painter().text(
                egui::pos2(rect.center().x, rect.center().y + 28.0),
                egui::Align2::CENTER_CENTER,
                "提示：Ubuntu GNOME / KDE Wayland 首次连接时，请在远端屏幕点击「共享 / 允许」授权（记住后后续将免弹窗）",
                egui::FontId::proportional(11.5),
                TEXT_DIM,
            );
        }
        return action;
    }

    let Some(gfx) = tab.gfx.as_mut() else {
        return action;
    };

    // Left behind only when the renderer has no GL context for a native upload.
    gfx.blit_pending_video();

    // Skip allocating/uploading the fallback tile texture when H.264 native video is active
    // (saves a full 33 MiB GPU texture allocation + upload at 4K!).
    if !gfx.show_video && (gfx.dirty || gfx.texture.is_none()) {
        let fb_w = gfx.width as usize;
        let fb_h = gfx.height as usize;
        let make_image = |size: [usize; 2], bytes: &[u8]| {
            if is_fdp {
                // FDP tiles are always opaque (alpha == 255), so premultiplied RGBA is
                // bit-identical and avoids an O(pixels) float premultiply pass at 160 FPS.
                ColorImage::from_rgba_premultiplied(size, bytes)
            } else {
                ColorImage::from_rgba_unmultiplied(size, bytes)
            }
        };
        let upload_full = gfx.texture.is_none()
            || gfx.full_dirty
            || gfx.dirty_rect.is_none_or(|(x0, y0, x1, y1)| {
                let area = x1.saturating_sub(x0) * y1.saturating_sub(y0);
                let total = (fb_w * fb_h).max(1);
                area * 4 >= total * 3
            });

        if upload_full {
            let img = make_image([fb_w, fb_h], &gfx.rgba);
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
        } else if let Some((x0, y0, x1, y1)) = gfx.dirty_rect {
            let sub_w = x1.saturating_sub(x0);
            let sub_h = y1.saturating_sub(y0);
            if sub_w > 0 && sub_h > 0 {
                let sub_rgba = gfx.copy_sub_rgba(x0, y0, x1, y1);
                let sub_img = make_image([sub_w, sub_h], &sub_rgba);
                if let Some(tex) = gfx.texture.as_mut() {
                    tex.set_partial([x0, y0], sub_img, TextureOptions::LINEAR);
                }
            }
        }
        gfx.dirty = false;
        gfx.full_dirty = false;
        gfx.dirty_rect = None;
    }

    let avail = ui.available_size();
    let (outer_rect, _) =
        ui.allocate_exact_size(Vec2::new(avail.x.max(40.0), avail.y.max(40.0)), Sense::empty());
    ui.painter().rect_filled(outer_rect, CornerRadius::ZERO, BG_ROOT);

    // Track pane physical pixels for FerrumDesk auto-resize (debounced 400ms)
    if is_fdp {
        let ppp = ui.ctx().pixels_per_point();
        let pw = ((outer_rect.width() * ppp).round() as u32 & !1).clamp(640, 3840) as u16;
        let ph = ((outer_rect.height() * ppp).round() as u32 & !1).clamp(480, 2160) as u16;
        let auto_fit = tab.rdp.as_ref().map(|r| r.auto_fit).unwrap_or(false);
        if let Some(fdp) = tab.fdp.as_mut() {
            let prev = fdp.last_pane_phys;
            fdp.last_pane_phys = (pw, ph);
            let changed = prev.0 > 0
                && ((i32::from(prev.0) - i32::from(pw)).abs() > 14
                    || (i32::from(prev.1) - i32::from(ph)).abs() > 14);
            if auto_fit && fdp.supports_dynamic_resize && changed {
                fdp.pending_resize_at = Some(Instant::now() + Duration::from_millis(400));
            }
            if let Some(when) = fdp.pending_resize_at {
                if Instant::now() >= when {
                    fdp.pending_resize_at = None;
                    if auto_fit && fdp.supports_dynamic_resize && tab.status == SessionStatus::Active {
                        let scale = (ppp * 1000.0).round().clamp(1000.0, 3000.0) as u32;
                        pending_fdp_cmds.push(FdpInputCmd::Resize {
                            display_id: fdp.active_display_id,
                            width: pw,
                            height: ph,
                            scale_millifactor: scale,
                        });
                    }
                } else {
                    ui.ctx()
                        .request_repaint_after(when.saturating_duration_since(Instant::now()));
                }
            }
        }
    }

    let zoom = tab.rdp.as_ref().map(|r| r.zoom_percent).unwrap_or(100) as f32 / 100.0;
    let src_w = gfx.width.max(1) as f32;
    let src_h = gfx.height.max(1) as f32;
    let fb_w_u16 = gfx.width.max(1);
    let fb_h_u16 = gfx.height.max(1);
    let fit_scale = (outer_rect.width() / src_w).min(outer_rect.height() / src_h);
    let draw_scale = (fit_scale * zoom).max(0.2);
    let draw_size = Vec2::new(src_w * draw_scale, src_h * draw_scale);
    let img_rect = egui::Rect::from_center_size(outer_rect.center(), draw_size);

    // Video frames live in their own native texture, tiles in egui's; whichever produced the
    // last frame is the one on screen.
    let full_uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
    let (texture_id, uv) = match gfx.active_video().filter(|_| gfx.show_video) {
        Some(video) => (
            Some(video.id()),
            video.uv_rect(gfx.width.max(1), gfx.height.max(1)),
        ),
        None => (
            gfx.texture.as_ref().map(|tex| tex.id()),
            full_uv,
        ),
    };
    if let Some(texture_id) = texture_id {
        ui.painter().image(texture_id, img_rect, uv, Color32::WHITE);
    }

    // FerrumDesk remote hardware cursor sprite overlay
    let mut remote_cursor_rendered = false;
    if is_fdp {
        if let Some(fdp) = tab.fdp.as_mut() {
            if fdp.cursor_visible && fdp.cursor_size.0 > 0 && fdp.cursor_size.1 > 0 && !fdp.cursor_rgba.is_empty() {
                let expected = usize::from(fdp.cursor_size.0) * usize::from(fdp.cursor_size.1) * 4;
                if fdp.cursor_rgba.len() == expected {
                    if fdp.cursor_dirty || fdp.cursor_tex.is_none() {
                        let cimg = ColorImage::from_rgba_unmultiplied(
                            [fdp.cursor_size.0 as usize, fdp.cursor_size.1 as usize],
                            &fdp.cursor_rgba,
                        );
                        match fdp.cursor_tex.as_mut() {
                            Some(t) => t.set(cimg, TextureOptions::LINEAR),
                            None => {
                                fdp.cursor_tex = Some(ui.ctx().load_texture(
                                    format!("fdp_cur_{tab_id}"),
                                    cimg,
                                    TextureOptions::LINEAR,
                                ));
                            }
                        }
                        fdp.cursor_dirty = false;
                    }
                    if let Some(ref ctex) = fdp.cursor_tex {
                        let cx = img_rect.left()
                            + (f32::from(fdp.cursor_pos.0) - f32::from(fdp.cursor_hotspot.0))
                                * draw_scale;
                        let cy = img_rect.top()
                            + (f32::from(fdp.cursor_pos.1) - f32::from(fdp.cursor_hotspot.1))
                                * draw_scale;
                        let crect = egui::Rect::from_min_size(
                            egui::pos2(cx, cy),
                            Vec2::new(
                                f32::from(fdp.cursor_size.0) * draw_scale,
                                f32::from(fdp.cursor_size.1) * draw_scale,
                            ),
                        );
                        ui.painter().with_clip_rect(img_rect).image(
                            ctex.id(),
                            crect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                        remote_cursor_rendered = true;
                    }
                }
            }
        }
    }

    let interact_resp = ui.interact(
        img_rect,
        ui.make_persistent_id(("gfx_input", tab_id)),
        Sense::click_and_drag(),
    );
    // Hide the local Windows cursor over the active remote screen whenever the remote side
    // already renders its own cursor (either via FDP `CursorUpdate` sprites on X11/Xvfb, or
    // embedded directly inside the PipeWire/DRM video stream on Wayland GNOME/KDE/wlroots)
    // so users never see two overlapping mouse cursors!
    let embedded_remote_cursor = is_fdp
        && tab.status == SessionStatus::Active
        && tab.error.is_none()
        && tab.fdp.as_ref().is_some_and(|f| {
            f.backend_name.contains("wayland") || f.backend_name.contains("drm")
        });
    if (remote_cursor_rendered || embedded_remote_cursor)
        && interact_resp.hovered()
        && !modal_open
        && !egui::Popup::is_any_open(ui.ctx())
    {
        ui.ctx().set_cursor_icon(egui::CursorIcon::None);
    }
    // Reuse `interact_resp.id` as the focus ID so egui's Focus::end_pass always sees it in
    // `used_ids` (never clearing focus or disabling set_focus_lock_filter!).
    let focus_id = interact_resp.id;
    let can_focus = !modal_open && !egui::Popup::is_any_open(ui.ctx());
    if can_focus {
        ui.memory_mut(|m| m.interested_in_focus(focus_id, ui.layer_id()));
    }
    if interact_resp.clicked() || interact_resp.drag_started() {
        ui.memory_mut(|m| m.request_focus(focus_id));
        action = Some(RdpToolbarAction::PaneFocused);
    } else if is_active_pane && can_focus && ui.memory(|m| m.focused().is_none()) {
        // Auto-focus the active graphical pane when nothing else holds keyboard focus,
        // mirroring terminal panes so typing works immediately after connecting/switching tabs.
        ui.memory_mut(|m| m.request_focus(focus_id));
    }
    // The remote desktop owns Tab / arrows / Escape while focused; without this lock egui
    // would spend them on local focus navigation and the guest would never see them.
    if ui.memory(|m| m.has_focus(focus_id)) && can_focus {
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                focus_id,
                EventFilter {
                    tab: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: true,
                },
            );
        });
        if interact_resp.gained_focus() || !ui.memory(|m| m.had_focus_last_frame(focus_id)) {
            ui.ctx().request_repaint();
        }
    }

    let to_remote_xy = |pos: egui::Pos2| -> (u16, u16) {
        let rx = (((pos.x - img_rect.left()) / img_rect.width()) * src_w)
            .clamp(0.0, src_w - 1.0) as u16;
        let ry = (((pos.y - img_rect.top()) / img_rect.height()) * src_h)
            .clamp(0.0, src_h - 1.0) as u16;
        (rx, ry)
    };

    if !modal_open && !egui::Popup::is_any_open(ui.ctx()) {
        // Mouse events: honor both hover_pos and interact_pointer_pos so drags and moves right
        // up to the 1px right/bottom fullscreen edges never stall or drop!
        let pointer_pos = interact_resp
            .hover_pos()
            .or_else(|| interact_resp.interact_pointer_pos());
        if let Some(pos) = pointer_pos {
            let (rx, ry) = to_remote_xy(pos);
            let now = Instant::now();
            let move_min_interval = if is_fdp {
                let target_fps = tab
                    .fdp
                    .as_ref()
                    .map(|f| f.target_fps.max(30))
                    .unwrap_or(60);
                let us = (1_000_000u64 / u64::from(target_fps)).clamp(4_000, 12_000);
                Duration::from_micros(us)
            } else {
                Duration::from_millis(16)
            };
            let allow_move = tab
                .rdp
                .as_ref()
                .map(|r| now.duration_since(r.last_mouse_sent) >= move_min_interval)
                .unwrap_or(true);

            let (l_down, m_down, r_down, scroll_delta, events) = ui.input(|i| {
                (
                    i.pointer.primary_down(),
                    i.pointer.middle_down(),
                    i.pointer.secondary_down(),
                    i.smooth_scroll_delta,
                    i.events.clone(),
                )
            });
            let wheel_y = scroll_delta.y;

            if tab.protocol == ProtocolKind::FerrumDesk {
                let disp_id = tab.fdp.as_ref().map(|f| f.active_display_id).unwrap_or(0);
                let pointer_changed = tab
                    .fdp
                    .as_ref()
                    .map(|f| f.last_pointer_xy != Some((rx, ry)))
                    .unwrap_or(true);
                let mut sent_move = false;
                if allow_move && pointer_changed {
                    if let Some(r) = tab.rdp.as_mut() {
                        r.last_mouse_sent = now;
                    }
                    if let Some(f) = tab.fdp.as_mut() {
                        f.last_pointer_xy = Some((rx, ry));
                    }
                    pending_fdp_cmds.push(FdpInputCmd::PointerMove {
                        display_id: disp_id,
                        x: rx as i16,
                        y: ry as i16,
                        display_width: fb_w_u16,
                        display_height: fb_h_u16,
                    });
                    sent_move = true;
                }
                for ev in &events {
                    if let egui::Event::PointerButton {
                        button, pressed, ..
                    } = ev
                    {
                        let fdp_btn = match button {
                            egui::PointerButton::Primary => FdpMouseButton::Left,
                            egui::PointerButton::Middle => FdpMouseButton::Middle,
                            egui::PointerButton::Secondary => FdpMouseButton::Right,
                            egui::PointerButton::Extra1 => FdpMouseButton::Back,
                            egui::PointerButton::Extra2 => FdpMouseButton::Forward,
                        };
                        if !sent_move {
                            if let Some(f) = tab.fdp.as_mut() {
                                f.last_pointer_xy = Some((rx, ry));
                            }
                            pending_fdp_cmds.push(FdpInputCmd::PointerMove {
                                display_id: disp_id,
                                x: rx as i16,
                                y: ry as i16,
                                display_width: fb_w_u16,
                                display_height: fb_h_u16,
                            });
                            sent_move = true;
                        }
                        pending_fdp_cmds.push(FdpInputCmd::PointerButton {
                            button: fdp_btn,
                            pressed: *pressed,
                        });
                    }
                }
                if scroll_delta.x.abs() > 0.5 || scroll_delta.y.abs() > 0.5 {
                    let dx = (-scroll_delta.x * 2.5).round().clamp(-1200.0, 1200.0) as i16;
                    let dy = (scroll_delta.y * 2.5).round().clamp(-1200.0, 1200.0) as i16;
                    if dx != 0 || dy != 0 {
                        pending_fdp_cmds.push(FdpInputCmd::PointerScroll {
                            dx,
                            dy,
                            smooth: true,
                        });
                    }
                }
            } else if tab.protocol == ProtocolKind::Rdp {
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
                if tab.protocol == ProtocolKind::FerrumDesk {
                    let fdp_mods = egui_mods_to_fdp(cur_mods);
                    for (ks, pressed) in diff_modifier_keysyms(prev_mods, cur_mods) {
                        pending_fdp_cmds.push(FdpInputCmd::Key {
                            keysym: ks,
                            evdev_keycode: keysym_to_evdev(ks).unwrap_or(0),
                            pressed,
                            modifiers: fdp_mods,
                        });
                    }
                } else if tab.protocol == ProtocolKind::Rdp {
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

            let mut pushed_clipboard_this_frame = false;
            for ev in events {
                match ev {
                    egui::Event::Key {
                        key,
                        physical_key,
                        pressed,
                        ..
                    } => {
                        let eff_key = physical_key.unwrap_or(key);
                        if tab.protocol == ProtocolKind::FerrumDesk {
                            // Auto-sync Windows clipboard right before Ctrl+V reaches Linux!
                            if pressed && cur_mods.ctrl && !cur_mods.alt && key == Key::V && !pushed_clipboard_this_frame {
                                if let Ok(mut cb) = arboard::Clipboard::new() {
                                    if let Ok(txt) = cb.get_text() {
                                        if !txt.is_empty() {
                                            let changed = tab
                                                .fdp
                                                .as_ref()
                                                .map(|f| f.last_remote_clipboard != txt)
                                                .unwrap_or(true);
                                            if changed {
                                                if let Some(f) = tab.fdp.as_mut() {
                                                    f.last_remote_clipboard = txt.clone();
                                                }
                                                pending_fdp_cmds.push(FdpInputCmd::ClipboardText(txt));
                                                pushed_clipboard_this_frame = true;
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ks) = egui_key_to_x11_keysym(eff_key)
                                .or_else(|| egui_key_to_x11_keysym(key))
                            {
                                pending_fdp_cmds.push(FdpInputCmd::Key {
                                    keysym: ks,
                                    evdev_keycode: keysym_to_evdev(ks).unwrap_or(0),
                                    pressed,
                                    modifiers: egui_mods_to_fdp(cur_mods),
                                });
                            }
                        } else if tab.protocol == ProtocolKind::Rdp {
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
                    egui::Event::Text(text)
                        if tab.protocol == ProtocolKind::FerrumDesk
                            && !cur_mods.ctrl
                            && !cur_mods.alt
                            && !cur_mods.mac_cmd
                            && text.chars().any(|c| !c.is_ascii()) =>
                    {
                        // Direct UTF-8 IME / CJK text injection (Chinese, Japanese, emoji, fullwidth)
                        pending_fdp_cmds.push(FdpInputCmd::TextInput(text));
                    }
                    egui::Event::Paste(text)
                        if tab.protocol == ProtocolKind::FerrumDesk
                            && !text.is_empty()
                            && !pushed_clipboard_this_frame =>
                    {
                        if let Some(f) = tab.fdp.as_mut() {
                            f.last_remote_clipboard = text.clone();
                        }
                        pending_fdp_cmds.push(FdpInputCmd::ClipboardText(text));
                        pushed_clipboard_this_frame = true;
                    }
                    _ => {}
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
                if tab.protocol == ProtocolKind::FerrumDesk {
                    for (ks, pressed) in diff_modifier_keysyms(prev_mods, egui::Modifiers::NONE) {
                        pending_fdp_cmds.push(FdpInputCmd::Key {
                            keysym: ks,
                            evdev_keycode: keysym_to_evdev(ks).unwrap_or(0),
                            pressed,
                            modifiers: FdpModifiers::default(),
                        });
                    }
                } else if tab.protocol == ProtocolKind::Rdp {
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

    for cmd in pending_fdp_cmds {
        mgr.send_fdp_input(tab, cmd);
    }

    action
}

/// Status-bar label for the server's whole-frame video encoder, so it is obvious at a glance
/// whether a session is on GPU encoding or on a CPU fallback.
fn video_encoder_badge(name: &str) -> String {
    match name {
        "h264_nvenc" => "NVENC 硬件编码".to_string(),
        "h264_vaapi" => "VA-API 硬件编码".to_string(),
        "libx264" => "x264 软件编码".to_string(),
        "openh264" => "OpenH264 软件编码".to_string(),
        other => other.to_string(),
    }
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

/// Computes VNC / FDP X11 keysym transitions `(keysym, pressed)` when modifier keys change.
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

fn egui_mods_to_fdp(m: egui::Modifiers) -> FdpModifiers {
    let mut bits = 0u16;
    if m.shift {
        bits |= FdpModifiers::SHIFT;
    }
    if m.ctrl {
        bits |= FdpModifiers::CTRL;
    }
    if m.alt {
        bits |= FdpModifiers::ALT;
    }
    if m.mac_cmd {
        bits |= FdpModifiers::SUPER;
    }
    FdpModifiers(bits)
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

    /// Regression for "remote shortcuts lost": without a focus lock egui spends Tab on local
    /// focus navigation (the canvas loses focus and every later key is dropped), while the
    /// lock keeps the canvas focused and leaves the Tab event for the remote keyboard.
    #[test]
    fn focus_lock_keeps_tab_and_arrows_for_the_remote_pane() {
        fn tab_pass(ctx: &egui::Context, canvas: egui::Id, other: egui::Id, lock: bool, tab: bool) {
            let mut raw = egui::RawInput::default();
            if tab {
                raw.events.push(egui::Event::Key {
                    key: Key::Tab,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                });
            }
            ctx.begin_pass(raw);
            // Register the widgets' rects so the focus dead-man's-switch sees them as alive.
            ctx.check_for_id_clash(canvas, egui::Rect::from_min_size(egui::Pos2::ZERO, egui::Vec2::new(100.0, 100.0)), "canvas");
            ctx.check_for_id_clash(other, egui::Rect::from_min_size(egui::pos2(200.0, 0.0), egui::Vec2::new(50.0, 20.0)), "other");
            ctx.memory_mut(|m| m.interested_in_focus(canvas, egui::LayerId::background()));
            ctx.memory_mut(|m| m.interested_in_focus(other, egui::LayerId::background()));
            if lock {
                ctx.memory_mut(|m| {
                    m.set_focus_lock_filter(
                        canvas,
                        EventFilter {
                            tab: true,
                            horizontal_arrows: true,
                            vertical_arrows: true,
                            escape: true,
                        },
                    );
                });
            }
            let mut output = ctx.end_pass();
            output.textures_delta.clear();
        }

        let canvas = egui::Id::unique("gfx_canvas");
        let other = egui::Id::unique("other_button");

        // Unlocked (the old behaviour): Tab moves focus away from the canvas.
        let ctx = egui::Context::default();
        ctx.memory_mut(|m| m.request_focus(canvas));
        tab_pass(&ctx, canvas, other, false, false);
        tab_pass(&ctx, canvas, other, false, true);
        assert!(
            !ctx.memory(|m| m.has_focus(canvas)),
            "without the lock Tab must navigate away (pre-fix behaviour)"
        );

        // Locked (the fix): the lock is re-applied every frame like the real pane does, so
        // by the time Tab arrives the canvas keeps focus and still sees the press.
        let ctx = egui::Context::default();
        ctx.memory_mut(|m| m.request_focus(canvas));
        tab_pass(&ctx, canvas, other, true, false);
        tab_pass(&ctx, canvas, other, true, true);
        assert!(
            ctx.memory(|m| m.has_focus(canvas)),
            "with the lock the canvas must keep focus on Tab"
        );
        assert!(ctx.input(|i| i.events.iter().any(|e| matches!(
            e,
            egui::Event::Key { key: Key::Tab, pressed: true, .. }
        ))));
    }
}
