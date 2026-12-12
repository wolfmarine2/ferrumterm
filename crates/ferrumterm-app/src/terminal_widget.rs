use crate::session_mgr::{RuntimeTab, SessionManager};
use crate::theme::{ACCENT, AMBER, BG_TERMINAL, BG_TOOLBAR, BORDER, GREEN, RED, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use core_types::SessionStatus;
use eframe::egui::{self, Color32, CornerRadius, Event, EventFilter, FontId, Key, Margin, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::num::NonZeroU16;
use uuid::Uuid;

pub struct TerminalUiOutput {
    pub typed_bytes: Vec<u8>,
    pub resized_to: Option<(u16, u16)>,
    pub focused: bool,
    pub toggle_syntax: bool,
    pub toggle_log: bool,
    pub clear_screen: bool,
    pub reconnect_clicked: bool,
}

impl Default for TerminalUiOutput {
    fn default() -> Self {
        Self {
            typed_bytes: Vec::new(),
            resized_to: None,
            focused: false,
            toggle_syntax: false,
            toggle_log: false,
            clear_screen: false,
            reconnect_clicked: false,
        }
    }
}

/// Renders a full native pure-Rust GPU-accelerated VT100 terminal widget.
pub fn render_terminal_pane(
    ui: &mut egui::Ui,
    tab: &mut RuntimeTab,
    is_active_pane: bool,
    force_focus: bool,
    multi_exec_enabled: bool,
    modal_open: bool,
) -> TerminalUiOutput {
    let mut out = TerminalUiOutput::default();

    let Some(term) = tab.terminal.as_mut() else {
        return out;
    };

    // 1. Compact micro-toolbar at top of terminal
    egui::Frame::NONE
        .fill(BG_TOOLBAR)
        .inner_margin(Margin::symmetric(8, 3))
        .stroke(Stroke::new(1.0, BORDER))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (dot_color, status_text) = match tab.status {
                    SessionStatus::Active => (GREEN, "已连接"),
                    SessionStatus::Connecting => (AMBER, "连接中..."),
                    SessionStatus::Reconnecting => (AMBER, "重连中..."),
                    SessionStatus::Disconnected => (TEXT_DIM, "已断开"),
                    SessionStatus::Error => (RED, "连接错误"),
                };
                ui.label(RichText::new("●").size(10.0).color(dot_color));
                ui.label(RichText::new(status_text).size(11.5).color(TEXT_SECONDARY));

                if let Some(ref cwd) = tab.cwd {
                    ui.separator();
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("CWD: {cwd}")).size(11.5).color(ACCENT),
                        )
                        .truncate(),
                    );
                }
                if tab.x11_active {
                    ui.label(RichText::new("X11").size(10.5).strong().color(GREEN));
                }
                if multi_exec_enabled {
                    ui.label(
                        RichText::new("[群发广播中]")
                            .size(11.0)
                            .strong()
                            .color(AMBER),
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("A+")
                        .on_hover_text("增大终端字体")
                        .clicked()
                    {
                        term.font_size = (term.font_size + 1.0).min(24.0);
                    }
                    if ui
                        .small_button("A-")
                        .on_hover_text("减小终端字体")
                        .clicked()
                    {
                        term.font_size = (term.font_size - 1.0).max(10.0);
                    }
                    if ui
                        .selectable_label(term.search_open, "搜索")
                        .on_hover_text("终端内容搜索 (Ctrl+Shift+F)")
                        .clicked()
                    {
                        term.search_open = !term.search_open;
                    }
                    let syn_lbl = if term.syntax_highlight { "高亮:开" } else { "高亮:关" };
                    if ui
                        .selectable_label(term.syntax_highlight, syn_lbl)
                        .on_hover_text("切换终端输出语法高亮 (日志/IP/URL/错误着色)")
                        .clicked()
                    {
                        out.toggle_syntax = true;
                    }
                    let log_on = term.logging_path.is_some();
                    let log_lbl = if log_on { "记录中" } else { "日志" };
                    if ui
                        .selectable_label(log_on, log_lbl)
                        .on_hover_text("开始/停止将终端会话输出保存到本地日志文件")
                        .clicked()
                    {
                        out.toggle_log = true;
                    }
                    if matches!(tab.status, SessionStatus::Disconnected | SessionStatus::Error) {
                        if ui.small_button("↻ 重连").clicked() {
                            out.reconnect_clicked = true;
                        }
                    }
                });
            });

            // Optional inline search bar
            if term.search_open {
                ui.add_space(3.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("查找:").size(11.5).color(TEXT_SECONDARY));
                    ui.add(
                        egui::TextEdit::singleline(&mut term.search_query)
                            .desired_width(220.0)
                            .hint_text("输入关键字高亮匹配..."),
                    );
                    if ui.small_button("清除").clicked() {
                        term.search_query.clear();
                    }
                    if ui.small_button("关闭").clicked() {
                        term.search_open = false;
                    }
                });
            }
        });

    // Error banner if connection failed
    if let Some(ref err) = tab.error {
        egui::Frame::NONE
            .fill(Color32::from_rgb(56, 20, 26))
            .inner_margin(Margin::symmetric(10, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("⚠ {err}")).color(RED).size(12.0));
                });
            });
    }

    // Reserve height for bottom Remote Linux Monitor Bar if metrics present
    let has_monitor = tab.monitor_metrics.is_some();
    let monitor_h = if has_monitor { 26.0 } else { 0.0 };

    // 2. Main Terminal Canvas
    // Register the canvas interaction under `focus_id` itself so egui's Focus::end_pass
    // dead-man's switch always sees `focus_id` in `used_ids` and never wipes terminal focus!
    let avail = ui.available_size();
    let canvas_size = Vec2::new(avail.x.max(80.0), (avail.y - monitor_h).max(80.0));
    let (rect, _) = ui.allocate_exact_size(canvas_size, Sense::empty());
    let focus_id = ui.make_persistent_id(("term_focus", tab.id));
    let response = ui.interact(rect, focus_id, Sense::click_and_drag());

    let can_focus = !modal_open && !egui::Popup::is_any_open(ui.ctx()) && !term.search_open;
    if can_focus {
        ui.memory_mut(|m| m.interested_in_focus(focus_id, ui.layer_id()));
    }
    if response.clicked() || response.drag_started() || (force_focus && can_focus) {
        ui.memory_mut(|m| m.request_focus(focus_id));
        out.focused = true;
    } else if is_active_pane && can_focus {
        // Keep focus smoothly when active and no other widget (e.g. TextEdit) holds focus
        if ui.memory(|m| m.focused().is_none()) {
            ui.memory_mut(|m| m.request_focus(focus_id));
        }
    }
    let has_focus = ui.memory(|m| m.has_focus(focus_id)) && !modal_open && !term.search_open;
    if has_focus {
        // Tab (completion), arrows (history) and Escape belong to the shell, not to egui's
        // local focus navigation.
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
        // `set_focus_lock_filter` requires `had_focus_last_frame(focus_id)`; repaint once when
        // gaining focus so the lock installs immediately before any Tab/Arrow/Esc arrives.
        if response.gained_focus() || !ui.memory(|m| m.had_focus_last_frame(focus_id)) {
            ui.ctx().request_repaint();
        }
    }

    // Measure crisp monospace cell geometry
    let font_id = FontId::monospace(term.font_size);
    let (cell_w, cell_h) = ui.ctx().fonts_mut(|f| {
        let cw = f.glyph_width(&font_id, 'M').max(6.0);
        let ch = (f.row_height(&font_id) * 1.12).max(12.0);
        (cw, ch)
    });

    let pad = 6.0;
    let inner = rect.shrink(pad);
    let new_cols = ((inner.width() / cell_w).floor() as u16).clamp(16, 400);
    let new_rows = ((inner.height() / cell_h).floor() as u16).clamp(4, 160);

    if new_cols != term.cols || new_rows != term.rows {
        term.cols = new_cols;
        term.rows = new_rows;
        if let (Some(r), Some(c)) = (NonZeroU16::new(new_rows), NonZeroU16::new(new_cols)) {
            term.parser.screen_mut().set_size(r, c);
        }
        out.resized_to = Some((new_cols, new_rows));
    }

    // Handle mouse wheel scrollback
    if response.hovered() {
        let scroll_delta = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll_delta.abs() > 1.0 {
            let lines = (scroll_delta / cell_h).round() as isize;
            if lines != 0 {
                let cur = term.parser.screen().scrollback() as isize;
                let max_sb = term.parser.screen().scrollback_len() as isize;
                let next = (cur + lines).clamp(0, max_sb) as usize;
                term.parser.screen_mut().set_scrollback(next);
            }
        }
    }

    // Mouse text selection
    let pos_to_cell = |pos: Pos2| -> (u16, u16) {
        let col = (((pos.x - inner.left()) / cell_w).floor() as i32)
            .clamp(0, (term.cols.saturating_sub(1)) as i32) as u16;
        let row = (((pos.y - inner.top()) / cell_h).floor() as i32)
            .clamp(0, (term.rows.saturating_sub(1)) as i32) as u16;
        (row, col)
    };

    if response.drag_started_by(egui::PointerButton::Primary) {
        if let Some(pos) = response.interact_pointer_pos() {
            let cell = pos_to_cell(pos);
            term.selection_anchor = Some(cell);
            term.selection_end = Some(cell);
        }
    } else if response.dragged_by(egui::PointerButton::Primary) {
        if let Some(pos) = response.interact_pointer_pos() {
            term.selection_end = Some(pos_to_cell(pos));
        }
    } else if response.clicked_by(egui::PointerButton::Primary) {
        term.selection_anchor = None;
        term.selection_end = None;
    }

    // Middle-click paste (classic classic terminal behavior!)
    if response.clicked_by(egui::PointerButton::Middle) {
        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(text) = cb.get_text() {
                out.typed_bytes.extend_from_slice(encode_paste(&text, term.parser.screen().bracketed_paste()).as_bytes());
            }
        }
    }

    // Native right-click context menu on terminal
    response.context_menu(|ui| {
        ui.set_min_width(180.0);
        let has_sel = normalized_selection(term).is_some();
        if ui.add_enabled(has_sel, egui::Button::new("复制选中 (Copy)")).clicked() {
            copy_selection_to_clipboard(term);
            ui.close();
        }
        if ui.button("粘贴 (Paste)").clicked() {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(text) = cb.get_text() {
                    out.typed_bytes.extend_from_slice(
                        encode_paste(&text, term.parser.screen().bracketed_paste()).as_bytes(),
                    );
                }
            }
            ui.close();
        }
        if ui.button("复制全屏文本").clicked() {
            let all = term.parser.screen().contents();
            if let Ok(mut cb) = arboard::Clipboard::new() {
                let _ = cb.set_text(all);
            }
            ui.close();
        }
        ui.separator();
        if ui.button("搜索内容").clicked() {
            term.search_open = true;
            ui.close();
        }
        if ui.button("清屏 (Clear)").clicked() {
            out.clear_screen = true;
            ui.close();
        }
        if ui.button("切换语法高亮").clicked() {
            out.toggle_syntax = true;
            ui.close();
        }
        if ui.button("会话日志记录...").clicked() {
            out.toggle_log = true;
            ui.close();
        }
    });

    // Keyboard input handling when terminal has focus
    if has_focus {
        let app_cursor = term.parser.screen().application_cursor();
        let bracketed_paste = term.parser.screen().bracketed_paste();
        let (events, init_mods, insert_down) =
            ui.input(|i| (i.events.clone(), i.modifiers, i.key_down(Key::Insert)));
        let mut live_mods = init_mods;
        let mut skip_next_alt_text = false;

        for ev in events {
            match ev {
                Event::ModifiersChanged(m) => {
                    live_mods = m;
                }
                Event::Text(text) => {
                    if skip_next_alt_text {
                        skip_next_alt_text = false;
                        continue;
                    }
                    // Ignore control characters or Ctrl-modified text already handled via Event::Key
                    if !(live_mods.ctrl || live_mods.command)
                        && !text.is_empty()
                        && !text.chars().all(|c| c.is_control())
                    {
                        if term.parser.screen().scrollback() > 0 {
                            term.parser.screen_mut().set_scrollback(0);
                        }
                        out.typed_bytes.extend_from_slice(text.as_bytes());
                    }
                }
                Event::Paste(text) => {
                    skip_next_alt_text = false;
                    if term.parser.screen().scrollback() > 0 {
                        term.parser.screen_mut().set_scrollback(0);
                    }
                    out.typed_bytes
                        .extend_from_slice(encode_paste(&text, bracketed_paste).as_bytes());
                }
                Event::Copy => {
                    skip_next_alt_text = false;
                    if normalized_selection(term).is_some() {
                        copy_selection_to_clipboard(term);
                        term.selection_anchor = None;
                        term.selection_end = None;
                    } else if !insert_down {
                        if term.parser.screen().scrollback() > 0 {
                            term.parser.screen_mut().set_scrollback(0);
                        }
                        out.typed_bytes.push(0x03);
                    }
                }
                Event::Cut => {
                    skip_next_alt_text = false;
                    if term.parser.screen().scrollback() > 0 {
                        term.parser.screen_mut().set_scrollback(0);
                    }
                    if live_mods.ctrl || live_mods.command {
                        out.typed_bytes.push(0x18);
                    } else if live_mods.shift {
                        out.typed_bytes.extend_from_slice(b"\x1b[3;2~");
                    } else {
                        out.typed_bytes.push(0x18);
                    }
                }
                Event::Key {
                    key,
                    physical_key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    skip_next_alt_text = false;
                    live_mods = modifiers;
                    let ctrl = modifiers.ctrl || modifiers.command;

                    // Clipboard shortcuts are disabled app-wide so remote panes receive real
                    // Ctrl+C/X/V key events; keep classic terminal copy/paste/SIGINT behaviour:
                    // - Ctrl+C: copy & clear selection if selected, otherwise send SIGINT (\x03)
                    if ctrl && !modifiers.alt && !modifiers.shift && key == Key::C {
                        if normalized_selection(term).is_some() {
                            copy_selection_to_clipboard(term);
                            term.selection_anchor = None;
                            term.selection_end = None;
                        } else {
                            if term.parser.screen().scrollback() > 0 {
                                term.parser.screen_mut().set_scrollback(0);
                            }
                            out.typed_bytes.push(0x03);
                        }
                        continue;
                    }
                    // - Ctrl+V or Shift+Insert or Ctrl+Shift+V: paste clipboard text
                    if (ctrl && !modifiers.alt && key == Key::V)
                        || (modifiers.shift && !ctrl && !modifiers.alt && key == Key::Insert)
                    {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            if let Ok(text) = cb.get_text() {
                                if term.parser.screen().scrollback() > 0 {
                                    term.parser.screen_mut().set_scrollback(0);
                                }
                                out.typed_bytes.extend_from_slice(
                                    encode_paste(&text, bracketed_paste).as_bytes(),
                                );
                            }
                        }
                        continue;
                    }
                    // - Ctrl+Shift+C or Ctrl+Insert: copy selection & clear selection
                    if (ctrl && modifiers.shift && !modifiers.alt && key == Key::C)
                        || (ctrl && !modifiers.shift && !modifiers.alt && key == Key::Insert)
                    {
                        copy_selection_to_clipboard(term);
                        term.selection_anchor = None;
                        term.selection_end = None;
                        continue;
                    }
                    // - Ctrl+Shift+F: open inline search bar
                    if ctrl && modifiers.shift && !modifiers.alt && key == Key::F {
                        term.search_open = !term.search_open;
                        continue;
                    }
                    // - Shift+PageUp / Shift+PageDown (without Ctrl/Alt): local scrollback
                    if modifiers.shift && !ctrl && !modifiers.alt && key == Key::PageUp {
                        let cur = term.parser.screen().scrollback();
                        let max_sb = term.parser.screen().scrollback_len();
                        let next = (cur + (term.rows as usize / 2).max(5)).min(max_sb);
                        term.parser.screen_mut().set_scrollback(next);
                        continue;
                    }
                    if modifiers.shift && !ctrl && !modifiers.alt && key == Key::PageDown {
                        let cur = term.parser.screen().scrollback();
                        let next = cur.saturating_sub((term.rows as usize / 2).max(5));
                        term.parser.screen_mut().set_scrollback(next);
                        continue;
                    }

                    if let Some(seq) = translate_key(key, physical_key, modifiers, app_cursor) {
                        if modifiers.alt && !ctrl && is_printable_alt_key(key, physical_key) {
                            // egui-winit emits a companion Event::Text after Alt+<printable>;
                            // skip it so we don't double-send the character after `\x1b<ch>`.
                            skip_next_alt_text = true;
                        }
                        if term.parser.screen().scrollback() > 0 {
                            term.parser.screen_mut().set_scrollback(0);
                        }
                        out.typed_bytes.extend_from_slice(&seq);
                    }
                }
                _ => {}
            }
        }
    }

    // 3. Paint Terminal Background, Cells, Selection, Search Matches & Cursor
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::ZERO, BG_TERMINAL);
    if is_active_pane {
        painter.rect_stroke(
            rect.shrink(0.5),
            CornerRadius::ZERO,
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(56, 189, 248, 90)),
            egui::StrokeKind::Inside,
        );
    }

    let screen = term.parser.screen();
    let (cur_row, cur_col) = screen.cursor_position();
    let show_cursor = !screen.hide_cursor() && screen.scrollback() == 0;
    let selection = normalized_selection(term);
    let search_q = term.search_query.trim().to_lowercase();

    for row in 0..term.rows {
        let y = inner.top() + (row as f32) * cell_h;

        // Precompute search highlight columns for this row if searching
        let mut search_hits: Vec<(u16, u16)> = Vec::new();
        if !search_q.is_empty() {
            let mut row_str = String::with_capacity(term.cols as usize);
            let mut col_map = Vec::with_capacity(term.cols as usize);
            for col in 0..term.cols {
                if let Some(cell) = screen.cell(row, col) {
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let txt = cell.contents();
                    if txt.is_empty() {
                        row_str.push(' ');
                        col_map.push(col);
                    } else {
                        for ch in txt.chars() {
                            row_str.push(ch.to_ascii_lowercase());
                            col_map.push(col);
                        }
                    }
                }
            }
            let mut start_byte = 0;
            while let Some(pos) = row_str[start_byte..].find(&search_q) {
                let abs_b = start_byte + pos;
                let char_idx = row_str[..abs_b].chars().count();
                let match_chars = search_q.chars().count();
                if let Some(&sc) = col_map.get(char_idx) {
                    let ec = col_map
                        .get((char_idx + match_chars).saturating_sub(1))
                        .copied()
                        .unwrap_or(sc);
                    search_hits.push((sc, ec));
                }
                start_byte = abs_b + search_q.len();
            }
        }

        let mut col = 0u16;
        while col < term.cols {
            let Some(cell) = screen.cell(row, col) else {
                col += 1;
                continue;
            };
            if cell.is_wide_continuation() {
                col += 1;
                continue;
            }

            let width_cells = if cell.is_wide() { 2 } else { 1 };
            let x = inner.left() + (col as f32) * cell_w;
            let cell_rect = Rect::from_min_size(
                Pos2::new(x, y),
                Vec2::new(cell_w * (width_cells as f32), cell_h),
            );

            let (mut fg, mut bg) = resolve_cell_colors(cell);
            if cell.inverse() {
                std::mem::swap(&mut fg, &mut bg);
            }
            if cell.dim() {
                fg = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 155);
            }

            let is_selected_cell = selection.is_some_and(|(s, e)| cell_in_range((row, col), s, e));
            let is_search_hit = search_hits.iter().any(|&(sc, ec)| col >= sc && col <= ec);

            if is_selected_cell {
                bg = Color32::from_rgb(30, 88, 138);
                fg = Color32::WHITE;
            } else if is_search_hit {
                bg = Color32::from_rgb(161, 98, 7);
                fg = Color32::WHITE;
            }

            if bg != BG_TERMINAL {
                painter.rect_filled(cell_rect, CornerRadius::ZERO, bg);
            }

            let contents = cell.contents();
            if !contents.is_empty() && contents != " " {
                painter.text(
                    Pos2::new(x, y + 1.0),
                    egui::Align2::LEFT_TOP,
                    contents,
                    font_id.clone(),
                    fg,
                );
            }

            if cell.underline() {
                painter.line_segment(
                    [
                        Pos2::new(cell_rect.left(), cell_rect.bottom() - 1.5),
                        Pos2::new(cell_rect.right(), cell_rect.bottom() - 1.5),
                    ],
                    Stroke::new(1.0, fg),
                );
            }

            col += width_cells;
        }
    }

    // Draw Terminal Cursor
    if show_cursor && cur_row < term.rows && cur_col < term.cols {
        let cx = inner.left() + (cur_col as f32) * cell_w;
        let cy = inner.top() + (cur_row as f32) * cell_h;
        let c_rect = Rect::from_min_size(Pos2::new(cx, cy), Vec2::new(cell_w, cell_h));
        if has_focus {
            painter.rect_filled(
                c_rect,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(56, 189, 248, 185),
            );
            if let Some(cell) = screen.cell(cur_row, cur_col) {
                let txt = cell.contents();
                if !txt.is_empty() && txt != " " {
                    painter.text(
                        Pos2::new(cx, cy + 1.0),
                        egui::Align2::LEFT_TOP,
                        txt,
                        font_id,
                        BG_TERMINAL,
                    );
                }
            }
        } else {
            painter.rect_stroke(
                c_rect,
                CornerRadius::ZERO,
                Stroke::new(1.0, ACCENT),
                egui::StrokeKind::Inside,
            );
        }
    }

    // Scrollback indicator pill in top-right corner of terminal
    let sb = term.parser.screen().scrollback();
    if sb > 0 {
        let pill_rect = Rect::from_min_size(
            Pos2::new(rect.right() - 165.0, rect.top() + 8.0),
            Vec2::new(155.0, 22.0),
        );
        painter.rect_filled(pill_rect, CornerRadius::same(4), Color32::from_rgb(30, 58, 95));
        painter.text(
            pill_rect.center(),
            egui::Align2::CENTER_CENTER,
            format!("↑ 历史回滚 {sb} 行 (点此回到底部)"),
            FontId::proportional(11.0),
            Color32::WHITE,
        );
        let pill_resp = ui.interact(pill_rect, ui.make_persistent_id(("sb_pill", tab.id)), Sense::click());
        if pill_resp.clicked() {
            term.parser.screen_mut().set_scrollback(0);
        }
    }

    // 4. Bottom Remote Linux Monitor Bar (FerrumTerm Remote Monitoring)
    if let Some(ref m) = tab.monitor_metrics {
        egui::Frame::NONE
            .fill(Color32::from_rgb(13, 19, 31))
            .inner_margin(Margin::symmetric(10, 4))
            .stroke(Stroke::new(1.0, BORDER))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let host_lbl = if m.hostname.is_empty() { "Linux" } else { m.hostname.as_str() };
                    ui.label(RichText::new(format!("[{host_lbl}]")).strong().size(11.5).color(ACCENT));
                    ui.separator();
                    let cpu_col = if m.cpu_percent > 85.0 { RED } else if m.cpu_percent > 60.0 { AMBER } else { GREEN };
                    ui.label(RichText::new(format!("CPU {:.1}%", m.cpu_percent)).size(11.5).color(cpu_col));
                    ui.separator();
                    let mem_pct = if m.mem_total_mb > 0 {
                        (m.mem_used_mb as f32 / m.mem_total_mb as f32) * 100.0
                    } else {
                        0.0
                    };
                    ui.label(
                        RichText::new(format!(
                            "RAM {}/{} MB ({:.0}%)",
                            m.mem_used_mb, m.mem_total_mb, mem_pct
                        ))
                        .size(11.5)
                        .color(TEXT_PRIMARY),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "Disk {:.1}/{:.1} GB ({:.0}%)",
                            m.disk_used_gb, m.disk_total_gb, m.disk_percent
                        ))
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "Net ↓{:.1} ↑{:.1} KB/s",
                            m.net_rx_kbps, m.net_tx_kbps
                        ))
                        .size(11.5)
                        .color(GREEN),
                    );
                    if !m.load_avg.is_empty() {
                        ui.separator();
                        ui.label(RichText::new(format!("Load {}", m.load_avg)).size(11.5).color(TEXT_DIM));
                    }
                    if !m.uptime.is_empty() {
                        ui.separator();
                        ui.label(RichText::new(format!("Up {}", m.uptime)).size(11.5).color(TEXT_DIM));
                    }
                });
            });
    }

    out
}

pub fn apply_terminal_output(
    mgr: &SessionManager,
    tabs: &mut HashMap<Uuid, RuntimeTab>,
    tab_id: Uuid,
    out: TerminalUiOutput,
    multi_exec_ids: Option<&[Uuid]>,
) {
    if let Some((cols, rows)) = out.resized_to {
        if let Some(tab) = tabs.get(&tab_id) {
            mgr.resize_terminal(tab, cols, rows);
        }
    }

    if !out.typed_bytes.is_empty() {
        if let Some(targets) = multi_exec_ids {
            for &tid in targets {
                if let Some(t) = tabs.get(&tid) {
                    if t.terminal.is_some() {
                        mgr.write_terminal(t, out.typed_bytes.clone());
                    }
                }
            }
        } else if let Some(tab) = tabs.get(&tab_id) {
            mgr.write_terminal(tab, out.typed_bytes);
        }
    }

    if out.clear_screen {
        if let Some(tab) = tabs.get_mut(&tab_id) {
            if let Some(term) = tab.terminal.as_mut() {
                term.parser.process(b"\x1b[2J\x1b[H");
                term.parser.screen_mut().clear_scrollback();
            }
        }
    }

    if out.toggle_syntax {
        if let Some(tab) = tabs.get_mut(&tab_id) {
            if let Some(term) = tab.terminal.as_mut() {
                term.syntax_highlight = !term.syntax_highlight;
                if let Ok(mut p) = term.pipeline.lock() {
                    p.set_syntax_highlight(term.syntax_highlight);
                }
            }
        }
    }

    if out.toggle_log {
        if let Some(tab) = tabs.get_mut(&tab_id) {
            if let Some(term) = tab.terminal.as_mut() {
                if term.logging_path.is_some() {
                    if let Ok(mut p) = term.pipeline.lock() {
                        p.disable_logging();
                    }
                    term.logging_path = None;
                    mgr.emit_toast(crate::session_mgr::ToastLevel::Info, "已停止终端日志记录");
                } else if let Some(path) = rfd::FileDialog::new()
                    .set_file_name(format!("{}.log", tab.title.replace(['/', '\\', ':', '*', '?'], "_")))
                    .add_filter("Log files", &["log", "txt"])
                    .save_file()
                {
                    let res = term.pipeline.lock().unwrap().enable_logging(&path);
                    match res {
                        Ok(()) => {
                            let s = path.to_string_lossy().to_string();
                            term.logging_path = Some(s.clone());
                            mgr.emit_toast(
                                crate::session_mgr::ToastLevel::Success,
                                format!("开始记录终端日志到: {s}"),
                            );
                        }
                        Err(e) => {
                            mgr.emit_toast(
                                crate::session_mgr::ToastLevel::Error,
                                format!("无法创建日志文件: {e}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn encode_paste(text: &str, bracketed: bool) -> String {
    let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
    if bracketed {
        format!("\x1b[200~{normalized}\x1b[201~")
    } else {
        normalized
    }
}

fn normalized_selection(term: &crate::session_mgr::TerminalState) -> Option<((u16, u16), (u16, u16))> {
    let (a, b) = (term.selection_anchor?, term.selection_end?);
    if a == b {
        return None;
    }
    if a <= b {
        Some((a, b))
    } else {
        Some((b, a))
    }
}

fn cell_in_range(pos: (u16, u16), start: (u16, u16), end: (u16, u16)) -> bool {
    pos >= start && pos <= end
}

fn copy_selection_to_clipboard(term: &crate::session_mgr::TerminalState) {
    let Some(((sr, sc), (er, ec))) = normalized_selection(term) else {
        return;
    };
    let text = term
        .parser
        .screen()
        .contents_between(sr, sc, er, ec.saturating_add(1).min(term.cols));
    if !text.is_empty() {
        if let Ok(mut cb) = arboard::Clipboard::new() {
            let _ = cb.set_text(text);
        }
    }
}

/// Standard xterm CSI modifier parameter:
/// 1 = none, 2 = Shift, 3 = Alt, 4 = Shift+Alt, 5 = Ctrl, 6 = Ctrl+Shift, 7 = Ctrl+Alt, 8 = Ctrl+Shift+Alt.
#[inline]
fn xterm_modifier_param(mods: egui::Modifiers) -> u8 {
    let ctrl = mods.ctrl || mods.command;
    1 + u8::from(mods.shift) + (u8::from(mods.alt) << 1) + (u8::from(ctrl) << 2)
}

fn ctrl_byte_for_key(key: Key, physical_key: Option<Key>) -> Option<u8> {
    let eff = match key {
        Key::A
        | Key::B
        | Key::C
        | Key::D
        | Key::E
        | Key::F
        | Key::G
        | Key::H
        | Key::I
        | Key::J
        | Key::K
        | Key::L
        | Key::M
        | Key::N
        | Key::O
        | Key::P
        | Key::Q
        | Key::R
        | Key::S
        | Key::T
        | Key::U
        | Key::V
        | Key::W
        | Key::X
        | Key::Y
        | Key::Z
        | Key::Space
        | Key::OpenBracket
        | Key::OpenCurlyBracket
        | Key::Backslash
        | Key::Pipe
        | Key::CloseBracket
        | Key::CloseCurlyBracket
        | Key::Minus
        | Key::Slash
        | Key::Questionmark
        | Key::Num2
        | Key::Num3
        | Key::Num4
        | Key::Num5
        | Key::Num6
        | Key::Num7
        | Key::Num8 => key,
        _ => physical_key.unwrap_or(key),
    };
    match eff {
        Key::A => Some(0x01),
        Key::B => Some(0x02),
        Key::C => Some(0x03),
        Key::D => Some(0x04),
        Key::E => Some(0x05),
        Key::F => Some(0x06),
        Key::G => Some(0x07),
        Key::H => Some(0x08),
        Key::I => Some(0x09),
        Key::J => Some(0x0A),
        Key::K => Some(0x0B),
        Key::L => Some(0x0C),
        Key::M => Some(0x0D),
        Key::N => Some(0x0E),
        Key::O => Some(0x0F),
        Key::P => Some(0x10),
        Key::Q => Some(0x11),
        Key::R => Some(0x12),
        Key::S => Some(0x13),
        Key::T => Some(0x14),
        Key::U => Some(0x15),
        Key::V => Some(0x16),
        Key::W => Some(0x17),
        Key::X => Some(0x18),
        Key::Y => Some(0x19),
        Key::Z => Some(0x1A),
        // Ctrl+Space / Ctrl+@ / Ctrl+2 -> NUL
        Key::Space | Key::Num2 => Some(0x00),
        // Ctrl+[ / Ctrl+{ / Ctrl+3 -> ESC
        Key::OpenBracket | Key::OpenCurlyBracket | Key::Num3 => Some(0x1B),
        // Ctrl+\ / Ctrl+| / Ctrl+4 -> FS
        Key::Backslash | Key::Pipe | Key::Num4 => Some(0x1C),
        // Ctrl+] / Ctrl+} / Ctrl+5 -> GS
        Key::CloseBracket | Key::CloseCurlyBracket | Key::Num5 => Some(0x1D),
        // Ctrl+^ / Ctrl+6 -> RS
        Key::Num6 => Some(0x1E),
        // Ctrl+_ / Ctrl+- / Ctrl+/ / Ctrl+7 -> US (readline/nano/emacs undo)
        Key::Minus | Key::Slash | Key::Num7 => Some(0x1F),
        // Ctrl+? / Ctrl+8 -> DEL
        Key::Questionmark | Key::Num8 => Some(0x7F),
        _ => None,
    }
}

fn printable_ascii_for_alt(key: Key, physical_key: Option<Key>, shift: bool) -> Option<u8> {
    let eff = match key {
        Key::A
        | Key::B
        | Key::C
        | Key::D
        | Key::E
        | Key::F
        | Key::G
        | Key::H
        | Key::I
        | Key::J
        | Key::K
        | Key::L
        | Key::M
        | Key::N
        | Key::O
        | Key::P
        | Key::Q
        | Key::R
        | Key::S
        | Key::T
        | Key::U
        | Key::V
        | Key::W
        | Key::X
        | Key::Y
        | Key::Z
        | Key::Num0
        | Key::Num1
        | Key::Num2
        | Key::Num3
        | Key::Num4
        | Key::Num5
        | Key::Num6
        | Key::Num7
        | Key::Num8
        | Key::Num9
        | Key::Space
        | Key::Minus
        | Key::Equals
        | Key::Plus
        | Key::OpenBracket
        | Key::OpenCurlyBracket
        | Key::CloseBracket
        | Key::CloseCurlyBracket
        | Key::Backslash
        | Key::Pipe
        | Key::Semicolon
        | Key::Colon
        | Key::Quote
        | Key::Backtick
        | Key::Comma
        | Key::Period
        | Key::Slash
        | Key::Questionmark
        | Key::Exclamationmark => key,
        _ => physical_key.unwrap_or(key),
    };
    let letter = |lower: u8| Some(if shift { lower.to_ascii_uppercase() } else { lower });
    match eff {
        Key::A => letter(b'a'),
        Key::B => letter(b'b'),
        Key::C => letter(b'c'),
        Key::D => letter(b'd'),
        Key::E => letter(b'e'),
        Key::F => letter(b'f'),
        Key::G => letter(b'g'),
        Key::H => letter(b'h'),
        Key::I => letter(b'i'),
        Key::J => letter(b'j'),
        Key::K => letter(b'k'),
        Key::L => letter(b'l'),
        Key::M => letter(b'm'),
        Key::N => letter(b'n'),
        Key::O => letter(b'o'),
        Key::P => letter(b'p'),
        Key::Q => letter(b'q'),
        Key::R => letter(b'r'),
        Key::S => letter(b's'),
        Key::T => letter(b't'),
        Key::U => letter(b'u'),
        Key::V => letter(b'v'),
        Key::W => letter(b'w'),
        Key::X => letter(b'x'),
        Key::Y => letter(b'y'),
        Key::Z => letter(b'z'),
        Key::Num0 => Some(if shift { b')' } else { b'0' }),
        Key::Num1 => Some(if shift { b'!' } else { b'1' }),
        Key::Num2 => Some(if shift { b'@' } else { b'2' }),
        Key::Num3 => Some(if shift { b'#' } else { b'3' }),
        Key::Num4 => Some(if shift { b'$' } else { b'4' }),
        Key::Num5 => Some(if shift { b'%' } else { b'5' }),
        Key::Num6 => Some(if shift { b'^' } else { b'6' }),
        Key::Num7 => Some(if shift { b'&' } else { b'7' }),
        Key::Num8 => Some(if shift { b'*' } else { b'8' }),
        Key::Num9 => Some(if shift { b'(' } else { b'9' }),
        Key::Space => Some(b' '),
        Key::Minus => Some(if shift { b'_' } else { b'-' }),
        Key::Equals => Some(if shift { b'+' } else { b'=' }),
        Key::Plus => Some(b'+'),
        Key::OpenBracket => Some(if shift { b'{' } else { b'[' }),
        Key::OpenCurlyBracket => Some(b'{'),
        Key::CloseBracket => Some(if shift { b'}' } else { b']' }),
        Key::CloseCurlyBracket => Some(b'}'),
        Key::Backslash => Some(if shift { b'|' } else { b'\\' }),
        Key::Pipe => Some(b'|'),
        Key::Semicolon => Some(if shift { b':' } else { b';' }),
        Key::Colon => Some(b':'),
        Key::Quote => Some(if shift { b'"' } else { b'\'' }),
        Key::Backtick => Some(if shift { b'~' } else { b'`' }),
        Key::Comma => Some(if shift { b'<' } else { b',' }),
        Key::Period => Some(if shift { b'>' } else { b'.' }),
        Key::Slash => Some(if shift { b'?' } else { b'/' }),
        Key::Questionmark => Some(b'?'),
        Key::Exclamationmark => Some(b'!'),
        _ => None,
    }
}

fn is_printable_alt_key(key: Key, physical_key: Option<Key>) -> bool {
    printable_ascii_for_alt(key, physical_key, false).is_some()
}

fn translate_key(
    key: Key,
    physical_key: Option<Key>,
    mods: egui::Modifiers,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    let ctrl = mods.ctrl || mods.command;
    let m = xterm_modifier_param(mods);

    // 1. Ctrl (and Ctrl+Alt / Ctrl+Shift) control bytes
    if ctrl {
        if let Some(b) = ctrl_byte_for_key(key, physical_key) {
            return Some(if mods.alt { vec![0x1b, b] } else { vec![b] });
        }
    }

    // 2. Special navigation, editing, and function keys (with full xterm modifier encoding)
    let csi_final = |ch: u8, app: bool| -> Vec<u8> {
        if m > 1 {
            format!("\x1b[1;{m}{}", ch as char).into_bytes()
        } else if app {
            vec![0x1b, b'O', ch]
        } else {
            vec![0x1b, b'[', ch]
        }
    };
    let csi_tilde = |code: u8| -> Vec<u8> {
        if m > 1 {
            format!("\x1b[{code};{m}~").into_bytes()
        } else {
            format!("\x1b[{code}~").into_bytes()
        }
    };

    match key {
        Key::Enter => {
            return Some(if mods.alt {
                b"\x1b\r".to_vec()
            } else {
                b"\r".to_vec()
            });
        }
        Key::Backspace => {
            return Some(match (ctrl, mods.alt) {
                (true, true) => b"\x1b\x17".to_vec(),
                (true, false) => b"\x17".to_vec(),
                (false, true) => b"\x1b\x7f".to_vec(),
                (false, false) => b"\x7f".to_vec(),
            });
        }
        Key::Tab => {
            return Some(match (ctrl, mods.shift, mods.alt) {
                (true, true, _) => b"\x1b[27;6;9~".to_vec(),
                (true, false, _) => b"\x1b[27;5;9~".to_vec(),
                (false, true, false) => b"\x1b[Z".to_vec(),
                (false, false, true) => b"\x1b\t".to_vec(),
                (false, true, true) => b"\x1b\x1b[Z".to_vec(),
                (false, false, false) => b"\t".to_vec(),
            });
        }
        Key::Escape => {
            return Some(if mods.alt {
                b"\x1b\x1b".to_vec()
            } else {
                b"\x1b".to_vec()
            });
        }
        Key::ArrowUp => return Some(csi_final(b'A', app_cursor)),
        Key::ArrowDown => return Some(csi_final(b'B', app_cursor)),
        Key::ArrowRight => return Some(csi_final(b'C', app_cursor)),
        Key::ArrowLeft => return Some(csi_final(b'D', app_cursor)),
        Key::Home => return Some(csi_final(b'H', false)),
        Key::End => return Some(csi_final(b'F', false)),
        Key::Insert => return Some(csi_tilde(2)),
        Key::Delete => return Some(csi_tilde(3)),
        Key::PageUp => return Some(csi_tilde(5)),
        Key::PageDown => return Some(csi_tilde(6)),
        Key::F1 => return Some(csi_final(b'P', true)),
        Key::F2 => return Some(csi_final(b'Q', true)),
        Key::F3 => return Some(csi_final(b'R', true)),
        Key::F4 => return Some(csi_final(b'S', true)),
        Key::F5 => return Some(csi_tilde(15)),
        Key::F6 => return Some(csi_tilde(17)),
        Key::F7 => return Some(csi_tilde(18)),
        Key::F8 => return Some(csi_tilde(19)),
        Key::F9 => return Some(csi_tilde(20)),
        Key::F10 => return Some(csi_tilde(21)),
        Key::F11 => return Some(csi_tilde(23)),
        Key::F12 => return Some(csi_tilde(24)),
        _ => {}
    }

    // 3. Alt (Meta) + printable ASCII -> ESC-prefixed character (\x1bb, \x1bf, \x1b., etc.)
    if mods.alt && !ctrl {
        if let Some(ch) = printable_ascii_for_alt(key, physical_key, mods.shift) {
            return Some(vec![0x1b, ch]);
        }
    }

    None
}

fn resolve_cell_colors(cell: &vt100::Cell) -> (Color32, Color32) {
    let fg = match cell.fgcolor() {
        vt100::Color::Default => TEXT_PRIMARY,
        vt100::Color::Idx(i) => {
            // Bold brightens standard 0..7 ANSI colors
            let idx = if cell.bold() && i < 8 { i + 8 } else { i };
            ansi_256_color(idx)
        }
        vt100::Color::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    };
    let bg = match cell.bgcolor() {
        vt100::Color::Default => BG_TERMINAL,
        vt100::Color::Idx(i) => ansi_256_color(i),
        vt100::Color::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    };
    (fg, bg)
}

fn ansi_256_color(idx: u8) -> Color32 {
    const ANSI16: [Color32; 16] = [
        Color32::from_rgb(30, 41, 59),    // 0 Black
        Color32::from_rgb(248, 113, 113), // 1 Red
        Color32::from_rgb(74, 222, 128),  // 2 Green
        Color32::from_rgb(250, 204, 21),  // 3 Yellow
        Color32::from_rgb(96, 165, 250),  // 4 Blue
        Color32::from_rgb(192, 132, 252), // 5 Magenta
        Color32::from_rgb(56, 189, 248),  // 6 Cyan
        Color32::from_rgb(226, 232, 240), // 7 White
        Color32::from_rgb(100, 116, 139), // 8 Bright Black
        Color32::from_rgb(252, 165, 165), // 9 Bright Red
        Color32::from_rgb(134, 239, 172), // 10 Bright Green
        Color32::from_rgb(253, 224, 71),  // 11 Bright Yellow
        Color32::from_rgb(147, 197, 253), // 12 Bright Blue
        Color32::from_rgb(216, 180, 254), // 13 Bright Magenta
        Color32::from_rgb(125, 211, 252), // 14 Bright Cyan
        Color32::from_rgb(255, 255, 255), // 15 Bright White
    ];
    if idx < 16 {
        return ANSI16[idx as usize];
    }
    if idx < 232 {
        let n = idx - 16;
        let r = n / 36;
        let g = (n % 36) / 6;
        let b = n % 6;
        let map = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
        return Color32::from_rgb(map(r), map(g), map(b));
    }
    let gray = 8 + (idx - 232) * 10;
    Color32::from_rgb(gray, gray, gray)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_mgr::{SessionBackend, TerminalState};
    use core_types::ProtocolKind;
    use eframe::egui::{Modifiers, RawInput};

    fn mods(ctrl: bool, shift: bool, alt: bool) -> Modifiers {
        Modifiers {
            alt,
            ctrl,
            shift,
            mac_cmd: false,
            command: ctrl,
        }
    }

    #[test]
    fn translate_key_supports_ctrl_shift_alt_and_xterm_modifiers() {
        // Basic Ctrl+letter & Ctrl+symbol control bytes
        assert_eq!(translate_key(Key::C, Some(Key::C), mods(true, false, false), false), Some(vec![0x03]));
        assert_eq!(translate_key(Key::L, Some(Key::L), mods(true, false, false), false), Some(vec![0x0C]));
        assert_eq!(translate_key(Key::X, Some(Key::X), mods(true, false, false), false), Some(vec![0x18]));
        assert_eq!(translate_key(Key::Space, Some(Key::Space), mods(true, false, false), false), Some(vec![0x00]));
        assert_eq!(translate_key(Key::Num2, Some(Key::Num2), mods(true, true, false), false), Some(vec![0x00]));
        assert_eq!(translate_key(Key::Num6, Some(Key::Num6), mods(true, true, false), false), Some(vec![0x1E]));
        assert_eq!(translate_key(Key::Minus, Some(Key::Minus), mods(true, true, false), false), Some(vec![0x1F]));
        assert_eq!(translate_key(Key::Slash, Some(Key::Slash), mods(true, false, false), false), Some(vec![0x1F]));
        assert_eq!(translate_key(Key::W, Some(Key::W), mods(true, true, false), false), Some(vec![0x17]));
        assert_eq!(translate_key(Key::A, Some(Key::A), mods(true, false, true), false), Some(vec![0x1B, 0x01]));

        // xterm modified arrows / Home / End / Delete / Function keys
        assert_eq!(translate_key(Key::ArrowLeft, None, mods(true, false, false), false), Some(b"\x1b[1;5D".to_vec()));
        assert_eq!(translate_key(Key::ArrowRight, None, mods(false, true, false), false), Some(b"\x1b[1;2C".to_vec()));
        assert_eq!(translate_key(Key::ArrowUp, None, mods(false, false, true), true), Some(b"\x1b[1;3A".to_vec()));
        assert_eq!(translate_key(Key::ArrowDown, None, mods(true, true, false), false), Some(b"\x1b[1;6B".to_vec()));
        assert_eq!(translate_key(Key::Home, None, mods(true, false, false), false), Some(b"\x1b[1;5H".to_vec()));
        assert_eq!(translate_key(Key::End, None, mods(false, true, false), false), Some(b"\x1b[1;2F".to_vec()));
        assert_eq!(translate_key(Key::Delete, None, mods(true, false, false), false), Some(b"\x1b[3;5~".to_vec()));
        assert_eq!(translate_key(Key::F1, None, mods(false, true, false), false), Some(b"\x1b[1;2P".to_vec()));
        assert_eq!(translate_key(Key::F5, None, mods(true, false, false), false), Some(b"\x1b[15;5~".to_vec()));

        // Tab & Backspace variants
        assert_eq!(translate_key(Key::Tab, None, mods(false, true, false), false), Some(b"\x1b[Z".to_vec()));
        assert_eq!(translate_key(Key::Tab, None, mods(true, false, false), false), Some(b"\x1b[27;5;9~".to_vec()));
        assert_eq!(translate_key(Key::Backspace, None, mods(false, false, true), false), Some(b"\x1b\x7f".to_vec()));

        // Alt (Meta) printable chords
        assert_eq!(translate_key(Key::B, Some(Key::B), mods(false, false, true), false), Some(b"\x1bb".to_vec()));
        assert_eq!(translate_key(Key::B, Some(Key::B), mods(false, true, true), false), Some(b"\x1bB".to_vec()));
        assert_eq!(translate_key(Key::Period, Some(Key::Period), mods(false, false, true), false), Some(b"\x1b.".to_vec()));
        assert_eq!(translate_key(Key::Enter, None, mods(false, false, true), false), Some(b"\x1b\r".to_vec()));
    }

    #[test]
    fn terminal_keeps_focus_across_frames_and_handles_ctrl_shift_alt_chords() {
        let ctx = egui::Context::default();
        ctx.options_mut(|o| o.zoom_with_keyboard = false);

        let mut tab = RuntimeTab {
            id: Uuid::new_v4(),
            session_id: None,
            title: "ssh-test".into(),
            protocol: ProtocolKind::Ssh,
            status: SessionStatus::Active,
            error: None,
            cwd: None,
            sftp_available: false,
            scp_fallback: false,
            x11_active: false,
            monitor_metrics: None,
            backend: SessionBackend::Connecting,
            terminal: Some(TerminalState::new(80, 24, false)),
            rdp: None,
            fdp: None,
            gfx: None,
            editor: None,
        };

        let mut run_frame = |mut events: Vec<Event>, modifiers: Modifiers, force_focus: bool| -> TerminalUiOutput {
            let mut raw = RawInput::default();
            raw.screen_rect = Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 500.0)));
            raw.events.push(Event::ModifiersChanged(modifiers));
            raw.events.append(&mut events);
            let mut captured = TerminalUiOutput::default();
            let output = ctx.run_ui(raw, |ui| {
                captured = render_terminal_pane(ui, &mut tab, true, force_focus, false, false);
            });
            output.drop_without_applying_deltas();
            captured
        };

        // Frame 1..3: gain focus and keep it across multiple frames (proves dead-man's switch
        // does not clear focus and set_focus_lock_filter installs cleanly!)
        let _ = run_frame(vec![], Modifiers::NONE, true);
        let _ = run_frame(vec![], Modifiers::NONE, false);
        let _ = run_frame(vec![], Modifiers::NONE, false);

        // Frame 4: pressing Tab, Shift+Tab, Escape must NOT move focus to toolbar buttons
        let out_nav = run_frame(
            vec![
                Event::Key {
                    key: Key::Tab,
                    physical_key: Some(Key::Tab),
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                Event::Key {
                    key: Key::Tab,
                    physical_key: Some(Key::Tab),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(false, true, false),
                },
                Event::Key {
                    key: Key::Escape,
                    physical_key: Some(Key::Escape),
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
            ],
            Modifiers::NONE,
            false,
        );
        assert_eq!(out_nav.typed_bytes, b"\t\x1b[Z\x1b");

        // Frame 5: pressing Ctrl modifier alone on frame N must NOT lose focus on frame N+1
        let _ = run_frame(vec![], mods(true, false, false), false);

        // Frame 6: Ctrl+L, Ctrl+X, Ctrl+C (with clipboard_shortcuts=false), Ctrl+ArrowLeft all work!
        let out_ctrl = run_frame(
            vec![
                Event::Key {
                    key: Key::L,
                    physical_key: Some(Key::L),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(true, false, false),
                },
                Event::Key {
                    key: Key::X,
                    physical_key: Some(Key::X),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(true, false, false),
                },
                Event::Key {
                    key: Key::C,
                    physical_key: Some(Key::C),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(true, false, false),
                },
                Event::Key {
                    key: Key::ArrowLeft,
                    physical_key: Some(Key::ArrowLeft),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(true, false, false),
                },
            ],
            mods(true, false, false),
            false,
        );
        assert_eq!(out_ctrl.typed_bytes, b"\x0c\x18\x03\x1b[1;5D");

        // Frame 7: Alt+B followed by egui-winit's companion Event::Text("b") emits ONLY `\x1bb`
        let out_alt = run_frame(
            vec![
                Event::Key {
                    key: Key::B,
                    physical_key: Some(Key::B),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(false, false, true),
                },
                Event::Text("b".into()),
            ],
            mods(false, false, true),
            false,
        );
        assert_eq!(out_alt.typed_bytes, b"\x1bb");

        // Frame 8: Shift+A emits "A" cleanly
        let out_shift = run_frame(
            vec![
                Event::Key {
                    key: Key::A,
                    physical_key: Some(Key::A),
                    pressed: true,
                    repeat: false,
                    modifiers: mods(false, true, false),
                },
                Event::Text("A".into()),
            ],
            mods(false, true, false),
            false,
        );
        assert_eq!(out_shift.typed_bytes, b"A");
    }
}
