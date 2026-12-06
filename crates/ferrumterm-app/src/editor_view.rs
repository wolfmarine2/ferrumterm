use crate::session_mgr::RuntimeTab;
use crate::theme::{ACCENT, AMBER, BG_TERMINAL, BG_TOOLBAR, BORDER, GREEN, RED, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use eframe::egui::{self, Color32, Margin, RichText, Stroke};
use uuid::Uuid;

pub enum EditorAction {
    Save {
        editor_tab_id: Uuid,
        ssh_runtime_id: Uuid,
        remote_path: String,
        content: String,
    },
    Reload {
        ssh_runtime_id: Uuid,
        remote_path: String,
    },
}

pub fn render_editor_pane(ui: &mut egui::Ui, tab: &mut RuntimeTab) -> Option<EditorAction> {
    let mut action = None;
    let tab_id = tab.id;
    let Some(ed) = tab.editor.as_mut() else {
        return None;
    };

    let is_dirty = ed.content != ed.original_text;

    // Ctrl+S shortcut to save remote file
    if ui.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::S)) && !ed.saving {
        ed.saving = true;
        action = Some(EditorAction::Save {
            editor_tab_id: tab_id,
            ssh_runtime_id: ed.ssh_runtime_id,
            remote_path: ed.remote_path.clone(),
            content: ed.content.clone(),
        });
    }

    // Toolbar
    egui::Frame::NONE
        .fill(BG_TOOLBAR)
        .inner_margin(Margin::symmetric(10, 4))
        .stroke(Stroke::new(1.0, BORDER))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{}{}",
                        ed.remote_path,
                        if is_dirty { " *" } else { "" }
                    ))
                    .strong()
                    .size(12.5)
                    .color(if is_dirty { AMBER } else { ACCENT }),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("重新加载").clicked() {
                        action = Some(EditorAction::Reload {
                            ssh_runtime_id: ed.ssh_runtime_id,
                            remote_path: ed.remote_path.clone(),
                        });
                    }
                    ui.toggle_value(&mut ed.show_diff, "Diff 对比");
                    let save_lbl = if ed.saving { "保存中..." } else { "保存 (Ctrl+S)" };
                    if ui
                        .add_enabled(!ed.saving, egui::Button::new(save_lbl).small())
                        .clicked()
                    {
                        ed.saving = true;
                        action = Some(EditorAction::Save {
                            editor_tab_id: tab_id,
                            ssh_runtime_id: ed.ssh_runtime_id,
                            remote_path: ed.remote_path.clone(),
                            content: ed.content.clone(),
                        });
                    }
                });
            });
        });

    egui::Frame::NONE
        .fill(BG_TERMINAL)
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            if ed.show_diff {
                render_line_diff(ui, &ed.original_text, &ed.content);
            } else {
                egui::ScrollArea::both()
                    .id_salt(("editor_scroll", tab_id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_sized(
                            ui.available_size(),
                            egui::TextEdit::multiline(&mut ed.content)
                                .code_editor()
                                .desired_width(f32::INFINITY)
                                .lock_focus(true),
                        );
                    });
            }
        });

    action
}

fn render_line_diff(ui: &mut egui::Ui, orig: &str, curr: &str) {
    let orig_lines: Vec<&str> = orig.lines().collect();
    let curr_lines: Vec<&str> = curr.lines().collect();

    egui::ScrollArea::both()
        .id_salt("editor_diff_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let max_len = orig_lines.len().max(curr_lines.len());
            if orig == curr {
                ui.label(
                    RichText::new("✓ 文件内容与远程原版完全一致，无修改差异。")
                        .color(GREEN)
                        .size(13.0),
                );
                return;
            }
            for idx in 0..max_len {
                let o = orig_lines.get(idx).copied();
                let c = curr_lines.get(idx).copied();
                let ln = idx + 1;
                match (o, c) {
                    (Some(ol), Some(cl)) if ol == cl => {
                        ui.label(
                            RichText::new(format!("{ln:>4}   {cl}"))
                                .monospace()
                                .size(12.5)
                                .color(TEXT_DIM),
                        );
                    }
                    (Some(ol), Some(cl)) => {
                        ui.label(
                            RichText::new(format!("{ln:>4} - {ol}"))
                                .monospace()
                                .size(12.5)
                                .background_color(Color32::from_rgba_unmultiplied(248, 113, 113, 32))
                                .color(RED),
                        );
                        ui.label(
                            RichText::new(format!("{ln:>4} + {cl}"))
                                .monospace()
                                .size(12.5)
                                .background_color(Color32::from_rgba_unmultiplied(52, 211, 153, 32))
                                .color(GREEN),
                        );
                    }
                    (Some(ol), None) => {
                        ui.label(
                            RichText::new(format!("{ln:>4} - {ol}"))
                                .monospace()
                                .size(12.5)
                                .background_color(Color32::from_rgba_unmultiplied(248, 113, 113, 32))
                                .color(RED),
                        );
                    }
                    (None, Some(cl)) => {
                        ui.label(
                            RichText::new(format!("{ln:>4} + {cl}"))
                                .monospace()
                                .size(12.5)
                                .background_color(Color32::from_rgba_unmultiplied(52, 211, 153, 32))
                                .color(GREEN),
                        );
                    }
                    (None, None) => {}
                }
            }
            ui.add_space(12.0);
            ui.label(
                RichText::new("提示：取消勾选 [Diff 对比] 可返回编辑模式。")
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            let _ = TEXT_PRIMARY;
        });
}
