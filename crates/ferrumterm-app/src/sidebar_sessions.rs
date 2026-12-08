use crate::theme::{self, ACCENT, BG_ACTIVE_ROW, GREEN, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use core_types::{folder_full_path, sorted_folder_paths, LocalShellProfile, SessionConfig, SessionFolder};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Sense, Stroke, Vec2};
use std::collections::{HashMap, HashSet};

pub enum SidebarAction {
    ConnectSession(SessionConfig),
    OpenLocalShell(LocalShellProfile),
    NewSession { folder_id: Option<String> },
    EditSession(SessionConfig),
    DuplicateSession(SessionConfig),
    DeleteSession(String),
    MoveSession { session_id: String, folder_id: Option<String> },
    NewFolder { parent_id: Option<String> },
    RenameFolder(SessionFolder),
    DeleteFolder(String),
    ImportSessionsFromFile,
    ExportAllSessionsToFile,
    ExportFolderToFile(String),
    ImportSshConfig,
}

pub struct SessionsSidebarState {
    pub search: String,
    pub collapsed_folders: HashSet<String>,
    pub selected_session_id: Option<String>,
    pub selected_folder_id: Option<String>,
    pub show_local_shells: bool,
}

impl Default for SessionsSidebarState {
    fn default() -> Self {
        Self {
            search: String::new(),
            collapsed_folders: HashSet::new(),
            selected_session_id: None,
            selected_folder_id: None,
            show_local_shells: true,
        }
    }
}

pub fn render_sessions_sidebar(
    ui: &mut egui::Ui,
    state: &mut SessionsSidebarState,
    folders: &[SessionFolder],
    sessions: &[SessionConfig],
    active_session_ids: &HashSet<String>,
    local_shells: &[LocalShellProfile],
) -> Vec<SidebarAction> {
    let mut actions = Vec::new();

    // Header row: "User sessions" + quick action buttons
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("主机与群组")
                .strong()
                .size(13.0)
                .color(TEXT_PRIMARY),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .small_button("↑ 导出")
                .on_hover_text("导出会话、群组、隧道、宏及可选加密凭据到备份文件")
                .clicked()
            {
                actions.push(SidebarAction::ExportAllSessionsToFile);
            }
            if ui
                .small_button("↓ 导入")
                .on_hover_text("从备份文件 (.json / .mxtsessions / .ini) 或 ~/.ssh/config 导入会话")
                .clicked()
            {
                actions.push(SidebarAction::ImportSessionsFromFile);
            }
        });
    });

    ui.add_space(3.0);

    // Quick create bar: + 会话 / + 群组
    ui.horizontal(|ui| {
        if ui
            .small_button("＋ 会话")
            .on_hover_text("新建远程会话 (SSH / RDP / FerrumDesk / VNC / Telnet / Serial)")
            .clicked()
        {
            actions.push(SidebarAction::NewSession {
                folder_id: state.selected_folder_id.clone(),
            });
        }
        if ui
            .small_button("＋ 群组")
            .on_hover_text("新建主机群组 (也可以在下方空白处点右键)")
            .clicked()
        {
            actions.push(SidebarAction::NewFolder {
                parent_id: state.selected_folder_id.clone(),
            });
        }
    });

    ui.add_space(4.0);

    // Quick search box
    ui.horizontal(|ui| {
        let edit = egui::TextEdit::singleline(&mut state.search)
            .hint_text("搜索主机名 / IP / 协议...")
            .desired_width(ui.available_width() - 26.0);
        ui.add(edit);
        if !state.search.is_empty() {
            if ui.small_button("×").on_hover_text("清空搜索").clicked() {
                state.search.clear();
            }
        } else {
            let all_collapsed = !folders.is_empty() && state.collapsed_folders.len() >= folders.len();
            let lbl = if all_collapsed { "+" } else { "-" };
            let tip = if all_collapsed { "展开所有群组" } else { "折叠所有群组" };
            if ui.small_button(lbl).on_hover_text(tip).clicked() {
                if all_collapsed {
                    state.collapsed_folders.clear();
                } else {
                    for f in folders {
                        state.collapsed_folders.insert(f.id.clone());
                    }
                }
            }
        }
    });

    ui.add_space(4.0);
    ui.separator();

    // Build folder hierarchy maps
    let query = state.search.trim().to_lowercase();
    let mut children_by_parent: HashMap<Option<String>, Vec<&SessionFolder>> = HashMap::new();
    let folder_id_set: HashSet<&str> = folders.iter().map(|f| f.id.as_str()).collect();
    for f in folders {
        // Protect against orphaned parent_id
        let pid = f
            .parent_id
            .as_ref()
            .filter(|p| folder_id_set.contains(p.as_str()) && *p != &f.id)
            .cloned();
        children_by_parent.entry(pid).or_default().push(f);
    }
    for list in children_by_parent.values_mut() {
        list.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then_with(|| a.name.cmp(&b.name)));
    }

    let mut sessions_by_folder: HashMap<Option<String>, Vec<&SessionConfig>> = HashMap::new();
    for s in sessions {
        if !query.is_empty() {
            let (badge, _) = theme::protocol_badge(s.protocol);
            let hay = format!(
                "{} {} {} {}",
                s.name.to_lowercase(),
                s.host.to_lowercase(),
                s.username.as_deref().unwrap_or("").to_lowercase(),
                badge.to_lowercase()
            );
            if !hay.contains(&query) {
                continue;
            }
        }
        let fid = s
            .folder_id
            .as_ref()
            .filter(|id| folder_id_set.contains(id.as_str()))
            .cloned();
        sessions_by_folder.entry(fid).or_default().push(s);
    }

    // Reserve height for Local & WSL2 drawer at bottom
    let bottom_reserve = if state.show_local_shells { 168.0 } else { 32.0 };
    let tree_height = (ui.available_height() - bottom_reserve).max(120.0);

    // Scrollable host tree with native blank-area right-click menu!
    egui::ScrollArea::vertical()
        .id_salt("sessions_tree_scroll")
        .max_height(tree_height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Root "User sessions" header row (native, right-clickable!)
            let root_resp = ui
                .horizontal(|ui| {
                    let text = RichText::new(format!("▼ User sessions ({})", sessions.len()))
                        .strong()
                        .size(12.5)
                        .color(ACCENT);
                    ui.add(egui::Label::new(text).sense(Sense::click()))
                })
                .inner;

            if root_resp.clicked() {
                state.selected_folder_id = None;
            }
            attach_root_context_menu(&root_resp, state, folders, &mut actions);

            ui.add_space(2.0);

            // Render root-level groups recursively
            if let Some(root_folders) = children_by_parent.get(&None) {
                for folder in root_folders {
                    render_folder_node(
                        ui,
                        folder,
                        1,
                        state,
                        folders,
                        &children_by_parent,
                        &sessions_by_folder,
                        active_session_ids,
                        &query,
                        &mut actions,
                    );
                }
            }

            // Render ungrouped root sessions
            if let Some(root_sessions) = sessions_by_folder.get(&None) {
                for sess in root_sessions {
                    render_session_row(
                        ui,
                        sess,
                        1,
                        state,
                        folders,
                        active_session_ids.contains(&sess.id),
                        &mut actions,
                    );
                }
            }

            if folders.is_empty() && sessions.is_empty() {
                ui.add_space(16.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("暂无保存的主机").color(TEXT_DIM).size(12.0));
                    ui.label(
                        RichText::new("在此空白处点右键 -> 新建会话 / 新建群组")
                            .color(TEXT_SECONDARY)
                            .size(11.5),
                    );
                });
            }

            // Fill remaining vertical space in scroll area so right-clicking anywhere in blank area opens FerrumTerm menu!
            let remaining = ui.available_size();
            let fill_h = remaining.y.max(80.0);
            let fill_w = remaining.x.max(120.0);
            let (_, blank_resp) = ui.allocate_exact_size(Vec2::new(fill_w, fill_h), Sense::click());
            if blank_resp.clicked() {
                state.selected_folder_id = None;
                state.selected_session_id = None;
            }
            attach_root_context_menu(&blank_resp, state, folders, &mut actions);
        });

    ui.separator();

    // Local & WSL2 Shells Quick-Launch Section
    ui.horizontal(|ui| {
        let arrow = if state.show_local_shells { "▼" } else { "▶" };
        if ui
            .selectable_label(
                false,
                RichText::new(format!("{arrow} 本地终端 & WSL2 ({})", local_shells.len()))
                    .strong()
                    .size(12.0)
                    .color(TEXT_SECONDARY),
            )
            .clicked()
        {
            state.show_local_shells = !state.show_local_shells;
        }
    });

    if state.show_local_shells {
        egui::ScrollArea::vertical()
            .id_salt("local_shells_scroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for sh in local_shells {
                    let (badge, color) = theme::protocol_badge(sh.protocol);
                    let resp = clickable_row(ui, ("local_sh", &sh.id), 0, false, |ui| {
                        badge_pill(ui, badge, color);
                        ui.label(RichText::new(&sh.name).size(12.0).color(TEXT_PRIMARY));
                    });
                    if resp.clicked() {
                        actions.push(SidebarAction::OpenLocalShell(sh.clone()));
                    }
                    resp.on_hover_text(format!("单击打开 {}", sh.program));
                }
            });
    }

    actions
}

fn attach_root_context_menu(
    resp: &egui::Response,
    state: &mut SessionsSidebarState,
    folders: &[SessionFolder],
    actions: &mut Vec<SidebarAction>,
) {
    resp.context_menu(|ui| {
        ui.set_min_width(225.0);
        if ui.button("＋  新建会话 (New session)").clicked() {
            actions.push(SidebarAction::NewSession { folder_id: None });
            ui.close();
        }
        if ui.button("□  新建群组 (New folder)").clicked() {
            actions.push(SidebarAction::NewFolder { parent_id: None });
            ui.close();
        }
        ui.separator();
        if ui.button("↓  从文件导入会话 (.json / .mxtsessions)").clicked() {
            actions.push(SidebarAction::ImportSessionsFromFile);
            ui.close();
        }
        if ui.button("↑  导出所有会话到文件 (.json)").clicked() {
            actions.push(SidebarAction::ExportAllSessionsToFile);
            ui.close();
        }
        ui.menu_button("»  从第三方配置导入", |ui| {
            if ui.button("OpenSSH (~/.ssh/config)").clicked() {
                actions.push(SidebarAction::ImportSshConfig);
                ui.close();
            }
            if ui.button("第三方 INI 书签文件 (.ini / .mxtsessions)").clicked() {
                actions.push(SidebarAction::ImportSessionsFromFile);
                ui.close();
            }
        });
        ui.separator();
        if ui.button("-  折叠所有群组 (Close all folders)").clicked() {
            for f in folders {
                state.collapsed_folders.insert(f.id.clone());
            }
            ui.close();
        }
        if ui.button("+  展开所有群组 (Expand all folders)").clicked() {
            state.collapsed_folders.clear();
            ui.close();
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_folder_node(
    ui: &mut egui::Ui,
    folder: &SessionFolder,
    depth: usize,
    state: &mut SessionsSidebarState,
    all_folders: &[SessionFolder],
    children_by_parent: &HashMap<Option<String>, Vec<&SessionFolder>>,
    sessions_by_folder: &HashMap<Option<String>, Vec<&SessionConfig>>,
    active_session_ids: &HashSet<String>,
    query: &str,
    actions: &mut Vec<SidebarAction>,
) {
    // When searching, hide empty branches that have no matching descendants
    let direct_count = sessions_by_folder
        .get(&Some(folder.id.clone()))
        .map(|v| v.len())
        .unwrap_or(0);
    let sub_count = count_descendant_sessions(folder.id.as_str(), children_by_parent, sessions_by_folder);
    let total_count = direct_count + sub_count;
    if !query.is_empty() && total_count == 0 {
        return;
    }

    let is_collapsed = query.is_empty() && state.collapsed_folders.contains(&folder.id);
    let is_selected = state.selected_folder_id.as_deref() == Some(folder.id.as_str());
    let arrow = if is_collapsed { "▶" } else { "▼" };
    let folder_icon = if is_collapsed { "[+]" } else { "[-]" };

    let resp = clickable_row(ui, ("folder_row", &folder.id), depth, is_selected, |ui| {
        ui.label(RichText::new(arrow).size(10.0).color(TEXT_DIM));
        ui.label(RichText::new(folder_icon).monospace().size(11.0).color(theme::AMBER));
        ui.label(
            RichText::new(&folder.name)
                .strong()
                .size(12.5)
                .color(TEXT_PRIMARY),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{total_count}"))
                    .size(11.0)
                    .color(TEXT_DIM),
            );
        });
    });

    if resp.clicked() {
        state.selected_folder_id = Some(folder.id.clone());
        state.selected_session_id = None;
        if is_collapsed {
            state.collapsed_folders.remove(&folder.id);
        } else {
            state.collapsed_folders.insert(folder.id.clone());
        }
    }

    // Native right-click context menu on Group/Folder!
    resp.context_menu(|ui| {
        ui.set_min_width(195.0);
        ui.label(
            RichText::new(format!("群组: {}", folder_full_path(&folder.id, all_folders)))
                .size(11.0)
                .color(TEXT_DIM),
        );
        ui.separator();
        if ui.button("＋  在此群组新建会话").clicked() {
            actions.push(SidebarAction::NewSession {
                folder_id: Some(folder.id.clone()),
            });
            ui.close();
        }
        if ui.button("□  新建子群组").clicked() {
            actions.push(SidebarAction::NewFolder {
                parent_id: Some(folder.id.clone()),
            });
            ui.close();
        }
        ui.separator();
        if ui.button("↑  导出此群组...").clicked() {
            actions.push(SidebarAction::ExportFolderToFile(folder.id.clone()));
            ui.close();
        }
        if ui.button("✎  重命名 / 调整群组").clicked() {
            actions.push(SidebarAction::RenameFolder(folder.clone()));
            ui.close();
        }
        if ui
            .button(RichText::new("×  删除群组").color(theme::RED))
            .clicked()
        {
            actions.push(SidebarAction::DeleteFolder(folder.id.clone()));
            ui.close();
        }
    });

    if !is_collapsed {
        if let Some(sub_folders) = children_by_parent.get(&Some(folder.id.clone())) {
            for sub in sub_folders {
                render_folder_node(
                    ui,
                    sub,
                    depth + 1,
                    state,
                    all_folders,
                    children_by_parent,
                    sessions_by_folder,
                    active_session_ids,
                    query,
                    actions,
                );
            }
        }
        if let Some(sess_list) = sessions_by_folder.get(&Some(folder.id.clone())) {
            for sess in sess_list {
                render_session_row(
                    ui,
                    sess,
                    depth + 1,
                    state,
                    all_folders,
                    active_session_ids.contains(&sess.id),
                    actions,
                );
            }
        }
    }
}

fn count_descendant_sessions(
    folder_id: &str,
    children_by_parent: &HashMap<Option<String>, Vec<&SessionFolder>>,
    sessions_by_folder: &HashMap<Option<String>, Vec<&SessionConfig>>,
) -> usize {
    let mut sum = 0;
    if let Some(subs) = children_by_parent.get(&Some(folder_id.to_string())) {
        for sub in subs {
            sum += sessions_by_folder
                .get(&Some(sub.id.clone()))
                .map(|v| v.len())
                .unwrap_or(0);
            sum += count_descendant_sessions(&sub.id, children_by_parent, sessions_by_folder);
        }
    }
    sum
}

fn render_session_row(
    ui: &mut egui::Ui,
    sess: &SessionConfig,
    depth: usize,
    state: &mut SessionsSidebarState,
    all_folders: &[SessionFolder],
    is_active_tab: bool,
    actions: &mut Vec<SidebarAction>,
) {
    let (badge, color) = theme::protocol_badge(sess.protocol);
    let is_selected = state.selected_session_id.as_deref() == Some(sess.id.as_str());

    let resp = clickable_row(ui, ("sess_row", &sess.id), depth, is_selected, |ui| {
        if is_active_tab {
            ui.label(RichText::new("●").size(9.0).color(GREEN));
        }
        badge_pill(ui, badge, color);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.add(
                egui::Label::new(RichText::new(&sess.name).size(12.2).color(TEXT_PRIMARY))
                    .truncate()
                    .selectable(false),
            );
            let mut sub = if let Some(u) = sess.username.as_deref().filter(|s| !s.is_empty()) {
                format!("{u}@{}:{}", sess.host, sess.port)
            } else if sess.port > 0 {
                format!("{}:{}", sess.host, sess.port)
            } else {
                sess.host.clone()
            };
            if sess.options.proxy_type != core_types::ProxyType::None {
                if let Some(ph) = sess.options.proxy_host.as_deref().filter(|s| !s.is_empty()) {
                    let pt = match sess.options.proxy_type {
                        core_types::ProxyType::Socks5 => "SOCKS5",
                        core_types::ProxyType::Socks4 => "SOCKS4",
                        core_types::ProxyType::Http => "HTTP",
                        core_types::ProxyType::None => "",
                    };
                    sub.push_str(&format!(" · via {pt} {ph}:{}", sess.options.proxy_port));
                }
            }
            ui.add(
                egui::Label::new(RichText::new(sub).size(10.5).color(TEXT_DIM))
                    .truncate()
                    .selectable(false),
            );
        });
    });

    if resp.clicked() {
        state.selected_session_id = Some(sess.id.clone());
        state.selected_folder_id = sess.folder_id.clone();
    }
    if resp.double_clicked() {
        actions.push(SidebarAction::ConnectSession(sess.clone()));
    }

    // Native right-click context menu on Session!
    resp.context_menu(|ui| {
        ui.set_min_width(200.0);
        if ui.button("▶  连接会话 (Connect)").clicked() {
            actions.push(SidebarAction::ConnectSession(sess.clone()));
            ui.close();
        }
        if ui.button("✎  编辑会话 (Edit)").clicked() {
            actions.push(SidebarAction::EditSession(sess.clone()));
            ui.close();
        }
        if ui.button("＋  复制会话 (Duplicate)").clicked() {
            actions.push(SidebarAction::DuplicateSession(sess.clone()));
            ui.close();
        }
        ui.menu_button("→  移动到群组", |ui| {
            let in_root = sess.folder_id.is_none();
            if ui
                .selectable_label(in_root, "(根目录 / 未分组)")
                .clicked()
            {
                actions.push(SidebarAction::MoveSession {
                    session_id: sess.id.clone(),
                    folder_id: None,
                });
                ui.close();
            }
            if !all_folders.is_empty() {
                ui.separator();
                for (fid, full_path) in sorted_folder_paths(all_folders) {
                    let is_cur = sess.folder_id.as_deref() == Some(fid.as_str());
                    if ui
                        .selectable_label(is_cur, format!("[群组] {full_path}"))
                        .clicked()
                    {
                        actions.push(SidebarAction::MoveSession {
                            session_id: sess.id.clone(),
                            folder_id: Some(fid),
                        });
                        ui.close();
                    }
                }
            }
        });
        ui.separator();
        if ui
            .button(RichText::new("×  删除会话 (Delete)").color(theme::RED))
            .clicked()
        {
            actions.push(SidebarAction::DeleteSession(sess.id.clone()));
            ui.close();
        }
    });
}

fn clickable_row(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    depth: usize,
    selected: bool,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    let indent = (depth as f32) * 14.0;
    let avail_w = ui.available_width();
    let frame = egui::Frame::NONE
        .inner_margin(Margin {
            left: (6.0 + indent) as i8,
            right: 6,
            top: 3,
            bottom: 3,
        })
        .corner_radius(CornerRadius::same(4))
        .fill(if selected { BG_ACTIVE_ROW } else { Color32::TRANSPARENT })
        .stroke(if selected {
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(56, 189, 248, 120))
        } else {
            Stroke::NONE
        });

    let prepared = frame.show(ui, |ui| {
        ui.set_min_width((avail_w - 12.0 - indent).max(60.0));
        ui.horizontal(|ui| {
            add_contents(ui);
        });
    });

    let rect = prepared.response.rect;
    let resp = ui.interact(rect, ui.make_persistent_id(id_salt), Sense::click());
    if resp.hovered() && !selected {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(4), Color32::from_rgba_unmultiplied(56, 189, 248, 20));
    }
    resp
}

fn badge_pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 30);
    egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 100),
        ))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(4, 1))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(RichText::new(text).size(9.5).strong().color(color))
                    .selectable(false),
            );
        });
}
