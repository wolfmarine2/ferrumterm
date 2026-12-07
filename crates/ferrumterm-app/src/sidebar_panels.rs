use crate::session_mgr::{RuntimeTab, SessionManager, ToastLevel};
use crate::theme::{self, ACCENT, AMBER, BG_SURFACE, BORDER, GREEN, RED, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use core_types::{
    CredentialMeta, MacroDef, MacroStep, ProtocolKind, RemoteFileEntry, SessionConfig, TunnelMode,
    TunnelRule,
};
use eframe::egui::{self, CornerRadius, Margin, RichText, Stroke};
use net_tools::{GeneratedKeyPair, PortScanResult};
use std::path::PathBuf;
use uuid::Uuid;

// ============================================================================
// 1. SFTP / SCP Sidebar Panel
// ============================================================================

pub struct SftpPanelState {
    pub active_ssh_id: Option<Uuid>,
    pub current_path: String,
    pub path_input: String,
    pub follow_terminal_cwd: bool,
    pub entries: Vec<RemoteFileEntry>,
    pub loading: bool,
    pub error: Option<String>,
    pub selected_path: Option<String>,
}

impl Default for SftpPanelState {
    fn default() -> Self {
        Self {
            active_ssh_id: None,
            current_path: "/".to_string(),
            path_input: "/".to_string(),
            follow_terminal_cwd: true,
            entries: Vec::new(),
            loading: false,
            error: None,
            selected_path: None,
        }
    }
}

pub enum SftpUiAction {
    ListDir { runtime_id: Uuid, path: String },
    OpenEditor { runtime_id: Uuid, remote_path: String },
    UploadFile { runtime_id: Uuid, remote_dir: String },
    DownloadFile { runtime_id: Uuid, entry: RemoteFileEntry },
    PromptMkdir { runtime_id: Uuid, current_dir: String },
    PromptRename { runtime_id: Uuid, entry: RemoteFileEntry, current_dir: String },
    PromptChmod { runtime_id: Uuid, entry: RemoteFileEntry, current_dir: String },
    DeleteEntry { runtime_id: Uuid, entry: RemoteFileEntry, current_dir: String },
}

pub fn render_sftp_panel(
    ui: &mut egui::Ui,
    state: &mut SftpPanelState,
    active_ssh_tab: Option<&RuntimeTab>,
) -> Vec<SftpUiAction> {
    let mut actions = Vec::new();

    ui.horizontal(|ui| {
        ui.label(RichText::new("SFTP / SCP 文件浏览").strong().size(13.0).color(TEXT_PRIMARY));
        if let Some(tab) = active_ssh_tab {
            let mode = if tab.scp_fallback { "SCP" } else { "SFTP" };
            ui.label(RichText::new(mode).size(10.5).strong().color(GREEN));
        }
    });
    ui.separator();

    let Some(tab) = active_ssh_tab else {
        ui.add_space(16.0);
        ui.label(
            RichText::new("请先打开并选中一个 SSH 会话标签，SFTP 文件浏览器会自动挂载该服务器的文件系统。")
                .size(12.0)
                .color(TEXT_DIM),
        );
        return actions;
    };

    if !tab.sftp_available {
        ui.add_space(12.0);
        ui.label(RichText::new("SSH 连接建立后将自动初始化 SFTP 通道...").color(AMBER).size(12.0));
        return actions;
    }

    let rid = tab.id;
    // Detect switched SSH tab
    if state.active_ssh_id != Some(rid) {
        state.active_ssh_id = Some(rid);
        let init = tab.cwd.clone().unwrap_or_else(|| "/".to_string());
        state.current_path = init.clone();
        state.path_input = init.clone();
        state.loading = true;
        actions.push(SftpUiAction::ListDir {
            runtime_id: rid,
            path: init,
        });
    }

    // Toolbar row
    ui.horizontal(|ui| {
        if ui.small_button("↑ 上级").on_hover_text("返回父目录").clicked() {
            let parent = parent_unix_path(&state.current_path);
            state.current_path = parent.clone();
            state.path_input = parent.clone();
            state.loading = true;
            actions.push(SftpUiAction::ListDir {
                runtime_id: rid,
                path: parent,
            });
        }
        if ui.small_button("↻").on_hover_text("刷新目录").clicked() {
            state.loading = true;
            actions.push(SftpUiAction::ListDir {
                runtime_id: rid,
                path: state.current_path.clone(),
            });
        }
        if ui.small_button("上传").on_hover_text("上传本地文件到此目录").clicked() {
            actions.push(SftpUiAction::UploadFile {
                runtime_id: rid,
                remote_dir: state.current_path.clone(),
            });
        }
        if ui.small_button("+ 目录").on_hover_text("新建远程目录").clicked() {
            actions.push(SftpUiAction::PromptMkdir {
                runtime_id: rid,
                current_dir: state.current_path.clone(),
            });
        }
    });

    ui.checkbox(&mut state.follow_terminal_cwd, "跟随终端目录 (Follow CWD)");

    // Path bar
    ui.horizontal(|ui| {
        let resp = ui.add(
            egui::TextEdit::singleline(&mut state.path_input)
                .desired_width(ui.available_width() - 34.0),
        );
        let go = ui.small_button("Go").clicked()
            || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if go {
            let target = state.path_input.trim().to_string();
            if !target.is_empty() {
                state.current_path = target.clone();
                state.loading = true;
                actions.push(SftpUiAction::ListDir {
                    runtime_id: rid,
                    path: target,
                });
            }
        }
    });

    if let Some(ref err) = state.error {
        ui.label(RichText::new(format!("⚠ {err}")).color(RED).size(11.5));
    }
    if state.loading {
        ui.label(RichText::new("加载目录中...").color(AMBER).size(11.5));
    }

    ui.separator();

    let cur_dir = state.current_path.clone();
    egui::ScrollArea::vertical()
        .id_salt("sftp_file_list")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for entry in state.entries.clone() {
                let icon = if entry.is_dir { "[D]" } else { " - " };
                let color = if entry.is_dir { AMBER } else { TEXT_PRIMARY };
                let is_sel = state.selected_path.as_deref() == Some(entry.path.as_str());

                let row_text = if entry.is_dir {
                    format!("{icon} {}", entry.name)
                } else {
                    format!("{icon} {}  ({})", entry.name, theme::format_bytes(entry.size))
                };

                let resp = ui.selectable_label(is_sel, RichText::new(row_text).size(12.0).color(color));
                if resp.clicked() {
                    state.selected_path = Some(entry.path.clone());
                }
                if resp.double_clicked() {
                    if entry.is_dir {
                        state.current_path = entry.path.clone();
                        state.path_input = entry.path.clone();
                        state.loading = true;
                        actions.push(SftpUiAction::ListDir {
                            runtime_id: rid,
                            path: entry.path.clone(),
                        });
                    } else {
                        actions.push(SftpUiAction::OpenEditor {
                            runtime_id: rid,
                            remote_path: entry.path.clone(),
                        });
                    }
                }
                let resp = resp.on_hover_text(format!("{}  {}", entry.permissions, entry.path));

                resp.context_menu(|ui| {
                    ui.set_min_width(175.0);
                    if entry.is_dir {
                        if ui.button("进入目录").clicked() {
                            state.current_path = entry.path.clone();
                            state.path_input = entry.path.clone();
                            state.loading = true;
                            actions.push(SftpUiAction::ListDir {
                                runtime_id: rid,
                                path: entry.path.clone(),
                            });
                            ui.close();
                        }
                    } else {
                        if ui.button("内置编辑器打开").clicked() {
                            actions.push(SftpUiAction::OpenEditor {
                                runtime_id: rid,
                                remote_path: entry.path.clone(),
                            });
                            ui.close();
                        }
                        if ui.button("下载到本地...").clicked() {
                            actions.push(SftpUiAction::DownloadFile {
                                runtime_id: rid,
                                entry: entry.clone(),
                            });
                            ui.close();
                        }
                    }
                    ui.separator();
                    if ui.button("重命名").clicked() {
                        actions.push(SftpUiAction::PromptRename {
                            runtime_id: rid,
                            entry: entry.clone(),
                            current_dir: cur_dir.clone(),
                        });
                        ui.close();
                    }
                    if ui.button("修改权限 (chmod)").clicked() {
                        actions.push(SftpUiAction::PromptChmod {
                            runtime_id: rid,
                            entry: entry.clone(),
                            current_dir: cur_dir.clone(),
                        });
                        ui.close();
                    }
                    if ui.button(RichText::new("删除").color(RED)).clicked() {
                        actions.push(SftpUiAction::DeleteEntry {
                            runtime_id: rid,
                            entry: entry.clone(),
                            current_dir: cur_dir.clone(),
                        });
                        ui.close();
                    }
                });
            }
        });

    actions
}

fn parent_unix_path(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
        None => "/".to_string(),
    }
}

// ============================================================================
// 2. SSH Tunnels Panel (-L / -R / -D SOCKS5)
// ============================================================================

pub struct TunnelsPanelState {
    pub new_name: String,
    pub selected_session_id: String,
    pub mode: TunnelMode,
    pub bind_host: String,
    pub bind_port: String,
    pub target_host: String,
    pub target_port: String,
}

impl Default for TunnelsPanelState {
    fn default() -> Self {
        Self {
            new_name: String::new(),
            selected_session_id: String::new(),
            mode: TunnelMode::Local,
            bind_host: "127.0.0.1".to_string(),
            bind_port: "1080".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: "3306".to_string(),
        }
    }
}

pub fn render_tunnels_panel(
    ui: &mut egui::Ui,
    state: &mut TunnelsPanelState,
    tunnels: &mut Vec<TunnelRule>,
    sessions: &[SessionConfig],
    mgr: &mut SessionManager,
) {
    ui.label(RichText::new("SSH 端口转发 & SOCKS5 隧道").strong().size(13.0).color(TEXT_PRIMARY));
    ui.separator();

    let ssh_sessions: Vec<&SessionConfig> = sessions
        .iter()
        .filter(|s| s.protocol == ProtocolKind::Ssh)
        .collect();

    if state.selected_session_id.is_empty() {
        if let Some(first) = ssh_sessions.first() {
            state.selected_session_id = first.id.clone();
        }
    }

    // Create tunnel card
    egui::Frame::NONE
        .fill(BG_SURFACE)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::same(8))
        .stroke(Stroke::new(1.0, BORDER))
        .show(ui, |ui| {
            ui.label(RichText::new("新建隧道规则").strong().size(12.0).color(ACCENT));
            ui.add_space(3.0);
            ui.add(
                egui::TextEdit::singleline(&mut state.new_name)
                    .hint_text("规则名称 (如: 生产 MySQL 转发)")
                    .desired_width(f32::INFINITY),
            );
            let cur_sess_name = ssh_sessions
                .iter()
                .find(|s| s.id == state.selected_session_id)
                .map(|s| s.name.as_str())
                .unwrap_or("选择 SSH 跳板主机...");
            egui::ComboBox::from_id_salt("tun_ssh_pick")
                .selected_text(cur_sess_name)
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for s in &ssh_sessions {
                        ui.selectable_value(
                            &mut state.selected_session_id,
                            s.id.clone(),
                            format!("{} ({})", s.name, s.host),
                        );
                    }
                });

            ui.horizontal(|ui| {
                ui.selectable_value(&mut state.mode, TunnelMode::Local, "-L 本地");
                ui.selectable_value(&mut state.mode, TunnelMode::Remote, "-R 远程");
                ui.selectable_value(&mut state.mode, TunnelMode::DynamicSocks5, "-D SOCKS5");
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("绑定:").size(11.5).color(TEXT_SECONDARY));
                ui.add(egui::TextEdit::singleline(&mut state.bind_host).desired_width(88.0));
                ui.label(":");
                ui.add(egui::TextEdit::singleline(&mut state.bind_port).desired_width(52.0));
            });
            if state.mode != TunnelMode::DynamicSocks5 {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("目标:").size(11.5).color(TEXT_SECONDARY));
                    ui.add(egui::TextEdit::singleline(&mut state.target_host).desired_width(88.0));
                    ui.label(":");
                    ui.add(egui::TextEdit::singleline(&mut state.target_port).desired_width(52.0));
                });
            }

            if ui.button("+ 保存隧道规则").clicked() {
                if state.selected_session_id.is_empty() {
                    mgr.emit_toast(ToastLevel::Warn, "请先新建并选择一个 SSH 主机");
                } else {
                    let rule = TunnelRule {
                        id: String::new(),
                        name: if state.new_name.trim().is_empty() {
                            format!("Tunnel :{}", state.bind_port)
                        } else {
                            state.new_name.trim().to_string()
                        },
                        session_id: state.selected_session_id.clone(),
                        mode: state.mode,
                        bind_host: state.bind_host.trim().to_string(),
                        bind_port: state.bind_port.trim().parse().unwrap_or(1080),
                        target_host: state.target_host.trim().to_string(),
                        target_port: state.target_port.trim().parse().unwrap_or(80),
                        auto_start: false,
                    };
                    if let Ok(saved) = mgr.vault.save_tunnel(rule) {
                        tunnels.push(saved);
                        state.new_name.clear();
                        mgr.emit_toast(ToastLevel::Success, "SSH 隧道规则已保存");
                    }
                }
            }
        });

    ui.add_space(6.0);
    let statuses = mgr.tunnel_statuses();
    let mut delete_id = None;

    egui::ScrollArea::vertical()
        .id_salt("tunnels_list_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for rule in tunnels.iter() {
                let st = statuses.get(&rule.id);
                let active = st.map(|s| s.active).unwrap_or(false);
                egui::Frame::NONE
                    .fill(BG_SURFACE)
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::same(7))
                    .stroke(Stroke::new(1.0, if active { GREEN } else { BORDER }))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("●")
                                    .size(10.0)
                                    .color(if active { GREEN } else { TEXT_DIM }),
                            );
                            ui.label(RichText::new(&rule.name).strong().size(12.0));
                        });
                        let desc = match rule.mode {
                            TunnelMode::Local => format!(
                                "-L {}:{} → {}:{}",
                                rule.bind_host, rule.bind_port, rule.target_host, rule.target_port
                            ),
                            TunnelMode::Remote => format!(
                                "-R {}:{} → {}:{}",
                                rule.bind_host, rule.bind_port, rule.target_host, rule.target_port
                            ),
                            TunnelMode::DynamicSocks5 => {
                                format!("-D SOCKS5 {}:{}", rule.bind_host, rule.bind_port)
                            }
                        };
                        ui.label(RichText::new(desc).monospace().size(11.0).color(TEXT_SECONDARY));
                        if let Some(s) = st {
                            if s.active {
                                ui.label(
                                    RichText::new(format!(
                                        "连接: {} | ↑{} ↓{}",
                                        s.active_connections,
                                        theme::format_bytes(s.bytes_sent),
                                        theme::format_bytes(s.bytes_received)
                                    ))
                                    .size(10.5)
                                    .color(GREEN),
                                );
                            }
                        }
                        ui.horizontal(|ui| {
                            if active {
                                if ui.small_button("⏹ 停止").clicked() {
                                    mgr.stop_tunnel(&rule.id);
                                }
                            } else if ui.small_button("▶ 启动").clicked() {
                                mgr.start_tunnel(rule.clone());
                            }
                            if ui
                                .small_button(RichText::new("删除").color(RED))
                                .clicked()
                            {
                                mgr.stop_tunnel(&rule.id);
                                delete_id = Some(rule.id.clone());
                            }
                        });
                    });
                ui.add_space(4.0);
            }
        });

    if let Some(did) = delete_id {
        let _ = mgr.vault.delete_tunnel(&did);
        tunnels.retain(|t| t.id != did);
    }
}

// ============================================================================
// 3. Macros Panel
// ============================================================================

pub struct MacrosPanelState {
    pub name: String,
    pub script_lines: String,
}

impl Default for MacrosPanelState {
    fn default() -> Self {
        Self {
            name: String::new(),
            script_lines: "uname -a\ndf -h\n".to_string(),
        }
    }
}

pub fn render_macros_panel(
    ui: &mut egui::Ui,
    state: &mut MacrosPanelState,
    macros: &mut Vec<MacroDef>,
    mgr: &SessionManager,
    run_targets: Vec<&RuntimeTab>,
    multi_exec: bool,
) {
    ui.label(RichText::new("命令宏 & 自动化脚本").strong().size(13.0).color(TEXT_PRIMARY));
    ui.separator();

    egui::Frame::NONE
        .fill(BG_SURFACE)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::same(8))
        .stroke(Stroke::new(1.0, BORDER))
        .show(ui, |ui| {
            ui.label(RichText::new("新建命令宏 (每行一条命令, 支持 @sleep 500)").size(11.5).color(ACCENT));
            ui.add(
                egui::TextEdit::singleline(&mut state.name)
                    .hint_text("宏名称 (如: 系统巡检)")
                    .desired_width(f32::INFINITY),
            );
            ui.add(
                egui::TextEdit::multiline(&mut state.script_lines)
                    .code_editor()
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
            if ui.button("+ 保存宏").clicked() {
                if !state.name.trim().is_empty() {
                    let mut steps = Vec::new();
                    for line in state.script_lines.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Some(rest) = trimmed.strip_prefix("@sleep ") {
                            if let Ok(ms) = rest.trim().parse::<u64>() {
                                steps.push(MacroStep::DelayMs { ms });
                                continue;
                            }
                        }
                        steps.push(MacroStep::SendLine {
                            text: line.to_string(),
                        });
                    }
                    let def = MacroDef {
                        id: String::new(),
                        name: state.name.trim().to_string(),
                        description: None,
                        steps,
                        updated_at: 0,
                    };
                    if let Ok(saved) = mgr.vault.save_macro(def) {
                        macros.push(saved);
                        state.name.clear();
                        mgr.emit_toast(ToastLevel::Success, "命令宏已保存");
                    }
                }
            }
        });

    ui.add_space(6.0);
    let target_label = if multi_exec {
        format!("当前执行目标: 全部 {} 个已打开终端 (MultiExec)", run_targets.len())
    } else if let Some(first) = run_targets.first() {
        format!("当前执行目标: {}", first.title)
    } else {
        "当前无已打开的终端标签".to_string()
    };
    ui.label(RichText::new(target_label).size(11.0).color(TEXT_SECONDARY));
    ui.add_space(4.0);

    let mut delete_id = None;
    egui::ScrollArea::vertical()
        .id_salt("macros_list_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for m in macros.iter() {
                egui::Frame::NONE
                    .fill(BG_SURFACE)
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::same(7))
                    .stroke(Stroke::new(1.0, BORDER))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&m.name).strong().size(12.0));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button(RichText::new("×").color(RED)).clicked() {
                                    delete_id = Some(m.id.clone());
                                }
                                if ui
                                    .add_enabled(!run_targets.is_empty(), egui::Button::new("▶ 执行").small())
                                    .clicked()
                                {
                                    mgr.run_macro(m, run_targets.clone());
                                    mgr.emit_toast(ToastLevel::Info, format!("已执行宏: {}", m.name));
                                }
                            });
                        });
                        ui.label(
                            RichText::new(format!("{} 个步骤", m.steps.len()))
                                .size(10.5)
                                .color(TEXT_DIM),
                        );
                    });
                ui.add_space(4.0);
            }
        });

    if let Some(did) = delete_id {
        let _ = mgr.vault.delete_macro(&did);
        macros.retain(|m| m.id != did);
    }
}

// ============================================================================
// 4. Toolbox & Security Vault Panel
// ============================================================================

pub struct ToolboxPanelState {
    pub http_host: String,
    pub http_port: String,
    pub http_root: String,
    pub key_algo: String,
    pub key_comment: String,
    pub generated_key: Option<GeneratedKeyPair>,
    pub scan_host: String,
    pub scan_ports: String,
    pub scanning: bool,
    pub scan_results: Vec<PortScanResult>,
    pub wol_mac: String,
    pub wol_broadcast: String,
}

impl Default for ToolboxPanelState {
    fn default() -> Self {
        let default_root = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\".to_string());
        Self {
            http_host: "0.0.0.0".to_string(),
            http_port: "8080".to_string(),
            http_root: default_root,
            key_algo: "ed25519".to_string(),
            key_comment: "ferrumterm@windows".to_string(),
            generated_key: None,
            scan_host: "127.0.0.1".to_string(),
            scan_ports: "22,23,80,443,445,3306,3389,5432,5900,6379,8080".to_string(),
            scanning: false,
            scan_results: Vec::new(),
            wol_mac: "AA:BB:CC:DD:EE:FF".to_string(),
            wol_broadcast: "255.255.255.255".to_string(),
        }
    }
}

pub enum ToolboxAction {
    OpenMasterPasswordModal { is_unlock: bool },
    DeleteCredential(String),
    OpenExportModal,
    OpenImportModal,
}

pub fn render_toolbox_panel(
    ui: &mut egui::Ui,
    state: &mut ToolboxPanelState,
    credentials: &[CredentialMeta],
    mgr: &mut SessionManager,
) -> Option<ToolboxAction> {
    let mut action = None;
    ui.label(RichText::new("工具箱 & 凭证保险库").strong().size(13.0).color(TEXT_PRIMARY));
    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt("toolbox_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // A. Vault & Credentials
            egui::CollapsingHeader::new("凭证保险库 (DPAPI / Argon2id)")
                .default_open(true)
                .show(ui, |ui| {
                    let vs = mgr.vault_status();
                    ui.label(
                        RichText::new(format!(
                            "模式: {} | 状态: {}",
                            if vs.portable_mode { "便携模式" } else { "本地 AppData" },
                            if vs.unlocked { "已解锁" } else { "已锁定" }
                        ))
                        .size(11.5)
                        .color(if vs.unlocked { GREEN } else { AMBER }),
                    );
                    ui.horizontal(|ui| {
                        if !vs.unlocked {
                            if ui.small_button("解锁保险库").clicked() {
                                action = Some(ToolboxAction::OpenMasterPasswordModal { is_unlock: true });
                            }
                        } else {
                            if ui.small_button("设置主密码").clicked() {
                                action = Some(ToolboxAction::OpenMasterPasswordModal { is_unlock: false });
                            }
                            if vs.has_master_password && ui.small_button("立即锁定").clicked() {
                                mgr.vault.lock();
                                mgr.emit_toast(ToastLevel::Info, "凭证保险库已锁定");
                            }
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .small_button("↑ 导出配置备份")
                            .on_hover_text("导出群组、会话、隧道、宏及可选加密凭据 (.json)")
                            .clicked()
                        {
                            action = Some(ToolboxAction::OpenExportModal);
                        }
                        if ui
                            .small_button("↓ 导入配置备份")
                            .on_hover_text("从 .json / .mxtsessions / .ini / ~/.ssh/config 导入")
                            .clicked()
                        {
                            action = Some(ToolboxAction::OpenImportModal);
                        }
                    });
                    if !credentials.is_empty() {
                        ui.add_space(4.0);
                        for c in credentials {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("• {} ({})", c.name, c.username))
                                        .size(11.5)
                                        .color(TEXT_SECONDARY),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button(RichText::new("删").color(RED)).clicked() {
                                        action = Some(ToolboxAction::DeleteCredential(c.id.clone()));
                                    }
                                });
                            });
                        }
                    }
                });

            ui.add_space(4.0);

            // B. X11 Server Sidecar
            egui::CollapsingHeader::new("X11 图形转发服务 (VcXsrv)")
                .default_open(false)
                .show(ui, |ui| {
                    let running = mgr.x11_status.running;
                    ui.label(
                        RichText::new(format!(
                            "状态: {} ({})",
                            if running { "运行中" } else { "未启动" },
                            mgr.x11_status.display
                        ))
                        .size(11.5)
                        .color(if running { GREEN } else { TEXT_DIM }),
                    );
                    ui.horizontal(|ui| {
                        if running {
                            if ui.small_button("⏹ 停止 X11").clicked() {
                                mgr.x11.stop();
                                mgr.refresh_x11_status();
                            }
                        } else if ui.small_button("▶ 启动 X11").clicked() {
                            match mgr.x11.start() {
                                Ok(()) => {
                                    mgr.emit_toast(ToastLevel::Success, "X11 Sidecar 已启动");
                                    mgr.refresh_x11_status();
                                }
                                Err(e) => mgr.emit_toast(ToastLevel::Error, format!("{e}")),
                            }
                        }
                        if ui.small_button("↻ 检测").clicked() {
                            mgr.refresh_x11_status();
                        }
                    });
                });

            ui.add_space(4.0);

            // C. Built-in HTTP Static File Server
            egui::CollapsingHeader::new("内置 HTTP 文件服务器")
                .default_open(false)
                .show(ui, |ui| {
                    let st = mgr.http_status();
                    if st.running {
                        ui.label(
                            RichText::new(format!("运行中: http://{}", st.bind_addr))
                                .color(GREEN)
                                .size(11.5),
                        );
                        ui.label(RichText::new(&st.root_dir).size(10.5).color(TEXT_DIM));
                        if ui.small_button("⏹ 停止 HTTP 服务").clicked() {
                            mgr.stop_http_server();
                            mgr.emit_toast(ToastLevel::Info, "HTTP 文件服务器已停止");
                        }
                    } else {
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut state.http_host).desired_width(95.0));
                            ui.label(":");
                            ui.add(egui::TextEdit::singleline(&mut state.http_port).desired_width(50.0));
                        });
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut state.http_root)
                                    .desired_width(ui.available_width() - 48.0),
                            );
                            if ui.small_button("目录").clicked() {
                                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                    state.http_root = dir.to_string_lossy().to_string();
                                }
                            }
                        });
                        if ui.small_button("▶ 启动 HTTP 文件服务").clicked() {
                            let port = state.http_port.trim().parse().unwrap_or(8080);
                            mgr.start_http_server(
                                state.http_host.trim().to_string(),
                                port,
                                PathBuf::from(state.http_root.trim()),
                            );
                        }
                    }
                });

            ui.add_space(4.0);

            // D. SSH KeyGen
            egui::CollapsingHeader::new("SSH 密钥生成器 (KeyGen)")
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut state.key_algo, "ed25519".to_string(), "Ed25519");
                        ui.selectable_value(&mut state.key_algo, "rsa".to_string(), "RSA");
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut state.key_comment)
                            .hint_text("密钥注释")
                            .desired_width(f32::INFINITY),
                    );
                    if ui.small_button("生成密钥对").clicked() {
                        match mgr.generate_keypair(&state.key_algo, &state.key_comment) {
                            Ok(kp) => {
                                state.generated_key = Some(kp);
                                mgr.emit_toast(ToastLevel::Success, "SSH 密钥对生成成功");
                            }
                            Err(e) => mgr.emit_toast(ToastLevel::Error, format!("{e}")),
                        }
                    }
                    if let Some(ref kp) = state.generated_key {
                        ui.label(RichText::new(&kp.fingerprint).monospace().size(10.5).color(GREEN));
                        ui.horizontal(|ui| {
                            if ui.small_button("复制公钥").clicked() {
                                if let Ok(mut cb) = arboard::Clipboard::new() {
                                    let _ = cb.set_text(kp.public_key.clone());
                                    mgr.emit_toast(ToastLevel::Success, "公钥已复制到剪贴板");
                                }
                            }
                            if ui.small_button("保存私钥...").clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .set_file_name(format!("id_{}", kp.algorithm))
                                    .save_file()
                                {
                                    if std::fs::write(&path, &kp.private_key_pem).is_ok() {
                                        let _ = std::fs::write(
                                            format!("{}.pub", path.display()),
                                            &kp.public_key,
                                        );
                                        mgr.emit_toast(ToastLevel::Success, "私钥及公钥已保存");
                                    }
                                }
                            }
                        });
                    }
                });

            ui.add_space(4.0);

            // E. Async TCP Port Scanner
            egui::CollapsingHeader::new("TCP 端口扫描器")
                .default_open(false)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.scan_host)
                            .hint_text("目标 IP / 域名")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.scan_ports)
                            .hint_text("端口列表 (逗号或范围如 22,80,8000-8005)")
                            .desired_width(f32::INFINITY),
                    );
                    if ui
                        .add_enabled(!state.scanning, egui::Button::new("开始扫描").small())
                        .clicked()
                    {
                        let ports = parse_port_list(&state.scan_ports);
                        if !ports.is_empty() && !state.scan_host.trim().is_empty() {
                            state.scanning = true;
                            state.scan_results.clear();
                            mgr.run_port_scan(state.scan_host.trim().to_string(), ports, 800);
                        }
                    }
                    if state.scanning {
                        ui.label(RichText::new("扫描中...").color(AMBER).size(11.0));
                    }
                    for r in &state.scan_results {
                        let col = if r.open { GREEN } else { TEXT_DIM };
                        let st_txt = if r.open { "OPEN" } else { "closed" };
                        ui.label(
                            RichText::new(format!(
                                ":{} [{}] {} ({}ms)",
                                r.port, st_txt, r.service, r.latency_ms
                            ))
                            .monospace()
                            .size(11.0)
                            .color(col),
                        );
                    }
                });

            ui.add_space(4.0);

            // F. Wake-on-LAN
            egui::CollapsingHeader::new("Wake-on-LAN 远程唤醒")
                .default_open(false)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wol_mac)
                            .hint_text("MAC 地址 (AA:BB:CC:DD:EE:FF)")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wol_broadcast)
                            .hint_text("广播 IP (默认 255.255.255.255)")
                            .desired_width(f32::INFINITY),
                    );
                    if ui.small_button("发送 Magic Packet").clicked() {
                        let bcast = state.wol_broadcast.trim();
                        match net_tools::send_wake_on_lan(
                            state.wol_mac.trim(),
                            if bcast.is_empty() { None } else { Some(bcast) },
                        ) {
                            Ok(()) => mgr.emit_toast(ToastLevel::Success, "WOL 魔术包已发送"),
                            Err(e) => mgr.emit_toast(ToastLevel::Error, format!("WOL 失败: {e}")),
                        }
                    }
                });
        });

    action
}

fn parse_port_list(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in spec.split([',', ' ', ';']).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                for p in start..=end.min(start.saturating_add(512)) {
                    ports.push(p);
                }
            }
        } else if let Ok(p) = part.trim().parse::<u16>() {
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}
