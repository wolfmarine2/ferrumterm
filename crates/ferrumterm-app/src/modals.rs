use crate::theme::{ACCENT, AMBER, GREEN, RED, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY};
use core_types::{
    folder_full_path, is_folder_descendant, sorted_folder_paths, AuthKind, CredentialInput,
    CredentialMeta, ProtocolKind, ProxyType, SessionConfig, SessionFolder, SessionOptions,
};
use eframe::egui::{self, RichText};
use proto_legacy::SerialPortEntry;
use std::path::PathBuf;
use uuid::Uuid;
use vault_store::{
    inspect_import_file, ExportOptions, ImportConflictPolicy, ImportFileFormat,
};

// ============================================================================
// Modal Dialog State Variants
// ============================================================================

pub enum ActiveModal {
    SessionForm(SessionFormState),
    FolderForm(FolderFormState),
    RdpPassword(RdpPasswordFormState),
    SftpInput(SftpInputModalState),
    MasterPassword {
        is_unlock: bool,
        password: String,
        confirm: String,
    },
    ExportModal(ExportModalState),
    ImportModal(ImportModalState),
}

pub struct ExportModalState {
    pub scope_folder_id: Option<String>,
    pub include_credentials: bool,
    pub backup_password: String,
    pub backup_password_confirm: String,
    pub include_tunnels: bool,
    pub include_macros: bool,
    pub error_msg: Option<String>,
}

impl ExportModalState {
    pub fn new(scope_folder_id: Option<String>) -> Self {
        Self {
            scope_folder_id,
            include_credentials: true,
            backup_password: String::new(),
            backup_password_confirm: String::new(),
            include_tunnels: true,
            include_macros: true,
            error_msg: None,
        }
    }
}

pub struct ImportModalState {
    pub selected_path: Option<PathBuf>,
    pub detected: Option<ImportFileFormat>,
    pub policy: ImportConflictPolicy,
    pub decrypt_credentials: bool,
    pub backup_password: String,
    pub error_msg: Option<String>,
}

impl Default for ImportModalState {
    fn default() -> Self {
        Self {
            selected_path: None,
            detected: None,
            policy: ImportConflictPolicy::SkipExisting,
            decrypt_credentials: true,
            backup_password: String::new(),
            error_msg: None,
        }
    }
}

pub struct SessionFormState {
    pub editing_id: Option<String>,
    pub name: String,
    pub protocol: ProtocolKind,
    pub folder_id: Option<String>,
    pub host: String,
    pub port: String,
    pub username: String,
    pub auth_mode: SessionAuthMode,
    pub existing_credential_id: Option<String>,
    pub inline_password: String,
    pub inline_key_path: String,
    pub inline_key_passphrase: String,
    pub jump_host_id: Option<String>,
    // RDP options
    pub rdp_engine: String,
    pub rdp_domain: String,
    pub rdp_width: String,
    pub rdp_height: String,
    pub rdp_keyboard_hook_mode: i32,
    // SSH options
    pub syntax_highlight: bool,
    pub sftp_follow_cwd: bool,
    pub remote_monitor: bool,
    pub x11_forwarding: bool,
    // SSH Proxy settings (FerrumTerm Network settings)
    pub proxy_type: ProxyType,
    pub proxy_host: String,
    pub proxy_port: String,
    pub proxy_username: String,
    pub proxy_password: String,
    pub existing_proxy_credential_id: Option<String>,
    // Serial options
    pub serial_port: String,
    pub serial_baud: String,
    pub serial_parity: String,
    pub available_com_ports: Vec<SerialPortEntry>,
    // Local/WSL
    pub wsl_distro: String,
    pub shell_program: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAuthMode {
    None,
    InlinePassword,
    InlinePrivateKey,
    VaultCredential,
}

impl SessionFormState {
    pub fn new_blank(folder_id: Option<String>) -> Self {
        let com_ports = proto_legacy::list_serial_ports();
        let default_com = com_ports
            .first()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "COM1".to_string());
        Self {
            editing_id: None,
            name: String::new(),
            protocol: ProtocolKind::Ssh,
            folder_id,
            host: String::new(),
            port: "22".to_string(),
            username: String::new(),
            auth_mode: SessionAuthMode::InlinePassword,
            existing_credential_id: None,
            inline_password: String::new(),
            inline_key_path: String::new(),
            inline_key_passphrase: String::new(),
            jump_host_id: None,
            rdp_engine: "native_embed".to_string(),
            rdp_domain: String::new(),
            rdp_width: "1920".to_string(),
            rdp_height: "1080".to_string(),
            rdp_keyboard_hook_mode: 1,
            syntax_highlight: true,
            sftp_follow_cwd: true,
            remote_monitor: true,
            x11_forwarding: false,
            proxy_type: ProxyType::None,
            proxy_host: String::new(),
            proxy_port: "1080".to_string(),
            proxy_username: String::new(),
            proxy_password: String::new(),
            existing_proxy_credential_id: None,
            serial_port: default_com,
            serial_baud: "115200".to_string(),
            serial_parity: "none".to_string(),
            available_com_ports: com_ports,
            wsl_distro: String::new(),
            shell_program: "powershell.exe".to_string(),
        }
    }

    pub fn from_existing(s: &SessionConfig) -> Self {
        let com_ports = proto_legacy::list_serial_ports();
        let auth_mode = if s.credential_id.is_some() {
            SessionAuthMode::VaultCredential
        } else {
            SessionAuthMode::InlinePassword
        };
        let rdp_engine = if s.options.rdp_use_native_mstsc
            || s.options.rdp_engine == "mstsc_external"
        {
            "mstsc_external".to_string()
        } else if s.options.rdp_engine == "ironrdp" {
            "ironrdp".to_string()
        } else {
            "native_embed".to_string()
        };
        Self {
            editing_id: Some(s.id.clone()),
            name: s.name.clone(),
            protocol: s.protocol,
            folder_id: s.folder_id.clone(),
            host: s.host.clone(),
            port: s.port.to_string(),
            username: s.username.clone().unwrap_or_default(),
            auth_mode,
            existing_credential_id: s.credential_id.clone(),
            inline_password: String::new(),
            inline_key_path: String::new(),
            inline_key_passphrase: String::new(),
            jump_host_id: s.jump_host_id.clone(),
            rdp_engine,
            rdp_domain: s.options.rdp_domain.clone().unwrap_or_default(),
            rdp_width: s.options.rdp_width.max(800).to_string(),
            rdp_height: s.options.rdp_height.max(600).to_string(),
            rdp_keyboard_hook_mode: s.options.rdp_keyboard_hook_mode.clamp(0, 2),
            syntax_highlight: s.options.syntax_highlight,
            sftp_follow_cwd: s.options.sftp_follow_cwd,
            remote_monitor: s.options.remote_monitor,
            x11_forwarding: s.options.x11_forwarding,
            proxy_type: s.options.proxy_type,
            proxy_host: s.options.proxy_host.clone().unwrap_or_default(),
            proxy_port: if s.options.proxy_port == 0 {
                "1080".to_string()
            } else {
                s.options.proxy_port.to_string()
            },
            proxy_username: s.options.proxy_username.clone().unwrap_or_default(),
            proxy_password: String::new(),
            existing_proxy_credential_id: s.options.proxy_credential_id.clone(),
            serial_port: s
                .options
                .serial_port
                .clone()
                .unwrap_or_else(|| "COM1".to_string()),
            serial_baud: s.options.serial_baud.to_string(),
            serial_parity: s.options.serial_parity.clone(),
            available_com_ports: com_ports,
            wsl_distro: s.options.wsl_distro.clone().unwrap_or_default(),
            shell_program: s
                .options
                .shell_program
                .clone()
                .unwrap_or_else(|| "powershell.exe".to_string()),
        }
    }
}

pub struct FolderFormState {
    pub editing_id: Option<String>,
    pub parent_id: Option<String>,
    pub name: String,
}

pub struct RdpPasswordFormState {
    pub runtime_id: Uuid,
    pub session_id: Option<String>,
    pub title: String,
    pub username: String,
    pub domain: String,
    pub password: String,
    pub save_to_vault: bool,
}

#[derive(Debug, Clone)]
pub enum SftpPromptKind {
    Mkdir { current_dir: String },
    Rename { old_path: String, current_dir: String },
    Chmod { path: String, current_dir: String },
}

pub struct SftpInputModalState {
    pub runtime_id: Uuid,
    pub kind: SftpPromptKind,
    pub value: String,
}

pub enum ModalOutcome {
    None,
    Close,
    SaveSession {
        config: SessionConfig,
        new_cred: Option<CredentialInput>,
        new_proxy_cred: Option<CredentialInput>,
        connect_now: bool,
    },
    SaveFolder(SessionFolder),
    ApplyRdpPassword {
        runtime_id: Uuid,
        session_id: Option<String>,
        title: String,
        username: String,
        domain: String,
        password: String,
        save_to_vault: bool,
    },
    ApplySftpPrompt {
        runtime_id: Uuid,
        kind: SftpPromptKind,
        value: String,
    },
    ApplyMasterPassword {
        is_unlock: bool,
        password: String,
    },
    RunExport {
        options: ExportOptions,
    },
    RunImport {
        path: PathBuf,
        policy: ImportConflictPolicy,
        backup_password: Option<String>,
    },
    RunImportSshConfig,
}

pub fn render_active_modal(
    ctx: &egui::Context,
    modal: &mut ActiveModal,
    folders: &[SessionFolder],
    sessions: &[SessionConfig],
    credentials: &[CredentialMeta],
) -> ModalOutcome {
    let mut outcome = ModalOutcome::None;

    // Dim backdrop so modal feels genuinely native & prevents stray background clicks
    let screen = ctx.content_rect();
    egui::Area::new(egui::Id::unique("modal_backdrop"))
        .fixed_pos(screen.min)
        .order(egui::Order::Middle)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter().rect_filled(
                rect,
                egui::CornerRadius::ZERO,
                egui::Color32::from_rgba_unmultiplied(4, 7, 13, 175),
            );
        });

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return ModalOutcome::Close;
    }

    match modal {
        ActiveModal::SessionForm(form) => {
            let title = if form.editing_id.is_some() {
                "编辑远程会话"
            } else {
                "新建远程会话 (New Session)"
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(520.0)
                .max_width(540.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    outcome = render_session_form(ui, form, folders, sessions, credentials);
                });
        }

        ActiveModal::FolderForm(form) => {
            let title = if form.editing_id.is_some() {
                "重命名主机群组"
            } else {
                "新建主机群组 (New Folder)"
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(380.0)
                .max_width(400.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    ui.label(RichText::new("群组名称:").size(12.5).color(TEXT_SECONDARY));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut form.name)
                            .hint_text("例如: 本地 / 生产集群 / 远程桌面")
                            .desired_width(f32::INFINITY),
                    );
                    resp.request_focus();

                    ui.add_space(6.0);
                    ui.label(RichText::new("父级群组:").size(12.5).color(TEXT_SECONDARY));
                    let parent_lbl = form
                        .parent_id
                        .as_deref()
                        .map(|pid| folder_full_path(pid, folders))
                        .filter(|p| !p.is_empty())
                        .map(|p| format!("[群组] {p}"))
                        .unwrap_or_else(|| "(顶层根目录)".to_string());
                    let sorted_folders = sorted_folder_paths(folders);
                    egui::ComboBox::from_id_salt("folder_parent_pick")
                        .selected_text(parent_lbl)
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut form.parent_id, None, "(顶层根目录)");
                            for (fid, full_path) in &sorted_folders {
                                if let Some(eid) = form.editing_id.as_deref() {
                                    if is_folder_descendant(fid, eid, folders) {
                                        continue;
                                    }
                                }
                                ui.selectable_value(
                                    &mut form.parent_id,
                                    Some(fid.clone()),
                                    format!("[群组] {full_path}"),
                                );
                            }
                        });

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.button("✓ 确定").clicked() || enter) && !form.name.trim().is_empty() {
                            outcome = ModalOutcome::SaveFolder(SessionFolder {
                                id: form.editing_id.clone().unwrap_or_default(),
                                parent_id: form.parent_id.clone(),
                                name: form.name.trim().to_string(),
                                icon: None,
                                sort_order: 0,
                            });
                        }
                        if ui.button("取消").clicked() {
                            outcome = ModalOutcome::Close;
                        }
                    });
                });
        }

        ActiveModal::RdpPassword(form) => {
            egui::Window::new(format!("设置 RDP 连接凭据 — {}", form.title))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(400.0)
                .max_width(420.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Grid::new("rdp_pw_grid")
                        .num_columns(2)
                        .spacing([10.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("用户名:");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.username)
                                    .hint_text("例如 Administrator")
                                    .desired_width(250.0),
                            );
                            ui.end_row();

                            ui.label("域 (可选):");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.domain)
                                    .hint_text("可选，如 CORP")
                                    .desired_width(250.0),
                            );
                            ui.end_row();

                            ui.label("密码:");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.password)
                                    .password(true)
                                    .hint_text("输入远程桌面登录密码")
                                    .desired_width(250.0),
                            );
                            ui.end_row();
                        });

                    ui.add_space(6.0);
                    ui.checkbox(&mut form.save_to_vault, "同时加密保存该密码到本地 Vault 保险库");
                    ui.add_space(10.0);

                    ui.horizontal(|ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button("✓ 应用并重连").clicked() || enter {
                            outcome = ModalOutcome::ApplyRdpPassword {
                                runtime_id: form.runtime_id,
                                session_id: form.session_id.clone(),
                                title: form.title.clone(),
                                username: form.username.trim().to_string(),
                                domain: form.domain.trim().to_string(),
                                password: form.password.clone(),
                                save_to_vault: form.save_to_vault,
                            };
                        }
                        if ui.button("取消").clicked() {
                            outcome = ModalOutcome::Close;
                        }
                    });
                });
        }

        ActiveModal::SftpInput(form) => {
            let (title, hint) = match &form.kind {
                SftpPromptKind::Mkdir { .. } => ("新建远程目录", "输入目录名 (如 backups)"),
                SftpPromptKind::Rename { .. } => ("重命名远程文件/目录", "输入新路径或新名称"),
                SftpPromptKind::Chmod { .. } => ("修改 Unix 权限 (chmod)", "八进制权限，如 755 或 644"),
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(360.0)
                .max_width(380.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut form.value)
                            .hint_text(hint)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.button("✓ 确定").clicked() || enter) && !form.value.trim().is_empty() {
                            outcome = ModalOutcome::ApplySftpPrompt {
                                runtime_id: form.runtime_id,
                                kind: form.kind.clone(),
                                value: form.value.trim().to_string(),
                            };
                        }
                        if ui.button("取消").clicked() {
                            outcome = ModalOutcome::Close;
                        }
                    });
                });
        }

        ActiveModal::MasterPassword {
            is_unlock,
            password,
            confirm,
        } => {
            let title = if *is_unlock {
                "解锁凭证保险库"
            } else {
                "设置保险库主密码 (Argon2id + AES-256-GCM)"
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(380.0)
                .max_width(400.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    ui.label("主密码:");
                    ui.add(
                        egui::TextEdit::singleline(password)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if !*is_unlock {
                        ui.add_space(6.0);
                        ui.label("确认主密码:");
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .desired_width(f32::INFINITY),
                        );
                        if !confirm.is_empty() && password != confirm {
                            ui.label(RichText::new("两次输入的密码不一致").color(RED).size(11.5));
                        }
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let valid = if *is_unlock {
                            !password.is_empty()
                        } else {
                            password.len() >= 4 && password == confirm
                        };
                        if ui
                            .add_enabled(valid, egui::Button::new("✓ 确定"))
                            .clicked()
                        {
                            outcome = ModalOutcome::ApplyMasterPassword {
                                is_unlock: *is_unlock,
                                password: password.clone(),
                            };
                        }
                        if ui.button("取消").clicked() {
                            outcome = ModalOutcome::Close;
                        }
                    });
                });
        }

        ActiveModal::ExportModal(form) => {
            egui::Window::new("导出会话与配置 (Export)")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(470.0)
                .max_width(490.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("导出为 FerrumTerm JSON 备份文件，可在其他电脑完整还原群组层级与会话配置。")
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(8.0);

                    // Scope selector (All vs specific folder subtree)
                    ui.horizontal(|ui| {
                        ui.label("导出范围:");
                        let scope_lbl = form
                            .scope_folder_id
                            .as_deref()
                            .map(|fid| folder_full_path(fid, folders))
                            .filter(|p| !p.is_empty())
                            .map(|p| format!("[群组] {p}（含子群组）"))
                            .unwrap_or_else(|| "全部配置（所有群组、会话、隧道、宏）".to_string());
                        let sorted = sorted_folder_paths(folders);
                        egui::ComboBox::from_id_salt("export_scope_combo")
                            .selected_text(scope_lbl)
                            .width(340.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut form.scope_folder_id,
                                    None,
                                    "全部配置（所有群组、会话、隧道、宏）",
                                );
                                for (fid, full_path) in &sorted {
                                    ui.selectable_value(
                                        &mut form.scope_folder_id,
                                        Some(fid.clone()),
                                        format!("[群组] {full_path}"),
                                    );
                                }
                            });
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut form.include_tunnels, "包含 SSH 隧道规则");
                        if form.scope_folder_id.is_none() {
                            ui.checkbox(&mut form.include_macros, "包含终端宏命令");
                        }
                    });

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);

                    ui.checkbox(
                        &mut form.include_credentials,
                        RichText::new("包含密码与凭据（使用备份密码 AES-256-GCM 加密，推荐换机迁移）")
                            .color(TEXT_PRIMARY),
                    );
                    if form.include_credentials {
                        ui.add_space(4.0);
                        egui::Grid::new("export_pw_grid")
                            .num_columns(2)
                            .spacing([10.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("备份密码:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut form.backup_password)
                                        .password(true)
                                        .hint_text("至少 4 位，用于加密导出文件中的密码/私钥口令")
                                        .desired_width(310.0),
                                );
                                ui.end_row();

                                ui.label("确认密码:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut form.backup_password_confirm)
                                        .password(true)
                                        .hint_text("再次输入备份密码")
                                        .desired_width(310.0),
                                );
                                ui.end_row();
                            });
                        if !form.backup_password_confirm.is_empty()
                            && form.backup_password != form.backup_password_confirm
                        {
                            ui.label(RichText::new("两次输入的备份密码不一致").color(RED).size(11.5));
                        } else {
                            ui.label(
                                RichText::new("✓ 密码将以 Argon2id + AES-256-GCM 密文写入 JSON，不会出现任何明文密码")
                                    .color(GREEN)
                                    .size(11.0),
                            );
                        }
                    } else {
                        ui.label(
                            RichText::new("ℹ 不含任何密码或凭据，仅导出主机/群组/端口/代理结构，适合分享给团队")
                                .color(TEXT_DIM)
                                .size(11.0),
                        );
                    }

                    if let Some(err) = &form.error_msg {
                        ui.add_space(4.0);
                        ui.label(RichText::new(err).color(RED).size(11.5));
                    }

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let pw_ok = !form.include_credentials
                            || (form.backup_password.len() >= 4
                                && form.backup_password == form.backup_password_confirm);
                        if ui
                            .add_enabled(pw_ok, egui::Button::new("↑ 选择保存位置并导出..."))
                            .clicked()
                        {
                            form.error_msg = None;
                            outcome = ModalOutcome::RunExport {
                                options: ExportOptions {
                                    scope_folder_id: form.scope_folder_id.clone(),
                                    include_tunnels: form.include_tunnels,
                                    include_macros: form.include_macros,
                                    credentials_password: if form.include_credentials {
                                        Some(form.backup_password.clone())
                                    } else {
                                        None
                                    },
                                },
                            };
                        }
                        if ui.button("取消").clicked() {
                            outcome = ModalOutcome::Close;
                        }
                    });
                });
        }

        ActiveModal::ImportModal(form) => {
            egui::Window::new("导入会话与配置 (Import)")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .default_width(480.0)
                .max_width(500.0)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("支持 FerrumTerm 备份 (.json)、第三方 INI 书签 (.mxtsessions / .ini) 以及 OpenSSH 配置。")
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        if ui.button("📂 选择导入文件 (.json / .mxtsessions / .ini)...").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter(
                                    "FerrumTerm / INI Sessions",
                                    &["json", "mxtsessions", "ini"],
                                )
                                .add_filter("All Files", &["*"])
                                .pick_file()
                            {
                                match inspect_import_file(&path) {
                                    Ok(fmt) => {
                                        form.selected_path = Some(path);
                                        form.detected = Some(fmt);
                                        form.error_msg = None;
                                    }
                                    Err(e) => {
                                        form.selected_path = Some(path);
                                        form.detected = None;
                                        form.error_msg = Some(e.to_string());
                                    }
                                }
                            }
                        }
                        if ui
                            .button("一键导入 ~/.ssh/config")
                            .on_hover_text("自动解析本机 OpenSSH 配置文件中的 SSH 主机")
                            .clicked()
                        {
                            outcome = ModalOutcome::RunImportSshConfig;
                        }
                    });

                    if let Some(path) = &form.selected_path {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!("已选文件: {}", path.display()))
                                .size(11.0)
                                .color(ACCENT),
                        );
                    }

                    let mut has_enc_creds = false;
                    if let Some(fmt) = &form.detected {
                        ui.add_space(4.0);
                        match fmt {
                            ImportFileFormat::FerrumJson {
                                version,
                                folders,
                                sessions,
                                tunnels,
                                macros,
                                has_encrypted_credentials,
                            } => {
                                has_enc_creds = *has_encrypted_credentials;
                                let cred_note = if *has_encrypted_credentials {
                                    " · 含加密凭据"
                                } else {
                                    " · 不含凭据"
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "✓ FerrumTerm v{version} 备份: {folders} 个群组, {sessions} 个会话, {tunnels} 条隧道, {macros} 个宏{cred_note}"
                                    ))
                                    .size(11.5)
                                    .color(GREEN),
                                );
                            }
                            ImportFileFormat::MxtSessionsIni { estimated_sessions } => {
                                ui.label(
                                    RichText::new(format!(
                                        "✓ 检测到 INI 书签文件，预计包含约 {estimated_sessions} 个会话（自动保留多级嵌套群组）"
                                    ))
                                    .size(11.5)
                                    .color(GREEN),
                                );
                            }
                        }
                    }

                    if has_enc_creds {
                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut form.decrypt_credentials,
                            "解密并还原其中的密码/凭据",
                        );
                        if form.decrypt_credentials {
                            ui.horizontal(|ui| {
                                ui.label("备份密码:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut form.backup_password)
                                        .password(true)
                                        .hint_text("输入导出时设置的备份密码")
                                        .desired_width(310.0),
                                );
                            });
                        }
                    }

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(4.0);
                    ui.label(RichText::new("遇到同名同路径会话时的处理方式:").size(12.0).color(TEXT_SECONDARY));
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(
                            &mut form.policy,
                            ImportConflictPolicy::SkipExisting,
                            "跳过重复 (合并推荐)",
                        );
                        ui.selectable_value(
                            &mut form.policy,
                            ImportConflictPolicy::OverwriteExisting,
                            "覆盖更新已有会话",
                        );
                        ui.selectable_value(
                            &mut form.policy,
                            ImportConflictPolicy::KeepBoth,
                            "全部保留为新副本",
                        );
                    });

                    if let Some(err) = &form.error_msg {
                        ui.add_space(6.0);
                        ui.label(RichText::new(err).color(RED).size(11.5));
                    }

                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let ready = form.selected_path.is_some()
                            && form.detected.is_some()
                            && (!has_enc_creds
                                || !form.decrypt_credentials
                                || !form.backup_password.is_empty());
                        if ui
                            .add_enabled(ready, egui::Button::new("↓ 开始导入"))
                            .clicked()
                        {
                            if let Some(path) = form.selected_path.clone() {
                                form.error_msg = None;
                                outcome = ModalOutcome::RunImport {
                                    path,
                                    policy: form.policy,
                                    backup_password: if has_enc_creds && form.decrypt_credentials {
                                        Some(form.backup_password.clone())
                                    } else {
                                        None
                                    },
                                };
                            }
                        }
                        if ui.button("取消").clicked() {
                            outcome = ModalOutcome::Close;
                        }
                    });
                });
        }
    }

    outcome
}

fn render_session_form(
    ui: &mut egui::Ui,
    form: &mut SessionFormState,
    folders: &[SessionFolder],
    sessions: &[SessionConfig],
    credentials: &[CredentialMeta],
) -> ModalOutcome {
    // Protocol selector ribbon
    ui.horizontal_wrapped(|ui| {
        let protos = [
            (ProtocolKind::Ssh, "SSH"),
            (ProtocolKind::Rdp, "RDP"),
            (ProtocolKind::Vnc, "VNC"),
            (ProtocolKind::Telnet, "Telnet"),
            (ProtocolKind::Serial, "串口 COM"),
            (ProtocolKind::Wsl, "WSL2"),
            (ProtocolKind::LocalShell, "本地 Shell"),
        ];
        for (p, label) in protos {
            if ui.selectable_label(form.protocol == p, label).clicked() {
                form.protocol = p;
                let dp = p.default_port();
                form.port = if dp > 0 { dp.to_string() } else { String::new() };
            }
        }
    });
    ui.separator();

    egui::Grid::new("session_form_grid")
        .num_columns(2)
        .spacing([12.0, 8.0])
        .show(ui, |ui| {
            ui.label("会话名称:");
            ui.add(
                egui::TextEdit::singleline(&mut form.name)
                    .hint_text("留空则自动使用主机地址")
                    .desired_width(360.0),
            );
            ui.end_row();

            ui.label("所属群组:");
            let folder_lbl = form
                .folder_id
                .as_deref()
                .map(|fid| folder_full_path(fid, folders))
                .filter(|p| !p.is_empty())
                .map(|p| format!("[群组] {p}"))
                .unwrap_or_else(|| "(根目录 / 未分组)".to_string());
            let sorted_folders = sorted_folder_paths(folders);
            egui::ComboBox::from_id_salt("sess_folder_combo")
                .selected_text(folder_lbl)
                .width(360.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut form.folder_id, None, "(根目录 / 未分组)");
                    for (fid, full_path) in &sorted_folders {
                        ui.selectable_value(
                            &mut form.folder_id,
                            Some(fid.clone()),
                            format!("[群组] {full_path}"),
                        );
                    }
                });
            ui.end_row();

            match form.protocol {
                ProtocolKind::Serial => {
                    ui.label("串口号:");
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt("serial_port_pick")
                            .selected_text(&form.serial_port)
                            .width(160.0)
                            .show_ui(ui, |ui| {
                                for p in &form.available_com_ports {
                                    ui.selectable_value(
                                        &mut form.serial_port,
                                        p.name.clone(),
                                        format!("{} ({})", p.name, p.description),
                                    );
                                }
                            });
                        ui.add(egui::TextEdit::singleline(&mut form.serial_port).desired_width(80.0));
                        ui.label("波特率:");
                        ui.add(egui::TextEdit::singleline(&mut form.serial_baud).desired_width(75.0));
                    });
                    ui.end_row();
                }
                ProtocolKind::Wsl => {
                    ui.label("WSL 发行版:");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.wsl_distro)
                            .hint_text("留空使用默认发行版，如 Ubuntu-NVMe")
                            .desired_width(360.0),
                    );
                    ui.end_row();
                }
                ProtocolKind::LocalShell => {
                    ui.label("Shell 程序:");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.shell_program)
                            .hint_text("powershell.exe / pwsh.exe / cmd.exe")
                            .desired_width(360.0),
                    );
                    ui.end_row();
                }
                _ => {
                    ui.label("主机 / IP:");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.host)
                                .hint_text("例如 192.168.1.100 或 server.example.com")
                                .desired_width(275.0),
                        );
                        ui.label("端口:");
                        ui.add(egui::TextEdit::singleline(&mut form.port).desired_width(52.0));
                    });
                    ui.end_row();

                    if matches!(form.protocol, ProtocolKind::Ssh | ProtocolKind::Rdp | ProtocolKind::Sftp) {
                        ui.label("用户名:");
                        let user_hint = if form.protocol == ProtocolKind::Rdp {
                            "例如 Administrator 或 DOMAIN\\User"
                        } else {
                            "例如 root / ubuntu"
                        };
                        ui.add(
                            egui::TextEdit::singleline(&mut form.username)
                                .hint_text(user_hint)
                                .desired_width(360.0),
                        );
                        ui.end_row();
                    }
                }
            }

            // Auth Section (SSH / RDP / VNC)
            if matches!(
                form.protocol,
                ProtocolKind::Ssh | ProtocolKind::Rdp | ProtocolKind::Vnc | ProtocolKind::Sftp
            ) {
                ui.label("认证方式:");
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut form.auth_mode, SessionAuthMode::InlinePassword, "密码");
                    if matches!(form.protocol, ProtocolKind::Ssh | ProtocolKind::Sftp) {
                        ui.selectable_value(
                            &mut form.auth_mode,
                            SessionAuthMode::InlinePrivateKey,
                            "私钥文件",
                        );
                    }
                    ui.selectable_value(
                        &mut form.auth_mode,
                        SessionAuthMode::VaultCredential,
                        "已有 Vault 凭据",
                    );
                    ui.selectable_value(&mut form.auth_mode, SessionAuthMode::None, "连接时询问");
                });
                ui.end_row();

                match form.auth_mode {
                    SessionAuthMode::InlinePassword => {
                        ui.label("密码:");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.inline_password)
                                .password(true)
                                .hint_text("加密保存到本地 Vault (编辑时留空则保留原密码)")
                                .desired_width(360.0),
                        );
                        ui.end_row();
                    }
                    SessionAuthMode::InlinePrivateKey => {
                        ui.label("私钥路径:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut form.inline_key_path)
                                    .hint_text("例如 C:\\Users\\...\\.ssh\\id_ed25519")
                                    .desired_width(292.0),
                            );
                            if ui.small_button("浏览...").clicked() {
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    form.inline_key_path = p.to_string_lossy().to_string();
                                }
                            }
                        });
                        ui.end_row();

                        ui.label("私钥口令:");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.inline_key_passphrase)
                                .password(true)
                                .hint_text("无口令请留空")
                                .desired_width(360.0),
                        );
                        ui.end_row();
                    }
                    SessionAuthMode::VaultCredential => {
                        ui.label("选择凭据:");
                        let cur_lbl = form
                            .existing_credential_id
                            .as_deref()
                            .and_then(|cid| credentials.iter().find(|c| c.id == cid))
                            .map(|c| format!("{} ({})", c.name, c.username))
                            .unwrap_or_else(|| "(无)".to_string());
                        egui::ComboBox::from_id_salt("sess_cred_pick")
                            .selected_text(cur_lbl)
                            .width(360.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut form.existing_credential_id, None, "(无)");
                                for c in credentials {
                                    ui.selectable_value(
                                        &mut form.existing_credential_id,
                                        Some(c.id.clone()),
                                        format!("{} ({})", c.name, c.username),
                                    );
                                }
                            });
                        ui.end_row();
                    }
                    SessionAuthMode::None => {}
                }
            }

            // Protocol-specific advanced options
            if form.protocol == ProtocolKind::Rdp {
                ui.label("RDP 引擎:");
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut form.rdp_engine,
                        "native_embed".to_string(),
                        "原生 GPU 嵌入 (推荐)",
                    );
                    ui.selectable_value(
                        &mut form.rdp_engine,
                        "ironrdp".to_string(),
                        "纯 Rust IronRDP",
                    );
                    ui.selectable_value(
                        &mut form.rdp_engine,
                        "mstsc_external".to_string(),
                        "外部 mstsc.exe",
                    );
                });
                ui.end_row();

                ui.label("域 (Domain):");
                ui.add(
                    egui::TextEdit::singleline(&mut form.rdp_domain)
                        .hint_text("可选，如 WORKGROUP")
                        .desired_width(360.0),
                );
                ui.end_row();

                ui.label("远程快捷键:");
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut form.rdp_keyboard_hook_mode, 1, "全远程 (推荐)");
                    ui.selectable_value(&mut form.rdp_keyboard_hook_mode, 2, "仅全屏远程");
                    ui.selectable_value(&mut form.rdp_keyboard_hook_mode, 0, "本机兼容");
                });
                ui.end_row();
            } else if matches!(form.protocol, ProtocolKind::Ssh | ProtocolKind::Sftp) {
                ui.label("跳板机:");
                let jump_lbl = form
                    .jump_host_id
                    .as_deref()
                    .and_then(|jid| sessions.iter().find(|s| s.id == jid))
                    .map(|s| format!("{} ({})", s.name, s.host))
                    .unwrap_or_else(|| "(直连，不经过跳板机)".to_string());
                egui::ComboBox::from_id_salt("sess_jump_pick")
                    .selected_text(jump_lbl)
                    .width(360.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut form.jump_host_id, None, "(直连)");
                        for s in sessions.iter().filter(|s| s.protocol == ProtocolKind::Ssh) {
                            if form.editing_id.as_deref() == Some(s.id.as_str()) {
                                continue;
                            }
                            ui.selectable_value(
                                &mut form.jump_host_id,
                                Some(s.id.clone()),
                                format!("{} ({})", s.name, s.host),
                            );
                        }
                    });
                ui.end_row();

                // native Network -> Proxy settings
                ui.label("代理类型:");
                let prev_proxy = form.proxy_type;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut form.proxy_type, ProxyType::None, "无代理");
                    ui.selectable_value(&mut form.proxy_type, ProxyType::Socks5, "SOCKS5");
                    ui.selectable_value(&mut form.proxy_type, ProxyType::Socks4, "SOCKS4");
                    ui.selectable_value(&mut form.proxy_type, ProxyType::Http, "HTTP");
                });
                if form.proxy_type != prev_proxy {
                    match form.proxy_type {
                        ProxyType::Http if form.proxy_port == "1080" || form.proxy_port.is_empty() => {
                            form.proxy_port = "8080".to_string();
                        }
                        ProxyType::Socks5 | ProxyType::Socks4
                            if form.proxy_port == "8080" || form.proxy_port.is_empty() =>
                        {
                            form.proxy_port = "1080".to_string();
                        }
                        _ => {}
                    }
                }
                ui.end_row();

                if form.proxy_type != ProxyType::None {
                    ui.label("代理地址:");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.proxy_host)
                                .hint_text("代理 IP / 域名，如 127.0.0.1")
                                .desired_width(275.0),
                        );
                        ui.label("端口:");
                        ui.add(
                            egui::TextEdit::singleline(&mut form.proxy_port).desired_width(52.0),
                        );
                    });
                    ui.end_row();

                    ui.label("代理认证:");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.proxy_username)
                                .hint_text("用户名 (可选)")
                                .desired_width(140.0),
                        );
                        if form.proxy_type != ProxyType::Socks4 {
                            let pw_hint = if form.existing_proxy_credential_id.is_some() {
                                "密码 (留空保留原密码)"
                            } else {
                                "密码 (可选)"
                            };
                            ui.add(
                                egui::TextEdit::singleline(&mut form.proxy_password)
                                    .password(true)
                                    .hint_text(pw_hint)
                                    .desired_width(214.0),
                            );
                        }
                    });
                    ui.end_row();
                }

                ui.label("SSH 增强:");
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut form.syntax_highlight, "语法高亮");
                    ui.checkbox(&mut form.sftp_follow_cwd, "SFTP 跟随目录");
                    ui.checkbox(&mut form.remote_monitor, "Linux 状态栏");
                    ui.checkbox(&mut form.x11_forwarding, "X11 转发");
                });
                ui.end_row();
            }
        });

    ui.add_space(6.0);
    if form.protocol == ProtocolKind::Rdp {
        ui.label(
            RichText::new("✓ 默认启用原生 GPU 硬件渲染 + 本机 HiDPI 自适应字体 + 远程 Win+D/Alt+Tab 快捷键直通")
                .size(11.0)
                .color(GREEN),
        );
    }

    ui.add_space(10.0);
    ui.separator();

    let mut outcome = ModalOutcome::None;
    ui.horizontal(|ui| {
        let can_save = match form.protocol {
            ProtocolKind::Serial => !form.serial_port.trim().is_empty(),
            ProtocolKind::LocalShell | ProtocolKind::Wsl => true,
            _ => !form.host.trim().is_empty(),
        };

        if ui
            .add_enabled(can_save, egui::Button::new("保存"))
            .clicked()
        {
            outcome = build_save_outcome(form, false);
        }
        if ui
            .add_enabled(can_save, egui::Button::new("▶ 保存并连接"))
            .clicked()
        {
            outcome = build_save_outcome(form, true);
        }
        if ui.button("取消").clicked() {
            outcome = ModalOutcome::Close;
        }
    });

    let _ = (ACCENT, AMBER, TEXT_DIM, TEXT_PRIMARY, TEXT_SECONDARY);
    outcome
}

fn build_save_outcome(form: &SessionFormState, connect_now: bool) -> ModalOutcome {
    let host = match form.protocol {
        ProtocolKind::Serial => form.serial_port.trim().to_string(),
        ProtocolKind::Wsl => {
            if form.wsl_distro.trim().is_empty() {
                "WSL".to_string()
            } else {
                form.wsl_distro.trim().to_string()
            }
        }
        ProtocolKind::LocalShell => form.shell_program.trim().to_string(),
        _ => form.host.trim().to_string(),
    };

    let name = if form.name.trim().is_empty() {
        host.clone()
    } else {
        form.name.trim().to_string()
    };

    let port = form
        .port
        .trim()
        .parse::<u16>()
        .unwrap_or_else(|_| form.protocol.default_port());

    let username = {
        let u = form.username.trim();
        if u.is_empty() { None } else { Some(u.to_string()) }
    };

    let mut opts = SessionOptions::default();
    opts.syntax_highlight = form.syntax_highlight;
    opts.sftp_follow_cwd = form.sftp_follow_cwd;
    opts.remote_monitor = form.remote_monitor;
    opts.x11_forwarding = form.x11_forwarding;
    opts.proxy_type = form.proxy_type;
    opts.proxy_host = {
        let ph = form.proxy_host.trim();
        if ph.is_empty() || form.proxy_type == ProxyType::None {
            None
        } else {
            Some(ph.to_string())
        }
    };
    opts.proxy_port = form.proxy_port.trim().parse().unwrap_or(match form.proxy_type {
        ProxyType::Http => 8080,
        _ => 1080,
    });
    opts.proxy_username = {
        let pu = form.proxy_username.trim();
        if pu.is_empty() || form.proxy_type == ProxyType::None {
            None
        } else {
            Some(pu.to_string())
        }
    };
    opts.proxy_credential_id = if form.proxy_type == ProxyType::None {
        None
    } else {
        form.existing_proxy_credential_id.clone()
    };

    let new_proxy_cred = if form.proxy_type != ProxyType::None && !form.proxy_password.is_empty() {
        Some(CredentialInput {
            id: opts.proxy_credential_id.take(),
            name: format!("Proxy: {} ({})", name, opts.proxy_host.as_deref().unwrap_or("")),
            auth_type: AuthKind::Password,
            username: form.proxy_username.trim().to_string(),
            secret: Some(form.proxy_password.clone()),
            key_path: None,
        })
    } else {
        None
    };
    opts.rdp_engine = form.rdp_engine.clone();
    opts.rdp_use_native_mstsc = form.rdp_engine == "mstsc_external";
    opts.rdp_domain = if form.rdp_domain.trim().is_empty() {
        None
    } else {
        Some(form.rdp_domain.trim().to_string())
    };
    opts.rdp_width = form.rdp_width.trim().parse().unwrap_or(1920);
    opts.rdp_height = form.rdp_height.trim().parse().unwrap_or(1080);
    opts.rdp_keyboard_hook_mode = form.rdp_keyboard_hook_mode.clamp(0, 2);
    opts.serial_port = Some(form.serial_port.trim().to_string());
    opts.serial_baud = form.serial_baud.trim().parse().unwrap_or(115200);
    opts.serial_parity = form.serial_parity.clone();
    opts.wsl_distro = if form.wsl_distro.trim().is_empty() {
        None
    } else {
        Some(form.wsl_distro.trim().to_string())
    };
    opts.shell_program = Some(form.shell_program.trim().to_string());

    let mut cred_id = match form.auth_mode {
        SessionAuthMode::VaultCredential => form.existing_credential_id.clone(),
        SessionAuthMode::InlinePassword => form.existing_credential_id.clone(),
        SessionAuthMode::InlinePrivateKey => form.existing_credential_id.clone(),
        SessionAuthMode::None => None,
    };

    let new_cred = match form.auth_mode {
        SessionAuthMode::InlinePassword if !form.inline_password.is_empty() => {
            // Never default RDP credentials to "root"!
            let cred_user = username.clone().unwrap_or_else(|| {
                if form.protocol == ProtocolKind::Rdp {
                    String::new()
                } else {
                    "root".to_string()
                }
            });
            Some(CredentialInput {
                id: cred_id.take(),
                name: format!("{} ({})", name, host),
                auth_type: AuthKind::Password,
                username: cred_user,
                secret: Some(form.inline_password.clone()),
                key_path: None,
            })
        }
        SessionAuthMode::InlinePrivateKey if !form.inline_key_path.trim().is_empty() => {
            Some(CredentialInput {
                id: cred_id.take(),
                name: format!("Key: {} ({})", name, host),
                auth_type: AuthKind::PrivateKey,
                username: username.clone().unwrap_or_else(|| "root".to_string()),
                secret: if form.inline_key_passphrase.is_empty() {
                    None
                } else {
                    Some(form.inline_key_passphrase.clone())
                },
                key_path: Some(form.inline_key_path.trim().to_string()),
            })
        }
        _ => None,
    };

    let config = SessionConfig {
        id: form.editing_id.clone().unwrap_or_default(),
        folder_id: form.folder_id.clone(),
        name,
        protocol: form.protocol,
        host,
        port,
        username,
        credential_id: cred_id,
        jump_host_id: form.jump_host_id.clone(),
        startup_macro_id: None,
        options: opts,
        last_connected_at: None,
    };

    ModalOutcome::SaveSession {
        config,
        new_cred,
        new_proxy_cred,
        connect_now,
    }
}
