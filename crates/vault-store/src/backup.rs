use crate::VaultStore;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use argon2::Argon2;
use base64::Engine;
use chrono::Utc;
use core_types::{
    folder_full_path, is_folder_descendant, sorted_folder_paths, AuthKind, CredentialInput,
    MacroDef, ProtocolKind, SessionConfig, SessionFolder, SessionOptions, TunnelRule,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportConflictPolicy {
    SkipExisting,
    OverwriteExisting,
    KeepBoth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedCredential {
    pub id: String,
    pub name: String,
    pub auth_type: AuthKind,
    pub username: String,
    pub secret: Option<String>,
    pub key_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCredentialsBlob {
    pub kdf: String,
    pub cipher: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FerrumExportBundle {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub exported_at: i64,
    #[serde(default)]
    pub folders: Vec<SessionFolder>,
    #[serde(default)]
    pub sessions: Vec<SessionConfig>,
    #[serde(default)]
    pub tunnels: Vec<TunnelRule>,
    #[serde(default)]
    pub macros: Vec<MacroDef>,
    #[serde(default)]
    pub encrypted_credentials: Option<EncryptedCredentialsBlob>,
}

#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// `None` exports everything; `Some(folder_id)` exports only that folder subtree and its sessions.
    pub scope_folder_id: Option<String>,
    pub include_tunnels: bool,
    pub include_macros: bool,
    /// `Some(password)` encrypts referenced credentials with Argon2id + AES-256-GCM;
    /// `None` strips credential links and writes a safe secret-free JSON file.
    pub credentials_password: Option<String>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            scope_folder_id: None,
            include_tunnels: true,
            include_macros: true,
            credentials_password: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExportSummary {
    pub folders: usize,
    pub sessions: usize,
    pub credentials: usize,
    pub tunnels: usize,
    pub macros: usize,
}

#[derive(Debug, Clone)]
pub enum ImportFileFormat {
    FerrumJson {
        version: u32,
        folders: usize,
        sessions: usize,
        tunnels: usize,
        macros: usize,
        has_encrypted_credentials: bool,
    },
    MxtSessionsIni {
        estimated_sessions: usize,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ImportSummary {
    pub folders_created: usize,
    pub folders_reused: usize,
    pub sessions_imported: usize,
    pub sessions_updated: usize,
    pub sessions_skipped: usize,
    pub credentials_imported: usize,
    pub tunnels_imported: usize,
    pub macros_imported: usize,
}

fn read_text_strip_bom(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("无法读取文件 {}", path.display()))?;
    let s = String::from_utf8_lossy(&bytes);
    Ok(s.trim_start_matches('\u{feff}').to_string())
}

fn encrypt_credentials_blob(
    creds: &[ExportedCredential],
    password: &str,
) -> Result<EncryptedCredentialsBlob> {
    let plaintext = Zeroizing::new(serde_json::to_vec(creds)?);
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce_bytes);

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut *key)
        .map_err(|e| anyhow!("Argon2id 密钥派生失败: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(&*key)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| anyhow!("AES-256-GCM 加密凭据失败"))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(EncryptedCredentialsBlob {
        kdf: "argon2id".to_string(),
        cipher: "aes-256-gcm".to_string(),
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(ciphertext),
    })
}

fn decrypt_credentials_blob(
    blob: &EncryptedCredentialsBlob,
    password: &str,
) -> Result<Vec<ExportedCredential>> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64
        .decode(&blob.salt_b64)
        .context("备份文件中的 salt 损坏")?;
    let nonce_bytes = b64
        .decode(&blob.nonce_b64)
        .context("备份文件中的 nonce 损坏")?;
    let ciphertext = b64
        .decode(&blob.ciphertext_b64)
        .context("备份文件中的密文损坏")?;
    if nonce_bytes.len() != 12 {
        return Err(anyhow!("无效的 AES-GCM nonce 长度"));
    }

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), &salt, &mut *key)
        .map_err(|e| anyhow!("Argon2id 密钥派生失败: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(&*key)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
            .map_err(|_| anyhow!("备份密码错误，无法解密凭据"))?,
    );

    let creds: Vec<ExportedCredential> =
        serde_json::from_slice(&plaintext).context("凭据内容解析失败")?;
    Ok(creds)
}

pub fn inspect_import_file(path: &Path) -> Result<ImportFileFormat> {
    let raw = read_text_strip_bom(path)?;
    if let Ok(bundle) = serde_json::from_str::<FerrumExportBundle>(&raw) {
        if bundle.format == "ferrumterm-sessions"
            || !bundle.folders.is_empty()
            || !bundle.sessions.is_empty()
            || !bundle.tunnels.is_empty()
            || !bundle.macros.is_empty()
        {
            return Ok(ImportFileFormat::FerrumJson {
                version: bundle.version.max(1),
                folders: bundle.folders.len(),
                sessions: bundle.sessions.len(),
                tunnels: bundle.tunnels.len(),
                macros: bundle.macros.len(),
                has_encrypted_credentials: bundle.encrypted_credentials.is_some(),
            });
        }
    }

    if raw.to_ascii_lowercase().contains("[bookmarks") {
        let mut count = 0usize;
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if !key.eq_ignore_ascii_case("SubRep")
                    && !key.eq_ignore_ascii_case("ImgNum")
                    && val.starts_with('#')
                {
                    count += 1;
                }
            }
        }
        return Ok(ImportFileFormat::MxtSessionsIni {
            estimated_sessions: count,
        });
    }

    Err(anyhow!(
        "无法识别的备份格式，请选择 FerrumTerm (.json) 或 INI 书签 (.mxtsessions / .ini) 文件"
    ))
}

impl VaultStore {
    pub fn export_bundle_to_file(
        &self,
        path: &Path,
        opts: &ExportOptions,
    ) -> Result<ExportSummary> {
        let all_folders = self.list_folders()?;
        let all_sessions = self.list_sessions()?;

        let (folders, mut sessions): (Vec<SessionFolder>, Vec<SessionConfig>) =
            if let Some(root_fid) = opts.scope_folder_id.as_deref() {
                let mut scoped_folders: Vec<SessionFolder> = all_folders
                    .iter()
                    .filter(|f| is_folder_descendant(&f.id, root_fid, &all_folders))
                    .cloned()
                    .collect();
                for f in &mut scoped_folders {
                    if f.id == root_fid {
                        f.parent_id = None;
                    }
                }
                let kept_ids: HashSet<&str> =
                    scoped_folders.iter().map(|f| f.id.as_str()).collect();
                let scoped_sessions: Vec<SessionConfig> = all_sessions
                    .into_iter()
                    .filter(|s| {
                        s.folder_id
                            .as_deref()
                            .is_some_and(|fid| kept_ids.contains(fid))
                    })
                    .collect();
                (scoped_folders, scoped_sessions)
            } else {
                (all_folders, all_sessions)
            };

        let exported_session_ids: HashSet<String> =
            sessions.iter().map(|s| s.id.clone()).collect();

        // Credentials
        let mut exported_cred_count = 0usize;
        let encrypted_credentials = if let Some(pass) = opts
            .credentials_password
            .as_deref()
            .filter(|p| !p.is_empty())
        {
            if !self.status()?.unlocked {
                return Err(anyhow!("Vault 当前已锁定，请先解锁主密码后再导出加密凭据"));
            }
            let metas = self.list_credentials()?;
            let meta_map: HashMap<String, String> =
                metas.into_iter().map(|m| (m.id, m.name)).collect();

            let mut wanted_cred_ids: Vec<String> = Vec::new();
            let mut seen_cred_ids: HashSet<String> = HashSet::new();
            for s in &sessions {
                if let Some(cid) = &s.credential_id {
                    if seen_cred_ids.insert(cid.clone()) {
                        wanted_cred_ids.push(cid.clone());
                    }
                }
                if let Some(pcid) = &s.options.proxy_credential_id {
                    if seen_cred_ids.insert(pcid.clone()) {
                        wanted_cred_ids.push(pcid.clone());
                    }
                }
            }
            if opts.scope_folder_id.is_none() {
                for cid in meta_map.keys() {
                    if seen_cred_ids.insert(cid.clone()) {
                        wanted_cred_ids.push(cid.clone());
                    }
                }
            }

            let mut exported_creds = Vec::new();
            for cid in wanted_cred_ids {
                if let Some(resolved) = self.resolve_credential(&cid)? {
                    let name = meta_map
                        .get(&cid)
                        .cloned()
                        .unwrap_or_else(|| format!("Imported ({})", resolved.username));
                    exported_creds.push(ExportedCredential {
                        id: cid,
                        name,
                        auth_type: resolved.auth_type,
                        username: resolved.username.clone(),
                        secret: resolved.secret.clone(),
                        key_path: resolved.key_path.clone(),
                    });
                }
            }
            exported_cred_count = exported_creds.len();
            if exported_creds.is_empty() {
                None
            } else {
                Some(encrypt_credentials_blob(&exported_creds, pass)?)
            }
        } else {
            // Strip credential references when exporting without credentials
            for s in &mut sessions {
                s.credential_id = None;
                s.options.proxy_credential_id = None;
            }
            None
        };

        let tunnels = if opts.include_tunnels {
            let all_tunnels = self.list_tunnels()?;
            if opts.scope_folder_id.is_some() {
                all_tunnels
                    .into_iter()
                    .filter(|t| exported_session_ids.contains(&t.session_id))
                    .collect()
            } else {
                all_tunnels
            }
        } else {
            Vec::new()
        };

        let macros = if opts.include_macros && opts.scope_folder_id.is_none() {
            self.list_macros()?
        } else {
            Vec::new()
        };

        let summary = ExportSummary {
            folders: folders.len(),
            sessions: sessions.len(),
            credentials: exported_cred_count,
            tunnels: tunnels.len(),
            macros: macros.len(),
        };

        let bundle = FerrumExportBundle {
            format: "ferrumterm-sessions".to_string(),
            version: 2,
            exported_at: Utc::now().timestamp(),
            folders,
            sessions,
            tunnels,
            macros,
            encrypted_credentials,
        };

        let json = serde_json::to_string_pretty(&bundle)?;
        std::fs::write(path, json)
            .with_context(|| format!("写入导出文件失败 {}", path.display()))?;
        Ok(summary)
    }

    pub fn import_from_file(
        &self,
        path: &Path,
        policy: ImportConflictPolicy,
        backup_password: Option<&str>,
    ) -> Result<ImportSummary> {
        let raw = read_text_strip_bom(path)?;

        if let Ok(bundle) = serde_json::from_str::<FerrumExportBundle>(&raw) {
            if bundle.format == "ferrumterm-sessions"
                || !bundle.folders.is_empty()
                || !bundle.sessions.is_empty()
                || !bundle.tunnels.is_empty()
                || !bundle.macros.is_empty()
            {
                return self.import_ferrum_bundle(bundle, policy, backup_password);
            }
        }

        if raw.to_ascii_lowercase().contains("[bookmarks") {
            return self.import_mxtsessions_ini(&raw, policy);
        }

        Err(anyhow!(
            "不支持的文件格式，请选择 FerrumTerm (.json) 或 INI 书签 (.mxtsessions / .ini) 文件"
        ))
    }

    fn import_ferrum_bundle(
        &self,
        bundle: FerrumExportBundle,
        policy: ImportConflictPolicy,
        backup_password: Option<&str>,
    ) -> Result<ImportSummary> {
        let mut summary = ImportSummary::default();

        // 1. Decrypt & import credentials first (if present and password supplied)
        let mut cred_id_map: HashMap<String, String> = HashMap::new();
        if let Some(blob) = &bundle.encrypted_credentials {
            if let Some(pw) = backup_password.filter(|s| !s.is_empty()) {
                if !self.status()?.unlocked {
                    return Err(anyhow!("Vault 当前已锁定，请先解锁主密码后再导入加密凭据"));
                }
                let creds = decrypt_credentials_blob(blob, pw)?;
                for c in creds {
                    let saved = self.save_credential(CredentialInput {
                        id: None,
                        name: c.name,
                        auth_type: c.auth_type,
                        username: c.username,
                        secret: c.secret,
                        key_path: c.key_path,
                    })?;
                    cred_id_map.insert(c.id, saved.id);
                    summary.credentials_imported += 1;
                }
            }
        }

        // 2. Import folders strictly by FULL hierarchical path (parents before children)
        //    so same-name nested folders like "公司 / 本地" and "私人 / 本地" NEVER collide!
        let existing_folders = self.list_folders()?;
        let mut existing_path_to_id: HashMap<String, String> = existing_folders
            .iter()
            .map(|f| (folder_full_path(&f.id, &existing_folders), f.id.clone()))
            .collect();
        let mut folder_id_map: HashMap<String, String> = HashMap::new();

        let ordered_bundle_folders = sorted_folder_paths(&bundle.folders);
        for (old_id, full_path) in ordered_bundle_folders {
            if let Some(existing_id) = existing_path_to_id.get(&full_path).cloned() {
                folder_id_map.insert(old_id, existing_id);
                summary.folders_reused += 1;
            } else if let Some(orig) = bundle.folders.iter().find(|f| f.id == old_id) {
                let mapped_parent = orig
                    .parent_id
                    .as_deref()
                    .and_then(|pid| folder_id_map.get(pid).cloned());
                let saved = self.save_folder(SessionFolder {
                    id: String::new(),
                    parent_id: mapped_parent,
                    name: orig.name.clone(),
                    icon: orig.icon.clone(),
                    sort_order: orig.sort_order,
                })?;
                existing_path_to_id.insert(full_path, saved.id.clone());
                folder_id_map.insert(old_id, saved.id);
                summary.folders_created += 1;
            }
        }

        // Refresh full folder list to compute canonical paths for session deduplication
        let all_folders_now = self.list_folders()?;
        let existing_sessions = self.list_sessions()?;
        let mut existing_session_key_map: HashMap<(String, String, String, String, u16), String> =
            HashMap::new();
        for es in &existing_sessions {
            let fpath = es
                .folder_id
                .as_deref()
                .map(|fid| folder_full_path(fid, &all_folders_now))
                .unwrap_or_default();
            let key = (
                fpath,
                es.name.clone(),
                format!("{:?}", es.protocol),
                es.host.clone(),
                es.port,
            );
            existing_session_key_map.insert(key, es.id.clone());
        }

        // 3. Import sessions (Pass 1: create/update/skip, record ID mapping)
        let mut session_id_map: HashMap<String, String> = HashMap::new();
        let mut pending_jump_links: Vec<(String, String)> = Vec::new();

        for orig in bundle.sessions {
            let old_sid = orig.id.clone();
            let old_jump = orig.jump_host_id.clone();
            let mapped_folder_id = orig
                .folder_id
                .as_deref()
                .and_then(|fid| folder_id_map.get(fid).cloned());
            let target_fpath = mapped_folder_id
                .as_deref()
                .map(|fid| folder_full_path(fid, &all_folders_now))
                .unwrap_or_default();
            let dedup_key = (
                target_fpath,
                orig.name.clone(),
                format!("{:?}", orig.protocol),
                orig.host.clone(),
                orig.port,
            );

            let mut ns = orig;
            ns.folder_id = mapped_folder_id;
            ns.jump_host_id = None;
            ns.credential_id = ns
                .credential_id
                .and_then(|cid| cred_id_map.get(&cid).cloned());
            ns.options.proxy_credential_id = ns
                .options
                .proxy_credential_id
                .and_then(|cid| cred_id_map.get(&cid).cloned());

            if let Some(existing_id) = existing_session_key_map.get(&dedup_key).cloned() {
                match policy {
                    ImportConflictPolicy::SkipExisting => {
                        session_id_map.insert(old_sid, existing_id);
                        summary.sessions_skipped += 1;
                        continue;
                    }
                    ImportConflictPolicy::OverwriteExisting => {
                        ns.id = existing_id.clone();
                        // Preserve existing credential link if the import didn't supply a new one
                        if ns.credential_id.is_none() {
                            if let Some(prev) = self.get_session(&existing_id)? {
                                ns.credential_id = prev.credential_id;
                            }
                        }
                        if ns.options.proxy_credential_id.is_none() {
                            if let Some(prev) = self.get_session(&existing_id)? {
                                ns.options.proxy_credential_id = prev.options.proxy_credential_id;
                            }
                        }
                        let saved = self.save_session(ns)?;
                        session_id_map.insert(old_sid, saved.id.clone());
                        if let Some(old_jh) = old_jump {
                            pending_jump_links.push((saved.id, old_jh));
                        }
                        summary.sessions_updated += 1;
                        continue;
                    }
                    ImportConflictPolicy::KeepBoth => {
                        ns.id = String::new();
                    }
                }
            } else {
                ns.id = String::new();
            }

            let saved = self.save_session(ns)?;
            existing_session_key_map.insert(dedup_key, saved.id.clone());
            session_id_map.insert(old_sid, saved.id.clone());
            if let Some(old_jh) = old_jump {
                pending_jump_links.push((saved.id, old_jh));
            }
            summary.sessions_imported += 1;
        }

        // Pass 2: Remap jump_host_id references cleanly
        for (new_sid, old_jh) in pending_jump_links {
            if let Some(new_jh) = session_id_map.get(&old_jh) {
                if let Some(mut sess) = self.get_session(&new_sid)? {
                    sess.jump_host_id = Some(new_jh.clone());
                    let _ = self.save_session(sess);
                }
            }
        }

        // 4. Import tunnels (remap session_id)
        if !bundle.tunnels.is_empty() {
            let existing_tunnels = self.list_tunnels()?;
            for mut t in bundle.tunnels {
                let Some(new_sid) = session_id_map.get(&t.session_id).cloned() else {
                    continue;
                };
                t.session_id = new_sid;
                let dup = existing_tunnels.iter().find(|et| {
                    et.name == t.name
                        && et.session_id == t.session_id
                        && et.mode == t.mode
                        && et.bind_port == t.bind_port
                        && et.target_host == t.target_host
                        && et.target_port == t.target_port
                });
                if let Some(ex) = dup {
                    match policy {
                        ImportConflictPolicy::SkipExisting => continue,
                        ImportConflictPolicy::OverwriteExisting => t.id = ex.id.clone(),
                        ImportConflictPolicy::KeepBoth => t.id = String::new(),
                    }
                } else {
                    t.id = String::new();
                }
                self.save_tunnel(t)?;
                summary.tunnels_imported += 1;
            }
        }

        // 5. Import macros
        if !bundle.macros.is_empty() {
            let existing_macros = self.list_macros()?;
            for mut m in bundle.macros {
                let dup = existing_macros.iter().find(|em| em.name == m.name);
                if let Some(ex) = dup {
                    match policy {
                        ImportConflictPolicy::SkipExisting => continue,
                        ImportConflictPolicy::OverwriteExisting => m.id = ex.id.clone(),
                        ImportConflictPolicy::KeepBoth => m.id = String::new(),
                    }
                } else {
                    m.id = String::new();
                }
                self.save_macro(m)?;
                summary.macros_imported += 1;
            }
        }

        Ok(summary)
    }

    fn import_mxtsessions_ini(
        &self,
        raw: &str,
        policy: ImportConflictPolicy,
    ) -> Result<ImportSummary> {
        let mut summary = ImportSummary::default();
        let mut current_folder_id: Option<String> = None;

        // Key strictly by FULL hierarchical path ("公司 / 本地") so nested same-name folders stay distinct!
        let existing_folders = self.list_folders()?;
        let mut path_to_id: HashMap<String, String> = existing_folders
            .iter()
            .map(|f| (folder_full_path(&f.id, &existing_folders), f.id.clone()))
            .collect();

        let existing_sessions = self.list_sessions()?;
        let mut session_key_map: HashMap<(String, String, String, String, u16), String> =
            HashMap::new();
        for es in &existing_sessions {
            let fpath = es
                .folder_id
                .as_deref()
                .map(|fid| folder_full_path(fid, &existing_folders))
                .unwrap_or_default();
            session_key_map.insert(
                (
                    fpath,
                    es.name.clone(),
                    format!("{:?}", es.protocol),
                    es.host.clone(),
                    es.port,
                ),
                es.id.clone(),
            );
        }
        let mut current_folder_path = String::new();

        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                current_folder_id = None;
                current_folder_path.clear();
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
                    let mut accum_path = String::new();
                    for seg in val.split(['\\', '/']).filter(|s| !s.is_empty()) {
                        if !accum_path.is_empty() {
                            accum_path.push_str(" / ");
                        }
                        accum_path.push_str(seg);
                        if let Some(existing_id) = path_to_id.get(&accum_path).cloned() {
                            parent_id = Some(existing_id);
                            summary.folders_reused += 1;
                        } else {
                            let saved = self.save_folder(SessionFolder {
                                id: String::new(),
                                parent_id: parent_id.clone(),
                                name: seg.to_string(),
                                icon: None,
                                sort_order: 0,
                            })?;
                            path_to_id.insert(accum_path.clone(), saved.id.clone());
                            parent_id = Some(saved.id);
                            summary.folders_created += 1;
                        }
                    }
                    current_folder_id = parent_id;
                    current_folder_path = accum_path;
                }
                continue;
            }
            if key.eq_ignore_ascii_case("ImgNum") {
                continue;
            }

            // INI session format: Name=#Icon#ProtoNum%Host%Port%User%...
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
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                            .map(|u| u.to_string());

                        let dedup_key = (
                            current_folder_path.clone(),
                            key.to_string(),
                            format!("{protocol:?}"),
                            host.to_string(),
                            port,
                        );
                        let mut sess = SessionConfig {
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
                            options: SessionOptions::default(),
                            last_connected_at: None,
                        };

                        if let Some(existing_id) = session_key_map.get(&dedup_key).cloned() {
                            match policy {
                                ImportConflictPolicy::SkipExisting => {
                                    summary.sessions_skipped += 1;
                                    continue;
                                }
                                ImportConflictPolicy::OverwriteExisting => {
                                    sess.id = existing_id;
                                    self.save_session(sess)?;
                                    summary.sessions_updated += 1;
                                    continue;
                                }
                                ImportConflictPolicy::KeepBoth => {}
                            }
                        }

                        let saved = self.save_session(sess)?;
                        session_key_map.insert(dedup_key, saved.id);
                        summary.sessions_imported += 1;
                    }
                }
            }
        }

        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{MacroStep, TunnelMode};
    use uuid::Uuid;

    #[test]
    fn export_and_import_preserves_same_name_nested_folders_encrypted_creds_and_jumps() {
        let tmp_src = std::env::temp_dir().join(format!("ferrumterm-bk-src-{}", Uuid::new_v4()));
        let tmp_dst = std::env::temp_dir().join(format!("ferrumterm-bk-dst-{}", Uuid::new_v4()));
        let backup_file =
            std::env::temp_dir().join(format!("ferrumterm-backup-{}.json", Uuid::new_v4()));

        let src = VaultStore::open_at(tmp_src.clone(), true).unwrap();
        let corp = src
            .save_folder(SessionFolder {
                id: String::new(),
                parent_id: None,
                name: "公司".into(),
                icon: None,
                sort_order: 0,
            })
            .unwrap();
        let priv_f = src
            .save_folder(SessionFolder {
                id: String::new(),
                parent_id: None,
                name: "私人".into(),
                icon: None,
                sort_order: 1,
            })
            .unwrap();
        let corp_wg = src
            .save_folder(SessionFolder {
                id: String::new(),
                parent_id: Some(corp.id.clone()),
                name: "wireguard".into(),
                icon: None,
                sort_order: 0,
            })
            .unwrap();
        let priv_wg = src
            .save_folder(SessionFolder {
                id: String::new(),
                parent_id: Some(priv_f.id.clone()),
                name: "wireguard".into(),
                icon: None,
                sort_order: 0,
            })
            .unwrap();

        let cred = src
            .save_credential(CredentialInput {
                id: None,
                name: "DevRDP".into(),
                auth_type: AuthKind::Password,
                username: "admin".into(),
                secret: Some("S3cret!Pass".into()),
                key_path: None,
            })
            .unwrap();

        let jump = src
            .save_session(SessionConfig {
                id: String::new(),
                folder_id: Some(corp_wg.id.clone()),
                name: "Bastion".into(),
                protocol: ProtocolKind::Ssh,
                host: "10.0.1.1".into(),
                port: 22,
                username: Some("ops".into()),
                credential_id: None,
                jump_host_id: None,
                startup_macro_id: None,
                options: SessionOptions::default(),
                last_connected_at: None,
            })
            .unwrap();
        let rdp = src
            .save_session(SessionConfig {
                id: String::new(),
                folder_id: Some(priv_wg.id.clone()),
                name: "HomePC".into(),
                protocol: ProtocolKind::Rdp,
                host: "10.8.0.2".into(),
                port: 3389,
                username: Some("admin".into()),
                credential_id: Some(cred.id.clone()),
                jump_host_id: Some(jump.id.clone()),
                startup_macro_id: None,
                options: SessionOptions::default(),
                last_connected_at: None,
            })
            .unwrap();
        src.save_tunnel(TunnelRule {
            id: String::new(),
            name: "PgFwd".into(),
            session_id: jump.id.clone(),
            mode: TunnelMode::Local,
            bind_host: "127.0.0.1".into(),
            bind_port: 15432,
            target_host: "10.0.1.50".into(),
            target_port: 5432,
            auto_start: false,
        })
        .unwrap();
        src.save_macro(MacroDef {
            id: String::new(),
            name: "CheckDisk".into(),
            description: Some("df".into()),
            steps: vec![MacroStep::SendText {
                text: "df -h\n".into(),
            }],
            updated_at: 0,
        })
        .unwrap();

        let exp = src
            .export_bundle_to_file(
                &backup_file,
                &ExportOptions {
                    scope_folder_id: None,
                    include_tunnels: true,
                    include_macros: true,
                    credentials_password: Some("BackupPass#2026".into()),
                },
            )
            .unwrap();
        assert_eq!(exp.folders, 4);
        assert_eq!(exp.sessions, 2);
        assert_eq!(exp.credentials, 1);
        assert_eq!(exp.tunnels, 1);
        assert_eq!(exp.macros, 1);

        // Ensure plaintext password NEVER appears in the backup JSON file
        let raw_json = std::fs::read_to_string(&backup_file).unwrap();
        assert!(!raw_json.contains("S3cret!Pass"));

        // Inspect format
        match inspect_import_file(&backup_file).unwrap() {
            ImportFileFormat::FerrumJson {
                version,
                folders,
                sessions,
                has_encrypted_credentials,
                ..
            } => {
                assert_eq!(version, 2);
                assert_eq!(folders, 4);
                assert_eq!(sessions, 2);
                assert!(has_encrypted_credentials);
            }
            _ => panic!("expected FerrumJson"),
        }

        // Import into brand-new vault: wrong password fails cleanly
        let dst = VaultStore::open_at(tmp_dst.clone(), true).unwrap();
        assert!(dst
            .import_from_file(
                &backup_file,
                ImportConflictPolicy::SkipExisting,
                Some("WrongPass")
            )
            .is_err());

        // Correct password restores everything cleanly!
        let imp = dst
            .import_from_file(
                &backup_file,
                ImportConflictPolicy::SkipExisting,
                Some("BackupPass#2026"),
            )
            .unwrap();
        assert_eq!(imp.folders_created, 4);
        assert_eq!(imp.sessions_imported, 2);
        assert_eq!(imp.credentials_imported, 1);
        assert_eq!(imp.tunnels_imported, 1);
        assert_eq!(imp.macros_imported, 1);

        let dst_folders = dst.list_folders().unwrap();
        let dst_sessions = dst.list_sessions().unwrap();
        let dst_bastion = dst_sessions.iter().find(|s| s.name == "Bastion").unwrap();
        let dst_home = dst_sessions.iter().find(|s| s.name == "HomePC").unwrap();
        assert_eq!(
            folder_full_path(dst_bastion.folder_id.as_deref().unwrap(), &dst_folders),
            "公司 / wireguard"
        );
        assert_eq!(
            folder_full_path(dst_home.folder_id.as_deref().unwrap(), &dst_folders),
            "私人 / wireguard"
        );
        assert_eq!(
            dst_home.jump_host_id.as_deref(),
            Some(dst_bastion.id.as_str())
        );
        let dst_cred = dst
            .resolve_credential(dst_home.credential_id.as_deref().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(dst_cred.secret.as_deref(), Some("S3cret!Pass"));
        assert_eq!(dst.list_tunnels().unwrap()[0].session_id, dst_bastion.id);

        // Re-importing with SkipExisting creates 0 duplicates!
        let imp2 = dst
            .import_from_file(&backup_file, ImportConflictPolicy::SkipExisting, None)
            .unwrap();
        assert_eq!(imp2.folders_created, 0);
        assert_eq!(imp2.folders_reused, 4);
        assert_eq!(imp2.sessions_imported, 0);
        assert_eq!(imp2.sessions_skipped, 2);
        let _ = rdp;

        drop(src);
        drop(dst);
        let _ = std::fs::remove_dir_all(&tmp_src);
        let _ = std::fs::remove_dir_all(&tmp_dst);
        let _ = std::fs::remove_file(&backup_file);
    }

    #[test]
    fn mxtsessions_ini_import_keeps_same_name_nested_folders_separate() {
        let tmp = std::env::temp_dir().join(format!("ferrumterm-ini-test-{}", Uuid::new_v4()));
        let ini_file = std::env::temp_dir().join(format!("ferrumterm-test-{}.mxtsessions", Uuid::new_v4()));
        let ini = "\
[Bookmarks]
SubRep=公司\\本地
ImgNum=42
CorpBox=#109#0%192.168.1.10%22%root%

[Bookmarks_1]
SubRep=私人\\本地
ImgNum=42
HomeBox=#109#4%192.168.2.20%3389%admin%
";
        std::fs::write(&ini_file, ini).unwrap();

        let store = VaultStore::open_at(tmp.clone(), true).unwrap();
        let imp = store
            .import_from_file(&ini_file, ImportConflictPolicy::SkipExisting, None)
            .unwrap();
        assert_eq!(imp.folders_created, 4);
        assert_eq!(imp.sessions_imported, 2);

        let folders = store.list_folders().unwrap();
        let sessions = store.list_sessions().unwrap();
        let c = sessions.iter().find(|s| s.name == "CorpBox").unwrap();
        let h = sessions.iter().find(|s| s.name == "HomeBox").unwrap();
        assert_eq!(
            folder_full_path(c.folder_id.as_deref().unwrap(), &folders),
            "公司 / 本地"
        );
        assert_eq!(
            folder_full_path(h.folder_id.as_deref().unwrap(), &folders),
            "私人 / 本地"
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_file(&ini_file);
    }
}
