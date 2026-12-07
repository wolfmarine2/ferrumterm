use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use argon2::Argon2;
use chrono::Utc;
use core_types::{
    AuthKind, CredentialInput, CredentialMeta, MacroDef, ProtocolKind, ResolvedCredential,
    SessionConfig, SessionFolder, SessionOptions, TunnelMode, TunnelRule, VaultStatus,
};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

mod backup;
pub use backup::*;

pub struct VaultStore {
    conn: Mutex<Connection>,
    data_dir: PathBuf,
    portable_mode: bool,
    dek: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl VaultStore {
    pub fn open_at(data_dir: PathBuf, portable_mode: bool) -> Result<Self> {
        std::fs::create_dir_all(&data_dir)
            .with_context(|| format!("failed to create data dir {}", data_dir.display()))?;
        let db_path = data_dir.join("ferrumterm.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed to open sqlite db {}", db_path.display()))?;

        let store = Self {
            conn: Mutex::new(conn),
            data_dir,
            portable_mode,
            dek: Mutex::new(None),
        };
        store.init_schema()?;
        store.try_auto_unlock()?;
        Ok(store)
    }

    pub fn open_auto() -> Result<Self> {
        let (data_dir, portable_mode) = resolve_data_dir()?;
        Self::open_at(data_dir, portable_mode)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn status(&self) -> Result<VaultStatus> {
        let has_master = self.get_meta("master_salt")?.is_some();
        let unlocked = self.dek.lock().unwrap().is_some();
        Ok(VaultStatus {
            portable_mode: self.portable_mode,
            data_dir: self.data_dir.to_string_lossy().to_string(),
            has_master_password: has_master,
            unlocked,
        })
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS vault_meta (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS folders (
                id TEXT PRIMARY KEY,
                parent_id TEXT,
                name TEXT NOT NULL,
                icon TEXT,
                sort_order INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS credentials (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                auth_type TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_secret BLOB,
                nonce BLOB,
                key_path TEXT,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                folder_id TEXT,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT,
                credential_id TEXT,
                jump_host_id TEXT,
                startup_macro_id TEXT,
                options_json TEXT NOT NULL,
                last_connected_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS tunnel_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                session_id TEXT NOT NULL,
                mode TEXT NOT NULL,
                bind_host TEXT NOT NULL,
                bind_port INTEGER NOT NULL,
                target_host TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                auto_start INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS macros (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                steps_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().unwrap();
        let val = conn
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![key],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(val)
    }

    fn set_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn delete_meta(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM vault_meta WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Auto-unlock via Windows DPAPI when no master password is set.
    fn try_auto_unlock(&self) -> Result<()> {
        if self.get_meta("master_salt")?.is_some() {
            // Master password is enabled; wait for explicit unlock.
            return Ok(());
        }

        if let Some(protected_dek) = self.get_meta("dpapi_dek")? {
            if let Ok(raw) = dpapi_unprotect(&protected_dek) {
                if raw.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&raw);
                    *self.dek.lock().unwrap() = Some(Zeroizing::new(key));
                    return Ok(());
                }
            }
        }

        // First launch: generate fresh random 256-bit DEK and protect with DPAPI
        let mut dek = [0u8; 32];
        rand::rng().fill_bytes(&mut dek);
        let protected = dpapi_protect(&dek)?;
        self.set_meta("dpapi_dek", &protected)?;
        *self.dek.lock().unwrap() = Some(Zeroizing::new(dek));
        Ok(())
    }

    pub fn set_master_password(&self, password: &str) -> Result<()> {
        if password.len() < 4 {
            return Err(anyhow!("Master password must be at least 4 characters"));
        }
        let dek = self
            .dek
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow!("Vault is currently locked"))?;

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let mut kek = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(password.as_bytes(), &salt, &mut *kek)
            .map_err(|e| anyhow!("Argon2 derivation failed: {e}"))?;

        let cipher = Aes256Gcm::new_from_slice(&*kek).map_err(|e| anyhow!("cipher init: {e}"))?;
        let wrapped = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), dek.as_slice())
            .map_err(|e| anyhow!("DEK wrap failed: {e}"))?;

        self.set_meta("master_salt", &salt)?;
        self.set_meta("master_nonce", &nonce_bytes)?;
        self.set_meta("master_wrapped_dek", &wrapped)?;
        self.delete_meta("dpapi_dek")?;
        Ok(())
    }

    pub fn unlock_with_master_password(&self, password: &str) -> Result<bool> {
        let salt = self
            .get_meta("master_salt")?
            .ok_or_else(|| anyhow!("No master password configured"))?;
        let nonce_bytes = self
            .get_meta("master_nonce")?
            .ok_or_else(|| anyhow!("Corrupted vault metadata (nonce missing)"))?;
        let wrapped = self
            .get_meta("master_wrapped_dek")?
            .ok_or_else(|| anyhow!("Corrupted vault metadata (wrapped key missing)"))?;

        let mut kek = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(password.as_bytes(), &salt, &mut *kek)
            .map_err(|e| anyhow!("Argon2 derivation failed: {e}"))?;

        let cipher = Aes256Gcm::new_from_slice(&*kek).map_err(|e| anyhow!("cipher init: {e}"))?;
        match cipher.decrypt(Nonce::from_slice(&nonce_bytes), wrapped.as_slice()) {
            Ok(plain) if plain.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&plain);
                *self.dek.lock().unwrap() = Some(Zeroizing::new(key));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub fn lock(&self) {
        *self.dek.lock().unwrap() = None;
    }

    fn encrypt_secret(&self, plaintext: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let guard = self.dek.lock().unwrap();
        let dek = guard
            .as_ref()
            .ok_or_else(|| anyhow!("Vault is locked. Please unlock with your master password."))?;
        let cipher = Aes256Gcm::new_from_slice(&**dek).map_err(|e| anyhow!("cipher init: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
            .map_err(|e| anyhow!("encrypt secret failed: {e}"))?;
        Ok((ciphertext, nonce_bytes.to_vec()))
    }

    fn decrypt_secret(&self, ciphertext: &[u8], nonce: &[u8]) -> Result<String> {
        let guard = self.dek.lock().unwrap();
        let dek = guard
            .as_ref()
            .ok_or_else(|| anyhow!("Vault is locked. Please unlock with your master password."))?;
        let cipher = Aes256Gcm::new_from_slice(&**dek).map_err(|e| anyhow!("cipher init: {e}"))?;
        let plain = cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|e| anyhow!("decrypt secret failed: {e}"))?;
        Ok(String::from_utf8(plain)?)
    }

    // --- Folders ---

    pub fn list_folders(&self) -> Result<Vec<SessionFolder>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, icon, sort_order FROM folders ORDER BY sort_order, name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SessionFolder {
                id: row.get(0)?,
                parent_id: row.get(1)?,
                name: row.get(2)?,
                icon: row.get(3)?,
                sort_order: row.get(4)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn save_folder(&self, mut folder: SessionFolder) -> Result<SessionFolder> {
        if folder.id.is_empty() {
            folder.id = Uuid::new_v4().to_string();
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO folders (id, parent_id, name, icon, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               parent_id = excluded.parent_id,
               name = excluded.name,
               icon = excluded.icon,
               sort_order = excluded.sort_order",
            params![
                folder.id,
                folder.parent_id,
                folder.name,
                folder.icon,
                folder.sort_order
            ],
        )?;
        Ok(folder)
    }

    pub fn delete_folder(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET folder_id = NULL WHERE folder_id = ?1",
            params![id],
        )?;
        conn.execute("DELETE FROM folders WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Sessions ---

    pub fn list_sessions(&self) -> Result<Vec<SessionConfig>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, folder_id, name, protocol, host, port, username, credential_id,
                    jump_host_id, startup_macro_id, options_json, last_connected_at
             FROM sessions ORDER BY name COLLATE NOCASE",
        )?;
        let rows = stmt.query_map([], |row| {
            let proto_str: String = row.get(3)?;
            let opts_str: String = row.get(10)?;
            let protocol: ProtocolKind =
                serde_json::from_str(&format!("\"{proto_str}\"")).unwrap_or(ProtocolKind::Ssh);
            let options: SessionOptions = serde_json::from_str(&opts_str).unwrap_or_default();
            Ok(SessionConfig {
                id: row.get(0)?,
                folder_id: row.get(1)?,
                name: row.get(2)?,
                protocol,
                host: row.get(4)?,
                port: row.get::<_, u32>(5)? as u16,
                username: row.get(6)?,
                credential_id: row.get(7)?,
                jump_host_id: row.get(8)?,
                startup_macro_id: row.get(9)?,
                options,
                last_connected_at: row.get(11)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn get_session(&self, id: &str) -> Result<Option<SessionConfig>> {
        let sessions = self.list_sessions()?;
        Ok(sessions.into_iter().find(|s| s.id == id))
    }

    pub fn save_session(&self, mut session: SessionConfig) -> Result<SessionConfig> {
        if session.id.is_empty() {
            session.id = Uuid::new_v4().to_string();
        }
        let proto_json = serde_json::to_string(&session.protocol)?;
        let proto_str = proto_json.trim_matches('"');
        let opts_json = serde_json::to_string(&session.options)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sessions (
                id, folder_id, name, protocol, host, port, username, credential_id,
                jump_host_id, startup_macro_id, options_json, last_connected_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                folder_id = excluded.folder_id,
                name = excluded.name,
                protocol = excluded.protocol,
                host = excluded.host,
                port = excluded.port,
                username = excluded.username,
                credential_id = excluded.credential_id,
                jump_host_id = excluded.jump_host_id,
                startup_macro_id = excluded.startup_macro_id,
                options_json = excluded.options_json,
                last_connected_at = excluded.last_connected_at",
            params![
                session.id,
                session.folder_id,
                session.name,
                proto_str,
                session.host,
                session.port as u32,
                session.username,
                session.credential_id,
                session.jump_host_id,
                session.startup_macro_id,
                opts_json,
                session.last_connected_at,
            ],
        )?;
        Ok(session)
    }

    pub fn touch_session_connected(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET last_connected_at = ?2 WHERE id = ?1",
            params![id, Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn delete_session(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Credentials ---

    pub fn list_credentials(&self) -> Result<Vec<CredentialMeta>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, auth_type, username, key_path, encrypted_secret IS NOT NULL, updated_at
             FROM credentials ORDER BY name COLLATE NOCASE",
        )?;
        let rows = stmt.query_map([], |row| {
            let auth_str: String = row.get(2)?;
            let auth_type: AuthKind =
                serde_json::from_str(&format!("\"{auth_str}\"")).unwrap_or(AuthKind::Password);
            Ok(CredentialMeta {
                id: row.get(0)?,
                name: row.get(1)?,
                auth_type,
                username: row.get(3)?,
                key_path: row.get(4)?,
                has_secret: row.get::<_, i64>(5)? != 0,
                updated_at: row.get(6)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn save_credential(&self, input: CredentialInput) -> Result<CredentialMeta> {
        let id = input
            .id
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let auth_json = serde_json::to_string(&input.auth_type)?;
        let auth_str = auth_json.trim_matches('"');
        let now = Utc::now().timestamp();

        let (enc, nonce) = match input.secret.as_deref() {
            Some(s) if !s.is_empty() => {
                let (c, n) = self.encrypt_secret(s)?;
                (Some(c), Some(n))
            }
            _ => (None, None),
        };

        let conn = self.conn.lock().unwrap();
        if enc.is_some() {
            conn.execute(
                "INSERT INTO credentials (id, name, auth_type, username, encrypted_secret, nonce, key_path, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    auth_type = excluded.auth_type,
                    username = excluded.username,
                    encrypted_secret = excluded.encrypted_secret,
                    nonce = excluded.nonce,
                    key_path = excluded.key_path,
                    updated_at = excluded.updated_at",
                params![id, input.name, auth_str, input.username, enc, nonce, input.key_path, now],
            )?;
        } else {
            // Preserve existing secret if editing metadata only
            conn.execute(
                "INSERT INTO credentials (id, name, auth_type, username, encrypted_secret, nonce, key_path, updated_at)
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    auth_type = excluded.auth_type,
                    username = excluded.username,
                    key_path = excluded.key_path,
                    updated_at = excluded.updated_at",
                params![id, input.name, auth_str, input.username, input.key_path, now],
            )?;
        }

        let has_secret: bool = conn
            .query_row(
                "SELECT encrypted_secret IS NOT NULL FROM credentials WHERE id = ?1",
                params![id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            != 0;

        Ok(CredentialMeta {
            id,
            name: input.name,
            auth_type: input.auth_type,
            username: input.username,
            key_path: input.key_path,
            has_secret,
            updated_at: now,
        })
    }

    pub fn resolve_credential(&self, id: &str) -> Result<Option<ResolvedCredential>> {
        let row: Option<(String, String, Option<Vec<u8>>, Option<Vec<u8>>, Option<String>)> = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT auth_type, username, encrypted_secret, nonce, key_path
                 FROM credentials WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
        };

        let Some((auth_str, username, enc, nonce, key_path)) = row else {
            return Ok(None);
        };
        let auth_type: AuthKind =
            serde_json::from_str(&format!("\"{auth_str}\"")).unwrap_or(AuthKind::Password);
        let secret = match (enc, nonce) {
            (Some(c), Some(n)) => Some(self.decrypt_secret(&c, &n)?),
            _ => None,
        };

        Ok(Some(ResolvedCredential {
            auth_type,
            username,
            secret,
            key_path,
        }))
    }

    pub fn delete_credential(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET credential_id = NULL WHERE credential_id = ?1",
            params![id],
        )?;
        conn.execute("DELETE FROM credentials WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Tunnels ---

    pub fn list_tunnels(&self) -> Result<Vec<TunnelRule>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, session_id, mode, bind_host, bind_port, target_host, target_port, auto_start
             FROM tunnel_rules ORDER BY name COLLATE NOCASE",
        )?;
        let rows = stmt.query_map([], |row| {
            let mode_str: String = row.get(3)?;
            let mode: TunnelMode =
                serde_json::from_str(&format!("\"{mode_str}\"")).unwrap_or(TunnelMode::Local);
            Ok(TunnelRule {
                id: row.get(0)?,
                name: row.get(1)?,
                session_id: row.get(2)?,
                mode,
                bind_host: row.get(4)?,
                bind_port: row.get::<_, u32>(5)? as u16,
                target_host: row.get(6)?,
                target_port: row.get::<_, u32>(7)? as u16,
                auto_start: row.get::<_, i64>(8)? != 0,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn save_tunnel(&self, mut rule: TunnelRule) -> Result<TunnelRule> {
        if rule.id.is_empty() {
            rule.id = Uuid::new_v4().to_string();
        }
        let mode_json = serde_json::to_string(&rule.mode)?;
        let mode_str = mode_json.trim_matches('"');
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tunnel_rules (id, name, session_id, mode, bind_host, bind_port, target_host, target_port, auto_start)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               session_id = excluded.session_id,
               mode = excluded.mode,
               bind_host = excluded.bind_host,
               bind_port = excluded.bind_port,
               target_host = excluded.target_host,
               target_port = excluded.target_port,
               auto_start = excluded.auto_start",
            params![
                rule.id,
                rule.name,
                rule.session_id,
                mode_str,
                rule.bind_host,
                rule.bind_port as u32,
                rule.target_host,
                rule.target_port as u32,
                if rule.auto_start { 1 } else { 0 }
            ],
        )?;
        Ok(rule)
    }

    pub fn delete_tunnel(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM tunnel_rules WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Macros ---

    pub fn list_macros(&self) -> Result<Vec<MacroDef>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, description, steps_json, updated_at FROM macros ORDER BY name COLLATE NOCASE",
        )?;
        let rows = stmt.query_map([], |row| {
            let steps_json: String = row.get(3)?;
            let steps = serde_json::from_str(&steps_json).unwrap_or_default();
            Ok(MacroDef {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                steps,
                updated_at: row.get(4)?,
            })
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    pub fn save_macro(&self, mut def: MacroDef) -> Result<MacroDef> {
        if def.id.is_empty() {
            def.id = Uuid::new_v4().to_string();
        }
        def.updated_at = Utc::now().timestamp();
        let steps_json = serde_json::to_string(&def.steps)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO macros (id, name, description, steps_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               description = excluded.description,
               steps_json = excluded.steps_json,
               updated_at = excluded.updated_at",
            params![def.id, def.name, def.description, steps_json, def.updated_at],
        )?;
        Ok(def)
    }

    pub fn delete_macro(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM macros WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- OpenSSH ~/.ssh/config Importer ---

    pub fn import_ssh_config(&self, custom_path: Option<&Path>) -> Result<Vec<SessionConfig>> {
        let path = match custom_path {
            Some(p) => p.to_path_buf(),
            None => dirs::home_dir()
                .ok_or_else(|| anyhow!("cannot resolve home directory"))?
                .join(".ssh")
                .join("config"),
        };
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = std::fs::read_to_string(&path)?;
        let mut imported = Vec::new();
        let mut current: Option<SessionConfig> = None;

        // Ensure an "Imported SSH Config" folder exists
        let folders = self.list_folders()?;
        let folder_id = if let Some(f) = folders.iter().find(|f| f.name == "SSH Config Imported") {
            f.id.clone()
        } else {
            let f = self.save_folder(SessionFolder {
                id: String::new(),
                parent_id: None,
                name: "SSH Config Imported".to_string(),
                icon: Some("terminal".to_string()),
                sort_order: 99,
            })?;
            f.id
        };

        let existing = self.list_sessions()?;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
            let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let val = parts
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .to_string();
            if val.is_empty() {
                continue;
            }

            match key.as_str() {
                "host" => {
                    if let Some(sess) = current.take() {
                        if !sess.host.is_empty() && !existing.iter().any(|e| e.name == sess.name) {
                            imported.push(self.save_session(sess)?);
                        }
                    }
                    let alias = val.split_whitespace().next().unwrap_or("").to_string();
                    if alias.contains('*') || alias.contains('?') || alias.is_empty() {
                        continue;
                    }
                    current = Some(SessionConfig {
                        id: String::new(),
                        folder_id: Some(folder_id.clone()),
                        name: alias.clone(),
                        protocol: ProtocolKind::Ssh,
                        host: alias,
                        port: 22,
                        username: None,
                        credential_id: None,
                        jump_host_id: None,
                        startup_macro_id: None,
                        options: SessionOptions::default(),
                        last_connected_at: None,
                    });
                }
                "hostname" => {
                    if let Some(ref mut s) = current {
                        s.host = val;
                    }
                }
                "user" => {
                    if let Some(ref mut s) = current {
                        s.username = Some(val);
                    }
                }
                "port" => {
                    if let (Some(ref mut s), Ok(p)) = (current.as_mut(), val.parse::<u16>()) {
                        s.port = p;
                    }
                }
                "identityfile" => {
                    if let Some(ref mut s) = current {
                        let expanded = if val.starts_with("~/") || val.starts_with("~\\") {
                            dirs::home_dir()
                                .map(|h| h.join(&val[2..]).to_string_lossy().to_string())
                                .unwrap_or(val)
                        } else {
                            val
                        };
                        let cred = self.save_credential(CredentialInput {
                            id: None,
                            name: format!("Key ({})", s.name),
                            auth_type: AuthKind::PrivateKey,
                            username: s.username.clone().unwrap_or_else(|| "root".to_string()),
                            secret: None,
                            key_path: Some(expanded),
                        })?;
                        s.credential_id = Some(cred.id);
                    }
                }
                "forwardx11" => {
                    if let Some(ref mut s) = current {
                        s.options.x11_forwarding = val.eq_ignore_ascii_case("yes");
                    }
                }
                _ => {}
            }
        }

        if let Some(sess) = current.take() {
            if !sess.host.is_empty() && !existing.iter().any(|e| e.name == sess.name) {
                imported.push(self.save_session(sess)?);
            }
        }

        Ok(imported)
    }
}

fn resolve_data_dir() -> Result<(PathBuf, bool)> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let flag = exe_dir.join("portable.flag");
            let portable_data = exe_dir.join("data");
            if flag.exists() || portable_data.exists() {
                return Ok((portable_data, true));
            }
        }
    }
    let base = dirs::data_dir()
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow!("Unable to determine user data directory"))?;
    Ok((base.join("FerrumTerm"), false))
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(anyhow!("Windows DPAPI CryptProtectData failed"));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let res = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(res)
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(anyhow!("Windows DPAPI CryptUnprotectData failed"));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let res = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(res)
}

#[cfg(not(windows))]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(not(windows))]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encryption_master_password_and_crud() {
        let tmp = std::env::temp_dir().join(format!("ferrumterm-vault-test-{}", Uuid::new_v4()));
        let store = VaultStore::open_at(tmp.clone(), true).unwrap();
        assert!(store.status().unwrap().unlocked);
        assert!(store.status().unwrap().portable_mode);

        // Save encrypted credential
        let meta = store
            .save_credential(CredentialInput {
                id: None,
                name: "Prod Root".into(),
                auth_type: AuthKind::Password,
                username: "root".into(),
                secret: Some("SuperSecret!2026".into()),
                key_path: None,
            })
            .unwrap();
        assert!(meta.has_secret);
        let resolved = store.resolve_credential(&meta.id).unwrap().unwrap();
        assert_eq!(resolved.secret.as_deref(), Some("SuperSecret!2026"));

        // Enable Master Password, Lock, test wrong vs right password
        store.set_master_password("MasterPass#99").unwrap();
        store.lock();
        assert!(!store.status().unwrap().unlocked);
        assert!(store.resolve_credential(&meta.id).is_err());
        assert!(!store.unlock_with_master_password("wrong").unwrap());
        assert!(store.unlock_with_master_password("MasterPass#99").unwrap());
        let resolved2 = store.resolve_credential(&meta.id).unwrap().unwrap();
        assert_eq!(resolved2.secret.as_deref(), Some("SuperSecret!2026"));

        // Save session & folder
        let folder = store
            .save_folder(SessionFolder {
                id: String::new(),
                parent_id: None,
                name: "Production".into(),
                icon: None,
                sort_order: 0,
            })
            .unwrap();
        let sess = store
            .save_session(SessionConfig {
                id: String::new(),
                folder_id: Some(folder.id.clone()),
                name: "Web01".into(),
                protocol: ProtocolKind::Ssh,
                host: "10.0.0.5".into(),
                port: 22,
                username: Some("root".into()),
                credential_id: Some(meta.id.clone()),
                jump_host_id: None,
                startup_macro_id: None,
                options: SessionOptions::default(),
                last_connected_at: None,
            })
            .unwrap();
        assert_eq!(store.list_sessions().unwrap().len(), 1);
        assert_eq!(store.get_session(&sess.id).unwrap().unwrap().host, "10.0.0.5");

        drop(store);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
