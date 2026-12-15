use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Ssh,
    LocalShell,
    Wsl,
    Rdp,
    FerrumDesk,
    Vnc,
    Telnet,
    Serial,
    Sftp,
    Browser,
}

impl ProtocolKind {
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Ssh | Self::Sftp => 22,
            Self::Rdp => 3389,
            Self::FerrumDesk => 14900,
            Self::Vnc => 5900,
            Self::Telnet => 23,
            Self::LocalShell | Self::Wsl | Self::Serial | Self::Browser => 0,
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Ssh | Self::LocalShell | Self::Wsl | Self::Telnet | Self::Serial
        )
    }

    pub fn is_graphical(&self) -> bool {
        matches!(self, Self::Rdp | Self::FerrumDesk | Self::Vnc)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    None,
    Password,
    PrivateKey,
    KeyboardInteractive,
    Agent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFolder {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub icon: Option<String>,
    pub sort_order: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyType {
    #[default]
    None,
    Socks5,
    Socks4,
    Http,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOptions {
    pub shell_program: Option<String>,
    pub shell_args: Vec<String>,
    pub working_dir: Option<String>,
    pub wsl_distro: Option<String>,
    pub x11_forwarding: bool,
    pub x11_display: Option<String>,
    pub sftp_follow_cwd: bool,
    pub syntax_highlight: bool,
    pub remote_monitor: bool,
    pub legacy_ssh_algos: bool,
    pub keepalive_secs: u32,
    pub proxy_type: ProxyType,
    pub proxy_host: Option<String>,
    pub proxy_port: u16,
    pub proxy_username: Option<String>,
    pub proxy_credential_id: Option<String>,
    pub rdp_use_native_mstsc: bool,
    pub rdp_engine: String,
    pub rdp_width: u16,
    pub rdp_height: u16,
    pub rdp_domain: Option<String>,
    /// KeyboardHookMode for native mstscax RDP: 2 = fullscreen only (default, matches mstsc.exe), 1 = remote always, 0 = local
    #[serde(default = "default_rdp_keyboard_hook_mode")]
    pub rdp_keyboard_hook_mode: i32,
    /// FerrumDesk (FDP v1) transport: "ssh_stdio" (default, via SSH exec --stdio) or "tcp" (direct --listen)
    #[serde(default = "default_fdp_transport")]
    pub fdp_transport: String,
    /// FerrumDesk backend choice for `ferrumd --backend`: "auto", "virtual", "x11", "wayland-wlr", "wayland-portal", "drm-kms"
    #[serde(default = "default_fdp_backend")]
    pub fdp_backend: String,
    /// Optional explicit remote path to `ferrumd` binary (empty = auto-discover PATH / /tmp/ferrumd / ~/.local/bin/ferrumd)
    #[serde(default)]
    pub fdp_remote_bin: Option<String>,
    /// Optional local Linux `ferrumd` binary path to auto-upload to `/tmp/ferrumd` over SSH/SFTP before connecting
    #[serde(default)]
    pub fdp_local_bin: Option<String>,
    /// Preferred FerrumDesk frame rate cap (default 30)
    #[serde(default = "default_fdp_fps")]
    pub fdp_fps: u16,
    /// Preferred FerrumDesk adaptive JPEG quality (10..=100, default 85; >=95 lossless)
    #[serde(default = "default_fdp_quality")]
    pub fdp_quality: u8,
    /// Prefer Zstd over LZ4 on lossless tiles for lower WAN bandwidth
    #[serde(default)]
    pub fdp_prefer_zstd: bool,
    pub serial_port: Option<String>,
    pub serial_baud: u32,
    pub serial_data_bits: u8,
    pub serial_stop_bits: u8,
    pub serial_parity: String,
    pub browser_url: Option<String>,
    pub color_tag: Option<String>,
    pub notes: Option<String>,
    pub log_to_file: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            shell_program: None,
            shell_args: Vec::new(),
            working_dir: None,
            wsl_distro: None,
            x11_forwarding: false,
            x11_display: None,
            sftp_follow_cwd: true,
            syntax_highlight: true,
            remote_monitor: true,
            legacy_ssh_algos: false,
            keepalive_secs: 30,
            proxy_type: ProxyType::None,
            proxy_host: None,
            proxy_port: 1080,
            proxy_username: None,
            proxy_credential_id: None,
            rdp_use_native_mstsc: false,
            rdp_engine: "native_embed".to_string(),
            rdp_width: 1280,
            rdp_height: 800,
            rdp_domain: None,
            rdp_keyboard_hook_mode: default_rdp_keyboard_hook_mode(),
            fdp_transport: default_fdp_transport(),
            fdp_backend: default_fdp_backend(),
            fdp_remote_bin: None,
            fdp_local_bin: None,
            fdp_fps: default_fdp_fps(),
            fdp_quality: default_fdp_quality(),
            fdp_prefer_zstd: false,
            serial_port: None,
            serial_baud: 115200,
            serial_data_bits: 8,
            serial_stop_bits: 1,
            serial_parity: "none".to_string(),
            browser_url: None,
            color_tag: None,
            notes: None,
            log_to_file: false,
        }
    }
}

fn default_rdp_keyboard_hook_mode() -> i32 {
    2
}

fn default_fdp_transport() -> String {
    "ssh_stdio".to_string()
}

fn default_fdp_backend() -> String {
    "auto".to_string()
}

fn default_fdp_fps() -> u16 {
    60
}

fn default_fdp_quality() -> u8 {
    85
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    pub id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub credential_id: Option<String>,
    pub jump_host_id: Option<String>,
    pub startup_macro_id: Option<String>,
    #[serde(default)]
    pub options: SessionOptions,
    pub last_connected_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialMeta {
    pub id: String,
    pub name: String,
    pub auth_type: AuthKind,
    pub username: String,
    pub key_path: Option<String>,
    pub has_secret: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialInput {
    pub id: Option<String>,
    pub name: String,
    pub auth_type: AuthKind,
    pub username: String,
    pub secret: Option<String>,
    pub key_path: Option<String>,
}

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedCredential {
    #[zeroize(skip)]
    pub auth_type: AuthKind,
    pub username: String,
    pub secret: Option<String>,
    pub key_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    Local,
    Remote,
    DynamicSocks5,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelRule {
    pub id: String,
    pub name: String,
    pub session_id: String,
    pub mode: TunnelMode,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub auto_start: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelRuntimeStatus {
    pub rule_id: String,
    pub active: bool,
    pub active_connections: u32,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MacroStep {
    SendText { text: String },
    SendLine { text: String },
    DelayMs { ms: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacroDef {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub steps: Vec<MacroStep>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: String,
    pub mode: u32,
    pub modified: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteSystemMetrics {
    pub runtime_id: String,
    pub cpu_percent: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: f32,
    pub disk_total_gb: f32,
    pub disk_percent: f32,
    pub net_rx_kbps: f32,
    pub net_tx_kbps: f32,
    pub uptime: String,
    pub load_avg: String,
    pub hostname: String,
    pub os_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Connecting,
    Active,
    Reconnecting,
    Disconnected,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSessionInfo {
    pub runtime_id: String,
    pub session_id: Option<String>,
    pub title: String,
    pub protocol: ProtocolKind,
    pub status: SessionStatus,
    pub cwd: Option<String>,
    pub sftp_available: bool,
    pub scp_fallback: bool,
    pub monitor_active: bool,
    pub x11_active: bool,
    pub syntax_highlight: bool,
    pub rdp_engine: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionRealtimeEvent {
    StatusChanged {
        status: SessionStatus,
        error: Option<String>,
    },
    CwdChanged {
        cwd: String,
    },
    MonitorMetrics {
        metrics: RemoteSystemMetrics,
    },
    SftpReady {
        sftp_available: bool,
        scp_fallback: bool,
        initial_cwd: String,
    },
    DesktopSize {
        width: u16,
        height: u16,
    },
    RdpDetachedChanged {
        detached: bool,
    },
    Notice {
        level: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalShellProfile {
    pub id: String,
    pub name: String,
    pub protocol: ProtocolKind,
    pub program: String,
    pub args: Vec<String>,
    pub wsl_distro: Option<String>,
    pub icon: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub portable_mode: bool,
    pub data_dir: String,
    pub has_master_password: bool,
    pub unlocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEndpointInfo {
    pub ws_url: String,
    pub token: String,
}

/// Binary WebSocket framing opcodes for zero-overhead data plane
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOpcode {
    TerminalStdout = 0x01,
    TerminalStdin = 0x02,
    TerminalResize = 0x03,
    GfxFrameRect = 0x10,
    GfxMouseEvent = 0x11,
    GfxKeyEvent = 0x12,
    SessionEventJson = 0x20,
    MultiExecBroadcast = 0x21,
}

impl FrameOpcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::TerminalStdout),
            0x02 => Some(Self::TerminalStdin),
            0x03 => Some(Self::TerminalResize),
            0x10 => Some(Self::GfxFrameRect),
            0x11 => Some(Self::GfxMouseEvent),
            0x12 => Some(Self::GfxKeyEvent),
            0x20 => Some(Self::SessionEventJson),
            0x21 => Some(Self::MultiExecBroadcast),
            _ => None,
        }
    }
}

pub fn encode_terminal_stdout(runtime_id: Uuid, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 16 + data.len());
    buf.push(FrameOpcode::TerminalStdout as u8);
    buf.extend_from_slice(runtime_id.as_bytes());
    buf.extend_from_slice(data);
    buf
}

pub fn encode_session_event(runtime_id: Uuid, event: &SessionRealtimeEvent) -> Vec<u8> {
    let json = serde_json::to_vec(event).unwrap_or_default();
    let mut buf = Vec::with_capacity(1 + 16 + json.len());
    buf.push(FrameOpcode::SessionEventJson as u8);
    buf.extend_from_slice(runtime_id.as_bytes());
    buf.extend_from_slice(&json);
    buf
}

pub fn encode_gfx_rect(
    runtime_id: Uuid,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    desktop_w: u16,
    desktop_h: u16,
    rgba: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 16 + 12 + rgba.len());
    buf.push(FrameOpcode::GfxFrameRect as u8);
    buf.extend_from_slice(runtime_id.as_bytes());
    buf.extend_from_slice(&x.to_be_bytes());
    buf.extend_from_slice(&y.to_be_bytes());
    buf.extend_from_slice(&w.to_be_bytes());
    buf.extend_from_slice(&h.to_be_bytes());
    buf.extend_from_slice(&desktop_w.to_be_bytes());
    buf.extend_from_slice(&desktop_h.to_be_bytes());
    buf.extend_from_slice(rgba);
    buf
}

/// Computes the full hierarchical path for a folder (e.g. `"公司 / wireguard"`),
/// walking `parent_id` links safely with cycle protection.
pub fn folder_full_path(folder_id: &str, folders: &[SessionFolder]) -> String {
    let mut segments: Vec<&str> = Vec::new();
    let mut visited: Vec<&str> = Vec::new();
    let mut cur = Some(folder_id);
    while let Some(id) = cur {
        if visited.contains(&id) {
            break;
        }
        visited.push(id);
        if let Some(f) = folders.iter().find(|x| x.id == id) {
            segments.push(f.name.as_str());
            cur = f.parent_id.as_deref();
        } else {
            break;
        }
    }
    segments.reverse();
    segments.join(" / ")
}

/// Returns `(folder_id, full_path)` pairs sorted hierarchically in tree order
/// (respecting `sort_order`, then case-insensitive name at each level), so sibling
/// and child folders stay cleanly grouped (e.g. `公司`, `公司 / wireguard`, `公司 / 本地`, `私人`, `私人 / wireguard`).
pub fn sorted_folder_paths(folders: &[SessionFolder]) -> Vec<(String, String)> {
    let id_set: std::collections::HashSet<&str> = folders.iter().map(|f| f.id.as_str()).collect();
    let mut children: std::collections::HashMap<Option<&str>, Vec<&SessionFolder>> =
        std::collections::HashMap::new();
    for f in folders {
        let pid = f
            .parent_id
            .as_deref()
            .filter(|p| id_set.contains(p) && *p != f.id.as_str());
        children.entry(pid).or_default().push(f);
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| {
            a.sort_order
                .cmp(&b.sort_order)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    fn dfs<'a>(
        parent: Option<&'a str>,
        prefix: &str,
        children: &std::collections::HashMap<Option<&'a str>, Vec<&'a SessionFolder>>,
        visited: &mut std::collections::HashSet<&'a str>,
        out: &mut Vec<(String, String)>,
    ) {
        if let Some(list) = children.get(&parent) {
            for f in list {
                if !visited.insert(f.id.as_str()) {
                    continue;
                }
                let path = if prefix.is_empty() {
                    f.name.clone()
                } else {
                    format!("{prefix} / {}", f.name)
                };
                out.push((f.id.clone(), path.clone()));
                dfs(Some(f.id.as_str()), &path, children, visited, out);
            }
        }
    }

    let mut out = Vec::with_capacity(folders.len());
    let mut visited = std::collections::HashSet::new();
    dfs(None, "", &children, &mut visited, &mut out);
    // Append any unreachable cycle nodes as fallback so nothing is ever lost
    for f in folders {
        if visited.insert(f.id.as_str()) {
            out.push((f.id.clone(), folder_full_path(&f.id, folders)));
        }
    }
    out
}

/// Returns true if `candidate_id` is equal to `ancestor_id` or is a descendant of `ancestor_id`.
pub fn is_folder_descendant(
    candidate_id: &str,
    ancestor_id: &str,
    folders: &[SessionFolder],
) -> bool {
    let mut visited: Vec<&str> = Vec::new();
    let mut cur = Some(candidate_id);
    while let Some(id) = cur {
        if id == ancestor_id {
            return true;
        }
        if visited.contains(&id) {
            break;
        }
        visited.push(id);
        cur = folders
            .iter()
            .find(|f| f.id == id)
            .and_then(|f| f.parent_id.as_deref());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_folder(id: &str, parent: Option<&str>, name: &str) -> SessionFolder {
        SessionFolder {
            id: id.to_string(),
            parent_id: parent.map(|s| s.to_string()),
            name: name.to_string(),
            icon: None,
            sort_order: 0,
        }
    }

    #[test]
    fn folder_paths_disambiguate_same_name_nested_groups() {
        let folders = vec![
            mk_folder("f_priv", None, "私人"),
            mk_folder("f_corp", None, "公司"),
            mk_folder("f_corp_wg", Some("f_corp"), "wireguard"),
            mk_folder("f_priv_wg", Some("f_priv"), "wireguard"),
            mk_folder("f_corp_loc", Some("f_corp"), "本地"),
            mk_folder("f_priv_loc", Some("f_priv"), "本地"),
        ];
        assert_eq!(folder_full_path("f_corp_wg", &folders), "公司 / wireguard");
        assert_eq!(folder_full_path("f_priv_wg", &folders), "私人 / wireguard");
        assert!(is_folder_descendant("f_corp_wg", "f_corp", &folders));
        assert!(!is_folder_descendant("f_priv_wg", "f_corp", &folders));

        let sorted = sorted_folder_paths(&folders);
        let paths: Vec<&str> = sorted.iter().map(|(_, p)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "公司",
                "公司 / wireguard",
                "公司 / 本地",
                "私人",
                "私人 / wireguard",
                "私人 / 本地",
            ]
        );
    }
}
