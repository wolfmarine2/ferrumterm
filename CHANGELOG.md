# Changelog

All notable changes to **FerrumTerm** are documented in this file.

## [0.2.0] - 2026-12-06

### Added
- **100% Pure-Rust Native Windows Desktop GUI** (`eframe` / `egui` OpenGL) replacing all web/WebView2 layers; outputs single-file `FerrumTerm.exe` with zero non-system DLL dependencies.
- **Multi-Level Host Groups & Native Right-Click Context Menus** (create/rename/delete nested groups, create/edit/duplicate/move/delete sessions, JSON export/import, OpenSSH `~/.ssh/config` import, INI bookmark import).
- **Pure-Rust SSH Proxy Support**: SOCKS5 (RFC 1928/1929 auth + remote DNS), SOCKS4/4a, and HTTP CONNECT (RFC 9110 Basic auth) integrated with encrypted Vault storage across interactive SSH, JumpHosts, SFTP, and Tunnels.
- **Native GPU Embedded RDP (`mstscax.dll`)** with automatic monitor HiDPI font scaling, dynamic window auto-fit, remote Windows shortcut capture (`Win+D`, `Alt+Tab`), detachable native OS windows, pure-Win32 zero-OpenGL fullscreen mode, plus pure-Rust IronRDP and external `mstsc.exe` engines.
- **Mixed-DPI Multi-Monitor Dragging Stabilization**: Win32 `WM_DPICHANGED` / `WM_ENTERSIZEMOVE` / `WM_EXITSIZEMOVE` hook and DPI-invariant `GetClientRect` child viewport synchronization.
- **Full Remote Workbench Suite**: Pure-Rust VT100 terminal with ANSI syntax highlighting, 1/2/4 split panes, MultiExec broadcast, SFTP/SCP browser with CWD auto-follow, built-in remote code editor & diff viewer, `-L`/`-R`/`-D` SSH tunnels, macros, DPAPI/Argon2id/AES-256-GCM vault + portable mode, local ConPTY & WSL2 shells, VNC, Telnet, Serial COM, SSH KeyGen, built-in HTTP file server, async TCP port scanner, Wake-on-LAN, and X11 sidecar manager.
