# Changelog

All notable changes to **FerrumTerm** are documented in this file.

## [0.1.2] - 2026-12-06

### Fixed
- **RDP Remote `Shift` & Keyboard Shortcuts (Uppercase/Symbols, IME Toggle, `Ctrl`/`Alt`/`Win`)**:
  - Unregistered `winit`'s process-wide Raw Keyboard input (`RIDEV_REMOVE`) so embedded `mstscax.dll` retains uncontested keyboard ownership.
  - Guarded embedded RDP container subtrees against `winit`'s `ImmAssociateContextEx(main_hwnd, NULL, IACE_CHILDREN)` calls, automatically restoring default `HIMC` whenever `winit` clears child IME contexts.
  - Added full ActiveX OLE message-loop pre-translation (`IOleInPlaceActiveObject::TranslateAccelerator` via `winit`'s `with_msg_hook`, strictly distinguishing `S_OK` vs `S_FALSE`), `WM_ACTIVATE` -> `OnFrameWindowActivate`, `WS_EX_CONTROLPARENT` / `WS_TABSTOP` / `WM_GETDLGCODE(DLGC_WANTALLKEYS)`, automatic focus handoff to `IHWindowClass` after connection, and `F11` focus guard when RDP is active.
  - Upgraded native ActiveX ProgID preference to Windows 11 native `MsTscAx.MsTscAx.12` with `AcceleratorPassthrough` and `EnableWindowsKey` enabled.
  - Added complete `Shift` / `Ctrl` / `Alt` / `Win` modifier key press/release synchronization for pure-Rust `IronRDP` and `VNC` engines.
- **Modal & Main-Window Keyboard Focus Return**: Restored Win32 keyboard focus to `main_hwnd` whenever clicking the egui surface, opening modals/popups (`新建远程会话` etc.), or hiding/closing an embedded RDP tab, preventing `GetFocus() == NULL` from blocking text input.

### Added
- **RDP Modifier Reset (`重置按键`)**: Automatically releases stuck remote modifier keys (`Shift`/`Ctrl`/`Alt`/`Win`) via `IMsRdpClientNonScriptable::SendKeys` on window deactivation, plus one-click reset buttons in both the embedded RDP toolbar and fullscreen top bar.
- **Per-Session RDP Keyboard Hook Mode Switcher**: Switch live between `全远程 (1)` / `仅全屏 (2)` / `本机兼容 (0)` directly from the RDP toolbar or session settings dialog with automatic Vault persistence.

## [0.1.1] - 2026-12-06

### Added
- **100% Pure-Rust Native Windows Desktop GUI** (`eframe` / `egui` OpenGL) replacing all web/WebView2 layers; outputs single-file `FerrumTerm.exe` with zero non-system DLL dependencies.
- **Multi-Level Host Groups & Native Right-Click Context Menus** (create/rename/delete nested groups, create/edit/duplicate/move/delete sessions, JSON export/import, OpenSSH `~/.ssh/config` import, INI bookmark import).
- **Pure-Rust SSH Proxy Support**: SOCKS5 (RFC 1928/1929 auth + remote DNS), SOCKS4/4a, and HTTP CONNECT (RFC 9110 Basic auth) integrated with encrypted Vault storage across interactive SSH, JumpHosts, SFTP, and Tunnels.
- **Native GPU Embedded RDP (`mstscax.dll`)** with automatic monitor HiDPI font scaling, dynamic window auto-fit, remote Windows shortcut capture (`Win+D`, `Alt+Tab`), detachable native OS windows, pure-Win32 zero-OpenGL fullscreen mode, plus pure-Rust IronRDP and external `mstsc.exe` engines.
- **Mixed-DPI Multi-Monitor Dragging Stabilization**: Win32 `WM_DPICHANGED` / `WM_ENTERSIZEMOVE` / `WM_EXITSIZEMOVE` hook and DPI-invariant `GetClientRect` child viewport synchronization.
- **Full Remote Workbench Suite**: Pure-Rust VT100 terminal with ANSI syntax highlighting, 1/2/4 split panes, MultiExec broadcast, SFTP/SCP browser with CWD auto-follow, built-in remote code editor & diff viewer, `-L`/`-R`/`-D` SSH tunnels, macros, DPAPI/Argon2id/AES-256-GCM vault + portable mode, local ConPTY & WSL2 shells, VNC, Telnet, Serial COM, SSH KeyGen, built-in HTTP file server, async TCP port scanner, Wake-on-LAN, and X11 sidecar manager.
