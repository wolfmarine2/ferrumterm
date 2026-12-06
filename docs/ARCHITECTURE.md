# FerrumTerm Architecture

## Overview

FerrumTerm is structured as a modular Cargo workspace of 9 pure-Rust crates separating UI rendering, session persistence, terminal stream processing, remote protocols, and networking utilities.

```mermaid
flowchart TD
    UI["ferrumterm-app (eframe / egui OpenGL + Win32)"]
    Core["core-types (Shared Models & Options)"]
    Vault["vault-store (SQLite + DPAPI / Argon2id + AES-256-GCM)"]
    Pipe["terminal-pipeline (ANSI Highlighter + OSC CWD + Logger)"]
    Pty["proto-pty (ConPTY + Local/WSL2 Discovery)"]
    Ssh["proto-ssh (russh + JumpHost + Proxy + SFTP/SCP + Tunnels)"]
    Rdp["proto-rdp (Native GPU mstscax + Pure-Win32 Fullscreen + IronRDP)"]
    Legacy["proto-legacy (VNC RFB 3.8 + Telnet + Serial COM)"]
    Net["net-tools (KeyGen + HTTP Server + Port Scanner + WoL + X11)"]

    UI --> Core
    UI --> Vault
    UI --> Pipe
    UI --> Pty
    UI --> Ssh
    UI --> Rdp
    UI --> Legacy
    UI --> Net

    Vault --> Core
    Pty --> Core
    Ssh --> Core
    Rdp --> Legacy
```

## Key Technical Decisions

### 1. Native Pure-Rust GUI (`ferrumterm-app`)
- Uses `eframe` / `egui` (`glow` OpenGL backend) instead of Electron or WebView2, keeping memory footprint low (~140 MB) and producing a single standalone `FerrumTerm.exe` with zero non-Windows DLL dependencies.
- Renders terminal sessions via `vt100` screen grids painted directly with `egui::Painter` (256-color / TrueColor, CJK wide glyphs, scrollback, text selection, inline search, and MultiExec broadcast).

### 2. Native GPU RDP Integration & Zero-Black-Screen Fullscreen (`proto-rdp`)
- Dynamically loads `atl.dll` (`AtlAxWinInit` / `AtlAxCreateControlEx`) on the UI STA thread to host `MsTscAx.MsTscAx.10`.
- Configures `IMsRdpExtendedSettings` (`DesktopScaleFactor` auto-matched to `GetDpiForWindow`, `DeviceScaleFactor = 100`, `EnableHardwareMode = true`) and `SecuredSettings3.KeyboardHookMode = 1` + `AdvancedSettings9.EnableWindowsKey = 1` so Windows shortcuts (`Win+D`, `Win+E`, `Alt+Tab`) pass directly to the remote desktop when focused.
- Uses a Win32 `WndProc` hook on the main window to prevent `winit` mixed-DPI cross-monitor drag jumps, preserve `WS_CLIPCHILDREN`, and map RDP viewport bounds proportionally from `GetClientRect`.
- Launches a dedicated zero-OpenGL pure-Win32 host window (`FerrumTermRdpFullscreen`) for RDP fullscreen, preventing AMD/NVIDIA OpenGL WGL exclusive-fullscreen bypass from turning embedded DirectX child windows black.

### 3. Pure-Rust SSHv2 + Proxy + Multiplexing (`proto-ssh`)
- Built on `russh` + `russh-sftp` over a shared authenticated `Handle`, multiplexing:
  1. Interactive PTY shell channel
  2. SFTP subsystem (with automatic exec/base64 SCP fallback for BusyBox/OpenWrt hosts)
  3. Lightweight `/proc/*` remote Linux monitoring loop
  4. `-L` Local, `-R` Remote, and `-D` Dynamic SOCKS5 port forwarding + X11 reverse channels
- Built-in pure-Rust async proxy dialer (`SOCKS5` RFC 1928/1929, `SOCKS4/4a`, `HTTP CONNECT` RFC 9110) feeds the tunneled `TcpStream` straight into `russh::client::connect_stream`.

### 4. Zero-Plaintext Encrypted Vault (`vault-store`)
- Stores session trees, tunnels, and macros in SQLite (`WAL` mode).
- Encrypts every secret (SSH passwords, private key passphrases, RDP passwords, proxy passwords) with a random 256-bit DEK using **AES-256-GCM** with random 96-bit nonces.
- By default protects the DEK with Windows **DPAPI** (`CryptProtectData`); optionally wraps the DEK with an **Argon2id**-derived master password KEK.
