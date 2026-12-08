# FerrumTerm

**English** | [简体中文](README_ZH.md)

[![CI](https://github.com/wolfmarine2/ferrumterm/actions/workflows/ci.yml/badge.svg)](https://github.com/wolfmarine2/ferrumterm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-100%25%20Pure%20Native-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6.svg)](#building-from-source)

**FerrumTerm** is a **100% pure-Rust native Windows remote operations workbench** — zero Electron, zero WebView2, zero Node.js, and zero third-party runtime DLLs. It compiles into a single self-contained `FerrumTerm.exe` combining multi-protocol remote access, GPU-accelerated native RDP, multiplexed SFTP/SCP, SSH tunneling, and built-in networking utilities.

---

## Key Features

### Pure-Rust Native Desktop UI
- **Zero WebView / Browser Overhead**: Built on `eframe` / `egui` (OpenGL GPU rendering) with native Windows typography (Microsoft YaHei + Cascadia Mono / Consolas) and sharp Per-Monitor HiDPI scaling.
- **Multi-Level Host Groups & Native Context Menus**: Unlimited nested host folders/groups with quick search, expand/collapse all, JSON export/import, OpenSSH `~/.ssh/config` import, and third-party INI bookmark import.
- **Split Panes & MultiExec Broadcast**: 1-pane, 2-vertical, 2-horizontal, and 4-quad layouts plus simultaneous keyboard & macro broadcasting across all open terminal panes.
- **Multi-Monitor Friendly**: Smooth cross-monitor mixed-DPI dragging and native borderless fullscreen on any monitor (primary or secondary).

### Multi-Protocol Remote Stack
- **SSHv2 (`russh`)**:
  - Password, OpenSSH private key, and keyboard-interactive authentication.
  - Recursive **JumpHost / Bastion** chaining (`direct-tcpip`).
  - **Proxy Connections**: Built-in pure-Rust **SOCKS5** (RFC 1928/1929 with auth & remote DNS), **SOCKS4 / SOCKS4a**, and **HTTP CONNECT** (RFC 9110 Basic auth).
  - Multiplexed **SFTP + automatic SCP fallback** with **Follow Terminal Folder** (OSC 7 / OSC 9;9 / prompt CWD detection).
  - Multiplexed **Remote Linux Monitor Bar** (CPU, RAM, Disk, Net RX/TX, Load, Uptime).
  - Live **SSH Port Forwarding** (`-L` Local, `-R` Remote, `-D` Dynamic SOCKS5) and **X11 forwarding** reverse channel proxy.
- **Native GPU RDP (3-Engine Architecture)**:
  - **Native Embedded GPU (`mstscax.dll`)** *(default)*: Zero-lag hardware rendering, single OS cursor, automatic monitor HiDPI font scaling (`DesktopScaleFactor`), automatic window-fit (`UpdateSessionDisplaySettings`), remote Windows shortcut capture (`Win+D`, `Win+E`, `Win+R`, `Alt+Tab` via `KeyboardHookMode=1`), detachable native OS window (`Detach tab`), and zero-OpenGL pure-Win32 fullscreen host.
  - **Pure-Rust IronRDP** *(fallback)*: Built-in pure-Rust RDP 6.1 client with 60 FPS dirty-rect coalescing.
  - **External `mstsc.exe` launcher**.
- **FerrumDesk (FDP v1, Linux Remote Desktop)**:
  - Native pure-Rust client for [FerrumDesk](https://github.com/wolfmarine2/FerrumDesk) (`ferrumd`) supporting **SSH `--stdio` tunnel** (zero extra firewall ports, inherits SSH auth/JumpHosts/proxies + optional automatic `ferrumd` binary upload to `/tmp/ferrumd`) and **Direct TCP (`:14900`)** with BLAKE3 challenge-response auth and SOCKS5/SOCKS4/HTTP proxy dialing.
  - Content-adaptive hybrid tile decoding (`SolidFill`/`QOI`/`LZ4`/`Zstd`/`JPEG`/`Raw`), `FrameAck` pacing, dynamic resize (`ResizeRequest` + auto-fit), multi-monitor switching, live quality/FPS switching, hardware cursor overlay, dual-code keyboard (X11 KeySym + Linux evdev), direct UTF-8 CJK/IME text injection, bidirectional clipboard sync, and live server telemetry (`FPS` / `kbps`).
- **Local Shells & WSL2 (`portable-pty` ConPTY)**: Auto-discovers PowerShell 7, Windows PowerShell, CMD, Git Bash, and installed WSL2 Linux distributions.
- **VNC (RFB 3.8)**, **Telnet (RFC 854 + NAWS)**, and **Serial COM (`serialport`)**.

### Built-in Operations Toolbox & Encrypted Vault
- **Built-in Remote Code Editor & Diff Viewer**: Double-click any remote file in SFTP to edit, preview line-by-line diff, and save back over SFTP with `Ctrl+S`.
- **Encrypted Credential Vault**: SQLite + Windows **DPAPI** auto-unlock + optional **Argon2id + AES-256-GCM** master password protection + **Portable Mode** (place an empty `portable.flag` file beside `FerrumTerm.exe`).
- **Command Macros**, **SSH Key Generator (Ed25519 / RSA)**, **Built-in HTTP Static File Server**, **Async TCP Port Scanner**, **Wake-on-LAN**, and **X11 Sidecar Manager (VcXsrv / Xming)**.

---

## Repository Structure

```text
ferrumterm/
├── crates/
│   ├── ferrumterm-app/      # Pure-Rust native Windows GUI binary (FerrumTerm.exe)
│   ├── core-types/          # Shared domain models, protocol & proxy definitions
│   ├── vault-store/         # SQLite + DPAPI / Argon2id + AES-256-GCM vault & importers
│   ├── terminal-pipeline/   # Streaming ANSI syntax highlighter, CWD extractor & logger
│   ├── proto-pty/           # Windows ConPTY & local/WSL2 shell discovery
│   ├── proto-ssh/           # Pure-Rust SSHv2, JumpHost, SOCKS5/4/HTTP proxy, SFTP/SCP, Tunnels
│   ├── proto-rdp/           # Native GPU mstscax ActiveX host, Win32 fullscreen & IronRDP
│   ├── proto-fdp/           # Pure-Rust FerrumDesk (FDP v1) client over SSH --stdio & TCP
│   ├── proto-legacy/        # Pure-Rust VNC (RFB 3.8), Telnet & Serial COM
│   └── net-tools/           # SSH KeyGen, HTTP daemon, TCP Port Scanner, WoL, X11 sidecar
├── assets/                  # Application icon resources
├── docs/                    # Architecture & technical design docs
├── scripts/                 # Windows helper scripts (build & dev)
└── .github/                 # GitHub Actions CI & issue/PR templates
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for detailed architecture and crate diagrams.

---

## Building from Source

### Prerequisites
- Windows 10 / 11 (x64)
- Rust toolchain (`stable-x86_64-pc-windows-gnu` with MinGW-w64 `gcc`/`windres`, or `stable-x86_64-pc-windows-msvc`)

### Build & Run
```bat
git clone https://github.com/wolfmarine2/ferrumterm.git
cd ferrumterm

:: Run all unit & Windows COM integration tests
cargo test --workspace

:: Build single-file optimized release executable -> release\FerrumTerm.exe
scripts\build-release.cmd

:: Or run directly in dev mode
scripts\run-dev.cmd
```

### Portable Mode
Create an empty `portable.flag` file in the same directory as `FerrumTerm.exe`. All configuration and encrypted vault data will be stored locally in `./data/ferrumterm.db` instead of `%APPDATA%\FerrumTerm\`.

---

## Contributing

Contributions, bug reports, and feature requests are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the [MIT License](LICENSE).
