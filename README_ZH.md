# FerrumTerm

[English](README.md) | **简体中文**

[![CI](https://github.com/wolfmarine2/ferrumterm/actions/workflows/ci.yml/badge.svg)](https://github.com/wolfmarine2/ferrumterm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-100%25%20纯原生-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6.svg)](#从源码编译)

**FerrumTerm** 是一款 **100% 纯 Rust 原生开发的 Windows 全能远程运维终端与工具箱**——零 Electron、零 WebView2、零 Node.js、零外部第三方 DLL，编译后输出单文件独立绿色程序 `FerrumTerm.exe`。

---

## 核心特性

### 100% 纯 Rust 原生桌面体验
- **无浏览器内核负担**：基于 `eframe` / `egui` OpenGL GPU 加速渲染，原生调用 Windows 微软雅黑 + Cascadia Mono / Consolas 字体，支持 Per-Monitor HiDPI 高分屏锐利显示。
- **多级主机群组树 & 原生右键菜单**：支持无限级群组/子群组管理、搜索过滤、一键展开/折叠；支持 JSON 导入导出、OpenSSH `~/.ssh/config` 导入及第三方 INI 书签文件导入。
- **1 / 2 竖 / 2 横 / 4 宫格分屏 + 群发广播 (MultiExec)**：支持多终端同步键盘输入与命令宏批量执行。
- **多显示器跨屏与全屏优化**：内置混合 DPI 跨屏拖动平滑处理，以及支持任意主/副显示器的原生无边框全屏。

### 全协议纯 Rust 协议栈
- **SSHv2 (`russh`)**：
  - 支持密码、OpenSSH 私钥、键盘交互（Keyboard-Interactive）认证。
  - 支持多级递归**跳板机 (JumpHost)**（`direct-tcpip`）。
  - **支持代理连接**：纯 Rust 原生实现 **SOCKS5**（含用户名密码鉴权与远程 DNS）、**SOCKS4 / SOCKS4a**、**HTTP CONNECT**（Basic 鉴权）代理，全链路自动覆盖终端、SFTP、监控栏、跳板机与端口转发隧道。
  - **复用 SFTP + 自动 SCP 降级**：支持跟随终端目录（OSC 7 / OSC 9;9 / 提示符路径提取）、上传下载、新建目录、重命名、chmod 与删除。
  - **远程 Linux 资源监控栏**：复用 SSH 主连接实时采集 CPU、内存、磁盘、网络收发速率、Load 与 Uptime。
  - **SSH 隧道（`-L` / `-R` / `-D SOCKS5`）**与 **X11 图形转发**反向通道代理。
- **原生 GPU RDP 远程桌面（三引擎）**：
  - **原生 GPU 嵌入 (`mstscax.dll`)** *(默认)*：零卡顿硬件渲染、单一原生鼠标光标、自动匹配本机显示器 DPI 字体缩放（`DesktopScaleFactor`）、窗口缩放自动适配分辨率、聚焦时远程快捷键直通（`Win+D`/`Win+E`/`Win+R`/`Alt+Tab`）、独立弹出窗口（Detach tab）及零 OpenGL 纯 Win32 无黑屏全屏宿主窗口。
  - **纯 Rust IronRDP** *(备选)*：内置 RDP 6.1 压缩与 60FPS 脏矩形合并。
  - **外部 `mstsc.exe` 启动**。
- **FerrumDesk (FDP v1，Linux 远控桌面)**：
  - 100% 纯 Rust 原生接入 [FerrumDesk](https://github.com/wolfmarine2/FerrumDesk) (`ferrumd`)，支持 **SSH `--stdio` 隧道模式**（免开额外端口、完整复用 SSH 密码/私钥/跳板机/SOCKS5/4/HTTP 代理，支持自动发现远端 `ferrumd` 或一键上传本地 `ferrumd` 到 `/tmp/ferrumd`）与 **TCP 直连模式（默认 `:14900`）**（支持 BLAKE3 挑战-响应 Token 认证及代理拨号）。
  - 支持内容自适应混合瓦片解码（`SolidFill`/`QOI`/`LZ4`/`Zstd`/`JPEG`/`Raw`）、`FrameAck` 帧率流控、动态窗口自适应分辨率、多显示器切换、实时画质/帧率切换、原生硬件光标叠加、X11 KeySym + Linux evdev 双码键盘、中文 IME UTF-8 直输、双向剪贴板同步及实时 `FPS`/`kbps` 状态栏。
- **本地终端 & WSL2 (`portable-pty` ConPTY)**：自动发现 PowerShell 7、Windows PowerShell、CMD、Git Bash 及已安装的 WSL2 Linux 发行版。
- **VNC (RFB 3.8)**、**Telnet (RFC 854 + NAWS)**、**串口 COM (`serialport`)**。

### 内置运维工具箱 & 加密保险库
- **内置远程文本编辑器 & Diff 对比**：在 SFTP 中双击远程文件直接编辑，支持行级 Diff 差异对比与 `Ctrl+S` 回写保存。
- **本地加密凭证保险库**：SQLite + Windows **DPAPI** 自动解锁 + 可选 **Argon2id + AES-256-GCM** 主密码锁定 + **便携模式**（在 `FerrumTerm.exe` 同目录放置空文件 `portable.flag` 即可启用）。
- **命令宏自动化**、**SSH 密钥生成器 (Ed25519 / RSA)**、**内置 HTTP 静态文件服务器**、**异步 TCP 端口扫描器**、**Wake-on-LAN 远程唤醒**、**X11 服务侧车管理 (VcXsrv / Xming)**。

---

## 目录结构

```text
ferrumterm/
├── crates/
│   ├── ferrumterm-app/      # 纯 Rust 原生 Windows GUI 入口 (FerrumTerm.exe)
│   ├── core-types/          # 共享数据模型、协议与代理定义
│   ├── vault-store/         # SQLite + DPAPI / Argon2id + AES-256-GCM 凭证库与配置导入
│   ├── terminal-pipeline/   # 终端流式语法高亮、OSC 7/9;9 路径提取与会话日志
│   ├── proto-pty/           # Windows ConPTY 与本地 Shell / WSL2 自动发现
│   ├── proto-ssh/           # 纯 Rust SSHv2、跳板机、SOCKS5/4/HTTP 代理、SFTP/SCP、隧道
│   ├── proto-rdp/           # 原生 GPU mstscax 宿主、纯 Win32 全屏与 IronRDP 引擎
│   ├── proto-fdp/           # 纯 Rust FerrumDesk (FDP v1) 客户端（SSH --stdio 隧道 & TCP 直连）
│   ├── proto-legacy/        # 纯 Rust VNC (RFB 3.8)、Telnet 与串口 COM
│   └── net-tools/           # SSH 密钥生成、HTTP 服务、端口扫描、WoL、X11 管理
├── assets/                  # 应用图标资源
├── docs/                    # 系统架构与设计文档
├── scripts/                 # Windows 一键编译与开发脚本
└── .github/                 # GitHub Actions CI 工作流与 Issue/PR 模板
```

详细架构设计请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

---

## 从源码编译

### 环境要求
- Windows 10 / 11 (x64)
- Rust 工具链（`stable-x86_64-pc-windows-gnu` + MinGW-w64 `gcc`/`windres`，或 `stable-x86_64-pc-windows-msvc`）

### 编译与运行
```bat
git clone https://github.com/wolfmarine2/ferrumterm.git
cd ferrumterm

:: 运行全工作区单元测试与 Windows COM 集成测试
cargo test --workspace

:: 一键编译单文件 Release 可执行程序 -> release\FerrumTerm.exe
scripts\build-release.cmd

:: 开发模式启动
scripts\run-dev.cmd
```

---

## 参与贡献与开源协议

欢迎提交 Issue 与 Pull Request，请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。
本项目基于 [MIT License](LICENSE) 开源。
