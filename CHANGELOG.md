# Changelog

All notable changes to **FerrumTerm** are documented in this file.

## [0.1.16] - 2026-12-15

### Fixed
- **RDP 连接导致本机鼠标卡死 / 玩游戏突然卡顿**：彻底解决嵌入式 `mstscax.dll` 在 Windows 本地与游戏并发时的输入与渲染干扰。
  - 同时注销 winit 未使用的键盘（`0x01/0x06`）与鼠标（`0x01/0x02`）Raw Input 注册，避免 1000Hz–8000Hz 高回报率游戏鼠标触发 `WM_INPUT` / OpenGL 重绘风暴及与 `mstscax` 冲突。
  - 所有 `OnFrameWindowActivate(true)` / `SetFocus(IHWindowClass)` 严格限制仅在宿主窗口位于非最小化前台时执行；失焦（`WM_ACTIVATE(WA_INACTIVE)` / `WM_ACTIVATEAPP(FALSE)`）强制释放 `IHWindowClass` 焦点确保 `mstscax` 立即卸载全局 `WH_KEYBOARD_LL` 钩子，修饰键复位改为仅按住修饰键时异步触发。
  - 关闭 `GrabFocusOnConnect`、`RelativeMouseMode`、`EnableSuperPan` 及未使用的 USB/PnP/SmartCard/打印机/串口/磁盘重定向，启用 `RemoteDesktop_SuppressWhenMinimized = 2`，默认 `KeyboardHookMode` 调整为 `2`（仅全屏远程，与系统 `mstsc.exe` 一致）。
  - 后台/最小化期间延迟处理游戏触发的 `WM_DISPLAYCHANGE` 与自动适配分辨率，最小化时隐藏 `clip_hwnd` 暂停 GDI 渲染，移除同步 `RDW_UPDATENOW` 阻塞，并跳过非前台 SSH 监控的后台 OpenGL 重绘。
- **SSH 终端 `Ctrl` / `Shift` / `Alt` 组合键失效**：
  - 将终端自定义 `focus_id` 注册进 egui `used_ids`（`ui.interact(rect, focus_id, ...)`），防止 egui 0.38 每帧清除焦点导致所有按键事件丢失。
  - 补全 `Ctrl+A..Z`、`Ctrl+[@\[\\\]^_]`、`Ctrl+Space`、`Ctrl+Shift+C/V`、`Shift+Tab`（`ESC [ Z`）、`Alt+字符` 及完整 xterm 修饰键编码（方向键 / Home / End / Insert / Delete / PageUp / PageDown / F1–F12），并禁用 `zoom_with_keyboard` 避免 `Ctrl+-` / `Ctrl+0` 缩放窗口。

## [0.1.15] - 2026-12-10

### Fixed
- **远程快捷键丢失（Ctrl+C / Ctrl+V / Tab / 方向键 / Esc 无效）**：两个客户端根因。
  - eframe 默认开启 `clipboard_shortcuts`，egui-winit 会把 Ctrl+C/X/V 直接转成 `Copy/Cut/Paste` 事件并吞掉按键，远程桌面永远收不到这些键。现全局关闭该选项，远程面板收到真实按键；图形面板原有的 Ctrl+V 剪贴板同步与 `Paste` 处理继续负责粘贴。
  - egui 默认把 Tab / 方向键 / Esc 用于本地焦点导航：图形画布没有焦点锁，按 Tab 会把焦点移走，之后所有按键都被丢弃。现给图形画布与终端画布设置全量焦点锁（`EventFilter`），这些键保留给远程 / shell。
  - 终端保留经典 Ctrl+C（有选中=复制、无选中=SIGINT）与 Ctrl+V 粘贴行为；远程面板持有键盘时 Esc 不再误关本地弹窗。
  - 新增回归测试：无焦点锁时 Tab 会移走焦点（旧行为），有焦点锁时画布保持焦点且仍收到 Tab 事件。

## [0.1.14] - 2026-12-09

### Fixed
- **H.264 视频画面错位**：OpenH264 解码器输出的每张图像行尾带填充（行跨度 = 宽度 + 64，任何分辨率都如此），客户端此前按紧密排列的行读取，导致每一行都漂移进相邻行、亮度和色度对不齐——画面是乱的，但上报的尺寸是对的，所以旧测试查不出来。随 `fdp-protocol` v0.1.12 修复，并在 4 种分辨率下用逐像素回归测试验证。

### Improved
- **视频帧零拷贝上屏**（4K 每帧给 UI 线程省下约 10 ms）：
  - 此前一帧 4K 画面要经过：读线程 `to_vec`（8.3 ms）→ UI 线程 `copy_from_slice`（2.0 ms）→ `ColorImage::from_rgba_premultiplied`（8.1 ms）→ 上传。以上均为本机实测。
  - 现在解码直接写入**循环使用的帧缓冲池**，再由**原生 GL 纹理**直接上传，UI 线程只剩驱动那一次上传。
  - 实测发现新分配一块 31 MiB 缓冲要 6.3 ms 缺页开销，比拷贝进常驻缓冲（2.0 ms）更贵，所以用缓冲池而不是“每帧新分配”。
  - 原生纹理在标签页之间复用：egui 只在程序退出时才释放注册的纹理，不复用的话每关一个 4K 视频标签页就常驻 33 MiB 显存。
- **UI 来不及时丢旧帧**：多帧在队列里堆积时只转发最新的一帧，旧帧的缓冲直接归还；此前会把每一帧都排队显示，越积越延迟。
- **状态栏显示服务端编码器**：视频模式下显示 `NVENC 硬件编码` / `VA-API 硬件编码` / `x264 软件编码` / `OpenH264 软件编码`，一眼可知会话是否跑在 GPU 上；瓦片模式仍显示 `脏N%`。

> 需同步升级服务端至 **[FerrumDesk v0.1.12](https://github.com/wolfmarine2/FerrumDesk/releases/tag/v0.1.12)**（GPU 硬件编码 NVENC / VA-API、`ferrumd` 的 SIGTERM 修复）。

## [0.1.13] - 2026-12-09

### Changed
- **H.264 解码切换到 OpenH264**：随 `fdp-protocol` 升级，H.264 编解码由纯 Rust `rusty_h264` 换成 Cisco **OpenH264**（BSD-2）。服务端编码实测 **199.7ms → 17.6ms（11.3×）**，码流小约 7 倍；客户端解码同步受益。
- **视频模式成为服务端默认**（`--video h264`），瓦片路径仍可用 `--video tiles` 保留（文字像素级锐利、带宽最低）。
- **服务端帧确认窗口放宽**（视频模式 6–12 帧在途）：1080p **29.4 → 52.3 FPS**，1440p **17.5 → 32.9 FPS**。

> 需同步升级服务端至 **[FerrumDesk v0.1.11](https://github.com/wolfmarine2/FerrumDesk/releases/tag/v0.1.11)**。

## [0.1.12] - 2026-12-09

### Fixed
- **4K FDP Sessions Stuck at ~6 FPS — Client Decode Was the Bottleneck**:
  - Incoming tiles were decoded **serially**. A 4K full-frame update carries ~1400 JPEG tiles and measured **106 ms/frame** on an 8-core machine, which alone caps the session near 14 FPS — no server-side speedup could help. Tiles are now decoded in parallel with rayon and the BGRA→RGBA channel swap is folded into the same pass: measured **106 ms → 34 ms (3.1×)**.
  - Combined with FerrumDesk v0.1.10 (server now derives damage rectangles from a frame diff instead of re-hashing every 4K tile, 4.73 ms → 0.17 ms per frame), 4K sessions should no longer be decode-bound. Upgrade both ends.

## [0.1.11] - 2026-12-09

### Added
- **FDP 状态栏性能诊断**：状态栏 FPS 旁新增服务端实时指标——`抓X.Xms 编X.Xms · 脏N%`（平均抓取耗时、编码耗时、脏瓦片占比），无需 SSH 登录即可判断帧率瓶颈在抓取、编码还是内容本身静止。

## [0.1.10] - 2026-12-09

### Improved
- **FerrumDesk 默认帧率 30 → 60 FPS**：新会话与默认配置的目标帧率由 30 提升至 60 FPS（会话表单默认值同步更新）。此前默认 30 FPS 是"帧数很低"的直接原因——服务端按客户端请求节流。已保存的旧会话仍保留原值，可在会话设置或工具栏 FPS 按钮（30→60→120→160 循环）调整。

## [0.1.9] - 2026-12-09

### Fixed
- **FerrumDesk 键盘无法输入（图形面板焦点）**:
  - 图形远程桌面面板此前只有在点击画布后才获得键盘焦点，且点击不会把所在窗格设为键盘活动窗格——分屏/切换标签后按键会落入终端窗格或被丢弃。现在活动图形面板在无其他焦点持有者时**自动获取键盘焦点**（与终端面板行为一致），点击画布同时更新 `focused_pane`，连接后即可直接打字。
- **配套服务端卡顿修复**：需同步升级 **[FerrumDesk v0.1.6](https://github.com/wolfmarine2/FerrumDesk/releases/tag/v0.1.6)**——H.264 软编改为 `--video h264` 显式开启，默认恢复 rayon 并行瓦片流（低 CPU、文字锐利），消除 v0.1.5 默认软编导致的逐帧卡顿。

## [0.1.8] - 2026-12-09

### Added
- **FerrumDesk H.264 Video Stream (FDP 1.1)**:
  - `proto-fdp` now negotiates `VIDEO_STREAM_H264` + `CodecId::H264` and receives the new `VideoFrame` message, decoding complete Annex-B access units with the pure-Rust `rusty_h264` decoder (via `fdp-protocol::codec::H264Decoder`) and sending paced `FrameAck`s.
  - Decoded whole-frame RGBA is blitted into `GraphicalFramebuffer` with a full dirty-texture upload; tile (`FrameUpdate`) rendering remains fully supported and is used automatically whenever the server falls back or an older `ferrumd` is detected.
  - Requires companion server **[FerrumDesk v0.1.5](https://github.com/wolfmarine2/FerrumDesk/releases/tag/v0.1.5)** for H.264 streaming; older servers continue to work over the hybrid tile path.

## [0.1.7] - 2026-12-08

### Added & Improved
- **High-Refresh FerrumDesk (FDP v1) Support up to 165 FPS**:
  - Raised the FDP frame rate limit (`FDP_MAX_FPS`) across `proto-fdp`, session settings, and SSH `--stdio` launch flags from `120` to `165` FPS (supporting 144 / 160 / 165 Hz monitors).
  - Upgraded the live FDP toolbar FPS button to cycle `30 → 60 → 120 → 160 FPS` via `QualityHint` without reconnecting.
  - Added dirty-rect bounding-box tracking (`GraphicalFramebuffer`) and `ColorImage::from_rgba_premultiplied` + `TextureHandle::set_partial` partial GPU texture uploads, eliminating full-screen per-frame texture re-uploads at 160 FPS.
  - Adapted FDP pointer move cadence to `target_fps` (~`6.25ms` / 160 Hz at 160 FPS) while deduplicating stationary pointer coordinates to reduce remote D-Bus traffic.

## [0.1.6] - 2026-12-08

### Fixed
- **FerrumDesk (FDP v1) Concurrent Frame/Input Stream Desync (`proto-fdp`)**:
  - Decoupled the FDP client session loop into dedicated full-duplex Reader, Writer, and Command-Pump Tokio tasks so `read_message` (`read_exact`) is never cancelled mid-frame by concurrent `PointerMove` / keyboard events inside `tokio::select!`, eliminating `invalid FDP frame magic` disconnects during active mouse movement.
  - Added `fdp_concurrent_chunked_frames_and_input_never_desyncs_magic` stress regression test.
- **Wayland / DRM Double Mouse Cursor & Fullscreen Edge Pointer Handling (`rdp_view`)**:
  - Automatically hid the local Windows cursor over active Wayland / DRM embedded-cursor FerrumDesk streams (restoring it immediately when leaving the canvas, opening a modal/popup, or disconnecting) so only the single native remote cursor is shown, and tightened FDP pointer move cadence to `12ms`.
  - Switched background `outer_rect` allocation to `Sense::empty()` and honored `hover_pos().or_else(|| interact_pointer_pos())` so pointer moves and drags right up to the 1px right/bottom fullscreen edges never drop.

## [0.1.5] - 2026-12-08

### Added
- **Native FerrumDesk (FDP v1) Linux Remote Desktop Protocol**:
  - Added full pure-Rust `ProtocolKind::FerrumDesk` client (`proto-fdp`) supporting both **SSH `--stdio` tunnel** (with SFTP/exec auto-upload of local `ferrumd`, jump hosts, and proxy tunneling) and **Direct TCP (`--listen`, default port 14900)** with **BLAKE3 challenge-response** authentication.
  - Hybrid tile decoding (SolidFill, QOI, LZ4, Zstd, JPEG) with `FrameAck` backpressure pacing, live quality/FPS/keyframe/multi-monitor controls, clipboard sync, and CJK IME text injection.
  - Added a live **「诊断」** drawer displaying remote backend/DE/display-server metadata, streamed `ferrumd` stderr logs (SSH mode), persisted server `ErrorNotice` diagnostics (TCP & SSH), automatic all-black-frame helper banner, multi-line copyable error banner, and first-time Wayland GNOME/KDE authorization hints.

### Fixed
- **RDP Fullscreen & Detached Windows (`mstscax`)**:
  - Eliminated a `RefCell` re-entrancy borrow bug in `proto-rdp::native_win` that prevented native GPU embedded RDP tabs from entering fullscreen or detaching cleanly.
- **Physical Linux Desktop Resolution Preservation (FDP)**:
  - Stopped requesting `1920×1080` handshake resize for non-virtual FerrumDesk sessions (`initial_width=0, initial_height=0`) and enabled `auto_fit` by default only for `VIRTUAL_DISPLAY` sessions so physical Linux monitors keep their native resolution.

## [0.1.4] - 2026-12-07

### Fixed
- **Multi-Session RDP White Screen & Cross-Session Interference**:
  - Switched embedded `MsTscAx` extended property `EnableHardwareMode` to `false` (multi-instance-safe GDI/DWM presenter) to prevent DirectX/DirectComposition swapchain contention and pure white screens when opening 2+ concurrent RDP sessions inside the OpenGL host window.
  - Restricted `ensure_clip_siblings_proc` to direct children of `main_hwnd` (`GetParent(child) == Ok(main_hwnd)`), preventing newly opened RDP sessions from mutating `WS_CLIPSIBLINGS` on existing RDP sessions' internal `OPWindowClass` / `IHWindowClass` windows.
  - Removed the destructive `Reconnect(w, h)` fallback inside `fit_display_on_ui_thread` and gated dynamic `UpdateSessionDisplaySettings` on visible + live `IHWindowClass`, preventing mid-logon interruptions that could wedge remote Windows `Remote Desktop Configuration` (`SessionEnv`).
  - Converted `sync_native_rdp_hwnds` to a strict two-pass hide-then-show pipeline, hid overlapping single-pane RDP controls before creating a new session, added `RedrawWindow(RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW)` on visibility restore, and guarded `WM_ACTIVATE` focus restoration in split-pane mode.

## [0.1.3] - 2026-12-06

### Added
- **Full Export & Import Backup Suite (`Export` / `Import` Modals)**:
  - Prominent **`↓ 导入`** / **`↑ 导出`** buttons in the Hosts sidebar header, folder right-click menu (`↑ 导出此群组...`), Toolbox panel, and Welcome dashboard.
  - Export all configurations (folders, sessions, SSH tunnels, macros, jump host links) or a single folder subtree, with optional **Argon2id + AES-256-GCM password-encrypted credentials** for secure cross-machine migration (or password-free plain JSON for team sharing).
  - Auto-detecting Import modal with instant content preview supporting **FerrumTerm JSON (`v1`/`v2`)**, **INI bookmarks (`.mxtsessions` / `.ini`)**, and one-click **`~/.ssh/config`** import, plus conflict resolution policies (**Skip duplicates**, **Overwrite existing**, **Keep both**).
- **Hierarchical Full-Path Folder Selectors**:
  - Display full tree-ordered paths (e.g., `[群组] 公司 / wireguard`, `[群组] 私人 / 本地`) across **Session Edit/Create**, **Folder Create/Rename** (with descendant cycle guard), **Move Session**, and **Export Scope** selectors so nested same-name groups are always clearly distinguishable.

### Fixed
- **Nested Same-Name Folder Deduplication on Import**: Matched imported folders (both JSON and `.mxtsessions` INI) strictly by full hierarchical path instead of leaf name, preventing nested same-name folders (such as `公司\本地` and `私人\本地`) from merging together.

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
