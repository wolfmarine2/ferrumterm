#![cfg(windows)]

use anyhow::{anyhow, Result};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, OnceLock,
};
use uuid::Uuid;
use windows::Win32::Foundation::{
    BOOL, COLORREF, HWND, LPARAM, LRESULT, RECT, VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect,
    GetMonitorInfoW, InvalidateRect, MonitorFromRect, MonitorFromWindow, RedrawWindow,
    SelectObject, SetBkMode, SetTextColor, DT_CENTER, DT_LEFT, DT_SINGLELINE, DT_VCENTER, HBRUSH,
    MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE,
    TRANSPARENT,
};
use windows::Win32::System::Com::{
    IDispatch, DISPATCH_FLAGS, DISPATCH_METHOD, DISPATCH_PROPERTYGET, DISPATCH_PROPERTYPUT,
    DISPPARAMS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Ole::{
    IOleInPlaceActiveObject, OleInitialize, DISPID_PROPERTYPUT,
};
use windows::Win32::System::Variant::{
    VariantClear, VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_BOOL, VT_BSTR, VT_I4, VT_UI4,
};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::Ime::{
    ImmAssociateContextEx, ImmGetContext, ImmReleaseContext, HIMC, IACE_CHILDREN, IACE_DEFAULT,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetFocus, SetActiveWindow, SetFocus, VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN,
    VK_SHIFT,
};
use windows::Win32::UI::Input::{RegisterRawInputDevices, RAWINPUTDEVICE, RIDEV_REMOVE};
use windows::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, CreateWindowExW, DefWindowProcW, DestroyWindow, EnumChildWindows,
    GetClientRect, GetForegroundWindow, GetParent, GetWindowLongPtrW, GetWindowPlacement,
    GetWindowRect, IsChild, IsIconic, IsZoomed, MoveWindow, PostMessageW, RegisterClassW,
    SetForegroundWindow, SetParent, SetWindowLongPtrW, SetWindowPlacement, SetWindowPos,
    ShowWindow, CS_HREDRAW, CS_VREDRAW, DLGC_WANTALLKEYS, GWL_EXSTYLE, GWL_STYLE, GWLP_USERDATA,
    GWLP_WNDPROC, HWND_TOP, MA_ACTIVATE, MSG, SIZE_MINIMIZED, SWP_FRAMECHANGED, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, SW_MAXIMIZE,
    SW_RESTORE, SW_SHOW, SW_SHOWNOACTIVATE, WA_ACTIVE, WA_INACTIVE, WINDOWPLACEMENT, WM_ACTIVATE,
    WM_ACTIVATEAPP, WM_APP, WM_CLOSE, WM_DISPLAYCHANGE, WM_DPICHANGED, WM_ENTERSIZEMOVE,
    WM_EXITSIZEMOVE, WM_GETDLGCODE, WM_KEYFIRST, WM_KEYLAST, WM_LBUTTONDOWN, WM_MBUTTONDOWN,
    WM_MOUSEACTIVATE, WM_MOUSEMOVE, WM_PAINT, WM_RBUTTONDOWN, WM_SETFOCUS, WM_SIZE, WNDCLASSW,
    WNDPROC, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_CLIENTEDGE,
    WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_EX_STATICEDGE, WS_EX_WINDOWEDGE, WS_MAXIMIZE,
    WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_OVERLAPPEDWINDOW, WS_POPUP, WS_SYSMENU, WS_TABSTOP,
    WS_THICKFRAME, WS_VISIBLE,
};
use windows_core::{BSTR, GUID, HRESULT, IUnknown, Interface, PCWSTR};

type FnAtlAxWinInit = unsafe extern "system" fn() -> i32;
type FnAtlAxCreateControlEx = unsafe extern "system" fn(
    lpsz_name: *const u16,
    h_wnd: HWND,
    p_stream: *mut c_void,
    pp_unk_container: *mut *mut c_void,
    pp_unk_control: *mut *mut c_void,
    iid_sink: *const GUID,
    punk_sink: *mut c_void,
) -> HRESULT;

/// Official COM IID for IMsRdpExtendedSettings: {302D8188-0052-4807-806A-362B628F9AC5}
const IID_IMS_RDP_EXTENDED_SETTINGS: GUID =
    GUID::from_u128(0x302D8188_0052_4807_806A_362B628F9AC5);

/// Official COM IID for IMsRdpClientNonScriptable: {2F079C4C-87B2-4AFD-97AB-20CDB43038AE}
const IID_IMS_RDP_CLIENT_NON_SCRIPTABLE: GUID =
    GUID::from_u128(0x2F079C4C_87B2_4AFD_97AB_20CDB43038AE);

#[repr(C)]
struct IMsRdpClientNonScriptableVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    // IMsTscNonScriptable (10 methods, slots 3..=12, byte offsets 24..=96)
    _tsc_slots: [*const c_void; 10],
    // IMsRdpClientNonScriptable::NotifyRedirectDeviceChange (slot 13, byte offset 104)
    _notify_redirect_device_change: *const c_void,
    // IMsRdpClientNonScriptable::SendKeys (slot 14, byte offset 112)
    send_keys: unsafe extern "system" fn(*mut c_void, i32, *const i16, *const i32) -> HRESULT,
}

/// Builds the 32-bit WM_KEYUP lParam layout expected by IMsRdpClientNonScriptable::SendKeys.
fn build_rdp_key_up_lparam(scancode: u8, extended: bool) -> i32 {
    let mut lp: u32 = 1u32 // repeat count = 1
        | ((scancode as u32) << 16)
        | (1u32 << 30) // previous state = down
        | (1u32 << 31); // transition state = up
    if extended {
        lp |= 1u32 << 24;
    }
    lp as i32
}

/// Releases any stuck remote Shift / Ctrl / Alt / Win modifier states via
/// IMsRdpClientNonScriptable::SendKeys without disconnecting the RDP session.
unsafe fn reset_rdp_modifiers_inner(disp: &IDispatch) -> Result<()> {
    let raw_unk: *mut c_void = disp.as_raw();
    let vtbl = *(raw_unk as *const *const IMsRdpClientNonScriptableVtbl);
    let mut ns_ptr: *mut c_void = std::ptr::null_mut();
    let qi_hr = ((*vtbl).query_interface)(raw_unk, &IID_IMS_RDP_CLIENT_NON_SCRIPTABLE, &mut ns_ptr);
    if qi_hr.is_err() || ns_ptr.is_null() {
        return Err(anyhow!(
            "QueryInterface(IMsRdpClientNonScriptable) failed: 0x{:08x}",
            qi_hr.0
        ));
    }

    let key_ups: [i16; 8] = [VARIANT_TRUE.0; 8];
    let key_data: [i32; 8] = [
        build_rdp_key_up_lparam(0x2A, false), // Left Shift
        build_rdp_key_up_lparam(0x36, false), // Right Shift
        build_rdp_key_up_lparam(0x1D, false), // Left Ctrl
        build_rdp_key_up_lparam(0x1D, true),  // Right Ctrl
        build_rdp_key_up_lparam(0x38, false), // Left Alt
        build_rdp_key_up_lparam(0x38, true),  // Right Alt
        build_rdp_key_up_lparam(0x5B, true),  // Left Win
        build_rdp_key_up_lparam(0x5C, true),  // Right Win
    ];

    let ns_vtbl = *(ns_ptr as *const *const IMsRdpClientNonScriptableVtbl);
    let hr = ((*ns_vtbl).send_keys)(ns_ptr, key_data.len() as i32, key_ups.as_ptr(), key_data.as_ptr());
    let _ = ((*ns_vtbl).release)(ns_ptr);
    if hr.is_err() {
        return Err(anyhow!(
            "IMsRdpClientNonScriptable::SendKeys failed: 0x{:08x}",
            hr.0
        ));
    }
    Ok(())
}

/// Unregisters winit's unused process-wide Raw Input Keyboard (HID 0x01/0x06) and
/// Mouse (HID 0x01/0x02) registrations so:
/// 1. High-polling-rate gaming mice (1000Hz–8000Hz) do not flood winit's hidden
///    `thread_msg_target` with WM_INPUT / DeviceEvent::MouseMotion storms and trigger
///    redundant eframe OpenGL SwapBuffers on the UI thread (which mstscax.dll couples to
///    its IHWindowClass input thread via AttachThreadInput!).
/// 2. Embedded mstscax.dll has uncontested process-wide Raw Input ownership.
/// egui/eframe receives all pointer and keyboard events via standard WM_MOUSEMOVE /
/// WM_LBUTTONDOWN / WM_MOUSEWHEEL / WM_KEYDOWN / WM_CHAR (FerrumTerm never uses
/// egui::Event::MouseMoved raw deltas or DeviceEvent::Key).
pub fn disable_winit_raw_input() {
    unsafe {
        // Remove keyboard & mouse independently so a failure on one never blocks the other.
        let kbd = [RAWINPUTDEVICE {
            usUsagePage: 0x01, // HID_USAGE_PAGE_GENERIC
            usUsage: 0x06,     // HID_USAGE_GENERIC_KEYBOARD
            dwFlags: RIDEV_REMOVE,
            hwndTarget: HWND::default(),
        }];
        let _ = RegisterRawInputDevices(&kbd, std::mem::size_of::<RAWINPUTDEVICE>() as u32);

        let mouse = [RAWINPUTDEVICE {
            usUsagePage: 0x01, // HID_USAGE_PAGE_GENERIC
            usUsage: 0x02,     // HID_USAGE_GENERIC_MOUSE
            dwFlags: RIDEV_REMOVE,
            hwndTarget: HWND::default(),
        }];
        let _ = RegisterRawInputDevices(&mouse, std::mem::size_of::<RAWINPUTDEVICE>() as u32);
    }
}

/// Backward-compatible alias for [`disable_winit_raw_input`].
pub fn disable_winit_raw_keyboard_input() {
    disable_winit_raw_input();
}

/// Returns true iff `host_hwnd` is the active non-minimized foreground window.
#[inline]
unsafe fn is_host_window_foreground(host_hwnd: HWND) -> bool {
    if host_hwnd.is_invalid() || IsIconic(host_hwnd).as_bool() {
        return false;
    }
    let fg = GetForegroundWindow();
    !fg.is_invalid() && (fg == host_hwnd || IsChild(host_hwnd, fg).as_bool())
}

/// Thread-safe Win32 check: true iff `hwnd_raw` is the active non-minimized foreground window.
pub fn is_window_foreground_on_ui_thread(hwnd_raw: isize) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    unsafe { is_host_window_foreground(HWND(hwnd_raw as *mut c_void)) }
}

/// Thread-safe Win32 check: true iff `hwnd_raw` is currently minimized (`IsIconic`).
pub fn is_window_minimized_on_ui_thread(hwnd_raw: isize) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    unsafe { IsIconic(HWND(hwnd_raw as *mut c_void)).as_bool() }
}

/// Returns true if any physical Shift / Ctrl / Alt / Win modifier key is currently held down.
#[inline]
unsafe fn any_modifier_key_down() -> bool {
    [
        VK_SHIFT.0 as i32,
        VK_CONTROL.0 as i32,
        VK_MENU.0 as i32,
        VK_LWIN.0 as i32,
        VK_RWIN.0 as i32,
    ]
    .into_iter()
    .any(|vk| GetAsyncKeyState(vk) < 0)
}

/// Deactivates an RDP control's OLE frame activation AND guarantees Win32 keyboard focus
/// is released off its `IHWindowClass` subtree so mstscax.dll immediately executes
/// `WM_KILLFOCUS` -> `SuspendKeyboardHook` (`UnhookWindowsHookEx(WH_KEYBOARD_LL)`) and
/// `ReleaseRelativeMouse` (`RegisterRawInputDevices(MOUSE, RIDEV_REMOVE)`).
unsafe fn deactivate_rdp_instance(clip_hwnd: HWND, ipao: Option<&IOleInPlaceActiveObject>) {
    if let Some(ipao) = ipao {
        let _ = ipao.OnFrameWindowActivate(false);
    }
    let focused = GetFocus();
    if !focused.is_invalid()
        && (focused == clip_hwnd || IsChild(clip_hwnd, focused).as_bool())
    {
        let _ = SetFocus(None);
    }
}

/// Deactivates ALL live RDP instances (embedded, detached, and fullscreen) when the entire
/// FerrumTerm process loses foreground (`WM_ACTIVATEAPP(FALSE)`), guaranteeing zero lingering
/// `WH_KEYBOARD_LL` hooks while the user is in another app or local game.
unsafe fn deactivate_all_rdp_instances() {
    let all: Vec<(HWND, Option<IOleInPlaceActiveObject>)> = INSTANCES.with(|cell| {
        let Ok(map) = cell.try_borrow() else {
            return Vec::new();
        };
        map.values()
            .map(|i| (i.clip_hwnd, i.ipao.clone()))
            .collect()
    });
    for (clip, ipao) in all {
        deactivate_rdp_instance(clip, ipao.as_ref());
    }
}

/// Queues a non-blocking remote modifier key-up reset on `target_hwnd` ONLY when a modifier
/// key (Alt/Ctrl/Shift/Win, e.g. Alt+Tab) is actually held at deactivation time, so switching
/// to a local game never stalls `WM_ACTIVATE(WA_INACTIVE)` on synchronous COM `SendKeys`.
unsafe fn post_async_modifier_reset_if_needed(target_hwnd: HWND, runtime_id: Uuid) {
    if !any_modifier_key_down() {
        return;
    }
    PENDING_MODIFIER_RESETS.with(|cell| {
        if let Ok(mut pending) = cell.try_borrow_mut() {
            if !pending.contains(&runtime_id) {
                pending.push(runtime_id);
            }
        }
    });
    let _ = PostMessageW(
        Some(target_hwnd),
        WM_APP_RESET_MODIFIERS,
        WPARAM(0),
        LPARAM(0),
    );
}

unsafe fn drain_pending_modifier_resets() {
    let ids: Vec<Uuid> = PENDING_MODIFIER_RESETS.with(|cell| {
        cell.try_borrow_mut()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default()
    });
    for uid in ids {
        let still_inactive = INSTANCES.with(|cell| {
            cell.try_borrow()
                .ok()
                .and_then(|map| {
                    map.get(&uid).map(|i| {
                        let host = i
                            .fullscreen_hwnd
                            .or(i.detached_hwnd)
                            .unwrap_or(i.main_hwnd);
                        !is_host_window_foreground(host)
                    })
                })
                .unwrap_or(false)
        });
        if still_inactive {
            let _ = reset_rdp_modifiers_on_ui_thread_no_focus(uid);
        }
    }
}

/// Restores default Windows HIMC on an RDP container tree whenever winit's
/// `ImmAssociateContextEx(main_hwnd, NULL, IACE_CHILDREN)` has stripped child IME contexts.
unsafe fn restore_rdp_ime_context(hwnd: HWND, include_children: bool) {
    let flags = if include_children {
        IACE_DEFAULT | IACE_CHILDREN
    } else {
        IACE_DEFAULT
    };
    let _ = ImmAssociateContextEx(hwnd, HIMC::default(), flags);
}

/// Checks whether winit's `ImmAssociateContextEx(main_hwnd, NULL, IACE_CHILDREN)` has wiped
/// our `FerrumTermRdpClip` container's HIMC. If so, immediately restores default HIMC across
/// the RDP subtree. When `clip_hwnd` already has a valid HIMC, this is a no-op so mstscax's
/// own internal IME state on `IHWindowClass` is never disturbed.
#[inline]
unsafe fn ensure_clip_ime_not_wiped(clip_hwnd: HWND) {
    let himc = ImmGetContext(clip_hwnd);
    if himc.is_invalid() {
        restore_rdp_ime_context(clip_hwnd, true);
    } else {
        let _ = ImmReleaseContext(clip_hwnd, himc);
    }
}

#[repr(C)]
struct IMsRdpExtendedSettingsVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    put_property: unsafe extern "system" fn(*mut c_void, *mut u16, *const VARIANT) -> HRESULT,
    get_property: unsafe extern "system" fn(*mut c_void, *mut u16, *mut VARIANT) -> HRESULT,
}

unsafe fn set_extended_property(disp: &IDispatch, name: &str, mut val: VARIANT) -> Result<()> {
    let raw_unk: *mut c_void = disp.as_raw();
    let vtbl = *(raw_unk as *const *const IMsRdpExtendedSettingsVtbl);
    let mut ext_ptr: *mut c_void = std::ptr::null_mut();
    let qi_hr = ((*vtbl).query_interface)(raw_unk, &IID_IMS_RDP_EXTENDED_SETTINGS, &mut ext_ptr);
    if qi_hr.is_err() || ext_ptr.is_null() {
        let _ = VariantClear(&mut val);
        return Err(anyhow!(
            "QueryInterface(IMsRdpExtendedSettings) failed: 0x{:08x}",
            qi_hr.0
        ));
    }

    let ext_vtbl = *(ext_ptr as *const *const IMsRdpExtendedSettingsVtbl);
    let bstr = BSTR::from(name);
    let hr = ((*ext_vtbl).put_property)(ext_ptr, bstr.as_ptr() as *mut u16, &val);
    let _ = ((*ext_vtbl).release)(ext_ptr);
    let _ = VariantClear(&mut val);
    if hr.is_err() {
        return Err(anyhow!(
            "IMsRdpExtendedSettings::put_Property({name}) failed: 0x{:08x}",
            hr.0
        ));
    }
    Ok(())
}

/// Snaps any percentage to a valid MS-RDPEDISP DesktopScaleFactor (100..500).
pub fn snap_rdp_scale(percent: u32) -> u32 {
    const VALID: [u32; 12] = [100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500];
    let mut best = 100;
    let mut best_diff = u32::MAX;
    for v in VALID {
        let d = v.abs_diff(percent);
        if d < best_diff {
            best_diff = d;
            best = v;
        }
    }
    best
}

unsafe fn detect_monitor_scale(hwnd: HWND) -> u32 {
    let dpi = GetDpiForWindow(hwnd);
    if dpi == 0 {
        100
    } else {
        snap_rdp_scale(((dpi as f64) * 100.0 / 96.0).round() as u32)
    }
}

struct AtlApi {
    init: FnAtlAxWinInit,
    create_control_ex: FnAtlAxCreateControlEx,
}

static ATL_API: OnceLock<Result<AtlApi, String>> = OnceLock::new();
static CLASSES_REGISTERED: OnceLock<()> = OnceLock::new();

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn get_atl() -> Result<&'static AtlApi> {
    let res = ATL_API.get_or_init(|| unsafe {
        let name = wide_null("atl.dll");
        let hmod = LoadLibraryW(PCWSTR(name.as_ptr()))
            .map_err(|e| format!("LoadLibraryW(atl.dll) failed: {e}"))?;
        let init_ptr = GetProcAddress(hmod, windows_core::s!("AtlAxWinInit"))
            .ok_or_else(|| "AtlAxWinInit export missing in atl.dll".to_string())?;
        let create_ptr = GetProcAddress(hmod, windows_core::s!("AtlAxCreateControlEx"))
            .ok_or_else(|| "AtlAxCreateControlEx export missing in atl.dll".to_string())?;
        let api = AtlApi {
            init: std::mem::transmute(init_ptr),
            create_control_ex: std::mem::transmute(create_ptr),
        };
        (api.init)();
        Ok(api)
    });
    match res {
        Ok(api) => Ok(api),
        Err(e) => Err(anyhow!("{e}")),
    }
}

fn ensure_window_classes() {
    CLASSES_REGISTERED.get_or_init(|| unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let bg_brush: HBRUSH = CreateSolidBrush(windows::Win32::Foundation::COLORREF(0x00140d09));

        let clip_name = wide_null("FerrumTermRdpClip");
        let clip_wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(clip_wnd_proc),
            hInstance: hinst.into(),
            hbrBackground: bg_brush,
            lpszClassName: PCWSTR(clip_name.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassW(&clip_wc);

        let det_name = wide_null("FerrumTermRdpDetached");
        let det_wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(detached_wnd_proc),
            hInstance: hinst.into(),
            hbrBackground: bg_brush,
            lpszClassName: PCWSTR(det_name.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassW(&det_wc);

        let fs_name = wide_null("FerrumTermRdpFullscreen");
        let fs_wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(rdp_fullscreen_wnd_proc),
            hInstance: hinst.into(),
            hbrBackground: bg_brush,
            lpszClassName: PCWSTR(fs_name.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassW(&fs_wc);
    });
}

const RDP_FS_STRIP_H: i32 = 6;

unsafe fn rdp_fs_bar_height(hwnd: HWND) -> i32 {
    let dpi = GetDpiForWindow(hwnd).max(96) as i32;
    ((30 * dpi) / 96).max(28)
}

fn rdp_fs_button_rects(client_w: i32, bar_h: i32) -> (RECT, RECT, RECT, RECT) {
    let scale = (bar_h as f32) / 30.0;
    let pad = (6.0 * scale).round() as i32;
    let exit_w = (96.0 * scale).round() as i32;
    let hide_w = (76.0 * scale).round() as i32;
    let fit_w = (96.0 * scale).round() as i32;
    let reset_w = (88.0 * scale).round() as i32;
    let exit_rc = RECT {
        left: (client_w - exit_w - pad).max(8),
        top: 4,
        right: (client_w - pad).max(96),
        bottom: bar_h - 4,
    };
    let hide_rc = RECT {
        left: (exit_rc.left - hide_w - pad).max(8),
        top: 4,
        right: (exit_rc.left - pad).max(60),
        bottom: bar_h - 4,
    };
    let fit_rc = RECT {
        left: (hide_rc.left - fit_w - pad).max(8),
        top: 4,
        right: (hide_rc.left - pad).max(60),
        bottom: bar_h - 4,
    };
    let reset_rc = RECT {
        left: (fit_rc.left - reset_w - pad).max(8),
        top: 4,
        right: (fit_rc.left - pad).max(60),
        bottom: bar_h - 4,
    };
    (reset_rc, fit_rc, hide_rc, exit_rc)
}

fn pt_in_rect(rc: &RECT, x: i32, y: i32) -> bool {
    x >= rc.left && x <= rc.right && y >= rc.top && y <= rc.bottom
}

unsafe fn layout_rdp_fullscreen_children(hwnd: HWND, uid: Uuid) {
    let mut rc = RECT::default();
    if GetClientRect(hwnd, &mut rc).is_err() {
        return;
    }
    let w = (rc.right - rc.left).max(64);
    let h = (rc.bottom - rc.top).max(64);
    let bar_h = rdp_fs_bar_height(hwnd);
    let target = INSTANCES.with(|cell| {
        let Ok(mut map) = cell.try_borrow_mut() else {
            return None;
        };
        let inst = map.get_mut(&uid)?;
        let top_y = if inst.fullscreen_bar_hidden {
            RDP_FS_STRIP_H
        } else {
            bar_h
        };
        let vh = (h - top_y).max(64);
        inst.last_view_w = w as u32;
        inst.last_view_h = vh as u32;
        Some((inst.clip_hwnd, inst.ax_hwnd, top_y, vh))
    });
    if let Some((clip_hwnd, ax_hwnd, top_y, vh)) = target {
        let _ = MoveWindow(clip_hwnd, 0, top_y, w, vh, true);
        let _ = MoveWindow(ax_hwnd, 0, 0, w, vh, true);
        let _ = RedrawWindow(
            Some(clip_hwnd),
            None,
            None,
            RDW_INVALIDATE | RDW_ALLCHILDREN,
        );
    }
}

/// Pure-Win32 (ZERO OpenGL!) Fullscreen container window for native GPU mstscax RDP!
/// Eliminates all WGL exclusive-fullscreen black-screen / child-HWND occlusion issues on Windows 10/11.
unsafe extern "system" fn rdp_fullscreen_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let uid_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Uuid;
    match msg {
        WM_SIZE => {
            if !uid_ptr.is_null() {
                layout_rdp_fullscreen_children(hwnd, *uid_ptr);
            }
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let w = rc.right - rc.left;

            let (title_txt, bar_hidden) = if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                INSTANCES.with(|cell| {
                    cell.try_borrow()
                        .ok()
                        .and_then(|map| {
                            map.get(&uid).map(|i| {
                                (
                                    format!("FerrumTerm RDP 全屏 — {} ({})", i.title, i.host),
                                    i.fullscreen_bar_hidden,
                                )
                            })
                        })
                        .unwrap_or_else(|| ("FerrumTerm RDP 全屏".to_string(), false))
                })
            } else {
                ("FerrumTerm RDP 全屏".to_string(), false)
            };

            if bar_hidden {
                let strip = RECT {
                    left: 0,
                    top: 0,
                    right: w,
                    bottom: RDP_FS_STRIP_H,
                };
                let br = CreateSolidBrush(COLORREF(0x00442612));
                FillRect(hdc, &strip, br);
                let _ = DeleteObject(br.into());
            } else {
                let bar_h = rdp_fs_bar_height(hwnd);
                let bar_rc = RECT {
                    left: 0,
                    top: 0,
                    right: w,
                    bottom: bar_h,
                };
                let bg = CreateSolidBrush(COLORREF(0x00281A12));
                FillRect(hdc, &bar_rc, bg);
                let _ = DeleteObject(bg.into());

                let sep_rc = RECT {
                    left: 0,
                    top: bar_h - 1,
                    right: w,
                    bottom: bar_h,
                };
                let sep = CreateSolidBrush(COLORREF(0x00523925));
                FillRect(hdc, &sep_rc, sep);
                let _ = DeleteObject(sep.into());

                let font_px = -(((14 * GetDpiForWindow(hwnd).max(96)) / 96) as i32);
                let font_face = wide_null("Microsoft YaHei UI");
                let hfont = CreateFontW(
                    font_px,
                    0,
                    0,
                    0,
                    600,
                    0,
                    0,
                    0,
                    windows::Win32::Graphics::Gdi::FONT_CHARSET(1),
                    windows::Win32::Graphics::Gdi::FONT_OUTPUT_PRECISION(0),
                    windows::Win32::Graphics::Gdi::FONT_CLIP_PRECISION(0),
                    windows::Win32::Graphics::Gdi::FONT_QUALITY(5),
                    0,
                    PCWSTR(font_face.as_ptr()),
                );
                let old_font = SelectObject(hdc, hfont.into());
                let _ = SetBkMode(hdc, TRANSPARENT);

                // Buttons on right
                let (mut reset_rc, mut fit_rc, mut hide_rc, mut exit_rc) =
                    rdp_fs_button_rects(w, bar_h);

                // Title on left
                let _ = SetTextColor(hdc, COLORREF(0x00F8BD38));
                let mut title_rc = RECT {
                    left: 14,
                    top: 0,
                    right: (reset_rc.left - 12).max(120),
                    bottom: bar_h,
                };
                let mut w_title: Vec<u16> = title_txt.encode_utf16().collect();
                DrawTextW(
                    hdc,
                    &mut w_title,
                    &mut title_rc,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );

                let btn_bg = CreateSolidBrush(COLORREF(0x003B2A1E));
                let exit_bg = CreateSolidBrush(COLORREF(0x0090740E));

                FillRect(hdc, &reset_rc, btn_bg);
                FillRect(hdc, &fit_rc, btn_bg);
                FillRect(hdc, &hide_rc, btn_bg);
                FillRect(hdc, &exit_rc, exit_bg);

                let _ = SetTextColor(hdc, COLORREF(0x00F6EDE6));
                let mut w_reset: Vec<u16> = "重置按键".encode_utf16().collect();
                DrawTextW(hdc, &mut w_reset, &mut reset_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                let mut w_fit: Vec<u16> = "自适应窗口".encode_utf16().collect();
                DrawTextW(hdc, &mut w_fit, &mut fit_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                let mut w_hide: Vec<u16> = "隐藏栏".encode_utf16().collect();
                DrawTextW(hdc, &mut w_hide, &mut hide_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                let _ = SetTextColor(hdc, COLORREF(0x00FFFFFF));
                let mut w_exit: Vec<u16> = "退出全屏".encode_utf16().collect();
                DrawTextW(hdc, &mut w_exit, &mut exit_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                let _ = DeleteObject(btn_bg.into());
                let _ = DeleteObject(exit_bg.into());
                let _ = SelectObject(hdc, old_font);
                let _ = DeleteObject(hfont.into());
            }

            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let was_hidden = INSTANCES.with(|cell| {
                    cell.borrow()
                        .get(&uid)
                        .map(|i| i.fullscreen_bar_hidden)
                        .unwrap_or(false)
                });
                if was_hidden && y <= RDP_FS_STRIP_H + 2 {
                    INSTANCES.with(|cell| {
                        if let Some(inst) = cell.borrow_mut().get_mut(&uid) {
                            inst.fullscreen_bar_hidden = false;
                        }
                    });
                    layout_rdp_fullscreen_children(hwnd, uid);
                    let _ = InvalidateRect(Some(hwnd), None, true);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let w = rc.right - rc.left;
                let bar_hidden = INSTANCES.with(|cell| {
                    cell.borrow()
                        .get(&uid)
                        .map(|i| i.fullscreen_bar_hidden)
                        .unwrap_or(false)
                });

                if bar_hidden {
                    INSTANCES.with(|cell| {
                        if let Some(inst) = cell.borrow_mut().get_mut(&uid) {
                            inst.fullscreen_bar_hidden = false;
                        }
                    });
                    layout_rdp_fullscreen_children(hwnd, uid);
                    let _ = InvalidateRect(Some(hwnd), None, true);
                } else {
                    let bar_h = rdp_fs_bar_height(hwnd);
                    let (reset_rc, fit_rc, hide_rc, exit_rc) = rdp_fs_button_rects(w, bar_h);
                    if pt_in_rect(&exit_rc, x, y) {
                        let _ = set_rdp_fullscreen_on_ui_thread(uid, false);
                    } else if pt_in_rect(&hide_rc, x, y) {
                        INSTANCES.with(|cell| {
                            if let Some(inst) = cell.borrow_mut().get_mut(&uid) {
                                inst.fullscreen_bar_hidden = true;
                            }
                        });
                        layout_rdp_fullscreen_children(hwnd, uid);
                        let _ = InvalidateRect(Some(hwnd), None, true);
                        focus_rdp_on_ui_thread(uid);
                    } else if pt_in_rect(&fit_rc, x, y) {
                        let (vw, vh, zoom) = INSTANCES.with(|cell| {
                            cell.borrow()
                                .get(&uid)
                                .map(|i| (i.last_view_w, i.last_view_h, i.zoom_percent))
                                .unwrap_or((1920, 1080, 100))
                        });
                        let _ = fit_display_on_ui_thread(uid, vw, vh, zoom);
                    } else if pt_in_rect(&reset_rc, x, y) {
                        let _ = reset_rdp_modifiers_on_ui_thread(uid);
                    } else {
                        focus_rdp_on_ui_thread(uid);
                    }
                }
            }
            LRESULT(0)
        }
        WM_APP_RESET_MODIFIERS => {
            drain_pending_modifier_resets();
            LRESULT(0)
        }
        WM_ACTIVATEAPP => {
            if wparam.0 == 0 {
                deactivate_all_rdp_instances();
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_ACTIVATE => {
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let active = ((wparam.0 & 0xFFFF) as u32) != WA_INACTIVE;
                if active {
                    notify_instance_frame_activate(uid, true);
                    focus_rdp_on_ui_thread(uid);
                } else {
                    let target = INSTANCES.with(|cell| {
                        cell.try_borrow()
                            .ok()
                            .and_then(|map| map.get(&uid).map(|i| (i.clip_hwnd, i.ipao.clone())))
                    });
                    if let Some((clip, ipao)) = target {
                        deactivate_rdp_instance(clip, ipao.as_ref());
                    }
                    post_async_modifier_reset_if_needed(hwnd, uid);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_SETFOCUS => {
            if !uid_ptr.is_null() {
                focus_rdp_on_ui_thread(*uid_ptr);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let _ = set_rdp_fullscreen_on_ui_thread(uid, false);
            } else {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe extern "system" fn clip_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_GETDLGCODE => return LRESULT(DLGC_WANTALLKEYS as isize),
        WM_SETFOCUS => {
            let target = INSTANCES.with(|cell| {
                cell.try_borrow().ok().and_then(|map| {
                    map.values()
                        .find(|i| i.clip_hwnd == hwnd || i.ax_hwnd == hwnd)
                        .map(|i| (i.clip_hwnd, i.ax_hwnd, i.ipao.clone()))
                })
            });
            if let Some((clip, ax, ipao)) = target {
                ensure_clip_ime_not_wiped(clip);
                focus_rdp_control_unchecked(ax, ipao.as_ref());
                return LRESULT(0);
            }
        }
        WM_MOUSEACTIVATE => {
            let target = INSTANCES.with(|cell| {
                cell.try_borrow().ok().and_then(|map| {
                    map.values()
                        .find(|i| i.clip_hwnd == hwnd || i.ax_hwnd == hwnd)
                        .map(|i| (i.clip_hwnd, i.ax_hwnd, i.ipao.clone()))
                })
            });
            if let Some((clip, ax, ipao)) = target {
                ensure_clip_ime_not_wiped(clip);
                focus_rdp_control_unchecked(ax, ipao.as_ref());
            }
            return LRESULT(MA_ACTIVATE as isize);
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe extern "system" fn detached_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SIZE => {
            let uid_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Uuid;
            if wparam.0 == SIZE_MINIMIZED as usize {
                if !uid_ptr.is_null() {
                    let uid = *uid_ptr;
                    let target = INSTANCES.with(|cell| {
                        let Ok(mut map) = cell.try_borrow_mut() else {
                            return None;
                        };
                        let inst = map.get_mut(&uid)?;
                        inst.minimized_hidden = true;
                        Some((inst.clip_hwnd, inst.ipao.clone()))
                    });
                    if let Some((clip_hwnd, ipao)) = target {
                        deactivate_rdp_instance(clip_hwnd, ipao.as_ref());
                        let _ = ShowWindow(clip_hwnd, SW_HIDE);
                    }
                }
                return LRESULT(0);
            }
            let mut rc = RECT::default();
            if GetClientRect(hwnd, &mut rc).is_ok() {
                let w = (rc.right - rc.left).max(1);
                let h = (rc.bottom - rc.top).max(1);
                if !uid_ptr.is_null() {
                    let uid = *uid_ptr;
                    let target = INSTANCES.with(|cell| {
                        let Ok(mut map) = cell.try_borrow_mut() else {
                            return None;
                        };
                        let inst = map.get_mut(&uid)?;
                        let was_min = inst.minimized_hidden;
                        inst.minimized_hidden = false;
                        inst.last_view_w = w as u32;
                        inst.last_view_h = h as u32;
                        Some((inst.clip_hwnd, inst.ax_hwnd, was_min))
                    });
                    if let Some((clip_hwnd, ax_hwnd, was_min)) = target {
                        if was_min {
                            let _ = ShowWindow(clip_hwnd, SW_SHOWNOACTIVATE);
                        }
                        let _ = MoveWindow(clip_hwnd, 0, 0, w, h, true);
                        let _ = MoveWindow(ax_hwnd, 0, 0, w, h, true);
                    }
                }
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            // Smooth cross-monitor DPI transition for detached RDP windows
            if lparam.0 != 0 {
                let suggested = *(lparam.0 as *const RECT);
                let w = (suggested.right - suggested.left).max(320);
                let h = (suggested.bottom - suggested.top).max(240);
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    suggested.left,
                    suggested.top,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            LRESULT(0)
        }
        WM_EXITSIZEMOVE => {
            // Automatically adapt remote resolution & DPI right after resizing detached window!
            let uid_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Uuid;
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let mut rc = RECT::default();
                if GetClientRect(hwnd, &mut rc).is_ok() {
                    let w = (rc.right - rc.left).max(640) as u32;
                    let h = (rc.bottom - rc.top).max(480) as u32;
                    let zoom = INSTANCES.with(|cell| {
                        cell.borrow().get(&uid).map(|i| i.zoom_percent).unwrap_or(100)
                    });
                    let _ = fit_display_on_ui_thread(uid, w, h, zoom);
                }
            }
            LRESULT(0)
        }
        WM_APP_RESET_MODIFIERS => {
            drain_pending_modifier_resets();
            LRESULT(0)
        }
        WM_ACTIVATEAPP => {
            if wparam.0 == 0 {
                deactivate_all_rdp_instances();
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_ACTIVATE => {
            let uid_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Uuid;
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let active = ((wparam.0 & 0xFFFF) as u32) != WA_INACTIVE;
                if active {
                    notify_instance_frame_activate(uid, true);
                    focus_rdp_on_ui_thread(uid);
                } else {
                    let target = INSTANCES.with(|cell| {
                        cell.try_borrow()
                            .ok()
                            .and_then(|map| map.get(&uid).map(|i| (i.clip_hwnd, i.ipao.clone())))
                    });
                    if let Some((clip, ipao)) = target {
                        deactivate_rdp_instance(clip, ipao.as_ref());
                    }
                    post_async_modifier_reset_if_needed(hwnd, uid);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_SETFOCUS => {
            let uid_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Uuid;
            if !uid_ptr.is_null() {
                focus_rdp_on_ui_thread(*uid_ptr);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let uid_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Uuid;
            if !uid_ptr.is_null() {
                let uid = *uid_ptr;
                let info = INSTANCES.with(|cell| {
                    let Ok(mut map) = cell.try_borrow_mut() else {
                        return None;
                    };
                    let inst = map.get_mut(&uid)?;
                    inst.detached_hwnd = None;
                    inst.last_placed = None;
                    Some((inst.clip_hwnd, inst.main_hwnd, inst.on_detached_changed.clone()))
                });
                if let Some((clip_hwnd, main_hwnd, cb)) = info {
                    let _ = SetParent(clip_hwnd, Some(main_hwnd));
                    let _ = ShowWindow(clip_hwnd, SW_HIDE);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let _ = Box::from_raw(uid_ptr);
                    let _ = DestroyWindow(hwnd);
                    if let Some(f) = cb {
                        f(false);
                    }
                } else {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    let _ = Box::from_raw(uid_ptr);
                    let _ = DestroyWindow(hwnd);
                }
            } else {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Adds WS_CLIPSIBLINGS ONLY to direct child HWNDs of `main_hwnd` (passed in lparam).
/// CRITICAL: EnumChildWindows is recursive! Mutating WS_CLIPSIBLINGS on internal mstscax.dll
/// grandchildren (OPWindowClass / IHWindowClass) clips out the first RDP session's output
/// surface the moment a second RDP session is opened!
unsafe extern "system" fn ensure_clip_siblings_proc(child: HWND, lparam: LPARAM) -> BOOL {
    let expected_parent = HWND(lparam.0 as *mut c_void);
    if GetParent(child).ok() != Some(expected_parent) {
        return BOOL(1);
    }
    let style = GetWindowLongPtrW(child, GWL_STYLE);
    let needed = WS_CLIPSIBLINGS.0 as isize;
    if (style & needed) == 0 {
        SetWindowLongPtrW(child, GWL_STYLE, style | needed);
    }
    BOOL(1)
}

#[derive(Debug, Clone)]
pub struct NativeRdpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub domain: Option<String>,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub view_x: i32,
    pub view_y: i32,
    pub view_w: i32,
    pub view_h: i32,
    pub keyboard_hook_mode: i32,
}

struct NativeRdpInstance {
    main_hwnd: HWND,
    clip_hwnd: HWND,
    ax_hwnd: HWND,
    detached_hwnd: Option<HWND>,
    fullscreen_hwnd: Option<HWND>,
    fullscreen_bar_hidden: bool,
    dispatch: IDispatch,
    ipao: Option<IOleInPlaceActiveObject>,
    title: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    domain: Option<String>,
    keyboard_hook_mode: i32,
    initial_input_focused: bool,
    last_view_w: u32,
    last_view_h: u32,
    zoom_percent: u32,
    last_applied_w: u32,
    last_applied_h: u32,
    last_applied_scale: u32,
    last_placed: Option<(i32, i32, i32, i32, bool)>,
    minimized_hidden: bool,
    on_detached_changed: Option<Arc<dyn Fn(bool) + Send + Sync>>,
}

thread_local! {
    static INSTANCES: RefCell<HashMap<Uuid, NativeRdpInstance>> = RefCell::new(HashMap::new());
    static PENDING_MODIFIER_RESETS: RefCell<Vec<Uuid>> = RefCell::new(Vec::new());
}

// ============================================================================
// COM IDispatch Helpers
// ============================================================================

unsafe fn make_var_bstr(s: &str) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_BSTR,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 {
                    bstrVal: ManuallyDrop::new(BSTR::from(s)),
                },
            }),
        },
    }
}

unsafe fn make_var_i4(v: i32) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_I4,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { lVal: v },
            }),
        },
    }
}

unsafe fn make_var_u4(v: u32) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_UI4,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { ulVal: v },
            }),
        },
    }
}

unsafe fn make_var_bool(v: bool) -> VARIANT {
    let b: VARIANT_BOOL = if v { VARIANT_TRUE } else { VARIANT_FALSE };
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_BOOL,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { boolVal: b },
            }),
        },
    }
}

unsafe fn get_dispid(disp: &IDispatch, name: &str) -> Result<i32> {
    let w = wide_null(name);
    let ptr = PCWSTR(w.as_ptr());
    let mut id: i32 = 0;
    disp.GetIDsOfNames(&GUID::zeroed(), &ptr, 1, 0x0400, &mut id)
        .map_err(|e| anyhow!("IDispatch::GetIDsOfNames({name}) failed: {e}"))?;
    Ok(id)
}

unsafe fn disp_put(disp: &IDispatch, name: &str, mut val: VARIANT) -> Result<()> {
    let dispid = get_dispid(disp, name)?;
    let mut named_arg = DISPID_PROPERTYPUT;
    let params = DISPPARAMS {
        rgvarg: &mut val,
        rgdispidNamedArgs: &mut named_arg,
        cArgs: 1,
        cNamedArgs: 1,
    };
    let res = disp.Invoke(
        dispid,
        &GUID::zeroed(),
        0x0400,
        DISPATCH_FLAGS(DISPATCH_PROPERTYPUT.0),
        &params,
        None,
        None,
        None,
    );
    let _ = VariantClear(&mut val);
    res.map_err(|e| anyhow!("IDispatch::Put({name}) failed: {e}"))
}

unsafe fn disp_get_dispatch(disp: &IDispatch, name: &str) -> Result<IDispatch> {
    let dispid = get_dispid(disp, name)?;
    let params = DISPPARAMS::default();
    let mut out = VARIANT::default();
    disp.Invoke(
        dispid,
        &GUID::zeroed(),
        0x0400,
        DISPATCH_FLAGS(DISPATCH_PROPERTYGET.0),
        &params,
        Some(&mut out),
        None,
        None,
    )
    .map_err(|e| anyhow!("IDispatch::Get({name}) failed: {e}"))?;

    let sub = (*out.Anonymous.Anonymous)
        .Anonymous
        .pdispVal
        .as_ref()
        .cloned()
        .ok_or_else(|| anyhow!("Property {name} did not return IDispatch"))?;
    let _ = VariantClear(&mut out);
    Ok(sub)
}

unsafe fn disp_get_i2(disp: &IDispatch, name: &str) -> Result<i16> {
    let dispid = get_dispid(disp, name)?;
    let params = DISPPARAMS::default();
    let mut out = VARIANT::default();
    disp.Invoke(
        dispid,
        &GUID::zeroed(),
        0x0400,
        DISPATCH_FLAGS(DISPATCH_PROPERTYGET.0),
        &params,
        Some(&mut out),
        None,
        None,
    )
    .map_err(|e| anyhow!("IDispatch::Get({name}) failed: {e}"))?;
    let val = (*out.Anonymous.Anonymous).Anonymous.iVal;
    let _ = VariantClear(&mut out);
    Ok(val)
}

/// Calls a COM IDispatch method. Note COM passes args in REVERSE order!
unsafe fn disp_call(disp: &IDispatch, name: &str, mut args_in_order: Vec<VARIANT>) -> Result<()> {
    let dispid = get_dispid(disp, name)?;
    args_in_order.reverse();
    let params = DISPPARAMS {
        rgvarg: if args_in_order.is_empty() {
            std::ptr::null_mut()
        } else {
            args_in_order.as_mut_ptr()
        },
        rgdispidNamedArgs: std::ptr::null_mut(),
        cArgs: args_in_order.len() as u32,
        cNamedArgs: 0,
    };
    let mut result = VARIANT::default();
    let res = disp.Invoke(
        dispid,
        &GUID::zeroed(),
        0x0400,
        DISPATCH_FLAGS(DISPATCH_METHOD.0),
        &params,
        Some(&mut result),
        None,
        None,
    );
    let _ = VariantClear(&mut result);
    for a in &mut args_in_order {
        let _ = VariantClear(a);
    }
    res.map_err(|e| anyhow!("IDispatch::Call({name}) failed: {e}"))
}

unsafe fn apply_rdp_properties(
    disp: &IDispatch,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    domain: Option<&str>,
    width: u32,
    height: u32,
    desktop_scale_factor: u32,
    keyboard_hook_mode: i32,
) -> Result<()> {
    let w = (width.clamp(640, 4096)) & !1;
    let h = height.clamp(480, 2160);
    let scale = snap_rdp_scale(desktop_scale_factor);
    let hook_mode = keyboard_hook_mode.clamp(0, 2);

    let (eff_domain, eff_user): (Option<&str>, &str) = match domain.filter(|d| !d.is_empty()) {
        Some(dom) => (Some(dom), username.trim()),
        None => {
            if let Some((dom, usr)) = username.trim().split_once('\\') {
                (Some(dom), usr)
            } else {
                (None, username.trim())
            }
        }
    };

    disp_put(disp, "Server", make_var_bstr(host))?;
    if !eff_user.is_empty() {
        let _ = disp_put(disp, "UserName", make_var_bstr(eff_user));
    }
    if let Some(dom) = eff_domain.filter(|d| !d.is_empty()) {
        let _ = disp_put(disp, "Domain", make_var_bstr(dom));
    }
    let _ = disp_put(disp, "DesktopWidth", make_var_i4(w as i32));
    let _ = disp_put(disp, "DesktopHeight", make_var_i4(h as i32));
    let _ = disp_put(disp, "ColorDepth", make_var_i4(32));

    // KeyboardHookMode: 0 = local, 1 = remote ALWAYS when focused, 2 = fullscreen only
    let sec = disp_get_dispatch(disp, "SecuredSettings3")
        .or_else(|_| disp_get_dispatch(disp, "SecuredSettings2"))
        .or_else(|_| disp_get_dispatch(disp, "SecuredSettings"));
    if let Ok(sec) = sec {
        let _ = disp_put(&sec, "KeyboardHookMode", make_var_i4(hook_mode));
    }

    // Configure AdvancedSettings9 (fallback to 8 / 7 / 2)
    let adv = disp_get_dispatch(disp, "AdvancedSettings9")
        .or_else(|_| disp_get_dispatch(disp, "AdvancedSettings8"))
        .or_else(|_| disp_get_dispatch(disp, "AdvancedSettings7"))
        .or_else(|_| disp_get_dispatch(disp, "AdvancedSettings2"));

    if let Ok(adv) = adv {
        let _ = disp_put(&adv, "RDPPort", make_var_i4(port as i32));
        if !password.is_empty() {
            let _ = disp_put(&adv, "ClearTextPassword", make_var_bstr(password));
        }
        let _ = disp_put(&adv, "EnableCredSspSupport", make_var_bool(true));
        let _ = disp_put(&adv, "NegotiateSecurityLayer", make_var_bool(true));
        let _ = disp_put(&adv, "AuthenticationLevel", make_var_i4(0));
        let _ = disp_put(&adv, "SmartSizing", make_var_bool(true));
        let _ = disp_put(&adv, "RedirectClipboard", make_var_bool(true));
        let _ = disp_put(&adv, "EnableAutoReconnect", make_var_bool(true));
        let _ = disp_put(&adv, "DisplayConnectionBar", make_var_bool(false));
        // CRITICAL: Never let mstscax steal Win32 focus on connect or background auto-reconnect
        // while the user is in a local game or another app (focusing IHWindowClass installs
        // mstscax's global WH_KEYBOARD_LL hook!). We explicitly focus IHWindowClass only when
        // FerrumTerm itself is the active foreground window.
        let _ = disp_put(&adv, "GrabFocusOnConnect", make_var_bool(false));
        let _ = disp_put(&adv, "AcceleratorPassthrough", make_var_i4(1));
        let _ = disp_put(
            &adv,
            "EnableWindowsKey",
            make_var_i4(if hook_mode == 0 { 0 } else { 1 }),
        );
        let _ = disp_put(&adv, "allowBackgroundInput", make_var_i4(0));
        // Prevent mstscax from entering relative mouse capture (RIDEV_CAPTUREMOUSE |
        // RIDEV_NOLEGACY) or SuperPan raw-mouse registration that conflicts with gaming mice.
        let _ = disp_put(&adv, "RelativeMouseMode", make_var_bool(false));
        let _ = disp_put(&adv, "EnableSuperPan", make_var_bool(false));
        // Explicitly disable unused USB / PnP / SmartCard / Printer / Port / Drive redirection
        // so mstscax never polls local USB/HID buses in the background.
        let _ = disp_put(&adv, "RedirectDevices", make_var_bool(false));
        let _ = disp_put(&adv, "RedirectPOSDevices", make_var_bool(false));
        let _ = disp_put(&adv, "RedirectSmartCards", make_var_bool(false));
        let _ = disp_put(&adv, "RedirectPrinters", make_var_bool(false));
        let _ = disp_put(&adv, "RedirectPorts", make_var_bool(false));
        let _ = disp_put(&adv, "RedirectDrives", make_var_bool(false));
        let _ = disp_put(&adv, "Compress", make_var_i4(1));
        let _ = disp_put(&adv, "BitmapPeristence", make_var_i4(1));
        // Because EnableHardwareMode is false (GDI/DWM presenter for multi-RDP reliability),
        // leaving VideoPlaybackMode enabled causes mstscax to spin DXVA/Media Foundation GPU
        // video decode -> VRAM-to-RAM readback -> GDI upload, spiking NVIDIA RTX GPUs to ~50%.
        if disp_put(&adv, "VideoPlaybackMode", make_var_u4(0)).is_err() {
            let _ = disp_put(&adv, "VideoPlaybackMode", make_var_i4(0));
        }
    }

    // Set native Windows HiDPI DesktopScaleFactor BEFORE Connect().
    // CRITICAL: Keep EnableHardwareMode = false (GDI/DWM presenter)!
    // Setting EnableHardwareMode = true uses DirectX/DirectComposition swapchains inside our
    // OpenGL parent HWND, which causes solid white screens & presenter contention whenever
    // 2+ MsTscAx instances exist in the same process or when switching/hiding tabs.
    let _ = set_extended_property(disp, "DesktopScaleFactor", make_var_u4(scale));
    let _ = set_extended_property(disp, "DeviceScaleFactor", make_var_u4(100));
    let _ = set_extended_property(disp, "EnableHardwareMode", make_var_bool(false));
    let _ = set_extended_property(disp, "DisableH264HardwareDecode", make_var_bool(true));
    let _ = set_extended_property(disp, "AllowRelativeMouseMode", make_var_bool(false));
    // Suppress remote graphics updates while minimized so background RDP produces zero DWM load.
    let _ = set_extended_property(disp, "RemoteDesktop_SuppressWhenMinimized", make_var_u4(2));

    Ok(())
}

unsafe extern "system" fn find_rdp_input_child(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let out = &mut *(lparam.0 as *mut Option<HWND>);
    let mut buf = [0u16; 64];
    let len = windows::Win32::UI::WindowsAndMessaging::GetClassNameW(hwnd, &mut buf);
    if len > 0 {
        let name = String::from_utf16_lossy(&buf[..len as usize]);
        if name == "IHWindowClass" || name == "Input Capture Window" {
            *out = Some(hwnd);
            return BOOL(0);
        }
    }
    BOOL(1)
}

unsafe fn find_ih_hwnd(ax_hwnd: HWND) -> Option<HWND> {
    let mut input_hwnd: Option<HWND> = None;
    let _ = EnumChildWindows(
        Some(ax_hwnd),
        Some(find_rdp_input_child),
        LPARAM(&mut input_hwnd as *mut _ as isize),
    );
    input_hwnd
}

/// Activates and focuses the embedded mstscax control unconditionally (ONLY for direct
/// user click / WM_MOUSEACTIVATE / WM_SETFOCUS / explicit SetForegroundWindow transitions).
unsafe fn focus_rdp_control_unchecked(ax_hwnd: HWND, ipao: Option<&IOleInPlaceActiveObject>) {
    if let Some(ipao) = ipao {
        let _ = ipao.OnFrameWindowActivate(true);
    }
    if let Some(ih) = find_ih_hwnd(ax_hwnd) {
        let _ = SetFocus(Some(ih));
        return;
    }
    if let Some(ipao) = ipao {
        if let Ok(ctrl_hwnd) = ipao.GetWindow() {
            if !ctrl_hwnd.is_invalid() {
                let _ = SetFocus(Some(ctrl_hwnd));
                return;
            }
        }
    }
    let _ = SetFocus(Some(ax_hwnd));
}

/// Activates and focuses the embedded mstscax control ONLY if its top-level host window is
/// currently the non-minimized foreground window. Prevents background repaints, reconnects,
/// or timers from ever re-arming mstscax's global `WH_KEYBOARD_LL` hook while another app
/// or local game is in the foreground.
unsafe fn focus_rdp_control(
    host_hwnd: HWND,
    ax_hwnd: HWND,
    ipao: Option<&IOleInPlaceActiveObject>,
) {
    if !is_host_window_foreground(host_hwnd) {
        return;
    }
    focus_rdp_control_unchecked(ax_hwnd, ipao);
}

fn notify_instance_frame_activate(runtime_id: Uuid, active: bool) {
    let ipao = INSTANCES.with(|cell| {
        cell.try_borrow()
            .ok()
            .and_then(|map| map.get(&runtime_id).and_then(|i| i.ipao.clone()))
    });
    if let Some(ipao) = ipao {
        unsafe {
            let _ = ipao.OnFrameWindowActivate(active);
        }
    }
}

pub fn focus_rdp_on_ui_thread(runtime_id: Uuid) {
    let target = INSTANCES.with(|cell| {
        cell.try_borrow().ok().and_then(|map| {
            map.get(&runtime_id).map(|i| {
                let host = i
                    .fullscreen_hwnd
                    .or(i.detached_hwnd)
                    .unwrap_or(i.main_hwnd);
                (host, i.ax_hwnd, i.ipao.clone())
            })
        })
    });
    if let Some((host, ax, ipao)) = target {
        unsafe {
            focus_rdp_control(host, ax, ipao.as_ref());
        }
    }
}

/// Ensures IHWindowClass receives initial keyboard focus once mstscax finishes creating it
/// asynchronously after Connect(), ONLY while its host window is the active foreground window.
pub fn focus_rdp_if_connected_on_ui_thread(runtime_id: Uuid) {
    let target = INSTANCES.with(|cell| {
        let Ok(mut map) = cell.try_borrow_mut() else {
            return None;
        };
        let inst = map.get_mut(&runtime_id)?;
        if inst.initial_input_focused {
            return None;
        }
        let host = inst
            .fullscreen_hwnd
            .or(inst.detached_hwnd)
            .unwrap_or(inst.main_hwnd);
        unsafe {
            if !is_host_window_foreground(host) {
                return None;
            }
            let ih = find_ih_hwnd(inst.ax_hwnd)?;
            inst.initial_input_focused = true;
            Some((ih, inst.ipao.clone()))
        }
    });
    if let Some((ih, ipao)) = target {
        unsafe {
            if let Some(ipao) = ipao {
                let _ = ipao.OnFrameWindowActivate(true);
            }
            let _ = SetFocus(Some(ih));
        }
    }
}

/// Deactivates OLE frame activation on any embedded RDP controls hosted inside `main_hwnd`
/// (without touching detached/fullscreen windows) before transferring Win32 focus back to egui.
unsafe fn deactivate_embedded_rdp_on_main(main_hwnd: HWND) {
    let embedded: Vec<IOleInPlaceActiveObject> = INSTANCES.with(|cell| {
        let Ok(map) = cell.try_borrow() else {
            return Vec::new();
        };
        map.values()
            .filter(|i| {
                i.main_hwnd == main_hwnd
                    && i.detached_hwnd.is_none()
                    && i.fullscreen_hwnd.is_none()
            })
            .filter_map(|i| i.ipao.clone())
            .collect()
    });
    for ipao in embedded {
        let _ = ipao.OnFrameWindowActivate(false);
    }
}

/// Ensures the main winit/egui HWND holds Win32 keyboard focus whenever it is the active
/// foreground window (e.g. when a modal dialog or context menu opens, or when hiding RDP).
/// Without this, hiding a focused `IHWindowClass` child leaves `GetFocus() == NULL` and
/// `winit 0.30`'s `WM_LBUTTONDOWN` never calls `SetFocus(main_hwnd)`, blocking all egui typing.
pub fn focus_main_window_on_ui_thread(main_hwnd_raw: isize) {
    if main_hwnd_raw == 0 {
        return;
    }
    let main_hwnd = HWND(main_hwnd_raw as *mut c_void);
    unsafe {
        if GetForegroundWindow() == main_hwnd && GetFocus() != main_hwnd {
            deactivate_embedded_rdp_on_main(main_hwnd);
            let _ = SetFocus(Some(main_hwnd));
        }
    }
}

/// Returns true if the current Win32 keyboard focus belongs to any embedded RDP child HWND.
pub fn is_rdp_focused() -> bool {
    unsafe {
        let focused = GetFocus();
        if focused.is_invalid() {
            return false;
        }
        INSTANCES.with(|cell| {
            let Ok(map) = cell.try_borrow() else {
                return false;
            };
            map.values().any(|inst| {
                focused == inst.clip_hwnd
                    || focused == inst.ax_hwnd
                    || IsChild(inst.clip_hwnd, focused).as_bool()
            })
        })
    }
}

/// Calls IOleInPlaceActiveObject::TranslateAccelerator via raw COM vtable so we can
/// distinguish S_OK (0 = handled, consume MSG) from S_FALSE (1 = not handled, let DispatchMessage run).
/// Note: windows-core's wrapper calls `.ok()`, which treats S_FALSE as Ok(()) and would swallow all keys!
#[inline]
unsafe fn translate_accelerator_raw(ipao: &IOleInPlaceActiveObject, msg: *const MSG) -> HRESULT {
    (Interface::vtable(ipao).TranslateAccelerator)(Interface::as_raw(ipao), msg)
}

/// ActiveX message-loop pre-translation hook for winit (`EventLoopBuilderExtWindows::with_msg_hook`).
/// Forwards WM_KEYFIRST..=WM_KEYLAST targeting any embedded RDP control to
/// `IOleInPlaceActiveObject::TranslateAccelerator`, matching official mstsc.exe / MFC / WinForms.
pub fn rdp_winit_msg_hook(msg_ptr: *const c_void) -> bool {
    if msg_ptr.is_null() {
        return false;
    }
    unsafe {
        let msg = &*(msg_ptr as *const MSG);
        if msg.message < WM_KEYFIRST || msg.message > WM_KEYLAST {
            return false;
        }
        let target = INSTANCES.with(|cell| {
            let Ok(map) = cell.try_borrow() else {
                return None;
            };
            map.values().find_map(|inst| {
                if msg.hwnd == inst.clip_hwnd
                    || msg.hwnd == inst.ax_hwnd
                    || IsChild(inst.clip_hwnd, msg.hwnd).as_bool()
                {
                    Some((inst.clip_hwnd, inst.ipao.clone()))
                } else {
                    None
                }
            })
        });
        if let Some((clip, ipao_opt)) = target {
            ensure_clip_ime_not_wiped(clip);
            if let Some(ipao) = ipao_opt {
                let hr = translate_accelerator_raw(&ipao, msg as *const MSG);
                // ONLY consume the message on S_OK (0); S_FALSE (1) means normal Translate/Dispatch must run!
                if hr.0 == 0 {
                    return true;
                }
            }
        }
    }
    false
}

fn reset_rdp_modifiers_on_ui_thread_no_focus(runtime_id: Uuid) -> Result<()> {
    let disp = INSTANCES
        .with(|cell| {
            cell.try_borrow()
                .ok()
                .and_then(|map| map.get(&runtime_id).map(|i| i.dispatch.clone()))
        })
        .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
    unsafe {
        let connected = disp_get_i2(&disp, "Connected").unwrap_or(0) == 1;
        if connected {
            reset_rdp_modifiers_inner(&disp)?;
        }
    }
    Ok(())
}

/// Releases stuck remote Shift / Ctrl / Alt / Win keys and restores focus to IHWindowClass.
pub fn reset_rdp_modifiers_on_ui_thread(runtime_id: Uuid) -> Result<()> {
    reset_rdp_modifiers_on_ui_thread_no_focus(runtime_id)?;
    focus_rdp_on_ui_thread(runtime_id);
    Ok(())
}

/// Updates KeyboardHookMode (0=local, 1=remote always, 2=fullscreen only) and cleanly reconnects.
pub fn set_keyboard_hook_mode_on_ui_thread(runtime_id: Uuid, mode: i32) -> Result<i32> {
    let clamped = mode.clamp(0, 2);
    let snap = INSTANCES.with(|cell| {
        let mut map = cell.borrow_mut();
        let inst = map
            .get_mut(&runtime_id)
            .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
        inst.keyboard_hook_mode = clamped;
        inst.initial_input_focused = false;
        let active_hwnd = inst
            .fullscreen_hwnd
            .or(inst.detached_hwnd)
            .unwrap_or(inst.main_hwnd);
        Ok::<_, anyhow::Error>((
            active_hwnd,
            inst.ax_hwnd,
            inst.dispatch.clone(),
            inst.ipao.clone(),
            inst.host.clone(),
            inst.port,
            inst.username.clone(),
            inst.password.clone(),
            inst.domain.clone(),
            inst.last_view_w.max(800),
            inst.last_view_h.max(600),
        ))
    })?;

    unsafe {
        let (active_hwnd, ax_hwnd, dispatch, ipao, host, port, username, password, domain, w, h) =
            snap;
        let monitor_scale = detect_monitor_scale(active_hwnd);
        let _ = disp_call(&dispatch, "Disconnect", Vec::new());
        apply_rdp_properties(
            &dispatch,
            &host,
            port,
            &username,
            &password,
            domain.as_deref(),
            w,
            h,
            monitor_scale,
            clamped,
        )?;
        disp_call(&dispatch, "Connect", Vec::new())?;
        focus_rdp_control(active_hwnd, ax_hwnd, ipao.as_ref());
    }
    Ok(clamped)
}

// ============================================================================
// Public Main-Thread STA Entrypoints (called via Tauri window.run_on_main_thread)
// ============================================================================

pub fn create_embedded_rdp_on_ui_thread(
    runtime_id: Uuid,
    parent_hwnd_raw: isize,
    cfg: NativeRdpConfig,
    on_detached_changed: Arc<dyn Fn(bool) + Send + Sync>,
) -> Result<(u32, u32, u32)> {
    let atl = get_atl()?;
    ensure_window_classes();

    unsafe {
        let _ = OleInitialize(None);
        disable_winit_raw_input();
        let main_hwnd = HWND(parent_hwnd_raw as *mut c_void);
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let monitor_scale = detect_monitor_scale(main_hwnd);

        // Deactivate any previously active embedded RDP in main_hwnd before creating a new one
        deactivate_embedded_rdp_on_main(main_hwnd);

        // Ensure ONLY direct child windows of main_hwnd have WS_CLIPSIBLINGS (never mstscax internals!)
        let _ = EnumChildWindows(
            Some(main_hwnd),
            Some(ensure_clip_siblings_proc),
            LPARAM(main_hwnd.0 as isize),
        );

        let clip_cls = wide_null("FerrumTermRdpClip");
        let empty = wide_null("");
        let init_w = cfg.view_w.max(320);
        let init_h = cfg.view_h.max(240);

        let clip_hwnd = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            PCWSTR(clip_cls.as_ptr()),
            PCWSTR(empty.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
            cfg.view_x.max(0),
            cfg.view_y.max(0),
            init_w,
            init_h,
            Some(main_hwnd),
            None,
            Some(hinst.into()),
            None,
        )
        .map_err(|e| anyhow!("CreateWindowExW(clip_hwnd) failed: {e}"))?;

        let ax_hwnd = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            PCWSTR(clip_cls.as_ptr()),
            PCWSTR(empty.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_TABSTOP,
            0,
            0,
            init_w,
            init_h,
            Some(clip_hwnd),
            None,
            Some(hinst.into()),
            None,
        )
        .map_err(|e| {
            let _ = DestroyWindow(clip_hwnd);
            anyhow!("CreateWindowExW(ax_hwnd) failed: {e}")
        })?;

        // Restore default HIMC on the RDP container before ActiveX instantiation so
        // winit's startup ImmAssociateContextEx(main_hwnd, 0, IACE_CHILDREN) cannot
        // leave mstscax with a NULL initial IME context.
        restore_rdp_ime_context(clip_hwnd, true);

        let _ = SetWindowPos(
            clip_hwnd,
            Some(HWND_TOP),
            cfg.view_x.max(0),
            cfg.view_y.max(0),
            init_w,
            init_h,
            SWP_SHOWWINDOW | SWP_NOACTIVATE,
        );

        let prog_ids = [
            "MsTscAx.MsTscAx.12",
            "MsTscAx.MsTscAx.11",
            "MsTscAx.MsTscAx.10",
            "MsTscAx.MsTscAx.9",
            "MsTscAx.MsTscAx.8",
            "MsTscAx.MsTscAx",
        ];
        let mut unk_ctrl: *mut c_void = std::ptr::null_mut();
        let mut last_hr = HRESULT(0);

        for prog in prog_ids {
            let w_prog = wide_null(prog);
            let mut unk_cont: *mut c_void = std::ptr::null_mut();
            let hr = (atl.create_control_ex)(
                w_prog.as_ptr(),
                ax_hwnd,
                std::ptr::null_mut(),
                &mut unk_cont,
                &mut unk_ctrl,
                &GUID::zeroed(),
                std::ptr::null_mut(),
            );
            if !unk_cont.is_null() {
                let _cont = IUnknown::from_raw(unk_cont);
                drop(_cont);
            }
            if hr.is_ok() && !unk_ctrl.is_null() {
                break;
            }
            last_hr = hr;
            unk_ctrl = std::ptr::null_mut();
        }

        if unk_ctrl.is_null() {
            let _ = DestroyWindow(clip_hwnd);
            return Err(anyhow!(
                "Failed to instantiate MsTscAx ActiveX control (HRESULT=0x{:08x})",
                last_hr.0
            ));
        }

        let unknown = IUnknown::from_raw(unk_ctrl);
        let dispatch: IDispatch = unknown
            .cast()
            .map_err(|e| anyhow!("MsTscAx QueryInterface(IDispatch) failed: {e}"))?;
        let ipao: Option<IOleInPlaceActiveObject> = unknown.cast().ok();

        let desk_w = (if init_w >= 640 {
            init_w as u32
        } else {
            cfg.width.max(640)
        }) & !1;
        let desk_h = if init_h >= 480 {
            init_h as u32
        } else {
            cfg.height.max(480)
        };
        let hook_mode = cfg.keyboard_hook_mode.clamp(0, 2);

        apply_rdp_properties(
            &dispatch,
            &cfg.host,
            cfg.port,
            &cfg.username,
            &cfg.password,
            cfg.domain.as_deref(),
            desk_w,
            desk_h,
            monitor_scale,
            hook_mode,
        )?;

        let main_fg = is_host_window_foreground(main_hwnd);
        if main_fg {
            if let Some(ref active_obj) = ipao {
                let _ = active_obj.OnFrameWindowActivate(true);
            }
        }
        disp_call(&dispatch, "Connect", Vec::new())?;
        if main_fg {
            focus_rdp_control(main_hwnd, ax_hwnd, ipao.as_ref());
        }

        INSTANCES.with(|cell| {
            cell.borrow_mut().insert(
                runtime_id,
                NativeRdpInstance {
                    main_hwnd,
                    clip_hwnd,
                    ax_hwnd,
                    detached_hwnd: None,
                    fullscreen_hwnd: None,
                    fullscreen_bar_hidden: false,
                    dispatch,
                    ipao,
                    title: cfg.title,
                    host: cfg.host,
                    port: cfg.port,
                    username: cfg.username,
                    password: cfg.password,
                    domain: cfg.domain,
                    keyboard_hook_mode: hook_mode,
                    initial_input_focused: false,
                    last_view_w: init_w as u32,
                    last_view_h: init_h as u32,
                    zoom_percent: 100,
                    last_applied_w: desk_w,
                    last_applied_h: desk_h,
                    last_applied_scale: monitor_scale,
                    last_placed: Some((cfg.view_x.max(0), cfg.view_y.max(0), init_w, init_h, true)),
                    minimized_hidden: false,
                    on_detached_changed: Some(on_detached_changed),
                },
            );
        });

        Ok((desk_w, desk_h, monitor_scale))
    }
}

pub fn set_viewport_on_ui_thread(
    runtime_id: Uuid,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    visible: bool,
    zoom_percent: u32,
    restore_main_focus_on_hide: bool,
    _scroll_y: i32,
) {
    enum ViewportAction {
        Noop,
        Hide {
            main_hwnd: HWND,
            clip_hwnd: HWND,
            ipao: Option<IOleInPlaceActiveObject>,
        },
        Show {
            main_hwnd: HWND,
            clip_hwnd: HWND,
            ax_hwnd: HWND,
            ipao: Option<IOleInPlaceActiveObject>,
            was_visible: bool,
            target_x: i32,
            target_y: i32,
            w: i32,
            h: i32,
        },
    }

    let action = INSTANCES.with(|cell| {
        let mut map = cell.borrow_mut();
        let Some(inst) = map.get_mut(&runtime_id) else {
            return ViewportAction::Noop;
        };
        if inst.detached_hwnd.is_some() || inst.fullscreen_hwnd.is_some() {
            return ViewportAction::Noop;
        }
        // Never unhide or repaint embedded RDP while main_hwnd is minimized (WM_SIZE/SIZE_MINIMIZED
        // already hid clip_hwnd so mstscax suspends background GDI rendering).
        if unsafe { IsIconic(inst.main_hwnd).as_bool() } && visible {
            return ViewportAction::Noop;
        }
        let target_x = x.max(0);
        let target_y = y.max(0);
        let target_vis = visible && w >= 16 && h >= 16;
        let next_state = if target_vis {
            (target_x, target_y, w, h, true)
        } else {
            (0, 0, 0, 0, false)
        };
        if inst.last_placed == Some(next_state) {
            inst.zoom_percent = zoom_percent.clamp(50, 250);
            if target_vis && unsafe { is_host_window_foreground(inst.main_hwnd) } {
                unsafe {
                    ensure_clip_ime_not_wiped(inst.clip_hwnd);
                }
            }
            return ViewportAction::Noop;
        }
        let was_visible = inst.last_placed.map(|p| p.4).unwrap_or(false);
        inst.last_placed = Some(next_state);

        if !target_vis {
            inst.minimized_hidden = false;
            return ViewportAction::Hide {
                main_hwnd: inst.main_hwnd,
                clip_hwnd: inst.clip_hwnd,
                ipao: inst.ipao.clone(),
            };
        }

        inst.minimized_hidden = false;
        inst.last_view_w = w as u32;
        inst.last_view_h = h as u32;
        inst.zoom_percent = zoom_percent.clamp(50, 250);
        ViewportAction::Show {
            main_hwnd: inst.main_hwnd,
            clip_hwnd: inst.clip_hwnd,
            ax_hwnd: inst.ax_hwnd,
            ipao: inst.ipao.clone(),
            was_visible,
            target_x,
            target_y,
            w,
            h,
        }
    });

    unsafe {
        match action {
            ViewportAction::Noop => {}
            ViewportAction::Hide {
                main_hwnd,
                clip_hwnd,
                ipao,
            } => {
                let focused = GetFocus();
                let had_focus = !focused.is_invalid()
                    && (focused == clip_hwnd || IsChild(clip_hwnd, focused).as_bool());
                deactivate_rdp_instance(clip_hwnd, ipao.as_ref());
                let _ = ShowWindow(clip_hwnd, SW_HIDE);
                // Hiding a focused child drops Win32 focus to NULL; hand focus straight back
                // to main_hwnd when hiding for a modal/popup/non-RDP tab (skip when switching
                // directly to another visible RDP tab to prevent focus bounce!).
                if restore_main_focus_on_hide
                    && GetForegroundWindow() == main_hwnd
                    && (had_focus || GetFocus().is_invalid())
                {
                    let _ = SetFocus(Some(main_hwnd));
                }
            }
            ViewportAction::Show {
                main_hwnd,
                clip_hwnd,
                ax_hwnd,
                ipao,
                was_visible,
                target_x,
                target_y,
                w,
                h,
            } => {
                let fg = is_host_window_foreground(main_hwnd);
                if fg {
                    ensure_clip_ime_not_wiped(clip_hwnd);
                }
                if !was_visible {
                    let _ = SetWindowPos(
                        clip_hwnd,
                        Some(HWND_TOP),
                        target_x,
                        target_y,
                        w,
                        h,
                        SWP_SHOWWINDOW | SWP_NOACTIVATE,
                    );
                    if fg {
                        if let Some(ipao) = ipao {
                            let _ = ipao.OnFrameWindowActivate(true);
                        }
                    }
                    let _ = MoveWindow(ax_hwnd, 0, 0, w.max(64), h.max(64), true);
                    // Force repaint of ActiveX child tree (OPWindowClass) asynchronously without
                    // RDW_UPDATENOW so we never synchronously stall the UI thread.
                    let _ = RedrawWindow(
                        Some(clip_hwnd),
                        None,
                        None,
                        RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                    );
                } else {
                    let _ = SetWindowPos(
                        clip_hwnd,
                        None,
                        target_x,
                        target_y,
                        w,
                        h,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                    let _ = MoveWindow(ax_hwnd, 0, 0, w.max(64), h.max(64), true);
                }
            }
        }
    }
}

/// FerrumTerm "Fit to window size" + Auto-DPI HiDPI Scaling:
/// Combines actual Windows Monitor DPI (e.g. 150%) with user zoom % so remote fonts
/// are ALWAYS crisp, readable, and automatically fit the exact window dimensions live!
pub fn fit_display_on_ui_thread(
    runtime_id: Uuid,
    target_w: u32,
    target_h: u32,
    user_zoom_percent: u32,
) -> Result<(u32, u32, u32)> {
    let snap = INSTANCES.with(|cell| {
        let map = cell.borrow();
        let inst = map
            .get(&runtime_id)
            .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
        let active_hwnd = inst
            .fullscreen_hwnd
            .or(inst.detached_hwnd)
            .unwrap_or(inst.main_hwnd);
        let embedded_hidden = inst.detached_hwnd.is_none()
            && inst.fullscreen_hwnd.is_none()
            && !inst.last_placed.map(|p| p.4).unwrap_or(false);
        Ok::<_, anyhow::Error>((
            active_hwnd,
            inst.clip_hwnd,
            inst.ax_hwnd,
            inst.dispatch.clone(),
            embedded_hidden,
            inst.last_applied_w,
            inst.last_applied_h,
            inst.last_applied_scale,
            inst.last_view_w,
            inst.last_view_h,
        ))
    })?;

    let (
        active_hwnd,
        clip_hwnd,
        ax_hwnd,
        dispatch,
        embedded_hidden,
        last_applied_w,
        last_applied_h,
        last_applied_scale,
        last_view_w,
        last_view_h,
    ) = snap;

    unsafe {
        let monitor_scale = detect_monitor_scale(active_hwnd);
        let zoom = user_zoom_percent.clamp(50, 250);
        let combined_pct = ((monitor_scale as f64) * (zoom as f64) / 100.0).round() as u32;

        let (w, h, desk_scale) = if combined_pct < 100 {
            let vw = (((target_w as f64) * 100.0 / (combined_pct.max(50) as f64)).round() as u32)
                .clamp(640, 4096)
                & !1;
            let vh = (((target_h as f64) * 100.0 / (combined_pct.max(50) as f64)).round() as u32)
                .clamp(480, 2160);
            (vw, vh, 100u32)
        } else {
            let vw = target_w.clamp(640, 4096) & !1;
            let vh = target_h.clamp(480, 2160);
            (vw, vh, snap_rdp_scale(combined_pct))
        };

        // Never resize an invisible embedded RDP HWND (e.g. while hidden behind another tab/modal)
        if embedded_hidden {
            return Ok((last_applied_w, last_applied_h, last_applied_scale));
        }

        // Only call remote display update when connected (Connected == 1) AND IHWindowClass is live
        let is_connected = disp_get_i2(&dispatch, "Connected").unwrap_or(0) == 1;
        if !is_connected || find_ih_hwnd(ax_hwnd).is_none() {
            return Ok((last_applied_w, last_applied_h, last_applied_scale));
        }

        // Skip redundant no-op updates (or sub-8px jitter on initial logon)
        if last_applied_w.abs_diff(w) <= 8
            && last_applied_h.abs_diff(h) <= 8
            && last_applied_scale == desk_scale
        {
            return Ok((last_applied_w, last_applied_h, last_applied_scale));
        }

        // Use non-destructive dynamic UpdateSessionDisplaySettings ONLY.
        // NEVER fall back to Reconnect(w, h) here — aborting & reconnecting mid-logon
        // wedges the remote Windows "Remote Desktop Configuration" (SessionEnv) service!
        disp_call(
            &dispatch,
            "UpdateSessionDisplaySettings",
            vec![
                make_var_u4(w),
                make_var_u4(h),
                make_var_u4(0),
                make_var_u4(0),
                make_var_u4(0),
                make_var_u4(desk_scale),
                make_var_u4(100),
            ],
        )?;

        INSTANCES.with(|cell| {
            if let Some(inst) = cell.borrow_mut().get_mut(&runtime_id) {
                inst.zoom_percent = zoom;
                inst.last_applied_w = w;
                inst.last_applied_h = h;
                inst.last_applied_scale = desk_scale;
            }
        });

        let _ = MoveWindow(
            ax_hwnd,
            0,
            0,
            last_view_w.max(64) as i32,
            last_view_h.max(64) as i32,
            true,
        );
        let _ = RedrawWindow(
            Some(clip_hwnd),
            None,
            None,
            RDW_INVALIDATE | RDW_ALLCHILDREN,
        );
        Ok((w, h, desk_scale))
    }
}

pub fn set_detached_on_ui_thread(runtime_id: Uuid, detach: bool) -> Result<bool> {
    if detach {
        let snap = INSTANCES.with(|cell| {
            let map = cell.borrow();
            let inst = map
                .get(&runtime_id)
                .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
            Ok::<_, anyhow::Error>((
                inst.detached_hwnd.is_some(),
                inst.clip_hwnd,
                inst.ax_hwnd,
                inst.ipao.clone(),
                inst.title.clone(),
                inst.host.clone(),
                inst.last_view_w.max(1024) as i32,
                inst.last_view_h.max(700) as i32,
            ))
        })?;
        let (already, clip_hwnd, ax_hwnd, ipao, title_s, host_s, w, h) = snap;
        if already {
            return Ok(true);
        }

        ensure_window_classes();
        unsafe {
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpDetached");
            let title = wide_null(&format!("FerrumTerm RDP — {title_s} ({host_s})"));

            // Create hidden first, bind state & drop INSTANCES borrow BEFORE showing/activating
            // so synchronous WM_ACTIVATE / WM_SETFOCUS callbacks NEVER hit a RefCell borrow conflict!
            let det_hwnd = CreateWindowExW(
                WS_EX_CONTROLPARENT,
                PCWSTR(cls.as_ptr()),
                PCWSTR(title.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                120,
                80,
                w,
                h,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .map_err(|e| anyhow!("CreateWindowExW(detached) failed: {e}"))?;

            let boxed_id = Box::into_raw(Box::new(runtime_id));
            SetWindowLongPtrW(det_hwnd, GWLP_USERDATA, boxed_id as isize);

            INSTANCES.with(|cell| {
                if let Some(inst) = cell.borrow_mut().get_mut(&runtime_id) {
                    inst.detached_hwnd = Some(det_hwnd);
                    inst.last_placed = None;
                }
            });

            let _ = SetParent(clip_hwnd, Some(det_hwnd));
            let mut rc = RECT::default();
            let _ = GetClientRect(det_hwnd, &mut rc);
            let cw = (rc.right - rc.left).max(1);
            let ch = (rc.bottom - rc.top).max(1);
            let _ = SetWindowPos(clip_hwnd, Some(HWND_TOP), 0, 0, cw, ch, SWP_SHOWWINDOW);
            let _ = MoveWindow(ax_hwnd, 0, 0, cw, ch, true);
            let _ = ShowWindow(det_hwnd, SW_SHOW);
            let _ = SetForegroundWindow(det_hwnd);
            let _ = SetActiveWindow(det_hwnd);
            let _ = RedrawWindow(
                Some(clip_hwnd),
                None,
                None,
                RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
            );
            focus_rdp_control(det_hwnd, ax_hwnd, ipao.as_ref());
        }
        Ok(true)
    } else {
        let taken = INSTANCES.with(|cell| {
            let mut map = cell.borrow_mut();
            let inst = map
                .get_mut(&runtime_id)
                .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
            let det = inst.detached_hwnd.take();
            if det.is_some() {
                inst.last_placed = None;
            }
            Ok::<_, anyhow::Error>((
                det,
                inst.main_hwnd,
                inst.clip_hwnd,
                inst.ax_hwnd,
                inst.ipao.clone(),
            ))
        })?;
        let (det_opt, main_hwnd, clip_hwnd, ax_hwnd, ipao) = taken;
        if let Some(det_hwnd) = det_opt {
            unsafe {
                let _ = SetParent(clip_hwnd, Some(main_hwnd));
                let _ = ShowWindow(clip_hwnd, SW_SHOW);
                let uid_ptr = GetWindowLongPtrW(det_hwnd, GWLP_USERDATA) as *mut Uuid;
                if !uid_ptr.is_null() {
                    SetWindowLongPtrW(det_hwnd, GWLP_USERDATA, 0);
                    let _ = Box::from_raw(uid_ptr);
                }
                let _ = DestroyWindow(det_hwnd);
                let _ = SetWindowPos(
                    clip_hwnd,
                    Some(HWND_TOP),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW,
                );
                let _ = RedrawWindow(
                    Some(clip_hwnd),
                    None,
                    None,
                    RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                );
                focus_rdp_control(main_hwnd, ax_hwnd, ipao.as_ref());
            }
        }
        Ok(false)
    }
}

pub fn reconnect_on_ui_thread(
    runtime_id: Uuid,
    new_username: Option<String>,
    new_password: Option<String>,
    new_domain: Option<String>,
) -> Result<()> {
    let snap = INSTANCES.with(|cell| {
        let mut map = cell.borrow_mut();
        let inst = map
            .get_mut(&runtime_id)
            .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
        if let Some(u) = new_username.filter(|s| !s.is_empty()) {
            inst.username = u;
        }
        if let Some(p) = new_password {
            inst.password = p;
        }
        if let Some(d) = new_domain {
            inst.domain = if d.is_empty() { None } else { Some(d) };
        }
        inst.initial_input_focused = false;
        let active_hwnd = inst
            .fullscreen_hwnd
            .or(inst.detached_hwnd)
            .unwrap_or(inst.main_hwnd);
        Ok::<_, anyhow::Error>((
            active_hwnd,
            inst.ax_hwnd,
            inst.dispatch.clone(),
            inst.ipao.clone(),
            inst.host.clone(),
            inst.port,
            inst.username.clone(),
            inst.password.clone(),
            inst.domain.clone(),
            inst.last_view_w.max(800),
            inst.last_view_h.max(600),
            inst.keyboard_hook_mode,
        ))
    })?;

    unsafe {
        let (
            active_hwnd,
            ax_hwnd,
            dispatch,
            ipao,
            host,
            port,
            username,
            password,
            domain,
            w,
            h,
            hook_mode,
        ) = snap;
        let monitor_scale = detect_monitor_scale(active_hwnd);
        let _ = disp_call(&dispatch, "Disconnect", Vec::new());
        apply_rdp_properties(
            &dispatch,
            &host,
            port,
            &username,
            &password,
            domain.as_deref(),
            w,
            h,
            monitor_scale,
            hook_mode,
        )?;
        disp_call(&dispatch, "Connect", Vec::new())?;
        focus_rdp_control(active_hwnd, ax_hwnd, ipao.as_ref());
    }
    Ok(())
}

/// Dedicated Pure-Win32 Fullscreen host for native mstscax RDP (zero OpenGL black-screen!).
pub fn set_rdp_fullscreen_on_ui_thread(runtime_id: Uuid, enter: bool) -> Result<bool> {
    let wake_main: (bool, Option<isize>) = if enter {
        let snap = INSTANCES.with(|cell| {
            let map = cell.borrow();
            let inst = map
                .get(&runtime_id)
                .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
            Ok::<_, anyhow::Error>((
                inst.fullscreen_hwnd.is_some(),
                inst.main_hwnd,
                inst.detached_hwnd,
                inst.clip_hwnd,
                inst.ax_hwnd,
                inst.ipao.clone(),
                inst.title.clone(),
            ))
        })?;
        let (already, main_hwnd, detached_hwnd, clip_hwnd, ax_hwnd, ipao, title_s) = snap;
        if already {
            (true, Some(main_hwnd.0 as isize))
        } else {
            ensure_window_classes();
            unsafe {
                let source_hwnd = detached_hwnd.unwrap_or(main_hwnd);
                let hmon = MonitorFromWindow(source_hwnd, MONITOR_DEFAULTTONEAREST);
                let mut mi = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                if !GetMonitorInfoW(hmon, &mut mi).as_bool() {
                    return Err(anyhow!("GetMonitorInfoW failed"));
                }
                let rc = mi.rcMonitor;
                let mw = (rc.right - rc.left).max(640);
                let mh = (rc.bottom - rc.top).max(480);

                let hinst = GetModuleHandleW(None).unwrap_or_default();
                let cls = wide_null("FerrumTermRdpFullscreen");
                let title = wide_null(&format!("FerrumTerm RDP 全屏 — {title_s}"));

                // Create hidden first (no WS_VISIBLE) and update INSTANCES BEFORE showing/activating
                // so synchronous WM_ACTIVATE / WM_SETFOCUS on fs_hwnd & main_hwnd never hit RefCell conflicts!
                let fs_hwnd = CreateWindowExW(
                    WS_EX_CONTROLPARENT,
                    PCWSTR(cls.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    WS_POPUP | WS_CLIPCHILDREN,
                    rc.left,
                    rc.top,
                    mw,
                    mh,
                    None,
                    None,
                    Some(hinst.into()),
                    None,
                )
                .map_err(|e| anyhow!("CreateWindowExW(rdp_fullscreen) failed: {e}"))?;

                let boxed_id = Box::into_raw(Box::new(runtime_id));
                SetWindowLongPtrW(fs_hwnd, GWLP_USERDATA, boxed_id as isize);

                let bar_h = rdp_fs_bar_height(fs_hwnd);
                let vh = (mh - bar_h).max(64);

                INSTANCES.with(|cell| {
                    if let Some(inst) = cell.borrow_mut().get_mut(&runtime_id) {
                        inst.fullscreen_hwnd = Some(fs_hwnd);
                        inst.fullscreen_bar_hidden = false;
                        inst.last_placed = None;
                        inst.last_view_w = mw as u32;
                        inst.last_view_h = vh as u32;
                    }
                });

                let _ = SetParent(clip_hwnd, Some(fs_hwnd));
                let _ = SetWindowPos(
                    clip_hwnd,
                    Some(HWND_TOP),
                    0,
                    bar_h,
                    mw,
                    vh,
                    SWP_SHOWWINDOW,
                );
                let _ = MoveWindow(ax_hwnd, 0, 0, mw, vh, true);

                let _ = SetWindowPos(
                    fs_hwnd,
                    Some(HWND_TOP),
                    rc.left,
                    rc.top,
                    mw,
                    mh,
                    SWP_SHOWWINDOW,
                );
                let _ = SetForegroundWindow(fs_hwnd);
                let _ = SetActiveWindow(fs_hwnd);
                let _ = InvalidateRect(Some(fs_hwnd), None, true);
                let _ = RedrawWindow(
                    Some(clip_hwnd),
                    None,
                    None,
                    RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                );
                focus_rdp_control(fs_hwnd, ax_hwnd, ipao.as_ref());
            }
            (true, Some(main_hwnd.0 as isize))
        }
    } else {
        let taken = INSTANCES.with(|cell| {
            let mut map = cell.borrow_mut();
            let inst = map
                .get_mut(&runtime_id)
                .ok_or_else(|| anyhow!("Native RDP instance not found"))?;
            let fs = inst.fullscreen_hwnd.take();
            if fs.is_some() {
                inst.last_placed = None;
            }
            Ok::<_, anyhow::Error>((
                fs,
                inst.main_hwnd,
                inst.detached_hwnd,
                inst.clip_hwnd,
                inst.ax_hwnd,
                inst.ipao.clone(),
            ))
        })?;
        let (fs_opt, main_hwnd, detached_hwnd, clip_hwnd, ax_hwnd, ipao) = taken;
        if let Some(fs_hwnd) = fs_opt {
            unsafe {
                let target_parent = detached_hwnd.unwrap_or(main_hwnd);
                let _ = SetParent(clip_hwnd, Some(target_parent));
                if let Some(det) = detached_hwnd {
                    let mut rc = RECT::default();
                    let _ = GetClientRect(det, &mut rc);
                    let cw = (rc.right - rc.left).max(64);
                    let ch = (rc.bottom - rc.top).max(64);
                    let _ = MoveWindow(clip_hwnd, 0, 0, cw, ch, true);
                    let _ = MoveWindow(ax_hwnd, 0, 0, cw, ch, true);
                } else {
                    let _ = ShowWindow(clip_hwnd, SW_SHOW);
                }
                let uid_ptr = GetWindowLongPtrW(fs_hwnd, GWLP_USERDATA) as *mut Uuid;
                if !uid_ptr.is_null() {
                    SetWindowLongPtrW(fs_hwnd, GWLP_USERDATA, 0);
                    let _ = Box::from_raw(uid_ptr);
                }
                let _ = DestroyWindow(fs_hwnd);
                let _ = SetForegroundWindow(target_parent);
                let _ = RedrawWindow(
                    Some(clip_hwnd),
                    None,
                    None,
                    RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                );
                focus_rdp_control(target_parent, ax_hwnd, ipao.as_ref());
            }
        }
        (false, Some(main_hwnd.0 as isize))
    };

    if wake_main.0 {
        // Fit remote RDP display to full monitor resolution & DPI cleanly
        let (vw, vh, zoom) = INSTANCES.with(|cell| {
            cell.try_borrow()
                .ok()
                .and_then(|map| {
                    map.get(&runtime_id)
                        .map(|i| (i.last_view_w, i.last_view_h, i.zoom_percent))
                })
                .unwrap_or((1920, 1080, 100))
        });
        let _ = fit_display_on_ui_thread(runtime_id, vw, vh, zoom);
    }

    if let Some(main_key) = wake_main.1 {
        let wake_cb = MAIN_HOOKS.with(|cell| {
            cell.try_borrow()
                .ok()
                .and_then(|map| map.get(&main_key).map(|st| st.on_wake.clone()))
        });
        if let Some(cb) = wake_cb {
            cb();
        }
    }

    Ok(wake_main.0)
}

pub fn is_rdp_fullscreen_on_ui_thread(runtime_id: Uuid) -> bool {
    INSTANCES.with(|cell| {
        cell.borrow()
            .get(&runtime_id)
            .map(|i| i.fullscreen_hwnd.is_some())
            .unwrap_or(false)
    })
}

pub fn destroy_on_ui_thread(runtime_id: Uuid) {
    let removed = INSTANCES.with(|cell| cell.borrow_mut().remove(&runtime_id));
    if let Some(inst) = removed {
        unsafe {
            let focused = GetFocus();
            let had_focus = !focused.is_invalid()
                && (focused == inst.clip_hwnd || IsChild(inst.clip_hwnd, focused).as_bool());
            let _ = disp_call(&inst.dispatch, "Disconnect", Vec::new());
            if let Some(fs_hwnd) = inst.fullscreen_hwnd {
                let uid_ptr = GetWindowLongPtrW(fs_hwnd, GWLP_USERDATA) as *mut Uuid;
                if !uid_ptr.is_null() {
                    SetWindowLongPtrW(fs_hwnd, GWLP_USERDATA, 0);
                    let _ = Box::from_raw(uid_ptr);
                }
                let _ = DestroyWindow(fs_hwnd);
            }
            if let Some(det_hwnd) = inst.detached_hwnd {
                let uid_ptr = GetWindowLongPtrW(det_hwnd, GWLP_USERDATA) as *mut Uuid;
                if !uid_ptr.is_null() {
                    SetWindowLongPtrW(det_hwnd, GWLP_USERDATA, 0);
                    let _ = Box::from_raw(uid_ptr);
                }
                let _ = DestroyWindow(det_hwnd);
            }
            let _ = DestroyWindow(inst.clip_hwnd);
            if GetForegroundWindow() == inst.main_hwnd
                && (had_focus || GetFocus().is_invalid())
            {
                let _ = SetFocus(Some(inst.main_hwnd));
            }
        }
    }
}

// ============================================================================
// Main Window Multi-Monitor DPI, Drag Hook & Native Borderless Fullscreen
// ============================================================================

struct SavedWindowState {
    style: isize,
    ex_style: isize,
    placement: WINDOWPLACEMENT,
    was_zoomed: bool,
}

struct MainHookState {
    orig_wndproc: WNDPROC,
    on_wake: Arc<dyn Fn() + Send + Sync>,
}

static MAIN_IN_SIZEMOVE: AtomicBool = AtomicBool::new(false);
static MAIN_MOVE_GEN: AtomicU64 = AtomicU64::new(0);
static MAIN_DEFERRED_WAKE: AtomicBool = AtomicBool::new(false);
static IN_DPI_FIX: AtomicBool = AtomicBool::new(false);

thread_local! {
    static FULLSCREEN_SAVED: RefCell<HashMap<isize, SavedWindowState>> = RefCell::new(HashMap::new());
    static MAIN_HOOKS: RefCell<HashMap<isize, MainHookState>> = RefCell::new(HashMap::new());
}

pub fn is_main_window_in_sizemove() -> bool {
    MAIN_IN_SIZEMOVE.load(Ordering::SeqCst)
}

pub fn main_window_move_generation() -> u64 {
    MAIN_MOVE_GEN.load(Ordering::SeqCst)
}

pub fn ensure_clip_children_on_ui_thread(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let needed = WS_CLIPCHILDREN.0 as isize;
        if (style & needed) == 0 {
            SetWindowLongPtrW(hwnd, GWL_STYLE, style | needed);
        }
    }
}

pub fn get_client_rect_phys(hwnd_raw: isize) -> Option<(i32, i32)> {
    if hwnd_raw == 0 {
        return None;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut c_void);
        let mut rc = RECT::default();
        if GetClientRect(hwnd, &mut rc).is_ok() {
            let w = (rc.right - rc.left).max(0);
            let h = (rc.bottom - rc.top).max(0);
            if w > 0 && h > 0 {
                return Some((w, h));
            }
        }
    }
    None
}

pub fn get_window_dpi(hwnd_raw: isize) -> u32 {
    if hwnd_raw == 0 {
        return 96;
    }
    unsafe {
        let dpi = GetDpiForWindow(HWND(hwnd_raw as *mut c_void));
        if dpi == 0 { 96 } else { dpi }
    }
}

const WM_APP_SET_FULLSCREEN: u32 = WM_APP + 41;
const WM_APP_RESET_MODIFIERS: u32 = WM_APP + 42;

/// Asynchronously posts borderless fullscreen transition so it NEVER executes re-entrantly inside
/// eframe::App::ui / OpenGL SwapBuffers!
pub fn request_borderless_fullscreen_async(hwnd_raw: isize, fullscreen: bool) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let _ = PostMessageW(
            Some(HWND(hwnd_raw as *mut c_void)),
            WM_APP_SET_FULLSCREEN,
            WPARAM(if fullscreen { 1 } else { 0 }),
            LPARAM(0),
        );
    }
}

/// Bulletproof Win32 DWM-composited borderless fullscreen on the window's CURRENT monitor.
/// Uses `mh + 1` to prevent AMD/NVIDIA WGL drivers from entering Exclusive Fullscreen DWM bypass
/// (which causes black screens on OpenGL windows on Windows 10/11!).
pub fn set_borderless_fullscreen_on_ui_thread(hwnd_raw: isize, fullscreen: bool) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut c_void);
    unsafe {
        if fullscreen {
            let already = FULLSCREEN_SAVED.with(|m| m.borrow().contains_key(&hwnd_raw));
            if already {
                return true;
            }
            let was_zoomed = IsZoomed(hwnd).as_bool();
            let saved_style = GetWindowLongPtrW(hwnd, GWL_STYLE);
            let saved_ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let mut placement = WINDOWPLACEMENT {
                length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
                ..Default::default()
            };
            let _ = GetWindowPlacement(hwnd, &mut placement);

            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if !GetMonitorInfoW(hmon, &mut mi).as_bool() {
                return false;
            }
            let rc = mi.rcMonitor;
            let mw = (rc.right - rc.left).max(320);
            // CRITICAL: +1px height prevents AMD/NVIDIA OpenGL WGL exclusive-fullscreen bypass
            // (keeping DWM composition alive so OpenGL NEVER turns black!).
            let mh = (rc.bottom - rc.top).max(240) + 1;

            FULLSCREEN_SAVED.with(|m| {
                m.borrow_mut().insert(
                    hwnd_raw,
                    SavedWindowState {
                        style: saved_style,
                        ex_style: saved_ex_style,
                        placement,
                        was_zoomed,
                    },
                );
            });

            if was_zoomed {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }

            let strip = (WS_CAPTION.0
                | WS_THICKFRAME.0
                | WS_MINIMIZEBOX.0
                | WS_MAXIMIZEBOX.0
                | WS_SYSMENU.0
                | WS_MAXIMIZE.0) as isize;
            let fs_style = (saved_style & !strip)
                | (WS_POPUP.0 | WS_VISIBLE.0 | WS_CLIPCHILDREN.0) as isize;
            let strip_ex = (WS_EX_DLGMODALFRAME.0
                | WS_EX_WINDOWEDGE.0
                | WS_EX_CLIENTEDGE.0
                | WS_EX_STATICEDGE.0) as isize;
            let fs_ex = saved_ex_style & !strip_ex;

            SetWindowLongPtrW(hwnd, GWL_STYLE, fs_style);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, fs_ex);
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_TOP),
                rc.left,
                rc.top,
                mw,
                mh,
                SWP_FRAMECHANGED | SWP_NOOWNERZORDER | SWP_SHOWWINDOW,
            );
            let _ = InvalidateRect(Some(hwnd), None, false);
            MAIN_MOVE_GEN.fetch_add(1, Ordering::SeqCst);
            true
        } else {
            let saved = FULLSCREEN_SAVED.with(|m| m.borrow_mut().remove(&hwnd_raw));
            if let Some(st) = saved {
                let restored_style =
                    (st.style & !(WS_POPUP.0 as isize)) | (WS_CLIPCHILDREN.0 as isize);
                SetWindowLongPtrW(hwnd, GWL_STYLE, restored_style);
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, st.ex_style);
                let _ = SetWindowPlacement(hwnd, &st.placement);
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                );
                if st.was_zoomed {
                    let _ = ShowWindow(hwnd, SW_MAXIMIZE);
                }
                let _ = InvalidateRect(Some(hwnd), None, false);
                MAIN_MOVE_GEN.fetch_add(1, Ordering::SeqCst);
            }
            false
        }
    }
}

/// Installs a lightweight Win32 WndProc hook on the main eframe window to:
/// 1. Track live drag/resize (`WM_ENTERSIZEMOVE` / `WM_EXITSIZEMOVE`) so heavy RDP display
///    reconfiguration never freezes cross-monitor dragging.
/// 2. Clamp oversized windows cleanly inside the destination monitor work area on mixed-DPI
///    `WM_DPICHANGED` transitions and immediately wake egui + preserve `WS_CLIPCHILDREN`.
pub fn install_main_window_hook(hwnd_raw: isize, on_wake: Arc<dyn Fn() + Send + Sync>) {
    if hwnd_raw == 0 {
        return;
    }
    MAIN_HOOKS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.contains_key(&hwnd_raw) {
            return;
        }
        unsafe {
            disable_winit_raw_input();
            let hwnd = HWND(hwnd_raw as *mut c_void);
            let prev_raw = SetWindowLongPtrW(
                hwnd,
                GWLP_WNDPROC,
                main_subclass_wnd_proc as *const () as isize,
            );
            let orig_wndproc: WNDPROC = if prev_raw != 0 {
                std::mem::transmute(prev_raw)
            } else {
                None
            };
            map.insert(
                hwnd_raw,
                MainHookState {
                    orig_wndproc,
                    on_wake,
                },
            );
        }
    });
}

unsafe extern "system" fn main_subclass_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let key = hwnd.0 as isize;
    let (orig, wake) = MAIN_HOOKS.with(|cell| {
        cell.borrow()
            .get(&key)
            .map(|s| (s.orig_wndproc, Some(s.on_wake.clone())))
            .unwrap_or((None, None))
    });

    if msg == WM_APP_SET_FULLSCREEN {
        let enter = wparam.0 != 0;
        set_borderless_fullscreen_on_ui_thread(key, enter);
        if let Some(f) = wake {
            f();
        }
        return LRESULT(0);
    }

    if msg == WM_APP_RESET_MODIFIERS {
        drain_pending_modifier_resets();
        return LRESULT(0);
    }

    match msg {
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
            // Clicking anywhere on the egui surface (modals, sidebar, toolbar, SSH terminal)
            // delivers mouse-down to main_hwnd, whereas winit 0.30 does NOT call SetFocus(hwnd).
            // If Win32 focus was held by an embedded RDP child HWND (or NULL after hiding it),
            // restore focus to main_hwnd BEFORE winit handles the click so typing works immediately!
            if GetFocus() != hwnd {
                deactivate_embedded_rdp_on_main(hwnd);
                let _ = SetFocus(Some(hwnd));
            }
        }
        WM_ENTERSIZEMOVE => {
            MAIN_IN_SIZEMOVE.store(true, Ordering::SeqCst);
        }
        WM_EXITSIZEMOVE => {
            MAIN_IN_SIZEMOVE.store(false, Ordering::SeqCst);
            MAIN_MOVE_GEN.fetch_add(1, Ordering::SeqCst);
        }
        WM_DISPLAYCHANGE => {
            MAIN_MOVE_GEN.fetch_add(1, Ordering::SeqCst);
        }
        _ => {}
    }

    let res = CallWindowProcW(orig, hwnd, msg, wparam, lparam);

    match msg {
        WM_DPICHANGED => {
            ensure_clip_children_on_ui_thread(key);
            MAIN_MOVE_GEN.fetch_add(1, Ordering::SeqCst);

            // Prevent winit 0.30's WM_DPICHANGED conservative_rect nudge from bouncing, jumping
            // out from under the cursor, or overshooting a smaller destination monitor!
            if lparam.0 != 0
                && !IsZoomed(hwnd).as_bool()
                && !IN_DPI_FIX.swap(true, Ordering::SeqCst)
            {
                let suggested = *(lparam.0 as *const RECT);
                let target_mon = MonitorFromRect(&suggested, MONITOR_DEFAULTTONEAREST);
                let mut mi = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                if GetMonitorInfoW(target_mon, &mut mi).as_bool() {
                    let work = mi.rcWork;
                    let work_w = (work.right - work.left).max(640);
                    let work_h = (work.bottom - work.top).max(480);

                    if MAIN_IN_SIZEMOVE.load(Ordering::SeqCst) {
                        // During cross-monitor drag, honor Windows's suggested_rect (clamped to work area)
                        // so the title bar stays smoothly glued to the mouse cursor with zero ping-pong bounce!
                        let sug_w = (suggested.right - suggested.left).clamp(640, work_w);
                        let sug_h = (suggested.bottom - suggested.top).clamp(420, work_h);
                        let sug_x = suggested.left.clamp(work.left, (work.right - sug_w).max(work.left));
                        let sug_y = suggested.top.clamp(work.top, (work.bottom - sug_h).max(work.top));
                        let _ = SetWindowPos(
                            hwnd,
                            None,
                            sug_x,
                            sug_y,
                            sug_w,
                            sug_h,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    } else {
                        let mut cur_rc = RECT::default();
                        if GetWindowRect(hwnd, &mut cur_rc).is_ok() {
                            let cur_w = cur_rc.right - cur_rc.left;
                            let cur_h = cur_rc.bottom - cur_rc.top;
                            if cur_w > work_w || cur_h > work_h {
                                let new_w = cur_w.min(work_w - 24).max(640);
                                let new_h = cur_h.min(work_h - 24).max(420);
                                let new_x = cur_rc
                                    .left
                                    .clamp(work.left, (work.right - new_w).max(work.left));
                                let new_y = cur_rc
                                    .top
                                    .clamp(work.top, (work.bottom - new_h).max(work.top));
                                let _ = SetWindowPos(
                                    hwnd,
                                    None,
                                    new_x,
                                    new_y,
                                    new_w,
                                    new_h,
                                    SWP_NOZORDER | SWP_NOACTIVATE,
                                );
                            }
                        }
                    }
                }
                IN_DPI_FIX.store(false, Ordering::SeqCst);
            }
            let _ = InvalidateRect(Some(hwnd), None, false);
            if let Some(f) = wake {
                f();
            }
        }
        WM_EXITSIZEMOVE => {
            ensure_clip_children_on_ui_thread(key);
            let _ = InvalidateRect(Some(hwnd), None, false);
            if let Some(f) = wake {
                f();
            }
        }
        WM_DISPLAYCHANGE => {
            // Fullscreen games broadcast WM_DISPLAYCHANGE whenever launching, alt-tabbing, or
            // switching resolution/refresh rate. Never force an OpenGL SwapBuffers or COM RDP
            // display update while FerrumTerm is in the background or minimized — defer until
            // FerrumTerm actually regains foreground!
            ensure_clip_children_on_ui_thread(key);
            if is_host_window_foreground(hwnd) {
                let _ = InvalidateRect(Some(hwnd), None, false);
                if let Some(f) = wake {
                    f();
                }
            } else {
                MAIN_DEFERRED_WAKE.store(true, Ordering::SeqCst);
            }
        }
        WM_SIZE => {
            ensure_clip_children_on_ui_thread(key);
            if wparam.0 == SIZE_MINIMIZED as usize {
                // Hide visible embedded RDP HWNDs while minimized so mstscax suspends background
                // GDI rendering and releases any active WH_KEYBOARD_LL hook cleanly.
                let to_hide: Vec<(HWND, Option<IOleInPlaceActiveObject>)> = INSTANCES.with(|cell| {
                    let Ok(mut map) = cell.try_borrow_mut() else {
                        return Vec::new();
                    };
                    let mut out = Vec::new();
                    for inst in map.values_mut() {
                        if inst.main_hwnd == hwnd
                            && inst.detached_hwnd.is_none()
                            && inst.fullscreen_hwnd.is_none()
                            && inst.last_placed.map(|p| p.4).unwrap_or(false)
                            && !inst.minimized_hidden
                        {
                            inst.minimized_hidden = true;
                            out.push((inst.clip_hwnd, inst.ipao.clone()));
                        }
                    }
                    out
                });
                for (clip_hwnd, ipao) in to_hide {
                    deactivate_rdp_instance(clip_hwnd, ipao.as_ref());
                    let _ = ShowWindow(clip_hwnd, SW_HIDE);
                }
            } else {
                let to_restore: Vec<HWND> = INSTANCES.with(|cell| {
                    let Ok(mut map) = cell.try_borrow_mut() else {
                        return Vec::new();
                    };
                    let mut out = Vec::new();
                    for inst in map.values_mut() {
                        if inst.main_hwnd == hwnd && inst.minimized_hidden {
                            inst.minimized_hidden = false;
                            if inst.detached_hwnd.is_none()
                                && inst.fullscreen_hwnd.is_none()
                                && inst.last_placed.map(|p| p.4).unwrap_or(false)
                            {
                                out.push(inst.clip_hwnd);
                            }
                        }
                    }
                    out
                });
                for clip_hwnd in to_restore {
                    let _ = ShowWindow(clip_hwnd, SW_SHOWNOACTIVATE);
                    let _ = RedrawWindow(
                        Some(clip_hwnd),
                        None,
                        None,
                        RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
                    );
                }
                if !IsIconic(hwnd).as_bool() {
                    if let Some(f) = wake {
                        f();
                    }
                }
            }
        }
        WM_ACTIVATEAPP => {
            if wparam.0 == 0 {
                // Entire FerrumTerm process deactivated (e.g. user switched into a local game).
                // Guarantee EVERY embedded/detached/fullscreen RDP drops OLE activation and
                // IHWindowClass focus so mstscax immediately calls UnhookWindowsHookEx(WH_KEYBOARD_LL)!
                deactivate_all_rdp_instances();
            }
        }
        WM_ACTIVATE => {
            let act_state = (wparam.0 & 0xFFFF) as u32;
            let active = act_state != WA_INACTIVE;
            if active {
                if MAIN_DEFERRED_WAKE.swap(false, Ordering::SeqCst) {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                    if let Some(f) = wake {
                        f();
                    }
                }
                let embedded_visible: Vec<(HWND, Option<IOleInPlaceActiveObject>)> =
                    INSTANCES.with(|cell| {
                        let Ok(map) = cell.try_borrow() else {
                            return Vec::new();
                        };
                        map.values()
                            .filter(|i| {
                                i.main_hwnd == hwnd
                                    && i.detached_hwnd.is_none()
                                    && i.fullscreen_hwnd.is_none()
                                    && !i.minimized_hidden
                                    && i.last_placed.map(|p| p.4).unwrap_or(false)
                            })
                            .map(|i| (i.ax_hwnd, i.ipao.clone()))
                            .collect()
                    });
                let mut focused_one = false;
                for (ax, ipao) in embedded_visible {
                    if let Some(ref active_obj) = ipao {
                        let _ = active_obj.OnFrameWindowActivate(true);
                    }
                    if act_state == WA_ACTIVE && !focused_one {
                        // Alt-Tab back to FerrumTerm with an embedded RDP pane visible -> restore IHWindowClass focus!
                        focus_rdp_control_unchecked(ax, ipao.as_ref());
                        focused_one = true;
                    }
                }
            } else {
                // Deactivating FerrumTerm (e.g. clicking/Alt-Tabbing into a local game):
                // Release OLE activation & IHWindowClass focus on ALL embedded instances so
                // mstscax immediately unhooks WH_KEYBOARD_LL, and NEVER block WM_ACTIVATE on
                // synchronous COM SendKeys (post async reset only when a modifier key is held).
                let embedded_all: Vec<(Uuid, HWND, Option<IOleInPlaceActiveObject>)> =
                    INSTANCES.with(|cell| {
                        let Ok(map) = cell.try_borrow() else {
                            return Vec::new();
                        };
                        map.iter()
                            .filter(|(_, i)| {
                                i.main_hwnd == hwnd
                                    && i.detached_hwnd.is_none()
                                    && i.fullscreen_hwnd.is_none()
                            })
                            .map(|(&uid, i)| (uid, i.clip_hwnd, i.ipao.clone()))
                            .collect()
                    });
                for (uid, clip, ipao) in embedded_all {
                    deactivate_rdp_instance(clip, ipao.as_ref());
                    post_async_modifier_reset_if_needed(hwnd, uid);
                }
            }
        }
        _ => {}
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instantiates_mstscax_activex_with_hidpi_and_remote_keyboard_hook() {
        let atl = get_atl().expect("atl.dll must load");
        ensure_window_classes();
        unsafe {
            let _ = OleInitialize(None);
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let host = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                1280,
                800,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("host HWND created");

            let prog = wide_null("MsTscAx.MsTscAx.12");
            let mut cont: *mut c_void = std::ptr::null_mut();
            let mut ctrl: *mut c_void = std::ptr::null_mut();
            let hr = (atl.create_control_ex)(
                prog.as_ptr(),
                host,
                std::ptr::null_mut(),
                &mut cont,
                &mut ctrl,
                &GUID::zeroed(),
                std::ptr::null_mut(),
            );
            assert!(hr.is_ok(), "AtlAxCreateControlEx failed: 0x{:08x}", hr.0);
            if !cont.is_null() {
                drop(IUnknown::from_raw(cont));
            }
            let unk = IUnknown::from_raw(ctrl);
            let disp: IDispatch = unk.cast().expect("QueryInterface(IDispatch) failed");
            let ipao: IOleInPlaceActiveObject = unk
                .cast()
                .expect("QueryInterface(IOleInPlaceActiveObject) failed");
            apply_rdp_properties(
                &disp,
                "127.0.0.1",
                3389,
                "Administrator",
                "TestPass123",
                Some("WORKGROUP"),
                1920,
                1080,
                150,
                1,
            )
            .expect("apply_rdp_properties failed");

            // Verify IMsRdpExtendedSettings explicitly succeeds for DesktopScaleFactor & DeviceScaleFactor
            set_extended_property(&disp, "DesktopScaleFactor", make_var_u4(150))
                .expect("DesktopScaleFactor extended property failed");
            set_extended_property(&disp, "DeviceScaleFactor", make_var_u4(100))
                .expect("DeviceScaleFactor extended property failed");
            // Verify SecuredSettings3.KeyboardHookMode == 1 (remote shortcuts enabled)
            let sec = disp_get_dispatch(&disp, "SecuredSettings3").expect("SecuredSettings3 missing");
            let hook_mode = disp_get_i2(&sec, "KeyboardHookMode").unwrap_or(-1);
            assert_eq!(hook_mode, 1, "KeyboardHookMode must be 1 (remote)");
            // Verify AcceleratorPassthrough, EnableWindowsKey & VideoPlaybackMode = 0 (GPU spike guard)
            let adv = disp_get_dispatch(&disp, "AdvancedSettings9").expect("AdvancedSettings9 missing");
            assert_eq!(disp_get_i2(&adv, "AcceleratorPassthrough").unwrap_or(-1), 1);
            assert_eq!(disp_get_i2(&adv, "EnableWindowsKey").unwrap_or(-1), 1);
            assert_eq!(
                disp_get_i2(&adv, "VideoPlaybackMode").unwrap_or(-1),
                0,
                "VideoPlaybackMode must be disabled when EnableHardwareMode=false to prevent DXVA/Copy GPU spikes"
            );
            // Verify IOleInPlaceActiveObject activation & TranslateAccelerator work cleanly
            assert!(ipao.OnFrameWindowActivate(true).is_ok());
            let ctrl_hwnd = ipao.GetWindow().expect("IOleInPlaceActiveObject::GetWindow");
            assert!(!ctrl_hwnd.is_invalid());
            let shift_msg = MSG {
                hwnd: ctrl_hwnd,
                message: WM_KEYFIRST,
                wParam: WPARAM(0x10),
                lParam: LPARAM((0x2A << 16) | 1),
                ..Default::default()
            };
            let ta_hr = translate_accelerator_raw(&ipao, &shift_msg as *const MSG);
            assert!(
                ta_hr.0 == 0 || ta_hr.0 == 1,
                "TranslateAccelerator should return S_OK(0) or S_FALSE(1), got 0x{:08x}",
                ta_hr.0
            );
            // Verify IME recovery after winit-style IACE_CHILDREN wipe
            let _ = ImmAssociateContextEx(host, HIMC::default(), IACE_CHILDREN);
            restore_rdp_ime_context(host, true);
            let himc = ImmGetContext(ctrl_hwnd);
            if !himc.is_invalid() {
                let _ = ImmReleaseContext(ctrl_hwnd, himc);
            }
            // Verify raw keyboard unregister does not fail
            disable_winit_raw_keyboard_input();

            let _ = DestroyWindow(host);
        }
    }

    #[test]
    fn borderless_fullscreen_enters_and_restores_from_maximized() {
        ensure_window_classes();
        unsafe {
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                40,
                40,
                1000,
                700,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("test window created");

            let _ = ShowWindow(hwnd, SW_MAXIMIZE);
            let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            assert!(GetMonitorInfoW(hmon, &mut mi).as_bool());

            let raw = hwnd.0 as isize;
            assert!(set_borderless_fullscreen_on_ui_thread(raw, true));
            let mut fs_rc = RECT::default();
            GetWindowRect(hwnd, &mut fs_rc).unwrap();
            assert_eq!(fs_rc.left, mi.rcMonitor.left);
            assert_eq!(fs_rc.top, mi.rcMonitor.top);
            assert_eq!(fs_rc.right, mi.rcMonitor.right);
            assert_eq!(fs_rc.bottom, mi.rcMonitor.bottom + 1);

            assert!(!set_borderless_fullscreen_on_ui_thread(raw, false));
            let _ = DestroyWindow(hwnd);
        }
    }

    #[test]
    fn main_subclass_restores_focus_from_child_on_lbuttondown() {
        use windows::Win32::UI::WindowsAndMessaging::SendMessageW;
        ensure_window_classes();
        unsafe {
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let main_hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                20,
                20,
                400,
                300,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("main test window created");
            let child_hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_CHILD | WS_VISIBLE,
                10,
                10,
                150,
                150,
                Some(main_hwnd),
                None,
                Some(hinst.into()),
                None,
            )
            .expect("child test window created");

            install_main_window_hook(main_hwnd.0 as isize, Arc::new(|| {}));
            let _ = SetForegroundWindow(main_hwnd);
            let _ = SetFocus(Some(child_hwnd));
            if GetFocus() == child_hwnd {
                let _ = SendMessageW(main_hwnd, WM_LBUTTONDOWN, Some(WPARAM(1)), Some(LPARAM(0)));
                assert_eq!(
                    GetFocus(),
                    main_hwnd,
                    "WM_LBUTTONDOWN on main_hwnd must restore Win32 keyboard focus from child HWND"
                );
            }

            let _ = DestroyWindow(main_hwnd);
        }
    }

    #[test]
    fn two_mstscax_instances_do_not_corrupt_internal_child_styles() {
        let atl = get_atl().expect("atl.dll must load");
        ensure_window_classes();
        unsafe {
            let _ = OleInitialize(None);
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let main_hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                0,
                0,
                1280,
                800,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("main_hwnd");

            let create_one = |parent: HWND| -> (HWND, HWND, IDispatch) {
                let clip = CreateWindowExW(
                    WS_EX_CONTROLPARENT,
                    PCWSTR(cls.as_ptr()),
                    PCWSTR(empty.as_ptr()),
                    WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
                    0,
                    0,
                    640,
                    480,
                    Some(parent),
                    None,
                    Some(hinst.into()),
                    None,
                )
                .unwrap();
                let ax = CreateWindowExW(
                    WS_EX_CONTROLPARENT,
                    PCWSTR(cls.as_ptr()),
                    PCWSTR(empty.as_ptr()),
                    WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_TABSTOP,
                    0,
                    0,
                    640,
                    480,
                    Some(clip),
                    None,
                    Some(hinst.into()),
                    None,
                )
                .unwrap();
                let prog = wide_null("MsTscAx.MsTscAx.12");
                let mut cont: *mut c_void = std::ptr::null_mut();
                let mut ctrl: *mut c_void = std::ptr::null_mut();
                let hr = (atl.create_control_ex)(
                    prog.as_ptr(),
                    ax,
                    std::ptr::null_mut(),
                    &mut cont,
                    &mut ctrl,
                    &GUID::zeroed(),
                    std::ptr::null_mut(),
                );
                assert!(hr.is_ok(), "AtlAxCreateControlEx failed: 0x{:08x}", hr.0);
                if !cont.is_null() {
                    drop(IUnknown::from_raw(cont));
                }
                let unk = IUnknown::from_raw(ctrl);
                let disp: IDispatch = unk.cast().unwrap();
                apply_rdp_properties(
                    &disp,
                    "127.0.0.1",
                    3389,
                    "Administrator",
                    "TestPass",
                    None,
                    1280,
                    720,
                    150,
                    1,
                )
                .unwrap();
                (clip, ax, disp)
            };

            let (clip1, ax1, disp1) = create_one(main_hwnd);
            // Verify EnableHardwareMode = false succeeds on MsTscAx.12 (prevents multi-RDP white screen)
            set_extended_property(&disp1, "EnableHardwareMode", make_var_bool(false))
                .expect("EnableHardwareMode=false failed");

            // Record style of ax1 (a grandchild of main_hwnd) before creating RDP #2
            let ax1_style_before = GetWindowLongPtrW(ax1, GWL_STYLE);

            // Simulate creating RDP #2 calling our non-recursive ensure_clip_siblings_proc
            let _ = EnumChildWindows(
                Some(main_hwnd),
                Some(ensure_clip_siblings_proc),
                LPARAM(main_hwnd.0 as isize),
            );
            let (_clip2, _ax2, _disp2) = create_one(main_hwnd);

            let ax1_style_after = GetWindowLongPtrW(ax1, GWL_STYLE);
            assert_eq!(
                ax1_style_before, ax1_style_after,
                "Creating RDP #2 must NEVER mutate styles of RDP #1's internal child HWNDs!"
            );
            assert_ne!(
                GetWindowLongPtrW(clip1, GWL_STYLE) & (WS_CLIPSIBLINGS.0 as isize),
                0,
                "Direct child clip1 must keep WS_CLIPSIBLINGS"
            );

            let _ = DestroyWindow(main_hwnd);
        }
    }

    #[test]
    fn rdp_fullscreen_and_detach_enter_and_exit_without_refcell_panic() {
        let atl = get_atl().expect("atl.dll must load");
        ensure_window_classes();
        unsafe {
            let _ = OleInitialize(None);
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let main_hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                40,
                40,
                1024,
                720,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("main_hwnd");
            install_main_window_hook(main_hwnd.0 as isize, Arc::new(|| {}));

            let clip_hwnd = CreateWindowExW(
                WS_EX_CONTROLPARENT,
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
                0,
                0,
                800,
                600,
                Some(main_hwnd),
                None,
                Some(hinst.into()),
                None,
            )
            .unwrap();
            let ax_hwnd = CreateWindowExW(
                WS_EX_CONTROLPARENT,
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_TABSTOP,
                0,
                0,
                800,
                600,
                Some(clip_hwnd),
                None,
                Some(hinst.into()),
                None,
            )
            .unwrap();
            let prog = wide_null("MsTscAx.MsTscAx.12");
            let mut cont: *mut c_void = std::ptr::null_mut();
            let mut ctrl: *mut c_void = std::ptr::null_mut();
            let hr = (atl.create_control_ex)(
                prog.as_ptr(),
                ax_hwnd,
                std::ptr::null_mut(),
                &mut cont,
                &mut ctrl,
                &GUID::zeroed(),
                std::ptr::null_mut(),
            );
            assert!(hr.is_ok());
            if !cont.is_null() {
                drop(IUnknown::from_raw(cont));
            }
            let unk = IUnknown::from_raw(ctrl);
            let dispatch: IDispatch = unk.cast().unwrap();
            let ipao: Option<IOleInPlaceActiveObject> = unk.cast().ok();

            let uid = Uuid::new_v4();
            INSTANCES.with(|cell| {
                cell.borrow_mut().insert(
                    uid,
                    NativeRdpInstance {
                        main_hwnd,
                        clip_hwnd,
                        ax_hwnd,
                        detached_hwnd: None,
                        fullscreen_hwnd: None,
                        fullscreen_bar_hidden: false,
                        dispatch,
                        ipao,
                        title: "FsTest".into(),
                        host: "127.0.0.1".into(),
                        port: 3389,
                        username: "admin".into(),
                        password: String::new(),
                        domain: None,
                        keyboard_hook_mode: 1,
                        initial_input_focused: false,
                        last_view_w: 800,
                        last_view_h: 600,
                        zoom_percent: 100,
                        last_applied_w: 800,
                        last_applied_h: 600,
                        last_applied_scale: 100,
                        last_placed: Some((0, 0, 800, 600, true)),
                        minimized_hidden: false,
                        on_detached_changed: None,
                    },
                );
            });

            // Enter & exit RDP fullscreen (triggers synchronous WM_ACTIVATE on BOTH main_hwnd & fs_hwnd!)
            assert!(set_rdp_fullscreen_on_ui_thread(uid, true).expect("enter rdp fullscreen"));
            assert!(is_rdp_fullscreen_on_ui_thread(uid));
            assert!(!set_rdp_fullscreen_on_ui_thread(uid, false).expect("exit rdp fullscreen"));
            assert!(!is_rdp_fullscreen_on_ui_thread(uid));

            // Enter & exit detached RDP window
            assert!(set_detached_on_ui_thread(uid, true).expect("detach rdp"));
            assert!(!set_detached_on_ui_thread(uid, false).expect("reattach rdp"));

            destroy_on_ui_thread(uid);
            let _ = DestroyWindow(main_hwnd);
        }
    }

    #[test]
    fn disable_winit_raw_input_removes_both_keyboard_and_mouse() {
        use windows::Win32::UI::Input::{GetRegisteredRawInputDevices, RIDEV_DEVNOTIFY};
        ensure_window_classes();
        unsafe {
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let target = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                200,
                200,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("raw input test window");

            // Mirror winit 0.30's startup Raw Input Mouse + Keyboard registration
            let reg = [
                RAWINPUTDEVICE {
                    usUsagePage: 0x01,
                    usUsage: 0x02,
                    dwFlags: RIDEV_DEVNOTIFY,
                    hwndTarget: target,
                },
                RAWINPUTDEVICE {
                    usUsagePage: 0x01,
                    usUsage: 0x06,
                    dwFlags: RIDEV_DEVNOTIFY,
                    hwndTarget: target,
                },
            ];
            RegisterRawInputDevices(&reg, std::mem::size_of::<RAWINPUTDEVICE>() as u32)
                .expect("winit-style raw input registration must succeed");

            disable_winit_raw_input();

            let mut count = 0u32;
            let _ = GetRegisteredRawInputDevices(
                None,
                &mut count,
                std::mem::size_of::<RAWINPUTDEVICE>() as u32,
            );
            let mut list = vec![RAWINPUTDEVICE::default(); count as usize];
            if count > 0 {
                let got = GetRegisteredRawInputDevices(
                    Some(list.as_mut_ptr()),
                    &mut count,
                    std::mem::size_of::<RAWINPUTDEVICE>() as u32,
                );
                assert_ne!(got, u32::MAX);
                list.truncate(got as usize);
            }
            assert!(
                !list
                    .iter()
                    .any(|d| d.usUsagePage == 0x01 && (d.usUsage == 0x02 || d.usUsage == 0x06)),
                "Neither HID Mouse (0x01/0x02) nor Keyboard (0x01/0x06) may remain registered after disable_winit_raw_input(), found: {list:?}"
            );

            let _ = DestroyWindow(target);
        }
    }

    #[test]
    fn apply_rdp_properties_hardens_gaming_and_background_isolation() {
        let atl = get_atl().expect("atl.dll must load");
        ensure_window_classes();
        unsafe {
            let _ = OleInitialize(None);
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            let host = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                800,
                600,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("host HWND");

            let prog = wide_null("MsTscAx.MsTscAx.12");
            let mut cont: *mut c_void = std::ptr::null_mut();
            let mut ctrl: *mut c_void = std::ptr::null_mut();
            let hr = (atl.create_control_ex)(
                prog.as_ptr(),
                host,
                std::ptr::null_mut(),
                &mut cont,
                &mut ctrl,
                &GUID::zeroed(),
                std::ptr::null_mut(),
            );
            assert!(hr.is_ok(), "AtlAxCreateControlEx failed: 0x{:08x}", hr.0);
            if !cont.is_null() {
                drop(IUnknown::from_raw(cont));
            }
            let unk = IUnknown::from_raw(ctrl);
            let disp: IDispatch = unk.cast().unwrap();

            apply_rdp_properties(
                &disp,
                "127.0.0.1",
                3389,
                "Administrator",
                "TestPass123",
                None,
                1920,
                1080,
                125,
                2,
            )
            .expect("apply_rdp_properties(mode=2)");

            let sec = disp_get_dispatch(&disp, "SecuredSettings3").unwrap();
            assert_eq!(disp_get_i2(&sec, "KeyboardHookMode").unwrap_or(-1), 2);
            let adv = disp_get_dispatch(&disp, "AdvancedSettings9").unwrap();
            assert_eq!(
                disp_get_i2(&adv, "GrabFocusOnConnect").unwrap_or(-1),
                0,
                "GrabFocusOnConnect must be false so background reconnects never steal game focus"
            );
            assert_eq!(disp_get_i2(&adv, "RelativeMouseMode").unwrap_or(-1), 0);
            assert_eq!(disp_get_i2(&adv, "EnableSuperPan").unwrap_or(-1), 0);
            assert_eq!(disp_get_i2(&adv, "allowBackgroundInput").unwrap_or(-1), 0);
            assert_eq!(disp_get_i2(&adv, "EnableWindowsKey").unwrap_or(-1), 1);
            for dev_prop in [
                "RedirectDevices",
                "RedirectPOSDevices",
                "RedirectSmartCards",
                "RedirectPrinters",
                "RedirectPorts",
                "RedirectDrives",
            ] {
                assert_eq!(
                    disp_get_i2(&adv, dev_prop).unwrap_or(-1),
                    0,
                    "{dev_prop} must be disabled to prevent background USB/PnP polling"
                );
            }

            // Mode 0 ("本机兼容") must also turn off EnableWindowsKey
            apply_rdp_properties(
                &disp,
                "127.0.0.1",
                3389,
                "Administrator",
                "TestPass123",
                None,
                1920,
                1080,
                125,
                0,
            )
            .expect("apply_rdp_properties(mode=0)");
            assert_eq!(disp_get_i2(&sec, "KeyboardHookMode").unwrap_or(-1), 0);
            assert_eq!(disp_get_i2(&adv, "EnableWindowsKey").unwrap_or(-1), 0);

            let _ = DestroyWindow(host);
        }
    }

    #[test]
    fn background_displaychange_and_minimize_suspend_rdp_without_waking_ui() {
        use std::sync::atomic::AtomicUsize;
        use windows::Win32::UI::WindowsAndMessaging::{IsWindowVisible, SendMessageW, SIZE_RESTORED};

        let atl = get_atl().expect("atl.dll must load");
        ensure_window_classes();
        unsafe {
            let _ = OleInitialize(None);
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let cls = wide_null("FerrumTermRdpClip");
            let empty = wide_null("");
            // Hidden (non-foreground) main_hwnd simulates FerrumTerm sitting behind a local game
            let main_hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                0,
                0,
                1024,
                720,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("main_hwnd");

            let wakes = Arc::new(AtomicUsize::new(0));
            let wakes_cb = wakes.clone();
            install_main_window_hook(
                main_hwnd.0 as isize,
                Arc::new(move || {
                    wakes_cb.fetch_add(1, Ordering::SeqCst);
                }),
            );

            let clip_hwnd = CreateWindowExW(
                WS_EX_CONTROLPARENT,
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
                0,
                0,
                800,
                600,
                Some(main_hwnd),
                None,
                Some(hinst.into()),
                None,
            )
            .unwrap();
            let ax_hwnd = CreateWindowExW(
                WS_EX_CONTROLPARENT,
                PCWSTR(cls.as_ptr()),
                PCWSTR(empty.as_ptr()),
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_TABSTOP,
                0,
                0,
                800,
                600,
                Some(clip_hwnd),
                None,
                Some(hinst.into()),
                None,
            )
            .unwrap();
            let prog = wide_null("MsTscAx.MsTscAx.12");
            let mut cont: *mut c_void = std::ptr::null_mut();
            let mut ctrl: *mut c_void = std::ptr::null_mut();
            let hr = (atl.create_control_ex)(
                prog.as_ptr(),
                ax_hwnd,
                std::ptr::null_mut(),
                &mut cont,
                &mut ctrl,
                &GUID::zeroed(),
                std::ptr::null_mut(),
            );
            assert!(hr.is_ok());
            if !cont.is_null() {
                drop(IUnknown::from_raw(cont));
            }
            let unk = IUnknown::from_raw(ctrl);
            let dispatch: IDispatch = unk.cast().unwrap();
            let ipao: Option<IOleInPlaceActiveObject> = unk.cast().ok();

            let uid = Uuid::new_v4();
            INSTANCES.with(|cell| {
                cell.borrow_mut().insert(
                    uid,
                    NativeRdpInstance {
                        main_hwnd,
                        clip_hwnd,
                        ax_hwnd,
                        detached_hwnd: None,
                        fullscreen_hwnd: None,
                        fullscreen_bar_hidden: false,
                        dispatch,
                        ipao,
                        title: "BgTest".into(),
                        host: "127.0.0.1".into(),
                        port: 3389,
                        username: "admin".into(),
                        password: String::new(),
                        domain: None,
                        keyboard_hook_mode: 2,
                        initial_input_focused: false,
                        last_view_w: 800,
                        last_view_h: 600,
                        zoom_percent: 100,
                        last_applied_w: 800,
                        last_applied_h: 600,
                        last_applied_scale: 100,
                        last_placed: Some((0, 0, 800, 600, true)),
                        minimized_hidden: false,
                        on_detached_changed: None,
                    },
                );
            });

            // 1. WM_DISPLAYCHANGE while backgrounded must NOT wake egui / trigger OpenGL SwapBuffers
            let gen_before = main_window_move_generation();
            let wakes_before = wakes.load(Ordering::SeqCst);
            let _ = SendMessageW(main_hwnd, WM_DISPLAYCHANGE, Some(WPARAM(32)), Some(LPARAM(0)));
            assert!(main_window_move_generation() > gen_before);
            assert_eq!(
                wakes.load(Ordering::SeqCst),
                wakes_before,
                "Background WM_DISPLAYCHANGE must defer wake until FerrumTerm regains foreground"
            );

            // 2. WM_ACTIVATE(WA_ACTIVE) flushes deferred wake cleanly
            let _ = SendMessageW(
                main_hwnd,
                WM_ACTIVATE,
                Some(WPARAM(WA_ACTIVE as usize)),
                Some(LPARAM(0)),
            );
            assert!(
                wakes.load(Ordering::SeqCst) > wakes_before,
                "Regaining activation must flush deferred display-change wake"
            );

            // 3. WM_SIZE(SIZE_MINIMIZED) hides clip_hwnd so mstscax suspends GDI rendering, without waking egui
            let wakes_before_min = wakes.load(Ordering::SeqCst);
            let _ = SendMessageW(
                main_hwnd,
                WM_SIZE,
                Some(WPARAM(SIZE_MINIMIZED as usize)),
                Some(LPARAM(0)),
            );
            assert_eq!(wakes.load(Ordering::SeqCst), wakes_before_min);
            assert!(
                !IsWindowVisible(clip_hwnd).as_bool(),
                "clip_hwnd must be hidden on SIZE_MINIMIZED"
            );
            assert!(INSTANCES.with(|c| c.borrow().get(&uid).unwrap().minimized_hidden));

            // 4. WM_SIZE(SIZE_RESTORED) restores clip_hwnd cleanly
            let _ = SendMessageW(
                main_hwnd,
                WM_SIZE,
                Some(WPARAM(SIZE_RESTORED as usize)),
                Some(LPARAM(0)),
            );
            assert!(!INSTANCES.with(|c| c.borrow().get(&uid).unwrap().minimized_hidden));

            destroy_on_ui_thread(uid);
            let _ = DestroyWindow(main_hwnd);
        }
    }
}
