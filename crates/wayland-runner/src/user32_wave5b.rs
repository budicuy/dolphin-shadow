// Copyright (c) budicuy by dolphin developer 2026
//! 118 simbol tambahan `user32.dll` Wave 5B kelompok Chromium/CEF.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use linux_host::define_traced_stub;
use linux_host::traced_stub::StubReturnKind;
use windows_runtime::window_types::RectLayout;

use crate::user32_api::{
    DevModeWLayout, user32_enum_display_devices_w, user32_enum_display_settings_w,
    user32_post_thread_message_w,
};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum PropKey {
    Atom(u16),
    Text(Vec<u16>),
}

fn read_prop_key(key_ptr: *const u16) -> Option<PropKey> {
    if key_ptr.is_null() {
        return None;
    }
    let raw = key_ptr.addr();
    if raw <= 0xFFFF {
        return Some(PropKey::Atom(u16::try_from(raw).unwrap_or(0)));
    }
    let mut out = Vec::new();
    for i in 0..256usize {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let u = unsafe { key_ptr.add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        out.push(u);
    }
    Some(PropKey::Text(out))
}

fn prop_store() -> &'static Mutex<HashMap<(u64, PropKey), u64>> {
    static STORE: OnceLock<Mutex<HashMap<(u64, PropKey), u64>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn registered_messages() -> &'static Mutex<HashMap<Vec<u16>, u32>> {
    static MSGS: OnceLock<Mutex<HashMap<Vec<u16>, u32>>> = OnceLock::new();
    MSGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_wide_vec(ptr: *const u16) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..256usize {
        // SAFETY: String UTF-16LE berakhir nol.
        let u = unsafe { ptr.add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        out.push(u);
    }
    Some(out)
}

extern "win64" fn u32_equal_rect(lhs: *const RectLayout, rhs: *const RectLayout) -> i32 {
    if lhs.is_null() || rhs.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `RECT` non-null dan valid 16 byte.
    let (a, b) = unsafe { (lhs.read_unaligned(), rhs.read_unaligned()) };
    i32::from(a == b)
}

extern "win64" fn u32_inflate_rect(rect: *mut RectLayout, dx: i32, dy: i32) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: `rect` non-null dan writable 16 byte.
    unsafe {
        let mut r = rect.read_unaligned();
        r.left = r.left.saturating_sub(dx);
        r.top = r.top.saturating_sub(dy);
        r.right = r.right.saturating_add(dx);
        r.bottom = r.bottom.saturating_add(dy);
        rect.write_unaligned(r);
    }
    1
}

extern "win64" fn u32_intersect_rect(
    dst: *mut RectLayout,
    src1: *const RectLayout,
    src2: *const RectLayout,
) -> i32 {
    if dst.is_null() || src1.is_null() || src2.is_null() {
        return 0;
    }
    // SAFETY: Ketiga pointer `RECT` non-null dan valid 16 byte.
    let (a, b) = unsafe { (src1.read_unaligned(), src2.read_unaligned()) };
    let left = a.left.max(b.left);
    let top = a.top.max(b.top);
    let right = a.right.min(b.right);
    let bottom = a.bottom.min(b.bottom);
    let non_empty = left < right && top < bottom;
    let out = if non_empty {
        RectLayout { left, top, right, bottom }
    } else {
        RectLayout::default()
    };
    // SAFETY: `dst` non-null dan writable 16 byte.
    unsafe { dst.write_unaligned(out) };
    i32::from(non_empty)
}

extern "win64" fn u32_is_rect_empty(rect: *const RectLayout) -> i32 {
    if rect.is_null() {
        return 1;
    }
    // SAFETY: `rect` non-null dan valid 16 byte.
    let r = unsafe { rect.read_unaligned() };
    i32::from(r.left >= r.right || r.top >= r.bottom)
}

extern "win64" fn u32_set_rect_empty(rect: *mut RectLayout) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: `rect` non-null dan writable 16 byte.
    unsafe { rect.write_unaligned(RectLayout::default()) };
    1
}

extern "win64" fn u32_set_prop_w(hwnd: u64, key: *const u16, data: u64) -> i32 {
    let Some(prop_key) = read_prop_key(key) else {
        return 0;
    };
    let mut store = prop_store().lock().unwrap_or_else(|e| e.into_inner());
    store.insert((hwnd, prop_key), data);
    1
}

extern "win64" fn u32_get_prop_w(hwnd: u64, key: *const u16) -> u64 {
    let Some(prop_key) = read_prop_key(key) else {
        return 0;
    };
    prop_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(hwnd, prop_key))
        .copied()
        .unwrap_or(0)
}

extern "win64" fn u32_remove_prop_w(hwnd: u64, key: *const u16) -> u64 {
    let Some(prop_key) = read_prop_key(key) else {
        return 0;
    };
    prop_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(hwnd, prop_key))
        .unwrap_or(0)
}

fn register_message_id(name_ptr: *const u16) -> u32 {
    let Some(key) = read_wide_vec(name_ptr) else {
        return 0;
    };
    let mut map = registered_messages().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&id) = map.get(&key) {
        return id;
    }
    let next = 0xC000u32.saturating_add(u32::try_from(map.len()).unwrap_or(0));
    if next > 0xFFFF {
        return 0;
    }
    map.insert(key, next);
    next
}

extern "win64" fn u32_register_window_message_w(name: *const u16) -> u32 {
    register_message_id(name)
}

extern "win64" fn u32_register_clipboard_format_w(name: *const u16) -> u32 {
    register_message_id(name)
}

extern "win64" fn u32_enum_display_settings_ex_w(
    device_name: *const u16,
    mode_num: u32,
    dev_mode_out: *mut DevModeWLayout,
    _flags: u32,
) -> i32 {
    if mode_num != 0 && mode_num != u32::MAX && mode_num != u32::MAX - 1 {
        return 0;
    }
    user32_enum_display_settings_w(device_name, mode_num, dev_mode_out)
}

extern "win64" fn u32_char_lower_w(ch: *mut u16) -> *mut u16 {
    if ch.is_null() {
        return core::ptr::null_mut();
    }
    if ch.addr() <= 0xFFFF {
        let code = u16::try_from(ch.addr()).unwrap_or(0);
        let lowered = windows_runtime::crt_helpers::ascii_to_lower_u16(code);
        return core::ptr::with_exposed_provenance_mut(usize::from(lowered));
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let u = unsafe { ch.add(idx).read_unaligned() };
        if u == 0 {
            break;
        }
        let lowered = windows_runtime::crt_helpers::ascii_to_lower_u16(u);
        // SAFETY: `idx` berada di dalam string input writable.
        unsafe { ch.add(idx).write_unaligned(lowered) };
        idx = idx.saturating_add(1);
    }
    ch
}

extern "win64" fn u32_char_upper_w(ch: *mut u16) -> *mut u16 {
    if ch.is_null() {
        return core::ptr::null_mut();
    }
    if ch.addr() <= 0xFFFF {
        let code = u16::try_from(ch.addr()).unwrap_or(0);
        let upper = windows_runtime::crt_helpers::ascii_to_upper_u16(code);
        return core::ptr::with_exposed_provenance_mut(usize::from(upper));
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let u = unsafe { ch.add(idx).read_unaligned() };
        if u == 0 {
            break;
        }
        let upper = windows_runtime::crt_helpers::ascii_to_upper_u16(u);
        // SAFETY: `idx` berada di dalam string input writable.
        unsafe { ch.add(idx).write_unaligned(upper) };
        idx = idx.saturating_add(1);
    }
    ch
}

extern "win64" fn u32_char_next_w(ptr: *const u16) -> *const u16 {
    if ptr.is_null() {
        return core::ptr::null();
    }
    // SAFETY: Pemanggil `CharNextW` menjamin string UTF-16LE valid berakhiran nol.
    let ch = unsafe { ptr.read_unaligned() };
    if ch == 0 {
        ptr
    } else {
        // SAFETY: `ch != 0`, sehingga minimal ada null terminator di `ptr + 1`.
        unsafe { ptr.add(1) }
    }
}

extern "win64" fn u32_post_thread_message_w(
    thread_id: u32,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i32 {
    user32_post_thread_message_w(thread_id, msg, w_param, l_param)
}

extern "win64" fn u32_get_sys_color(_index: i32) -> u32 {
    0
}

extern "win64" fn u32_get_window_dc(hwnd: u64) -> u64 {
    crate::user32_api::user32_get_dc(hwnd)
}

extern "win64" fn u32_is_window_enabled(_hwnd: u64) -> i32 {
    1
}

extern "win64" fn u32_enable_window(_hwnd: u64, _enable: i32) -> i32 {
    0
}

extern "win64" fn u32_get_window_text_length_w(_hwnd: u64) -> i32 {
    0
}

extern "win64" fn u32_get_window_text_w(_hwnd: u64, buf: *mut u16, max_count: i32) -> i32 {
    if !buf.is_null() && max_count > 0 {
        // SAFETY: `buf` non-null dan writable minimal 1 unit UTF-16LE.
        unsafe { buf.write(0) };
    }
    0
}

extern "win64" fn u32_is_zoomed(_hwnd: u64) -> i32 {
    0
}

extern "win64" fn u32_is_child(_parent: u64, _hwnd: u64) -> i32 {
    0
}

extern "win64" fn u32_get_keyboard_layout(_thread_id: u32) -> u64 {
    // US English (0x0409) HKL standar Windows / Wine.
    0x0409_0409
}

extern "win64" fn u32_get_keyboard_state(out_buf: *mut u8) -> i32 {
    if out_buf.is_null() {
        return 0;
    }
    let mut state = [0u8; 256];
    crate::user32_api::copy_keyboard_state(&mut state);
    // SAFETY: Kontrak `GetKeyboardState` menjamin `out_buf` writable 256 byte.
    unsafe { core::ptr::copy_nonoverlapping(state.as_ptr(), out_buf, 256) };
    1
}

extern "win64" fn u32_set_keyboard_state(in_buf: *const u8) -> i32 {
    if in_buf.is_null() {
        return 0;
    }
    let mut state = [0u8; 256];
    // SAFETY: Kontrak `SetKeyboardState` menjamin `in_buf` readable 256 byte.
    unsafe { core::ptr::copy_nonoverlapping(in_buf, state.as_mut_ptr(), 256) };
    crate::user32_api::apply_keyboard_state(&state);
    1
}

extern "win64" fn u32_map_virtual_key_w(code: u32, map_type: u32) -> u32 {
    crate::user32_api::map_virtual_key(code, map_type)
}

extern "win64" fn u32_map_virtual_key_ex_w(code: u32, map_type: u32, _hkl: u64) -> u32 {
    crate::user32_api::map_virtual_key(code, map_type)
}

extern "win64" fn u32_to_unicode_ex(
    vk: u32,
    _scan_code: u32,
    key_state: *const u8,
    out_buf: *mut u16,
    out_cap: i32,
    _flags: u32,
    _hkl: u64,
) -> i32 {
    crate::user32_api::translate_vk_to_unicode(vk, key_state, out_buf, out_cap)
}

extern "win64" fn u32_get_ancestor(hwnd: u64, _flags: u32) -> u64 {
    hwnd
}

define_traced_stub!(u32_5b_stub_000, "user32.dll", "BeginPaint", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_001, "user32.dll", "BringWindowToTop", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_004, "user32.dll", "CharToOemBuffW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_006, "user32.dll", "CloseDesktop", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_007, "user32.dll", "CloseTouchInputHandle", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_008, "user32.dll", "CloseWindowStation", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_009, "user32.dll", "CreateCaret", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_010, "user32.dll", "CreateDesktopW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_011, "user32.dll", "CreateDialogParamW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_012, "user32.dll", "CreatePopupMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_013, "user32.dll", "CreateWindowStationW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_014, "user32.dll", "DdeClientTransaction", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_015, "user32.dll", "DdeConnect", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_016, "user32.dll", "DdeCreateStringHandleW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_017, "user32.dll", "DdeDisconnect", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_018, "user32.dll", "DdeFreeStringHandle", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_019, "user32.dll", "DdeGetLastError", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_020, "user32.dll", "DdeInitializeW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_021, "user32.dll", "DdeUninitialize", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_022, "user32.dll", "DefRawInputProc", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_023, "user32.dll", "DestroyCaret", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_024, "user32.dll", "DestroyMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_025, "user32.dll", "DrawEdge", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_026, "user32.dll", "DrawFocusRect", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_027, "user32.dll", "DrawFrameControl", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_028, "user32.dll", "DrawIconEx", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_029, "user32.dll", "DrawTextExW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_030, "user32.dll", "EnableMenuItem", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_032, "user32.dll", "EndMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_033, "user32.dll", "EndPaint", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_037, "user32.dll", "ExitWindowsEx", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_038, "user32.dll", "FillRect", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_039, "user32.dll", "FindWindowExW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_040, "user32.dll", "FindWindowW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_041, "user32.dll", "FlashWindowEx", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_042, "user32.dll", "FrameRect", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_044, "user32.dll", "GetCapture", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_046, "user32.dll", "GetClassLongPtrW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_047, "user32.dll", "GetClipboardSequenceNumber", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_048, "user32.dll", "GetCursorInfo", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_049, "user32.dll", "GetDlgItem", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_050, "user32.dll", "GetDlgItemTextW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_051, "user32.dll", "GetGuiResources", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_052, "user32.dll", "GetIconInfo", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_054, "user32.dll", "GetKeyboardLayoutList", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_056, "user32.dll", "GetLayeredWindowAttributes", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_057, "user32.dll", "GetMenuInfo", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_058, "user32.dll", "GetMenuItemCount", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_059, "user32.dll", "GetMenuItemInfoW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_060, "user32.dll", "GetMenuState", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_062, "user32.dll", "GetSubMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_064, "user32.dll", "GetSysColorBrush", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_065, "user32.dll", "GetSystemMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_066, "user32.dll", "GetTopWindow", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_067, "user32.dll", "GetUserObjectSecurity", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_068, "user32.dll", "GetWindow", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_070, "user32.dll", "GetWindowRgn", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_074, "user32.dll", "InsertMenuItemW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_076, "user32.dll", "InvertRect", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_078, "user32.dll", "IsDialogMessageW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_082, "user32.dll", "LoadStringW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_085, "user32.dll", "MapWindowPoints", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_086, "user32.dll", "MessageBeep", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_087, "user32.dll", "NotifyWinEvent", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_088, "user32.dll", "OemToCharA", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_089, "user32.dll", "OemToCharBuffA", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_090, "user32.dll", "OpenInputDesktop", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_092, "user32.dll", "PrintWindow", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_093, "user32.dll", "RedrawWindow", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_095, "user32.dll", "RegisterHotKey", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_096, "user32.dll", "RegisterTouchWindow", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_099, "user32.dll", "SetCaretPos", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_101, "user32.dll", "SetMenuDefaultItem", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_102, "user32.dll", "SetMenuInfo", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_103, "user32.dll", "SetMenuItemInfoW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_104, "user32.dll", "SetParent", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_105, "user32.dll", "SetProcessWindowStation", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_108, "user32.dll", "SetThreadDesktop", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_109, "user32.dll", "SetWinEventHook", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_110, "user32.dll", "SetWindowPlacement", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_111, "user32.dll", "SetWindowRgn", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_113, "user32.dll", "TrackPopupMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_114, "user32.dll", "UnhookWinEvent", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_115, "user32.dll", "UnregisterHotKey", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_116, "user32.dll", "UpdateLayeredWindow", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_117, "user32.dll", "WindowFromPoint", StubReturnKind::Zero);

/// resolve_user32_wave5b_symbol - Resolver 118 simbol tambahan `user32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor `user32.dll`.
///
/// # Returns
/// `Some(usize)` alamat handler bila simbol termasuk Wave 5B.
///
/// # Context
/// Dipanggil sebagai fallback dari `user32_api::resolve_user32_symbol`.
extern "win64" fn u32_set_process_dpi_awareness_context(value: isize) -> i32 {
    if (-5..=-1).contains(&value) { 1 } else { 0 }
}

extern "win64" fn u32_set_process_dpi_awareness_internal(value: u32) -> i32 {
    const E_INVALIDARG: i32 = i32::from_ne_bytes(0x8007_0057u32.to_ne_bytes());
    if value <= 2 { 0 } else { E_INVALIDARG }
}

pub fn resolve_user32_wave5b_symbol(name: &str) -> Option<usize> {
    let raw = match name {
        "BeginPaint" => (u32_5b_stub_000 as *const ()).addr(),
        "BringWindowToTop" => (u32_5b_stub_001 as *const ()).addr(),
        "CharLowerW" => (u32_char_lower_w as *const ()).addr(),
        "CharNextW" => (u32_char_next_w as *const ()).addr(),
        "CharToOemBuffW" => (u32_5b_stub_004 as *const ()).addr(),
        "CharUpperW" => (u32_char_upper_w as *const ()).addr(),
        "CloseDesktop" => (u32_5b_stub_006 as *const ()).addr(),
        "CloseTouchInputHandle" => (u32_5b_stub_007 as *const ()).addr(),
        "CloseWindowStation" => (u32_5b_stub_008 as *const ()).addr(),
        "CreateCaret" => (u32_5b_stub_009 as *const ()).addr(),
        "CreateDesktopW" => (u32_5b_stub_010 as *const ()).addr(),
        "CreateDialogParamW" => (u32_5b_stub_011 as *const ()).addr(),
        "CreatePopupMenu" => (u32_5b_stub_012 as *const ()).addr(),
        "CreateWindowStationW" => (u32_5b_stub_013 as *const ()).addr(),
        "DdeClientTransaction" => (u32_5b_stub_014 as *const ()).addr(),
        "DdeConnect" => (u32_5b_stub_015 as *const ()).addr(),
        "DdeCreateStringHandleW" => (u32_5b_stub_016 as *const ()).addr(),
        "DdeDisconnect" => (u32_5b_stub_017 as *const ()).addr(),
        "DdeFreeStringHandle" => (u32_5b_stub_018 as *const ()).addr(),
        "DdeGetLastError" => (u32_5b_stub_019 as *const ()).addr(),
        "DdeInitializeW" => (u32_5b_stub_020 as *const ()).addr(),
        "DdeUninitialize" => (u32_5b_stub_021 as *const ()).addr(),
        "DefRawInputProc" => (u32_5b_stub_022 as *const ()).addr(),
        "DestroyCaret" => (u32_5b_stub_023 as *const ()).addr(),
        "DestroyMenu" => (u32_5b_stub_024 as *const ()).addr(),
        "DrawEdge" => (u32_5b_stub_025 as *const ()).addr(),
        "DrawFocusRect" => (u32_5b_stub_026 as *const ()).addr(),
        "DrawFrameControl" => (u32_5b_stub_027 as *const ()).addr(),
        "DrawIconEx" => (u32_5b_stub_028 as *const ()).addr(),
        "DrawTextExW" => (u32_5b_stub_029 as *const ()).addr(),
        "EnableMenuItem" => (u32_5b_stub_030 as *const ()).addr(),
        "EnableWindow" => (u32_enable_window as *const ()).addr(),
        "SetProcessDpiAwarenessContext" => (u32_set_process_dpi_awareness_context as *const ()).addr(),
        "SetProcessDpiAwarenessInternal" => (u32_set_process_dpi_awareness_internal as *const ()).addr(),
        "EndMenu" => (u32_5b_stub_032 as *const ()).addr(),
        "EndPaint" => (u32_5b_stub_033 as *const ()).addr(),
        "EnumDisplayDevicesW" => (user32_enum_display_devices_w as *const ()).addr(),
        "EnumDisplaySettingsExW" => (u32_enum_display_settings_ex_w as *const ()).addr(),
        "EqualRect" => (u32_equal_rect as *const ()).addr(),
        "ExitWindowsEx" => (u32_5b_stub_037 as *const ()).addr(),
        "FillRect" => (u32_5b_stub_038 as *const ()).addr(),
        "FindWindowExW" => (u32_5b_stub_039 as *const ()).addr(),
        "FindWindowW" => (u32_5b_stub_040 as *const ()).addr(),
        "FlashWindowEx" => (u32_5b_stub_041 as *const ()).addr(),
        "FrameRect" => (u32_5b_stub_042 as *const ()).addr(),
        "GetAncestor" => (u32_get_ancestor as *const ()).addr(),
        "GetCapture" => (u32_5b_stub_044 as *const ()).addr(),
        "GetClassInfoExW" => (crate::user32_api::user32_get_class_info_ex_w as *const ()).addr(),
        "GetClassLongPtrW" => (u32_5b_stub_046 as *const ()).addr(),
        "GetClipboardSequenceNumber" => (u32_5b_stub_047 as *const ()).addr(),
        "GetCursorInfo" => (u32_5b_stub_048 as *const ()).addr(),
        "GetDlgItem" => (u32_5b_stub_049 as *const ()).addr(),
        "GetDlgItemTextW" => (u32_5b_stub_050 as *const ()).addr(),
        "GetGuiResources" => (u32_5b_stub_051 as *const ()).addr(),
        "GetIconInfo" => (u32_5b_stub_052 as *const ()).addr(),
        "GetKeyboardLayout" => (u32_get_keyboard_layout as *const ()).addr(),
        "GetKeyboardLayoutList" => (u32_5b_stub_054 as *const ()).addr(),
        "GetKeyboardState" => (u32_get_keyboard_state as *const ()).addr(),
        "GetLayeredWindowAttributes" => (u32_5b_stub_056 as *const ()).addr(),
        "GetMenuInfo" => (u32_5b_stub_057 as *const ()).addr(),
        "GetMenuItemCount" => (u32_5b_stub_058 as *const ()).addr(),
        "GetMenuItemInfoW" => (u32_5b_stub_059 as *const ()).addr(),
        "GetMenuState" => (u32_5b_stub_060 as *const ()).addr(),
        "GetPropW" => (u32_get_prop_w as *const ()).addr(),
        "GetSubMenu" => (u32_5b_stub_062 as *const ()).addr(),
        "GetSysColor" => (u32_get_sys_color as *const ()).addr(),
        "GetSysColorBrush" => (u32_5b_stub_064 as *const ()).addr(),
        "GetSystemMenu" => (u32_5b_stub_065 as *const ()).addr(),
        "GetTopWindow" => (u32_5b_stub_066 as *const ()).addr(),
        "GetUserObjectSecurity" => (u32_5b_stub_067 as *const ()).addr(),
        "GetWindow" => (u32_5b_stub_068 as *const ()).addr(),
        "GetWindowDC" => (u32_get_window_dc as *const ()).addr(),
        "GetWindowRgn" => (u32_5b_stub_070 as *const ()).addr(),
        "GetWindowTextLengthW" => (u32_get_window_text_length_w as *const ()).addr(),
        "GetWindowTextW" => (u32_get_window_text_w as *const ()).addr(),
        "InflateRect" => (u32_inflate_rect as *const ()).addr(),
        "InsertMenuItemW" => (u32_5b_stub_074 as *const ()).addr(),
        "IntersectRect" => (u32_intersect_rect as *const ()).addr(),
        "InvertRect" => (u32_5b_stub_076 as *const ()).addr(),
        "IsChild" => (u32_is_child as *const ()).addr(),
        "IsDialogMessageW" => (u32_5b_stub_078 as *const ()).addr(),
        "IsRectEmpty" => (u32_is_rect_empty as *const ()).addr(),
        "IsWindowEnabled" => (u32_is_window_enabled as *const ()).addr(),
        "IsZoomed" => (u32_is_zoomed as *const ()).addr(),
        "LoadStringW" => (u32_5b_stub_082 as *const ()).addr(),
        "MapVirtualKeyExW" => (u32_map_virtual_key_ex_w as *const ()).addr(),
        "MapVirtualKeyW" => (u32_map_virtual_key_w as *const ()).addr(),
        "MapWindowPoints" => (u32_5b_stub_085 as *const ()).addr(),
        "MessageBeep" => (u32_5b_stub_086 as *const ()).addr(),
        "NotifyWinEvent" => (u32_5b_stub_087 as *const ()).addr(),
        "OemToCharA" => (u32_5b_stub_088 as *const ()).addr(),
        "OemToCharBuffA" => (u32_5b_stub_089 as *const ()).addr(),
        "OpenInputDesktop" => (u32_5b_stub_090 as *const ()).addr(),
        "PostThreadMessageW" => (u32_post_thread_message_w as *const ()).addr(),
        "PrintWindow" => (u32_5b_stub_092 as *const ()).addr(),
        "RedrawWindow" => (u32_5b_stub_093 as *const ()).addr(),
        "RegisterClipboardFormatW" => (u32_register_clipboard_format_w as *const ()).addr(),
        "RegisterHotKey" => (u32_5b_stub_095 as *const ()).addr(),
        "RegisterTouchWindow" => (u32_5b_stub_096 as *const ()).addr(),
        "RegisterWindowMessageW" => (u32_register_window_message_w as *const ()).addr(),
        "RemovePropW" => (u32_remove_prop_w as *const ()).addr(),
        "SetCaretPos" => (u32_5b_stub_099 as *const ()).addr(),
        "SetKeyboardState" => (u32_set_keyboard_state as *const ()).addr(),
        "SetMenuDefaultItem" => (u32_5b_stub_101 as *const ()).addr(),
        "SetMenuInfo" => (u32_5b_stub_102 as *const ()).addr(),
        "SetMenuItemInfoW" => (u32_5b_stub_103 as *const ()).addr(),
        "SetParent" => (u32_5b_stub_104 as *const ()).addr(),
        "SetProcessWindowStation" => (u32_5b_stub_105 as *const ()).addr(),
        "SetPropW" => (u32_set_prop_w as *const ()).addr(),
        "SetRectEmpty" => (u32_set_rect_empty as *const ()).addr(),
        "SetThreadDesktop" => (u32_5b_stub_108 as *const ()).addr(),
        "SetWinEventHook" => (u32_5b_stub_109 as *const ()).addr(),
        "SetWindowPlacement" => (u32_5b_stub_110 as *const ()).addr(),
        "SetWindowRgn" => (u32_5b_stub_111 as *const ()).addr(),
        "ToUnicodeEx" => (u32_to_unicode_ex as *const ()).addr(),
        "TrackPopupMenu" => (u32_5b_stub_113 as *const ()).addr(),
        "UnhookWinEvent" => (u32_5b_stub_114 as *const ()).addr(),
        "UnregisterHotKey" => (u32_5b_stub_115 as *const ()).addr(),
        "UpdateLayeredWindow" => (u32_5b_stub_116 as *const ()).addr(),
        "WindowFromPoint" => (u32_5b_stub_117 as *const ()).addr(),
        _ => return None,
    };
    Some(raw)
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;
    use windows_runtime::window_types::RectLayout;

    use super::*;

    #[test]
    fn user32_wave5b_resolves_all_118_symbols_and_handles_rects_props_messages_and_display_ex() {
        let mut r1 = RectLayout { left: 0, top: 0, right: 100, bottom: 50 };
        let r2 = RectLayout { left: 50, top: 25, right: 150, bottom: 75 };
        assert_eq!(u32_equal_rect(&r1, &r1), 1);
        assert_eq!(u32_equal_rect(&r1, &r2), 0);
        assert_eq!(u32_equal_rect(core::ptr::null(), &r1), 0);

        let mut inter = RectLayout::default();
        assert_eq!(u32_intersect_rect(&mut inter, &r1, &r2), 1);
        assert_eq!(inter, RectLayout { left: 50, top: 25, right: 100, bottom: 50 });

        let disjoint = RectLayout { left: 200, top: 200, right: 250, bottom: 250 };
        assert_eq!(u32_intersect_rect(&mut inter, &r1, &disjoint), 0);
        assert_eq!(u32_is_rect_empty(&inter), 1);

        assert_eq!(u32_inflate_rect(&mut r1, 10, 5), 1);
        assert_eq!(r1, RectLayout { left: -10, top: -5, right: 110, bottom: 55 });
        assert_eq!(u32_set_rect_empty(&mut r1), 1);
        assert_eq!(u32_is_rect_empty(&r1), 1);

        let key: [u16; 5] = [b'T'.into(), b'e'.into(), b's'.into(), b't'.into(), 0];
        assert_eq!(u32_set_prop_w(0x555, key.as_ptr(), 0xCAFE), 1);
        assert_eq!(u32_get_prop_w(0x555, key.as_ptr()), 0xCAFE);
        assert_eq!(u32_remove_prop_w(0x555, key.as_ptr()), 0xCAFE);
        assert_eq!(u32_get_prop_w(0x555, key.as_ptr()), 0);

        let atom_ptr = core::ptr::with_exposed_provenance::<u16>(0x1234);
        assert_eq!(u32_set_prop_w(0x555, atom_ptr, 0xBEEF), 1);
        assert_eq!(u32_get_prop_w(0x555, atom_ptr), 0xBEEF);
        assert_eq!(u32_remove_prop_w(0x555, atom_ptr), 0xBEEF);

        let m1 = u32_register_window_message_w(key.as_ptr());
        let m2 = u32_register_window_message_w(key.as_ptr());
        assert_eq!(m1, m2);
        assert!((0xC000..=0xFFFF).contains(&m1));

        // SAFETY: Zeroed `DevModeWLayout` valid untuk uji `EnumDisplaySettingsExW`.
        let mut dm: DevModeWLayout = unsafe { core::mem::zeroed() };
        assert_eq!(u32_enum_display_settings_ex_w(core::ptr::null(), 0, &mut dm, 0), 1);
        assert_eq!(u32_enum_display_settings_ex_w(core::ptr::null(), u32::MAX, &mut dm, 0), 1);
        assert_eq!(u32_enum_display_settings_ex_w(core::ptr::null(), 1, &mut dm, 0), 0);

        let reg = SymbolRegistry::wave_five_b();
        let mut resolved = 0usize;
        for entry in reg.entries() {
            if entry.library == "user32.dll" {
                let va = crate::user32_api::resolve_user32_symbol(SymbolLookup::Name(entry.name));
                assert!(va.is_some(), "missing user32.dll!{}", entry.name);
                if resolve_user32_wave5b_symbol(entry.name).is_some() {
                    resolved += 1;
                }
            }
        }
        assert_eq!(resolved, 118);

        // Important #5: GetKeyboardState/SetKeyboardState & MapVirtualKeyW/ExW real backing.
        let mut ks = [0u8; 256];
        ks[0x41] = 0x80;
        assert_eq!(u32_set_keyboard_state(ks.as_ptr()), 1);
        let mut out_ks = [0u8; 256];
        assert_eq!(u32_get_keyboard_state(out_ks.as_mut_ptr()), 1);
        assert_eq!(out_ks[0x41], 0x80);
        assert_eq!(u32_map_virtual_key_w(0x41, 2), u32::from(b'A'));
        assert_eq!(u32_map_virtual_key_ex_w(0x41, 2, 0), u32::from(b'A'));
    }

    #[test]
    fn user32_wave_c_dpi_awareness_contracts() {
        let resolve = |name: &str| {
            let Some(va) = crate::user32_api::resolve_user32_symbol(SymbolLookup::Name(name)) else {
                panic!("missing user32.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Alamat berasal dari `resolve_user32_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let set_ctx: extern "win64" fn(isize) -> i32 =
                core::mem::transmute(resolve("SetProcessDpiAwarenessContext"));
            assert_eq!(set_ctx(-4), 1);
            assert_eq!(set_ctx(-1), 1);
            assert_eq!(set_ctx(-5), 1);
            assert_eq!(set_ctx(0), 0);
            assert_eq!(set_ctx(-6), 0);

            let set_internal: extern "win64" fn(u32) -> i32 =
                core::mem::transmute(resolve("SetProcessDpiAwarenessInternal"));
            assert_eq!(set_internal(0), 0);
            assert_eq!(set_internal(2), 0);
            assert_eq!(
                set_internal(3),
                i32::from_ne_bytes(0x8007_0057u32.to_ne_bytes())
            );
        }
    }

    #[test]
    fn user32_wave_c_get_class_info_ex_w_returns_registered_class_by_atom_and_name() {
        let reg_va = crate::user32_api::resolve_user32_symbol(SymbolLookup::Name("RegisterClassExW"))
            .unwrap_or_else(|| panic!("missing RegisterClassExW"));
        let get_va = crate::user32_api::resolve_user32_symbol(SymbolLookup::Name("GetClassInfoExW"))
            .unwrap_or_else(|| panic!("missing GetClassInfoExW"));
        let name: Vec<u16> = "WaveCClass\0".encode_utf16().collect();
        let wc = crate::user32_api::WndClassExWLayout {
            cb_size: 80,
            style: 0x0003,
            wnd_proc: 0x1_8427_6CE0,
            cls_extra: 4,
            wnd_extra: 8,
            instance: 0x1_4000_0000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: name.as_ptr(),
            icon_sm: 0,
        };
        // SAFETY: Alamat berasal dari `resolve_user32_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let reg_fn: extern "win64" fn(*const crate::user32_api::WndClassExWLayout) -> u16 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(reg_va.as_u64()).unwrap_or(0),
                ));
            let get_fn: extern "win64" fn(
                u64,
                *const u16,
                *mut crate::user32_api::WndClassExWLayout,
            ) -> i32 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(get_va.as_u64()).unwrap_or(0),
            ));
            let atom = reg_fn(&wc);
            assert_ne!(atom, 0);

            // Lookup by atom.
            let mut out = crate::user32_api::WndClassExWLayout {
                cb_size: 80,
                ..core::mem::zeroed()
            };
            let atom_ptr = core::ptr::with_exposed_provenance::<u16>(usize::from(atom));
            assert_eq!(get_fn(0x1_4000_0000, atom_ptr, &mut out), 1);
            assert_eq!(out.wnd_proc, 0x1_8427_6CE0);
            assert_eq!(out.style, 0x0003);
            assert_eq!(out.cls_extra, 4);
            assert_eq!(out.wnd_extra, 8);
            assert_eq!(out.instance, 0x1_4000_0000);

            // Lookup by name (case-insensitive).
            let name_ci: Vec<u16> = "wavecclass\0".encode_utf16().collect();
            let mut out2 = crate::user32_api::WndClassExWLayout {
                cb_size: 80,
                ..core::mem::zeroed()
            };
            assert_eq!(get_fn(0x1_4000_0000, name_ci.as_ptr(), &mut out2), 1);
            assert_eq!(out2.wnd_proc, 0x1_8427_6CE0);

            // Lookup missing class returns 0.
            let missing: Vec<u16> = "NoSuchWaveCClass\0".encode_utf16().collect();
            assert_eq!(get_fn(0x1_4000_0000, missing.as_ptr(), &mut out2), 0);
        }
    }
}
