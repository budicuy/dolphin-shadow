// Copyright (c) budicuy by dolphin developer 2026
//! 118 simbol tambahan `user32.dll` tambahan kelompok Chromium/CEF.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::{
    DESKTOP_WINDOW_HANDLE, WS_DISABLED, WS_VISIBLE, state_lock, user32_send_message_w,
    window_screen_origin,
};
use windows_runtime::input::window_types::WindowHandle;
use linux_host::define_traced_stub;
use linux_host::debug::stub_log::StubReturnKind;
use windows_runtime::input::window_types::RectLayout;

use crate::win32::user32::{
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

pub(super) extern "win64" fn u32_equal_rect(lhs: *const RectLayout, rhs: *const RectLayout) -> i32 {
    if lhs.is_null() || rhs.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `RECT` non-null dan valid 16 byte.
    let (a, b) = unsafe { (lhs.read_unaligned(), rhs.read_unaligned()) };
    i32::from(a == b)
}

pub(super) extern "win64" fn u32_inflate_rect(rect: *mut RectLayout, dx: i32, dy: i32) -> i32 {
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

pub(super) extern "win64" fn u32_intersect_rect(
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

pub(super) extern "win64" fn u32_is_rect_empty(rect: *const RectLayout) -> i32 {
    if rect.is_null() {
        return 1;
    }
    // SAFETY: `rect` non-null dan valid 16 byte.
    let r = unsafe { rect.read_unaligned() };
    i32::from(r.left >= r.right || r.top >= r.bottom)
}

pub(super) extern "win64" fn u32_set_rect_empty(rect: *mut RectLayout) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: `rect` non-null dan writable 16 byte.
    unsafe { rect.write_unaligned(RectLayout::default()) };
    1
}

pub(super) extern "win64" fn u32_set_prop_w(hwnd: u64, key: *const u16, data: u64) -> i32 {
    let Some(prop_key) = read_prop_key(key) else {
        return 0;
    };
    let mut store = prop_store().lock().unwrap_or_else(|e| e.into_inner());
    store.insert((hwnd, prop_key), data);
    1
}

pub(super) extern "win64" fn u32_get_prop_w(hwnd: u64, key: *const u16) -> u64 {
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

pub(super) extern "win64" fn u32_remove_prop_w(hwnd: u64, key: *const u16) -> u64 {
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

pub(super) extern "win64" fn u32_register_window_message_w(name: *const u16) -> u32 {
    register_message_id(name)
}

pub(super) extern "win64" fn u32_register_clipboard_format_w(name: *const u16) -> u32 {
    register_message_id(name)
}

pub(super) extern "win64" fn u32_enum_display_settings_ex_w(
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

pub(super) extern "win64" fn u32_char_lower_w(ch: *mut u16) -> *mut u16 {
    if ch.is_null() {
        return core::ptr::null_mut();
    }
    if ch.addr() <= 0xFFFF {
        let code = u16::try_from(ch.addr()).unwrap_or(0);
        let lowered = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(code);
        return core::ptr::with_exposed_provenance_mut(usize::from(lowered));
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let u = unsafe { ch.add(idx).read_unaligned() };
        if u == 0 {
            break;
        }
        let lowered = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(u);
        // SAFETY: `idx` berada di dalam string input writable.
        unsafe { ch.add(idx).write_unaligned(lowered) };
        idx = idx.saturating_add(1);
    }
    ch
}

pub(super) extern "win64" fn u32_char_upper_w(ch: *mut u16) -> *mut u16 {
    if ch.is_null() {
        return core::ptr::null_mut();
    }
    if ch.addr() <= 0xFFFF {
        let code = u16::try_from(ch.addr()).unwrap_or(0);
        let upper = windows_runtime::net_crypto::crt_helpers::ascii_to_upper_u16(code);
        return core::ptr::with_exposed_provenance_mut(usize::from(upper));
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let u = unsafe { ch.add(idx).read_unaligned() };
        if u == 0 {
            break;
        }
        let upper = windows_runtime::net_crypto::crt_helpers::ascii_to_upper_u16(u);
        // SAFETY: `idx` berada di dalam string input writable.
        unsafe { ch.add(idx).write_unaligned(upper) };
        idx = idx.saturating_add(1);
    }
    ch
}

pub(super) extern "win64" fn u32_char_next_w(ptr: *const u16) -> *const u16 {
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

pub(super) extern "win64" fn u32_post_thread_message_w(
    thread_id: u32,
    msg: u32,
    w_param: u64,
    l_param: i64,
) -> i32 {
    user32_post_thread_message_w(thread_id, msg, w_param, l_param)
}

pub(super) extern "win64" fn u32_get_sys_color(_index: i32) -> u32 {
    0
}

pub(super) extern "win64" fn u32_get_window_dc(hwnd: u64) -> u64 {
    crate::win32::user32::user32_get_dc(hwnd)
}

pub(super) extern "win64" fn u32_is_window_enabled(hwnd: u64) -> i32 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = g.registry.get(WindowHandle(hwnd)) else {
        return 0;
    };
    i32::from((rec.style & WS_DISABLED) == 0)
}

pub(super) extern "win64" fn u32_enable_window(hwnd: u64, enable: i32) -> i32 {
    const WM_ENABLE: u32 = 0x000A;
    let (was_disabled, changed, parent) = {
        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Some(style) = g.registry.get(WindowHandle(hwnd)).map(|r| r.style) else {
            return 0;
        };
        let was_disabled = (style & WS_DISABLED) != 0;
        let want_disabled = enable == 0;
        let parent = g.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        if was_disabled != want_disabled {
            let new_style = if want_disabled {
                style | WS_DISABLED
            } else {
                style & !WS_DISABLED
            };
            let _ = g
                .registry
                .set_window_long(WindowHandle(hwnd), -16, u64::from(new_style));
            g.mark_needs_paint(hwnd);
            if parent != 0 {
                g.mark_needs_paint(parent);
            }
            (was_disabled, true, parent)
        } else {
            (was_disabled, false, parent)
        }
    };
    let _ = parent;
    if changed {
        let _ = user32_send_message_w(hwnd, WM_ENABLE, u64::from(enable != 0), 0);
    }
    i32::from(was_disabled)
}

pub(super) extern "win64" fn u32_get_window_text_length_w(_hwnd: u64) -> i32 {
    0
}

pub(super) extern "win64" fn u32_get_window_text_w(_hwnd: u64, buf: *mut u16, max_count: i32) -> i32 {
    if !buf.is_null() && max_count > 0 {
        // SAFETY: `buf` non-null dan writable minimal 1 unit UTF-16LE.
        unsafe { buf.write(0) };
    }
    0
}

pub(super) extern "win64" fn u32_is_zoomed(_hwnd: u64) -> i32 {
    0
}

pub(super) extern "win64" fn u32_is_child(_parent: u64, _hwnd: u64) -> i32 {
    0
}

pub(super) extern "win64" fn u32_get_keyboard_layout(_thread_id: u32) -> u64 {
    // US English (0x0409) HKL standar Windows.
    0x0409_0409
}

pub(super) extern "win64" fn u32_get_keyboard_state(out_buf: *mut u8) -> i32 {
    if out_buf.is_null() {
        return 0;
    }
    let mut state = [0u8; 256];
    crate::win32::user32::copy_keyboard_state(&mut state);
    // SAFETY: Kontrak `GetKeyboardState` menjamin `out_buf` writable 256 byte.
    unsafe { core::ptr::copy_nonoverlapping(state.as_ptr(), out_buf, 256) };
    1
}

pub(super) extern "win64" fn u32_set_keyboard_state(in_buf: *const u8) -> i32 {
    if in_buf.is_null() {
        return 0;
    }
    let mut state = [0u8; 256];
    // SAFETY: Kontrak `SetKeyboardState` menjamin `in_buf` readable 256 byte.
    unsafe { core::ptr::copy_nonoverlapping(in_buf, state.as_mut_ptr(), 256) };
    crate::win32::user32::apply_keyboard_state(&state);
    1
}

pub(super) extern "win64" fn u32_map_virtual_key_w(code: u32, map_type: u32) -> u32 {
    crate::win32::user32::map_virtual_key(code, map_type)
}

pub(super) extern "win64" fn u32_map_virtual_key_ex_w(code: u32, map_type: u32, _hkl: u64) -> u32 {
    crate::win32::user32::map_virtual_key(code, map_type)
}

pub(super) extern "win64" fn u32_to_unicode_ex(
    vk: u32,
    _scan_code: u32,
    key_state: *const u8,
    out_buf: *mut u16,
    out_cap: i32,
    _flags: u32,
    _hkl: u64,
) -> i32 {
    crate::win32::user32::translate_vk_to_unicode(vk, key_state, out_buf, out_cap)
}

pub(super) extern "win64" fn u32_get_ancestor(hwnd: u64, _flags: u32) -> u64 {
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
define_traced_stub!(u32_5b_stub_046, "user32.dll", "GetClassLongPtrW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_048, "user32.dll", "GetCursorInfo", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_049, "user32.dll", "GetDlgItem", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_050, "user32.dll", "GetDlgItemTextW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_051, "user32.dll", "GetGuiResources", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_054, "user32.dll", "GetKeyboardLayoutList", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_056, "user32.dll", "GetLayeredWindowAttributes", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_057, "user32.dll", "GetMenuInfo", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_058, "user32.dll", "GetMenuItemCount", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_059, "user32.dll", "GetMenuItemInfoW", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_060, "user32.dll", "GetMenuState", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_062, "user32.dll", "GetSubMenu", StubReturnKind::Zero);
extern "win64" fn u32_get_sys_color_brush(n_index: i32) -> u64 {
    let h = if (0..=30).contains(&n_index) {
        0x0010_0100u64.wrapping_add(u64::try_from(n_index).unwrap_or(0))
    } else {
        0
    };
    linux_host::trace_named_call("user32.dll", "GetSysColorBrush", h);
    h
}
#[repr(C)]
#[derive(Clone, Copy)]
struct WindowInfoLayout {
    cb_size: u32,
    rc_window: RectLayout,
    rc_client: RectLayout,
    dw_style: u32,
    dw_ex_style: u32,
    dw_window_status: u32,
    cx_window_borders: u32,
    cy_window_borders: u32,
    atom_window_type: u16,
    w_creator_version: u16,
}
const _: () = assert!(core::mem::size_of::<WindowInfoLayout>() == 60);

fn collect_z_order_top_level(g: &super::User32State) -> Vec<u64> {
    let mut out = Vec::new();
    // Urutan Z-order: jendela aktif dulu, lalu subsurface/dialog tampak, lalu jendela Vulkan/utama, lalu top-level lain.
    let mut push_unique = |h: u64| {
        if h != 0
            && !g.child_hwnds.contains(&h)
            && !g.message_only_hwnds.contains(&h)
            && g.registry.is_window(WindowHandle(h))
            && !out.contains(&h)
        {
            out.push(h);
        }
    };
    if g.active_hwnd != 0 {
        push_unique(g.active_hwnd);
    }
    for &(h, _) in g.hwnd_owner_tids.iter().rev() {
        if g.registry
            .get(WindowHandle(h))
            .is_some_and(|r| (r.style & WS_VISIBLE) != 0)
            && !g.vulkan_hwnds.contains(&h)
        {
            push_unique(h);
        }
    }
    for &vh in g.vulkan_hwnds.iter().rev() {
        push_unique(vh);
    }
    for &(h, _) in g.hwnd_owner_tids.iter().rev() {
        push_unique(h);
    }
    out
}

pub(super) extern "win64" fn u32_get_top_window(hwnd_parent: u64) -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if hwnd_parent == 0 || hwnd_parent == DESKTOP_WINDOW_HANDLE {
        collect_z_order_top_level(&g).first().copied().unwrap_or(0)
    } else {
        g.child_hwnds
            .iter()
            .rev()
            .copied()
            .find(|&ch| g.window_meta.get(&ch).is_some_and(|m| m.parent == hwnd_parent))
            .unwrap_or(0)
    }
}

pub(super) extern "win64" fn u32_get_window(hwnd: u64, u_cmd: u32) -> u64 {
    const GW_HWNDFIRST: u32 = 0;
    const GW_HWNDLAST: u32 = 1;
    const GW_HWNDNEXT: u32 = 2;
    const GW_HWNDPREV: u32 = 3;
    const GW_OWNER: u32 = 4;
    const GW_CHILD: u32 = 5;
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if u_cmd == GW_OWNER {
        return if g.child_hwnds.contains(&hwnd) {
            0
        } else {
            g.window_meta.get(&hwnd).map_or(0, |m| m.parent)
        };
    }
    if u_cmd == GW_CHILD {
        return g
            .child_hwnds
            .iter()
            .rev()
            .copied()
            .find(|&ch| g.window_meta.get(&ch).is_some_and(|m| m.parent == hwnd))
            .unwrap_or(0);
    }
    let list: Vec<u64> = if g.child_hwnds.contains(&hwnd) {
        let parent = g.window_meta.get(&hwnd).map_or(0, |m| m.parent);
        g.child_hwnds
            .iter()
            .rev()
            .copied()
            .filter(|&ch| g.window_meta.get(&ch).is_some_and(|m| m.parent == parent))
            .collect()
    } else {
        collect_z_order_top_level(&g)
    };
    let pos = list.iter().position(|&h| h == hwnd);
    match u_cmd {
        GW_HWNDFIRST => list.first().copied().unwrap_or(0),
        GW_HWNDLAST => list.last().copied().unwrap_or(0),
        GW_HWNDNEXT => pos.and_then(|i| list.get(i + 1).copied()).unwrap_or(0),
        GW_HWNDPREV => pos
            .and_then(|i| i.checked_sub(1).and_then(|p| list.get(p).copied()))
            .unwrap_or(0),
        _ => 0,
    }
}

pub(super) extern "win64" fn u32_get_window_info(hwnd: u64, pwi: *mut u8) -> i32 {
    if pwi.is_null() {
        return 0;
    }
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = g.registry.get(WindowHandle(hwnd)) else {
        return 0;
    };
    let (ox, oy) = window_screen_origin(&g, hwnd);
    let cw = rec.client_rect.right.saturating_sub(rec.client_rect.left);
    let ch = rec.client_rect.bottom.saturating_sub(rec.client_rect.top);
    let wi = WindowInfoLayout {
        cb_size: 60,
        rc_window: rec.window_rect,
        rc_client: RectLayout {
            left: ox,
            top: oy,
            right: ox.saturating_add(cw),
            bottom: oy.saturating_add(ch),
        },
        dw_style: rec.style,
        dw_ex_style: rec.ex_style,
        dw_window_status: u32::from(g.active_hwnd == hwnd),
        cx_window_borders: 0,
        cy_window_borders: 0,
        atom_window_type: 0,
        w_creator_version: 0x0600,
    };
    // SAFETY: Pemanggil `GetWindowInfo` menjamin `pwi` writable 60 byte (`WINDOWINFO`).
    unsafe { pwi.cast::<WindowInfoLayout>().write_unaligned(wi) };
    1
}

define_traced_stub!(u32_5b_stub_065, "user32.dll", "GetSystemMenu", StubReturnKind::Zero);
define_traced_stub!(u32_5b_stub_067, "user32.dll", "GetUserObjectSecurity", StubReturnKind::Zero);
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

/// resolve_user32_ext_symbol - Resolver 118 simbol tambahan `user32.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor `user32.dll`.
///
/// # Returns
/// `Some(usize)` alamat handler bila simbol termasuk tambahan.
///
/// # Context
/// Dipanggil sebagai fallback dari `user32_api::resolve_user32_symbol`.
pub(super) extern "win64" fn u32_set_process_dpi_awareness_context(value: isize) -> i32 {
    if (-5..=-1).contains(&value) { 1 } else { 0 }
}

pub(super) extern "win64" fn u32_set_process_dpi_awareness_internal(value: u32) -> i32 {
    const E_INVALIDARG: i32 =
        i32::from_ne_bytes(windows_runtime::core::com_types::E_INVALIDARG.to_ne_bytes());
    if value <= 2 { 0 } else { E_INVALIDARG }
}

pub fn resolve_user32_ext_symbol(name: &str) -> Option<usize> {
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
        "GetCapture" => (crate::win32::user32::user32_get_capture as *const ()).addr(),
        "GetClassInfoExW" => (crate::win32::user32::user32_get_class_info_ex_w as *const ()).addr(),
        "GetClassLongPtrW" => (u32_5b_stub_046 as *const ()).addr(),
        "GetClipboardSequenceNumber" => {
            (crate::win32::user32::user32_get_clipboard_sequence_number as *const ()).addr()
        }
        "GetCursorInfo" => (u32_5b_stub_048 as *const ()).addr(),
        "GetDlgItem" => (u32_5b_stub_049 as *const ()).addr(),
        "GetDlgItemTextW" => (u32_5b_stub_050 as *const ()).addr(),
        "GetGuiResources" => (u32_5b_stub_051 as *const ()).addr(),
        "GetIconInfo" => (crate::win32::user32::user32_get_icon_info as *const ()).addr(),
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
        "GetSysColorBrush" => (u32_get_sys_color_brush as *const ()).addr(),
        "GetSystemMenu" => (u32_5b_stub_065 as *const ()).addr(),
        "GetTopWindow" => (u32_get_top_window as *const ()).addr(),
        "GetUserObjectSecurity" => (u32_5b_stub_067 as *const ()).addr(),
        "GetWindow" => (u32_get_window as *const ()).addr(),
        "GetWindowInfo" => (u32_get_window_info as *const ()).addr(),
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

