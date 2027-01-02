// Copyright (c) budicuy by dolphin developer 2026
//! 118 simbol tambahan `user32.dll` tambahan kelompok Chromium/CEF.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::{
    DESKTOP_WINDOW_HANDLE, WS_DISABLED, WS_VISIBLE, state_lock, user32_send_message_w,
    window_screen_origin,
};
use windows_runtime::input::window_types::WindowHandle;
use linux_host::define_stub_resolver;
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

pub(super) fn cleanup_window_props(hwnd: u64) {
    prop_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(h, _), _| *h != hwnd);
}

fn registered_messages() -> &'static Mutex<HashMap<Vec<u16>, u32>> {
    static MSGS: OnceLock<Mutex<HashMap<Vec<u16>, u32>>> = OnceLock::new();
    MSGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_wide_vec(ptr: *const u16) -> Option<Vec<u16>> {
    // SAFETY: String UTF-16LE berakhir nol sesuai kontrak Win64 (batas 256 unit).
    unsafe { linux_host::win32::guest_mem::read_wide_units(ptr, 256) }.map(|w| w.to_vec())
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

pub(super) extern "win64" fn u32_set_process_dpi_awareness_context(value: isize) -> i32 {
    if (-5..=-1).contains(&value) { 1 } else { 0 }
}

pub(super) extern "win64" fn u32_set_process_dpi_awareness_internal(value: u32) -> i32 {
    const E_INVALIDARG: i32 =
        i32::from_ne_bytes(windows_runtime::core::com_types::E_INVALIDARG.to_ne_bytes());
    if value <= 2 { 0 } else { E_INVALIDARG }
}

define_stub_resolver! {
    /// resolve_user32_ext_symbol - Resolver simbol tambahan `user32.dll`.
    pub fn resolve_user32_ext_symbol(name: &str) -> usize for "user32.dll" {
        custom {
            "CharLowerW" => u32_char_lower_w,
            "CharNextW" => u32_char_next_w,
            "CharUpperW" => u32_char_upper_w,
            "EnableWindow" => u32_enable_window,
            "SetProcessDpiAwarenessContext" => u32_set_process_dpi_awareness_context,
            "SetProcessDpiAwarenessInternal" => u32_set_process_dpi_awareness_internal,
            "EnumDisplayDevicesW" => user32_enum_display_devices_w,
            "EnumDisplaySettingsExW" => u32_enum_display_settings_ex_w,
            "EqualRect" => u32_equal_rect,
            "GetAncestor" => u32_get_ancestor,
            "GetCapture" => crate::win32::user32::user32_get_capture,
            "GetClassInfoExW" => crate::win32::user32::user32_get_class_info_ex_w,
            "GetClipboardSequenceNumber" => crate::win32::user32::user32_get_clipboard_sequence_number,
            "GetIconInfo" => crate::win32::user32::user32_get_icon_info,
            "GetKeyboardLayout" => u32_get_keyboard_layout,
            "GetKeyboardState" => u32_get_keyboard_state,
            "GetPropW" => u32_get_prop_w,
            "GetSysColor" => u32_get_sys_color,
            "GetSysColorBrush" => u32_get_sys_color_brush,
            "GetTopWindow" => u32_get_top_window,
            "GetWindow" => u32_get_window,
            "GetWindowInfo" => u32_get_window_info,
            "GetWindowDC" => u32_get_window_dc,
            "GetWindowTextLengthW" => u32_get_window_text_length_w,
            "GetWindowTextW" => u32_get_window_text_w,
            "InflateRect" => u32_inflate_rect,
            "IntersectRect" => u32_intersect_rect,
            "IsChild" => u32_is_child,
            "IsRectEmpty" => u32_is_rect_empty,
            "IsWindowEnabled" => u32_is_window_enabled,
            "IsZoomed" => u32_is_zoomed,
            "MapVirtualKeyExW" => u32_map_virtual_key_ex_w,
            "MapVirtualKeyW" => u32_map_virtual_key_w,
            "PostThreadMessageW" => u32_post_thread_message_w,
            "RegisterClipboardFormatW" => u32_register_clipboard_format_w,
            "RegisterWindowMessageW" => u32_register_window_message_w,
            "RemovePropW" => u32_remove_prop_w,
            "SetKeyboardState" => u32_set_keyboard_state,
            "SetPropW" => u32_set_prop_w,
            "SetRectEmpty" => u32_set_rect_empty,
            "ToUnicodeEx" => u32_to_unicode_ex,
        }
        traced {
            "BeginPaint" => u32_5b_stub_000 => StubReturnKind::Zero,
            "BringWindowToTop" => u32_5b_stub_001 => StubReturnKind::Zero,
            "CharToOemBuffW" => u32_5b_stub_004 => StubReturnKind::Zero,
            "CloseDesktop" => u32_5b_stub_006 => StubReturnKind::Zero,
            "CloseTouchInputHandle" => u32_5b_stub_007 => StubReturnKind::Zero,
            "CloseWindowStation" => u32_5b_stub_008 => StubReturnKind::Zero,
            "CreateCaret" => u32_5b_stub_009 => StubReturnKind::Zero,
            "CreateDesktopW" => u32_5b_stub_010 => StubReturnKind::Zero,
            "CreateDialogParamW" => u32_5b_stub_011 => StubReturnKind::Zero,
            "CreatePopupMenu" => u32_5b_stub_012 => StubReturnKind::Zero,
            "CreateWindowStationW" => u32_5b_stub_013 => StubReturnKind::Zero,
            "DdeClientTransaction" => u32_5b_stub_014 => StubReturnKind::Zero,
            "DdeConnect" => u32_5b_stub_015 => StubReturnKind::Zero,
            "DdeCreateStringHandleW" => u32_5b_stub_016 => StubReturnKind::Zero,
            "DdeDisconnect" => u32_5b_stub_017 => StubReturnKind::Zero,
            "DdeFreeStringHandle" => u32_5b_stub_018 => StubReturnKind::Zero,
            "DdeGetLastError" => u32_5b_stub_019 => StubReturnKind::Zero,
            "DdeInitializeW" => u32_5b_stub_020 => StubReturnKind::Zero,
            "DdeUninitialize" => u32_5b_stub_021 => StubReturnKind::Zero,
            "DefRawInputProc" => u32_5b_stub_022 => StubReturnKind::Zero,
            "DestroyCaret" => u32_5b_stub_023 => StubReturnKind::Zero,
            "DestroyMenu" => u32_5b_stub_024 => StubReturnKind::Zero,
            "DrawEdge" => u32_5b_stub_025 => StubReturnKind::Zero,
            "DrawFocusRect" => u32_5b_stub_026 => StubReturnKind::Zero,
            "DrawFrameControl" => u32_5b_stub_027 => StubReturnKind::Zero,
            "DrawIconEx" => u32_5b_stub_028 => StubReturnKind::Zero,
            "DrawTextExW" => u32_5b_stub_029 => StubReturnKind::Zero,
            "EnableMenuItem" => u32_5b_stub_030 => StubReturnKind::Zero,
            "EndMenu" => u32_5b_stub_032 => StubReturnKind::Zero,
            "EndPaint" => u32_5b_stub_033 => StubReturnKind::Zero,
            "ExitWindowsEx" => u32_5b_stub_037 => StubReturnKind::Zero,
            "FillRect" => u32_5b_stub_038 => StubReturnKind::Zero,
            "FindWindowExW" => u32_5b_stub_039 => StubReturnKind::Zero,
            "FindWindowW" => u32_5b_stub_040 => StubReturnKind::Zero,
            "FlashWindowEx" => u32_5b_stub_041 => StubReturnKind::Zero,
            "FrameRect" => u32_5b_stub_042 => StubReturnKind::Zero,
            "GetClassLongPtrW" => u32_5b_stub_046 => StubReturnKind::Zero,
            "GetCursorInfo" => u32_5b_stub_048 => StubReturnKind::Zero,
            "GetDlgItem" => u32_5b_stub_049 => StubReturnKind::Zero,
            "GetDlgItemTextW" => u32_5b_stub_050 => StubReturnKind::Zero,
            "GetGuiResources" => u32_5b_stub_051 => StubReturnKind::Zero,
            "GetKeyboardLayoutList" => u32_5b_stub_054 => StubReturnKind::Zero,
            "GetLayeredWindowAttributes" => u32_5b_stub_056 => StubReturnKind::Zero,
            "GetMenuInfo" => u32_5b_stub_057 => StubReturnKind::Zero,
            "GetMenuItemCount" => u32_5b_stub_058 => StubReturnKind::Zero,
            "GetMenuItemInfoW" => u32_5b_stub_059 => StubReturnKind::Zero,
            "GetMenuState" => u32_5b_stub_060 => StubReturnKind::Zero,
            "GetSubMenu" => u32_5b_stub_062 => StubReturnKind::Zero,
            "GetSystemMenu" => u32_5b_stub_065 => StubReturnKind::Zero,
            "GetUserObjectSecurity" => u32_5b_stub_067 => StubReturnKind::Zero,
            "GetWindowRgn" => u32_5b_stub_070 => StubReturnKind::Zero,
            "InsertMenuItemW" => u32_5b_stub_074 => StubReturnKind::Zero,
            "InvertRect" => u32_5b_stub_076 => StubReturnKind::Zero,
            "IsDialogMessageW" => u32_5b_stub_078 => StubReturnKind::Zero,
            "LoadStringW" => u32_5b_stub_082 => StubReturnKind::Zero,
            "MapWindowPoints" => u32_5b_stub_085 => StubReturnKind::Zero,
            "MessageBeep" => u32_5b_stub_086 => StubReturnKind::Zero,
            "NotifyWinEvent" => u32_5b_stub_087 => StubReturnKind::Zero,
            "OemToCharA" => u32_5b_stub_088 => StubReturnKind::Zero,
            "OemToCharBuffA" => u32_5b_stub_089 => StubReturnKind::Zero,
            "OpenInputDesktop" => u32_5b_stub_090 => StubReturnKind::Zero,
            "PrintWindow" => u32_5b_stub_092 => StubReturnKind::Zero,
            "RedrawWindow" => u32_5b_stub_093 => StubReturnKind::Zero,
            "RegisterHotKey" => u32_5b_stub_095 => StubReturnKind::Zero,
            "RegisterTouchWindow" => u32_5b_stub_096 => StubReturnKind::Zero,
            "SetCaretPos" => u32_5b_stub_099 => StubReturnKind::Zero,
            "SetMenuDefaultItem" => u32_5b_stub_101 => StubReturnKind::Zero,
            "SetMenuInfo" => u32_5b_stub_102 => StubReturnKind::Zero,
            "SetMenuItemInfoW" => u32_5b_stub_103 => StubReturnKind::Zero,
            "SetParent" => u32_5b_stub_104 => StubReturnKind::Zero,
            "SetProcessWindowStation" => u32_5b_stub_105 => StubReturnKind::Zero,
            "SetThreadDesktop" => u32_5b_stub_108 => StubReturnKind::Zero,
            "SetWinEventHook" => u32_5b_stub_109 => StubReturnKind::Zero,
            "SetWindowPlacement" => u32_5b_stub_110 => StubReturnKind::Zero,
            "SetWindowRgn" => u32_5b_stub_111 => StubReturnKind::Zero,
            "TrackPopupMenu" => u32_5b_stub_113 => StubReturnKind::Zero,
            "UnhookWinEvent" => u32_5b_stub_114 => StubReturnKind::Zero,
            "UnregisterHotKey" => u32_5b_stub_115 => StubReturnKind::Zero,
            "UpdateLayeredWindow" => u32_5b_stub_116 => StubReturnKind::Zero,
            "WindowFromPoint" => u32_5b_stub_117 => StubReturnKind::Zero,
        }
    }
}

