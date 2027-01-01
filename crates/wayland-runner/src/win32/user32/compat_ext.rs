// Copyright (c) budicuy by dolphin developer 2026
//! Grup simbol tambahan `user32.dll` (geometri, `DeferWindowPos`, teks/ANSI, menu/caret/clipboard)
//! untuk `comctl32.dll`, `riched20.dll`, dan UI Win32 selaras Wine `dlls/user32/`.

use portable_executable::VirtualAddress;
use windows_runtime::input::window_types::{PointLayout, RectLayout, WindowHandle};

use super::clipboard_timer::{
    user32_get_class_info_w, user32_invalidate_rect, user32_kill_timer, user32_set_timer,
};
use super::controls::{user32_draw_text_w, user32_window_from_point};
use super::state::{state_lock, user32_adjust_window_rect_ex};
use super::stubs::{
    u32_get_window_text_length_w, u32_get_window_text_w, u32_register_clipboard_format_w,
};
use super::window::{user32_get_client_rect, user32_set_window_pos};

fn ansi_to_wide_nul(ptr: *const u8) -> Vec<u16> {
    if ptr.is_null() {
        return vec![0u16];
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < 4096 {
        // SAFETY: Buffer C-string readable hingga NUL atau batas 4096.
        let b = unsafe { ptr.add(i).read() };
        out.push(u16::from(b));
        if b == 0 {
            return out;
        }
        i += 1;
    }
    out.push(0);
    out
}

extern "win64" fn u32_adjust_window_rect(rect: *mut RectLayout, style: u32, menu: i32) -> i32 {
    user32_adjust_window_rect_ex(rect, style, menu, 0)
}

extern "win64" fn u32_union_rect(
    dst: *mut RectLayout,
    src1: *const RectLayout,
    src2: *const RectLayout,
) -> i32 {
    if dst.is_null() || src1.is_null() || src2.is_null() {
        return 0;
    }
    // SAFETY: `src1` dan `src2` valid 16 byte.
    let (r1, r2) = unsafe { (src1.read_unaligned(), src2.read_unaligned()) };
    let e1 = r1.left >= r1.right || r1.top >= r1.bottom;
    let e2 = r2.left >= r2.right || r2.top >= r2.bottom;
    let out = match (e1, e2) {
        (true, true) => RectLayout::default(),
        (true, false) => r2,
        (false, true) => r1,
        (false, false) => RectLayout {
            left: r1.left.min(r2.left),
            top: r1.top.min(r2.top),
            right: r1.right.max(r2.right),
            bottom: r1.bottom.max(r2.bottom),
        },
    };
    // SAFETY: `dst` non-null.
    unsafe { dst.write_unaligned(out) };
    i32::from(out.left < out.right && out.top < out.bottom)
}

extern "win64" fn u32_subtract_rect(
    dst: *mut RectLayout,
    src1: *const RectLayout,
    src2: *const RectLayout,
) -> i32 {
    if dst.is_null() || src1.is_null() || src2.is_null() {
        return 0;
    }
    // SAFETY: `src1` & `src2` non-null.
    let (r1, r2) = unsafe { (src1.read_unaligned(), src2.read_unaligned()) };
    let mut out = r1;
    if r2.left <= r1.left && r2.right >= r1.right {
        if r2.top <= r1.top && r2.bottom >= r1.bottom {
            out = RectLayout::default();
        } else if r2.top <= r1.top && r2.bottom > r1.top {
            out.top = r2.bottom;
        } else if r2.bottom >= r1.bottom && r2.top < r1.bottom {
            out.bottom = r2.top;
        }
    } else if r2.top <= r1.top && r2.bottom >= r1.bottom {
        if r2.left <= r1.left && r2.right > r1.left {
            out.left = r2.right;
        } else if r2.right >= r1.right && r2.left < r1.right {
            out.right = r2.left;
        }
    }
    // SAFETY: `dst` non-null.
    unsafe { dst.write_unaligned(out) };
    i32::from(out.left < out.right && out.top < out.bottom)
}

extern "win64" fn u32_begin_defer_window_pos(_n_windows: i32) -> u64 {
    0x4457_5001
}

extern "win64" fn u32_defer_window_pos(
    hdwp: u64,
    hwnd: u64,
    after: u64,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> u64 {
    let _ = user32_set_window_pos(hwnd, after, x, y, cx, cy, flags);
    if hdwp != 0 { hdwp } else { 0x4457_5001 }
}

extern "win64" fn u32_end_defer_window_pos(_hdwp: u64) -> i32 {
    1
}

extern "win64" fn u32_scroll_window(
    hwnd: u64,
    _dx: i32,
    _dy: i32,
    _scroll: *const RectLayout,
    _clip: *const RectLayout,
) -> i32 {
    user32_invalidate_rect(hwnd, core::ptr::null(), 1)
}

extern "win64" fn u32_scroll_window_ex(
    hwnd: u64,
    _dx: i32,
    _dy: i32,
    _scroll: *const RectLayout,
    _clip: *const RectLayout,
    _hrgn_update: u64,
    _prc_update: *mut RectLayout,
    _flags: u32,
) -> i32 {
    let _ = user32_invalidate_rect(hwnd, core::ptr::null(), 1);
    2 // SIMPLEREGION
}

extern "win64" fn u32_get_update_rect(hwnd: u64, rect: *mut RectLayout, _erase: i32) -> i32 {
    let needs = {
        let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        g.window_meta.get(&hwnd).is_some_and(|m| m.needs_paint)
    };
    if !needs {
        if !rect.is_null() {
            // SAFETY: `rect` non-null.
            unsafe { rect.write_unaligned(RectLayout::default()) };
        }
        return 0;
    }
    if !rect.is_null() {
        let _ = user32_get_client_rect(hwnd, rect);
    }
    1
}

extern "win64" fn u32_invalidate_rgn(hwnd: u64, _hrgn: u64, erase: i32) -> i32 {
    user32_invalidate_rect(hwnd, core::ptr::null(), erase)
}

extern "win64" fn u32_get_dpi_for_window(_hwnd: u64) -> u32 {
    96
}

extern "win64" fn u32_find_window_ex_a(
    _parent: u64,
    _after: u64,
    _cls: *const u8,
    _title: *const u8,
) -> u64 {
    0
}

extern "win64" fn u32_get_window_text_a(hwnd: u64, out: *mut u8, max_count: i32) -> i32 {
    if out.is_null() || max_count <= 0 {
        return 0;
    }
    let cap = usize::try_from(max_count).unwrap_or(1);
    let mut wide = vec![0u16; cap];
    let n = usize::try_from(u32_get_window_text_w(hwnd, wide.as_mut_ptr(), max_count).max(0))
        .unwrap_or(0);
    let text = String::from_utf16_lossy(&wide[..n.min(cap)]);
    let bytes = text.as_bytes();
    let copy_len = bytes.len().min(cap - 1);
    // SAFETY: `copy_len < cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, copy_len);
        out.add(copy_len).write(0);
    }
    i32::try_from(copy_len).unwrap_or(0)
}

extern "win64" fn u32_get_window_text_length_a(hwnd: u64) -> i32 {
    u32_get_window_text_length_w(hwnd)
}

extern "win64" fn u32_internal_get_window_text(hwnd: u64, out: *mut u16, max_count: i32) -> i32 {
    u32_get_window_text_w(hwnd, out, max_count)
}

extern "win64" fn u32_draw_text_a(
    hdc: u64,
    text: *const u8,
    cch: i32,
    rect: *mut RectLayout,
    format: u32,
) -> i32 {
    if text.is_null() {
        return 0;
    }
    let w = if cch < 0 {
        ansi_to_wide_nul(text)
    } else {
        let len = usize::try_from(cch).unwrap_or(0);
        // SAFETY: `text` readable sepanjang `len`.
        let s = unsafe { core::slice::from_raw_parts(text, len) };
        let mut v: Vec<u16> = s.iter().map(|&b| u16::from(b)).collect();
        v.push(0);
        v
    };
    user32_draw_text_w(
        hdc,
        w.as_ptr(),
        i32::try_from(w.len().saturating_sub(1)).unwrap_or(0),
        rect,
        format,
    )
}

extern "win64" fn u32_char_lower_buff_w(buf: *mut u16, len: u32) -> u32 {
    if buf.is_null() {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    for i in 0..n {
        // SAFETY: `i < n` valid.
        let ch = unsafe { buf.add(i).read_unaligned() };
        if (b'A' as u16..=b'Z' as u16).contains(&ch) {
            // SAFETY: `i < n` valid.
            unsafe { buf.add(i).write_unaligned(ch + 32) };
        }
    }
    len
}

extern "win64" fn u32_char_upper_buff_w(buf: *mut u16, len: u32) -> u32 {
    if buf.is_null() {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    for i in 0..n {
        // SAFETY: `i < n` valid.
        let ch = unsafe { buf.add(i).read_unaligned() };
        if (b'a' as u16..=b'z' as u16).contains(&ch) {
            // SAFETY: `i < n` valid.
            unsafe { buf.add(i).write_unaligned(ch - 32) };
        }
    }
    len
}

extern "win64" fn u32_char_next_a(s: *const u8) -> *const u8 {
    if s.is_null() {
        return core::ptr::null();
    }
    // SAFETY: `s` C-string NUL-terminated.
    unsafe { if s.read() == 0 { s } else { s.add(1) } }
}

extern "win64" fn u32_oem_to_char_buff_w(src: *const u8, dst: *mut u16, len: u32) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    for i in 0..n {
        // SAFETY: `i < n` valid.
        unsafe { dst.add(i).write_unaligned(u16::from(src.add(i).read())) };
    }
    1
}

extern "win64" fn u32_register_clipboard_format_a(name: *const u8) -> u32 {
    let w = ansi_to_wide_nul(name);
    u32_register_clipboard_format_w(w.as_ptr())
}

extern "win64" fn u32_get_class_info_a(inst: u64, cls: *const u8, out: *mut u8) -> i32 {
    if cls.addr() < 0x1_0000 {
        return user32_get_class_info_w(inst, cls.cast::<u16>(), out.cast());
    }
    let w = ansi_to_wide_nul(cls);
    user32_get_class_info_w(inst, w.as_ptr(), out.cast())
}

extern "win64" fn u32_child_window_from_point(hwnd: u64, pt: PointLayout) -> u64 {
    let g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if g.registry.is_window(WindowHandle(hwnd)) {
        hwnd
    } else {
        drop(g);
        user32_window_from_point(pt)
    }
}

extern "win64" fn u32_get_caret_pos(pt: *mut PointLayout) -> i32 {
    if !pt.is_null() {
        // SAFETY: `pt` non-null.
        unsafe { pt.write_unaligned(PointLayout { x: 0, y: 0 }) };
    }
    1
}

extern "win64" fn u32_ret_zero() -> u64 {
    0
}

extern "win64" fn u32_ret_one() -> i32 {
    1
}

pub(super) fn resolve_user32_compat_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AdjustWindowRect" => (u32_adjust_window_rect as *const ()).addr(),
        "UnionRect" => (u32_union_rect as *const ()).addr(),
        "SubtractRect" => (u32_subtract_rect as *const ()).addr(),
        "BeginDeferWindowPos" => (u32_begin_defer_window_pos as *const ()).addr(),
        "DeferWindowPos" => (u32_defer_window_pos as *const ()).addr(),
        "EndDeferWindowPos" => (u32_end_defer_window_pos as *const ()).addr(),
        "ScrollWindow" => (u32_scroll_window as *const ()).addr(),
        "ScrollWindowEx" => (u32_scroll_window_ex as *const ()).addr(),
        "GetUpdateRect" => (u32_get_update_rect as *const ()).addr(),
        "InvalidateRgn" => (u32_invalidate_rgn as *const ()).addr(),
        "GetDpiForWindow" => (u32_get_dpi_for_window as *const ()).addr(),
        "FindWindowExA" => (u32_find_window_ex_a as *const ()).addr(),
        "GetWindowTextA" => (u32_get_window_text_a as *const ()).addr(),
        "GetWindowTextLengthA" => (u32_get_window_text_length_a as *const ()).addr(),
        "InternalGetWindowText" => (u32_internal_get_window_text as *const ()).addr(),
        "DrawTextA" => (u32_draw_text_a as *const ()).addr(),
        "CharLowerBuffW" => (u32_char_lower_buff_w as *const ()).addr(),
        "CharUpperBuffW" => (u32_char_upper_buff_w as *const ()).addr(),
        "CharNextA" => (u32_char_next_a as *const ()).addr(),
        "OemToCharBuffW" => (u32_oem_to_char_buff_w as *const ()).addr(),
        "RegisterClipboardFormatA" => (u32_register_clipboard_format_a as *const ()).addr(),
        "GetClassInfoA" => (u32_get_class_info_a as *const ()).addr(),
        "ChildWindowFromPoint" => (u32_child_window_from_point as *const ()).addr(),
        "GetCaretPos" => (u32_get_caret_pos as *const ()).addr(),
        "SetSystemTimer" => (user32_set_timer as *const ()).addr(),
        "KillSystemTimer" => (user32_kill_timer as *const ()).addr(),
        "ShowCaret" | "HideCaret" | "LockWindowUpdate" | "ShowOwnedPopups" | "AppendMenuW"
        | "DeleteMenu" | "DrawIcon" | "DrawStateW" | "SetWindowDisplayAffinity"
        | "GetWindowDisplayAffinity" | "UnregisterSuspendResumeNotification"
        | "MessageBoxTimeoutW" => (u32_ret_one as *const ()).addr(),
        "ChangeDisplaySettingsA"
        | "ChangeDisplaySettingsW"
        | "CheckMenuItem"
        | "CopyIcon"
        | "CopyImage"
        | "CountClipboardFormats"
        | "CreateDesktopA"
        | "CreateWindowStationA"
        | "EnumClipboardFormats"
        | "GetClipboardFormatNameW"
        | "GetComboBoxInfo"
        | "GetPointerDevice"
        | "GetPointerDevices"
        | "GetPointerPenInfo"
        | "GetPointerType"
        | "GetTouchInputInfo"
        | "GrayStringW"
        | "LoadBitmapW"
        | "LoadCursorFromFileW"
        | "LoadImageA"
        | "LoadMenuA"
        | "LoadStringA"
        | "OpenDesktopA"
        | "OpenDesktopW"
        | "OpenWindowStationA"
        | "OpenWindowStationW"
        | "PrivateExtractIconsW"
        | "RegisterPointerDeviceNotifications"
        | "RegisterSuspendResumeNotification"
        | "TabbedTextOutW" => (u32_ret_zero as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
