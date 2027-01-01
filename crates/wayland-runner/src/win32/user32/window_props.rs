// Copyright (c) budicuy by dolphin developer 2026
//! Registrasi kelas, pembuatan/penghancuran jendela, monitor, `SetWindowPos`, dan `SystemParametersInfoW`.

use super::*;


use windows_runtime::input::window_types::{
RectLayout, WindowHandle,
};




use super::window::*;

pub(super) extern "win64" fn user32_move_window(
    hwnd: u64,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    _repaint: i32,
) -> i32 {
    let wnd_proc = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let wp = guard.registry.get(WindowHandle(hwnd)).map_or(0, |r| r.window_proc);
        if !guard
            .registry
            .set_window_rect(WindowHandle(hwnd), x, y, width, height)
        {
            linux_host::trace_named_call("user32.dll", "MoveWindow", 0);
            return 0;
        }
        if let Some(native_id) = guard.registry.get(WindowHandle(hwnd)).map(|r| r.native_handle)
            && let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id)
        {
            let mut wl_win = guard.windows.swap_remove(pos);
            if let Some(conn) = guard.wayland.as_ref() {
                conn.resize_window(&mut wl_win.1, width, height);
            }
            guard.windows.push(wl_win);
            sync_subsurface_position_in_state(&mut guard, hwnd);
        }
        if let Some((_, _, (ox, oy))) =
            super::overlay_ipc::resolve_remote_owner_origin(&mut guard, hwnd)
        {
            let (cx, cy) = window_screen_origin(&guard, hwnd);
            super::overlay_ipc::update_publisher_position(
                &mut guard,
                hwnd,
                cx.saturating_sub(ox),
                cy.saturating_sub(oy),
            );
        }
        guard.mark_needs_paint(hwnd);
        super::window_ipc::publish_windows_snapshot(&guard);
        wp
    };
    if wnd_proc != 0 {
        const WM_MOVE: u32 = 0x0003;
        let move_lp = i64::from(
            ((u32::from_ne_bytes(y.to_ne_bytes()) & 0xFFFF) << 16)
                | (u32::from_ne_bytes(x.to_ne_bytes()) & 0xFFFF),
        );
        let size_lp = i64::from(
            ((u32::from_ne_bytes(height.max(0).to_ne_bytes()) & 0xFFFF) << 16)
                | (u32::from_ne_bytes(width.max(0).to_ne_bytes()) & 0xFFFF),
        );
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_MOVE, 0, move_lp);
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SIZE, 0, size_lp);
    }
    linux_host::trace_named_call("user32.dll", "MoveWindow", 1);
    1
}

pub(super) extern "win64" fn user32_offset_rect(rect: *mut RectLayout, dx: i32, dy: i32) -> i32 {
    if rect.is_null() {
        linux_host::trace_named_call("user32.dll", "OffsetRect", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `rect` non-null dan writable 16 byte.
    unsafe { (*rect).offset_rect(dx, dy) };
    linux_host::trace_named_call("user32.dll", "OffsetRect", 1);
    1
}

pub(super) extern "win64" fn user32_query_display_config(
    _flags: u32,
    path_count: *mut u32,
    _paths: *mut u8,
    mode_count: *mut u32,
    _modes: *mut u8,
    _topology_id: *mut u32,
) -> u32 {
    if !path_count.is_null() {
        // SAFETY: Pointer diperiksa non-null.
        unsafe { path_count.write(0) };
    }
    if !mode_count.is_null() {
        // SAFETY: Pointer diperiksa non-null.
        unsafe { mode_count.write(0) };
    }
    linux_host::trace_named_call("user32.dll", "QueryDisplayConfig", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

pub(super) extern "win64" fn user32_set_rect(
    rect: *mut RectLayout,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    if rect.is_null() {
        linux_host::trace_named_call("user32.dll", "SetRect", 0);
        return 0;
    }
    // SAFETY: Pemanggil menjamin `rect` non-null dan writable 16 byte.
    unsafe { (*rect).set_rect(left, top, right, bottom) };
    linux_host::trace_named_call("user32.dll", "SetRect", 1);
    1
}

pub(super) extern "win64" fn user32_set_window_long_w(hwnd: u64, index: i32, new_long: i32) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let val = u64::from(u32::from_ne_bytes(new_long.to_ne_bytes()));
    let old = guard.set_window_long_ext(hwnd, index, val);
    let truncated = u32::try_from(old & 0xFFFF_FFFF).unwrap_or(0);
    linux_host::trace_named_call("user32.dll", "SetWindowLongW", u64::from(truncated));
    i32::from_ne_bytes(truncated.to_ne_bytes())
}

pub(super) extern "win64" fn user32_set_window_pos(
    hwnd: u64,
    _insert_after: u64,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> i32 {
    let (wnd_proc, moved, resized, next_x, next_y, next_w, next_h) = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard.registry.get(WindowHandle(hwnd)) else {
            linux_host::trace_named_call("user32.dll", "SetWindowPos", 0);
            return 0;
        };
        let wnd_proc = rec.window_proc;
        let next_x = if (flags & SWP_NOMOVE) != 0 {
            rec.window_rect.left
        } else {
            x
        };
        let next_y = if (flags & SWP_NOMOVE) != 0 {
            rec.window_rect.top
        } else {
            y
        };
        let next_w = if (flags & SWP_NOSIZE) != 0 {
            rec.client_rect.right.saturating_sub(rec.client_rect.left)
        } else {
            cx
        };
        let next_h = if (flags & SWP_NOSIZE) != 0 {
            rec.client_rect.bottom.saturating_sub(rec.client_rect.top)
        } else {
            cy
        };
        let native_id = rec.native_handle;
        let cur_style = rec.style;
        let cur_ex_style = rec.ex_style;
        let _ = guard
            .registry
            .set_window_rect(WindowHandle(hwnd), next_x, next_y, next_w, next_h);
        if (flags & 0x0040) != 0 {
            // SWP_SHOWWINDOW
            let _ = guard
                .registry
                .set_window_long(WindowHandle(hwnd), -16, u64::from(cur_style | WS_VISIBLE));
            super::overlay_ipc::set_publisher_visible(&mut guard, hwnd, true);
            if !guard.message_only_hwnds.contains(&hwnd)
                && !guard.child_hwnds.contains(&hwnd)
                && !should_skip_eager_toplevel(cur_style | WS_VISIBLE, cur_ex_style)
            {
                let _ = ensure_wayland_window_for_hwnd(&mut guard, hwnd);
            }
            guard.mark_needs_paint(hwnd);
            super::window_ipc::publish_windows_snapshot(&guard);
        } else if (flags & 0x0080) != 0 {
            // SWP_HIDEWINDOW
            let _ = guard
                .registry
                .set_window_long(WindowHandle(hwnd), -16, u64::from(cur_style & !WS_VISIBLE));
            super::overlay_ipc::set_publisher_visible(&mut guard, hwnd, false);
            unmap_software_window_in_state(&mut guard, hwnd);
            super::window_ipc::publish_windows_snapshot(&guard);
        }
        if (flags & SWP_NOSIZE) == 0 {
            if let Some(pos) = guard.windows.iter().position(|(id, _)| *id == native_id) {
                let mut wl_win = guard.windows.swap_remove(pos);
                if let Some(conn) = guard.wayland.as_ref() {
                    conn.resize_window(&mut wl_win.1, next_w, next_h);
                }
                guard.windows.push(wl_win);
            }
            guard.mark_needs_paint(hwnd);
        }
        if (flags & SWP_NOMOVE) == 0 || (flags & SWP_NOSIZE) == 0 {
            sync_subsurface_position_in_state(&mut guard, hwnd);
            if let Some((_, _, (ox, oy))) =
                super::overlay_ipc::resolve_remote_owner_origin(&mut guard, hwnd)
            {
                let (cx, cy) = window_screen_origin(&guard, hwnd);
                super::overlay_ipc::update_publisher_position(
                    &mut guard,
                    hwnd,
                    cx.saturating_sub(ox),
                    cy.saturating_sub(oy),
                );
            }
            super::window_ipc::publish_windows_snapshot(&guard);
        }
        (
            wnd_proc,
            (flags & SWP_NOMOVE) == 0,
            (flags & SWP_NOSIZE) == 0,
            next_x,
            next_y,
            next_w,
            next_h,
        )
    };
    if moved && wnd_proc != 0 {
        const WM_MOVE: u32 = 0x0003;
        let move_lp = i64::from(
            ((u32::from_ne_bytes(next_y.to_ne_bytes()) & 0xFFFF) << 16)
                | (u32::from_ne_bytes(next_x.to_ne_bytes()) & 0xFFFF),
        );
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_MOVE, 0, move_lp);
    }
    if resized && wnd_proc != 0 {
        let size_lp = i64::from(
            ((u32::from_ne_bytes(next_h.max(0).to_ne_bytes()) & 0xFFFF) << 16)
                | (u32::from_ne_bytes(next_w.max(0).to_ne_bytes()) & 0xFFFF),
        );
        let _ = call_wndproc_unlocked(wnd_proc, hwnd, WM_SIZE, 0, size_lp);
    }
    if (flags & 0x0040) != 0 {
        present_software_window(hwnd);
    }
    linux_host::trace_named_call("user32.dll", "SetWindowPos", 1);
    1
}

