// Copyright (c) budicuy by dolphin developer 2026
//! Sinkronisasi kursor kustom/sistem, visibilitas, dan pointer constraints ke Wayland.

use super::*;


use windows_runtime::input::input_fabric::PointerConstraintMode;
use windows_runtime::input::window_types::{
    MsgLayout, PointLayout, WM_INPUT, WindowHandle, WindowRegistry,
};

use crate::backend::input::hub::RawInputPacket;

use crate::backend::wayland::{
    FractionalScale120, WaylandConnection,
    logical_coord_to_physical,
};


pub(super) fn pick_primary_hwnd(state: &User32State) -> u64 {
    let has_any_window = state.registry.foreground_window().is_some();
    if state.focus_hwnd != 0
        && (!has_any_window || state.registry.is_window(WindowHandle(state.focus_hwnd)))
    {
        state.focus_hwnd
    } else if state.active_hwnd != 0
        && (!has_any_window || state.registry.is_window(WindowHandle(state.active_hwnd)))
    {
        state.active_hwnd
    } else {
        state.registry.foreground_window().map(|h| h.0).unwrap_or(0)
    }
}

pub(super) fn current_mouse_wparam(state: &User32State) -> u64 {
    let mut flags = 0u64;
    if (state.kbd_bytes[0x01] & 0x80) != 0 {
        flags |= 0x0001; // MK_LBUTTON
    }
    if (state.kbd_bytes[0x02] & 0x80) != 0 {
        flags |= 0x0002; // MK_RBUTTON
    }
    if state.modifiers.shift {
        flags |= 0x0004; // MK_SHIFT
    }
    if state.modifiers.ctrl {
        flags |= 0x0008; // MK_CONTROL
    }
    if (state.kbd_bytes[0x04] & 0x80) != 0 {
        flags |= 0x0010; // MK_MBUTTON
    }
    if (state.kbd_bytes[0x05] & 0x80) != 0 {
        flags |= 0x0020; // MK_XBUTTON1
    }
    if (state.kbd_bytes[0x06] & 0x80) != 0 {
        flags |= 0x0040; // MK_XBUTTON2
    }
    flags
}

pub(super) fn push_raw_packet(state: &mut User32State, target_hwnd: u64, pkt: RawInputPacket, time_ms: u32) {
    let reg_target = state.hub.target_hwnd_for_packet(&pkt);
    let dest_hwnd = if reg_target != 0 {
        reg_target
    } else {
        target_hwnd
    };
    // Sesuai Win32 & Wine `server/queue.c:queue_rawinput_message`: `RIM_INPUT` (foreground)
    // adalah status foreground proses (bukan `focus_hwnd == hwndTarget`), karena engine seperti
    // UE4 (`UnrealRawInputWindow`) mendaftarkan `HWND_MESSAGE` yang tidak pernah memegang fokus.
    let focused = state.focus_hwnd == 0
        || state.focus_hwnd == dest_hwnd
        || (state.message_only_hwnds.contains(&dest_hwnd)
            && (state.focus_hwnd == target_hwnd
                || state.registry.is_window(WindowHandle(state.focus_hwnd))));
    if let Some((hraw, wp)) = state.hub.push_raw_packet(pkt, focused) {
        let pt = state.cursor_pos;
        state.push_msg_for_hwnd(
            dest_hwnd,
            MsgLayout {
                hwnd: dest_hwnd,
                message: WM_INPUT,
                padding0: 0,
                w_param: wp,
                l_param: i64::from_ne_bytes(hraw.to_ne_bytes()),
                time: time_ms,
                pt,
                padding1: 0,
            },
        );
    }
}

pub(super) fn should_hide_wayland_cursor(state: &User32State) -> bool {
    state.hub.pointer_fsm.should_hide_os_cursor()
}

pub(super) fn should_sync_cursor(prev: Option<(u64, bool, u32)>, next: (u64, bool, u32)) -> bool {
    prev != Some(next)
}

pub(super) fn sync_active_cursor_to_wayland(state: &mut User32State) {
    let hcur = state.hub.pointer_fsm.current_cursor();
    let hide = should_hide_wayland_cursor(state);
    let scale_120 = primary_window_scale_120(state);
    let next = (hcur, hide, scale_120);
    if !should_sync_cursor(state.last_synced_cursor, next) {
        return;
    }
    state.last_synced_cursor = Some(next);
    if let Some(conn) = state.wayland.as_mut() {
        if hide {
            conn.set_cursor_hidden(true);
        } else {
            match state.custom_cursors.get(&hcur) {
                Some(CursorRecord::Custom(cur)) => {
                    conn.set_custom_cursor_argb8888(
                        cur.hash_fnv1a,
                        cur.width,
                        cur.height,
                        cur.hotspot_x,
                        cur.hotspot_y,
                        &cur.pixels_argb8888,
                        scale_120,
                    );
                }
                Some(CursorRecord::System(shape)) => {
                    conn.set_system_cursor_shape(*shape);
                }
                None => {
                    let shape = system_shape_for_handle(hcur)
                        .unwrap_or(crate::backend::wayland::protocol::WP_CURSOR_SHAPE_DEFAULT);
                    conn.set_system_cursor_shape(shape);
                }
            }
        }
    }
}

pub(super) fn primary_window_scale_120(state: &User32State) -> u32 {
    let hwnd = pick_primary_hwnd(state);
    if let Some(nid) = lookup_native_window_id(&state.registry, hwnd)
        && let Some((_, wl_win)) = state.windows.iter().find(|(id, _)| *id == nid)
    {
        return wl_win.scale_120().raw().max(1);
    }
    120
}

pub(super) fn sync_wayland_cursor_visibility(state: &mut User32State) {
    sync_active_cursor_to_wayland(state);
}

pub(super) fn sync_pointer_constraint_to_wayland(state: &mut User32State, hwnd: u64) {
    let mode = state.hub.pointer_fsm.mode();
    let native_id = state
        .registry
        .get(WindowHandle(hwnd))
        .map(|rec| rec.native_handle);
    if let Some(nid) = native_id
        && let Some(conn) = state.wayland.as_mut()
        && let Some((_, wl_win)) = state.windows.iter().find(|(id, _)| *id == nid)
    {
        let scale = wl_win.scale_120().raw().max(1);
        let hint = (
            f64::from(state.cursor_pos.x) * 120.0 / f64::from(scale),
            f64::from(state.cursor_pos.y) * 120.0 / f64::from(scale),
        );
        let _ = conn.apply_pointer_constraint(wl_win, mode, Some(hint));
    }
    state.locked_hwnd = if matches!(mode, PointerConstraintMode::Free) {
        0
    } else {
        hwnd
    };
    sync_wayland_cursor_visibility(state);
}

pub(super) fn unlock_pointer_state(state: &mut User32State) {
    if let Some(conn) = state.wayland.as_mut() {
        conn.unlock_pointer();
    }
    state.hub.pointer_fsm.on_focus_lost();
    state.locked_hwnd = 0;
    sync_wayland_cursor_visibility(state);
}

pub(super) fn release_pointer_lock_for_hwnd(state: &mut User32State, hwnd: u64) {
    if state.locked_hwnd == hwnd {
        state.hub.pointer_fsm.on_window_destroyed();
        unlock_pointer_state(state);
    }
}

/// primary_output_dimensions - Mengembalikan resolusi fisik monitor utama dari Wayland (fallback `1920x1080`).
pub(crate) fn primary_output_dimensions() -> (i32, i32) {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .wayland
        .as_ref()
        .map_or((1920, 1080), WaylandConnection::output_dimensions)
}

pub(super) fn map_logical_pointer_to_client(
    x: f64,
    y: f64,
    scale: FractionalScale120,
    client_w: i32,
    client_h: i32,
) -> PointLayout {
    let max_x = client_w.max(1).saturating_sub(1);
    let max_y = client_h.max(1).saturating_sub(1);
    PointLayout {
        x: logical_coord_to_physical(x, scale).clamp(0, max_x),
        y: logical_coord_to_physical(y, scale).clamp(0, max_y),
    }
}

pub(super) fn pack_point_lparam(pt: PointLayout) -> i64 {
    i64::from(
        (u32::from_ne_bytes(pt.y.to_ne_bytes()) & 0xFFFF) << 16
            | (u32::from_ne_bytes(pt.x.to_ne_bytes()) & 0xFFFF),
    )
}

pub(super) fn lookup_native_window_id(registry: &WindowRegistry, target_hwnd: u64) -> Option<u64> {
    registry.get(WindowHandle(target_hwnd)).map(|r| r.native_handle)
}

