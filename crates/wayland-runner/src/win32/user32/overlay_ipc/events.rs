// Copyright (c) budicuy by dolphin developer 2026
//! Pengiriman dan pemrosesan balik event input overlay publisher.

use super::*;

/// drain_publisher_events - Membaca seluruh event input terusan dari proses game tanpa blocking.
pub(in crate::win32::user32) fn drain_publisher_events(state: &mut User32State) {
    if state.overlay_ipc.published.is_empty() {
        return;
    }
    let mut events: Vec<OverlayInputEvent> = Vec::new();
    let mut buf = [0u8; 64];
    for entry in state.overlay_ipc.published.values() {
        let Some(sock) = entry.socket.as_ref() else {
            continue;
        };
        for _ in 0..128 {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Some(ev) = OverlayInputEvent::from_bytes(&buf[..n]) {
                        events.push(ev);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
    for ev in events {
        apply_forwarded_event(state, ev);
    }
}

fn apply_forwarded_event(state: &mut User32State, ev: OverlayInputEvent) {
    let target = ev.child_hwnd;
    if !state.registry.is_window(WindowHandle(target)) {
        return;
    }
    state.last_msg_time = ev.time_ms;
    match ev.kind {
        OVL_EVT_MODIFIERS => {
            state.modifiers = decode_mods(ev.mods);
        }
        OVL_EVT_MOTION => {
            state.modifiers = decode_mods(ev.mods);
            let screen_pt = PointLayout { x: ev.x, y: ev.y };
            let (ox, oy) = super::super::state::window_screen_origin(state, target);
            let local_x = ev.x.saturating_sub(ox);
            let local_y = ev.y.saturating_sub(oy);
            state.has_cursor_pos = true;
            state.cursor_pos = screen_pt;
            let wp = current_mouse_wparam(state);
            state.push_msg_coalesced(
                target,
                MsgLayout {
                    hwnd: target,
                    message: WM_MOUSEMOVE,
                    padding0: 0,
                    w_param: wp,
                    l_param: pack_point_lparam(local_x, local_y),
                    time: ev.time_ms,
                    pt: screen_pt,
                    padding1: 0,
                },
            );
        }
        OVL_EVT_BUTTON => {
            state.modifiers = decode_mods(ev.mods);
            let pressed = ev.pressed != 0;
            let (msg_id, extra_hi, vk) = match (ev.key_or_btn, pressed) {
                (0x110, true) => (WM_LBUTTONDOWN, 0u64, 0x01u8),
                (0x110, false) => (WM_LBUTTONUP, 0u64, 0x01u8),
                (0x111, true) => (WM_RBUTTONDOWN, 0u64, 0x02u8),
                (0x111, false) => (WM_RBUTTONUP, 0u64, 0x02u8),
                (0x112, true) => (WM_MBUTTONDOWN, 0u64, 0x04u8),
                (0x112, false) => (WM_MBUTTONUP, 0u64, 0x04u8),
                (0x113, true) => (WM_XBUTTONDOWN, 0x0001_0000u64, 0x05u8),
                (0x113, false) => (WM_XBUTTONUP, 0x0001_0000u64, 0x05u8),
                (0x114, true) => (WM_XBUTTONDOWN, 0x0002_0000u64, 0x06u8),
                (0x114, false) => (WM_XBUTTONUP, 0x0002_0000u64, 0x06u8),
                _ => return,
            };
            super::super::keyboard::set_single_vk(state, vk, pressed);
            let screen_pt = PointLayout { x: ev.x, y: ev.y };
            let (ox, oy) = super::super::state::window_screen_origin(state, target);
            let local_x = ev.x.saturating_sub(ox);
            let local_y = ev.y.saturating_sub(oy);
            state.has_cursor_pos = true;
            state.cursor_pos = screen_pt;
            if pressed && msg_id == WM_LBUTTONDOWN {
                let need_activate = state.overlay_ipc.overlay_active_hwnd != target
                    || state.focus_hwnd != target;
                state.active_hwnd = target;
                state.focus_hwnd = target;
                state.overlay_ipc.overlay_active_hwnd = target;
                if need_activate {
                    for (message, wp) in [
                        (WM_ACTIVATEAPP, 1u64),
                        (WM_ACTIVATE, 2u64),
                        (WM_SETFOCUS, 0u64),
                    ] {
                        state.push_msg_for_hwnd(
                            target,
                            MsgLayout {
                                hwnd: target,
                                message,
                                padding0: 0,
                                w_param: wp,
                                l_param: 0,
                                time: ev.time_ms,
                                pt: screen_pt,
                                padding1: 0,
                            },
                        );
                    }
                }
            }
            let wp = extra_hi | current_mouse_wparam(state);
            state.push_msg_for_hwnd(
                target,
                MsgLayout {
                    hwnd: target,
                    message: msg_id,
                    padding0: 0,
                    w_param: wp,
                    l_param: pack_point_lparam(local_x, local_y),
                    time: ev.time_ms,
                    pt: screen_pt,
                    padding1: 0,
                },
            );
        }
        OVL_EVT_AXIS => {
            state.modifiers = decode_mods(ev.mods);
            let screen_pt = PointLayout { x: ev.x, y: ev.y };
            state.cursor_pos = screen_pt;
            let lp = pack_point_lparam(ev.x, ev.y);
            if ev.v_delta_120 != 0 {
                let u = u16::from_ne_bytes(ev.v_delta_120.to_ne_bytes());
                let wp = (u64::from(u) << 16) | current_mouse_wparam(state);
                state.push_msg_for_hwnd(
                    target,
                    MsgLayout {
                        hwnd: target,
                        message: WM_MOUSEWHEEL,
                        padding0: 0,
                        w_param: wp,
                        l_param: lp,
                        time: ev.time_ms,
                        pt: screen_pt,
                        padding1: 0,
                    },
                );
            }
            if ev.h_delta_120 != 0 {
                let u = u16::from_ne_bytes(ev.h_delta_120.to_ne_bytes());
                let wp = (u64::from(u) << 16) | current_mouse_wparam(state);
                state.push_msg_for_hwnd(
                    target,
                    MsgLayout {
                        hwnd: target,
                        message: WM_MOUSEHWHEEL,
                        padding0: 0,
                        w_param: wp,
                        l_param: lp,
                        time: ev.time_ms,
                        pt: screen_pt,
                        padding1: 0,
                    },
                );
            }
        }
        OVL_EVT_KEY => {
            state.modifiers = decode_mods(ev.mods);
            let key_text = match ev.text_len {
                1 => XkbKeyText::NoChar,
                2 => {
                    let cp = u32::from_le_bytes([ev.text[0], ev.text[1], ev.text[2], ev.text[3]]);
                    XkbKeyText::Char(cp)
                }
                _ => XkbKeyText::NoKeymap,
            };
            state.focus_hwnd = target;
            apply_wayland_event_to_state(
                state,
                target,
                WaylandInputEvent::Key {
                    key: ev.key_or_btn,
                    pressed: ev.pressed != 0,
                    time_ms: ev.time_ms,
                    key_text,
                },
            );
        }
        OVL_EVT_FOCUS_LOST => {
            state.overlay_ipc.overlay_active_hwnd = 0;
            apply_wayland_event_to_state(state, target, WaylandInputEvent::FocusLost);
        }
        _ => {}
    }
}


