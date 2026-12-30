// Copyright (c) budicuy by dolphin developer 2026
//! Penerjemahan event `WaylandInputEvent` dan hotplug gamepad ke antrian pesan Win32.

use super::*;

use std::sync::OnceLock;

use windows_runtime::input::input_fabric::PointerConstraintMode;
use windows_runtime::input::window_types::{
    KeyStateTable, MsgLayout, PointLayout, WM_CHAR, WM_KEYDOWN,
    WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_RBUTTONDOWN, WM_RBUTTONUP, WindowHandle,
};

use crate::backend::input::hub::{
    RawInputPacket, RawKeyboardPacket,
    RawMousePacket,
};

use crate::backend::wayland::{
    FractionalScale120, WaylandConnection, WaylandInputEvent,
};
use crate::backend::input::xkb::ModifierFlags;


pub(super) fn apply_wayland_event_to_state(state: &mut User32State, target_hwnd: u64, ev: WaylandInputEvent) {
    match ev {
        WaylandInputEvent::Key {
            key,
            pressed,
            time_ms,
            key_text,
        } => {
            if let Some(mapping) = evdev_to_key_mapping(key) {
                let prev_down = (state.kbd_bytes[usize::from(mapping.vk)] & 0x80) != 0;
                set_vk_pressed(state, mapping.vk, pressed);
                let l_param =
                    build_key_lparam(mapping.scan_code, mapping.extended, pressed, prev_down);
                let msg_vk = generic_modifier_vk(mapping.vk);
                let msg_code = if pressed { WM_KEYDOWN } else { WM_KEYUP };
                state.last_msg_time = time_ms;
                let mut ri_flags = 0u16;
                if !pressed {
                    ri_flags |= RI_KEY_BREAK;
                }
                if mapping.extended {
                    ri_flags |= RI_KEY_E0;
                }
                push_raw_packet(
                    state,
                    target_hwnd,
                    RawInputPacket::Keyboard(RawKeyboardPacket {
                        make_code: u16::from(mapping.scan_code),
                        flags: ri_flags,
                        vkey: u16::from(msg_vk),
                        message: msg_code,
                        extra_info: 0,
                        time_ms,
                    }),
                    time_ms,
                );
                if !state.hub.kbd_reg.suppress_legacy() {
                    let pt = state.cursor_pos;
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: msg_code,
                            padding0: 0,
                            w_param: u64::from(msg_vk),
                            l_param,
                            time: time_ms,
                            pt,
                            padding1: 0,
                        },
                    );
                    if pressed
                        && let Some(ch) = resolve_wm_char(mapping.vk, key, key_text, state.modifiers)
                    {
                        state.push_msg_for_hwnd(
                            target_hwnd,
                            MsgLayout {
                                hwnd: target_hwnd,
                                message: WM_CHAR,
                                padding0: 0,
                                w_param: u64::from(ch),
                                l_param,
                                time: time_ms,
                                pt,
                                padding1: 0,
                            },
                        );
                    }
                }
            }
        }
        WaylandInputEvent::PointerMotion { x, y, time_ms } => {
            state.hub.pointer_fsm.note_pointer_motion();
            let scale = lookup_native_window_id(&state.registry, target_hwnd)
                .and_then(|native_id| state.windows.iter().find(|(id, _)| *id == native_id))
                .map_or(FractionalScale120::UNITY, |(_, win)| win.scale_120());
            let (client_w, client_h) = state
                .registry
                .get(WindowHandle(target_hwnd))
                .map(|r| {
                    (
                        r.client_rect.right.saturating_sub(r.client_rect.left),
                        r.client_rect.bottom.saturating_sub(r.client_rect.top),
                    )
                })
                .filter(|(w, h)| *w > 0 && *h > 0)
                .unwrap_or_else(|| {
                    state
                        .wayland
                        .as_ref()
                        .map_or((1920, 1080), WaylandConnection::output_dimensions)
                });
            let mut pt = map_logical_pointer_to_client(x, y, scale, client_w, client_h);
            if let PointerConstraintMode::Confined(clip) = state.hub.pointer_fsm.mode() {
                let max_cx = clip.right.saturating_sub(1).max(clip.left);
                let max_cy = clip.bottom.saturating_sub(1).max(clip.top);
                pt.x = pt.x.clamp(clip.left, max_cx);
                pt.y = pt.y.clamp(clip.top, max_cy);
            }
            let prev_pt = state.cursor_pos;
            let had_pos = state.has_cursor_pos;
            state.has_cursor_pos = true;
            state.cursor_pos = pt;
            state.last_msg_time = time_ms;
            let is_locked = matches!(
                state.hub.pointer_fsm.mode(),
                PointerConstraintMode::Locked(_)
            );
            if had_pos && !is_locked {
                let dx = pt.x.saturating_sub(prev_pt.x);
                let dy = pt.y.saturating_sub(prev_pt.y);
                if dx != 0 || dy != 0 {
                    state.hub.record_dinput_mouse_delta(dx, dy);
                    push_raw_packet(
                        state,
                        target_hwnd,
                        RawInputPacket::Mouse(RawMousePacket {
                            dx,
                            dy,
                            button_flags: 0,
                            button_data: 0,
                            time_ms,
                        }),
                        time_ms,
                    );
                }
            }
            if !state.hub.mouse_reg.suppress_legacy() {
                let l_param = pack_point_lparam(pt);
                let w_param = current_mouse_wparam(state);
                state.push_msg_coalesced(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: WM_MOUSEMOVE,
                        padding0: 0,
                        w_param,
                        l_param,
                        time: time_ms,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::PointerButton {
            button,
            pressed,
            time_ms,
        } => {
            let effective_btn = if state.hub.swap_mouse_buttons {
                match button {
                    0x110 => 0x111,
                    0x111 => 0x110,
                    other => other,
                }
            } else {
                button
            };
            let (msg_id, extra_hiword, vk_u8, ri_flag) = match (effective_btn, pressed) {
                (0x110, true) => (WM_LBUTTONDOWN, 0u64, 0x01u8, RI_MOUSE_LEFT_BUTTON_DOWN),
                (0x110, false) => (WM_LBUTTONUP, 0u64, 0x01u8, RI_MOUSE_LEFT_BUTTON_UP),
                (0x111, true) => (WM_RBUTTONDOWN, 0u64, 0x02u8, RI_MOUSE_RIGHT_BUTTON_DOWN),
                (0x111, false) => (WM_RBUTTONUP, 0u64, 0x02u8, RI_MOUSE_RIGHT_BUTTON_UP),
                (0x112, true) => (WM_MBUTTONDOWN, 0u64, 0x04u8, RI_MOUSE_MIDDLE_BUTTON_DOWN),
                (0x112, false) => (WM_MBUTTONUP, 0u64, 0x04u8, RI_MOUSE_MIDDLE_BUTTON_UP),
                (0x113, true) => (WM_XBUTTONDOWN, 0x0001_0000u64, 0x05u8, RI_MOUSE_BUTTON_4_DOWN),
                (0x113, false) => (WM_XBUTTONUP, 0x0001_0000u64, 0x05u8, RI_MOUSE_BUTTON_4_UP),
                (0x114, true) => (WM_XBUTTONDOWN, 0x0002_0000u64, 0x06u8, RI_MOUSE_BUTTON_5_DOWN),
                (0x114, false) => (WM_XBUTTONUP, 0x0002_0000u64, 0x06u8, RI_MOUSE_BUTTON_5_UP),
                _ => return,
            };
            set_single_vk(state, vk_u8, pressed);
            let w_param = extra_hiword | current_mouse_wparam(state);
            state.last_msg_time = time_ms;
            let pt = state.cursor_pos;
            push_raw_packet(
                state,
                target_hwnd,
                RawInputPacket::Mouse(RawMousePacket {
                    dx: 0,
                    dy: 0,
                    button_flags: ri_flag,
                    button_data: 0,
                    time_ms,
                }),
                time_ms,
            );
            if !state.hub.mouse_reg.suppress_legacy() {
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: msg_id,
                        padding0: 0,
                        w_param,
                        l_param: pack_point_lparam(pt),
                        time: time_ms,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::PointerAxis {
            vertical_delta_120,
            horizontal_delta_120,
            time_ms,
        } => {
            state.last_msg_time = time_ms;
            let pt = state.cursor_pos;
            if vertical_delta_120 != 0 {
                state.hub.record_dinput_wheel(i32::from(vertical_delta_120));
                let wheel_u16 = u16::from_ne_bytes(vertical_delta_120.to_ne_bytes());
                let wp = (u64::from(wheel_u16) << 16) | current_mouse_wparam(state);
                push_raw_packet(
                    state,
                    target_hwnd,
                    RawInputPacket::Mouse(RawMousePacket {
                        dx: 0,
                        dy: 0,
                        button_flags: RI_MOUSE_WHEEL,
                        button_data: wheel_u16,
                        time_ms,
                    }),
                    time_ms,
                );
                if !state.hub.mouse_reg.suppress_legacy() {
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: WM_MOUSEWHEEL,
                            padding0: 0,
                            w_param: wp,
                            l_param: pack_point_lparam(pt),
                            time: time_ms,
                            pt,
                            padding1: 0,
                        },
                    );
                }
            }
            if horizontal_delta_120 != 0 {
                let hwheel_u16 = u16::from_ne_bytes(horizontal_delta_120.to_ne_bytes());
                let wp = (u64::from(hwheel_u16) << 16) | current_mouse_wparam(state);
                push_raw_packet(
                    state,
                    target_hwnd,
                    RawInputPacket::Mouse(RawMousePacket {
                        dx: 0,
                        dy: 0,
                        button_flags: RI_MOUSE_HWHEEL,
                        button_data: hwheel_u16,
                        time_ms,
                    }),
                    time_ms,
                );
                if !state.hub.mouse_reg.suppress_legacy() {
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: WM_MOUSEHWHEEL,
                            padding0: 0,
                            w_param: wp,
                            l_param: pack_point_lparam(pt),
                            time: time_ms,
                            pt,
                            padding1: 0,
                        },
                    );
                }
            }
        }
        WaylandInputEvent::RelativeMotion {
            dx_unaccel,
            dy_unaccel,
            time_ms,
        } => {
            state.hub.pointer_fsm.note_pointer_motion();
            let (dx, dy) = state.hub.rel_acc.accumulate(dx_unaccel, dy_unaccel);
            if dx == 0 && dy == 0 {
                return;
            }
            state.last_msg_time = time_ms;
            if matches!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Locked(_)) {
                state.hub.record_dinput_mouse_delta(dx, dy);
            }
            push_raw_packet(
                state,
                target_hwnd,
                RawInputPacket::Mouse(RawMousePacket {
                    dx,
                    dy,
                    button_flags: 0,
                    button_data: 0,
                    time_ms,
                }),
                time_ms,
            );
            if !state.hub.mouse_reg.is_registered() {
                let pt = PointLayout {
                    x: state.cursor_pos.x.saturating_add(dx),
                    y: state.cursor_pos.y.saturating_add(dy),
                };
                state.cursor_pos = pt;
                let l_param = pack_point_lparam(pt);
                let w_param = current_mouse_wparam(state);
                state.push_msg_coalesced(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: WM_MOUSEMOVE,
                        padding0: 0,
                        w_param,
                        l_param,
                        time: time_ms,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::Modifiers { mods } => {
            sync_modifiers_to_state(state, mods);
        }
        WaylandInputEvent::PointerLeave => {
            // Sesuai desain §6.1.1: `wl_pointer.leave` transien (mis. saat drag menyentuh tepi
            // atau transisi constraint) TIDAK boleh menghapus `capture_hwnd` maupun `clip_rect`.
            state.has_cursor_pos = false;
            state.hub.rel_acc.reset();
        }
        WaylandInputEvent::FocusGained => {
            let pt = state.cursor_pos;
            let time = state.last_msg_time;
            for (message, w_param) in [(WM_ACTIVATEAPP, 1u64), (WM_ACTIVATE, 1u64), (WM_SETFOCUS, 0u64)] {
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message,
                        padding0: 0,
                        w_param,
                        l_param: 0,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
        WaylandInputEvent::FocusLost => {
            let pt = state.cursor_pos;
            let time = state.last_msg_time;
            // Sintesis `WM_*BUTTONUP` untuk tombol mouse yang masih tertahan agar tidak macet.
            for (vk_idx, msg_id) in [
                (0x01usize, WM_LBUTTONUP),
                (0x02usize, WM_RBUTTONUP),
                (0x04usize, WM_MBUTTONUP),
                (0x05usize, WM_XBUTTONUP),
                (0x06usize, WM_XBUTTONUP),
            ] {
                if (state.kbd_bytes[vk_idx] & 0x80) != 0 {
                    state.push_msg_for_hwnd(
                        target_hwnd,
                        MsgLayout {
                            hwnd: target_hwnd,
                            message: msg_id,
                            padding0: 0,
                            w_param: 0,
                            l_param: pack_point_lparam(pt),
                            time,
                            pt,
                            padding1: 0,
                        },
                    );
                }
            }
            // Sintesis `WM_KEYUP` untuk semua tombol yang masih tertekan (terutama Alt/Ctrl/Shift/Win)
            // agar Unity dan `ZFGameBrowser` tidak pernah menyimpan modifier macet setelah Alt+Tab.
            for idx in 7usize..256usize {
                if (state.kbd_bytes[idx] & 0x80) == 0 {
                    continue;
                }
                if matches!(idx, 0xA0..=0xA5) {
                    continue;
                }
                let Ok(vk) = u8::try_from(idx) else {
                    continue;
                };
                let lookup_vk = match vk {
                    0x10 => 0xA0,
                    0x11 => 0xA2,
                    0x12 => 0xA4,
                    other => other,
                };
                let (scan, ext) = KEY_MAPPINGS
                    .iter()
                    .find(|e| e.vk == lookup_vk)
                    .map_or((0u8, false), |e| (e.scan_code, e.extended));
                let l_param = build_key_lparam(scan, ext, false, true);
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message: WM_KEYUP,
                        padding0: 0,
                        w_param: u64::from(vk),
                        l_param,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
            let caps_toggle = state.kbd_bytes[0x14] & 0x01;
            let num_toggle = state.kbd_bytes[0x90] & 0x01;
            let scroll_toggle = state.kbd_bytes[0x91] & 0x01;
            state.key_state = KeyStateTable::new();
            state.kbd_bytes = [0u8; 256];
            state.kbd_bytes[0x14] = caps_toggle;
            state.kbd_bytes[0x90] = num_toggle;
            state.kbd_bytes[0x91] = scroll_toggle;
            state.modifiers = ModifierFlags {
                caps_lock: caps_toggle != 0,
                num_lock: num_toggle != 0,
                ..ModifierFlags::default()
            };
            state.capture_hwnd = 0;
            for message in [WM_KILLFOCUS, WM_ACTIVATE, WM_ACTIVATEAPP] {
                state.push_msg_for_hwnd(
                    target_hwnd,
                    MsgLayout {
                        hwnd: target_hwnd,
                        message,
                        padding0: 0,
                        w_param: 0,
                        l_param: 0,
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
            unlock_pointer_state(state);
        }
    }
}

pub(super) const WM_DEVICECHANGE: u32 = 0x0219;
pub(super) const WM_INPUT_DEVICE_CHANGE: u32 = 0x00FE;
pub(super) const DBT_DEVNODES_CHANGED: u64 = 0x0007;
pub(super) const DBT_DEVICEARRIVAL: u64 = 0x8000;
pub(super) const DBT_DEVICEREMOVECOMPLETE: u64 = 0x8004;
pub(super) const DBT_DEVTYP_DEVICEINTERFACE: u32 = 0x0000_0005;
pub(super) const DEVICE_NOTIFY_ALL_INTERFACE_CLASSES: u32 = 0x0000_0004;
pub(super) const GIDC_ARRIVAL: u64 = 1;
pub(super) const GIDC_REMOVAL: u64 = 2;

/// DevBroadcastDeviceInterfaceWLayout - Representasi ABI `DEV_BROADCAST_DEVICEINTERFACE_W` (284 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DevBroadcastDeviceInterfaceWLayout {
    pub(super) dbcc_size: u32,
    pub(super) dbcc_devicetype: u32,
    pub(super) dbcc_reserved: u32,
    pub(super) dbcc_classguid: [u8; 16],
    pub(super) dbcc_name: [u16; 128],
}

const _: () = assert!(core::mem::size_of::<DevBroadcastDeviceInterfaceWLayout>() == 284);
const _: () = assert!(core::mem::offset_of!(DevBroadcastDeviceInterfaceWLayout, dbcc_classguid) == 12);
const _: () = assert!(core::mem::offset_of!(DevBroadcastDeviceInterfaceWLayout, dbcc_name) == 28);

pub(super) static DEV_BROADCAST_SLOTS: OnceLock<
    [DevBroadcastDeviceInterfaceWLayout; windows_runtime::input::hid_gamepad::MAX_GAMEPAD_SLOTS],
> = OnceLock::new();

pub(super) fn static_dev_broadcast_ptr(slot: usize) -> i64 {
    let table = DEV_BROADCAST_SLOTS.get_or_init(|| {
        core::array::from_fn(|idx| {
            let mut path_buf = [0u8; 128];
            let n = windows_runtime::input::hid_gamepad::format_hid_device_path(idx, &mut path_buf);
            let s = core::str::from_utf8(&path_buf[..n]).unwrap_or("");
            let mut dbcc_name = [0u16; 128];
            for (i, unit) in s.encode_utf16().take(127).enumerate() {
                dbcc_name[i] = unit;
            }
            DevBroadcastDeviceInterfaceWLayout {
                dbcc_size: 284,
                dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
                dbcc_reserved: 0,
                dbcc_classguid: windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID,
                dbcc_name,
            }
        })
    });
    let idx = slot.min(windows_runtime::input::hid_gamepad::MAX_GAMEPAD_SLOTS - 1);
    let addr = core::ptr::from_ref(&table[idx]).addr();
    i64::try_from(addr).unwrap_or(0)
}

pub(super) fn dispatch_gamepad_hotplug_messages(
    state: &mut User32State,
    target_hwnd: u64,
    hotplug: &[(usize, bool)],
) {
    let time = state.last_msg_time;
    let pt = state.last_msg_pos;
    let hid_guid = windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID;
    for &(slot, connected) in hotplug {
        let w_arrival = if connected {
            DBT_DEVICEARRIVAL
        } else {
            DBT_DEVICEREMOVECOMPLETE
        };
        let l_param = static_dev_broadcast_ptr(slot);
        let mut notified_any = false;
        let targets: Vec<u64> = state
            .dev_notifications
            .iter()
            .filter(|&&(_, hwnd, guid, all)| hwnd != 0 && (all || guid == hid_guid))
            .map(|&(_, hwnd, _, _)| hwnd)
            .collect();
        for hwnd in targets {
            notified_any = true;
            state.push_msg_for_hwnd(
                hwnd,
                MsgLayout {
                    hwnd,
                    message: WM_DEVICECHANGE,
                    padding0: 0,
                    w_param: w_arrival,
                    l_param,
                    time,
                    pt,
                    padding1: 0,
                },
            );
            state.push_msg_for_hwnd(
                hwnd,
                MsgLayout {
                    hwnd,
                    message: WM_DEVICECHANGE,
                    padding0: 0,
                    w_param: DBT_DEVNODES_CHANGED,
                    l_param: 0,
                    time,
                    pt,
                    padding1: 0,
                },
            );
        }
        if !notified_any && target_hwnd != 0 {
            state.push_msg_for_hwnd(
                target_hwnd,
                MsgLayout {
                    hwnd: target_hwnd,
                    message: WM_DEVICECHANGE,
                    padding0: 0,
                    w_param: DBT_DEVNODES_CHANGED,
                    l_param: 0,
                    time,
                    pt,
                    padding1: 0,
                },
            );
        }
        if state.hub.hid_reg.wants_devnotify() {
            let ri_hwnd = if state.hub.hid_target_hwnd != 0 {
                state.hub.hid_target_hwnd
            } else {
                target_hwnd
            };
            if ri_hwnd != 0 {
                let h_device = crate::backend::input::hub::RAW_DEVICE_HID_HANDLE_BASE
                    .saturating_add(u64::try_from(slot).unwrap_or(0));
                state.push_msg_for_hwnd(
                    ri_hwnd,
                    MsgLayout {
                        hwnd: ri_hwnd,
                        message: WM_INPUT_DEVICE_CHANGE,
                        padding0: 0,
                        w_param: if connected { GIDC_ARRIVAL } else { GIDC_REMOVAL },
                        l_param: i64::try_from(h_device).unwrap_or(0),
                        time,
                        pt,
                        padding1: 0,
                    },
                );
            }
        }
    }
}

pub(super) fn pump_wayland_into_state(state: &mut User32State) {
    let events = match state.wayland.as_mut() {
        Some(conn) => conn.pump_events(0),
        None => return,
    };
    let target_hwnd = pick_primary_hwnd(state);
    for ev in events {
        if matches!(ev, WaylandInputEvent::FocusLost) {
            GLOBAL_KEY_BITMAP.clear_non_locks();
        }
        apply_wayland_event_to_state(state, target_hwnd, ev);
    }
    let wants_hid_packets = state.hub.hid_reg.is_registered();
    let (hotplug, hid_reports) = if let Ok(mut ev_hub) = crate::backend::input::evdev::global_evdev_hub().lock()
    {
        let hp = ev_hub.drain_hotplug_events();
        let reports = if wants_hid_packets {
            ev_hub.drain_hid_events()
        } else {
            Vec::new()
        };
        (hp, reports)
    } else {
        (Vec::new(), Vec::new())
    };
    if !hotplug.is_empty() {
        dispatch_gamepad_hotplug_messages(state, target_hwnd, &hotplug);
    }
    if !hid_reports.is_empty() {
        let time_ms = state.last_msg_time;
        for (slot, report) in hid_reports {
            let h_device = crate::backend::input::hub::RAW_DEVICE_HID_HANDLE_BASE
                .saturating_add(u64::try_from(slot).unwrap_or(0));
            push_raw_packet(
                state,
                target_hwnd,
                RawInputPacket::Hid(crate::backend::input::hub::RawHidPacket { h_device, report }),
                time_ms,
            );
        }
    }
    sync_global_key_bitmap(state);
}

pub(super) fn call_wndproc_unlocked(wnd_proc: u64, hwnd: u64, msg: u32, w_param: u64, l_param: i64) -> i64 {
    if wnd_proc == 0 {
        return user32_def_window_proc_w(hwnd, msg, w_param, l_param);
    }
    let Ok(addr) = usize::try_from(wnd_proc) else {
        return 0;
    };
    let ptr = core::ptr::with_exposed_provenance::<()>(addr);
    // SAFETY: `wnd_proc` terdaftar via `RegisterClass*` / `SetWindowLongPtr*` dan mutex sudah dilepas.
    let func: extern "win64" fn(u64, u32, u64, i64) -> i64 = unsafe { core::mem::transmute(ptr) };
    func(hwnd, msg, w_param, l_param)
}

