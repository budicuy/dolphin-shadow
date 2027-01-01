// Copyright (c) budicuy by dolphin developer 2026
//! Listener `wl_pointer`, `wl_keyboard`, `wl_seat`, `xdg_wm_base`, dan relative/locked/confined pointer.

use super::*;
use core::ffi::{c_char, c_int, c_void};

use crate::backend::input::xkb::XkbKeyText;
use crate::backend::wayland::protocol::{
    WL_SEAT_CAPABILITY_KEYBOARD,
    WL_SEAT_CAPABILITY_POINTER, WL_SEAT_GET_KEYBOARD, WL_SEAT_GET_POINTER, WL_SEAT_MAX_VERSION, WlArgument, WlKeyboardListener,
    WlPointerListener, WlSeatListener,
    XDG_WM_BASE_PONG, XdgWmBaseListener, ZwpConfinedPointerListener, ZwpLockedPointerListener,
    ZwpRelativePointerListener,
};
use windows_runtime::input::input_fabric::{
    ScrollAxisInput, resolve_scroll_delta_120,
};


#[derive(Clone, Copy, Debug)]
pub(super) enum PendingPointerItem {
    Event(WaylandInputEvent),
    AxisMarker,
}

#[derive(Clone, Debug, Default)]
pub(super) struct PendingPointerFrame {
    pub(super) has_axis: bool,
    pub(super) axis_time_ms: u32,
    pub(super) vertical: ScrollAxisInput,
    pub(super) horizontal: ScrollAxisInput,
    pub(super) ordered: Vec<PendingPointerItem>,
}

impl PendingPointerFrame {
    pub(super) fn mark_axis(&mut self) {
        if !self.has_axis {
            self.has_axis = true;
            self.ordered.push(PendingPointerItem::AxisMarker);
        }
    }

    pub(super) fn push_event(
        &mut self,
        ev: WaylandInputEvent,
        pointer_version: u32,
        out: &mut Vec<WaylandInputEvent>,
    ) {
        if pointer_version < 5 {
            out.push(ev);
        } else {
            self.ordered.push(PendingPointerItem::Event(ev));
        }
    }

    pub(super) fn flush_into(&mut self, events: &mut Vec<WaylandInputEvent>) {
        if self.ordered.is_empty() && !self.has_axis {
            return;
        }
        let v120 = resolve_scroll_delta_120(self.vertical, true);
        let h120 = resolve_scroll_delta_120(self.horizontal, false);
        let time_ms = self.axis_time_ms;
        let ordered = core::mem::take(&mut self.ordered);
        self.has_axis = false;
        self.axis_time_ms = 0;
        self.vertical = ScrollAxisInput::default();
        self.horizontal = ScrollAxisInput::default();
        for item in ordered {
            match item {
                PendingPointerItem::Event(ev) => events.push(ev),
                PendingPointerItem::AxisMarker => {
                    if v120 != 0 || h120 != 0 {
                        events.push(WaylandInputEvent::PointerAxis {
                            vertical_delta_120: v120,
                            horizontal_delta_120: h120,
                            time_ms,
                        });
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ActiveConstraint {
    None,
    Confined(*mut c_void),
    Locked(*mut c_void),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ConstraintTransitionPlan {
    pub(super) destroy_existing: bool,
    pub(super) send_position_hint: bool,
    pub(super) create_new: bool,
}

pub(super) fn plan_constraint_transition(
    current: ActiveConstraint,
    desired: ActiveConstraint,
) -> ConstraintTransitionPlan {
    if current == desired {
        return ConstraintTransitionPlan {
            destroy_existing: false,
            send_position_hint: false,
            create_new: false,
        };
    }
    ConstraintTransitionPlan {
        destroy_existing: !matches!(current, ActiveConstraint::None),
        send_position_hint: matches!(current, ActiveConstraint::Locked(_)),
        create_new: !matches!(desired, ActiveConstraint::None),
    }
}

pub(super) fn double_to_wl_fixed(val: f64) -> i32 {
    if !val.is_finite() {
        return 0;
    }
    (val * 256.0).round() as i32
}

pub(super) unsafe extern "C" fn on_ptr_axis(
    data: *mut c_void,
    _ptr: *mut c_void,
    time_ms: u32,
    axis: u32,
    value: i32,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    let delta = f64::from(value) / 256.0;
    globals.pending_frame.mark_axis();
    globals.pending_frame.axis_time_ms = time_ms;
    match axis {
        0 => globals.pending_frame.vertical.continuous = Some(delta),
        1 => globals.pending_frame.horizontal.continuous = Some(delta),
        _ => return,
    }
    if globals.pointer_version < 5 {
        globals.pending_frame.flush_into(&mut globals.input_events);
    }
}
pub(super) unsafe extern "C" fn on_ptr_frame(data: *mut c_void, _ptr: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pending_frame.flush_into(&mut globals.input_events);
    }
}
pub(super) unsafe extern "C" fn on_ptr_axis_source(_data: *mut c_void, _ptr: *mut c_void, _src: u32) {}
pub(super) unsafe extern "C" fn on_ptr_axis_stop(_data: *mut c_void, _ptr: *mut c_void, _t: u32, _a: u32) {}
pub(super) unsafe extern "C" fn on_ptr_axis_discrete(
    data: *mut c_void,
    _ptr: *mut c_void,
    axis: u32,
    discrete: i32,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    globals.pending_frame.mark_axis();
    match axis {
        0 => globals.pending_frame.vertical.discrete = Some(discrete),
        1 => globals.pending_frame.horizontal.discrete = Some(discrete),
        _ => {}
    }
}
pub(super) unsafe extern "C" fn on_ptr_axis_value120(
    data: *mut c_void,
    _ptr: *mut c_void,
    axis: u32,
    value120: i32,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    globals.pending_frame.mark_axis();
    match axis {
        0 => globals.pending_frame.vertical.value120 = Some(value120),
        1 => globals.pending_frame.horizontal.value120 = Some(value120),
        _ => {}
    }
}

pub(super) static POINTER_LISTENER: WlPointerListener = WlPointerListener {
    enter: on_ptr_enter,
    leave: on_ptr_leave,
    motion: on_ptr_motion,
    button: on_ptr_button,
    axis: on_ptr_axis,
    frame: on_ptr_frame,
    axis_source: on_ptr_axis_source,
    axis_stop: on_ptr_axis_stop,
    axis_discrete: on_ptr_axis_discrete,
    axis_value120: on_ptr_axis_value120,
};

pub(super) unsafe extern "C" fn on_kbd_keymap(
    data: *mut c_void,
    _kbd: *mut c_void,
    format: u32,
    fd: c_int,
    size: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif;
        // `load_keymap_from_fd` selalu menutup `fd >= 0` pada semua jalur.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let _ = globals.xkb.load_keymap_from_fd(format, fd, size);
    } else if fd >= 0 {
        // SAFETY: Compositor menyerahkan kepemilikan `fd` keymap ke klien untuk ditutup.
        let _ = unsafe { close(fd) };
    }
}
pub(super) unsafe extern "C" fn on_kbd_enter(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    surf: *mut c_void,
    _keys: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.keyboard_surface = surf;
        globals.input_events.push(WaylandInputEvent::FocusGained);
    }
}
pub(super) unsafe extern "C" fn on_kbd_leave(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    surf: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        if globals.keyboard_surface == surf {
            globals.keyboard_surface = core::ptr::null_mut();
        }
        globals.input_events.push(WaylandInputEvent::FocusLost);
    }
}
pub(super) unsafe extern "C" fn on_kbd_key(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    time_ms: u32,
    key: u32,
    state: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let pressed = state != 0;
        let key_text = if pressed {
            globals.xkb.translate_key_text(key)
        } else {
            XkbKeyText::NoChar
        };
        globals.input_events.push(WaylandInputEvent::Key {
            key,
            pressed,
            time_ms,
            key_text,
        });
    }
}
pub(super) unsafe extern "C" fn on_kbd_modifiers(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    depressed: u32,
    latched: u32,
    locked: u32,
    group: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let mods = globals.xkb.update_modifiers(depressed, latched, locked, group);
        globals
            .input_events
            .push(WaylandInputEvent::Modifiers { mods });
    }
}
pub(super) unsafe extern "C" fn on_kbd_repeat_info(_data: *mut c_void, _kbd: *mut c_void, _rate: i32, _delay: i32) {}

pub(super) static KEYBOARD_LISTENER: WlKeyboardListener = WlKeyboardListener {
    keymap: on_kbd_keymap,
    enter: on_kbd_enter,
    leave: on_kbd_leave,
    key: on_kbd_key,
    modifiers: on_kbd_modifiers,
    repeat_info: on_kbd_repeat_info,
};

pub(super) unsafe extern "C" fn on_seat_capabilities(data: *mut c_void, seat: *mut c_void, caps: u32) {
    if data.is_null() || seat.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    globals.seat_capabilities = caps;
    // SAFETY: `seat` valid dan versi telah di-clamp <= `WL_SEAT_MAX_VERSION`.
    let seat_ver = unsafe { (globals.proxy_get_version)(seat) }.min(WL_SEAT_MAX_VERSION);
    if (caps & WL_SEAT_CAPABILITY_POINTER) != 0 && globals.pointer.is_null() {
        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_seat.get_pointer` signature `"n"` (opcode 0).
        let ptr = unsafe {
            (globals.proxy_marshal_array_flags)(
                seat,
                WL_SEAT_GET_POINTER,
                globals.pointer_iface,
                seat_ver,
                0,
                args.as_mut_ptr(),
            )
        };
        if !ptr.is_null() {
            // SAFETY: `POINTER_LISTENER` statis dan cocok dengan versi <= 8.
            let _ = unsafe {
                (globals.proxy_add_listener)(
                    ptr,
                    core::ptr::from_ref(&POINTER_LISTENER).cast(),
                    data,
                )
            };
            globals.pointer = ptr;
            globals.pointer_version = seat_ver;
            ensure_cursor_shape_device(globals);
        }
    }
    if (caps & WL_SEAT_CAPABILITY_KEYBOARD) != 0 && globals.keyboard.is_null() {
        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_seat.get_keyboard` signature `"n"` (opcode 1).
        let kbd = unsafe {
            (globals.proxy_marshal_array_flags)(
                seat,
                WL_SEAT_GET_KEYBOARD,
                globals.keyboard_iface,
                seat_ver,
                0,
                args.as_mut_ptr(),
            )
        };
        if !kbd.is_null() {
            // SAFETY: `KEYBOARD_LISTENER` statis dan cocok dengan versi <= 5.
            let _ = unsafe {
                (globals.proxy_add_listener)(
                    kbd,
                    core::ptr::from_ref(&KEYBOARD_LISTENER).cast(),
                    data,
                )
            };
            globals.keyboard = kbd;
        }
    }
}

pub(super) unsafe extern "C" fn on_seat_name(_data: *mut c_void, _seat: *mut c_void, _name: *const c_char) {}

pub(super) static SEAT_LISTENER: WlSeatListener = WlSeatListener {
    capabilities: on_seat_capabilities,
    name: on_seat_name,
};

pub(super) unsafe extern "C" fn on_wm_base_ping(data: *mut c_void, wm_base: *mut c_void, serial: u32) {
    if data.is_null() || wm_base.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &*data.cast::<RegistryGlobals>() };
    let mut args = [WlArgument { u: serial }];
    // SAFETY: `xdg_wm_base.pong` memiliki signature `"u"` (opcode 3).
    let version = unsafe { (globals.proxy_get_version)(wm_base) };
    // SAFETY: `args` berisi tepat satu `u32` sesuai XML `xdg_wm_base.pong`.
    let _ = unsafe {
        (globals.proxy_marshal_array_flags)(
            wm_base,
            XDG_WM_BASE_PONG,
            core::ptr::null(),
            version,
            0,
            args.as_mut_ptr(),
        )
    };
}

pub(super) static WM_BASE_LISTENER: XdgWmBaseListener = XdgWmBaseListener {
    ping: on_wm_base_ping,
};

pub(super) unsafe extern "C" fn on_relative_motion(
    data: *mut c_void,
    _rel_ptr: *mut c_void,
    _utime_hi: u32,
    utime_lo: u32,
    _dx: i32,
    _dy: i32,
    dx_unaccel: i32,
    dy_unaccel: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::RelativeMotion {
            dx_unaccel: f64::from(dx_unaccel) / 256.0,
            dy_unaccel: f64::from(dy_unaccel) / 256.0,
            time_ms: utime_lo / 1000,
        });
    }
}

pub(super) static RELATIVE_POINTER_LISTENER: ZwpRelativePointerListener = ZwpRelativePointerListener {
    relative_motion: on_relative_motion,
};

pub(super) unsafe extern "C" fn on_locked_pointer_locked(data: *mut c_void, _lp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_locked = true;
        apply_wayland_cursor_visibility(globals);
    }
}

pub(super) unsafe extern "C" fn on_locked_pointer_unlocked(data: *mut c_void, _lp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_locked = false;
    }
}

pub(super) static LOCKED_POINTER_LISTENER: ZwpLockedPointerListener = ZwpLockedPointerListener {
    locked: on_locked_pointer_locked,
    unlocked: on_locked_pointer_unlocked,
};

pub(super) unsafe extern "C" fn on_confined_pointer_confined(data: *mut c_void, _cp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_confined = true;
    }
}

pub(super) unsafe extern "C" fn on_confined_pointer_unconfined(data: *mut c_void, _cp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_confined = false;
    }
}

pub(super) static CONFINED_POINTER_LISTENER: ZwpConfinedPointerListener = ZwpConfinedPointerListener {
    confined: on_confined_pointer_confined,
    unconfined: on_confined_pointer_unconfined,
};

