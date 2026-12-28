// Copyright (c) budicuy by dolphin developer 2026
//! Klien Wayland tipis via `dlopen("libwayland-client.so.0")` dengan pointer `wl_display*`/`wl_surface*` asli.

use core::ffi::{CStr, c_char, c_int, c_void};
use std::ffi::CString;
use std::sync::OnceLock;

use crate::ffi::DynamicLibrary;
use crate::wayland_protocol::{
    UnstablePointerInterfaces, WL_COMPOSITOR_CREATE_SURFACE, WL_DISPLAY_GET_REGISTRY,
    WL_KEYBOARD_RELEASE, WL_MARSHAL_FLAG_DESTROY, WL_POINTER_RELEASE, WL_REGISTRY_BIND,
    WL_SEAT_CAPABILITY_KEYBOARD, WL_SEAT_CAPABILITY_POINTER, WL_SEAT_GET_KEYBOARD,
    WL_SEAT_GET_POINTER, WL_SEAT_MAX_VERSION, WL_SURFACE_COMMIT, WL_SURFACE_DESTROY, WlArgument,
    WlInterface, WlKeyboardListener, WlOutputListener, WlPointerListener, WlRegistryListener,
    WlSeatListener, XDG_SHELL_VERSION, XDG_SURFACE_ACK_CONFIGURE, XDG_SURFACE_DESTROY,
    XDG_SURFACE_GET_TOPLEVEL, XDG_SURFACE_SET_WINDOW_GEOMETRY, XDG_TOPLEVEL_DESTROY,
    XDG_TOPLEVEL_SET_APP_ID, XDG_TOPLEVEL_SET_TITLE, XDG_WM_BASE_DESTROY,
    XDG_WM_BASE_GET_XDG_SURFACE, XDG_WM_BASE_PONG, XdgShellInterfaces, XdgSurfaceListener,
    XdgToplevelListener, XdgWmBaseListener, ZWP_LOCKED_PTR_DESTROY,
    ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT, ZWP_PTR_CONSTRAINTS_LOCK_POINTER,
    ZWP_REL_PTR_DESTROY, ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER, ZwpLockedPointerListener,
    ZwpRelativePointerListener,
};

unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
    fn poll(fds: *mut linux_host::syscall::PollFdLayout, nfds: usize, timeout: c_int) -> c_int;
}

/// WaylandInputEvent - Event input mentah dari `wl_keyboard` / `wl_pointer` versi <= 5.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WaylandInputEvent {
    /// Penekanan atau pelepasan tombol keyboard evdev.
    Key {
        key: u32,
        pressed: bool,
        time_ms: u32,
    },
    /// Gerakan pointer absolut dalam koordinat permukaan Wayland.
    PointerMotion {
        x: f64,
        y: f64,
        time_ms: u32,
    },
    /// Penekanan atau pelepasan tombol mouse evdev (`0x110` = BTN_LEFT, `0x111` = BTN_RIGHT).
    PointerButton {
        button: u32,
        pressed: bool,
        time_ms: u32,
    },
    /// Gulir sumbu vertikal roda mouse (`wl_fixed_t` dikonversi ke `f64`).
    PointerAxis {
        vertical_delta: f64,
        time_ms: u32,
    },
    /// Delta gerak relatif tanpa akselerasi dari `zwp_relative_pointer_v1`.
    RelativeMotion {
        dx_unaccel: f64,
        dy_unaccel: f64,
        time_ms: u32,
    },
    /// Fokus keyboard atau pointer meninggalkan permukaan.
    FocusLost,
}

type WlDisplayConnectFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type WlDisplayDisconnectFn = unsafe extern "C" fn(*mut c_void);
type WlDisplayRoundtripFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayDispatchFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayDispatchPendingFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayFlushFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayGetFdFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlProxyMarshalArrayFlagsFn = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const WlInterface,
    u32,
    u32,
    *mut WlArgument,
) -> *mut c_void;
type WlProxyAddListenerFn =
    unsafe extern "C" fn(*mut c_void, *const *const c_void, *mut c_void) -> c_int;
type WlProxyDestroyFn = unsafe extern "C" fn(*mut c_void);
type WlProxyGetVersionFn = unsafe extern "C" fn(*mut c_void) -> u32;

struct WaylandLibrary {
    _lib: DynamicLibrary,
    display_connect: WlDisplayConnectFn,
    display_disconnect: WlDisplayDisconnectFn,
    display_roundtrip: WlDisplayRoundtripFn,
    display_dispatch: WlDisplayDispatchFn,
    display_dispatch_pending: WlDisplayDispatchPendingFn,
    display_flush: WlDisplayFlushFn,
    display_get_fd: WlDisplayGetFdFn,
    proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    proxy_add_listener: WlProxyAddListenerFn,
    proxy_destroy: WlProxyDestroyFn,
    proxy_get_version: WlProxyGetVersionFn,
    registry_iface: *const WlInterface,
    compositor_iface: *const WlInterface,
    surface_iface: *const WlInterface,
    seat_iface: *const WlInterface,
    pointer_iface: *const WlInterface,
    keyboard_iface: *const WlInterface,
    output_iface: *const WlInterface,
    xdg: XdgShellInterfaces,
    unstable_ptr: UnstablePointerInterfaces,
}

// SAFETY: Seluruh pointer fungsi/interface berasal dari `libwayland-client.so.0` yang hidup `'static`.
unsafe impl Send for WaylandLibrary {}
// SAFETY: Seluruh pointer fungsi/interface bersifat immutable setelah `dlopen`.
unsafe impl Sync for WaylandLibrary {}

static WAYLAND_LIB: OnceLock<Result<&'static WaylandLibrary, String>> = OnceLock::new();

impl WaylandLibrary {
    fn get() -> Result<&'static Self, String> {
        match WAYLAND_LIB.get_or_init(|| Self::load().map(|lib| -> &'static Self { Box::leak(Box::new(lib)) })) {
            Ok(lib) => Ok(*lib),
            Err(err) => Err(err.clone()),
        }
    }

    fn load() -> Result<Self, String> {
        let lib = DynamicLibrary::open("libwayland-client.so.0")?;
        // SAFETY: Setiap simbol dicocokkan langsung dengan ABI `libwayland-client.so.0` x86-64.
        unsafe {
            let display_connect: WlDisplayConnectFn =
                core::mem::transmute(lib.symbol("wl_display_connect")?.as_ptr());
            let display_disconnect: WlDisplayDisconnectFn =
                core::mem::transmute(lib.symbol("wl_display_disconnect")?.as_ptr());
            let display_roundtrip: WlDisplayRoundtripFn =
                core::mem::transmute(lib.symbol("wl_display_roundtrip")?.as_ptr());
            let display_dispatch: WlDisplayDispatchFn =
                core::mem::transmute(lib.symbol("wl_display_dispatch")?.as_ptr());
            let display_dispatch_pending: WlDisplayDispatchPendingFn =
                core::mem::transmute(lib.symbol("wl_display_dispatch_pending")?.as_ptr());
            let display_flush: WlDisplayFlushFn =
                core::mem::transmute(lib.symbol("wl_display_flush")?.as_ptr());
            let display_get_fd: WlDisplayGetFdFn =
                core::mem::transmute(lib.symbol("wl_display_get_fd")?.as_ptr());
            let proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn =
                core::mem::transmute(lib.symbol("wl_proxy_marshal_array_flags")?.as_ptr());
            let proxy_add_listener: WlProxyAddListenerFn =
                core::mem::transmute(lib.symbol("wl_proxy_add_listener")?.as_ptr());
            let proxy_destroy: WlProxyDestroyFn =
                core::mem::transmute(lib.symbol("wl_proxy_destroy")?.as_ptr());
            let proxy_get_version: WlProxyGetVersionFn =
                core::mem::transmute(lib.symbol("wl_proxy_get_version")?.as_ptr());

            let registry_iface = lib.symbol("wl_registry_interface")?.as_ptr().cast();
            let compositor_iface = lib.symbol("wl_compositor_interface")?.as_ptr().cast();
            let surface_iface = lib.symbol("wl_surface_interface")?.as_ptr().cast();
            let seat_iface = lib.symbol("wl_seat_interface")?.as_ptr().cast();
            let pointer_iface = lib.symbol("wl_pointer_interface")?.as_ptr().cast();
            let keyboard_iface = lib.symbol("wl_keyboard_interface")?.as_ptr().cast();
            let output_iface = lib.symbol("wl_output_interface")?.as_ptr().cast();
            let xdg = XdgShellInterfaces::init(surface_iface, seat_iface, output_iface);
            let unstable_ptr = UnstablePointerInterfaces::init(surface_iface, pointer_iface);

            Ok(Self {
                _lib: lib,
                display_connect,
                display_disconnect,
                display_roundtrip,
                display_dispatch,
                display_dispatch_pending,
                display_flush,
                display_get_fd,
                proxy_marshal_array_flags,
                proxy_add_listener,
                proxy_destroy,
                proxy_get_version,
                registry_iface,
                compositor_iface,
                surface_iface,
                seat_iface,
                pointer_iface,
                keyboard_iface,
                output_iface,
                xdg,
                unstable_ptr,
            })
        }
    }
}

struct RegistryGlobals {
    proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    proxy_add_listener: WlProxyAddListenerFn,
    proxy_get_version: WlProxyGetVersionFn,
    compositor_iface: *const WlInterface,
    seat_iface: *const WlInterface,
    pointer_iface: *const WlInterface,
    keyboard_iface: *const WlInterface,
    output_iface: *const WlInterface,
    xdg_wm_base_iface: *const WlInterface,
    rel_ptr_mgr_iface: *const WlInterface,
    ptr_constraints_iface: *const WlInterface,
    compositor: *mut c_void,
    wm_base: *mut c_void,
    seat: *mut c_void,
    pointer: *mut c_void,
    keyboard: *mut c_void,
    output: *mut c_void,
    relative_pointer_manager: *mut c_void,
    pointer_constraints: *mut c_void,
    relative_pointer: *mut c_void,
    locked_pointer: *mut c_void,
    locked_surface: *mut c_void,
    pointer_locked: bool,
    output_width: i32,
    output_height: i32,
    seat_capabilities: u32,
    input_events: Vec<WaylandInputEvent>,
    last_motion_time: u32,
}

unsafe extern "C" fn on_output_geometry(
    _data: *mut c_void,
    _output: *mut c_void,
    _x: i32,
    _y: i32,
    _phys_w: i32,
    _phys_h: i32,
    _subpixel: i32,
    _make: *const c_char,
    _model: *const c_char,
    _transform: i32,
) {
}

unsafe extern "C" fn on_output_mode(
    data: *mut c_void,
    _output: *mut c_void,
    flags: u32,
    width: i32,
    height: i32,
    _refresh: i32,
) {
    // WL_OUTPUT_MODE_CURRENT = 1.
    if (flags & 1) != 0 && !data.is_null() && width > 0 && height > 0 {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` yang tetap hidup selama `WaylandConnection`.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.output_width = width;
        globals.output_height = height;
    }
}

unsafe extern "C" fn on_output_done(_data: *mut c_void, _output: *mut c_void) {}
unsafe extern "C" fn on_output_scale(_data: *mut c_void, _output: *mut c_void, _factor: i32) {}
unsafe extern "C" fn on_output_name(
    _data: *mut c_void,
    _output: *mut c_void,
    _name: *const c_char,
) {
}
unsafe extern "C" fn on_output_description(
    _data: *mut c_void,
    _output: *mut c_void,
    _desc: *const c_char,
) {
}

static OUTPUT_LISTENER: WlOutputListener = WlOutputListener {
    geometry: on_output_geometry,
    mode: on_output_mode,
    done: on_output_done,
    scale: on_output_scale,
    name: on_output_name,
    description: on_output_description,
};

unsafe extern "C" fn on_ptr_enter(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
    sx: i32,
    sy: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::PointerMotion {
            x: f64::from(sx) / 256.0,
            y: f64::from(sy) / 256.0,
            time_ms: globals.last_motion_time,
        });
    }
}
unsafe extern "C" fn on_ptr_leave(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::FocusLost);
    }
}
unsafe extern "C" fn on_ptr_motion(
    data: *mut c_void,
    _ptr: *mut c_void,
    time_ms: u32,
    sx: i32,
    sy: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.last_motion_time = time_ms;
        globals.input_events.push(WaylandInputEvent::PointerMotion {
            x: f64::from(sx) / 256.0,
            y: f64::from(sy) / 256.0,
            time_ms,
        });
    }
}
unsafe extern "C" fn on_ptr_button(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    time_ms: u32,
    button: u32,
    state: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::PointerButton {
            button,
            pressed: state != 0,
            time_ms,
        });
    }
}
unsafe extern "C" fn on_ptr_axis(
    data: *mut c_void,
    _ptr: *mut c_void,
    time_ms: u32,
    axis: u32,
    value: i32,
) {
    if !data.is_null() && axis == 0 {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::PointerAxis {
            vertical_delta: f64::from(value) / 256.0,
            time_ms,
        });
    }
}
unsafe extern "C" fn on_ptr_frame(_data: *mut c_void, _ptr: *mut c_void) {}
unsafe extern "C" fn on_ptr_axis_source(_data: *mut c_void, _ptr: *mut c_void, _src: u32) {}
unsafe extern "C" fn on_ptr_axis_stop(_data: *mut c_void, _ptr: *mut c_void, _t: u32, _a: u32) {}
unsafe extern "C" fn on_ptr_axis_discrete(_data: *mut c_void, _ptr: *mut c_void, _a: u32, _d: i32) {}

static POINTER_LISTENER: WlPointerListener = WlPointerListener {
    enter: on_ptr_enter,
    leave: on_ptr_leave,
    motion: on_ptr_motion,
    button: on_ptr_button,
    axis: on_ptr_axis,
    frame: on_ptr_frame,
    axis_source: on_ptr_axis_source,
    axis_stop: on_ptr_axis_stop,
    axis_discrete: on_ptr_axis_discrete,
};

unsafe extern "C" fn on_kbd_keymap(
    _data: *mut c_void,
    _kbd: *mut c_void,
    _format: u32,
    fd: c_int,
    _size: u32,
) {
    if fd >= 0 {
        // SAFETY: Compositor menyerahkan kepemilikan `fd` keymap ke klien untuk ditutup.
        let _ = unsafe { close(fd) };
    }
}
unsafe extern "C" fn on_kbd_enter(
    _data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
    _keys: *mut c_void,
) {
}
unsafe extern "C" fn on_kbd_leave(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::FocusLost);
    }
}
unsafe extern "C" fn on_kbd_key(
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
        globals.input_events.push(WaylandInputEvent::Key {
            key,
            pressed: state != 0,
            time_ms,
        });
    }
}
unsafe extern "C" fn on_kbd_modifiers(
    _data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    _depressed: u32,
    _latched: u32,
    _locked: u32,
    _group: u32,
) {
}
unsafe extern "C" fn on_kbd_repeat_info(_data: *mut c_void, _kbd: *mut c_void, _rate: i32, _delay: i32) {}

static KEYBOARD_LISTENER: WlKeyboardListener = WlKeyboardListener {
    keymap: on_kbd_keymap,
    enter: on_kbd_enter,
    leave: on_kbd_leave,
    key: on_kbd_key,
    modifiers: on_kbd_modifiers,
    repeat_info: on_kbd_repeat_info,
};

unsafe extern "C" fn on_seat_capabilities(data: *mut c_void, seat: *mut c_void, caps: u32) {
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
            // SAFETY: `POINTER_LISTENER` statis dan cocok dengan versi <= 5.
            let _ = unsafe {
                (globals.proxy_add_listener)(
                    ptr,
                    core::ptr::from_ref(&POINTER_LISTENER).cast(),
                    data,
                )
            };
            globals.pointer = ptr;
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

unsafe extern "C" fn on_seat_name(_data: *mut c_void, _seat: *mut c_void, _name: *const c_char) {}

static SEAT_LISTENER: WlSeatListener = WlSeatListener {
    capabilities: on_seat_capabilities,
    name: on_seat_name,
};

unsafe extern "C" fn on_wm_base_ping(data: *mut c_void, wm_base: *mut c_void, serial: u32) {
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

static WM_BASE_LISTENER: XdgWmBaseListener = XdgWmBaseListener {
    ping: on_wm_base_ping,
};

unsafe extern "C" fn on_relative_motion(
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

static RELATIVE_POINTER_LISTENER: ZwpRelativePointerListener = ZwpRelativePointerListener {
    relative_motion: on_relative_motion,
};

unsafe extern "C" fn on_locked_pointer_locked(data: *mut c_void, _lp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_locked = true;
    }
}

unsafe extern "C" fn on_locked_pointer_unlocked(data: *mut c_void, _lp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_locked = false;
    }
}

static LOCKED_POINTER_LISTENER: ZwpLockedPointerListener = ZwpLockedPointerListener {
    locked: on_locked_pointer_locked,
    unlocked: on_locked_pointer_unlocked,
};

unsafe extern "C" fn on_registry_global(
    data: *mut c_void,
    registry: *mut c_void,
    name: u32,
    interface: *const c_char,
    version: u32,
) {
    if data.is_null() || registry.is_null() || interface.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` hidup selama `WaylandConnection`.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    // SAFETY: `interface` diberikan `libwayland-client` dan null-terminated.
    let iface_bytes = unsafe { CStr::from_ptr(interface) }.to_bytes();
    let bind_global = |iface: *const WlInterface, target_ver: u32| -> *mut c_void {
        let mut args = [
            WlArgument { u: name },
            WlArgument { s: interface },
            WlArgument { u: target_ver },
            WlArgument { o: core::ptr::null_mut() },
        ];
        // SAFETY: `wl_registry.bind` memiliki signature `"usun"` (opcode 0).
        unsafe {
            (globals.proxy_marshal_array_flags)(
                registry,
                WL_REGISTRY_BIND,
                iface,
                target_ver,
                0,
                args.as_mut_ptr(),
            )
        }
    };
    match iface_bytes {
        b"wl_compositor" if globals.compositor.is_null() => {
            globals.compositor = bind_global(globals.compositor_iface, version.min(4));
        }
        b"xdg_wm_base" if globals.wm_base.is_null() => {
            let wm = bind_global(globals.xdg_wm_base_iface, version.min(XDG_SHELL_VERSION));
            if !wm.is_null() {
                // SAFETY: `WM_BASE_LISTENER` hidup `'static` dengan pointer callback valid.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        wm,
                        core::ptr::from_ref(&WM_BASE_LISTENER).cast(),
                        data,
                    )
                };
                globals.wm_base = wm;
            }
        }
        b"wl_seat" if globals.seat.is_null() => {
            let seat = bind_global(globals.seat_iface, version.min(WL_SEAT_MAX_VERSION));
            if !seat.is_null() {
                // SAFETY: `SEAT_LISTENER` hidup `'static` dengan pointer callback valid.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        seat,
                        core::ptr::from_ref(&SEAT_LISTENER).cast(),
                        data,
                    )
                };
                globals.seat = seat;
            }
        }
        b"wl_output" if globals.output.is_null() => {
            let output = bind_global(globals.output_iface, version.min(4));
            if !output.is_null() {
                // SAFETY: `OUTPUT_LISTENER` hidup `'static` dengan pointer callback valid.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        output,
                        core::ptr::from_ref(&OUTPUT_LISTENER).cast(),
                        data,
                    )
                };
                globals.output = output;
            }
        }
        b"zwp_relative_pointer_manager_v1" if globals.relative_pointer_manager.is_null() => {
            globals.relative_pointer_manager = bind_global(globals.rel_ptr_mgr_iface, 1);
        }
        b"zwp_pointer_constraints_v1" if globals.pointer_constraints.is_null() => {
            globals.pointer_constraints = bind_global(globals.ptr_constraints_iface, 1);
        }
        _ => {}
    }
}

unsafe extern "C" fn on_registry_global_remove(
    _data: *mut c_void,
    _registry: *mut c_void,
    _name: u32,
) {
}

static REGISTRY_LISTENER: WlRegistryListener = WlRegistryListener {
    global: on_registry_global,
    global_remove: on_registry_global_remove,
};

struct WindowCallbackCtx {
    proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    proxy_get_version: WlProxyGetVersionFn,
    width: i32,
    height: i32,
    configured: bool,
    closed: bool,
}

unsafe extern "C" fn on_xdg_surface_configure(
    data: *mut c_void,
    xdg_surface: *mut c_void,
    serial: u32,
) {
    if data.is_null() || xdg_surface.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    let mut args = [WlArgument { u: serial }];
    // SAFETY: Mengambil versi proxy `xdg_surface` yang valid.
    let version = unsafe { (ctx.proxy_get_version)(xdg_surface) };
    // SAFETY: `xdg_surface.ack_configure` memiliki signature `"u"` (opcode 4).
    let _ = unsafe {
        (ctx.proxy_marshal_array_flags)(
            xdg_surface,
            XDG_SURFACE_ACK_CONFIGURE,
            core::ptr::null(),
            version,
            0,
            args.as_mut_ptr(),
        )
    };
    ctx.configured = true;
}

static XDG_SURFACE_LISTENER: XdgSurfaceListener = XdgSurfaceListener {
    configure: on_xdg_surface_configure,
};

unsafe extern "C" fn on_xdg_toplevel_configure(
    data: *mut c_void,
    _toplevel: *mut c_void,
    width: i32,
    height: i32,
    _states: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    if width > 0 && height > 0 {
        ctx.width = width;
        ctx.height = height;
    }
}

unsafe extern "C" fn on_xdg_toplevel_close(data: *mut c_void, _toplevel: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    ctx.closed = true;
}

unsafe extern "C" fn on_xdg_toplevel_configure_bounds(
    _data: *mut c_void,
    _toplevel: *mut c_void,
    _width: i32,
    _height: i32,
) {
}

unsafe extern "C" fn on_xdg_toplevel_wm_capabilities(
    _data: *mut c_void,
    _toplevel: *mut c_void,
    _caps: *mut c_void,
) {
}

static XDG_TOPLEVEL_LISTENER: XdgToplevelListener = XdgToplevelListener {
    configure: on_xdg_toplevel_configure,
    close: on_xdg_toplevel_close,
    configure_bounds: on_xdg_toplevel_configure_bounds,
    wm_capabilities: on_xdg_toplevel_wm_capabilities,
};

/// WaylandWindowHandle - Kepemilikan satu jendela `wl_surface` + `xdg_toplevel` aktif.
pub struct WaylandWindowHandle {
    /// Pointer `wl_display*` asli dari `libwayland-client.so.0`.
    pub display: *mut u8,
    /// Pointer `wl_surface*` asli dari `libwayland-client.so.0`.
    pub surface: *mut u8,
    /// Pointer `xdg_surface*` aktif.
    pub xdg_surface: *mut u8,
    /// Pointer `xdg_toplevel*` aktif.
    pub xdg_toplevel: *mut u8,
    callback_ctx: Box<WindowCallbackCtx>,
}

impl WaylandWindowHandle {
    /// width - Membaca lebar logis terbaru yang diterima dari `xdg_toplevel.configure`.
    pub fn width(&self) -> i32 {
        self.callback_ctx.width
    }

    /// height - Membaca tinggi logis terbaru yang diterima dari `xdg_toplevel.configure`.
    pub fn height(&self) -> i32 {
        self.callback_ctx.height
    }

    /// configured - Mengembalikan `true` setelah `xdg_surface.configure` pertama di-ack.
    pub fn configured(&self) -> bool {
        self.callback_ctx.configured
    }

    /// closed - Mengembalikan `true` setelah compositor mengirim `xdg_toplevel.close`.
    pub fn closed(&self) -> bool {
        self.callback_ctx.closed
    }
}

// SAFETY: Seluruh operasi Wayland dijalankan di bawah `Mutex` koneksi.
unsafe impl Send for WaylandWindowHandle {}

/// WaylandConnection - Koneksi aktif ke compositor Wayland melalui `libwayland-client.so.0`.
pub struct WaylandConnection {
    lib: &'static WaylandLibrary,
    display: *mut c_void,
    registry: *mut c_void,
    globals: Box<RegistryGlobals>,
}

// SAFETY: Koneksi diakses secara eksklusif melalui `&mut self` atau `std::sync::Mutex`.
unsafe impl Send for WaylandConnection {}

fn should_unlock_on_destroy(locked_surface: *mut c_void, destroyed_surface: *mut c_void) -> bool {
    !locked_surface.is_null() && locked_surface == destroyed_surface
}

fn needs_relock(
    locked_pointer: *mut c_void,
    locked_surface: *mut c_void,
    target_surface: *mut c_void,
) -> bool {
    !locked_pointer.is_null() && locked_surface != target_surface
}

impl WaylandConnection {
    /// connect - Menghubungkan ke `WAYLAND_DISPLAY` bawaan lingkungan proses.
    ///
    /// # Returns
    /// `Ok(WaylandConnection)` siap membuat `wl_surface`.
    ///
    /// # Errors
    /// Mengembalikan pesan error bila `libwayland-client.so.0`, compositor, `wl_compositor`,
    /// atau `xdg_wm_base` tidak tersedia.
    pub fn connect() -> Result<Self, String> {
        Self::connect_to(None)
    }

    /// connect_to - Menghubungkan ke nama socket Wayland spesifik (atau default bila `None`).
    ///
    /// # Parameters
    /// - `display_name`: Nama socket (mis. `Some("wayland-1")`) atau `None`.
    ///
    /// # Returns
    /// `Ok(WaylandConnection)` jika handshake dan bind global berhasil.
    ///
    /// # Errors
    /// Mengembalikan pesan error bila koneksi atau global wajib tidak ditemukan.
    pub fn connect_to(display_name: Option<&str>) -> Result<Self, String> {
        let lib = WaylandLibrary::get()?;
        let c_name = match display_name {
            Some(s) => Some(CString::new(s).map_err(|_| format!("invalid WAYLAND_DISPLAY: {s}"))?),
            None => None,
        };
        let name_ptr = c_name.as_ref().map_or(core::ptr::null(), |s| s.as_ptr());
        // SAFETY: `name_ptr` null atau string C valid.
        let display = unsafe { (lib.display_connect)(name_ptr) };
        if display.is_null() {
            return Err("wl_display_connect failed (is WAYLAND_DISPLAY running?)".to_string());
        }

        let mut globals = Box::new(RegistryGlobals {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_add_listener: lib.proxy_add_listener,
            proxy_get_version: lib.proxy_get_version,
            compositor_iface: lib.compositor_iface,
            seat_iface: lib.seat_iface,
            pointer_iface: lib.pointer_iface,
            keyboard_iface: lib.keyboard_iface,
            output_iface: lib.output_iface,
            xdg_wm_base_iface: lib.xdg.wm_base,
            rel_ptr_mgr_iface: lib.unstable_ptr.relative_pointer_manager,
            ptr_constraints_iface: lib.unstable_ptr.pointer_constraints,
            compositor: core::ptr::null_mut(),
            wm_base: core::ptr::null_mut(),
            seat: core::ptr::null_mut(),
            pointer: core::ptr::null_mut(),
            keyboard: core::ptr::null_mut(),
            output: core::ptr::null_mut(),
            relative_pointer_manager: core::ptr::null_mut(),
            pointer_constraints: core::ptr::null_mut(),
            relative_pointer: core::ptr::null_mut(),
            locked_pointer: core::ptr::null_mut(),
            locked_surface: core::ptr::null_mut(),
            pointer_locked: false,
            output_width: 1920,
            output_height: 1080,
            seat_capabilities: 0,
            input_events: Vec::new(),
            last_motion_time: 0,
        });

        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_display.get_registry` memiliki signature `"n"` (opcode 1).
        let version = unsafe { (lib.proxy_get_version)(display) };
        // SAFETY: `display` valid dari `wl_display_connect`.
        let registry = unsafe {
            (lib.proxy_marshal_array_flags)(
                display,
                WL_DISPLAY_GET_REGISTRY,
                lib.registry_iface,
                version,
                0,
                args.as_mut_ptr(),
            )
        };
        if registry.is_null() {
            // SAFETY: Menutup display yang baru terhubung pada jalur gagal.
            unsafe { (lib.display_disconnect)(display) };
            return Err("failed to obtain wl_registry".to_string());
        }

        let globals_ptr = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        // SAFETY: `REGISTRY_LISTENER` statis dan `globals` tetap di heap hingga `Drop`.
        let _ = unsafe {
            (lib.proxy_add_listener)(
                registry,
                core::ptr::from_ref(&REGISTRY_LISTENER).cast(),
                globals_ptr,
            )
        };

        // Roundtrip pertama mengikat global; kedua mengumpulkan event `wl_output.mode`.
        // SAFETY: `display` valid.
        let rc1 = unsafe { (lib.display_roundtrip)(display) };
        // SAFETY: `display` valid.
        let rc2 = unsafe { (lib.display_roundtrip)(display) };
        if rc1 < 0 || rc2 < 0 {
            // SAFETY: Bersihkan registry & display pada jalur error.
            unsafe {
                (lib.proxy_destroy)(registry);
                (lib.display_disconnect)(display);
            }
            return Err("wl_display_roundtrip failed during Wayland setup".to_string());
        }
        if globals.compositor.is_null() || globals.wm_base.is_null() {
            // SAFETY: Bersihkan proxy sebelum return error.
            unsafe {
                if !globals.output.is_null() {
                    (lib.proxy_destroy)(globals.output);
                }
                if !globals.seat.is_null() {
                    (lib.proxy_destroy)(globals.seat);
                }
                if !globals.wm_base.is_null() {
                    (lib.proxy_destroy)(globals.wm_base);
                }
                if !globals.compositor.is_null() {
                    (lib.proxy_destroy)(globals.compositor);
                }
                (lib.proxy_destroy)(registry);
                (lib.display_disconnect)(display);
            }
            return Err("compositor lacks wl_compositor or xdg_wm_base".to_string());
        }

        Ok(Self {
            lib,
            display,
            registry,
            globals,
        })
    }

    /// display_ptr - Mengembalikan pointer `wl_display*` asli untuk ICD Vulkan.
    pub fn display_ptr(&self) -> *mut u8 {
        self.display.cast::<u8>()
    }

    /// output_dimensions - Mengembalikan resolusi `wl_output` aktif (fallback `1920x1080`).
    pub fn output_dimensions(&self) -> (i32, i32) {
        (self.globals.output_width, self.globals.output_height)
    }

    /// create_window - Membuat `wl_surface` + `xdg_surface` + `xdg_toplevel` dan menunggu configure awal.
    ///
    /// # Parameters
    /// - `title`: Judul jendela UTF-8.
    /// - `width`, `height`: Ukuran logis awal (minimal `1x1`).
    ///
    /// # Returns
    /// `Ok(Box<WaylandWindowHandle>)` ter-configure dan siap diserahkan ke `vkCreateWaylandSurfaceKHR`.
    ///
    /// # Errors
    /// Mengembalikan pesan error jika pembuatan proxy atau `roundtrip` gagal.
    pub fn create_window(
        &mut self,
        title: &str,
        width: i32,
        height: i32,
    ) -> Result<Box<WaylandWindowHandle>, String> {
        let w = width.max(1);
        let h = height.max(1);
        let mut comp_args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `self.globals.compositor` terjamin non-null setelah `connect_to`.
        let comp_ver = unsafe { (self.lib.proxy_get_version)(self.globals.compositor) };
        // SAFETY: `wl_compositor.create_surface` signature `"n"` (opcode 0).
        let wl_surface = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.compositor,
                WL_COMPOSITOR_CREATE_SURFACE,
                self.lib.surface_iface,
                comp_ver,
                0,
                comp_args.as_mut_ptr(),
            )
        };
        if wl_surface.is_null() {
            return Err("wl_compositor.create_surface failed".to_string());
        }

        let mut wm_args = [
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { o: wl_surface },
        ];
        // SAFETY: `self.globals.wm_base` valid dan non-null.
        let wm_ver = unsafe { (self.lib.proxy_get_version)(self.globals.wm_base) };
        // SAFETY: `xdg_wm_base.get_xdg_surface` signature `"no"` (opcode 2).
        let xdg_surface = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.wm_base,
                XDG_WM_BASE_GET_XDG_SURFACE,
                self.lib.xdg.surface,
                wm_ver,
                0,
                wm_args.as_mut_ptr(),
            )
        };
        if xdg_surface.is_null() {
            // SAFETY: Bersihkan `wl_surface` yang baru dibuat.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    wl_surface,
                    WL_SURFACE_DESTROY,
                    core::ptr::null(),
                    comp_ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            return Err("xdg_wm_base.get_xdg_surface failed".to_string());
        }

        let mut callback_ctx = Box::new(WindowCallbackCtx {
            proxy_marshal_array_flags: self.lib.proxy_marshal_array_flags,
            proxy_get_version: self.lib.proxy_get_version,
            width: w,
            height: h,
            configured: false,
            closed: false,
        });
        let ctx_ptr = core::ptr::from_mut(callback_ctx.as_mut()).cast::<c_void>();
        // SAFETY: `XDG_SURFACE_LISTENER` statis dan `callback_ctx` tetap di heap hingga `destroy_window`.
        let _ = unsafe {
            (self.lib.proxy_add_listener)(
                xdg_surface,
                core::ptr::from_ref(&XDG_SURFACE_LISTENER).cast(),
                ctx_ptr,
            )
        };

        let mut surf_args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `xdg_surface` valid.
        let xdg_surf_ver = unsafe { (self.lib.proxy_get_version)(xdg_surface) };
        // SAFETY: `xdg_surface.get_toplevel` signature `"n"` (opcode 1).
        let xdg_toplevel = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_surface,
                XDG_SURFACE_GET_TOPLEVEL,
                self.lib.xdg.toplevel,
                xdg_surf_ver,
                0,
                surf_args.as_mut_ptr(),
            )
        };
        if xdg_toplevel.is_null() {
            // SAFETY: Bersihkan `xdg_surface` dan `wl_surface` yang baru dibuat.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    xdg_surface,
                    XDG_SURFACE_DESTROY,
                    core::ptr::null(),
                    xdg_surf_ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                let _ = (self.lib.proxy_marshal_array_flags)(
                    wl_surface,
                    WL_SURFACE_DESTROY,
                    core::ptr::null(),
                    comp_ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            return Err("xdg_surface.get_toplevel failed".to_string());
        }

        // SAFETY: `XDG_TOPLEVEL_LISTENER` statis dan `callback_ctx` tetap di heap hingga `destroy_window`.
        let _ = unsafe {
            (self.lib.proxy_add_listener)(
                xdg_toplevel,
                core::ptr::from_ref(&XDG_TOPLEVEL_LISTENER).cast(),
                ctx_ptr,
            )
        };

        let c_title = CString::new(title).unwrap_or_else(|_| CString::from(c"win64"));
        let mut title_args = [WlArgument {
            s: c_title.as_ptr(),
        }];
        // SAFETY: `xdg_toplevel` valid.
        let tl_ver = unsafe { (self.lib.proxy_get_version)(xdg_toplevel) };
        // SAFETY: `xdg_toplevel.set_title` signature `"s"` (opcode 2).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_toplevel,
                XDG_TOPLEVEL_SET_TITLE,
                core::ptr::null(),
                tl_ver,
                0,
                title_args.as_mut_ptr(),
            )
        };
        let mut app_id_args = [WlArgument {
            s: c"win64-wayland-runner".as_ptr(),
        }];
        // SAFETY: `xdg_toplevel.set_app_id` signature `"s"` (opcode 3).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_toplevel,
                XDG_TOPLEVEL_SET_APP_ID,
                core::ptr::null(),
                tl_ver,
                0,
                app_id_args.as_mut_ptr(),
            )
        };
        let mut geom_args = [
            WlArgument { i: 0 },
            WlArgument { i: 0 },
            WlArgument { i: w },
            WlArgument { i: h },
        ];
        // SAFETY: `xdg_surface.set_window_geometry` signature `"iiii"` (opcode 3).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_surface,
                XDG_SURFACE_SET_WINDOW_GEOMETRY,
                core::ptr::null(),
                xdg_surf_ver,
                0,
                geom_args.as_mut_ptr(),
            )
        };
        // SAFETY: Commit awal memicu event `xdg_surface.configure` dari compositor.
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                comp_ver,
                0,
                core::ptr::null_mut(),
            )
        };

        for _ in 0..4 {
            self.roundtrip()?;
            if callback_ctx.configured {
                break;
            }
        }

        Ok(Box::new(WaylandWindowHandle {
            display: self.display.cast::<u8>(),
            surface: wl_surface.cast::<u8>(),
            xdg_surface: xdg_surface.cast::<u8>(),
            xdg_toplevel: xdg_toplevel.cast::<u8>(),
            callback_ctx,
        }))
    }

    /// resize_window - Memperbarui geometry `xdg_surface` dan melakukan commit.
    pub fn resize_window(&self, window: &mut WaylandWindowHandle, width: i32, height: i32) {
        let w = width.max(1);
        let h = height.max(1);
        window.callback_ctx.width = w;
        window.callback_ctx.height = h;
        let mut geom_args = [
            WlArgument { i: 0 },
            WlArgument { i: 0 },
            WlArgument { i: w },
            WlArgument { i: h },
        ];
        let xdg_surface = window.xdg_surface.cast::<c_void>();
        let wl_surface = window.surface.cast::<c_void>();
        // SAFETY: Proxy `xdg_surface` dan `wl_surface` dimiliki oleh `window` yang masih hidup.
        unsafe {
            let xdg_ver = (self.lib.proxy_get_version)(xdg_surface);
            let _ = (self.lib.proxy_marshal_array_flags)(
                xdg_surface,
                XDG_SURFACE_SET_WINDOW_GEOMETRY,
                core::ptr::null(),
                xdg_ver,
                0,
                geom_args.as_mut_ptr(),
            );
            let surf_ver = (self.lib.proxy_get_version)(wl_surface);
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                surf_ver,
                0,
                core::ptr::null_mut(),
            );
            let _ = (self.lib.display_flush)(self.display);
        }
    }

    /// lock_pointer - Mengunci pointer pada `window` melalui unstable pointer v1 bila didukung compositor.
    pub fn lock_pointer(&mut self, window: &WaylandWindowHandle) -> bool {
        if self.globals.pointer.is_null()
            || self.globals.pointer_constraints.is_null()
            || self.globals.relative_pointer_manager.is_null()
            || window.surface.is_null()
        {
            return false;
        }
        let target_surface = window.surface.cast::<c_void>();
        if !self.globals.locked_pointer.is_null() {
            if !needs_relock(
                self.globals.locked_pointer,
                self.globals.locked_surface,
                target_surface,
            ) {
                return true;
            }
            self.unlock_pointer();
        }
        let created_rel_ptr = self.globals.relative_pointer.is_null();
        let globals_ptr = core::ptr::from_mut(self.globals.as_mut()).cast::<c_void>();
        // SAFETY: `relative_pointer_manager`, `pointer_constraints`, `pointer`, dan `wl_surface` valid.
        unsafe {
            if created_rel_ptr {
                let mut rel_args = [
                    WlArgument {
                        o: core::ptr::null_mut(),
                    },
                    WlArgument {
                        o: self.globals.pointer,
                    },
                ];
                let rel_ptr = (self.lib.proxy_marshal_array_flags)(
                    self.globals.relative_pointer_manager,
                    ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER,
                    self.lib.unstable_ptr.relative_pointer,
                    1,
                    0,
                    rel_args.as_mut_ptr(),
                );
                if !rel_ptr.is_null() {
                    let _ = (self.lib.proxy_add_listener)(
                        rel_ptr,
                        core::ptr::from_ref(&RELATIVE_POINTER_LISTENER).cast(),
                        globals_ptr,
                    );
                    self.globals.relative_pointer = rel_ptr;
                }
            }
            let mut lock_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument {
                    o: target_surface,
                },
                WlArgument {
                    o: self.globals.pointer,
                },
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument {
                    u: ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT,
                },
            ];
            let locked = (self.lib.proxy_marshal_array_flags)(
                self.globals.pointer_constraints,
                ZWP_PTR_CONSTRAINTS_LOCK_POINTER,
                self.lib.unstable_ptr.locked_pointer,
                1,
                0,
                lock_args.as_mut_ptr(),
            );
            if locked.is_null() {
                if created_rel_ptr && !self.globals.relative_pointer.is_null() {
                    let p = self.globals.relative_pointer;
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        p,
                        ZWP_REL_PTR_DESTROY,
                        core::ptr::null(),
                        1,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                    self.globals.relative_pointer = core::ptr::null_mut();
                }
                return false;
            }
            let _ = (self.lib.proxy_add_listener)(
                locked,
                core::ptr::from_ref(&LOCKED_POINTER_LISTENER).cast(),
                globals_ptr,
            );
            self.globals.locked_pointer = locked;
            self.globals.locked_surface = target_surface;
            self.globals.pointer_locked = true;
            let _ = (self.lib.display_flush)(self.display);
        }
        true
    }

    /// unlock_pointer - Menghancurkan proxy `zwp_locked_pointer_v1` dan `zwp_relative_pointer_v1`.
    pub fn unlock_pointer(&mut self) {
        // SAFETY: Menghancurkan proxy child sebelum `pointer`/`wl_surface` dilepas.
        unsafe {
            if !self.globals.locked_pointer.is_null() {
                let p = self.globals.locked_pointer;
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    ZWP_LOCKED_PTR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.locked_pointer = core::ptr::null_mut();
            }
            if !self.globals.relative_pointer.is_null() {
                let p = self.globals.relative_pointer;
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    ZWP_REL_PTR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.relative_pointer = core::ptr::null_mut();
            }
            if !self.display.is_null() {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
        self.globals.locked_surface = core::ptr::null_mut();
        self.globals.pointer_locked = false;
    }

    /// destroy_window - Menghancurkan `xdg_toplevel`, `xdg_surface`, dan `wl_surface` berurutan.
    pub fn destroy_window(&mut self, window: Box<WaylandWindowHandle>) {
        if should_unlock_on_destroy(
            self.globals.locked_surface,
            window.surface.cast::<c_void>(),
        ) {
            self.unlock_pointer();
        }
        // SAFETY: Menghancurkan child terlebih dahulu (`toplevel` -> `xdg_surface` -> `wl_surface`)
        // sebelum `window.callback_ctx` dilepas saat akhir fungsi.
        unsafe {
            if !window.xdg_toplevel.is_null() {
                let p = window.xdg_toplevel.cast::<c_void>();
                let ver = (self.lib.proxy_get_version)(p);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    XDG_TOPLEVEL_DESTROY,
                    core::ptr::null(),
                    ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !window.xdg_surface.is_null() {
                let p = window.xdg_surface.cast::<c_void>();
                let ver = (self.lib.proxy_get_version)(p);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    XDG_SURFACE_DESTROY,
                    core::ptr::null(),
                    ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !window.surface.is_null() {
                let p = window.surface.cast::<c_void>();
                let ver = (self.lib.proxy_get_version)(p);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    WL_SURFACE_DESTROY,
                    core::ptr::null(),
                    ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            let _ = (self.lib.display_flush)(self.display);
        }
        drop(window);
    }

    /// roundtrip - Menjalankan `wl_display_roundtrip` sinkron.
    pub fn roundtrip(&self) -> Result<(), String> {
        // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
        let rc = unsafe { (self.lib.display_roundtrip)(self.display) };
        if rc < 0 {
            Err("wl_display_roundtrip failed".to_string())
        } else {
            Ok(())
        }
    }

    /// dispatch_pending - Memproses antrean event Wayland yang sudah masuk tanpa memblokir.
    pub fn dispatch_pending(&self) -> Result<(), String> {
        // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
        let rc = unsafe { (self.lib.display_dispatch_pending)(self.display) };
        // SAFETY: Flush permintaan tertunda (mis. `pong`/`ack_configure`).
        let _ = unsafe { (self.lib.display_flush)(self.display) };
        if rc < 0 {
            Err("wl_display_dispatch_pending failed".to_string())
        } else {
            Ok(())
        }
    }

    /// pump_events - Melakukan `poll` pada `wl_display_get_fd` hingga `timeout_ms` lalu menguras event input.
    pub fn pump_events(&mut self, timeout_ms: i32) -> Vec<WaylandInputEvent> {
        // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
        unsafe {
            let _ = (self.lib.display_flush)(self.display);
            let _ = (self.lib.display_dispatch_pending)(self.display);
            let fd = (self.lib.display_get_fd)(self.display);
            if fd >= 0 {
                let mut pfd = linux_host::syscall::PollFdLayout {
                    fd,
                    events: 1, // POLLIN
                    revents: 0,
                };
                let ready = poll(&mut pfd, 1, timeout_ms.max(0));
                if ready > 0 && (pfd.revents & (0x0008 | 0x0010)) != 0 {
                    // Compositor menutup socket (POLLERR | POLLHUP); hentikan dispatch.
                    return core::mem::take(&mut self.globals.input_events);
                }
                if ready > 0 && (pfd.revents & 1) != 0 {
                    let _ = (self.lib.display_dispatch)(self.display);
                }
            }
        }
        core::mem::take(&mut self.globals.input_events)
    }
}

impl Drop for WaylandConnection {
    fn drop(&mut self) {
        self.unlock_pointer();
        // SAFETY: Menutup seluruh proxy global lalu memutus `wl_display` tepat sekali saat `Drop`.
        unsafe {
            if !self.globals.pointer_constraints.is_null() {
                (self.lib.proxy_destroy)(self.globals.pointer_constraints);
            }
            if !self.globals.relative_pointer_manager.is_null() {
                (self.lib.proxy_destroy)(self.globals.relative_pointer_manager);
            }
            if !self.globals.pointer.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.pointer);
                if ver >= 3 {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        self.globals.pointer,
                        WL_POINTER_RELEASE,
                        core::ptr::null(),
                        ver,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                } else {
                    (self.lib.proxy_destroy)(self.globals.pointer);
                }
            }
            if !self.globals.keyboard.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.keyboard);
                if ver >= 3 {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        self.globals.keyboard,
                        WL_KEYBOARD_RELEASE,
                        core::ptr::null(),
                        ver,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                } else {
                    (self.lib.proxy_destroy)(self.globals.keyboard);
                }
            }
            if !self.globals.output.is_null() {
                (self.lib.proxy_destroy)(self.globals.output);
            }
            if !self.globals.seat.is_null() {
                (self.lib.proxy_destroy)(self.globals.seat);
            }
            if !self.globals.wm_base.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.wm_base);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.wm_base,
                    XDG_WM_BASE_DESTROY,
                    core::ptr::null(),
                    ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !self.globals.compositor.is_null() {
                (self.lib.proxy_destroy)(self.globals.compositor);
            }
            if !self.registry.is_null() {
                (self.lib.proxy_destroy)(self.registry);
            }
            if !self.display.is_null() {
                (self.lib.display_disconnect)(self.display);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_client_opens_configures_and_destroys_real_window() {
        let missing = WaylandConnection::connect_to(Some("nonexistent-test-socket-999"));
        assert!(missing.is_err());

        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let mut conn = match WaylandConnection::connect() {
            Ok(c) => c,
            Err(err) => panic!("expected live Wayland display: {err}"),
        };
        assert!(!conn.display_ptr().is_null());
        let win = match conn.create_window("win64-test", 320, 240) {
            Ok(w) => w,
            Err(err) => panic!("create_window failed: {err}"),
        };
        assert!(!win.display.is_null());
        assert!(!win.surface.is_null());
        assert!(win.configured());
        assert!(!win.closed());
        assert!(win.width() > 0 && win.height() > 0);
        assert!(conn.roundtrip().is_ok());
        conn.destroy_window(win);
    }

    #[test]
    fn wayland_library_stays_resident_across_failed_connects() {
        let first = WaylandLibrary::get();
        assert!(first.is_ok());
        let missing = WaylandConnection::connect_to(Some("nonexistent-test-socket-999"));
        assert!(missing.is_err());
        let second = WaylandLibrary::get();
        assert!(second.is_ok());
        if let (Ok(a), Ok(b)) = (first, second) {
            assert_eq!(core::ptr::from_ref(a), core::ptr::from_ref(b));
        }
    }

    #[test]
    fn wayland_pointer_lock_guards_target_surface_and_destroy_matching() {
        let surf_a = core::ptr::without_provenance_mut::<c_void>(0x1000);
        let surf_b = core::ptr::without_provenance_mut::<c_void>(0x2000);
        let lp_fake = core::ptr::without_provenance_mut::<c_void>(0x3000);

        assert!(!should_unlock_on_destroy(core::ptr::null_mut(), surf_a));
        assert!(!should_unlock_on_destroy(surf_a, surf_b));
        assert!(should_unlock_on_destroy(surf_a, surf_a));

        assert!(!needs_relock(lp_fake, surf_a, surf_a));
        assert!(needs_relock(lp_fake, surf_a, surf_b));
        assert!(!needs_relock(core::ptr::null_mut(), core::ptr::null_mut(), surf_a));

        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Ok(mut conn) = WaylandConnection::connect()
            && let (Ok(win_a), Ok(win_b)) = (
                conn.create_window("lock-a", 64, 64),
                conn.create_window("lock-b", 64, 64),
            )
        {
            let locked_a = conn.lock_pointer(&win_a);
            let surf_a_ptr = win_a.surface.cast::<c_void>();
            conn.destroy_window(win_b);
            if locked_a {
                assert_eq!(conn.globals.locked_surface, surf_a_ptr);
                assert!(!conn.globals.locked_pointer.is_null());
            }
            conn.destroy_window(win_a);
            assert!(conn.globals.locked_surface.is_null());
            assert!(conn.globals.locked_pointer.is_null());
        }
    }
}
