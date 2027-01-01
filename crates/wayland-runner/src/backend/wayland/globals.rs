// Copyright (c) budicuy by dolphin developer 2026
//! `RegistryGlobals`, listener output, dan manajemen global registry Wayland.

use super::*;
use core::ffi::{CStr, c_char, c_void};

use crate::backend::input::xkb::XkbKeymapState;
use crate::backend::wayland::protocol::{
    WL_DATA_DEVICE_MGR_GET_DATA_DEVICE,
    WL_DATA_DEVICE_MGR_MAX_VERSION, WL_REGISTRY_BIND, WL_SEAT_MAX_VERSION, WlArgument, WlInterface, WlOutputListener, WlRegistryListener,
    XDG_SHELL_VERSION,
};


pub(super) struct RegistryGlobals {
    pub(super) proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    pub(super) proxy_add_listener: WlProxyAddListenerFn,
    pub(super) proxy_get_version: WlProxyGetVersionFn,
    pub(super) compositor_iface: *const WlInterface,
    pub(super) subcompositor_iface: *const WlInterface,
    pub(super) seat_iface: *const WlInterface,
    pub(super) pointer_iface: *const WlInterface,
    pub(super) keyboard_iface: *const WlInterface,
    pub(super) output_iface: *const WlInterface,
    pub(super) shm_iface: *const WlInterface,
    pub(super) shm_pool_iface: *const WlInterface,
    pub(super) buffer_iface: *const WlInterface,
    pub(super) data_device_mgr_iface: *const WlInterface,
    pub(super) data_device_iface: *const WlInterface,
    pub(super) xdg_wm_base_iface: *const WlInterface,
    pub(super) rel_ptr_mgr_iface: *const WlInterface,
    pub(super) ptr_constraints_iface: *const WlInterface,
    pub(super) viewporter_iface: *const WlInterface,
    pub(super) fractional_scale_mgr_iface: *const WlInterface,
    pub(super) cursor_shape_mgr_iface: *const WlInterface,
    pub(super) cursor_shape_dev_iface: *const WlInterface,
    pub(super) toplevel_icon_mgr_iface: *const WlInterface,
    pub(super) compositor: *mut c_void,
    pub(super) subcompositor: *mut c_void,
    pub(super) shm: *mut c_void,
    pub(super) wm_base: *mut c_void,
    pub(super) seat: *mut c_void,
    pub(super) pointer: *mut c_void,
    pub(super) keyboard: *mut c_void,
    pub(super) output: *mut c_void,
    pub(super) cursor_surface: *mut c_void,
    pub(super) cursor_viewport: *mut c_void,
    pub(super) cursor_cache: CursorLruTable<CursorShmEntry>,
    pub(super) active_custom_cursor: Option<ActiveCustomCursorState>,
    pub(super) active_cursor_shape: u32,
    pub(super) last_attached_was_custom: bool,
    pub(super) data_device_manager: *mut c_void,
    pub(super) data_device: *mut c_void,
    pub(super) pending_offers: Vec<PendingDataOffer>,
    pub(super) selection_offer: *mut c_void,
    pub(super) selection_mime: Option<&'static CStr>,
    pub(super) selection_dirty: bool,
    pub(super) relative_pointer_manager: *mut c_void,
    pub(super) pointer_constraints: *mut c_void,
    pub(super) viewporter: *mut c_void,
    pub(super) fractional_scale_manager: *mut c_void,
    pub(super) cursor_shape_manager: *mut c_void,
    pub(super) cursor_shape_device: *mut c_void,
    pub(super) toplevel_icon_manager: *mut c_void,
    pub(super) relative_pointer: *mut c_void,
    pub(super) locked_pointer: *mut c_void,
    pub(super) locked_surface: *mut c_void,
    pub(super) confined_pointer: *mut c_void,
    pub(super) confined_surface: *mut c_void,
    pub(super) pointer_version: u32,
    pub(super) pending_frame: PendingPointerFrame,
    pub(super) pointer_locked: bool,
    pub(super) pointer_confined: bool,
    pub(super) pointer_inside: bool,
    pub(super) pointer_surface: *mut c_void,
    pub(super) keyboard_surface: *mut c_void,
    pub(super) pointer_enter_serial: u32,
    pub(super) cursor_hidden: bool,
    pub(super) output_width: i32,
    pub(super) output_height: i32,
    pub(super) output_scale: i32,
    pub(super) seat_capabilities: u32,
    pub(super) xkb: XkbKeymapState,
    pub(super) input_events: Vec<WaylandInputEvent>,
    pub(super) last_motion_time: u32,
    pub(super) disconnected: bool,
}

pub(super) unsafe extern "C" fn on_output_geometry(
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

pub(super) unsafe extern "C" fn on_output_mode(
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

pub(super) unsafe extern "C" fn on_output_done(_data: *mut c_void, _output: *mut c_void) {}
pub(super) unsafe extern "C" fn on_output_scale(data: *mut c_void, _output: *mut c_void, factor: i32) {
    if !data.is_null() && factor > 0 {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` yang tetap hidup selama `WaylandConnection`.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.output_scale = factor;
    }
}
pub(super) unsafe extern "C" fn on_output_name(
    _data: *mut c_void,
    _output: *mut c_void,
    _name: *const c_char,
) {
}
pub(super) unsafe extern "C" fn on_output_description(
    _data: *mut c_void,
    _output: *mut c_void,
    _desc: *const c_char,
) {
}

pub(super) static OUTPUT_LISTENER: WlOutputListener = WlOutputListener {
    geometry: on_output_geometry,
    mode: on_output_mode,
    done: on_output_done,
    scale: on_output_scale,
    name: on_output_name,
    description: on_output_description,
};


pub(super) fn ensure_data_device(globals: &mut RegistryGlobals, data_ptr: *mut c_void) {
    if !globals.data_device.is_null()
        || globals.data_device_manager.is_null()
        || globals.seat.is_null()
        || globals.data_device_iface.is_null()
    {
        return;
    }
    let mut args = [
        WlArgument {
            o: core::ptr::null_mut(),
        },
        WlArgument { o: globals.seat },
    ];
    // SAFETY: `wl_data_device_manager.get_data_device` signature `"no"` (opcode 1).
    let dev = unsafe {
        let ver = (globals.proxy_get_version)(globals.data_device_manager)
            .min(WL_DATA_DEVICE_MGR_MAX_VERSION);
        (globals.proxy_marshal_array_flags)(
            globals.data_device_manager,
            WL_DATA_DEVICE_MGR_GET_DATA_DEVICE,
            globals.data_device_iface,
            ver,
            0,
            args.as_mut_ptr(),
        )
    };
    if !dev.is_null() {
        // SAFETY: `DATA_DEVICE_LISTENER` hidup `'static` dengan ABI v1.
        let _ = unsafe {
            (globals.proxy_add_listener)(
                dev,
                core::ptr::from_ref(&DATA_DEVICE_LISTENER).cast(),
                data_ptr,
            )
        };
        globals.data_device = dev;
    }
}

pub(super) unsafe extern "C" fn on_registry_global(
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
        b"wl_subcompositor"
            if globals.subcompositor.is_null() && !globals.subcompositor_iface.is_null() =>
        {
            globals.subcompositor = bind_global(globals.subcompositor_iface, 1);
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
                ensure_data_device(globals, data);
            }
        }
        b"wl_data_device_manager"
            if globals.data_device_manager.is_null() && !globals.data_device_mgr_iface.is_null() =>
        {
            let mgr = bind_global(
                globals.data_device_mgr_iface,
                version.min(WL_DATA_DEVICE_MGR_MAX_VERSION),
            );
            if !mgr.is_null() {
                globals.data_device_manager = mgr;
                ensure_data_device(globals, data);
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
        b"wl_shm" if globals.shm.is_null() && !globals.shm_iface.is_null() => {
            globals.shm = bind_global(globals.shm_iface, version.min(2));
        }
        b"zwp_relative_pointer_manager_v1" if globals.relative_pointer_manager.is_null() => {
            globals.relative_pointer_manager = bind_global(globals.rel_ptr_mgr_iface, 1);
        }
        b"zwp_pointer_constraints_v1" if globals.pointer_constraints.is_null() => {
            globals.pointer_constraints = bind_global(globals.ptr_constraints_iface, 1);
        }
        b"wp_viewporter" if globals.viewporter.is_null() => {
            globals.viewporter = bind_global(globals.viewporter_iface, 1);
        }
        b"wp_fractional_scale_manager_v1" if globals.fractional_scale_manager.is_null() => {
            globals.fractional_scale_manager =
                bind_global(globals.fractional_scale_mgr_iface, 1);
        }
        b"wp_cursor_shape_manager_v1" if globals.cursor_shape_manager.is_null() => {
            let mgr = bind_global(globals.cursor_shape_mgr_iface, 1);
            if !mgr.is_null() {
                globals.cursor_shape_manager = mgr;
                ensure_cursor_shape_device(globals);
            }
        }
        b"xdg_toplevel_icon_manager_v1" if globals.toplevel_icon_manager.is_null() => {
            let mgr = bind_global(globals.toplevel_icon_mgr_iface, 1);
            if !mgr.is_null() {
                // SAFETY: `XDG_TOPLEVEL_ICON_MGR_LISTENER` statis dan handler no-op aman.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        mgr,
                        core::ptr::from_ref(&XDG_TOPLEVEL_ICON_MGR_LISTENER).cast(),
                        core::ptr::null_mut(),
                    )
                };
                globals.toplevel_icon_manager = mgr;
            }
        }
        _ => {}
    }
}

pub(super) unsafe extern "C" fn on_registry_global_remove(
    _data: *mut c_void,
    _registry: *mut c_void,
    _name: u32,
) {
}

pub(super) static REGISTRY_LISTENER: WlRegistryListener = WlRegistryListener {
    global: on_registry_global,
    global_remove: on_registry_global_remove,
};

