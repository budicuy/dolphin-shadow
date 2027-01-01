// Copyright (c) budicuy by dolphin developer 2026
//! Skala fraksional Wayland, event input, dan loader dinamis `libwayland-client`.

use core::ffi::{c_char, c_int, c_void};
use std::sync::OnceLock;

use crate::backend::process::ffi::DynamicLibrary;
use crate::backend::input::xkb::{ModifierFlags, XkbKeyText};
use crate::backend::wayland::protocol::{
    CursorShapeInterfaces, ScalingInterfaces, ToplevelIconInterfaces, UnstablePointerInterfaces, WlArgument, WlArray, WlInterface, XDG_TOPLEVEL_STATE_FULLSCREEN, XdgShellInterfaces,
};

/// FractionalScale120 - Faktor skala permukaan Wayland sebagai pembilang atas penyebut tetap 120.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FractionalScale120(pub(super) u32);

const _: () = assert!(core::mem::size_of::<FractionalScale120>() == 4);

impl FractionalScale120 {
    /// Skala 1:1 (100% = 120/120).
    pub const UNITY: Self = Self(120);

    /// from_raw_or_unity - Membungkus nilai `preferred_scale` dari compositor (nilai `0` fallback ke `UNITY`).
    pub const fn from_raw_or_unity(raw: u32) -> Self {
        if raw == 0 {
            Self::UNITY
        } else {
            Self(raw)
        }
    }

    /// from_integer_scale - Mengonversi `wl_output.scale` integer menjadi `FractionalScale120`.
    pub fn from_integer_scale(factor: i32) -> Self {
        if factor <= 0 {
            return Self::UNITY;
        }
        match u32::try_from(factor)
            .ok()
            .and_then(|v| v.checked_mul(120))
        {
            Some(raw) => Self(raw),
            None => Self::UNITY,
        }
    }

    /// raw - Mengembalikan pembilang skala mentah (penyebut selalu 120).
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// physical_to_logical_dim - Mengonversi dimensi piksel fisik ke ukuran logis Wayland (pembulatan setengah ke atas, minimal `1`).
///
/// # Parameters
/// - `phys`: Dimensi piksel fisik buffer guest.
/// - `scale`: Faktor skala permukaan (`scale.raw() / 120`).
///
/// # Returns
/// Dimensi logis dalam koordinat lokal permukaan (selalu `>= 1`).
pub fn physical_to_logical_dim(phys: i32, scale: FractionalScale120) -> i32 {
    if phys <= 0 {
        return 1;
    }
    let s = i64::from(scale.raw());
    let rounded = i64::from(phys)
        .checked_mul(120)
        .and_then(|v| v.checked_add(s / 2))
        .map_or_else(|| i64::from(phys), |v| v / s);
    i32::try_from(rounded.max(1)).unwrap_or(i32::MAX)
}

/// logical_coord_to_physical - Mengonversi koordinat pointer logis Wayland ke piksel fisik guest.
///
/// # Parameters
/// - `coord`: Koordinat lokal permukaan dari `wl_pointer` (satuan logis).
/// - `scale`: Faktor skala permukaan (`scale.raw() / 120`).
///
/// # Returns
/// Koordinat piksel fisik terdekat yang aman di dalam rentang `i32`.
pub fn logical_coord_to_physical(coord: f64, scale: FractionalScale120) -> i32 {
    if !coord.is_finite() {
        return 0;
    }
    let scaled = (coord * f64::from(scale.raw()) / 120.0).round();
    if scaled >= f64::from(i32::MAX) {
        i32::MAX
    } else if scaled <= f64::from(i32::MIN) {
        i32::MIN
    } else {
        scaled as i32
    }
}

/// effective_scale_120 - Mengembalikan skala efektif permukaan (`UNITY` bila `wp_viewport` tidak tersedia).
pub(super) fn effective_scale_120(scale: FractionalScale120, viewport: *mut c_void) -> FractionalScale120 {
    if viewport.is_null() {
        FractionalScale120::UNITY
    } else {
        scale
    }
}

/// parse_toplevel_fullscreen_state - Membaca apakah `XDG_TOPLEVEL_STATE_FULLSCREEN` ada di `wl_array`.
pub(super) fn parse_toplevel_fullscreen_state(states: *mut c_void) -> Option<bool> {
    if states.is_null() {
        return None;
    }
    // SAFETY: `states` dikirim oleh `libwayland-client` sebagai pointer `struct wl_array` valid.
    let arr = unsafe { &*states.cast::<WlArray>() };
    let size = usize::try_from(arr.size).ok()?;
    if size == 0 {
        return Some(false);
    }
    if arr.data.is_null() || size % core::mem::size_of::<u32>() != 0 {
        return None;
    }
    let count = size / core::mem::size_of::<u32>();
    // SAFETY: `arr.data` non-null dan memuat `count` elemen `u32` (4 byte, align 4 dari alokasi `wl_array`).
    let slice = unsafe { core::slice::from_raw_parts(arr.data.cast::<u32>(), count) };
    Some(slice.contains(&XDG_TOPLEVEL_STATE_FULLSCREEN))
}

pub(super) fn should_be_fullscreen(phys_w: i32, phys_h: i32, out_w: i32, out_h: i32) -> bool {
    phys_w > 0 && phys_h > 0 && out_w > 0 && out_h > 0 && phys_w >= out_w && phys_h >= out_h
}

unsafe extern "C" {
    pub(super) fn close(fd: c_int) -> c_int;
    pub(super) fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub(super) fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub(super) fn poll(fds: *mut linux_host::platform::syscall::PollFdLayout, nfds: usize, timeout: c_int) -> c_int;
}

/// WaylandInputEvent - Event input mentah dari `wl_keyboard` / `wl_pointer` versi <= 5.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WaylandInputEvent {
    /// Penekanan atau pelepasan tombol keyboard evdev beserta hasil dekode UTF-32 XKB.
    Key {
        key: u32,
        pressed: bool,
        time_ms: u32,
        key_text: XkbKeyText,
    },
    /// Perubahan status modifier efektif dari `wl_keyboard.modifiers`.
    Modifiers {
        mods: ModifierFlags,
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
    /// Gulir sumbu vertikal/horizontal roda mouse (unit `WHEEL_DELTA = 120` per notch).
    PointerAxis {
        vertical_delta_120: i16,
        horizontal_delta_120: i16,
        time_ms: u32,
    },
    /// Delta gerak relatif tanpa akselerasi dari `zwp_relative_pointer_v1`.
    RelativeMotion {
        dx_unaccel: f64,
        dy_unaccel: f64,
        time_ms: u32,
    },
    /// Fokus keyboard meninggalkan permukaan (`wl_keyboard.leave`).
    FocusLost,
    /// Fokus keyboard kembali memasuki permukaan (`wl_keyboard.enter`).
    FocusGained,
    /// Pointer meninggalkan permukaan (`wl_pointer.leave`, tidak mereset tombol keyboard).
    PointerLeave,
}

pub(super) type WlDisplayConnectFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
pub(super) type WlDisplayDisconnectFn = unsafe extern "C" fn(*mut c_void);
pub(super) type WlDisplayRoundtripFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type WlDisplayDispatchPendingFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type WlDisplayPrepareReadFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type WlDisplayReadEventsFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type WlDisplayCancelReadFn = unsafe extern "C" fn(*mut c_void);
pub(super) type WlDisplayFlushFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type WlDisplayGetFdFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type WlProxyMarshalArrayFlagsFn = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const WlInterface,
    u32,
    u32,
    *mut WlArgument,
) -> *mut c_void;
pub(super) type WlProxyAddListenerFn =
    unsafe extern "C" fn(*mut c_void, *const *const c_void, *mut c_void) -> c_int;
pub(super) type WlProxyDestroyFn = unsafe extern "C" fn(*mut c_void);
pub(super) type WlProxyGetVersionFn = unsafe extern "C" fn(*mut c_void) -> u32;

pub(super) struct WaylandLibrary {
    pub(super) _lib: DynamicLibrary,
    pub(super) display_connect: WlDisplayConnectFn,
    pub(super) display_disconnect: WlDisplayDisconnectFn,
    pub(super) display_roundtrip: WlDisplayRoundtripFn,
    pub(super) display_dispatch_pending: WlDisplayDispatchPendingFn,
    pub(super) display_prepare_read: WlDisplayPrepareReadFn,
    pub(super) display_read_events: WlDisplayReadEventsFn,
    pub(super) display_cancel_read: WlDisplayCancelReadFn,
    pub(super) display_flush: WlDisplayFlushFn,
    pub(super) display_get_fd: WlDisplayGetFdFn,
    pub(super) proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    pub(super) proxy_add_listener: WlProxyAddListenerFn,
    pub(super) proxy_destroy: WlProxyDestroyFn,
    pub(super) proxy_get_version: WlProxyGetVersionFn,
    pub(super) registry_iface: *const WlInterface,
    pub(super) compositor_iface: *const WlInterface,
    pub(super) subcompositor_iface: *const WlInterface,
    pub(super) subsurface_iface: *const WlInterface,
    pub(super) surface_iface: *const WlInterface,
    pub(super) seat_iface: *const WlInterface,
    pub(super) pointer_iface: *const WlInterface,
    pub(super) keyboard_iface: *const WlInterface,
    pub(super) output_iface: *const WlInterface,
    pub(super) shm_iface: *const WlInterface,
    pub(super) shm_pool_iface: *const WlInterface,
    pub(super) buffer_iface: *const WlInterface,
    pub(super) data_device_mgr_iface: *const WlInterface,
    pub(super) data_device_iface: *const WlInterface,
    pub(super) xdg: XdgShellInterfaces,
    pub(super) unstable_ptr: UnstablePointerInterfaces,
    pub(super) scaling: ScalingInterfaces,
    pub(super) cursor_shape: CursorShapeInterfaces,
    pub(super) toplevel_icon: ToplevelIconInterfaces,
}

// SAFETY: Seluruh pointer fungsi/interface berasal dari `libwayland-client.so.0` yang hidup `'static`.
unsafe impl Send for WaylandLibrary {}
// SAFETY: Seluruh pointer fungsi/interface bersifat immutable setelah `dlopen`.
unsafe impl Sync for WaylandLibrary {}

pub(super) static WAYLAND_LIB: OnceLock<Result<&'static WaylandLibrary, String>> = OnceLock::new();

impl WaylandLibrary {
    pub(super) fn get() -> Result<&'static Self, String> {
        match WAYLAND_LIB.get_or_init(|| Self::load().map(|lib| -> &'static Self { Box::leak(Box::new(lib)) })) {
            Ok(lib) => Ok(*lib),
            Err(err) => Err(err.clone()),
        }
    }

    pub(super) fn load() -> Result<Self, String> {
        let lib = DynamicLibrary::open("libwayland-client.so.0")?;
        // SAFETY: Setiap simbol dicocokkan langsung dengan ABI `libwayland-client.so.0` x86-64.
        unsafe {
            let display_connect: WlDisplayConnectFn =
                core::mem::transmute(lib.symbol("wl_display_connect")?.as_ptr());
            let display_disconnect: WlDisplayDisconnectFn =
                core::mem::transmute(lib.symbol("wl_display_disconnect")?.as_ptr());
            let display_roundtrip: WlDisplayRoundtripFn =
                core::mem::transmute(lib.symbol("wl_display_roundtrip")?.as_ptr());
            let display_dispatch_pending: WlDisplayDispatchPendingFn =
                core::mem::transmute(lib.symbol("wl_display_dispatch_pending")?.as_ptr());
            let display_prepare_read: WlDisplayPrepareReadFn =
                core::mem::transmute(lib.symbol("wl_display_prepare_read")?.as_ptr());
            let display_read_events: WlDisplayReadEventsFn =
                core::mem::transmute(lib.symbol("wl_display_read_events")?.as_ptr());
            let display_cancel_read: WlDisplayCancelReadFn =
                core::mem::transmute(lib.symbol("wl_display_cancel_read")?.as_ptr());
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
            let subcompositor_iface = lib
                .symbol("wl_subcompositor_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let subsurface_iface = lib
                .symbol("wl_subsurface_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let surface_iface = lib.symbol("wl_surface_interface")?.as_ptr().cast();
            let seat_iface = lib.symbol("wl_seat_interface")?.as_ptr().cast();
            let pointer_iface = lib.symbol("wl_pointer_interface")?.as_ptr().cast();
            let keyboard_iface = lib.symbol("wl_keyboard_interface")?.as_ptr().cast();
            let output_iface = lib.symbol("wl_output_interface")?.as_ptr().cast();
            let shm_iface = lib
                .symbol("wl_shm_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let shm_pool_iface = lib
                .symbol("wl_shm_pool_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let buffer_iface = lib
                .symbol("wl_buffer_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let data_device_mgr_iface = lib
                .symbol("wl_data_device_manager_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let data_device_iface = lib
                .symbol("wl_data_device_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let xdg = XdgShellInterfaces::init(surface_iface, seat_iface, output_iface);
            let unstable_ptr = UnstablePointerInterfaces::init(surface_iface, pointer_iface);
            let scaling = ScalingInterfaces::init(surface_iface);
            let cursor_shape = CursorShapeInterfaces::init(pointer_iface);
            let toplevel_icon = ToplevelIconInterfaces::init(xdg.toplevel, buffer_iface);

            Ok(Self {
                _lib: lib,
                display_connect,
                display_disconnect,
                display_roundtrip,
                display_dispatch_pending,
                display_prepare_read,
                display_read_events,
                display_cancel_read,
                display_flush,
                display_get_fd,
                proxy_marshal_array_flags,
                proxy_add_listener,
                proxy_destroy,
                proxy_get_version,
                registry_iface,
                compositor_iface,
                subcompositor_iface,
                subsurface_iface,
                surface_iface,
                seat_iface,
                pointer_iface,
                keyboard_iface,
                output_iface,
                shm_iface,
                shm_pool_iface,
                buffer_iface,
                data_device_mgr_iface,
                data_device_iface,
                xdg,
                unstable_ptr,
                scaling,
                cursor_shape,
                toplevel_icon,
            })
        }
    }
}

