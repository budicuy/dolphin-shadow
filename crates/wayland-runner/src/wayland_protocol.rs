// Copyright (c) budicuy by dolphin developer 2026
//! Layout ABI `libwayland-client` dan tabel `wl_interface` `xdg-shell` terverifikasi XML v7.

use core::ffi::{c_char, c_int, c_void};
use std::sync::OnceLock;

/// Flag `wl_proxy_marshal_array_flags` untuk menghancurkan proxy setelah request terkirim.
pub const WL_MARSHAL_FLAG_DESTROY: u32 = 1;

// Opcode terverifikasi dari `/usr/share/wayland/wayland.xml`.
/// Opcode `wl_display.get_registry`.
pub const WL_DISPLAY_GET_REGISTRY: u32 = 1;
/// Opcode `wl_registry.bind`.
pub const WL_REGISTRY_BIND: u32 = 0;
/// Opcode `wl_compositor.create_surface`.
pub const WL_COMPOSITOR_CREATE_SURFACE: u32 = 0;
/// Opcode `wl_seat.get_pointer`.
pub const WL_SEAT_GET_POINTER: u32 = 0;
/// Opcode `wl_seat.get_keyboard`.
pub const WL_SEAT_GET_KEYBOARD: u32 = 1;
/// Opcode `wl_pointer.release` (since v3).
pub const WL_POINTER_RELEASE: u32 = 1;
/// Opcode `wl_keyboard.release` (since v3).
pub const WL_KEYBOARD_RELEASE: u32 = 0;
/// Versi maksimum `wl_seat`/`wl_pointer`/`wl_keyboard` yang di-bind agar listener cocok ABI v8.
pub const WL_SEAT_MAX_VERSION: u32 = 8;
/// Bit kapabilitas `wl_seat`: pointer tersedia.
pub const WL_SEAT_CAPABILITY_POINTER: u32 = 1;
/// Bit kapabilitas `wl_seat`: keyboard tersedia.
pub const WL_SEAT_CAPABILITY_KEYBOARD: u32 = 2;
/// Opcode `wl_surface.destroy`.
pub const WL_SURFACE_DESTROY: u32 = 0;
/// Opcode `wl_surface.attach` (since v1).
pub const WL_SURFACE_ATTACH: u32 = 1;
/// Opcode `wl_surface.damage` (since v1).
pub const WL_SURFACE_DAMAGE: u32 = 2;
/// Opcode `wl_surface.commit`.
pub const WL_SURFACE_COMMIT: u32 = 6;
/// Opcode `wl_surface.set_buffer_scale` (since v3).
pub const WL_SURFACE_SET_BUFFER_SCALE: u32 = 8;
/// Opcode `wl_surface.damage_buffer` (since v4).
pub const WL_SURFACE_DAMAGE_BUFFER: u32 = 9;
/// Opcode `wl_shm.create_pool` (since v1).
pub const WL_SHM_CREATE_POOL: u32 = 0;
/// Opcode `wl_shm.release` (since v2).
pub const WL_SHM_RELEASE: u32 = 1;
/// Opcode `wl_shm_pool.create_buffer` (since v1).
pub const WL_SHM_POOL_CREATE_BUFFER: u32 = 0;
/// Opcode `wl_shm_pool.destroy` (since v1).
pub const WL_SHM_POOL_DESTROY: u32 = 1;
/// Opcode `wl_buffer.destroy` (since v1).
pub const WL_BUFFER_DESTROY: u32 = 0;
/// Opcode `wl_data_device_manager.get_data_device` (since v1).
pub const WL_DATA_DEVICE_MGR_GET_DATA_DEVICE: u32 = 1;
/// Opcode `wl_data_device.release` (since v2).
pub const WL_DATA_DEVICE_RELEASE: u32 = 2;
/// Opcode `wl_data_offer.receive` (since v1).
/// Opcode `wl_pointer.set_cursor` (since v1).
pub const WL_POINTER_SET_CURSOR: u32 = 0;
/// Opcode `wl_data_offer.receive` (since v1).
pub const WL_DATA_OFFER_RECEIVE: u32 = 1;
/// Opcode `wl_data_offer.destroy` (since v1).
pub const WL_DATA_OFFER_DESTROY: u32 = 2;
/// Versi maksimum `wl_data_device_manager` yang di-bind agar kompatibel v1..=v2.
pub const WL_DATA_DEVICE_MGR_MAX_VERSION: u32 = 2;

// Opcode terverifikasi dari `/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml` (v7).
/// Opcode `xdg_wm_base.destroy`.
pub const XDG_WM_BASE_DESTROY: u32 = 0;
/// Opcode `xdg_wm_base.get_xdg_surface`.
pub const XDG_WM_BASE_GET_XDG_SURFACE: u32 = 2;
/// Opcode `xdg_wm_base.pong`.
pub const XDG_WM_BASE_PONG: u32 = 3;
/// Opcode `xdg_surface.destroy`.
pub const XDG_SURFACE_DESTROY: u32 = 0;
/// Opcode `xdg_surface.get_toplevel`.
pub const XDG_SURFACE_GET_TOPLEVEL: u32 = 1;
/// Opcode `xdg_surface.set_window_geometry`.
pub const XDG_SURFACE_SET_WINDOW_GEOMETRY: u32 = 3;
/// Opcode `xdg_surface.ack_configure`.
pub const XDG_SURFACE_ACK_CONFIGURE: u32 = 4;
/// Opcode `xdg_toplevel.destroy`.
pub const XDG_TOPLEVEL_DESTROY: u32 = 0;
/// Opcode `xdg_toplevel.set_title`.
pub const XDG_TOPLEVEL_SET_TITLE: u32 = 2;
/// Opcode `xdg_toplevel.set_app_id`.
pub const XDG_TOPLEVEL_SET_APP_ID: u32 = 3;
/// Opcode `xdg_toplevel.set_fullscreen`.
pub const XDG_TOPLEVEL_SET_FULLSCREEN: u32 = 11;
/// Opcode `xdg_toplevel.unset_fullscreen`.
pub const XDG_TOPLEVEL_UNSET_FULLSCREEN: u32 = 12;
/// Nilai enum `xdg_toplevel.state::fullscreen` dari `xdg-shell.xml`.
pub const XDG_TOPLEVEL_STATE_FULLSCREEN: u32 = 2;

// Opcode terverifikasi dari `/usr/share/wayland-protocols/stable/viewporter/viewporter.xml` (v1).
/// Opcode `wp_viewporter.destroy`.
pub const WP_VIEWPORTER_DESTROY: u32 = 0;
/// Opcode `wp_viewporter.get_viewport`.
pub const WP_VIEWPORTER_GET_VIEWPORT: u32 = 1;
/// Opcode `wp_viewport.destroy`.
pub const WP_VIEWPORT_DESTROY: u32 = 0;
/// Opcode `wp_viewport.set_destination`.
pub const WP_VIEWPORT_SET_DESTINATION: u32 = 2;

// Opcode terverifikasi dari `/usr/share/wayland-protocols/staging/fractional-scale/fractional-scale-v1.xml` (v1).
/// Opcode `wp_fractional_scale_manager_v1.destroy`.
pub const WP_FRACTIONAL_SCALE_MGR_DESTROY: u32 = 0;
/// Opcode `wp_fractional_scale_manager_v1.get_fractional_scale`.
pub const WP_FRACTIONAL_SCALE_MGR_GET: u32 = 1;
/// Opcode `wp_fractional_scale_v1.destroy`.
pub const WP_FRACTIONAL_SCALE_DESTROY: u32 = 0;

// Opcode terverifikasi dari `/usr/share/wayland-protocols/staging/cursor-shape/cursor-shape-v1.xml`.
/// Opcode `wp_cursor_shape_manager_v1.destroy`.
pub const WP_CURSOR_SHAPE_MGR_DESTROY: u32 = 0;
/// Opcode `wp_cursor_shape_manager_v1.get_pointer`.
pub const WP_CURSOR_SHAPE_MGR_GET_POINTER: u32 = 1;
/// Opcode `wp_cursor_shape_device_v1.destroy`.
pub const WP_CURSOR_SHAPE_DEV_DESTROY: u32 = 0;
/// Opcode `wp_cursor_shape_device_v1.set_shape`.
pub const WP_CURSOR_SHAPE_DEV_SET_SHAPE: u32 = 1;

// Opcode terverifikasi dari `/usr/share/wayland-protocols/staging/xdg-toplevel-icon/xdg-toplevel-icon-v1.xml` (v1).
/// Opcode `xdg_toplevel_icon_manager_v1.destroy`.
pub const XDG_TOPLEVEL_ICON_MGR_DESTROY: u32 = 0;
/// Opcode `xdg_toplevel_icon_manager_v1.create_icon`.
pub const XDG_TOPLEVEL_ICON_MGR_CREATE_ICON: u32 = 1;
/// Opcode `xdg_toplevel_icon_manager_v1.set_icon`.
pub const XDG_TOPLEVEL_ICON_MGR_SET_ICON: u32 = 2;
/// Opcode `xdg_toplevel_icon_v1.destroy`.
pub const XDG_TOPLEVEL_ICON_DESTROY: u32 = 0;
/// Opcode `xdg_toplevel_icon_v1.add_buffer`.
pub const XDG_TOPLEVEL_ICON_ADD_BUFFER: u32 = 2;

/// XdgToplevelIconManagerListener - Layout ABI listener `xdg_toplevel_icon_manager_v1` v1 (16 byte).
#[repr(C)]
pub struct XdgToplevelIconManagerListener {
    /// Event `icon_size(size)`.
    pub icon_size: unsafe extern "C" fn(data: *mut c_void, mgr: *mut c_void, size: i32),
    /// Event `done()`.
    pub done: unsafe extern "C" fn(data: *mut c_void, mgr: *mut c_void),
}

const _: () = assert!(core::mem::size_of::<XdgToplevelIconManagerListener>() == 16);
/// Nilai enum `wp_cursor_shape_device_v1.shape.default`.
pub const WP_CURSOR_SHAPE_DEFAULT: u32 = 1;
/// Nilai enum `wp_cursor_shape_device_v1.shape.help`.
pub const WP_CURSOR_SHAPE_HELP: u32 = 3;
/// Nilai enum `wp_cursor_shape_device_v1.shape.pointer`.
pub const WP_CURSOR_SHAPE_POINTER: u32 = 4;
/// Nilai enum `wp_cursor_shape_device_v1.shape.progress`.
pub const WP_CURSOR_SHAPE_PROGRESS: u32 = 5;
/// Nilai enum `wp_cursor_shape_device_v1.shape.wait`.
pub const WP_CURSOR_SHAPE_WAIT: u32 = 6;
/// Nilai enum `wp_cursor_shape_device_v1.shape.crosshair`.
pub const WP_CURSOR_SHAPE_CROSSHAIR: u32 = 8;
/// Nilai enum `wp_cursor_shape_device_v1.shape.text`.
pub const WP_CURSOR_SHAPE_TEXT: u32 = 9;
/// Nilai enum `wp_cursor_shape_device_v1.shape.not_allowed`.
pub const WP_CURSOR_SHAPE_NOT_ALLOWED: u32 = 15;
/// Nilai enum `wp_cursor_shape_device_v1.shape.ew_resize`.
pub const WP_CURSOR_SHAPE_EW_RESIZE: u32 = 26;
/// Nilai enum `wp_cursor_shape_device_v1.shape.ns_resize`.
pub const WP_CURSOR_SHAPE_NS_RESIZE: u32 = 27;
/// Nilai enum `wp_cursor_shape_device_v1.shape.nesw_resize`.
pub const WP_CURSOR_SHAPE_NESW_RESIZE: u32 = 28;
/// Nilai enum `wp_cursor_shape_device_v1.shape.nwse_resize`.
pub const WP_CURSOR_SHAPE_NWSE_RESIZE: u32 = 29;
/// Nilai enum `wp_cursor_shape_device_v1.shape.all_scroll`.
pub const WP_CURSOR_SHAPE_ALL_SCROLL: u32 = 32;

/// Versi maksimum `xdg_shell` yang dicocokkan dengan XML terpasang.
pub const XDG_SHELL_VERSION: u32 = 7;

// Opcode terverifikasi dari `relative-pointer-unstable-v1.xml` & `pointer-constraints-unstable-v1.xml`.
/// Opcode `zwp_relative_pointer_manager_v1.get_relative_pointer`.
pub const ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER: u32 = 1;
/// Opcode `zwp_relative_pointer_v1.destroy`.
pub const ZWP_REL_PTR_DESTROY: u32 = 0;
/// Opcode `zwp_pointer_constraints_v1.lock_pointer`.
pub const ZWP_PTR_CONSTRAINTS_LOCK_POINTER: u32 = 1;
/// Opcode `zwp_pointer_constraints_v1.confine_pointer`.
pub const ZWP_PTR_CONSTRAINTS_CONFINE_POINTER: u32 = 2;
/// Opcode `zwp_locked_pointer_v1.destroy`.
pub const ZWP_LOCKED_PTR_DESTROY: u32 = 0;
/// Opcode `zwp_locked_pointer_v1.set_cursor_position_hint`.
pub const ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT: u32 = 1;
/// Opcode `zwp_confined_pointer_v1.destroy`.
pub const ZWP_CONFINED_PTR_DESTROY: u32 = 0;
/// Opcode `zwp_confined_pointer_v1.set_region`.
#[cfg(test)]
pub const ZWP_CONFINED_PTR_SET_REGION: u32 = 1;
/// Lifetime `ZWP_POINTER_CONSTRAINTS_V1_LIFETIME_PERSISTENT`.
pub const ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT: u32 = 2;

/// WlMessage - Layout ABI `struct wl_message` pada `libwayland-client` x86-64 (24 byte).
#[repr(C)]
pub struct WlMessage {
    /// Nama pesan ASCII null-terminated.
    pub name: *const c_char,
    /// Signature argumen ASCII null-terminated.
    pub signature: *const c_char,
    /// Array pointer ke `wl_interface` untuk argumen objek.
    pub types: *const *const WlInterface,
}

const _: () = assert!(core::mem::size_of::<WlMessage>() == 24);
const _: () = assert!(core::mem::offset_of!(WlMessage, signature) == 8);
const _: () = assert!(core::mem::offset_of!(WlMessage, types) == 16);

// SAFETY: Seluruh string dan tabel pointer `WlMessage` hidup `'static` dan immutable.
unsafe impl Sync for WlMessage {}
// SAFETY: Seluruh string dan tabel pointer `WlMessage` hidup `'static` dan immutable.
unsafe impl Send for WlMessage {}

/// WlInterface - Layout ABI `struct wl_interface` pada `libwayland-client` x86-64 (40 byte).
#[repr(C)]
pub struct WlInterface {
    /// Nama interface ASCII null-terminated.
    pub name: *const c_char,
    /// Versi protokol maksimum yang dideklarasikan.
    pub version: c_int,
    /// Jumlah request.
    pub method_count: c_int,
    /// Pointer array `WlMessage` untuk request.
    pub methods: *const WlMessage,
    /// Jumlah event.
    pub event_count: c_int,
    /// Pointer array `WlMessage` untuk event.
    pub events: *const WlMessage,
}

const _: () = assert!(core::mem::size_of::<WlInterface>() == 40);
const _: () = assert!(core::mem::offset_of!(WlInterface, version) == 8);
const _: () = assert!(core::mem::offset_of!(WlInterface, method_count) == 12);
const _: () = assert!(core::mem::offset_of!(WlInterface, methods) == 16);
const _: () = assert!(core::mem::offset_of!(WlInterface, event_count) == 24);
const _: () = assert!(core::mem::offset_of!(WlInterface, events) == 32);

// SAFETY: Tabel `WlInterface` immutable dan disimpan `'static` dalam `OnceLock`.
unsafe impl Sync for WlInterface {}
// SAFETY: Tabel `WlInterface` immutable dan disimpan `'static` dalam `OnceLock`.
unsafe impl Send for WlInterface {}

/// WlArgument - Layout ABI `union wl_argument` (8 byte) untuk `wl_proxy_marshal_array_flags`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union WlArgument {
    /// Argumen `int` (`i32`).
    pub i: i32,
    /// Argumen `uint` / `new_id` (`u32`).
    pub u: u32,
    /// Argumen `string` (`const char*`).
    pub s: *const c_char,
    /// Argumen `object` (`struct wl_object*`).
    pub o: *mut c_void,
    /// Argumen `fd` (`c_int`).
    pub h: c_int,
}

const _: () = assert!(core::mem::size_of::<WlArgument>() == 8);

/// WlArray - Layout ABI `struct wl_array` pada `libwayland-client` x86-64 (24 byte).
#[repr(C)]
pub struct WlArray {
    /// Ukuran data terpakai dalam byte.
    pub size: u64,
    /// Kapasitas alokasi buffer dalam byte.
    pub alloc: u64,
    /// Pointer ke array data mentah (mungkin null bila `size == 0`).
    pub data: *mut c_void,
}

const _: () = assert!(core::mem::size_of::<WlArray>() == 24);
const _: () = assert!(core::mem::offset_of!(WlArray, alloc) == 8);
const _: () = assert!(core::mem::offset_of!(WlArray, data) == 16);

/// WlRegistryListener - Callback event `wl_registry` (`global`, `global_remove`).
#[repr(C)]
pub struct WlRegistryListener {
    /// Event `[0] global "usu"`.
    pub global: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *const c_char, u32),
    /// Event `[1] global_remove "u"`.
    pub global_remove: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
}

/// WlOutputListener - Callback event `wl_output` (6 event sesuai `wayland.xml`).
#[repr(C)]
pub struct WlOutputListener {
    /// Event `[0] geometry "iiiiissi"`.
    pub geometry: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        i32,
        i32,
        i32,
        i32,
        i32,
        *const c_char,
        *const c_char,
        i32,
    ),
    /// Event `[1] mode "uiii"`.
    pub mode: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32, i32, i32),
    /// Event `[2] done "2"`.
    pub done: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[3] scale "2i"`.
    pub scale: unsafe extern "C" fn(*mut c_void, *mut c_void, i32),
    /// Event `[4] name "4s"`.
    pub name: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char),
    /// Event `[5] description "4s"`.
    pub description: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char),
}

/// WlSeatListener - Callback event `wl_seat` (2 event sesuai `wayland.xml`).
#[repr(C)]
pub struct WlSeatListener {
    /// Event `[0] capabilities "u"`.
    pub capabilities: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
    /// Event `[1] name "2s"`.
    pub name: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char),
}

/// WlPointerListener - Callback event `wl_pointer` versi <= 8 (10 event = 80 byte).
#[repr(C)]
pub struct WlPointerListener {
    /// Event `[0] enter "uoff"`.
    pub enter: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void, i32, i32),
    /// Event `[1] leave "uo"`.
    pub leave: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void),
    /// Event `[2] motion "uff"`.
    pub motion: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32, i32),
    /// Event `[3] button "uuuu"`.
    pub button: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32, u32, u32),
    /// Event `[4] axis "uuf"`.
    pub axis: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32, i32),
    /// Event `[5] frame "5"`.
    pub frame: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[6] axis_source "5u"`.
    pub axis_source: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
    /// Event `[7] axis_stop "5uu"`.
    pub axis_stop: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32),
    /// Event `[8] axis_discrete "5ui"`.
    pub axis_discrete: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32),
    /// Event `[9] axis_value120 "8ui"`.
    pub axis_value120: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32),
}

const _: () = assert!(core::mem::size_of::<WlPointerListener>() == 80);

/// WlKeyboardListener - Callback event `wl_keyboard` versi <= 5 (6 event = 48 byte).
#[repr(C)]
pub struct WlKeyboardListener {
    /// Event `[0] keymap "uhu"`.
    pub keymap: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, c_int, u32),
    /// Event `[1] enter "uoa"`.
    pub enter: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void, *mut c_void),
    /// Event `[2] leave "uo"`.
    pub leave: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void),
    /// Event `[3] key "uuuu"`.
    pub key: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32, u32, u32),
    /// Event `[4] modifiers "uuuuu"`.
    pub modifiers: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32, u32, u32, u32),
    /// Event `[5] repeat_info "4ii"`.
    pub repeat_info: unsafe extern "C" fn(*mut c_void, *mut c_void, i32, i32),
}

const _: () = assert!(core::mem::size_of::<WlKeyboardListener>() == 48);

/// WlBufferListener - Callback event `wl_buffer` (1 event = 8 byte).
#[repr(C)]
pub struct WlBufferListener {
    /// Event `[0] release ""` — buffer tidak lagi dibaca compositor.
    pub release: unsafe extern "C" fn(*mut c_void, *mut c_void),
}

const _: () = assert!(core::mem::size_of::<WlBufferListener>() == 8);

/// WlDataOfferListener - Callback event `wl_data_offer` (3 event = 24 byte, v1..=v3).
#[repr(C)]
pub struct WlDataOfferListener {
    /// Event `[0] offer "s"`.
    pub offer: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char),
    /// Event `[1] source_actions "3u"`.
    pub source_actions: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
    /// Event `[2] action "3u"`.
    pub action: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
}

const _: () = assert!(core::mem::size_of::<WlDataOfferListener>() == 24);

/// WlDataDeviceListener - Callback event `wl_data_device` (6 event = 48 byte, v1).
#[repr(C)]
pub struct WlDataDeviceListener {
    /// Event `[0] data_offer "n"`.
    pub data_offer: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
    /// Event `[1] enter "uoff?o"`.
    pub enter: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void, i32, i32, *mut c_void),
    /// Event `[2] leave ""`.
    pub leave: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[3] motion "uff"`.
    pub motion: unsafe extern "C" fn(*mut c_void, *mut c_void, u32, i32, i32),
    /// Event `[4] drop ""`.
    pub drop_ev: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[5] selection "?o"`.
    pub selection: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
}

const _: () = assert!(core::mem::size_of::<WlDataDeviceListener>() == 48);

/// XdgWmBaseListener - Callback event `xdg_wm_base` (`ping`).
#[repr(C)]
pub struct XdgWmBaseListener {
    /// Event `[0] ping "u"`.
    pub ping: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
}

/// XdgSurfaceListener - Callback event `xdg_surface` (`configure`).
#[repr(C)]
pub struct XdgSurfaceListener {
    /// Event `[0] configure "u"`.
    pub configure: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
}

/// XdgToplevelListener - Callback event `xdg_toplevel` (4 event sesuai `xdg-shell.xml` v7).
#[repr(C)]
pub struct XdgToplevelListener {
    /// Event `[0] configure "iia"`.
    pub configure: unsafe extern "C" fn(*mut c_void, *mut c_void, i32, i32, *mut c_void),
    /// Event `[1] close ""`.
    pub close: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[2] configure_bounds "4ii"`.
    pub configure_bounds: unsafe extern "C" fn(*mut c_void, *mut c_void, i32, i32),
    /// Event `[3] wm_capabilities "5a"`.
    pub wm_capabilities: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
}

/// ZwpRelativePointerListener - Callback event `zwp_relative_pointer_v1` (1 event = 8 byte).
#[repr(C)]
pub struct ZwpRelativePointerListener {
    /// Event `[0] relative_motion "uuffff"`.
    pub relative_motion:
        unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u32, i32, i32, i32, i32),
}

const _: () = assert!(core::mem::size_of::<ZwpRelativePointerListener>() == 8);

/// ZwpLockedPointerListener - Callback event `zwp_locked_pointer_v1` (2 event = 16 byte).
#[repr(C)]
pub struct ZwpLockedPointerListener {
    /// Event `[0] locked ""`.
    pub locked: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[1] unlocked ""`.
    pub unlocked: unsafe extern "C" fn(*mut c_void, *mut c_void),
}

const _: () = assert!(core::mem::size_of::<ZwpLockedPointerListener>() == 16);

/// ZwpConfinedPointerListener - Callback event `zwp_confined_pointer_v1` (2 event = 16 byte).
#[repr(C)]
pub struct ZwpConfinedPointerListener {
    /// Event `[0] confined ""`.
    pub confined: unsafe extern "C" fn(*mut c_void, *mut c_void),
    /// Event `[1] unconfined ""`.
    pub unconfined: unsafe extern "C" fn(*mut c_void, *mut c_void),
}

const _: () = assert!(core::mem::size_of::<ZwpConfinedPointerListener>() == 16);

/// WpFractionalScaleListener - Callback event `wp_fractional_scale_v1` (1 event = 8 byte).
#[repr(C)]
pub struct WpFractionalScaleListener {
    /// Event `[0] preferred_scale "u"` (pembilang per 120).
    pub preferred_scale: unsafe extern "C" fn(*mut c_void, *mut c_void, u32),
}

const _: () = assert!(core::mem::size_of::<WpFractionalScaleListener>() == 8);

/// ScalingInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `wp_viewporter` dan `wp_fractional_scale_v1`.
#[derive(Clone, Copy)]
pub struct ScalingInterfaces {
    /// Pointer `wp_viewporter_interface`.
    pub viewporter: *const WlInterface,
    /// Pointer `wp_viewport_interface`.
    pub viewport: *const WlInterface,
    /// Pointer `wp_fractional_scale_manager_v1_interface`.
    pub fractional_scale_manager: *const WlInterface,
    /// Pointer `wp_fractional_scale_v1_interface`.
    pub fractional_scale: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for ScalingInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for ScalingInterfaces {}

static SCALING_INTERFACES: OnceLock<ScalingInterfaces> = OnceLock::new();

impl ScalingInterfaces {
    /// init - Menginisialisasi tabel protokol `wp_viewporter` dan `wp_fractional_scale_v1` sekali seumur proses.
    ///
    /// # Parameters
    /// - `wl_surface_iface`: Pointer `wl_surface_interface` dari `libwayland-client.so.0`.
    ///
    /// # Returns
    /// Kumpulan pointer `'static` ke definisi `WlInterface` v1.
    ///
    /// # Context
    /// Aman dipanggil dari thread mana pun; diinisialisasi tepat sekali lewat `OnceLock`.
    pub fn init(wl_surface_iface: *const WlInterface) -> Self {
        *SCALING_INTERFACES.get_or_init(|| Self::build(wl_surface_iface))
    }

    fn build(wl_surface_iface: *const WlInterface) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 4]);

        let viewport_iface = leak_interface(WlInterface {
            name: c"wp_viewport".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_source".as_ptr(),
                    signature: c"ffff".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_destination".as_ptr(),
                    signature: c"ii".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        let viewporter_iface = leak_interface(WlInterface {
            name: c"wp_viewporter".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_viewport".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![viewport_iface, wl_surface_iface]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        let fractional_scale_iface = leak_interface(WlInterface {
            name: c"wp_fractional_scale_v1".as_ptr(),
            version: 1,
            method_count: 1,
            methods: leak_messages(vec![WlMessage {
                name: c"destroy".as_ptr(),
                signature: c"".as_ptr(),
                types: null_types,
            }]),
            event_count: 1,
            events: leak_messages(vec![WlMessage {
                name: c"preferred_scale".as_ptr(),
                signature: c"u".as_ptr(),
                types: null_types,
            }]),
        });

        let fractional_scale_manager_iface = leak_interface(WlInterface {
            name: c"wp_fractional_scale_manager_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_fractional_scale".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![fractional_scale_iface, wl_surface_iface]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        Self {
            viewporter: viewporter_iface,
            viewport: viewport_iface,
            fractional_scale_manager: fractional_scale_manager_iface,
            fractional_scale: fractional_scale_iface,
        }
    }
}

/// CursorShapeInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `cursor-shape-v1`.
#[derive(Clone, Copy)]
pub struct CursorShapeInterfaces {
    /// Pointer `wp_cursor_shape_manager_v1_interface`.
    pub manager: *const WlInterface,
    /// Pointer `wp_cursor_shape_device_v1_interface`.
    pub device: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for CursorShapeInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for CursorShapeInterfaces {}

static CURSOR_SHAPE_INTERFACES: OnceLock<CursorShapeInterfaces> = OnceLock::new();

impl CursorShapeInterfaces {
    /// init - Menginisialisasi descriptor `cursor-shape-v1` sekali dan mengembalikannya.
    pub fn init(wl_pointer_iface: *const WlInterface) -> Self {
        *CURSOR_SHAPE_INTERFACES.get_or_init(|| Self::build(wl_pointer_iface))
    }

    fn build(wl_pointer_iface: *const WlInterface) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 2]);
        let device_iface = leak_interface(WlInterface {
            name: c"wp_cursor_shape_device_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_shape".as_ptr(),
                    signature: c"uu".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });
        let manager_iface = leak_interface(WlInterface {
            name: c"wp_cursor_shape_manager_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_pointer".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![device_iface, wl_pointer_iface]),
                },
                WlMessage {
                    name: c"get_tablet_tool_v2".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![device_iface, core::ptr::null()]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });
        Self {
            manager: manager_iface,
            device: device_iface,
        }
    }
}

/// ToplevelIconInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `xdg-toplevel-icon-v1`.
#[derive(Clone, Copy)]
pub struct ToplevelIconInterfaces {
    /// Pointer `xdg_toplevel_icon_manager_v1_interface`.
    pub manager: *const WlInterface,
    /// Pointer `xdg_toplevel_icon_v1_interface`.
    pub icon: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for ToplevelIconInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for ToplevelIconInterfaces {}

static TOPLEVEL_ICON_INTERFACES: OnceLock<ToplevelIconInterfaces> = OnceLock::new();

impl ToplevelIconInterfaces {
    /// init - Menginisialisasi descriptor `xdg-toplevel-icon-v1` sekali dan mengembalikannya.
    pub fn init(
        xdg_toplevel_iface: *const WlInterface,
        wl_buffer_iface: *const WlInterface,
    ) -> Self {
        *TOPLEVEL_ICON_INTERFACES
            .get_or_init(|| Self::build(xdg_toplevel_iface, wl_buffer_iface))
    }

    fn build(
        xdg_toplevel_iface: *const WlInterface,
        wl_buffer_iface: *const WlInterface,
    ) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 2]);
        let icon_iface = leak_interface(WlInterface {
            name: c"xdg_toplevel_icon_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_name".as_ptr(),
                    signature: c"s".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"add_buffer".as_ptr(),
                    signature: c"oi".as_ptr(),
                    types: leak_types(vec![wl_buffer_iface, core::ptr::null()]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });
        let manager_iface = leak_interface(WlInterface {
            name: c"xdg_toplevel_icon_manager_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"create_icon".as_ptr(),
                    signature: c"n".as_ptr(),
                    types: leak_types(vec![icon_iface]),
                },
                WlMessage {
                    name: c"set_icon".as_ptr(),
                    signature: c"o?o".as_ptr(),
                    types: leak_types(vec![xdg_toplevel_iface, icon_iface]),
                },
            ]),
            event_count: 2,
            events: leak_messages(vec![
                WlMessage {
                    name: c"icon_size".as_ptr(),
                    signature: c"i".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"done".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]),
        });
        Self {
            manager: manager_iface,
            icon: icon_iface,
        }
    }
}

/// UnstablePointerInterfaces - Kumpulan pointer `'static` `WlInterface` untuk unstable pointer v1.
#[derive(Clone, Copy)]
pub struct UnstablePointerInterfaces {
    /// Pointer `zwp_relative_pointer_manager_v1_interface`.
    pub relative_pointer_manager: *const WlInterface,
    /// Pointer `zwp_relative_pointer_v1_interface`.
    pub relative_pointer: *const WlInterface,
    /// Pointer `zwp_pointer_constraints_v1_interface`.
    pub pointer_constraints: *const WlInterface,
    /// Pointer `zwp_locked_pointer_v1_interface`.
    pub locked_pointer: *const WlInterface,
    /// Pointer `zwp_confined_pointer_v1_interface`.
    pub confined_pointer: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for UnstablePointerInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for UnstablePointerInterfaces {}

static UNSTABLE_PTR_INTERFACES: OnceLock<UnstablePointerInterfaces> = OnceLock::new();

impl UnstablePointerInterfaces {
    /// init - Menginisialisasi tabel protokol unstable pointer v1 sekali seumur proses.
    pub fn init(
        wl_surface_iface: *const WlInterface,
        wl_pointer_iface: *const WlInterface,
    ) -> Self {
        *UNSTABLE_PTR_INTERFACES.get_or_init(|| Self::build(wl_surface_iface, wl_pointer_iface))
    }

    fn build(
        wl_surface_iface: *const WlInterface,
        wl_pointer_iface: *const WlInterface,
    ) -> Self {
        let null_types = leak_types(vec![core::ptr::null(); 6]);
        let rel_ptr_box = Box::leak(Box::new(WlInterface {
            name: c"zwp_relative_pointer_v1".as_ptr(),
            version: 1,
            method_count: 1,
            methods: leak_messages(vec![WlMessage {
                name: c"destroy".as_ptr(),
                signature: c"".as_ptr(),
                types: null_types,
            }]),
            event_count: 1,
            events: leak_messages(vec![WlMessage {
                name: c"relative_motion".as_ptr(),
                signature: c"uuffff".as_ptr(),
                types: null_types,
            }]),
        }));
        let rel_ptr_iface: *const WlInterface = rel_ptr_box;

        let rel_mgr_iface = leak_interface(WlInterface {
            name: c"zwp_relative_pointer_manager_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_relative_pointer".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![rel_ptr_iface, wl_pointer_iface]),
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        let locked_ptr_iface = leak_interface(WlInterface {
            name: c"zwp_locked_pointer_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_cursor_position_hint".as_ptr(),
                    signature: c"ff".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_region".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 2,
            events: leak_messages(vec![
                WlMessage {
                    name: c"locked".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"unlocked".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]),
        });

        let confined_ptr_iface = leak_interface(WlInterface {
            name: c"zwp_confined_pointer_v1".as_ptr(),
            version: 1,
            method_count: 2,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_region".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: null_types,
                },
            ]),
            event_count: 2,
            events: leak_messages(vec![
                WlMessage {
                    name: c"confined".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"unconfined".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]),
        });

        let lock_types = leak_types(vec![
            locked_ptr_iface,
            wl_surface_iface,
            wl_pointer_iface,
            core::ptr::null(),
            core::ptr::null(),
        ]);
        let confine_types = leak_types(vec![
            confined_ptr_iface,
            wl_surface_iface,
            wl_pointer_iface,
            core::ptr::null(),
            core::ptr::null(),
        ]);

        let constraints_iface = leak_interface(WlInterface {
            name: c"zwp_pointer_constraints_v1".as_ptr(),
            version: 1,
            method_count: 3,
            methods: leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"lock_pointer".as_ptr(),
                    signature: c"noo?ou".as_ptr(),
                    types: lock_types,
                },
                WlMessage {
                    name: c"confine_pointer".as_ptr(),
                    signature: c"noo?ou".as_ptr(),
                    types: confine_types,
                },
            ]),
            event_count: 0,
            events: core::ptr::null(),
        });

        Self {
            relative_pointer_manager: rel_mgr_iface,
            relative_pointer: rel_ptr_iface,
            pointer_constraints: constraints_iface,
            locked_pointer: locked_ptr_iface,
            confined_pointer: confined_ptr_iface,
        }
    }
}

/// XdgShellInterfaces - Kumpulan pointer `'static` `WlInterface` untuk `xdg-shell` v7.
#[derive(Clone, Copy)]
pub struct XdgShellInterfaces {
    /// Pointer `xdg_wm_base_interface`.
    pub wm_base: *const WlInterface,
    /// Pointer `xdg_surface_interface`.
    pub surface: *const WlInterface,
    /// Pointer `xdg_toplevel_interface`.
    pub toplevel: *const WlInterface,
}

// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Send for XdgShellInterfaces {}
// SAFETY: Seluruh pointer merujuk alokasi `Box::leak` immutable di dalam `OnceLock`.
unsafe impl Sync for XdgShellInterfaces {}

fn leak_types(types: Vec<*const WlInterface>) -> *const *const WlInterface {
    Box::leak(types.into_boxed_slice()).as_ptr()
}

fn leak_messages(msgs: Vec<WlMessage>) -> *const WlMessage {
    Box::leak(msgs.into_boxed_slice()).as_ptr()
}

fn leak_interface(iface: WlInterface) -> *const WlInterface {
    Box::leak(Box::new(iface))
}

static XDG_INTERFACES: OnceLock<XdgShellInterfaces> = OnceLock::new();

impl XdgShellInterfaces {
    /// init - Menginisialisasi tabel `xdg-shell` v7 sekali seumur proses.
    ///
    /// # Parameters
    /// - `wl_surface_iface`: Pointer `wl_surface_interface` dari `libwayland-client.so.0`.
    /// - `wl_seat_iface`: Pointer `wl_seat_interface` dari `libwayland-client.so.0`.
    /// - `wl_output_iface`: Pointer `wl_output_interface` dari `libwayland-client.so.0`.
    ///
    /// # Returns
    /// `XdgShellInterfaces` dengan seluruh signature tepat sesuai `xdg-shell.xml` v7.
    pub fn init(
        wl_surface_iface: *const WlInterface,
        wl_seat_iface: *const WlInterface,
        wl_output_iface: *const WlInterface,
    ) -> Self {
        *XDG_INTERFACES.get_or_init(|| Self::build(wl_surface_iface, wl_seat_iface, wl_output_iface))
    }

    fn build(
        wl_surface_iface: *const WlInterface,
        wl_seat_iface: *const WlInterface,
        wl_output_iface: *const WlInterface,
    ) -> Self {
        {
            let null_types = leak_types(vec![core::ptr::null(); 4]);

            let positioner = leak_interface(WlInterface {
                name: c"xdg_positioner".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            });
            let popup = leak_interface(WlInterface {
                name: c"xdg_popup".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            });

            // Buat slot terlebih dulu lalu isi pointer silang agar referensi `types[]` valid.
            let wm_base_box = Box::leak(Box::new(WlInterface {
                name: c"xdg_wm_base".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            }));
            let surface_box = Box::leak(Box::new(WlInterface {
                name: c"xdg_surface".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            }));
            let toplevel_box = Box::leak(Box::new(WlInterface {
                name: c"xdg_toplevel".as_ptr(),
                version: 7,
                method_count: 0,
                methods: core::ptr::null(),
                event_count: 0,
                events: core::ptr::null(),
            }));

            let wm_base_ptr: *const WlInterface = wm_base_box;
            let surface_ptr: *const WlInterface = surface_box;
            let toplevel_ptr: *const WlInterface = toplevel_box;

            // xdg_wm_base: 4 requests, 1 event.
            let wm_base_methods = leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"create_positioner".as_ptr(),
                    signature: c"n".as_ptr(),
                    types: leak_types(vec![positioner]),
                },
                WlMessage {
                    name: c"get_xdg_surface".as_ptr(),
                    signature: c"no".as_ptr(),
                    types: leak_types(vec![surface_ptr, wl_surface_iface]),
                },
                WlMessage {
                    name: c"pong".as_ptr(),
                    signature: c"u".as_ptr(),
                    types: null_types,
                },
            ]);
            let wm_base_events = leak_messages(vec![WlMessage {
                name: c"ping".as_ptr(),
                signature: c"u".as_ptr(),
                types: null_types,
            }]);
            wm_base_box.method_count = 4;
            wm_base_box.methods = wm_base_methods;
            wm_base_box.event_count = 1;
            wm_base_box.events = wm_base_events;

            // xdg_surface: 5 requests, 1 event.
            let surface_methods = leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"get_toplevel".as_ptr(),
                    signature: c"n".as_ptr(),
                    types: leak_types(vec![toplevel_ptr]),
                },
                WlMessage {
                    name: c"get_popup".as_ptr(),
                    signature: c"n?oo".as_ptr(),
                    types: leak_types(vec![popup, surface_ptr, positioner]),
                },
                WlMessage {
                    name: c"set_window_geometry".as_ptr(),
                    signature: c"iiii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"ack_configure".as_ptr(),
                    signature: c"u".as_ptr(),
                    types: null_types,
                },
            ]);
            let surface_events = leak_messages(vec![WlMessage {
                name: c"configure".as_ptr(),
                signature: c"u".as_ptr(),
                types: null_types,
            }]);
            surface_box.method_count = 5;
            surface_box.methods = surface_methods;
            surface_box.event_count = 1;
            surface_box.events = surface_events;

            // xdg_toplevel: 14 requests, 4 events.
            let seat_types = leak_types(vec![
                wl_seat_iface,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            ]);
            let toplevel_methods = leak_messages(vec![
                WlMessage {
                    name: c"destroy".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_parent".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: leak_types(vec![toplevel_ptr]),
                },
                WlMessage {
                    name: c"set_title".as_ptr(),
                    signature: c"s".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_app_id".as_ptr(),
                    signature: c"s".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"show_window_menu".as_ptr(),
                    signature: c"ouii".as_ptr(),
                    types: seat_types,
                },
                WlMessage {
                    name: c"move".as_ptr(),
                    signature: c"ou".as_ptr(),
                    types: seat_types,
                },
                WlMessage {
                    name: c"resize".as_ptr(),
                    signature: c"ouu".as_ptr(),
                    types: seat_types,
                },
                WlMessage {
                    name: c"set_max_size".as_ptr(),
                    signature: c"ii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_min_size".as_ptr(),
                    signature: c"ii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_maximized".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"unset_maximized".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_fullscreen".as_ptr(),
                    signature: c"?o".as_ptr(),
                    types: leak_types(vec![wl_output_iface]),
                },
                WlMessage {
                    name: c"unset_fullscreen".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"set_minimized".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
            ]);
            let toplevel_events = leak_messages(vec![
                WlMessage {
                    name: c"configure".as_ptr(),
                    signature: c"iia".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"close".as_ptr(),
                    signature: c"".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"configure_bounds".as_ptr(),
                    signature: c"4ii".as_ptr(),
                    types: null_types,
                },
                WlMessage {
                    name: c"wm_capabilities".as_ptr(),
                    signature: c"5a".as_ptr(),
                    types: null_types,
                },
            ]);
            toplevel_box.method_count = 14;
            toplevel_box.methods = toplevel_methods;
            toplevel_box.event_count = 4;
            toplevel_box.events = toplevel_events;

            Self {
                wm_base: wm_base_ptr,
                surface: surface_ptr,
                toplevel: toplevel_ptr,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_protocol_abi_matches_libwayland_x86_64() {
        assert_eq!(core::mem::size_of::<WlMessage>(), 24);
        assert_eq!(core::mem::size_of::<WlInterface>(), 40);
        assert_eq!(core::mem::size_of::<WlArgument>(), 8);
        let null_iface = core::ptr::null::<WlInterface>();
        let xdg = XdgShellInterfaces::build(null_iface, null_iface, null_iface);
        // SAFETY: `XdgShellInterfaces::init` mengembalikan pointer statis hidup selamanya.
        unsafe {
            assert_eq!((*xdg.wm_base).version, 7);
            assert_eq!((*xdg.wm_base).method_count, 4);
            assert_eq!((*xdg.wm_base).event_count, 1);
            assert_eq!((*xdg.surface).method_count, 5);
            assert_eq!((*xdg.surface).event_count, 1);
            assert_eq!((*xdg.toplevel).method_count, 14);
            assert_eq!((*xdg.toplevel).event_count, 4);
            let get_xdg_surface_sig =
                core::ffi::CStr::from_ptr((*(*xdg.wm_base).methods.add(2)).signature);
            assert_eq!(get_xdg_surface_sig.to_bytes(), b"no");
            let toplevel_cfg_sig = core::ffi::CStr::from_ptr((*(*xdg.toplevel).events).signature);
            assert_eq!(toplevel_cfg_sig.to_bytes(), b"iia");
            let toplevel_caps_sig =
                core::ffi::CStr::from_ptr((*(*xdg.toplevel).events.add(3)).signature);
            assert_eq!(toplevel_caps_sig.to_bytes(), b"5a");
        }
    }

    #[test]
    fn wayland_protocol_seat_keyboard_pointer_listener_sizes_match_v8_abi() {
        assert_eq!(core::mem::size_of::<WlSeatListener>(), 16);
        assert_eq!(core::mem::size_of::<WlPointerListener>(), 80);
        assert_eq!(core::mem::size_of::<WlKeyboardListener>(), 48);
        assert_eq!(WL_SEAT_MAX_VERSION, 8);
        assert_eq!(11u32.min(WL_SEAT_MAX_VERSION), 8);
        assert_eq!(5u32.min(WL_SEAT_MAX_VERSION), 5);
        assert_eq!(3u32.min(WL_SEAT_MAX_VERSION), 3);
    }

    #[test]
    fn wayland_protocol_unstable_pointer_interfaces_match_xml_v1() {
        assert_eq!(core::mem::size_of::<ZwpRelativePointerListener>(), 8);
        assert_eq!(core::mem::size_of::<ZwpLockedPointerListener>(), 16);
        assert_eq!(core::mem::size_of::<ZwpConfinedPointerListener>(), 16);
        assert_eq!(ZWP_PTR_CONSTRAINTS_CONFINE_POINTER, 2);
        assert_eq!(ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT, 1);
        assert_eq!(ZWP_CONFINED_PTR_DESTROY, 0);
        assert_eq!(ZWP_CONFINED_PTR_SET_REGION, 1);
        let null_iface = core::ptr::null::<WlInterface>();
        let unstable = UnstablePointerInterfaces::build(null_iface, null_iface);
        // SAFETY: Pointer berasal dari `UnstablePointerInterfaces::build` yang hidup `'static`.
        unsafe {
            assert_eq!((*unstable.relative_pointer_manager).version, 1);
            assert_eq!((*unstable.relative_pointer_manager).method_count, 2);
            assert_eq!((*unstable.relative_pointer).version, 1);
            assert_eq!((*unstable.relative_pointer).event_count, 1);
            let rel_sig =
                core::ffi::CStr::from_ptr((*(*unstable.relative_pointer).events).signature);
            assert_eq!(rel_sig.to_bytes(), b"uuffff");

            assert_eq!((*unstable.pointer_constraints).version, 1);
            assert_eq!((*unstable.pointer_constraints).method_count, 3);
            let lock_sig = core::ffi::CStr::from_ptr(
                (*(*unstable.pointer_constraints).methods.add(1)).signature,
            );
            assert_eq!(lock_sig.to_bytes(), b"noo?ou");
            let confine_sig = core::ffi::CStr::from_ptr(
                (*(*unstable.pointer_constraints).methods.add(2)).signature,
            );
            assert_eq!(confine_sig.to_bytes(), b"noo?ou");

            assert_eq!((*unstable.locked_pointer).version, 1);
            assert_eq!((*unstable.locked_pointer).event_count, 2);
            assert_eq!((*unstable.locked_pointer).method_count, 3);
            let hint_sig =
                core::ffi::CStr::from_ptr((*(*unstable.locked_pointer).methods.add(1)).signature);
            assert_eq!(hint_sig.to_bytes(), b"ff");

            assert_eq!((*unstable.confined_pointer).version, 1);
            assert_eq!((*unstable.confined_pointer).method_count, 2);
            assert_eq!((*unstable.confined_pointer).event_count, 2);
        }
    }

    #[test]
    fn wayland_protocol_scaling_and_fullscreen_interfaces_match_xml_v1() {
        assert_eq!(XDG_TOPLEVEL_SET_FULLSCREEN, 11);
        assert_eq!(XDG_TOPLEVEL_UNSET_FULLSCREEN, 12);
        assert_eq!(WP_VIEWPORTER_DESTROY, 0);
        assert_eq!(WP_VIEWPORTER_GET_VIEWPORT, 1);
        assert_eq!(WP_VIEWPORT_DESTROY, 0);
        assert_eq!(WP_VIEWPORT_SET_DESTINATION, 2);
        assert_eq!(WP_FRACTIONAL_SCALE_MGR_DESTROY, 0);
        assert_eq!(WP_FRACTIONAL_SCALE_MGR_GET, 1);
        assert_eq!(WP_FRACTIONAL_SCALE_DESTROY, 0);
        assert_eq!(core::mem::size_of::<WpFractionalScaleListener>(), 8);

        let null_iface = core::ptr::null::<WlInterface>();
        let scaling = ScalingInterfaces::build(null_iface);
        // SAFETY: Pointer berasal dari `ScalingInterfaces::build` yang hidup `'static`.
        unsafe {
            assert_eq!((*scaling.viewporter).version, 1);
            assert_eq!((*scaling.viewporter).method_count, 2);
            assert_eq!((*scaling.viewporter).event_count, 0);
            let get_vp_sig =
                core::ffi::CStr::from_ptr((*(*scaling.viewporter).methods.add(1)).signature);
            assert_eq!(get_vp_sig.to_bytes(), b"no");

            assert_eq!((*scaling.viewport).version, 1);
            assert_eq!((*scaling.viewport).method_count, 3);
            assert_eq!((*scaling.viewport).event_count, 0);
            let set_dst_sig =
                core::ffi::CStr::from_ptr((*(*scaling.viewport).methods.add(2)).signature);
            assert_eq!(set_dst_sig.to_bytes(), b"ii");

            assert_eq!((*scaling.fractional_scale_manager).version, 1);
            assert_eq!((*scaling.fractional_scale_manager).method_count, 2);
            assert_eq!((*scaling.fractional_scale_manager).event_count, 0);
            let get_fs_sig = core::ffi::CStr::from_ptr(
                (*(*scaling.fractional_scale_manager).methods.add(1)).signature,
            );
            assert_eq!(get_fs_sig.to_bytes(), b"no");

            assert_eq!((*scaling.fractional_scale).version, 1);
            assert_eq!((*scaling.fractional_scale).method_count, 1);
            assert_eq!((*scaling.fractional_scale).event_count, 1);
            let pref_sig =
                core::ffi::CStr::from_ptr((*(*scaling.fractional_scale).events).signature);
            assert_eq!(pref_sig.to_bytes(), b"u");
        }
    }

    #[test]
    fn wayland_protocol_cursor_shape_interfaces_match_xml_v1() {
        assert_eq!(WL_POINTER_SET_CURSOR, 0);
        assert_eq!(WP_CURSOR_SHAPE_MGR_DESTROY, 0);
        assert_eq!(WP_CURSOR_SHAPE_MGR_GET_POINTER, 1);
        assert_eq!(WP_CURSOR_SHAPE_DEV_DESTROY, 0);
        assert_eq!(WP_CURSOR_SHAPE_DEV_SET_SHAPE, 1);
        assert_eq!(WP_CURSOR_SHAPE_DEFAULT, 1);

        let null_iface = core::ptr::null::<WlInterface>();
        let cs = CursorShapeInterfaces::build(null_iface);
        // SAFETY: Pointer berasal dari `CursorShapeInterfaces::build` yang hidup `'static`.
        unsafe {
            assert_eq!((*cs.manager).version, 1);
            assert_eq!((*cs.manager).method_count, 3);
            assert_eq!((*cs.manager).event_count, 0);
            let get_ptr_sig = core::ffi::CStr::from_ptr((*(*cs.manager).methods.add(1)).signature);
            assert_eq!(get_ptr_sig.to_bytes(), b"no");

            assert_eq!((*cs.device).version, 1);
            assert_eq!((*cs.device).method_count, 2);
            assert_eq!((*cs.device).event_count, 0);
            let set_shape_sig = core::ffi::CStr::from_ptr((*(*cs.device).methods.add(1)).signature);
            assert_eq!(set_shape_sig.to_bytes(), b"uu");
        }
    }

    #[test]
    fn wayland_protocol_shm_interfaces_and_cursor_shapes_match_xml() {
        assert_eq!(WL_SHM_CREATE_POOL, 0);
        assert_eq!(WL_SHM_RELEASE, 1);
        assert_eq!(WL_SHM_POOL_CREATE_BUFFER, 0);
        assert_eq!(WL_SHM_POOL_DESTROY, 1);
        assert_eq!(WL_BUFFER_DESTROY, 0);
        assert_eq!(WL_SURFACE_ATTACH, 1);
        assert_eq!(WL_SURFACE_DAMAGE, 2);
        assert_eq!(WL_SURFACE_SET_BUFFER_SCALE, 8);
        assert_eq!(WL_SURFACE_DAMAGE_BUFFER, 9);
        assert_eq!(core::mem::size_of::<WlBufferListener>(), 8);
        assert_eq!(WP_CURSOR_SHAPE_DEFAULT, 1);
        assert_eq!(WP_CURSOR_SHAPE_HELP, 3);
        assert_eq!(WP_CURSOR_SHAPE_POINTER, 4);
        assert_eq!(WP_CURSOR_SHAPE_PROGRESS, 5);
        assert_eq!(WP_CURSOR_SHAPE_WAIT, 6);
        assert_eq!(WP_CURSOR_SHAPE_CROSSHAIR, 8);
        assert_eq!(WP_CURSOR_SHAPE_TEXT, 9);
        assert_eq!(WP_CURSOR_SHAPE_NOT_ALLOWED, 15);
        assert_eq!(WP_CURSOR_SHAPE_EW_RESIZE, 26);
        assert_eq!(WP_CURSOR_SHAPE_NS_RESIZE, 27);
        assert_eq!(WP_CURSOR_SHAPE_NESW_RESIZE, 28);
        assert_eq!(WP_CURSOR_SHAPE_NWSE_RESIZE, 29);
        assert_eq!(WP_CURSOR_SHAPE_ALL_SCROLL, 32);
    }
}
