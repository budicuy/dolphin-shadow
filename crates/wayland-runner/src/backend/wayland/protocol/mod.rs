// Copyright (c) budicuy by dolphin developer 2026
//! Konstanta opcode, loader protokol dinamis, dan re-export interface Wayland.

mod interfaces;
mod listeners;
#[cfg(test)]
mod tests;

pub use interfaces::*;
pub use listeners::*;

use core::ffi::{c_char, c_int, c_void};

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
/// Opcode `wl_subcompositor.destroy` (since v1).
pub const WL_SUBCOMPOSITOR_DESTROY: u32 = 0;
/// Opcode `wl_subcompositor.get_subsurface` (since v1).
pub const WL_SUBCOMPOSITOR_GET_SUBSURFACE: u32 = 1;
/// Opcode `wl_subsurface.destroy` (since v1).
pub const WL_SUBSURFACE_DESTROY: u32 = 0;
/// Opcode `wl_subsurface.set_position` (since v1).
pub const WL_SUBSURFACE_SET_POSITION: u32 = 1;
/// Opcode `wl_subsurface.place_above` (since v1).
pub const WL_SUBSURFACE_PLACE_ABOVE: u32 = 2;
/// Opcode `wl_subsurface.set_desync` (since v1).
pub const WL_SUBSURFACE_SET_DESYNC: u32 = 5;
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
/// Opcode `xdg_toplevel.set_parent`.
pub const XDG_TOPLEVEL_SET_PARENT: u32 = 1;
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

