// Copyright (c) budicuy by dolphin developer 2026
//! Struct listener `#[repr(C)]` untuk Wayland core, `xdg-shell`, pointer constraints, dan scaling.

use std::ffi::{c_char, c_void};
use super::*;

/// XdgToplevelIconManagerListener - Layout ABI listener `xdg_toplevel_icon_manager_v1` v1 (16 byte).
#[repr(C)]
pub struct XdgToplevelIconManagerListener {
    /// Event `icon_size(size)`.
    pub icon_size: unsafe extern "C" fn(data: *mut c_void, mgr: *mut c_void, size: i32),
    /// Event `done()`.
    pub done: unsafe extern "C" fn(data: *mut c_void, mgr: *mut c_void),
}

const _: () = assert!(core::mem::size_of::<XdgToplevelIconManagerListener>() == 16);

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

