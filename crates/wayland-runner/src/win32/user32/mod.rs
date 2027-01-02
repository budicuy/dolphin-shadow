// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem `user32.dll`: jendela, pesan, input, kursor, clipboard, display, dan sinkronisasi Wayland.

mod abi;
mod clipboard_timer;
mod controls;
mod cursor_sync;
mod dialog;
mod display_spi;
mod compat_ext;
mod dispatch;
mod input_cursor;
mod keyboard;
mod message_pump;
mod overlay_ipc;
mod scroll;
mod state;
mod stubs;
mod wayland_pump;
mod window;
mod window_props;
mod window_ipc;
#[cfg(test)]
mod tests;

use abi::*;
use clipboard_timer::*;
use cursor_sync::*;
use display_spi::*;
pub use dispatch::resolve_user32_symbol;
use dispatch::*;
use input_cursor::*;
use keyboard::*;
use message_pump::*;
pub use state::pump_wayland_events;
use state::*;
use wayland_pump::*;
use window::*;
pub use linux_host::win32::handles::BUILTIN_USER32_HANDLE;
pub(crate) use abi::{
    RawInputDeviceLayout, RawInputHeaderLayout, RawInputMouseLayout, RawMouseLayout,
};
#[cfg(test)]
pub(crate) use clipboard_timer::create_and_destroy_test_window;
#[cfg(test)]
pub(crate) use tests::lock_user32_test;
pub(crate) use cursor_sync::primary_output_dimensions;
pub(crate) use input_cursor::{
    set_directinput_mouse_exclusive, snapshot_dinput_mouse_keyboard, store_shared_clipboard_utf8,
};
pub(crate) use keyboard::{
    apply_keyboard_state, copy_keyboard_state, map_virtual_key, translate_vk_to_unicode,
};
pub(crate) use message_pump::{release_dc_internal, user32_get_dc};
pub(crate) use state::{
    active_wayland_display_ptr, lookup_wayland_window_ptrs, mark_hwnd_vulkan,
    present_software_window, resolve_paint_target_geometry, window_from_dc_internal,
};
