// Copyright (c) budicuy by dolphin developer 2026
//! Kumpulan unit test subsistem `user32.dll`.



pub(crate) use portable_executable::SymbolLookup;
pub(crate) use smallvec::SmallVec;
pub(crate) use windows_runtime::input::input_fabric::PointerConstraintMode;
pub(crate) use windows_runtime::symbols::SymbolRegistry;
pub(crate) use windows_runtime::input::window_types::{
    MsgLayout, PointLayout, RectLayout, WM_CHAR, WM_INPUT, WM_KEYDOWN,
    WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_QUIT, WindowClassRecord, WindowHandle, WindowRegistry,
};

pub(crate) use crate::backend::input::hub::{
    RawInputPacket,
    RawMousePacket,
};
#[cfg(test)]
pub(crate) use windows_runtime::input::window_types::{MOUSE_MOVE_RELATIVE, RIM_TYPEMOUSE};

pub(crate) use crate::backend::wayland::{
    WaylandConnection, WaylandInputEvent,
    logical_coord_to_physical,
};
pub(crate) use crate::backend::input::xkb::{ModifierFlags, XkbKeyText};


pub(crate) use super::*;

mod cursor_raw;
mod ext;
mod input_kb;
mod window_msg;
