// Copyright (c) budicuy by dolphin developer 2026
//! Backend protokol dan klien Wayland dinamis (`dlopen`).

mod clipboard;
mod connection;
mod cursor_cache;
mod display_pump;
mod globals;
mod input_listeners;
mod pointer_constraints;
pub mod protocol;
mod scale;
mod shm_subsurface;
#[cfg(test)]
mod tests;
mod window;

use clipboard::*;
use cursor_cache::*;
use globals::*;
use input_listeners::*;
pub use scale::{
    FractionalScale120, WaylandInputEvent, logical_coord_to_physical, physical_to_logical_dim,
};
use scale::*;
pub use window::{WaylandConnection, WaylandWindowHandle};
use window::*;
