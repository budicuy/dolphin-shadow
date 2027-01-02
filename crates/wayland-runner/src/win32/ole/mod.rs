// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem COM/OLE/WASAPI: `ole32.dll`, `oleaut32.dll`, dan `mmdevapi`.

mod audio_render;
pub(crate) mod com_base;
mod hglobal_stream;
mod oleaut32;
#[cfg(test)]
mod tests;
mod wasapi;
mod wasapi_services;

use audio_render::*;
pub use oleaut32::{resolve_ole32_symbol, resolve_oleaut32_symbol};
#[cfg(test)]
use oleaut32::*;
pub use wasapi::{BUILTIN_OLE32_HANDLE, BUILTIN_OLEAUT32_HANDLE};
use wasapi::*;
use wasapi_services::*;
