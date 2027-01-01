// Copyright (c) budicuy by dolphin developer 2026
//! Keluarga Shell Windows: `shell32.dll` dan `shlwapi.dll`.

pub mod shell32;
pub mod shlwapi;
pub(crate) mod shlwapi_path_reg;

pub use crate::win32::handles::{BUILTIN_SHELL32_HANDLE, BUILTIN_SHLWAPI_HANDLE};
pub use shell32::resolve_shell32_symbol;
pub use shlwapi::resolve_shlwapi_symbol;
