// Copyright (c) budicuy by dolphin developer 2026
//! DLL pendukung kecil & thin stubs terkelompok (`winmm`, `secur32`, `cfgmgr32`, `desktop_stubs`, `system_stubs`).

pub mod aux_dlls;
pub mod cfgmgr32;
pub mod desktop_stubs;
pub mod os_support;
pub mod os_support_net;
pub mod os_support_dbghelp;
pub mod pdh;
pub mod secur32;
pub mod system_stubs;
#[cfg(test)]
mod tests;
pub mod winmm;

pub use cfgmgr32::{BUILTIN_CFGMGR32_HANDLE, resolve_cfgmgr32_symbol};
pub use desktop_stubs::*;
pub use os_support::*;
pub use pdh::{BUILTIN_PDH_HANDLE, resolve_pdh_symbol};
pub use secur32::{
    BUILTIN_SECUR32_HANDLE, BUILTIN_SECURITY_HANDLE, resolve_secur32_symbol,
};
pub use system_stubs::*;
pub use winmm::{BUILTIN_WINMM_HANDLE, resolve_winmm_symbol};
