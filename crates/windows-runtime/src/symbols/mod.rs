// Copyright (c) budicuy by dolphin developer 2026
//! Katalog simbol Win64, forwarding API-set, dan auditor impor PE32+ `#![no_std]`.

mod aliases;
mod catalog_base;
mod catalog_browser_gui;
mod catalog_crt_plugins;
mod catalog_graphics;
mod catalog_input_xinput;
mod catalog_net_media;
mod catalog_os_core;
mod catalog_sdk_crypto;
mod catalog_system_compat;
mod registry;
#[cfg(test)]
mod tests;
mod types;

pub use aliases::canonicalize_library_name;
pub use catalog_base::{CRT_CORE_SYMBOLS, MINIMAL_SYMBOLS, SEH_CORE_SYMBOLS, THREADS_VM_SYMBOLS};
pub use catalog_graphics::{DXVK_PREP_SYMBOLS, GRAPHICS_BASE_SYMBOLS};
pub use registry::{
    CRT_PLUGINS_SYMBOLS, FULL_ALL_ORDINALS, FULL_SYMBOLS, INPUT_XINPUT_ALL_ORDINALS,
    INPUT_XINPUT_SYMBOLS, LOADER_EXT_SYMBOLS, NET_MEDIA_ALL_ORDINALS, NET_MEDIA_SYMBOLS,
    OS_CORE_SYMBOLS, SDK_CRYPTO_ALL_ORDINALS, SDK_CRYPTO_SYMBOLS, SYSTEM_COMPAT_ALL_ORDINALS,
    SYSTEM_COMPAT_SYMBOLS, SymbolRegistry,
};
pub use types::{
    AuditedSymbol, BUNDLED_SIDECAR_DLLS, ImportAuditReport, OrdinalSymbolEntry, SymbolEntry,
    SymbolId, SymbolStatus, is_bundled_sidecar_dll,
};
