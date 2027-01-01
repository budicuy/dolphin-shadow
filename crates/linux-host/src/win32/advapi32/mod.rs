// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem `advapi32.dll`: registry, keamanan/ACL, token, CryptoAPI warisan, SCM, dan `DeviceIoControl`.

pub(crate) mod security_etw;
pub(crate) mod dxvk_base;
pub mod registry_api;
pub mod registry_store;
pub mod scm;
pub(crate) mod scm_ctrl;
pub mod security_sd;
#[cfg(test)]
mod tests_dxvk;
#[cfg(test)]
mod tests_registry;
#[cfg(test)]
mod tests_scm;
#[cfg(test)]
mod tests_token;
pub mod token_crypto;

pub use dxvk_base::{
    BUILTIN_ADVAPI32_HANDLE, BUILTIN_SETUPAPI_HANDLE, BUILTIN_VERSION_HANDLE, handler_address,
    resolve_advapi32_symbol, resolve_setupapi_symbol, resolve_version_symbol,
};
pub(crate) use token_crypto::resolve_token_crypto_symbol;
pub use registry_api::resolve_advapi32_ext_symbol;
pub use registry_store::configure_registry_backing_file;
pub use token_crypto::{close_token_handle, is_process_elevated, is_token_handle, set_process_elevated};
