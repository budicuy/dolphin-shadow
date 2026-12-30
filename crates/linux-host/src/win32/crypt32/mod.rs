// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem kriptografi & verifikasi tanda tangan: `crypt32.dll`, `wintrust.dll`, dan `CryptoProvider`.

mod authenticode;
pub mod bcrypt;
mod cert_chain;
mod cert_store;
pub mod provider;
#[cfg(test)]
mod tests;
mod wintrust;

pub use bcrypt::resolve_bcrypt_symbol;
pub use crate::win32::handles::BUILTIN_BCRYPT_HANDLE;
pub use cert_chain::resolve_crypt32_symbol;
#[cfg(test)]
pub(crate) use cert_chain::resolve_crypt32_ext_symbol;
pub(crate) use cert_store::crypt32_add_store_to_collection;
pub use cert_store::{
    BUILTIN_CRYPT32_HANDLE, BUILTIN_WINTRUST_HANDLE, CryptoVerifier, load_system_ca_der_certs,
    set_crypto_verifier, set_stub_wintrust_enabled,
};
pub use provider::{CryptoProvider, CryptoProviderError, resolve_bcrypt_ext_symbol, set_crypto_provider};
pub(crate) use provider::compute_hash_oneshot;
#[cfg(test)]
pub(crate) use tests::CRYPTO_PROVIDER_TEST_LOCK;
pub use wintrust::resolve_wintrust_symbol;
