// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `crypt32.dll` (24 simbol + CA bundle Linux + `CryptoVerifier`) & `wintrust.dll` (`STUB_WINTRUST=1`).

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::cert_pem::parse_pem_certificates;
use windows_runtime::nt_types::ModuleHandle;
use windows_runtime::unicode::utf8_to_utf16le;

use crate::define_traced_stub;
use crate::sync_primitives::FutexLock;
use crate::syscall::{FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read};
use crate::traced_stub::StubReturnKind;

/// Handle sintetis modul builtin `crypt32.dll`.
pub const BUILTIN_CRYPT32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000B);
/// Handle sintetis modul builtin `wintrust.dll`.
pub const BUILTIN_WINTRUST_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000C);

/// CryptoVerifier - Hook verifikasi rantai X.509 opsional (diinjeksi `wayland-runner` via `libcrypto`).
pub trait CryptoVerifier: Send + Sync {
    /// verify_der_chain - Memvalidasi sertifikat leaf DER terhadap root CA DER sistem.
    fn verify_der_chain(&self, leaf_der: &[u8], roots_der: &[Vec<u8>]) -> bool;
}

/// CatalogInfoLayout - Struct ABI `CATALOG_INFO` Win64 (524 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CatalogInfoLayout {
    /// Ukuran struct (`524`).
    pub cb_struct: u32,
    /// Path file katalog UTF-16LE (`MAX_PATH = 260`).
    pub wsz_catalog_file: [u16; 260],
}

impl Default for CatalogInfoLayout {
    fn default() -> Self {
        Self {
            cb_struct: 524,
            wsz_catalog_file: [0u16; 260],
        }
    }
}

const _: () = assert!(core::mem::size_of::<CatalogInfoLayout>() == 524);

static STUB_WINTRUST_ENABLED: AtomicBool = AtomicBool::new(false);
static CRYPTO_VERIFIER: FutexLock<Option<&'static dyn CryptoVerifier>> = FutexLock::new(None);
static NEXT_STORE_HANDLE: AtomicU64 = AtomicU64::new(0xA000_0001);

/// set_stub_wintrust_enabled - Mengaktifkan/menonaktifkan flag opt-in `STUB_WINTRUST=1`.
pub fn set_stub_wintrust_enabled(enabled: bool) {
    STUB_WINTRUST_ENABLED.store(enabled, Ordering::Release);
}

/// set_crypto_verifier - Memasang hook `CryptoVerifier` berbasis `libcrypto`.
pub fn set_crypto_verifier(verifier: Option<&'static dyn CryptoVerifier>) {
    *CRYPTO_VERIFIER.lock() = verifier;
}

fn read_file_raw(path_nul: &[u8]) -> Option<Vec<u8>> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let size = usize::try_from(sys_fstat_size(fd).ok()?).ok()?;
    let mut out = alloc::vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        let Some(tail) = out.get_mut(off..) else {
            break;
        };
        match sys_read(fd, tail) {
            Ok(0) => {
                out.truncate(off);
                break;
            }
            Ok(n) => off = off.saturating_add(n),
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        }
    }
    let _ = sys_close(fd);
    Some(out)
}

/// load_system_ca_der_certs - Membaca & men-decode bundle CA sistem Linux menjadi daftar DER.
pub fn load_system_ca_der_certs() -> Vec<Vec<u8>> {
    let candidates: [&[u8]; 3] = [
        b"/etc/ssl/certs/ca-certificates.crt\0",
        b"/etc/pki/tls/certs/ca-bundle.crt\0",
        b"/etc/ssl/ca-bundle.pem\0",
    ];
    for path in candidates {
        if let Some(bytes) = read_file_raw(path)
            && let Ok(text) = core::str::from_utf8(&bytes)
            && let Ok(certs) = parse_pem_certificates(text)
            && !certs.is_empty()
        {
            return certs;
        }
    }
    Vec::new()
}

// --- `crypt32.dll` (24 simbol) ---

struct CertStoreState {
    handle: u64,
    certs: Vec<Vec<u8>>,
}

static CERT_STORES: FutexLock<Vec<CertStoreState>> = FutexLock::new(Vec::new());

extern "win64" fn crypt32_open_system_store_w(_prov: u64, _name: *const u16) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    let certs = load_system_ca_der_certs();
    CERT_STORES.lock().push(CertStoreState { handle, certs });
    handle
}

extern "win64" fn crypt32_open_system_store_a(_prov: u64, _name: *const u8) -> u64 {
    crypt32_open_system_store_w(0, core::ptr::null())
}

extern "win64" fn crypt32_open_store(
    _provider: u64,
    _encoding: u32,
    _crypt_prov: u64,
    _flags: u32,
    _para: u64,
) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    CERT_STORES.lock().push(CertStoreState {
        handle,
        certs: Vec::new(),
    });
    handle
}

extern "win64" fn crypt32_close_store(store: u64, _flags: u32) -> i32 {
    CERT_STORES.lock().retain(|s| s.handle != store);
    1
}

extern "win64" fn crypt32_add_encoded_cert(
    store: u64,
    _encoding: u32,
    pb_encoded: *const u8,
    cb_encoded: u32,
    _disp: u32,
    _ctx_out: *mut u64,
) -> i32 {
    if pb_encoded.is_null() || cb_encoded == 0 {
        return 0;
    }
    let len = usize::try_from(cb_encoded).unwrap_or(0);
    // SAFETY: `pb_encoded` readable sepanjang `len` byte.
    let slice = unsafe { core::slice::from_raw_parts(pb_encoded, len) };
    let mut stores = CERT_STORES.lock();
    let Some(st) = stores.iter_mut().find(|s| s.handle == store) else {
        return 0;
    };
    st.certs.push(slice.to_vec());
    1
}

extern "win64" fn crypt32_get_cert_chain(
    _engine: u64,
    _ctx: u64,
    _time: u64,
    _additional: u64,
    _para: u64,
    _flags: u32,
    _res: u64,
    chain_out: *mut u64,
) -> i32 {
    let _ = &CRYPTO_VERIFIER;
    if !chain_out.is_null() {
        // SAFETY: `chain_out` non-null writable 8 byte.
        unsafe { chain_out.write(0) };
    }
    0
}

define_traced_stub!(c32_stub_dup, "crypt32.dll", "CertDuplicateCertificateContext", StubReturnKind::Zero);
define_traced_stub!(c32_stub_enum, "crypt32.dll", "CertEnumCertificatesInStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_find, "crypt32.dll", "CertFindCertificateInStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_free_chain, "crypt32.dll", "CertFreeCertificateChain", StubReturnKind::Zero);
define_traced_stub!(c32_stub_free_ctx, "crypt32.dll", "CertFreeCertificateContext", StubReturnKind::One);
define_traced_stub!(c32_stub_prop, "crypt32.dll", "CertGetCertificateContextProperty", StubReturnKind::Zero);
define_traced_stub!(c32_stub_eku, "crypt32.dll", "CertGetEnhancedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_iku, "crypt32.dll", "CertGetIntendedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_a, "crypt32.dll", "CertGetNameStringA", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_w, "crypt32.dll", "CertGetNameStringW", StubReturnKind::Zero);
define_traced_stub!(c32_stub_subj, "crypt32.dll", "CertGetSubjectCertificateFromStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_str, "crypt32.dll", "CertNameToStrW", StubReturnKind::Zero);
define_traced_stub!(c32_stub_verify_policy, "crypt32.dll", "CertVerifyCertificateChainPolicy", StubReturnKind::Zero);
define_traced_stub!(c32_stub_decode, "crypt32.dll", "CryptDecodeObject", StubReturnKind::Zero);
define_traced_stub!(c32_stub_msg_close, "crypt32.dll", "CryptMsgClose", StubReturnKind::One);
define_traced_stub!(c32_stub_msg_param, "crypt32.dll", "CryptMsgGetParam", StubReturnKind::Zero);
define_traced_stub!(c32_stub_query_obj, "crypt32.dll", "CryptQueryObject", StubReturnKind::Zero);
define_traced_stub!(c32_stub_unprot, "crypt32.dll", "CryptUnprotectMemory", StubReturnKind::Zero);

/// resolve_crypt32_symbol - Resolver modul builtin `crypt32.dll` (24 simbol).
pub fn resolve_crypt32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CertOpenSystemStoreW" => (crypt32_open_system_store_w as *const ()).addr(),
        "CertOpenSystemStoreA" => (crypt32_open_system_store_a as *const ()).addr(),
        "CertOpenStore" => (crypt32_open_store as *const ()).addr(),
        "CertCloseStore" => (crypt32_close_store as *const ()).addr(),
        "CertAddEncodedCertificateToStore" => (crypt32_add_encoded_cert as *const ()).addr(),
        "CertGetCertificateChain" => (crypt32_get_cert_chain as *const ()).addr(),
        "CertDuplicateCertificateContext" => (c32_stub_dup as *const ()).addr(),
        "CertEnumCertificatesInStore" => (c32_stub_enum as *const ()).addr(),
        "CertFindCertificateInStore" => (c32_stub_find as *const ()).addr(),
        "CertFreeCertificateChain" => (c32_stub_free_chain as *const ()).addr(),
        "CertFreeCertificateContext" => (c32_stub_free_ctx as *const ()).addr(),
        "CertGetCertificateContextProperty" => (c32_stub_prop as *const ()).addr(),
        "CertGetEnhancedKeyUsage" => (c32_stub_eku as *const ()).addr(),
        "CertGetIntendedKeyUsage" => (c32_stub_iku as *const ()).addr(),
        "CertGetNameStringA" => (c32_stub_name_a as *const ()).addr(),
        "CertGetNameStringW" => (c32_stub_name_w as *const ()).addr(),
        "CertGetSubjectCertificateFromStore" => (c32_stub_subj as *const ()).addr(),
        "CertNameToStrW" => (c32_stub_name_str as *const ()).addr(),
        "CertVerifyCertificateChainPolicy" => (c32_stub_verify_policy as *const ()).addr(),
        "CryptDecodeObject" => (c32_stub_decode as *const ()).addr(),
        "CryptMsgClose" => (c32_stub_msg_close as *const ()).addr(),
        "CryptMsgGetParam" => (c32_stub_msg_param as *const ()).addr(),
        "CryptQueryObject" => (c32_stub_query_obj as *const ()).addr(),
        "CryptUnprotectMemory" => (c32_stub_unprot as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wintrust.dll` (9 simbol + opt-in `STUB_WINTRUST=1`) ---

extern "win64" fn wintrust_enum_catalog_from_hash(
    _admin: u64,
    _hash: *const u8,
    _hash_len: u32,
    _flags: u32,
    _prev: *mut u64,
) -> u64 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        1 // (HCATINFO)1
    } else {
        0
    }
}

extern "win64" fn wintrust_release_catalog_context(_admin: u64, _cat_info: u64, _flags: u32) -> i32 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

extern "win64" fn wintrust_catalog_info_from_context(
    _cat_info: u64,
    info_out: *mut CatalogInfoLayout,
    _flags: u32,
) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !info_out.is_null() {
        let mut info = CatalogInfoLayout::default();
        let wide = utf8_to_utf16le(r"C:\windows\system32\catroot\stub.cat");
        let n = wide.len().min(259);
        info.wsz_catalog_file[..n].copy_from_slice(&wide[..n]);
        // SAFETY: `info_out` non-null writable 524 byte.
        unsafe { info_out.write(info) };
    }
    1
}

extern "win64" fn wintrust_acquire_context(admin_out: *mut u64, _subsys: u64, _flags: u32) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !admin_out.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { admin_out.write(1) };
    }
    1
}

extern "win64" fn wintrust_release_context(_admin: u64, _flags: u32) -> i32 {
    i32::from(STUB_WINTRUST_ENABLED.load(Ordering::Acquire))
}

extern "win64" fn wintrust_calc_hash(
    _file: u64,
    hash_len: *mut u32,
    hash_out: *mut u8,
    _flags: u32,
) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !hash_len.is_null() {
        // SAFETY: `hash_len` sudah dicek non-null dan valid dibaca/ditulis 4 byte oleh ABI Win64.
        let cap = unsafe { hash_len.read() };
        // SAFETY: `hash_len` sudah dicek non-null dan valid ditulis 4 byte oleh ABI Win64.
        unsafe { hash_len.write(20) };
        if !hash_out.is_null() && cap >= 20 {
            // SAFETY: `hash_out` writable 20 byte.
            unsafe { core::ptr::write_bytes(hash_out, 0xAA, 20) };
        }
    }
    1
}

define_traced_stub!(wt_stub_signer, "wintrust.dll", "WTHelperGetProvSignerFromChain", StubReturnKind::Zero);
define_traced_stub!(wt_stub_prov_data, "wintrust.dll", "WTHelperProvDataFromStateData", StubReturnKind::Zero);
define_traced_stub!(wt_stub_verify_trust, "wintrust.dll", "WinVerifyTrust", StubReturnKind::Hresult(0x800B_0100));

/// resolve_wintrust_symbol - Resolver modul builtin `wintrust.dll` (9 simbol).
pub fn resolve_wintrust_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CryptCATAdminEnumCatalogFromHash" => (wintrust_enum_catalog_from_hash as *const ()).addr(),
        "CryptCATAdminReleaseCatalogContext" => (wintrust_release_catalog_context as *const ()).addr(),
        "CryptCATCatalogInfoFromContext" => (wintrust_catalog_info_from_context as *const ()).addr(),
        "CryptCATAdminAcquireContext" => (wintrust_acquire_context as *const ()).addr(),
        "CryptCATAdminReleaseContext" => (wintrust_release_context as *const ()).addr(),
        "CryptCATAdminCalcHashFromFileHandle" => (wintrust_calc_hash as *const ()).addr(),
        "WTHelperGetProvSignerFromChain" => (wt_stub_signer as *const ()).addr(),
        "WTHelperProvDataFromStateData" => (wt_stub_prov_data as *const ()).addr(),
        "WinVerifyTrust" => (wt_stub_verify_trust as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;

    use super::*;

    #[test]
    fn crypt32_loads_system_ca_bundle_and_wintrust_honors_opt_in_flag() {
        let registry = SymbolRegistry::wave_three_b();
        for entry in registry.entries() {
            if entry.library == "crypt32.dll" {
                assert!(
                    resolve_crypt32_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing crypt32.dll!{}",
                    entry.name
                );
            } else if entry.library == "wintrust.dll" {
                assert!(
                    resolve_wintrust_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing wintrust.dll!{}",
                    entry.name
                );
            }
        }
        let certs = load_system_ca_der_certs();
        assert!(!certs.is_empty(), "expected system CA certificates loaded");

        set_stub_wintrust_enabled(false);
        assert_eq!(
            wintrust_enum_catalog_from_hash(0, core::ptr::null(), 0, 0, core::ptr::null_mut()),
            0
        );
        set_stub_wintrust_enabled(true);
        assert_eq!(
            wintrust_enum_catalog_from_hash(0, core::ptr::null(), 0, 0, core::ptr::null_mut()),
            1
        );
        let mut info = CatalogInfoLayout::default();
        assert_eq!(wintrust_catalog_info_from_context(1, &mut info, 0), 1);
        assert_ne!(info.wsz_catalog_file[0], 0);
        assert_eq!(wintrust_release_catalog_context(0, 1, 0), 1);
        set_stub_wintrust_enabled(false);
    }
}
