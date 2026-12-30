// Copyright (c) budicuy by dolphin developer 2026
//! Verifikasi katalog & `WinVerifyTrust` beserta resolver `wintrust.dll`.

use super::cert_store::*;
use crate::define_traced_stub;

pub(super) extern "win64" fn wintrust_enum_catalog_from_hash(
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

pub(super) extern "win64" fn wintrust_release_catalog_context(_admin: u64, _cat_info: u64, _flags: u32) -> i32 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

pub(super) extern "win64" fn wintrust_catalog_info_from_context(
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

pub(super) extern "win64" fn wintrust_acquire_context(admin_out: *mut u64, _subsys: u64, _flags: u32) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !admin_out.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { admin_out.write(1) };
    }
    1
}

pub(super) extern "win64" fn wintrust_release_context(_admin: u64, _flags: u32) -> i32 {
    i32::from(STUB_WINTRUST_ENABLED.load(Ordering::Acquire))
}

pub(super) extern "win64" fn wintrust_calc_hash(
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
        if !hash_out.is_null() {
            if cap < 20 {
                return 0;
            }
            // SAFETY: `hash_out` writable 20 byte.
            unsafe { core::ptr::write_bytes(hash_out, 0xAA, 20) };
        }
    }
    1
}

pub(super) extern "win64" fn wintrust_win_verify_trust(_hwnd: u64, _action_guid: u64, _data: u64) -> u32 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        0 // ERROR_SUCCESS
    } else {
        0x800B_0100 // TRUST_E_NOSIGNATURE
    }
}

define_traced_stub!(wt_stub_signer, "wintrust.dll", "WTHelperGetProvSignerFromChain", StubReturnKind::Zero);
define_traced_stub!(wt_stub_prov_data, "wintrust.dll", "WTHelperProvDataFromStateData", StubReturnKind::Zero);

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
        "WinVerifyTrust" => (wintrust_win_verify_trust as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

