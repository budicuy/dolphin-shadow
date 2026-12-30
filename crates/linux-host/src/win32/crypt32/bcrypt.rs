// Copyright (c) budicuy by dolphin developer 2026
//! Resolver dan stub `bcrypt.dll`.

use crate::win32::advapi32::registry_store::*;

// --- `bcrypt.dll` ---

pub(crate) extern "win64" fn bcrypt_gen_random(
    _alg: u64,
    buf: *mut u8,
    len: u32,
    _flags: u32,
) -> u32 {
    if buf.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let n = usize::try_from(len).unwrap_or(0);
    if n == 0 {
        return 0;
    }
    // SAFETY: `buf` writable sepanjang `n`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    if sys_getrandom(slice, 0).is_ok() {
        0
    } else {
        0xC000_0001
    }
}

/// resolve_bcrypt_symbol - Resolver modul builtin `bcrypt.dll` (12 simbol).
pub fn resolve_bcrypt_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "BCryptGenRandom" {
        let addr = (bcrypt_gen_random as *const ()).addr();
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    crate::win32::crypt32::resolve_bcrypt_wave4c_symbol(name)
        .or_else(|| crate::win32::kernel32::ext_a::resolve_bcrypt_wave5a_symbol(name))
}

