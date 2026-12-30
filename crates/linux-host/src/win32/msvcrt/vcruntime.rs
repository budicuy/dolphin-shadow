// Copyright (c) budicuy by dolphin developer 2026
//! 15 handler `vcruntime140.dll` (`FallbackAfterDisk`).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::runtime::traced_stub::log_traced_stub_once;
use super::*;

// --- 15 handler `vcruntime140.dll` (`FallbackAfterDisk`) ---

pub(crate) extern "win64" fn vcr_c_specific_handler(
    _record: *const u8,
    _frame: u64,
    _ctx: *mut u8,
    _dispatcher: *mut u8,
) -> i32 {
    1 // ExceptionContinueSearch
}

pub(super) extern "win64" fn vcr_cxx_frame_handler3(
    _record: *const u8,
    _frame: u64,
    _ctx: *mut u8,
    _dispatcher: *mut u8,
) -> i32 {
    1 // ExceptionContinueSearch
}

pub(super) extern "win64" fn vcr_cxx_throw_exception(_object: *const u8, _throw_info: *const u8) -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("vcruntime140.dll", "_CxxThrowException", 0, &SEEN);
    msvcrt_abort()
}

pub(super) extern "win64" fn vcr_purecall() -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("vcruntime140.dll", "_purecall", 0, &SEEN);
    msvcrt_abort()
}

pub(super) extern "win64" fn vcr_rt_dynamic_cast(
    _inptr: *const u8,
    _vfdelta: i32,
    _srctype: *const u8,
    _targettype: *const u8,
    _is_ref: i32,
) -> *const u8 {
    core::ptr::null()
}

pub(super) extern "win64" fn vcr_std_exception_copy(_src: *const u8, dst: *mut u8) {
    if !dst.is_null() && !_src.is_null() {
        // SAFETY: `__std_exception_data` berukuran 16 byte (`_What`, `_DoFree`).
        unsafe {
            core::ptr::copy_nonoverlapping(_src, dst, 16);
        }
    }
}

pub(super) extern "win64" fn vcr_std_exception_destroy(data: *mut u8) {
    if !data.is_null() {
        // SAFETY: `__std_exception_data` berukuran 16 byte.
        unsafe {
            core::ptr::write_bytes(data, 0, 16);
        }
    }
}

pub(super) extern "win64" fn vcr_std_terminate() -> ! {
    msvcrt_abort()
}

pub(super) extern "win64" fn vcr_std_type_info_compare(lhs: *const u8, rhs: *const u8) -> i32 {
    if lhs == rhs {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    // Layout `__std_type_info_data` MSVC x64: `_UndecoratedName` (8 byte @ +0), `_DecoratedName` dimulai `?` @ +8.
    let mut idx = 0usize;
    loop {
        // SAFETY: Pemanggil `vcruntime140` menjamin `lhs`/`rhs` adalah `__std_type_info_data` valid berakhiran nol.
        let (a, b) = unsafe { (lhs.byte_add(9 + idx).read(), rhs.byte_add(9 + idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

pub(super) extern "win64" fn vcr_std_type_info_destroy_list(_list: *mut u8) {}

/// resolve_vcruntime140_symbol - Resolver modul builtin `vcruntime140.dll` (15 simbol).
pub fn resolve_vcruntime140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "_CxxThrowException" => (vcr_cxx_throw_exception as *const ()).addr(),
        "__C_specific_handler" => (vcr_c_specific_handler as *const ()).addr(),
        "__CxxFrameHandler3" => (vcr_cxx_frame_handler3 as *const ()).addr(),
        "__RTDynamicCast" => (vcr_rt_dynamic_cast as *const ()).addr(),
        "__std_exception_copy" => (vcr_std_exception_copy as *const ()).addr(),
        "__std_exception_destroy" => (vcr_std_exception_destroy as *const ()).addr(),
        "__std_terminate" => (vcr_std_terminate as *const ()).addr(),
        "__std_type_info_compare" => (vcr_std_type_info_compare as *const ()).addr(),
        "__std_type_info_destroy_list" => (vcr_std_type_info_destroy_list as *const ()).addr(),
        "_purecall" => (vcr_purecall as *const ()).addr(),
        "memchr" => (msvcrt_memchr as *const ()).addr(),
        "memcmp" => (msvcrt_memcmp as *const ()).addr(),
        "memcpy" => (msvcrt_memcpy as *const ()).addr(),
        "memmove" => (msvcrt_memmove as *const ()).addr(),
        "memset" => (msvcrt_memset as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


