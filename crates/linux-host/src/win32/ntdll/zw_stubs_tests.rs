// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `zw_stubs.rs`.

use super::*;
use crate::win32::ntdll::resolve_ntdll_symbol;
use portable_executable::SymbolLookup;

#[test]
fn ntdll_zw_exports_all_15_symbols_resolve_and_return_safe_status() {
    for name in ZW_EXPORT_NAMES {
        assert!(
            resolve_ntdll_symbol(SymbolLookup::Name(name)).is_some(),
            "missing ntdll.dll!{name}"
        );
    }
    assert_eq!(ZW_EXPORT_NAMES.len(), 15);
    assert_eq!(
        ntdll_zw_query_virtual_memory(
            u64::MAX,
            0,
            0,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        ),
        STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        ntdll_zw_protect_virtual_memory(
            u64::MAX,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        ),
        STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        ntdll_zw_open_file(core::ptr::null_mut(), 0, core::ptr::null(), core::ptr::null_mut(), 0, 0),
        STATUS_OBJECT_NAME_NOT_FOUND
    );
    assert_eq!(
        ntdll_zw_open_section(core::ptr::null_mut(), 0, core::ptr::null()),
        STATUS_OBJECT_NAME_NOT_FOUND
    );
    assert_eq!(
        ntdll_zw_create_section(
            core::ptr::null_mut(),
            0,
            core::ptr::null(),
            core::ptr::null(),
            0,
            0,
            0,
        ),
        STATUS_NOT_SUPPORTED
    );
    assert_eq!(
        ntdll_zw_map_view_of_section(
            0,
            u64::MAX,
            core::ptr::null_mut(),
            0,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            0,
            0,
        ),
        STATUS_INVALID_HANDLE
    );
    assert_eq!(ntdll_zw_unmap_view_of_section(u64::MAX, 0), STATUS_INVALID_PARAMETER);
    assert_eq!(
        ntdll_zw_query_information_process(u64::MAX, 0, core::ptr::null_mut(), 0, core::ptr::null_mut()),
        STATUS_INFO_LENGTH_MISMATCH
    );
    assert_eq!(ntdll_zw_set_information_process(u64::MAX, 0, core::ptr::null(), 0), 0);
    assert_eq!(
        ntdll_zw_raise_hard_error(0, 0, 0, core::ptr::null(), 0, core::ptr::null_mut()),
        0
    );
}
