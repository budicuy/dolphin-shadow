// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `pdh.rs`.

use super::*;
use portable_executable::SymbolLookup;

#[test]
fn pdh_query_lifecycle_open_add_collect_format_close_succeeds() {
    let mut query = 0u64;
    assert_eq!(
        pdh_open_query_w(core::ptr::null(), 0, &mut query),
        ERROR_SUCCESS
    );
    assert_ne!(query, 0);

    let path = [b'\\' as u16, 0];
    let mut counter = 0u64;
    assert_eq!(
        pdh_add_english_counter_w(query, path.as_ptr(), 0, &mut counter),
        ERROR_SUCCESS
    );
    assert_ne!(counter, 0);
    assert_eq!(pdh_collect_query_data(query), ERROR_SUCCESS);

    let mut value_type = 99u32;
    let mut fmt_val = PdhFmtCounterValue {
        c_status: 99,
        _pad: 0,
        value_u64: 0xDEAD_BEEF,
    };
    assert_eq!(
        pdh_get_formatted_counter_value(counter, 0x200, &mut value_type, &mut fmt_val),
        ERROR_SUCCESS
    );
    assert_eq!(fmt_val.c_status, 0);
    assert_eq!(fmt_val.value_u64, 0);
    assert_eq!(value_type, 0);
    assert_eq!(pdh_close_query(query), ERROR_SUCCESS);
}

#[test]
fn pdh_enum_object_items_w_two_call_sizing_returns_more_data_then_empty_multi_sz() {
    let obj = [b'P' as u16, 0];
    let mut counter_len = 0u32;
    let mut instance_len = 0u32;
    assert_eq!(
        pdh_enum_object_items_w(
            core::ptr::null(),
            core::ptr::null(),
            obj.as_ptr(),
            core::ptr::null_mut(),
            &mut counter_len,
            core::ptr::null_mut(),
            &mut instance_len,
            100,
            0,
        ),
        PDH_MORE_DATA
    );
    assert_eq!(counter_len, 2);
    assert_eq!(instance_len, 2);

    let mut counter_buf = [0xFFFFu16; 2];
    let mut instance_buf = [0xFFFFu16; 2];
    assert_eq!(
        pdh_enum_object_items_w(
            core::ptr::null(),
            core::ptr::null(),
            obj.as_ptr(),
            counter_buf.as_mut_ptr(),
            &mut counter_len,
            instance_buf.as_mut_ptr(),
            &mut instance_len,
            100,
            0,
        ),
        ERROR_SUCCESS
    );
    assert_eq!(counter_buf, [0, 0]);
    assert_eq!(instance_buf, [0, 0]);
}

#[test]
fn pdh_invalid_args_and_unknown_symbol_return_error_codes() {
    assert_eq!(
        pdh_open_query_w(core::ptr::null(), 0, core::ptr::null_mut()),
        PDH_INVALID_ARGUMENT
    );
    let mut counter = 0u64;
    assert_eq!(
        pdh_add_english_counter_w(1, core::ptr::null(), 0, &mut counter),
        PDH_INVALID_ARGUMENT
    );
    assert_eq!(
        pdh_add_english_counter_w(1, [0u16].as_ptr(), 0, core::ptr::null_mut()),
        PDH_INVALID_ARGUMENT
    );
    assert_eq!(
        pdh_add_english_counter_w(0, [0u16].as_ptr(), 0, &mut counter),
        PDH_INVALID_HANDLE
    );
    assert_eq!(
        pdh_get_formatted_counter_value(
            1,
            0x200,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ),
        PDH_INVALID_ARGUMENT
    );
    assert_eq!(pdh_close_query(0), PDH_INVALID_HANDLE);
    assert_eq!(pdh_collect_query_data(0), PDH_INVALID_HANDLE);
    assert!(resolve_pdh_symbol(SymbolLookup::Name("PdhOpenQueryW")).is_some());
    assert!(resolve_pdh_symbol(SymbolLookup::Name("PdhAddEnglishCounterW")).is_some());
    assert!(resolve_pdh_symbol(SymbolLookup::Name("PdhCollectQueryData")).is_some());
    assert!(resolve_pdh_symbol(SymbolLookup::Name("PdhGetFormattedCounterValue")).is_some());
    assert!(resolve_pdh_symbol(SymbolLookup::Name("PdhEnumObjectItemsW")).is_some());
    assert!(resolve_pdh_symbol(SymbolLookup::Name("PdhCloseQuery")).is_some());
    assert_eq!(
        resolve_pdh_symbol(SymbolLookup::Name("NonExistentPdhFn")),
        None
    );
    assert_eq!(resolve_pdh_symbol(SymbolLookup::Ordinal(1)), None);
}
