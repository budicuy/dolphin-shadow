// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi minimal `pdh.dll` (Performance Data Helper) untuk telemetri CPU/RAM.

use core::sync::atomic::{AtomicU64, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};

pub use crate::win32::handles::BUILTIN_PDH_HANDLE;

const ERROR_SUCCESS: u32 = 0;
const PDH_MORE_DATA: u32 = 0x8000_07D2;
const PDH_INVALID_HANDLE: u32 = 0xC000_0BBC;
const PDH_INVALID_ARGUMENT: u32 = 0xC000_0BBD;
const PDH_SYNTH_HANDLE_BASE: u64 = 0x0000_5044_0000_0001;

static NEXT_PDH_HANDLE: AtomicU64 = AtomicU64::new(PDH_SYNTH_HANDLE_BASE);

/// PdhFmtCounterValue - Representasi ABI `PDH_FMT_COUNTERVALUE` x64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdhFmtCounterValue {
    /// Status validitas sampel (`0` = `ERROR_SUCCESS`).
    pub c_status: u32,
    /// Padding penyelarasan 8-byte sebelum union nilai.
    pub _pad: u32,
    /// Union nilai `longValue` / `doubleValue` / `largeValue` / `AnsiStringValue` (8 byte).
    pub value_u64: u64,
}

const _: () = assert!(core::mem::size_of::<PdhFmtCounterValue>() == 16);
const _: () = assert!(core::mem::offset_of!(PdhFmtCounterValue, c_status) == 0);
const _: () = assert!(core::mem::offset_of!(PdhFmtCounterValue, value_u64) == 8);

fn alloc_pdh_handle() -> u64 {
    NEXT_PDH_HANDLE.fetch_add(1, Ordering::Relaxed)
}

/// pdh_open_query_w - Membuka query PDH sintetis dan menulis handle non-nol ke `query_out`.
pub(super) extern "win64" fn pdh_open_query_w(
    _data_source: *const u16,
    _user_data: u64,
    query_out: *mut u64,
) -> u32 {
    if query_out.is_null() {
        crate::trace_named_call("pdh.dll", "PdhOpenQueryW", u64::from(PDH_INVALID_ARGUMENT));
        return PDH_INVALID_ARGUMENT;
    }
    let handle = alloc_pdh_handle();
    // SAFETY: Pemanggil Win64 menjamin `query_out` non-null dan dapat ditulis 8 byte.
    unsafe { query_out.write_unaligned(handle) };
    crate::trace_named_call("pdh.dll", "PdhOpenQueryW", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

/// pdh_add_english_counter_w - Menambahkan counter sintetis ke query PDH aktif.
pub(super) extern "win64" fn pdh_add_english_counter_w(
    query: u64,
    counter_path: *const u16,
    _user_data: u64,
    counter_out: *mut u64,
) -> u32 {
    if query == 0 {
        crate::trace_named_call(
            "pdh.dll",
            "PdhAddEnglishCounterW",
            u64::from(PDH_INVALID_HANDLE),
        );
        return PDH_INVALID_HANDLE;
    }
    if counter_path.is_null() || counter_out.is_null() {
        crate::trace_named_call(
            "pdh.dll",
            "PdhAddEnglishCounterW",
            u64::from(PDH_INVALID_ARGUMENT),
        );
        return PDH_INVALID_ARGUMENT;
    }
    let counter = alloc_pdh_handle();
    // SAFETY: Pemanggil Win64 menjamin `counter_out` non-null dan dapat ditulis 8 byte.
    unsafe { counter_out.write_unaligned(counter) };
    crate::trace_named_call("pdh.dll", "PdhAddEnglishCounterW", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

/// pdh_collect_query_data - Menyelesaikan sampel data query PDH sintetis tanpa error.
pub(super) extern "win64" fn pdh_collect_query_data(query: u64) -> u32 {
    let status = if query == 0 {
        PDH_INVALID_HANDLE
    } else {
        ERROR_SUCCESS
    };
    crate::trace_named_call("pdh.dll", "PdhCollectQueryData", u64::from(status));
    status
}

/// pdh_get_formatted_counter_value - Mengisi `PDH_FMT_COUNTERVALUE` bernilai nol yang valid.
pub(super) extern "win64" fn pdh_get_formatted_counter_value(
    counter: u64,
    _format: u32,
    type_out: *mut u32,
    value_out: *mut PdhFmtCounterValue,
) -> u32 {
    if counter == 0 {
        crate::trace_named_call(
            "pdh.dll",
            "PdhGetFormattedCounterValue",
            u64::from(PDH_INVALID_HANDLE),
        );
        return PDH_INVALID_HANDLE;
    }
    if value_out.is_null() {
        crate::trace_named_call(
            "pdh.dll",
            "PdhGetFormattedCounterValue",
            u64::from(PDH_INVALID_ARGUMENT),
        );
        return PDH_INVALID_ARGUMENT;
    }
    if !type_out.is_null() {
        // SAFETY: `type_out` sudah diverifikasi non-null dan berukuran `u32`.
        unsafe { type_out.write_unaligned(0) };
    }
    // SAFETY: `value_out` sudah diverifikasi non-null dan writable 16 byte.
    unsafe {
        value_out.write_unaligned(PdhFmtCounterValue {
            c_status: ERROR_SUCCESS,
            _pad: 0,
            value_u64: 0,
        });
    }
    crate::trace_named_call(
        "pdh.dll",
        "PdhGetFormattedCounterValue",
        u64::from(ERROR_SUCCESS),
    );
    ERROR_SUCCESS
}

/// pdh_enum_object_items_w - Mendukung pola two-call sizing (`PDH_MORE_DATA`) dan daftar MULTI_SZ kosong.
pub(super) extern "win64" fn pdh_enum_object_items_w(
    _data_source: *const u16,
    _machine_name: *const u16,
    object_name: *const u16,
    counter_list_buf: *mut u16,
    counter_list_len: *mut u32,
    instance_list_buf: *mut u16,
    instance_list_len: *mut u32,
    _detail_level: u32,
    _flags: u32,
) -> u32 {
    if object_name.is_null() || counter_list_len.is_null() || instance_list_len.is_null() {
        crate::trace_named_call(
            "pdh.dll",
            "PdhEnumObjectItemsW",
            u64::from(PDH_INVALID_ARGUMENT),
        );
        return PDH_INVALID_ARGUMENT;
    }
    const EMPTY_MULTI_SZ_LEN: u32 = 2;
    // SAFETY: Kedua pointer panjang sudah diverifikasi non-null.
    let (c_cap, i_cap) = unsafe {
        (
            counter_list_len.read_unaligned(),
            instance_list_len.read_unaligned(),
        )
    };
    let need_more = c_cap < EMPTY_MULTI_SZ_LEN
        || i_cap < EMPTY_MULTI_SZ_LEN
        || counter_list_buf.is_null()
        || instance_list_buf.is_null();
    // SAFETY: Kedua pointer panjang sudah diverifikasi non-null.
    unsafe {
        counter_list_len.write_unaligned(EMPTY_MULTI_SZ_LEN);
        instance_list_len.write_unaligned(EMPTY_MULTI_SZ_LEN);
    }
    if need_more {
        crate::trace_named_call("pdh.dll", "PdhEnumObjectItemsW", u64::from(PDH_MORE_DATA));
        return PDH_MORE_DATA;
    }
    // SAFETY: Kedua buffer non-null dan memiliki kapasitas >= 2 unit `u16`.
    unsafe {
        counter_list_buf.write_unaligned(0);
        counter_list_buf.add(1).write_unaligned(0);
        instance_list_buf.write_unaligned(0);
        instance_list_buf.add(1).write_unaligned(0);
    }
    crate::trace_named_call("pdh.dll", "PdhEnumObjectItemsW", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

/// pdh_close_query - Menutup handle query PDH sintetis.
pub(super) extern "win64" fn pdh_close_query(query: u64) -> u32 {
    let status = if query == 0 {
        PDH_INVALID_HANDLE
    } else {
        ERROR_SUCCESS
    };
    crate::trace_named_call("pdh.dll", "PdhCloseQuery", u64::from(status));
    status
}

extern "win64" fn pdh_ret_zero() -> u32 {
    ERROR_SUCCESS
}

/// resolve_pdh_symbol - Meresolusi ekspor standar `pdh.dll`.
pub fn resolve_pdh_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "PdhOpenQueryW" => (pdh_open_query_w as *const ()).addr(),
        "PdhAddEnglishCounterW" | "PdhAddCounterW" => (pdh_add_english_counter_w as *const ()).addr(),
        "PdhCollectQueryData" => (pdh_collect_query_data as *const ()).addr(),
        "PdhGetFormattedCounterValue" => (pdh_get_formatted_counter_value as *const ()).addr(),
        "PdhEnumObjectItemsW" => (pdh_enum_object_items_w as *const ()).addr(),
        "PdhCloseQuery" => (pdh_close_query as *const ()).addr(),
        "PdhCalculateCounterFromRawValue"
        | "PdhGetFormattedCounterArrayW"
        | "PdhGetRawCounterValue"
        | "PdhRemoveCounter"
        | "PdhValidatePathW" => (pdh_ret_zero as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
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
}
