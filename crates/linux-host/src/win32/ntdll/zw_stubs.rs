// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi ekspor `Zw*` pada `ntdll.dll` untuk resolusi dinamis dan inspeksi tabel ekspor PE64.

use portable_executable::VirtualAddress;

use super::{
    ntdll_nt_close, ntdll_nt_delay_execution, ntdll_nt_query_information_thread,
    ntdll_nt_query_system_information, ntdll_nt_set_information_thread, trace_named_call,
};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

/// ZW_EXPORT_NAMES - 15 nama ekspor `Zw*` yang ditambahkan ke tabel ekspor PE64 `ntdll.dll`.
#[cfg(test)]
pub const ZW_EXPORT_NAMES: [&str; 15] = [
    "ZwClose",
    "ZwCreateSection",
    "ZwDelayExecution",
    "ZwMapViewOfSection",
    "ZwOpenFile",
    "ZwOpenSection",
    "ZwProtectVirtualMemory",
    "ZwQueryInformationProcess",
    "ZwQueryInformationThread",
    "ZwQuerySystemInformation",
    "ZwQueryVirtualMemory",
    "ZwRaiseHardError",
    "ZwSetInformationProcess",
    "ZwSetInformationThread",
    "ZwUnmapViewOfSection",
];

pub(super) extern "win64" fn ntdll_zw_query_virtual_memory(
    _process_handle: u64,
    base_address: u64,
    memory_information_class: u32,
    memory_information: *mut u8,
    memory_information_length: u64,
    return_length: *mut u64,
) -> u32 {
    if memory_information.is_null() {
        trace_named_call("ntdll.dll", "ZwQueryVirtualMemory", u64::from(STATUS_INVALID_PARAMETER));
        return STATUS_INVALID_PARAMETER;
    }
    if memory_information_class != 0 {
        trace_named_call("ntdll.dll", "ZwQueryVirtualMemory", u64::from(STATUS_NOT_SUPPORTED));
        return STATUS_NOT_SUPPORTED;
    }
    let addr_ptr = core::ptr::with_exposed_provenance_mut::<u8>(
        usize::try_from(base_address).unwrap_or(0),
    );
    let written = crate::win32::kernel32::win64_virtual_query(
        addr_ptr,
        memory_information.cast(),
        memory_information_length,
    );
    if !return_length.is_null() {
        // SAFETY: `return_length` sudah diverifikasi non-null dan writable 8 byte.
        unsafe { return_length.write_unaligned(written) };
    }
    let status = if written > 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    };
    trace_named_call("ntdll.dll", "ZwQueryVirtualMemory", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_zw_protect_virtual_memory(
    _process_handle: u64,
    base_address_io: *mut u64,
    region_size_io: *mut u64,
    new_protect: u32,
    old_protect_out: *mut u32,
) -> u32 {
    if base_address_io.is_null() || region_size_io.is_null() || old_protect_out.is_null() {
        trace_named_call("ntdll.dll", "ZwProtectVirtualMemory", u64::from(STATUS_INVALID_PARAMETER));
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: Seluruh pointer `in/out` sudah diverifikasi non-null.
    let (addr, size) = unsafe {
        (
            base_address_io.read_unaligned(),
            region_size_io.read_unaligned(),
        )
    };
    let page_addr = addr & !0xFFF;
    let delta = addr.saturating_sub(page_addr);
    let aligned_size = size.saturating_add(delta).saturating_add(0xFFF) & !0xFFF;
    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(page_addr).unwrap_or(0));
    let ok = crate::win32::kernel32::win64_virtual_protect(
        ptr,
        aligned_size,
        new_protect,
        old_protect_out,
    );
    if ok != 0 {
        // SAFETY: `base_address_io` dan `region_size_io` non-null.
        unsafe {
            base_address_io.write_unaligned(page_addr);
            region_size_io.write_unaligned(aligned_size);
        }
        trace_named_call("ntdll.dll", "ZwProtectVirtualMemory", u64::from(STATUS_SUCCESS));
        STATUS_SUCCESS
    } else {
        trace_named_call("ntdll.dll", "ZwProtectVirtualMemory", u64::from(STATUS_INVALID_PARAMETER));
        STATUS_INVALID_PARAMETER
    }
}

pub(super) extern "win64" fn ntdll_zw_open_file(
    _file_handle: *mut u64,
    _desired_access: u32,
    _object_attributes: *const u8,
    _io_status_block: *mut u8,
    _share_access: u32,
    _open_options: u32,
) -> u32 {
    trace_named_call("ntdll.dll", "ZwOpenFile", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

pub(super) extern "win64" fn ntdll_zw_open_section(
    _section_handle: *mut u64,
    _desired_access: u32,
    _object_attributes: *const u8,
) -> u32 {
    trace_named_call("ntdll.dll", "ZwOpenSection", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

pub(super) extern "win64" fn ntdll_zw_create_section(
    _section_handle: *mut u64,
    _desired_access: u32,
    _object_attributes: *const u8,
    _maximum_size: *const u64,
    _page_protection: u32,
    _allocation_attributes: u32,
    _file_handle: u64,
) -> u32 {
    trace_named_call("ntdll.dll", "ZwCreateSection", u64::from(STATUS_NOT_SUPPORTED));
    STATUS_NOT_SUPPORTED
}

pub(super) extern "win64" fn ntdll_zw_map_view_of_section(
    _section_handle: u64,
    _process_handle: u64,
    _base_address: *mut u64,
    _zero_bits: u64,
    _commit_size: u64,
    _section_offset: *mut u64,
    _view_size: *mut u64,
    _inherit_disposition: u32,
    _allocation_type: u32,
    _win32_protect: u32,
) -> u32 {
    trace_named_call("ntdll.dll", "ZwMapViewOfSection", u64::from(STATUS_INVALID_HANDLE));
    STATUS_INVALID_HANDLE
}

pub(super) extern "win64" fn ntdll_zw_unmap_view_of_section(
    _process_handle: u64,
    base_address: u64,
) -> u32 {
    let status = if base_address == 0 {
        STATUS_INVALID_PARAMETER
    } else {
        STATUS_SUCCESS
    };
    trace_named_call("ntdll.dll", "ZwUnmapViewOfSection", u64::from(status));
    status
}

pub(super) extern "win64" fn ntdll_zw_query_information_process(
    _process_handle: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    match info_class {
        7 => {
            // ProcessDebugPort -> 0 (tidak sedang di-debug)
            if info_buf.is_null() || info_len < 8 {
                if !ret_len.is_null() {
                    // SAFETY: `ret_len` diverifikasi non-null.
                    unsafe { ret_len.write_unaligned(8) };
                }
                trace_named_call("ntdll.dll", "ZwQueryInformationProcess", u64::from(STATUS_INFO_LENGTH_MISMATCH));
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `info_buf` non-null dengan panjang >= 8 byte.
            unsafe {
                info_buf.cast::<u64>().write_unaligned(0);
                if !ret_len.is_null() {
                    ret_len.write_unaligned(8);
                }
            }
            trace_named_call("ntdll.dll", "ZwQueryInformationProcess", u64::from(STATUS_SUCCESS));
            STATUS_SUCCESS
        }
        30 => {
            // ProcessDebugObjectHandle -> STATUS_PORT_NOT_SET (0xC000_0353)
            const STATUS_PORT_NOT_SET: u32 = 0xC000_0353;
            trace_named_call("ntdll.dll", "ZwQueryInformationProcess", u64::from(STATUS_PORT_NOT_SET));
            STATUS_PORT_NOT_SET
        }
        31 => {
            // ProcessDebugFlags -> 1 (NoDebugInherit = non-debug)
            if info_buf.is_null() || info_len < 4 {
                trace_named_call("ntdll.dll", "ZwQueryInformationProcess", u64::from(STATUS_INFO_LENGTH_MISMATCH));
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `info_buf` non-null dengan panjang >= 4 byte.
            unsafe {
                info_buf.cast::<u32>().write_unaligned(1);
                if !ret_len.is_null() {
                    ret_len.write_unaligned(4);
                }
            }
            trace_named_call("ntdll.dll", "ZwQueryInformationProcess", u64::from(STATUS_SUCCESS));
            STATUS_SUCCESS
        }
        _ => {
            trace_named_call("ntdll.dll", "ZwQueryInformationProcess", u64::from(STATUS_INFO_LENGTH_MISMATCH));
            STATUS_INFO_LENGTH_MISMATCH
        }
    }
}

pub(crate) extern "win64" fn ntdll_zw_set_information_process(
    _process_handle: u64,
    _info_class: u32,
    _info_buf: *const u8,
    _info_len: u32,
) -> u32 {
    trace_named_call("ntdll.dll", "ZwSetInformationProcess", u64::from(STATUS_SUCCESS));
    STATUS_SUCCESS
}

pub(super) extern "win64" fn ntdll_zw_raise_hard_error(
    _error_status: u32,
    _num_params: u32,
    _unicode_mask: u32,
    _params: *const u64,
    _response_option: u32,
    response_out: *mut u32,
) -> u32 {
    if !response_out.is_null() {
        // SAFETY: `response_out` sudah diverifikasi non-null dan writable 4 byte.
        unsafe { response_out.write_unaligned(0) };
    }
    trace_named_call("ntdll.dll", "ZwRaiseHardError", u64::from(STATUS_SUCCESS));
    STATUS_SUCCESS
}

/// resolve_zw_symbol - Resolver untuk 15 ekspor `Zw*` di `ntdll.dll`.
pub(super) fn resolve_zw_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ZwClose" => (ntdll_nt_close as *const ()).addr(),
        "ZwCreateSection" => (ntdll_zw_create_section as *const ()).addr(),
        "ZwDelayExecution" => (ntdll_nt_delay_execution as *const ()).addr(),
        "ZwMapViewOfSection" => (ntdll_zw_map_view_of_section as *const ()).addr(),
        "ZwOpenFile" => (ntdll_zw_open_file as *const ()).addr(),
        "ZwOpenSection" => (ntdll_zw_open_section as *const ()).addr(),
        "ZwProtectVirtualMemory" => (ntdll_zw_protect_virtual_memory as *const ()).addr(),
        "ZwQueryInformationProcess" => (ntdll_zw_query_information_process as *const ()).addr(),
        "ZwQueryInformationThread" => (ntdll_nt_query_information_thread as *const ()).addr(),
        "ZwQuerySystemInformation" => (ntdll_nt_query_system_information as *const ()).addr(),
        "ZwQueryVirtualMemory" => (ntdll_zw_query_virtual_memory as *const ()).addr(),
        "ZwRaiseHardError" => (ntdll_zw_raise_hard_error as *const ()).addr(),
        "ZwSetInformationProcess" => (ntdll_zw_set_information_process as *const ()).addr(),
        "ZwSetInformationThread" => (ntdll_nt_set_information_thread as *const ()).addr(),
        "ZwUnmapViewOfSection" => (ntdll_zw_unmap_view_of_section as *const ()).addr(),
        "RtlRestoreContext" => {
            (crate::win32::kernel32::win64_rtl_restore_context as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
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
}
