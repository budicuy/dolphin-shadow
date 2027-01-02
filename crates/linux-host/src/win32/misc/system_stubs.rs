// Copyright (c) budicuy by dolphin developer 2026
//! Stub pendukung sistem: `avrt`, `psapi`, `rpcrt4`, `propsys`, `mfplat`, `hid`, `imm32`, `opengl32`, `dinput8` fallback, `userenv`, `wininet`.

use crate::define_stub_resolver;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_getrandom, sys_openat, sys_read,
};
use crate::debug::stub_log::StubReturnKind;
use crate::win32::kernel32::trace_named_call;

pub use crate::win32::handles::{
    BUILTIN_AVRT_HANDLE, BUILTIN_HID_HANDLE, BUILTIN_IMM32_HANDLE, BUILTIN_MFPLAT_HANDLE,
    BUILTIN_OPENGL32_HANDLE, BUILTIN_PROPSYS_HANDLE, BUILTIN_PSAPI_HANDLE, BUILTIN_RPCRT4_HANDLE,
    BUILTIN_USERENV_HANDLE, BUILTIN_WININET_HANDLE,
};

const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

/// ProcessMemoryCountersLayout - Layout ABI Win64 untuk `PROCESS_MEMORY_COUNTERS` (72 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessMemoryCountersLayout {
    /// Ukuran struct (`72`).
    pub cb: u32,
    /// Jumlah page fault.
    pub page_fault_count: u32,
    /// Puncak working set dalam byte.
    pub peak_working_set_size: u64,
    /// Working set aktif dalam byte.
    pub working_set_size: u64,
    /// Puncak penggunaan paged pool.
    pub quota_peak_paged_pool_usage: u64,
    /// Penggunaan paged pool aktif.
    pub quota_paged_pool_usage: u64,
    /// Puncak penggunaan non-paged pool.
    pub quota_peak_non_paged_pool_usage: u64,
    /// Penggunaan non-paged pool aktif.
    pub quota_non_paged_pool_usage: u64,
    /// Penggunaan pagefile aktif dalam byte.
    pub pagefile_usage: u64,
    /// Puncak penggunaan pagefile dalam byte.
    pub peak_pagefile_usage: u64,
}

const _: () = assert!(core::mem::size_of::<ProcessMemoryCountersLayout>() == 72);
const _: () = assert!(core::mem::offset_of!(ProcessMemoryCountersLayout, working_set_size) == 16);
const _: () = assert!(core::mem::offset_of!(ProcessMemoryCountersLayout, pagefile_usage) == 56);

const ERROR_INVALID_TASK_NAME: u32 = 1550;
const AVRT_FAKE_HANDLE: u64 = 0x1234_5678;

extern "win64" fn avrt_set_mm_a(name: *const u8, index: *mut u32) -> u64 {
    if name.is_null() {
        crate::win32::kernel32::set_last_error_code(ERROR_INVALID_TASK_NAME);
        return 0;
    }
    if index.is_null() {
        crate::win32::kernel32::set_last_error_code(6);
        return 0;
    }
    trace_named_call("avrt.dll", "AvSetMmThreadCharacteristicsA", AVRT_FAKE_HANDLE);
    AVRT_FAKE_HANDLE
}

extern "win64" fn avrt_set_mm_w(name: *const u16, index: *mut u32) -> u64 {
    if name.is_null() {
        crate::win32::kernel32::set_last_error_code(ERROR_INVALID_TASK_NAME);
        return 0;
    }
    if index.is_null() {
        crate::win32::kernel32::set_last_error_code(6);
        return 0;
    }
    trace_named_call("avrt.dll", "AvSetMmThreadCharacteristicsW", AVRT_FAKE_HANDLE);
    AVRT_FAKE_HANDLE
}

extern "win64" fn avrt_set_mm_max_a(task1: *const u8, _task2: *const u8, index: *mut u32) -> u64 {
    avrt_set_mm_a(task1, index)
}

extern "win64" fn avrt_set_mm_max_w(task1: *const u16, _task2: *const u16, index: *mut u32) -> u64 {
    avrt_set_mm_w(task1, index)
}

extern "win64" fn avrt_revert_mm(_handle: u64) -> i32 {
    trace_named_call("avrt.dll", "AvRevertMmThreadCharacteristics", 1);
    1
}

extern "win64" fn avrt_set_mm_priority(_handle: u64, _prio: i32) -> i32 {
    trace_named_call("avrt.dll", "AvSetMmThreadPriority", 1);
    1
}

extern "win64" fn avrt_query_system_responsiveness(_handle: u64, _value: *mut u32) -> i32 {
    trace_named_call("avrt.dll", "AvQuerySystemResponsiveness", 0);
    0
}

extern "win64" fn avrt_thread_ordering_stub() -> i32 {
    crate::win32::kernel32::set_last_error_code(ERROR_CALL_NOT_IMPLEMENTED);
    0
}

define_stub_resolver! {
    /// resolve_avrt_symbol - Resolver modul builtin `avrt.dll` (14 simbol lengkap sesuai Wine `avrt.spec`).
    pub fn resolve_avrt_symbol(lookup: SymbolLookup) for "avrt.dll" {
        custom {
            "AvSetMmThreadCharacteristicsA" => avrt_set_mm_a,
            "AvSetMmThreadCharacteristicsW" => avrt_set_mm_w,
            "AvSetMmMaxThreadCharacteristicsA" => avrt_set_mm_max_a,
            "AvSetMmMaxThreadCharacteristicsW" => avrt_set_mm_max_w,
            "AvRevertMmThreadCharacteristics" => avrt_revert_mm,
            "AvSetMmThreadPriority" => avrt_set_mm_priority,
            "AvQuerySystemResponsiveness" => avrt_query_system_responsiveness,
            "AvRtCreateThreadOrderingGroup"
            | "AvRtCreateThreadOrderingGroupExA"
            | "AvRtCreateThreadOrderingGroupExW"
            | "AvRtDeleteThreadOrderingGroup"
            | "AvRtJoinThreadOrderingGroup"
            | "AvRtLeaveThreadOrderingGroup"
            | "AvRtWaitOnThreadOrderingGroup" => avrt_thread_ordering_stub,
        }
    }
}

fn read_self_statm_bytes() -> (u64, u64) {
    let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        c"/proc/self/statm".to_bytes_with_nul(),
        O_RDONLY | O_CLOEXEC,
        0,
    ) else {
        return (16 * 1024 * 1024, 32 * 1024 * 1024);
    };
    let mut buf = [0u8; 128];
    let n = sys_read(fd, &mut buf).unwrap_or(0);
    let _ = sys_close(fd);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
    let mut parts = text.split_ascii_whitespace();
    let total_pages = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(8192);
    let rss_pages = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(4096);
    (rss_pages.saturating_mul(4096), total_pages.saturating_mul(4096))
}

pub(crate) extern "win64" fn psapi_get_process_memory_info(
    _process: u64,
    counters_ptr: *mut ProcessMemoryCountersLayout,
    cb: u32,
) -> i32 {
    if counters_ptr.is_null() || cb < 72 {
        return 0;
    }
    let (rss_bytes, total_bytes) = read_self_statm_bytes();
    let info = ProcessMemoryCountersLayout {
        cb: 72,
        page_fault_count: 0,
        peak_working_set_size: rss_bytes,
        working_set_size: rss_bytes,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: total_bytes,
        peak_pagefile_usage: total_bytes,
    };
    // SAFETY: `counters_ptr` non-null dan `cb >= 72`.
    unsafe { counters_ptr.write_unaligned(info) };
    trace_named_call("psapi.dll", "GetProcessMemoryInfo", 1);
    1
}

extern "win64" fn psapi_get_process_image_file_name_w(
    proc_handle: u64,
    buf: *mut u16,
    cap: u32,
) -> u32 {
    let mut len = cap;
    let ok = crate::win32::kernel32::k32_query_full_process_image_name_w(
        proc_handle,
        0,
        buf,
        &mut len,
    );
    let ret = if ok != 0 { len } else { 0 };
    trace_named_call("psapi.dll", "GetProcessImageFileNameW", u64::from(ret));
    ret
}

extern "win64" fn psapi_get_process_image_file_name_a(
    proc_handle: u64,
    buf: *mut u8,
    cap: u32,
) -> u32 {
    let mut len = cap;
    let ok = crate::win32::kernel32::k32_query_full_process_image_name_a(
        proc_handle,
        0,
        buf,
        &mut len,
    );
    let ret = if ok != 0 { len } else { 0 };
    trace_named_call("psapi.dll", "GetProcessImageFileNameA", u64::from(ret));
    ret
}

define_stub_resolver! {
    /// resolve_psapi_symbol - Resolver modul builtin `psapi.dll` (forwarding standar ke `kernel32!K32*`).
    pub fn resolve_psapi_symbol(lookup: SymbolLookup) for "psapi.dll" {
        custom {
            "GetProcessMemoryInfo" => psapi_get_process_memory_info,
            "GetModuleFileNameExA" => crate::win32::kernel32::k32_k32_get_module_file_name_ex_a,
            "GetModuleFileNameExW" => crate::win32::kernel32::k32_k32_get_module_file_name_ex_w,
            "GetProcessImageFileNameA" => psapi_get_process_image_file_name_a,
            "GetProcessImageFileNameW" => psapi_get_process_image_file_name_w,
            "EnumProcessModules" => crate::win32::kernel32::stubs::k32_enum_process_modules,
            "EnumProcessModulesEx" => crate::win32::kernel32::stubs::k32_enum_process_modules_ex,
            "GetModuleInformation" => crate::win32::kernel32::k32_get_module_information,
            "GetMappedFileNameW" | "InitializeProcessForWsWatch" | "GetDeviceDriverBaseNameA" => sys_stub_zero,
            "EnumDeviceDrivers" => crate::win32::kernel32::k32_enum_device_drivers,
            "GetDeviceDriverBaseNameW" => crate::win32::kernel32::k32_get_device_driver_base_name_w,
            "GetModuleBaseNameA" => crate::win32::kernel32::compat_ext::k32_get_module_base_name_a,
            "GetModuleBaseNameW" => crate::win32::kernel32::compat_ext::k32_get_module_base_name_w,
        }
    }
}

extern "win64" fn rpcrt4_uuid_create(uuid_out: *mut [u8; 16]) -> i32 {
    if uuid_out.is_null() {
        return 87; // RPC_S_INVALID_ARG / ERROR_INVALID_PARAMETER
    }
    let mut bytes = [0u8; 16];
    if sys_getrandom(&mut bytes, 0).is_err() {
        return 14;
    }
    // UUID versi 4 (little-endian Data3: byte 7 high nibble = 0x4) & variant RFC 4122 (byte 8 = 10xx_xxxx).
    bytes[7] = (bytes[7] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    // SAFETY: `uuid_out` telah diverifikasi non-null dan berukuran 16 byte.
    unsafe { uuid_out.write_unaligned(bytes) };
    trace_named_call("rpcrt4.dll", "UuidCreate", 0);
    0
}

fn format_uuid_ascii(bytes: &[u8; 16]) -> [u8; 37] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    let mut out = [0u8; 37];
    let mut p = 0usize;
    for shift in (0..8).rev() {
        out[p] = HEX[((d1 >> (shift * 4)) & 0xF) as usize];
        p += 1;
    }
    out[p] = b'-'; p += 1;
    for shift in (0..4).rev() {
        out[p] = HEX[((d2 >> (shift * 4)) & 0xF) as usize];
        p += 1;
    }
    out[p] = b'-'; p += 1;
    for shift in (0..4).rev() {
        out[p] = HEX[((d3 >> (shift * 4)) & 0xF) as usize];
        p += 1;
    }
    out[p] = b'-'; p += 1;
    for &b in &bytes[8..10] {
        out[p] = HEX[(b >> 4) as usize];
        out[p + 1] = HEX[(b & 0xF) as usize];
        p += 2;
    }
    out[p] = b'-'; p += 1;
    for &b in &bytes[10..16] {
        out[p] = HEX[(b >> 4) as usize];
        out[p + 1] = HEX[(b & 0xF) as usize];
        p += 2;
    }
    out[36] = 0;
    out
}

extern "win64" fn rpcrt4_uuid_to_string_a(uuid: *const [u8; 16], out_str: *mut *mut u8) -> i32 {
    if out_str.is_null() {
        return 87;
    }
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    let bytes = if uuid.is_null() { [0u8; 16] } else { unsafe { uuid.read_unaligned() } };
    let text = format_uuid_ascii(&bytes);
    let ptr = crate::win32::msvcrt::msvcrt_malloc(40);
    if ptr.is_null() {
        return 14;
    }
    // SAFETY: `ptr` baru dialokasikan 40 byte dan `out_str` sudah diverifikasi non-null.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), ptr, 37);
        out_str.write_unaligned(ptr);
    }
    0
}

extern "win64" fn rpcrt4_uuid_to_string_w(uuid: *const [u8; 16], out_str: *mut *mut u16) -> i32 {
    if out_str.is_null() {
        return 87;
    }
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    let bytes = if uuid.is_null() { [0u8; 16] } else { unsafe { uuid.read_unaligned() } };
    let text = format_uuid_ascii(&bytes);
    let ptr = crate::win32::msvcrt::msvcrt_malloc(80).cast::<u16>();
    if ptr.is_null() {
        return 14;
    }
    for (i, &b) in text.iter().enumerate() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { ptr.add(i).write_unaligned(u16::from(b)) };
    }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out_str.write_unaligned(ptr) };
    0
}

extern "win64" fn rpcrt4_rpc_string_free_a(str_ptr: *mut *mut u8) -> i32 {
    if !str_ptr.is_null() {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let p = unsafe { str_ptr.read_unaligned() };
        if !p.is_null() {
            crate::win32::msvcrt::msvcrt_free(p);
            // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
            unsafe { str_ptr.write_unaligned(core::ptr::null_mut()) };
        }
    }
    0
}

extern "win64" fn rpcrt4_rpc_string_free_w(str_ptr: *mut *mut u16) -> i32 {
    if !str_ptr.is_null() {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let p = unsafe { str_ptr.read_unaligned() };
        if !p.is_null() {
            crate::win32::msvcrt::msvcrt_free(p.cast());
            // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
            unsafe { str_ptr.write_unaligned(core::ptr::null_mut()) };
        }
    }
    0
}

extern "win64" fn sys_stub_zero() -> u64 {
    0
}

extern "win64" fn rpcrt4_uuid_from_string_a(_s: *const u8, uuid_out: *mut [u8; 16]) -> i32 {
    if !uuid_out.is_null() {
        // SAFETY: `uuid_out` non-null 16 byte.
        unsafe { uuid_out.write_unaligned([0u8; 16]) };
    }
    0
}

define_stub_resolver! {
    /// resolve_rpcrt4_symbol - Resolver modul builtin `rpcrt4.dll`.
    pub fn resolve_rpcrt4_symbol(lookup: SymbolLookup) for "rpcrt4.dll" {
        custom {
            "UuidCreate" | "UuidCreateSequential" => rpcrt4_uuid_create,
            "UuidToStringA" => rpcrt4_uuid_to_string_a,
            "UuidToStringW" => rpcrt4_uuid_to_string_w,
            "RpcStringFreeA" => rpcrt4_rpc_string_free_a,
            "RpcStringFreeW" => rpcrt4_rpc_string_free_w,
            "UuidFromStringA" => rpcrt4_uuid_from_string_a,
        }
    }
}

fn propvar_read_i64(pv: *const u8) -> Option<i64> {
    if pv.is_null() {
        return None;
    }
    // SAFETY: `PROPVARIANT` Win64 berukuran 24 byte dengan `vt: u16` di offset 0 dan payload di offset 8.
    let vt = unsafe { pv.cast::<u16>().read_unaligned() };
    // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
    let val = unsafe { pv.add(8).cast::<u64>().read_unaligned() };
    match vt {
        0 => Some(0), // VT_EMPTY
        2 => Some(i64::from((val & 0xFFFF) as u16 as i16)), // VT_I2
        3 | 22 => Some(i64::from((val & 0xFFFF_FFFF) as u32 as i32)), // VT_I4 | VT_INT
        16 => Some(i64::from((val & 0xFF) as u8 as i8)), // VT_I1
        17 => Some(i64::from((val & 0xFF) as u8)), // VT_UI1
        18 => Some(i64::from((val & 0xFFFF) as u16)), // VT_UI2
        19 | 23 => Some(i64::from((val & 0xFFFF_FFFF) as u32)), // VT_UI4 | VT_UINT
        20 => Some(i64::from_ne_bytes(val.to_ne_bytes())), // VT_I8
        21 => i64::try_from(val).ok(), // VT_UI8
        _ => None,
    }
}

extern "win64" fn propsys_propvar_to_int64(pv: *const u8, out: *mut i64) -> u32 {
    if out.is_null() {
        return 0x8000_4003; // E_POINTER
    }
    match propvar_read_i64(pv) {
        Some(v) => {
            // SAFETY: `out` non-null writable 8 byte.
            unsafe { out.write_unaligned(v) };
            0 // S_OK
        }
        None => {
            // SAFETY: `out` non-null writable 8 byte.
            unsafe { out.write_unaligned(0) };
            0x8007_0057 // E_INVALIDARG
        }
    }
}

extern "win64" fn propsys_propvar_to_uint64(pv: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return 0x8000_4003;
    }
    if pv.is_null() {
        // SAFETY: `out` non-null writable 8 byte.
        unsafe { out.write_unaligned(0) };
        return 0x8007_0057;
    }
    // SAFETY: `PROPVARIANT` Win64 valid 24 byte.
    let vt = unsafe { pv.cast::<u16>().read_unaligned() };
    if vt == 21 {
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let val = unsafe { pv.add(8).cast::<u64>().read_unaligned() };
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { out.write_unaligned(val) };
        return 0;
    }
    match propvar_read_i64(pv).and_then(|v| u64::try_from(v).ok()) {
        Some(v) => {
            // SAFETY: `out` non-null writable 8 byte.
            unsafe { out.write_unaligned(v) };
            0
        }
        None => {
            // SAFETY: `out` non-null writable 8 byte.
            unsafe { out.write_unaligned(0) };
            0x8007_0057
        }
    }
}

extern "win64" fn propsys_propvar_to_int32(pv: *const u8, out: *mut i32) -> u32 {
    if out.is_null() {
        return 0x8000_4003;
    }
    match propvar_read_i64(pv).and_then(|v| i32::try_from(v).ok()) {
        Some(v) => {
            // SAFETY: `out` non-null writable 4 byte.
            unsafe { out.write_unaligned(v) };
            0
        }
        None => {
            // SAFETY: `out` non-null writable 4 byte.
            unsafe { out.write_unaligned(0) };
            0x8007_0057
        }
    }
}

extern "win64" fn propsys_propvar_to_uint32(pv: *const u8, out: *mut u32) -> u32 {
    if out.is_null() {
        return 0x8000_4003;
    }
    match propvar_read_i64(pv).and_then(|v| u32::try_from(v).ok()) {
        Some(v) => {
            // SAFETY: `out` non-null writable 4 byte.
            unsafe { out.write_unaligned(v) };
            0
        }
        None => {
            // SAFETY: `out` non-null writable 4 byte.
            unsafe { out.write_unaligned(0) };
            0x8007_0057
        }
    }
}

define_stub_resolver! {
    /// resolve_propsys_symbol - Resolver modul builtin `propsys.dll`.
    pub fn resolve_propsys_symbol(lookup: SymbolLookup) for "propsys.dll" {
        custom {
            "PropVariantToInt64" => propsys_propvar_to_int64,
            "PropVariantToUInt64" => propsys_propvar_to_uint64,
            "PropVariantToInt32" => propsys_propvar_to_int32,
            "PropVariantToUInt32" => propsys_propvar_to_uint32,
        }
        traced {
            "PropVariantToStringAlloc" => propsys_propvar_to_str_alloc => StubReturnKind::Hresult(0x8000_4001),
        }
        fallback { resolve_propsys_ext_symbol }
    }
}

define_stub_resolver! {
    /// resolve_mfplat_symbol - Resolver modul builtin `mfplat.dll` (7 simbol).
    pub fn resolve_mfplat_symbol(lookup: SymbolLookup) for "mfplat.dll" {
        traced {
            "MFCreateAlignedMemoryBuffer" => mf_aligned_buf => StubReturnKind::Hresult(0x8000_4001),
            "MFCreateAttributes" => mf_create_attributes => StubReturnKind::Hresult(0x8000_4001),
            "MFCreateMediaType" => mf_media_type => StubReturnKind::Hresult(0x8000_4001),
            "MFCreateMemoryBuffer" => mf_mem_buf => StubReturnKind::Hresult(0x8000_4001),
            "MFCreateSample" => mf_sample => StubReturnKind::Hresult(0x8000_4001),
            "MFShutdown" => mf_shutdown => StubReturnKind::Zero,
            "MFStartup" => mf_startup => StubReturnKind::Zero,
        }
    }
}

define_stub_resolver! {
    /// resolve_mfreadwrite_symbol - Resolver modul builtin `mfreadwrite.dll`.
    pub fn resolve_mfreadwrite_symbol(lookup: SymbolLookup) for "mfreadwrite.dll" {
        traced {
            "MFCreateSourceReaderFromURL" => mfrw_from_url => StubReturnKind::Hresult(0x8000_4001),
            "MFCreateSourceReaderFromByteStream" => mfrw_from_stream => StubReturnKind::Hresult(0x8000_4001),
            "MFCreateSourceReaderFromMediaSource" => mfrw_from_source => StubReturnKind::Hresult(0x8000_4001),
        }
    }
}

define_stub_resolver! {
    /// resolve_hid_symbol - Resolver modul builtin `hid.dll` (14 simbol).
    pub fn resolve_hid_symbol(lookup: SymbolLookup) for "hid.dll" {
        traced {
            "HidD_FreePreparsedData" => hid_free_pd => StubReturnKind::One,
            "HidD_GetAttributes" => hid_get_attr => StubReturnKind::Zero,
            "HidD_GetHidGuid" => hid_get_guid => StubReturnKind::Zero,
            "HidD_GetManufacturerString" => hid_get_mfg => StubReturnKind::Zero,
            "HidD_GetPreparsedData" => hid_get_pd => StubReturnKind::Zero,
            "HidD_GetProductString" => hid_get_prod => StubReturnKind::Zero,
            "HidD_GetSerialNumberString" => hid_get_ser => StubReturnKind::Zero,
            "HidP_GetButtonCaps" => hid_btn_caps => StubReturnKind::NtStatus(0xC011_0001),
            "HidP_GetCaps" => hid_caps => StubReturnKind::NtStatus(0xC011_0001),
            "HidP_GetData" => hid_data => StubReturnKind::NtStatus(0xC011_0001),
            "HidP_GetValueCaps" => hid_val_caps => StubReturnKind::NtStatus(0xC011_0001),
            "HidP_MaxDataListLength" => hid_max_data => StubReturnKind::Zero,
            "HidP_SetUsageValue" => hid_set_val => StubReturnKind::NtStatus(0xC011_0001),
            "HidP_SetUsages" => hid_set_usg => StubReturnKind::NtStatus(0xC011_0001),
        }
        fallback { resolve_hid_ext_symbol }
    }
}

define_stub_resolver! {
    /// resolve_imm32_symbol - Resolver modul builtin `imm32.dll` (8 simbol).
    pub fn resolve_imm32_symbol(lookup: SymbolLookup) for "imm32.dll" {
        custom {
            "ImmCreateContext" | "ImmGetProperty" | "ImmSetCompositionFontW" | "ImmGetDescriptionW" => sys_stub_zero,
            "ImmDestroyContext" => imm_release,
        }
        traced {
            "ImmAssociateContext" => imm_assoc => StubReturnKind::Zero,
            "ImmAssociateContextEx" => imm_assoc_ex => StubReturnKind::Zero,
            "ImmGetCompositionStringW" => imm_get_comp => StubReturnKind::Zero,
            "ImmGetContext" => imm_get_ctx => StubReturnKind::Zero,
            "ImmGetConversionStatus" => imm_get_conv => StubReturnKind::Zero,
            "ImmNotifyIME" => imm_notify => StubReturnKind::Zero,
            "ImmReleaseContext" => imm_release => StubReturnKind::One,
            "ImmSetCompositionStringW" => imm_set_comp => StubReturnKind::Zero,
        }
        fallback { resolve_imm32_ext_symbol }
    }
}

define_stub_resolver! {
    /// resolve_opengl32_symbol - Resolver modul builtin `opengl32.dll` (9 simbol).
    pub fn resolve_opengl32_symbol(lookup: SymbolLookup) for "opengl32.dll" {
        traced {
            "wglCreateContext" => wgl_create => StubReturnKind::Zero,
            "wglDeleteContext" => wgl_delete => StubReturnKind::Zero,
            "wglGetCurrentContext" => wgl_cur_ctx => StubReturnKind::Zero,
            "wglGetCurrentDC" => wgl_cur_dc => StubReturnKind::Zero,
            "wglGetProcAddress" => wgl_proc => StubReturnKind::Zero,
            "wglMakeCurrent" => wgl_make_cur => StubReturnKind::Zero,
            "glBindTexture" => gl_bind_tex => StubReturnKind::Zero,
            "glGetIntegerv" => gl_get_int => StubReturnKind::Zero,
            "glTexSubImage2D" => gl_tex_sub_2d => StubReturnKind::Zero,
        }
    }
}


// --- `userenv.dll` (1 simbol) ---

pub(super) extern "win64" fn userenv_get_user_profile_directory_w(
    _token: u64,
    out_buf: *mut u16,
    cch_size: *mut u32,
) -> i32 {
    let profile = windows_runtime::core::unicode::utf8_to_utf16le(r"C:\users\player");
    let needed = u32::try_from(profile.len().saturating_add(1)).unwrap_or(0);
    if cch_size.is_null() {
        return 0;
    }
    // SAFETY: `cch_size` non-null dan readable/writable 4 byte.
    let cap = unsafe { cch_size.read() };
    // SAFETY: Menulis ukuran buffer yang dibutuhkan.
    unsafe { cch_size.write(needed) };
    if out_buf.is_null() || cap < needed {
        return 0;
    }
    // SAFETY: `out_buf` writable sepanjang `needed` unit UTF-16LE.
    unsafe {
        core::ptr::copy_nonoverlapping(profile.as_ptr(), out_buf, profile.len());
        out_buf.add(profile.len()).write(0);
    }
    1
}

define_stub_resolver! {
    /// resolve_userenv_symbol - Resolver modul builtin `userenv.dll` (1 simbol).
    pub fn resolve_userenv_symbol(lookup: SymbolLookup) for "userenv.dll" {
        custom {
            "GetUserProfileDirectoryW" => userenv_get_user_profile_directory_w,
        }
        fallback { resolve_userenv_ext_symbol }
    }
}

// --- `wininet.dll` (11 traced stubs) ---
define_stub_resolver! {
    /// resolve_wininet_symbol - Resolver modul builtin `wininet.dll` (11 traced stubs).
    pub fn resolve_wininet_symbol(lookup: SymbolLookup) for "wininet.dll" {
        traced {
            "HttpAddRequestHeadersA" => inet_add_hdr => StubReturnKind::Zero,
            "HttpEndRequestA" => inet_end_req => StubReturnKind::Zero,
            "HttpOpenRequestA" => inet_open_req => StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED),
            "HttpQueryInfoA" => inet_query_info => StubReturnKind::Zero,
            "HttpSendRequestExA" => inet_send_req_ex => StubReturnKind::Zero,
            "InternetCloseHandle" => inet_close_h => StubReturnKind::One,
            "InternetConnectA" => inet_connect_a => StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED),
            "InternetOpenA" => inet_open_a => StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED),
            "InternetReadFile" => inet_read_file => StubReturnKind::Zero,
            "InternetSetOptionA" => inet_set_opt => StubReturnKind::One,
            "InternetWriteFile" => inet_write_file => StubReturnKind::Zero,
        }
        fallback { resolve_wininet_ext_symbol }
    }
}

// --- `userenv.dll` (+6 bernama, +0 ordinal) ---
extern "win64" fn userenv_e_notimpl() -> u32 {
    0x8000_4001 // E_NOTIMPL
}
extern "win64" fn userenv_get_profile_type(out: *mut u32) -> i32 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: `out` diverifikasi non-null; profil lokal standar = `0`.
    unsafe { out.write_unaligned(0) };
    1
}

define_stub_resolver! {
    /// resolve_userenv_ext_symbol - Resolver perluasan `userenv.dll` tambahan.
    pub fn resolve_userenv_ext_symbol(name: &str) -> VirtualAddress for "userenv.dll" {
        custom {
            "CreateAppContainerProfile"
            | "DeriveAppContainerSidFromAppContainerName" => userenv_e_notimpl,
            "GetProfileType" => userenv_get_profile_type,
        }
        traced {
            "CreateEnvironmentBlock" => userenv_ext_116 => StubReturnKind::Zero,
            "DestroyEnvironmentBlock" => userenv_ext_117 => StubReturnKind::Zero,
            "EnterCriticalPolicySection" => userenv_ext_118 => StubReturnKind::Zero,
            "LeaveCriticalPolicySection" => userenv_ext_119 => StubReturnKind::Zero,
            "RegisterGPNotification" => userenv_ext_120 => StubReturnKind::Zero,
            "UnregisterGPNotification" => userenv_ext_121 => StubReturnKind::Zero,
        }
    }
}

// --- `imm32.dll` (+4 bernama, +0 ordinal) ---
define_stub_resolver! {
    /// resolve_imm32_ext_symbol - Resolver perluasan `imm32.dll` tambahan.
    pub fn resolve_imm32_ext_symbol(name: &str) -> VirtualAddress for "imm32.dll" {
        traced {
            "ImmGetIMEFileNameW" => imm32_ext_122 => StubReturnKind::Zero,
            "ImmSetCandidateWindow" => imm32_ext_123 => StubReturnKind::Zero,
            "ImmSetCompositionWindow" => imm32_ext_124 => StubReturnKind::Zero,
            "ImmSetOpenStatus" => imm32_ext_125 => StubReturnKind::Zero,
        }
    }
}

// --- `propsys.dll` (+4 bernama, +0 ordinal) ---
define_stub_resolver! {
    /// resolve_propsys_ext_symbol - Resolver perluasan `propsys.dll` tambahan.
    pub fn resolve_propsys_ext_symbol(name: &str) -> VirtualAddress for "propsys.dll" {
        traced {
            "InitPropVariantFromCLSID" => propsys_ext_126 => StubReturnKind::Hresult(0x8000_4001u32),
            "PSCreateMemoryPropertyStore" => propsys_ext_127 => StubReturnKind::Hresult(0x8000_4001u32),
            "PSGetPropertyKeyFromName" => propsys_ext_128 => StubReturnKind::Hresult(0x8000_4001u32),
            "VariantCompare" => propsys_ext_129 => StubReturnKind::Hresult(0x8000_4001u32),
        }
    }
}

// --- `hid.dll` (+3 bernama, +0 ordinal) ---
define_stub_resolver! {
    /// resolve_hid_ext_symbol - Resolver perluasan `hid.dll` tambahan.
    pub fn resolve_hid_ext_symbol(name: &str) -> VirtualAddress for "hid.dll" {
        traced {
            "HidP_GetScaledUsageValue" => hid_ext_133 => StubReturnKind::NtStatus(0xC011_0001u32),
            "HidP_GetUsageValue" => hid_ext_134 => StubReturnKind::NtStatus(0xC011_0001u32),
            "HidP_GetUsagesEx" => hid_ext_135 => StubReturnKind::NtStatus(0xC011_0001u32),
        }
    }
}

// --- `wininet.dll` (+1 bernama, +0 ordinal) ---
define_stub_resolver! {
    /// resolve_wininet_ext_symbol - Resolver perluasan `wininet.dll` tambahan.
    pub fn resolve_wininet_ext_symbol(name: &str) -> VirtualAddress for "wininet.dll" {
        traced {
            "GetUrlCacheEntryInfoExW" => wininet_ext_137 => StubReturnKind::Zero,
        }
    }
}

