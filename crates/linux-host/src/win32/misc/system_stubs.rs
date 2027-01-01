// Copyright (c) budicuy by dolphin developer 2026
//! Stub pendukung sistem: `avrt`, `psapi`, `rpcrt4`, `propsys`, `mfplat`, `hid`, `imm32`, `opengl32`, `dinput8` fallback, `userenv`, `wininet`.

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_getrandom, sys_openat, sys_read,
};
use crate::runtime::traced_stub::StubReturnKind;
use crate::win32::kernel32::trace_named_call;

pub use crate::win32::handles::{
    BUILTIN_AVRT_HANDLE, BUILTIN_DINPUT8_HANDLE, BUILTIN_HID_HANDLE, BUILTIN_IMM32_HANDLE,
    BUILTIN_MFPLAT_HANDLE, BUILTIN_OPENGL32_HANDLE, BUILTIN_PROPSYS_HANDLE,
    BUILTIN_PSAPI_HANDLE, BUILTIN_RPCRT4_HANDLE, BUILTIN_USERENV_HANDLE, BUILTIN_WININET_HANDLE,
};

const E_NOINTERFACE: u32 = 0x8000_4002;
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

/// resolve_avrt_symbol - Resolver modul builtin `avrt.dll` (14 simbol lengkap sesuai Wine `avrt.spec`).
pub fn resolve_avrt_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "AvSetMmThreadCharacteristicsA" => (avrt_set_mm_a as *const ()).addr(),
        "AvSetMmThreadCharacteristicsW" => (avrt_set_mm_w as *const ()).addr(),
        "AvSetMmMaxThreadCharacteristicsA" => (avrt_set_mm_max_a as *const ()).addr(),
        "AvSetMmMaxThreadCharacteristicsW" => (avrt_set_mm_max_w as *const ()).addr(),
        "AvRevertMmThreadCharacteristics" => (avrt_revert_mm as *const ()).addr(),
        "AvSetMmThreadPriority" => (avrt_set_mm_priority as *const ()).addr(),
        "AvQuerySystemResponsiveness" => (avrt_query_system_responsiveness as *const ()).addr(),
        "AvRtCreateThreadOrderingGroup"
        | "AvRtCreateThreadOrderingGroupExA"
        | "AvRtCreateThreadOrderingGroupExW"
        | "AvRtDeleteThreadOrderingGroup"
        | "AvRtJoinThreadOrderingGroup"
        | "AvRtLeaveThreadOrderingGroup"
        | "AvRtWaitOnThreadOrderingGroup" => (avrt_thread_ordering_stub as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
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

/// resolve_psapi_symbol - Resolver modul builtin `psapi.dll` (forwarding standar ke `kernel32!K32*`).
pub fn resolve_psapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "GetProcessMemoryInfo" => (psapi_get_process_memory_info as *const ()).addr(),
        "GetModuleFileNameExA" => {
            (crate::win32::kernel32::k32_k32_get_module_file_name_ex_a as *const ()).addr()
        }
        "GetModuleFileNameExW" => {
            (crate::win32::kernel32::k32_k32_get_module_file_name_ex_w as *const ()).addr()
        }
        "GetProcessImageFileNameA" => (psapi_get_process_image_file_name_a as *const ()).addr(),
        "GetProcessImageFileNameW" => (psapi_get_process_image_file_name_w as *const ()).addr(),
        "EnumProcessModules" => {
            (crate::win32::kernel32::stubs::k32_enum_process_modules as *const ()).addr()
        }
        "EnumProcessModulesEx" => {
            (crate::win32::kernel32::stubs::k32_enum_process_modules_ex as *const ()).addr()
        }
        "GetModuleInformation" => {
            (crate::win32::kernel32::k32_get_module_information as *const ()).addr()
        }
        "GetMappedFileNameW" | "InitializeProcessForWsWatch" => (sys_stub_zero as *const ()).addr(),
        "EnumDeviceDrivers" => {
            (crate::win32::kernel32::k32_enum_device_drivers as *const ()).addr()
        }
        "GetDeviceDriverBaseNameW" => {
            (crate::win32::kernel32::k32_get_device_driver_base_name_w as *const ()).addr()
        }
        "GetDeviceDriverBaseNameA" => (sys_stub_zero as *const ()).addr(),
        "GetModuleBaseNameA" => {
            (crate::win32::kernel32::compat_ext::k32_get_module_base_name_a as *const ()).addr()
        }
        "GetModuleBaseNameW" => {
            (crate::win32::kernel32::compat_ext::k32_get_module_base_name_w as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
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
    // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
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

/// resolve_rpcrt4_symbol - Resolver modul builtin `rpcrt4.dll`.
pub fn resolve_rpcrt4_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "UuidCreate" | "UuidCreateSequential" => (rpcrt4_uuid_create as *const ()).addr(),
        "UuidToStringA" => (rpcrt4_uuid_to_string_a as *const ()).addr(),
        "UuidToStringW" => (rpcrt4_uuid_to_string_w as *const ()).addr(),
        "RpcStringFreeA" => (rpcrt4_rpc_string_free_a as *const ()).addr(),
        "RpcStringFreeW" => (rpcrt4_rpc_string_free_w as *const ()).addr(),
        "UuidFromStringA" => (rpcrt4_uuid_from_string_a as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(
    propsys_propvar_to_str_alloc,
    "propsys.dll",
    "PropVariantToStringAlloc",
    StubReturnKind::Hresult(0x8000_4001)
);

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

/// resolve_propsys_symbol - Resolver modul builtin `propsys.dll`.
pub fn resolve_propsys_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "PropVariantToStringAlloc" => (propsys_propvar_to_str_alloc as *const ()).addr(),
        "PropVariantToInt64" => (propsys_propvar_to_int64 as *const ()).addr(),
        "PropVariantToUInt64" => (propsys_propvar_to_uint64 as *const ()).addr(),
        "PropVariantToInt32" => (propsys_propvar_to_int32 as *const ()).addr(),
        "PropVariantToUInt32" => (propsys_propvar_to_uint32 as *const ()).addr(),
        _ => return resolve_propsys_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(mf_aligned_buf, "mfplat.dll", "MFCreateAlignedMemoryBuffer", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_create_attributes, "mfplat.dll", "MFCreateAttributes", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_media_type, "mfplat.dll", "MFCreateMediaType", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_mem_buf, "mfplat.dll", "MFCreateMemoryBuffer", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_sample, "mfplat.dll", "MFCreateSample", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_shutdown, "mfplat.dll", "MFShutdown", StubReturnKind::Zero);
define_traced_stub!(mf_startup, "mfplat.dll", "MFStartup", StubReturnKind::Zero);

/// resolve_mfplat_symbol - Resolver modul builtin `mfplat.dll` (7 simbol).
pub fn resolve_mfplat_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "MFCreateAlignedMemoryBuffer" => (mf_aligned_buf as *const ()).addr(),
        "MFCreateAttributes" => (mf_create_attributes as *const ()).addr(),
        "MFCreateMediaType" => (mf_media_type as *const ()).addr(),
        "MFCreateMemoryBuffer" => (mf_mem_buf as *const ()).addr(),
        "MFCreateSample" => (mf_sample as *const ()).addr(),
        "MFShutdown" => (mf_shutdown as *const ()).addr(),
        "MFStartup" => (mf_startup as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(mfrw_from_url, "mfreadwrite.dll", "MFCreateSourceReaderFromURL", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mfrw_from_stream, "mfreadwrite.dll", "MFCreateSourceReaderFromByteStream", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mfrw_from_source, "mfreadwrite.dll", "MFCreateSourceReaderFromMediaSource", StubReturnKind::Hresult(0x8000_4001));

/// resolve_mfreadwrite_symbol - Resolver modul builtin `mfreadwrite.dll`.
pub fn resolve_mfreadwrite_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "MFCreateSourceReaderFromURL" => (mfrw_from_url as *const ()).addr(),
        "MFCreateSourceReaderFromByteStream" => (mfrw_from_stream as *const ()).addr(),
        "MFCreateSourceReaderFromMediaSource" => (mfrw_from_source as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


define_traced_stub!(hid_free_pd, "hid.dll", "HidD_FreePreparsedData", StubReturnKind::One);
define_traced_stub!(hid_get_attr, "hid.dll", "HidD_GetAttributes", StubReturnKind::Zero);
define_traced_stub!(hid_get_guid, "hid.dll", "HidD_GetHidGuid", StubReturnKind::Zero);
define_traced_stub!(hid_get_mfg, "hid.dll", "HidD_GetManufacturerString", StubReturnKind::Zero);
define_traced_stub!(hid_get_pd, "hid.dll", "HidD_GetPreparsedData", StubReturnKind::Zero);
define_traced_stub!(hid_get_prod, "hid.dll", "HidD_GetProductString", StubReturnKind::Zero);
define_traced_stub!(hid_get_ser, "hid.dll", "HidD_GetSerialNumberString", StubReturnKind::Zero);
define_traced_stub!(hid_btn_caps, "hid.dll", "HidP_GetButtonCaps", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_caps, "hid.dll", "HidP_GetCaps", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_data, "hid.dll", "HidP_GetData", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_val_caps, "hid.dll", "HidP_GetValueCaps", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_max_data, "hid.dll", "HidP_MaxDataListLength", StubReturnKind::Zero);
define_traced_stub!(hid_set_val, "hid.dll", "HidP_SetUsageValue", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_set_usg, "hid.dll", "HidP_SetUsages", StubReturnKind::NtStatus(0xC011_0001));

/// resolve_hid_symbol - Resolver modul builtin `hid.dll` (14 simbol).
pub fn resolve_hid_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "HidD_FreePreparsedData" => (hid_free_pd as *const ()).addr(),
        "HidD_GetAttributes" => (hid_get_attr as *const ()).addr(),
        "HidD_GetHidGuid" => (hid_get_guid as *const ()).addr(),
        "HidD_GetManufacturerString" => (hid_get_mfg as *const ()).addr(),
        "HidD_GetPreparsedData" => (hid_get_pd as *const ()).addr(),
        "HidD_GetProductString" => (hid_get_prod as *const ()).addr(),
        "HidD_GetSerialNumberString" => (hid_get_ser as *const ()).addr(),
        "HidP_GetButtonCaps" => (hid_btn_caps as *const ()).addr(),
        "HidP_GetCaps" => (hid_caps as *const ()).addr(),
        "HidP_GetData" => (hid_data as *const ()).addr(),
        "HidP_GetValueCaps" => (hid_val_caps as *const ()).addr(),
        "HidP_MaxDataListLength" => (hid_max_data as *const ()).addr(),
        "HidP_SetUsageValue" => (hid_set_val as *const ()).addr(),
        "HidP_SetUsages" => (hid_set_usg as *const ()).addr(),
        _ => return resolve_hid_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(imm_assoc, "imm32.dll", "ImmAssociateContext", StubReturnKind::Zero);
define_traced_stub!(imm_assoc_ex, "imm32.dll", "ImmAssociateContextEx", StubReturnKind::Zero);
define_traced_stub!(imm_get_comp, "imm32.dll", "ImmGetCompositionStringW", StubReturnKind::Zero);
define_traced_stub!(imm_get_ctx, "imm32.dll", "ImmGetContext", StubReturnKind::Zero);
define_traced_stub!(imm_get_conv, "imm32.dll", "ImmGetConversionStatus", StubReturnKind::Zero);
define_traced_stub!(imm_notify, "imm32.dll", "ImmNotifyIME", StubReturnKind::Zero);
define_traced_stub!(imm_release, "imm32.dll", "ImmReleaseContext", StubReturnKind::One);
define_traced_stub!(imm_set_comp, "imm32.dll", "ImmSetCompositionStringW", StubReturnKind::Zero);

/// resolve_imm32_symbol - Resolver modul builtin `imm32.dll` (8 simbol).
pub fn resolve_imm32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "ImmAssociateContext" => (imm_assoc as *const ()).addr(),
        "ImmAssociateContextEx" => (imm_assoc_ex as *const ()).addr(),
        "ImmGetCompositionStringW" => (imm_get_comp as *const ()).addr(),
        "ImmGetContext" => (imm_get_ctx as *const ()).addr(),
        "ImmGetConversionStatus" => (imm_get_conv as *const ()).addr(),
        "ImmNotifyIME" => (imm_notify as *const ()).addr(),
        "ImmReleaseContext" => (imm_release as *const ()).addr(),
        "ImmSetCompositionStringW" => (imm_set_comp as *const ()).addr(),
        "ImmCreateContext" | "ImmGetProperty" | "ImmSetCompositionFontW" | "ImmGetDescriptionW" => {
            (sys_stub_zero as *const ()).addr()
        }
        "ImmDestroyContext" => (imm_release as *const ()).addr(),
        _ => return resolve_imm32_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(wgl_create, "opengl32.dll", "wglCreateContext", StubReturnKind::Zero);
define_traced_stub!(wgl_delete, "opengl32.dll", "wglDeleteContext", StubReturnKind::Zero);
define_traced_stub!(wgl_cur_ctx, "opengl32.dll", "wglGetCurrentContext", StubReturnKind::Zero);
define_traced_stub!(wgl_cur_dc, "opengl32.dll", "wglGetCurrentDC", StubReturnKind::Zero);
define_traced_stub!(wgl_proc, "opengl32.dll", "wglGetProcAddress", StubReturnKind::Zero);
define_traced_stub!(wgl_make_cur, "opengl32.dll", "wglMakeCurrent", StubReturnKind::Zero);
define_traced_stub!(gl_bind_tex, "opengl32.dll", "glBindTexture", StubReturnKind::Zero);
define_traced_stub!(gl_get_int, "opengl32.dll", "glGetIntegerv", StubReturnKind::Zero);
define_traced_stub!(gl_tex_sub_2d, "opengl32.dll", "glTexSubImage2D", StubReturnKind::Zero);

/// resolve_opengl32_symbol - Resolver modul builtin `opengl32.dll` (9 simbol).
pub fn resolve_opengl32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "wglCreateContext" => (wgl_create as *const ()).addr(),
        "wglDeleteContext" => (wgl_delete as *const ()).addr(),
        "wglGetCurrentContext" => (wgl_cur_ctx as *const ()).addr(),
        "wglGetCurrentDC" => (wgl_cur_dc as *const ()).addr(),
        "wglGetProcAddress" => (wgl_proc as *const ()).addr(),
        "wglMakeCurrent" => (wgl_make_cur as *const ()).addr(),
        "glBindTexture" => (gl_bind_tex as *const ()).addr(),
        "glGetIntegerv" => (gl_get_int as *const ()).addr(),
        "glTexSubImage2D" => (gl_tex_sub_2d as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- `dinput8.dll` (1 simbol) ---

pub(super) extern "win64" fn dinput8_direct_input8_create(
    _hinst: u64,
    _dw_version: u32,
    _riidltf: *const u8,
    ppv_out: *mut u64,
    _punk_outer: u64,
) -> u32 {
    if !ppv_out.is_null() {
        // SAFETY: Kontrak `DirectInput8Create` menjamin `ppv_out` writable 8 byte.
        unsafe { ppv_out.write(0) };
    }
    E_NOINTERFACE
}

/// resolve_dinput8_symbol - Resolver modul builtin `dinput8.dll` (1 simbol).
pub fn resolve_dinput8_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("DirectInput8Create") = lookup else {
        return None;
    };
    let addr = (dinput8_direct_input8_create as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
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

/// resolve_userenv_symbol - Resolver modul builtin `userenv.dll` (1 simbol).
pub fn resolve_userenv_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "GetUserProfileDirectoryW" {
        let addr = (userenv_get_user_profile_directory_w as *const ()).addr();
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    resolve_userenv_ext_symbol(name)
}

// --- `wininet.dll` (11 traced stubs) ---

define_traced_stub!(inet_add_hdr, "wininet.dll", "HttpAddRequestHeadersA", StubReturnKind::Zero);
define_traced_stub!(inet_end_req, "wininet.dll", "HttpEndRequestA", StubReturnKind::Zero);
define_traced_stub!(inet_open_req, "wininet.dll", "HttpOpenRequestA", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(inet_query_info, "wininet.dll", "HttpQueryInfoA", StubReturnKind::Zero);
define_traced_stub!(inet_send_req_ex, "wininet.dll", "HttpSendRequestExA", StubReturnKind::Zero);
define_traced_stub!(inet_close_h, "wininet.dll", "InternetCloseHandle", StubReturnKind::One);
define_traced_stub!(inet_connect_a, "wininet.dll", "InternetConnectA", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(inet_open_a, "wininet.dll", "InternetOpenA", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(inet_read_file, "wininet.dll", "InternetReadFile", StubReturnKind::Zero);
define_traced_stub!(inet_set_opt, "wininet.dll", "InternetSetOptionA", StubReturnKind::One);
define_traced_stub!(inet_write_file, "wininet.dll", "InternetWriteFile", StubReturnKind::Zero);

/// resolve_wininet_symbol - Resolver modul builtin `wininet.dll` (11 traced stubs).
pub fn resolve_wininet_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "HttpAddRequestHeadersA" => (inet_add_hdr as *const ()).addr(),
        "HttpEndRequestA" => (inet_end_req as *const ()).addr(),
        "HttpOpenRequestA" => (inet_open_req as *const ()).addr(),
        "HttpQueryInfoA" => (inet_query_info as *const ()).addr(),
        "HttpSendRequestExA" => (inet_send_req_ex as *const ()).addr(),
        "InternetCloseHandle" => (inet_close_h as *const ()).addr(),
        "InternetConnectA" => (inet_connect_a as *const ()).addr(),
        "InternetOpenA" => (inet_open_a as *const ()).addr(),
        "InternetReadFile" => (inet_read_file as *const ()).addr(),
        "InternetSetOptionA" => (inet_set_opt as *const ()).addr(),
        "InternetWriteFile" => (inet_write_file as *const ()).addr(),
        _ => return resolve_wininet_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}



// --- `userenv.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(userenv_ext_116, "userenv.dll", "CreateEnvironmentBlock", StubReturnKind::Zero);
define_traced_stub!(userenv_ext_117, "userenv.dll", "DestroyEnvironmentBlock", StubReturnKind::Zero);
define_traced_stub!(userenv_ext_118, "userenv.dll", "EnterCriticalPolicySection", StubReturnKind::Zero);
define_traced_stub!(userenv_ext_119, "userenv.dll", "LeaveCriticalPolicySection", StubReturnKind::Zero);
define_traced_stub!(userenv_ext_120, "userenv.dll", "RegisterGPNotification", StubReturnKind::Zero);
define_traced_stub!(userenv_ext_121, "userenv.dll", "UnregisterGPNotification", StubReturnKind::Zero);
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

/// resolve_userenv_ext_symbol - Resolver perluasan `userenv.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `userenv.dll`.
pub fn resolve_userenv_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CreateEnvironmentBlock" => (userenv_ext_116 as *const ()).addr(),
        "DestroyEnvironmentBlock" => (userenv_ext_117 as *const ()).addr(),
        "EnterCriticalPolicySection" => (userenv_ext_118 as *const ()).addr(),
        "LeaveCriticalPolicySection" => (userenv_ext_119 as *const ()).addr(),
        "RegisterGPNotification" => (userenv_ext_120 as *const ()).addr(),
        "UnregisterGPNotification" => (userenv_ext_121 as *const ()).addr(),
        "CreateAppContainerProfile"
        | "DeriveAppContainerSidFromAppContainerName" => (userenv_e_notimpl as *const ()).addr(),
        "GetProfileType" => (userenv_get_profile_type as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- `imm32.dll` (+4 bernama, +0 ordinal) ---
define_traced_stub!(imm32_ext_122, "imm32.dll", "ImmGetIMEFileNameW", StubReturnKind::Zero);
define_traced_stub!(imm32_ext_123, "imm32.dll", "ImmSetCandidateWindow", StubReturnKind::Zero);
define_traced_stub!(imm32_ext_124, "imm32.dll", "ImmSetCompositionWindow", StubReturnKind::Zero);
define_traced_stub!(imm32_ext_125, "imm32.dll", "ImmSetOpenStatus", StubReturnKind::Zero);

/// resolve_imm32_ext_symbol - Resolver perluasan `imm32.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `imm32.dll`.
pub fn resolve_imm32_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ImmGetIMEFileNameW" => (imm32_ext_122 as *const ()).addr(),
        "ImmSetCandidateWindow" => (imm32_ext_123 as *const ()).addr(),
        "ImmSetCompositionWindow" => (imm32_ext_124 as *const ()).addr(),
        "ImmSetOpenStatus" => (imm32_ext_125 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- `propsys.dll` (+4 bernama, +0 ordinal) ---
define_traced_stub!(propsys_ext_126, "propsys.dll", "InitPropVariantFromCLSID", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(propsys_ext_127, "propsys.dll", "PSCreateMemoryPropertyStore", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(propsys_ext_128, "propsys.dll", "PSGetPropertyKeyFromName", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(propsys_ext_129, "propsys.dll", "VariantCompare", StubReturnKind::Hresult(0x8000_4001u32));

/// resolve_propsys_ext_symbol - Resolver perluasan `propsys.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `propsys.dll`.
pub fn resolve_propsys_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "InitPropVariantFromCLSID" => (propsys_ext_126 as *const ()).addr(),
        "PSCreateMemoryPropertyStore" => (propsys_ext_127 as *const ()).addr(),
        "PSGetPropertyKeyFromName" => (propsys_ext_128 as *const ()).addr(),
        "VariantCompare" => (propsys_ext_129 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- `hid.dll` (+3 bernama, +0 ordinal) ---
define_traced_stub!(hid_ext_133, "hid.dll", "HidP_GetScaledUsageValue", StubReturnKind::NtStatus(0xC011_0001u32));
define_traced_stub!(hid_ext_134, "hid.dll", "HidP_GetUsageValue", StubReturnKind::NtStatus(0xC011_0001u32));
define_traced_stub!(hid_ext_135, "hid.dll", "HidP_GetUsagesEx", StubReturnKind::NtStatus(0xC011_0001u32));

/// resolve_hid_ext_symbol - Resolver perluasan `hid.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `hid.dll`.
pub fn resolve_hid_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "HidP_GetScaledUsageValue" => (hid_ext_133 as *const ()).addr(),
        "HidP_GetUsageValue" => (hid_ext_134 as *const ()).addr(),
        "HidP_GetUsagesEx" => (hid_ext_135 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- `wininet.dll` (+1 bernama, +0 ordinal) ---
define_traced_stub!(wininet_ext_137, "wininet.dll", "GetUrlCacheEntryInfoExW", StubReturnKind::Zero);

/// resolve_wininet_ext_symbol - Resolver perluasan `wininet.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `wininet.dll`.
pub fn resolve_wininet_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetUrlCacheEntryInfoExW" => (wininet_ext_137 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

