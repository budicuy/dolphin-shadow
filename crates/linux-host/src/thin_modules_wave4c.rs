// Copyright (c) budicuy by dolphin developer 2026
//! 5 modul builtin tipis Wave 4C (`avrt`, `psapi`, `rpcrt4`, `propsys`, `mfplat`).

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::ModuleHandle;

use crate::define_traced_stub;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_getrandom, sys_openat, sys_read,
};
use crate::runtime::traced_stub::StubReturnKind;
use crate::win64_api::trace_named_call;

/// Handle sintetis modul builtin `avrt.dll`.
pub const BUILTIN_AVRT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001E);
/// Handle sintetis modul builtin `psapi.dll`.
pub const BUILTIN_PSAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001F);
/// Handle sintetis modul builtin `rpcrt4.dll`.
pub const BUILTIN_RPCRT4_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0020);
/// Handle sintetis modul builtin `propsys.dll`.
pub const BUILTIN_PROPSYS_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0021);
/// Handle sintetis modul builtin `mfplat.dll`.
pub const BUILTIN_MFPLAT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0022);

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

define_traced_stub!(avrt_set_mm, "avrt.dll", "AvSetMmThreadCharacteristicsA", StubReturnKind::One);
define_traced_stub!(avrt_revert_mm, "avrt.dll", "AvRevertMmThreadCharacteristics", StubReturnKind::One);

/// resolve_avrt_symbol - Resolver modul builtin `avrt.dll` (2 simbol).
pub fn resolve_avrt_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "AvSetMmThreadCharacteristicsA" => (avrt_set_mm as *const ()).addr(),
        "AvRevertMmThreadCharacteristics" => (avrt_revert_mm as *const ()).addr(),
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

/// resolve_psapi_symbol - Resolver modul builtin `psapi.dll` (1 simbol).
pub fn resolve_psapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("GetProcessMemoryInfo") = lookup else {
        return None;
    };
    let addr = (psapi_get_process_memory_info as *const ()).addr();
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

/// resolve_rpcrt4_symbol - Resolver modul builtin `rpcrt4.dll` (1 simbol).
pub fn resolve_rpcrt4_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("UuidCreate") = lookup else {
        return None;
    };
    let addr = (rpcrt4_uuid_create as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(
    propsys_propvar_to_str_alloc,
    "propsys.dll",
    "PropVariantToStringAlloc",
    StubReturnKind::Hresult(0x8000_4001)
);

/// resolve_propsys_symbol - Resolver modul builtin `propsys.dll` (1 simbol).
pub fn resolve_propsys_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "PropVariantToStringAlloc" {
        let addr = (propsys_propvar_to_str_alloc as *const ()).addr();
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    crate::cef_os_wave5b::resolve_propsys_wave5b_symbol(name)
}

define_traced_stub!(mf_aligned_buf, "mfplat.dll", "MFCreateAlignedMemoryBuffer", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_media_type, "mfplat.dll", "MFCreateMediaType", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_mem_buf, "mfplat.dll", "MFCreateMemoryBuffer", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_sample, "mfplat.dll", "MFCreateSample", StubReturnKind::Hresult(0x8000_4001));
define_traced_stub!(mf_shutdown, "mfplat.dll", "MFShutdown", StubReturnKind::Zero);
define_traced_stub!(mf_startup, "mfplat.dll", "MFStartup", StubReturnKind::Zero);

/// resolve_mfplat_symbol - Resolver modul builtin `mfplat.dll` (6 simbol).
pub fn resolve_mfplat_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "MFCreateAlignedMemoryBuffer" => (mf_aligned_buf as *const ()).addr(),
        "MFCreateMediaType" => (mf_media_type as *const ()).addr(),
        "MFCreateMemoryBuffer" => (mf_mem_buf as *const ()).addr(),
        "MFCreateSample" => (mf_sample as *const ()).addr(),
        "MFShutdown" => (mf_shutdown as *const ()).addr(),
        "MFStartup" => (mf_startup as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve_fn(resolver: fn(SymbolLookup<'_>) -> Option<VirtualAddress>, name: &str) -> *const () {
        let Some(va) = resolver(SymbolLookup::Name(name)) else {
            panic!("missing thin module symbol: {name}");
        };
        assert_ne!(va.as_u64(), 0);
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    }

    #[test]
    fn thin_modules_wave4c_psapi_statm_uuid_v4_and_all_resolvers_work() {
        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let get_mem: extern "win64" fn(u64, *mut u8, u32) -> i32 =
                core::mem::transmute(resolve_fn(resolve_psapi_symbol, "GetProcessMemoryInfo"));
            let mut counters = [0u8; 72];
            assert_eq!(get_mem(u64::MAX, counters.as_mut_ptr(), 72), 1);
            let working_set = u64::from_le_bytes([
                counters[16], counters[17], counters[18], counters[19],
                counters[20], counters[21], counters[22], counters[23],
            ]);
            assert!(working_set > 0);
            assert_eq!(get_mem(u64::MAX, counters.as_mut_ptr(), 40), 0);

            let uuid_create: extern "win64" fn(*mut [u8; 16]) -> i32 =
                core::mem::transmute(resolve_fn(resolve_rpcrt4_symbol, "UuidCreate"));
            let mut u1 = [0u8; 16];
            let mut u2 = [0u8; 16];
            assert_eq!(uuid_create(&mut u1), 0);
            assert_eq!(uuid_create(&mut u2), 0);
            assert_ne!(u1, u2);
            assert_eq!(u1[7] >> 4, 4);
            assert_eq!(u1[8] & 0xC0, 0x80);

            let _ = resolve_fn(resolve_avrt_symbol, "AvSetMmThreadCharacteristicsA");
            let _ = resolve_fn(resolve_avrt_symbol, "AvRevertMmThreadCharacteristics");
            let _ = resolve_fn(resolve_propsys_symbol, "PropVariantToStringAlloc");
            for mf in [
                "MFCreateAlignedMemoryBuffer",
                "MFCreateMediaType",
                "MFCreateMemoryBuffer",
                "MFCreateSample",
                "MFShutdown",
                "MFStartup",
            ] {
                let _ = resolve_fn(resolve_mfplat_symbol, mf);
            }
        }
    }
}
