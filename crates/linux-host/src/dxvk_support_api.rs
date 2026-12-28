// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host minimal Wave 2A untuk `ADVAPI32.dll` (6), `SETUPAPI.dll` (4), dan `VERSION.dll` (3).

use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::nt_types::ModuleHandle;
use windows_runtime::symbol_registry::{SymbolId, SymbolRegistry};

use crate::win64_api::trace_named_call;

/// Handle sintetis modul builtin `advapi32.dll`.
pub const BUILTIN_ADVAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0003);
/// Handle sintetis modul builtin `setupapi.dll`.
pub const BUILTIN_SETUPAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0004);
/// Handle sintetis modul builtin `version.dll`.
pub const BUILTIN_VERSION_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0005);
/// Handle sintetis modul builtin `ntdll.dll` (lookup dinamis DXVK).
pub const BUILTIN_NTDLL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0009);

static PROCESS_SHUTDOWN_IN_PROGRESS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// set_process_shutdown_in_progress - Menandai fase pelepasan modul saat proses keluar.
pub fn set_process_shutdown_in_progress(active: bool) {
    PROCESS_SHUTDOWN_IN_PROGRESS.store(active, Ordering::Release);
}

extern "win64" fn ntdll_rtl_dll_shutdown_in_progress() -> u8 {
    let active = u8::from(PROCESS_SHUTDOWN_IN_PROGRESS.load(Ordering::Acquire));
    trace_named_call("ntdll.dll", "RtlDllShutdownInProgress", u64::from(active));
    active
}

/// resolve_ntdll_symbol - Resolver modul builtin minimal `ntdll.dll` untuk query dinamis DXVK.
pub fn resolve_ntdll_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "RtlDllShutdownInProgress" {
        let addr = (ntdll_rtl_dll_shutdown_in_progress as *const ()).addr();
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    None
}

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const INVALID_HANDLE_VALUE: u64 = 0xFFFF_FFFF_FFFF_FFFF;

static NEXT_LUID: AtomicU64 = AtomicU64::new(0x0001_0000);

/// LuidLayout - Struktur ABI `LUID` Windows (8 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LuidLayout {
    /// Bagian rendah 32-bit `LUID`.
    pub low_part: u32,
    /// Bagian tinggi 32-bit bertanda `LUID`.
    pub high_part: i32,
}

const _: () = assert!(core::mem::size_of::<LuidLayout>() == 8);
const _: () = assert!(core::mem::offset_of!(LuidLayout, high_part) == 4);

extern "win64" fn advapi32_allocate_locally_unique_id(luid_out: *mut LuidLayout) -> i32 {
    if luid_out.is_null() {
        trace_named_call("advapi32.dll", "AllocateLocallyUniqueId", 0);
        return 0;
    }
    let val = NEXT_LUID.fetch_add(1, Ordering::Relaxed);
    let low_part = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(1);
    let high_bits = u32::try_from(val >> 32).unwrap_or(0);
    let high_part = i32::from_ne_bytes(high_bits.to_ne_bytes());
    // SAFETY: Pemanggil Win64 menjamin `luid_out` non-null dan writable 8 byte.
    unsafe {
        luid_out.write(LuidLayout {
            low_part,
            high_part,
        });
    }
    trace_named_call("advapi32.dll", "AllocateLocallyUniqueId", 1);
    1
}

extern "win64" fn advapi32_reg_close_key(_hkey: u64) -> u32 {
    trace_named_call("advapi32.dll", "RegCloseKey", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_notify_change_key_value(
    _hkey: u64,
    _watch_subtree: i32,
    _notify_filter: u32,
    _event: u64,
    _asynchronous: i32,
) -> u32 {
    trace_named_call(
        "advapi32.dll",
        "RegNotifyChangeKeyValue",
        u64::from(ERROR_SUCCESS),
    );
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_open_key_ex_a(
    _hkey: u64,
    _sub_key: *const u8,
    _options: u32,
    _sam_desired: u32,
    result_out: *mut u64,
) -> u32 {
    if !result_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `result_out` writable 8 byte bila non-null.
        unsafe { result_out.write(0) };
    }
    trace_named_call(
        "advapi32.dll",
        "RegOpenKeyExA",
        u64::from(ERROR_FILE_NOT_FOUND),
    );
    ERROR_FILE_NOT_FOUND
}

extern "win64" fn advapi32_reg_query_value_ex_a(
    _hkey: u64,
    _value_name: *const u8,
    _reserved: *mut u32,
    _type_out: *mut u32,
    _data: *mut u8,
    _data_len: *mut u32,
) -> u32 {
    trace_named_call(
        "advapi32.dll",
        "RegQueryValueExA",
        u64::from(ERROR_FILE_NOT_FOUND),
    );
    ERROR_FILE_NOT_FOUND
}

extern "win64" fn advapi32_reg_query_value_ex_w(
    _hkey: u64,
    _value_name: *const u16,
    _reserved: *mut u32,
    _type_out: *mut u32,
    _data: *mut u8,
    _data_len: *mut u32,
) -> u32 {
    trace_named_call(
        "advapi32.dll",
        "RegQueryValueExW",
        u64::from(ERROR_FILE_NOT_FOUND),
    );
    ERROR_FILE_NOT_FOUND
}

extern "win64" fn setupapi_get_class_devs_w(
    _class_guid: *const u8,
    _enumerator: *const u16,
    _hwnd_parent: u64,
    _flags: u32,
) -> u64 {
    trace_named_call("setupapi.dll", "SetupDiGetClassDevsW", INVALID_HANDLE_VALUE);
    INVALID_HANDLE_VALUE
}

extern "win64" fn setupapi_enum_device_interfaces(
    _dev_info_set: u64,
    _dev_info_data: *mut u8,
    _interface_class_guid: *const u8,
    _member_index: u32,
    _device_interface_data: *mut u8,
) -> i32 {
    crate::win64_api::set_current_last_error(ERROR_NO_MORE_ITEMS);
    trace_named_call("setupapi.dll", "SetupDiEnumDeviceInterfaces", 0);
    0
}

extern "win64" fn setupapi_get_device_interface_detail_w(
    _dev_info_set: u64,
    _device_interface_data: *mut u8,
    _device_interface_detail_data: *mut u8,
    _detail_size: u32,
    _required_size: *mut u32,
    _dev_info_data: *mut u8,
) -> i32 {
    crate::win64_api::set_current_last_error(ERROR_INVALID_PARAMETER);
    trace_named_call("setupapi.dll", "SetupDiGetDeviceInterfaceDetailW", 0);
    0
}

extern "win64" fn setupapi_open_dev_reg_key(
    _dev_info_set: u64,
    _dev_info_data: *mut u8,
    _scope: u32,
    _hw_profile: u32,
    _key_type: u32,
    _sam_desired: u32,
) -> u64 {
    crate::win64_api::set_current_last_error(ERROR_FILE_NOT_FOUND);
    trace_named_call("setupapi.dll", "SetupDiOpenDevRegKey", INVALID_HANDLE_VALUE);
    INVALID_HANDLE_VALUE
}

extern "win64" fn version_get_file_version_info_size_a(
    _filename: *const u8,
    handle_out: *mut u32,
) -> u32 {
    if !handle_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `handle_out` writable 4 byte bila non-null.
        unsafe { handle_out.write(0) };
    }
    trace_named_call("version.dll", "GetFileVersionInfoSizeA", 0);
    0
}

extern "win64" fn version_get_file_version_info_a(
    _filename: *const u8,
    _handle: u32,
    _len: u32,
    _data: *mut u8,
) -> i32 {
    trace_named_call("version.dll", "GetFileVersionInfoA", 0);
    0
}

extern "win64" fn version_ver_query_value_a(
    _block: *const u8,
    _sub_block: *const u8,
    buf_out: *mut *mut u8,
    len_out: *mut u32,
) -> i32 {
    if !buf_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `buf_out` writable bila non-null.
        unsafe { buf_out.write(core::ptr::null_mut()) };
    }
    if !len_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `len_out` writable bila non-null.
        unsafe { len_out.write(0) };
    }
    trace_named_call("version.dll", "VerQueryValueA", 0);
    0
}

/// handler_address - Mengembalikan `VirtualAddress` handler `ADVAPI32`/`SETUPAPI`/`VERSION` untuk `id`.
///
/// # Parameters
/// - `id`: Varian `SymbolId`.
///
/// # Returns
/// `Some(VirtualAddress)` bila `id` termasuk dalam 13 simbol Wave 2A ketiga DLL tersebut.
///
/// # Context
/// Dipakai oleh `resolve_*_symbol` dan `win64_api::handler_address`.
pub fn handler_address(id: SymbolId) -> Option<VirtualAddress> {
    let raw = match id {
        SymbolId::AllocateLocallyUniqueId => (advapi32_allocate_locally_unique_id as *const ()).addr(),
        SymbolId::RegCloseKey => (advapi32_reg_close_key as *const ()).addr(),
        SymbolId::RegNotifyChangeKeyValue => (advapi32_reg_notify_change_key_value as *const ()).addr(),
        SymbolId::RegOpenKeyExA => (advapi32_reg_open_key_ex_a as *const ()).addr(),
        SymbolId::RegQueryValueExA => (advapi32_reg_query_value_ex_a as *const ()).addr(),
        SymbolId::RegQueryValueExW => (advapi32_reg_query_value_ex_w as *const ()).addr(),
        SymbolId::SetupDiEnumDeviceInterfaces => (setupapi_enum_device_interfaces as *const ()).addr(),
        SymbolId::SetupDiGetClassDevsW => (setupapi_get_class_devs_w as *const ()).addr(),
        SymbolId::SetupDiGetDeviceInterfaceDetailW => {
            (setupapi_get_device_interface_detail_w as *const ()).addr()
        }
        SymbolId::SetupDiOpenDevRegKey => (setupapi_open_dev_reg_key as *const ()).addr(),
        SymbolId::GetFileVersionInfoA => (version_get_file_version_info_a as *const ()).addr(),
        SymbolId::GetFileVersionInfoSizeA => (version_get_file_version_info_size_a as *const ()).addr(),
        SymbolId::VerQueryValueA => (version_ver_query_value_a as *const ()).addr(),
        _ => return None,
    };
    u64::try_from(raw).ok().map(VirtualAddress::new)
}

/// resolve_advapi32_symbol - Callback `BuiltinModuleRegistry` untuk `advapi32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada subset `advapi32.dll` Wave 2A.
///
/// # Context
/// Dipakai oleh `ModuleLoader`.
pub fn resolve_advapi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let id = SymbolRegistry::wave_two_a().resolve("advapi32.dll", name)?;
    handler_address(id)
}

/// resolve_setupapi_symbol - Callback `BuiltinModuleRegistry` untuk `setupapi.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada subset `setupapi.dll` Wave 2A.
///
/// # Context
/// Dipakai oleh `ModuleLoader`.
pub fn resolve_setupapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let id = SymbolRegistry::wave_two_a().resolve("setupapi.dll", name)?;
    handler_address(id)
}

/// resolve_version_symbol - Callback `BuiltinModuleRegistry` untuk `version.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada subset `version.dll` Wave 2A.
///
/// # Context
/// Dipakai oleh `ModuleLoader`.
pub fn resolve_version_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let id = SymbolRegistry::wave_two_a().resolve("version.dll", name)?;
    handler_address(id)
}

#[cfg(test)]
mod tests {
    use smallvec::SmallVec;

    use super::*;

    #[test]
    fn dxvk_support_api_covers_all_thirteen_advapi_setupapi_version_symbols_uniquely() {
        let mut seen = SmallVec::<[VirtualAddress; 16]>::new();
        for entry in SymbolRegistry::wave_two_a().entries() {
            if matches!(entry.library, "advapi32.dll" | "setupapi.dll" | "version.dll") {
                let Some(addr) = handler_address(entry.id) else {
                    panic!("missing handler for {}!{}", entry.library, entry.name);
                };
                assert_ne!(addr.as_u64(), 0);
                assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
                seen.push(addr);
            }
        }
        assert_eq!(seen.len(), 13);
    }

    #[test]
    fn dxvk_support_api_luid_monotonic_and_registry_missing_key_returns_not_found() {
        let mut l1 = LuidLayout::default();
        let mut l2 = LuidLayout::default();
        assert_eq!(advapi32_allocate_locally_unique_id(&mut l1), 1);
        assert_eq!(advapi32_allocate_locally_unique_id(&mut l2), 1);
        assert_ne!(l1, l2);

        let mut hkey = 0x1234u64;
        assert_eq!(
            advapi32_reg_open_key_ex_a(
                0,
                c"SOFTWARE\\Test".as_ptr().cast::<u8>(),
                0,
                0,
                &mut hkey
            ),
            ERROR_FILE_NOT_FOUND
        );
        assert_eq!(hkey, 0);
        assert_eq!(
            setupapi_get_class_devs_w(core::ptr::null(), core::ptr::null(), 0, 0),
            INVALID_HANDLE_VALUE
        );
        assert_eq!(
            version_get_file_version_info_size_a(
                c"dxgi.dll".as_ptr().cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
    }

    #[test]
    fn dxvk_support_api_ntdll_rtl_dll_shutdown_in_progress_reflects_flag() {
        set_process_shutdown_in_progress(false);
        let addr = resolve_ntdll_symbol(SymbolLookup::Name("RtlDllShutdownInProgress"));
        assert!(addr.is_some());
        assert!(resolve_ntdll_symbol(SymbolLookup::Name("DoesNotExist")).is_none());
        let ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(addr.map_or(0, |a| a.as_u64())).unwrap_or(0),
        );
        // SAFETY: `resolve_ntdll_symbol` mengembalikan `extern "win64" fn() -> u8`.
        let f: extern "win64" fn() -> u8 = unsafe { core::mem::transmute(ptr) };
        assert_eq!(f(), 0);
        set_process_shutdown_in_progress(true);
        assert_eq!(f(), 1);
        set_process_shutdown_in_progress(false);
    }
}
