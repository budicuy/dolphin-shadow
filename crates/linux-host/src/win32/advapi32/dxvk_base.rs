// Copyright (c) budicuy by dolphin developer 2026
//! Resolver & handler dasar `advapi32.dll`, `setupapi.dll`, dan `version.dll` (persiapan DXVK).

use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::symbols::{SymbolId, SymbolRegistry};

pub use crate::win32::handles::{BUILTIN_ADVAPI32_HANDLE, BUILTIN_SETUPAPI_HANDLE, BUILTIN_VERSION_HANDLE};
use crate::win32::ntdll::*;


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

pub(super) extern "win64" fn advapi32_allocate_locally_unique_id(luid_out: *mut LuidLayout) -> i32 {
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

pub(super) extern "win64" fn advapi32_reg_close_key(_hkey: u64) -> u32 {
    trace_named_call("advapi32.dll", "RegCloseKey", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

pub(super) extern "win64" fn advapi32_reg_notify_change_key_value(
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

pub(super) extern "win64" fn advapi32_reg_open_key_ex_a(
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

pub(super) extern "win64" fn advapi32_reg_query_value_ex_a(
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

pub(super) extern "win64" fn advapi32_reg_query_value_ex_w(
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

pub(super) extern "win64" fn setupapi_get_class_devs_w(
    _class_guid: *const u8,
    _enumerator: *const u16,
    _hwnd_parent: u64,
    _flags: u32,
) -> u64 {
    trace_named_call("setupapi.dll", "SetupDiGetClassDevsW", INVALID_HANDLE_VALUE);
    INVALID_HANDLE_VALUE
}

pub(super) extern "win64" fn setupapi_enum_device_interfaces(
    _dev_info_set: u64,
    _dev_info_data: *mut u8,
    _interface_class_guid: *const u8,
    _member_index: u32,
    _device_interface_data: *mut u8,
) -> i32 {
    crate::win32::kernel32::set_current_last_error(ERROR_NO_MORE_ITEMS);
    trace_named_call("setupapi.dll", "SetupDiEnumDeviceInterfaces", 0);
    0
}

pub(super) extern "win64" fn setupapi_get_device_interface_detail_w(
    _dev_info_set: u64,
    _device_interface_data: *mut u8,
    _device_interface_detail_data: *mut u8,
    _detail_size: u32,
    _required_size: *mut u32,
    _dev_info_data: *mut u8,
) -> i32 {
    crate::win32::kernel32::set_current_last_error(ERROR_INVALID_PARAMETER);
    trace_named_call("setupapi.dll", "SetupDiGetDeviceInterfaceDetailW", 0);
    0
}

pub(super) extern "win64" fn setupapi_open_dev_reg_key(
    _dev_info_set: u64,
    _dev_info_data: *mut u8,
    _scope: u32,
    _hw_profile: u32,
    _key_type: u32,
    _sam_desired: u32,
) -> u64 {
    crate::win32::kernel32::set_current_last_error(ERROR_FILE_NOT_FOUND);
    trace_named_call("setupapi.dll", "SetupDiOpenDevRegKey", INVALID_HANDLE_VALUE);
    INVALID_HANDLE_VALUE
}

pub(super) extern "win64" fn version_get_file_version_info_size_a(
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

pub(super) extern "win64" fn version_get_file_version_info_a(
    _filename: *const u8,
    _handle: u32,
    _len: u32,
    _data: *mut u8,
) -> i32 {
    trace_named_call("version.dll", "GetFileVersionInfoA", 0);
    0
}

pub(super) extern "win64" fn version_ver_query_value_a(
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

pub(super) extern "win64" fn advapi32_initialize_acl(acl: *mut u8, acl_length: u32, revision: u32) -> i32 {
    if acl.is_null() || acl_length < 8 {
        trace_named_call("advapi32.dll", "InitializeAcl", 0);
        return 0;
    }
    let rev_byte = u8::try_from(revision & 0xFF).unwrap_or(2);
    let size_u16 = u16::try_from(acl_length.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
    // SAFETY: `acl` non-null dan `acl_length >= 8` menjamin 8 byte header `ACL` writable.
    unsafe {
        core::ptr::write_bytes(acl, 0, 8);
        acl.write(rev_byte);
        acl.add(2).cast::<u16>().write_unaligned(size_u16);
    }
    trace_named_call("advapi32.dll", "InitializeAcl", 1);
    1
}

pub(super) extern "win64" fn advapi32_initialize_security_descriptor(sd: *mut u8, revision: u32) -> i32 {
    if sd.is_null() || revision != 1 {
        trace_named_call("advapi32.dll", "InitializeSecurityDescriptor", 0);
        return 0;
    }
    // SAFETY: `SECURITY_DESCRIPTOR` x64 berukuran 40 byte dan writable bila non-null.
    unsafe {
        core::ptr::write_bytes(sd, 0, 40);
        sd.write(1);
    }
    trace_named_call("advapi32.dll", "InitializeSecurityDescriptor", 1);
    1
}

pub(super) extern "win64" fn advapi32_set_security_descriptor_dacl(
    sd: *mut u8,
    dacl_present: i32,
    _dacl: *const u8,
    dacl_defaulted: i32,
) -> i32 {
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_DEFAULTED: u16 = 0x0008;
    if sd.is_null() {
        trace_named_call("advapi32.dll", "SetSecurityDescriptorDacl", 0);
        return 0;
    }
    // SAFETY: `sd` non-null dan `Control` berada di offset 2..4 `SECURITY_DESCRIPTOR`.
    unsafe {
        let mut ctrl = sd.add(2).cast::<u16>().read_unaligned();
        ctrl &= !(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
        if dacl_present != 0 {
            ctrl |= SE_DACL_PRESENT;
        }
        if dacl_defaulted != 0 {
            ctrl |= SE_DACL_DEFAULTED;
        }
        sd.add(2).cast::<u16>().write_unaligned(ctrl);
    }
    trace_named_call("advapi32.dll", "SetSecurityDescriptorDacl", 1);
    1
}

pub(super) extern "win64" fn advapi32_add_access_allowed_ace(
    acl: *mut u8,
    _revision: u32,
    _access_mask: u32,
    _sid: *const u8,
) -> i32 {
    let ok = i32::from(!acl.is_null());
    trace_named_call("advapi32.dll", "AddAccessAllowedAce", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn advapi32_add_access_allowed_ace_ex(
    acl: *mut u8,
    _revision: u32,
    _ace_flags: u32,
    _access_mask: u32,
    _sid: *const u8,
) -> i32 {
    let ok = i32::from(!acl.is_null());
    trace_named_call("advapi32.dll", "AddAccessAllowedAceEx", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn advapi32_get_length_sid(sid: *const u8) -> u32 {
    if sid.is_null() {
        return 0;
    }
    // SAFETY: Offset 1 pada `SID` Windows menyimpan `SubAuthorityCount`.
    let count = unsafe { sid.add(1).read() };
    let clamped = u32::from(count.min(15));
    8u32.saturating_add(clamped.saturating_mul(4))
}

pub(super) extern "win64" fn advapi32_is_valid_sid(sid: *const u8) -> i32 {
    if sid.is_null() {
        return 0;
    }
    // SAFETY: Offset 0 menyimpan `Revision` (1), offset 1 menyimpan `SubAuthorityCount` (<= 15).
    let (rev, count) = unsafe { (sid.read(), sid.add(1).read()) };
    i32::from(rev == 1 && count <= 15)
}

pub(super) extern "win64" fn advapi32_equal_sid(sid1: *const u8, sid2: *const u8) -> i32 {
    if advapi32_is_valid_sid(sid1) == 0 || advapi32_is_valid_sid(sid2) == 0 {
        return 0;
    }
    let len1 = advapi32_get_length_sid(sid1);
    let len2 = advapi32_get_length_sid(sid2);
    if len1 != len2 {
        return 0;
    }
    let n = usize::try_from(len1).unwrap_or(0);
    // SAFETY: Kedua SID tervalidasi dengan panjang `n` byte.
    let (s1, s2) = unsafe { (core::slice::from_raw_parts(sid1, n), core::slice::from_raw_parts(sid2, n)) };
    i32::from(s1 == s2)
}

pub(super) extern "win64" fn advapi32_copy_sid(dst_len: u32, dst: *mut u8, src: *const u8) -> i32 {
    if dst.is_null() || advapi32_is_valid_sid(src) == 0 {
        return 0;
    }
    let needed = advapi32_get_length_sid(src);
    if dst_len < needed {
        return 0;
    }
    let n = usize::try_from(needed).unwrap_or(0);
    // SAFETY: `dst_len >= needed` dan `src` adalah SID valid sepanjang `n` byte.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, n) };
    1
}

pub(super) extern "win64" fn advapi32_get_sid_sub_authority_count(sid: *const u8) -> *const u8 {
    if sid.is_null() {
        return core::ptr::null();
    }
    // SAFETY: Offset 1 pada `SID` menyimpan `SubAuthorityCount`.
    unsafe { sid.add(1) }
}

pub(super) extern "win64" fn advapi32_get_sid_sub_authority(sid: *const u8, index: u32) -> *const u32 {
    if advapi32_is_valid_sid(sid) == 0 {
        return core::ptr::null();
    }
    // SAFETY: Offset 1 tervalidasi `<= 15`.
    let count = u32::from(unsafe { sid.add(1).read() });
    if index >= count {
        return core::ptr::null();
    }
    let off = 8usize.saturating_add(usize::try_from(index).unwrap_or(0).saturating_mul(4));
    // SAFETY: `index < count <= 15` menjamin `SID` memiliki elemen `SubAuthority[index]`.
    unsafe { sid.add(off).cast::<u32>() }
}

pub(super) extern "win64" fn advapi32_get_kernel_object_security(
    _handle: u64,
    _security_info: u32,
    sd_out: *mut u8,
    sd_len: u32,
    len_needed: *mut u32,
) -> i32 {
    const SD_SIZE: u32 = 40;
    if !len_needed.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `len_needed` writable 4 byte bila non-null.
        unsafe { len_needed.write(SD_SIZE) };
    }
    if sd_out.is_null() || sd_len < SD_SIZE {
        crate::win32::kernel32::set_last_error_code(122); // ERROR_INSUFFICIENT_BUFFER
        trace_named_call("advapi32.dll", "GetKernelObjectSecurity", 0);
        return 0;
    }
    // SAFETY: `sd_out` non-null dan `sd_len >= 40`.
    unsafe {
        core::ptr::write_bytes(sd_out, 0, usize::try_from(SD_SIZE).unwrap_or(40));
        sd_out.write(1); // Revision = 1
        // SE_SELF_RELATIVE (0x8000) | SE_SACL_PRESENT (0x0010) | SE_DACL_PRESENT (0x0004)
        sd_out.add(2).cast::<u16>().write_unaligned(0x8014);
        // SECURITY_DESCRIPTOR_RELATIVE.Sacl = 20, .Dacl = 28.
        sd_out.add(12).cast::<u32>().write_unaligned(20);
        sd_out.add(16).cast::<u32>().write_unaligned(28);
        // Empty SACL header at offset 20: ACL_REVISION=2, AclSize=8, AceCount=0.
        sd_out.add(20).write(2);
        sd_out.add(22).cast::<u16>().write_unaligned(8);
        // Empty DACL header at offset 28: ACL_REVISION=2, AclSize=8, AceCount=0.
        sd_out.add(28).write(2);
        sd_out.add(30).cast::<u16>().write_unaligned(8);
    }
    trace_named_call("advapi32.dll", "GetKernelObjectSecurity", 1);
    1
}

pub(super) extern "win64" fn advapi32_set_kernel_object_security(
    _handle: u64,
    _security_info: u32,
    _sd: *const u8,
) -> i32 {
    trace_named_call("advapi32.dll", "SetKernelObjectSecurity", 1);
    1
}

pub(super) extern "win64" fn advapi32_get_security_descriptor_sacl(
    sd: *const u8,
    sacl_present: *mut i32,
    sacl_out: *mut *const u8,
    sacl_defaulted: *mut i32,
) -> i32 {
    const SE_SACL_PRESENT: u16 = 0x0010;
    const SE_SACL_DEFAULTED: u16 = 0x0020;
    const SE_SELF_RELATIVE: u16 = 0x8000;
    if sd.is_null() || sacl_present.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin header `SECURITY_DESCRIPTOR` minimal 4 byte terbaca.
    let revision = unsafe { sd.read() };
    if revision != 1 {
        return 0;
    }
    // SAFETY: Offset 2..4 adalah field `Control` (`u16`).
    let control = unsafe { sd.add(2).cast::<u16>().read_unaligned() };
    if (control & SE_SACL_PRESENT) == 0 {
        // SAFETY: `sacl_present` telah dipastikan non-null.
        unsafe { sacl_present.write(0) };
        if !sacl_out.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `sacl_out` writable bila non-null.
            unsafe { sacl_out.write(core::ptr::null()) };
        }
        if !sacl_defaulted.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `sacl_defaulted` writable bila non-null.
            unsafe { sacl_defaulted.write(0) };
        }
        return 1;
    }
    // SAFETY: `sacl_present` telah dipastikan non-null.
    unsafe { sacl_present.write(1) };
    if !sacl_defaulted.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `sacl_defaulted` writable bila non-null.
        unsafe { sacl_defaulted.write(i32::from((control & SE_SACL_DEFAULTED) != 0)) };
    }
    if !sacl_out.is_null() {
        let sacl_ptr = if (control & SE_SELF_RELATIVE) != 0 {
            // SAFETY: `SECURITY_DESCRIPTOR_RELATIVE.Sacl` berada di offset 12 (`u32`).
            let off = unsafe { sd.add(12).cast::<u32>().read_unaligned() };
            if off == 0 {
                core::ptr::null()
            } else {
                // SAFETY: Offset relatif pada `SECURITY_DESCRIPTOR_RELATIVE` berasal dari caller.
                unsafe { sd.add(usize::try_from(off).unwrap_or(0)) }
            }
        } else {
            // SAFETY: `SECURITY_DESCRIPTOR.Sacl` pada Win64 berada di offset 24 (`*const ACL`).
            unsafe { sd.add(24).cast::<*const u8>().read_unaligned() }
        };
        // SAFETY: Pemanggil Win64 menjamin `sacl_out` writable bila non-null.
        unsafe { sacl_out.write(sacl_ptr) };
    }
    1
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
    let acl_addr = match name {
        "AddAccessAllowedAce" => (advapi32_add_access_allowed_ace as *const ()).addr(),
        "AddAccessAllowedAceEx" => (advapi32_add_access_allowed_ace_ex as *const ()).addr(),
        "CopySid" => (advapi32_copy_sid as *const ()).addr(),
        "EqualSid" => (advapi32_equal_sid as *const ()).addr(),
        "GetKernelObjectSecurity" => (advapi32_get_kernel_object_security as *const ()).addr(),
        "GetLengthSid" => (advapi32_get_length_sid as *const ()).addr(),
        "GetSecurityDescriptorSacl" => (advapi32_get_security_descriptor_sacl as *const ()).addr(),
        "GetSidSubAuthority" => (advapi32_get_sid_sub_authority as *const ()).addr(),
        "GetSidSubAuthorityCount" => (advapi32_get_sid_sub_authority_count as *const ()).addr(),
        "InitializeAcl" => (advapi32_initialize_acl as *const ()).addr(),
        "InitializeSecurityDescriptor" => {
            (advapi32_initialize_security_descriptor as *const ()).addr()
        }
        "IsValidSid" => (advapi32_is_valid_sid as *const ()).addr(),
        "SetKernelObjectSecurity" => (advapi32_set_kernel_object_security as *const ()).addr(),
        "SetSecurityDescriptorDacl" => (advapi32_set_security_descriptor_dacl as *const ()).addr(),
        _ => 0,
    };
    if acl_addr != 0 {
        return Some(VirtualAddress::new(u64::try_from(acl_addr).ok()?));
    }
    // Prioritaskan implementasi registry in-memory Wave 3A agar `RegOpenKeyExA`/
    // `RegQueryValueEx*`/`RegCloseKey` melihat kunci yang dibuat via `RegCreateKeyExW`.
    if let Some(addr) = crate::win32::advapi32::resolve_advapi32_ext_symbol(name) {
        return Some(addr);
    }
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("advapi32.dll", name)
        && let Some(va) = handler_address(id)
    {
        return Some(va);
    }
    super::security_etw::resolve_advapi32_security_etw_symbol(name)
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
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("setupapi.dll", name) {
        return handler_address(id);
    }
    crate::win32::misc::os_support::resolve_setupapi_ext_symbol(name)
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
    if let Some(va) = crate::win32::misc::os_support::resolve_version_ext_symbol(name) {
        return Some(va);
    }
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("version.dll", name) {
        return handler_address(id);
    }
    None
}

