// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `LookupPrivilegeValueA`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, dan `MakeAbsoluteSD`.

use crate::runtime::state::set_current_last_error;
use crate::trace_named_call;
use crate::win32::kernel32::win64_heap_alloc;
use windows_runtime::core::nt_types::Handle;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const SE_SELF_RELATIVE: u16 = 0x8000;
const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
const SECURITY_DESCRIPTOR_SIZE: u32 = 40;

/// SecurityDescriptorLayout - Representasi ABI `SECURITY_DESCRIPTOR` x64 (40 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityDescriptorLayout {
    /// Nomor revisi descriptor (`1`).
    pub revision: u8,
    /// Byte reserved (`0`).
    pub sbz1: u8,
    /// Flag kontrol (`SE_SELF_RELATIVE = 0x8000` dsb.).
    pub control: u16,
    /// Pointer SID pemilik (`PSID`).
    pub owner: u64,
    /// Pointer SID grup (`PSID`).
    pub group: u64,
    /// Pointer SACL (`PACL`).
    pub sacl: u64,
    /// Pointer DACL (`PACL`).
    pub dacl: u64,
}

const _: () = assert!(core::mem::size_of::<SecurityDescriptorLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(SecurityDescriptorLayout, control) == 2);
const _: () = assert!(core::mem::offset_of!(SecurityDescriptorLayout, owner) == 8);
const _: () = assert!(core::mem::offset_of!(SecurityDescriptorLayout, dacl) == 32);

/// advapi32_lookup_privilege_value_a - Mengisi LUID privilege non-nol stabil untuk nama ANSI.
pub(super) extern "win64" fn advapi32_lookup_privilege_value_a(
    _system_name: *const u8,
    _name: *const u8,
    luid_out: *mut u32,
) -> i32 {
    if luid_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("advapi32.dll", "LookupPrivilegeValueA", 0);
        return 0;
    }
    // SAFETY: `luid_out` menunjuk struct `LUID` berukuran 8 byte (`2 x u32`).
    unsafe {
        luid_out.write_unaligned(1);
        luid_out.add(1).write_unaligned(0);
    }
    trace_named_call("advapi32.dll", "LookupPrivilegeValueA", 1);
    1
}

/// advapi32_convert_string_sd_to_sd_w - Mengalokasikan `SECURITY_DESCRIPTOR` minimal lewat `PROCESS_HEAP_HANDLE`.
pub(super) extern "win64" fn advapi32_convert_string_sd_to_sd_w(
    string_sd: *const u16,
    _string_sd_revision: u32,
    sd_out: *mut *mut u8,
    sd_size_out: *mut u32,
) -> i32 {
    if string_sd.is_null() || sd_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call(
            "advapi32.dll",
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            0,
        );
        return 0;
    }
    let alloc_ptr = win64_heap_alloc(
        Handle::PROCESS_HEAP_HANDLE.0,
        HEAP_ZERO_MEMORY,
        u64::from(SECURITY_DESCRIPTOR_SIZE),
    );
    if alloc_ptr.is_null() {
        trace_named_call(
            "advapi32.dll",
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            0,
        );
        return 0;
    }
    let desc = SecurityDescriptorLayout {
        revision: SECURITY_DESCRIPTOR_REVISION,
        sbz1: 0,
        control: SE_SELF_RELATIVE,
        owner: 0,
        group: 0,
        sacl: 0,
        dacl: 0,
    };
    // SAFETY: `alloc_ptr` baru dialokasikan sepanjang 40 byte dan `sd_out` non-null.
    unsafe {
        alloc_ptr.cast::<SecurityDescriptorLayout>().write_unaligned(desc);
        sd_out.write_unaligned(alloc_ptr);
        if !sd_size_out.is_null() {
            sd_size_out.write_unaligned(SECURITY_DESCRIPTOR_SIZE);
        }
    }
    trace_named_call(
        "advapi32.dll",
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        1,
    );
    1
}

/// advapi32_make_absolute_sd - Mendukung two-call sizing dan menulis header `SECURITY_DESCRIPTOR` absolut valid.
pub(super) extern "win64" fn advapi32_make_absolute_sd(
    self_relative_sd: *const u8,
    absolute_sd: *mut u8,
    absolute_sd_size: *mut u32,
    _dacl: *mut u8,
    dacl_size: *mut u32,
    _sacl: *mut u8,
    sacl_size: *mut u32,
    _owner: *mut u8,
    owner_size: *mut u32,
    _primary_group: *mut u8,
    primary_group_size: *mut u32,
) -> i32 {
    if self_relative_sd.is_null() || absolute_sd_size.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("advapi32.dll", "MakeAbsoluteSD", 0);
        return 0;
    }
    // SAFETY: `absolute_sd_size` sudah diverifikasi non-null.
    let cap = unsafe { absolute_sd_size.read_unaligned() };
    // SAFETY: `self_relative_sd` memiliki minimal 4 byte header (`Revision`, `Sbz1`, `Control`);
    // baca hanya `Control` (`u16` di offset 2) agar aman terhadap `SECURITY_DESCRIPTOR_RELATIVE` 20 byte.
    let src_control = unsafe { self_relative_sd.add(2).cast::<u16>().read_unaligned() };
    if absolute_sd.is_null() || cap < SECURITY_DESCRIPTOR_SIZE {
        // SAFETY: `absolute_sd_size` non-null dan setiap pointer ukuran opsional writable 4 byte bila non-null.
        unsafe {
            absolute_sd_size.write_unaligned(SECURITY_DESCRIPTOR_SIZE);
            for sz_ptr in [dacl_size, sacl_size, owner_size, primary_group_size] {
                if !sz_ptr.is_null() {
                    sz_ptr.write_unaligned(0);
                }
            }
        }
        set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        trace_named_call("advapi32.dll", "MakeAbsoluteSD", 0);
        return 0;
    }
    let out = SecurityDescriptorLayout {
        revision: SECURITY_DESCRIPTOR_REVISION,
        sbz1: 0,
        control: src_control & !SE_SELF_RELATIVE,
        owner: 0,
        group: 0,
        sacl: 0,
        dacl: 0,
    };
    // SAFETY: `absolute_sd` non-null dan memiliki kapasitas >= 40 byte.
    unsafe {
        absolute_sd
            .cast::<SecurityDescriptorLayout>()
            .write_unaligned(out);
        absolute_sd_size.write_unaligned(SECURITY_DESCRIPTOR_SIZE);
        for sz_ptr in [dacl_size, sacl_size, owner_size, primary_group_size] {
            if !sz_ptr.is_null() {
                sz_ptr.write_unaligned(0);
            }
        }
    }
    trace_named_call("advapi32.dll", "MakeAbsoluteSD", 1);
    1
}

#[cfg(test)]
#[path = "security_sd_tests.rs"]
mod tests;
