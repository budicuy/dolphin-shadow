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
mod tests {
    use super::*;
    use crate::runtime::state::{get_current_last_error, set_current_last_error};
    use crate::win32::advapi32::resolve_advapi32_symbol;
    use crate::win32::kernel32::resolve_kernel32_symbol;
    use portable_executable::SymbolLookup;

    fn with_test_thread_context<F: FnOnce()>(f: F) {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext allocate failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let lock = crate::runtime::sync_primitives::FutexLock::new(
            crate::win32::kernel32::tests::make_test_state_for_sibling(),
        );
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
        f();
    }

    #[test]
    fn advapi32_lookup_privilege_value_a_writes_nonzero_luid_and_checks_null() {
        with_test_thread_context(|| {
            set_current_last_error(0);
            assert_eq!(
                advapi32_lookup_privilege_value_a(
                    core::ptr::null(),
                    c"SeDebugPrivilege".as_ptr().cast::<u8>(),
                    core::ptr::null_mut(),
                ),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);

            let mut luid = [0u32; 2];
            assert_eq!(
                advapi32_lookup_privilege_value_a(
                    core::ptr::null(),
                    c"SeDebugPrivilege".as_ptr().cast::<u8>(),
                    luid.as_mut_ptr(),
                ),
                1
            );
            assert_ne!(luid, [0, 0]);
            assert!(resolve_advapi32_symbol(SymbolLookup::Name("LookupPrivilegeValueA")).is_some());
        });
    }

    #[test]
    fn advapi32_convert_sddl_allocates_freeable_descriptor_and_checks_null() {
        with_test_thread_context(|| {
            let sddl = [b'D' as u16, 0];
            let mut sd_out: *mut u8 = core::ptr::null_mut();
            let mut sd_size = 0u32;

            set_current_last_error(0);
            assert_eq!(
                advapi32_convert_string_sd_to_sd_w(core::ptr::null(), 1, &mut sd_out, &mut sd_size),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);

            set_current_last_error(0);
            assert_eq!(
                advapi32_convert_string_sd_to_sd_w(
                    sddl.as_ptr(),
                    1,
                    core::ptr::null_mut(),
                    &mut sd_size,
                ),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);

            assert_eq!(
                advapi32_convert_string_sd_to_sd_w(sddl.as_ptr(), 1, &mut sd_out, &mut sd_size),
                1
            );
            assert!(!sd_out.is_null());
            assert_eq!(sd_size, 40);
            // SAFETY: `sd_out` baru dialokasikan sepanjang 40 byte.
            let rev = unsafe { sd_out.read_unaligned() };
            assert_eq!(rev, 1);

            let Some(local_free_va) = resolve_kernel32_symbol(SymbolLookup::Name("LocalFree"))
            else {
                panic!("missing kernel32!LocalFree");
            };
            // SAFETY: Alamat berasal dari `resolve_kernel32_symbol("LocalFree")`.
            let local_free: extern "win64" fn(*mut u8) -> *mut u8 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(local_free_va.as_u64()).unwrap_or(0),
                ))
            };
            assert!(local_free(sd_out).is_null());
            assert!(
                resolve_advapi32_symbol(SymbolLookup::Name(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW"
                ))
                .is_some()
            );
        });
    }

    #[test]
    fn advapi32_make_absolute_sd_two_call_sizing_and_happy_path() {
        with_test_thread_context(|| {
            let src = SecurityDescriptorLayout {
                revision: 1,
                sbz1: 0,
                control: 0x8000, // SE_SELF_RELATIVE
                owner: 0,
                group: 0,
                sacl: 0,
                dacl: 0,
            };
            let mut abs_len = 0u32;
            let mut dacl_len = 99u32;
            let mut sacl_len = 99u32;
            let mut owner_len = 99u32;
            let mut group_len = 99u32;

            assert_eq!(
                advapi32_make_absolute_sd(
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    &mut abs_len,
                    core::ptr::null_mut(),
                    &mut dacl_len,
                    core::ptr::null_mut(),
                    &mut sacl_len,
                    core::ptr::null_mut(),
                    &mut owner_len,
                    core::ptr::null_mut(),
                    &mut group_len,
                ),
                0
            );

            set_current_last_error(0);
            assert_eq!(
                advapi32_make_absolute_sd(
                    core::ptr::from_ref(&src).cast(),
                    core::ptr::null_mut(),
                    &mut abs_len,
                    core::ptr::null_mut(),
                    &mut dacl_len,
                    core::ptr::null_mut(),
                    &mut sacl_len,
                    core::ptr::null_mut(),
                    &mut owner_len,
                    core::ptr::null_mut(),
                    &mut group_len,
                ),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INSUFFICIENT_BUFFER);
            assert_eq!(abs_len, 40);
            assert_eq!(
                [dacl_len, sacl_len, owner_len, group_len],
                [0, 0, 0, 0],
                "sizing call must zero all non-null sub-component sizes"
            );

            // Verifikasi juga `SECURITY_DESCRIPTOR_RELATIVE` 20 byte tidak memicu over-read.
            let mut rel_20 = [0u8; 20];
            rel_20[0] = 1;
            rel_20[2..4].copy_from_slice(&0x8004u16.to_le_bytes()); // SE_SELF_RELATIVE | SE_DACL_PRESENT
            let mut dst = SecurityDescriptorLayout::default();
            assert_eq!(
                advapi32_make_absolute_sd(
                    rel_20.as_ptr(),
                    core::ptr::from_mut(&mut dst).cast(),
                    &mut abs_len,
                    core::ptr::null_mut(),
                    &mut dacl_len,
                    core::ptr::null_mut(),
                    &mut sacl_len,
                    core::ptr::null_mut(),
                    &mut owner_len,
                    core::ptr::null_mut(),
                    &mut group_len,
                ),
                1
            );
            assert_eq!(dst.revision, 1);
            assert_eq!(dst.control, 0x0004);
            assert_eq!([dacl_len, sacl_len, owner_len, group_len], [0, 0, 0, 0]);
            assert!(resolve_advapi32_symbol(SymbolLookup::Name("MakeAbsoluteSD")).is_some());
        });
    }
}
