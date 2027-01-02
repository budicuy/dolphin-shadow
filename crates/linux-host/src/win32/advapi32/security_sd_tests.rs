// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `security_sd.rs`.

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
