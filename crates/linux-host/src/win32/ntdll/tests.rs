// Copyright (c) budicuy by dolphin developer 2026
//! Unit test modul `ntdll.dll`.

use super::*;

#[test]
fn nqsi_76_returns_valid_smbios_and_nqsi_5_lists_process() {
    let mut req = [0u8; 256];
    req[0..4].copy_from_slice(&0x5253_4D42u32.to_le_bytes());
    req[4..8].copy_from_slice(&1u32.to_le_bytes());
    req[12..16].copy_from_slice(&240u32.to_le_bytes());
    let mut ret_len = 0u32;
    let st76 = ntdll_nt_query_system_information(76, req.as_mut_ptr(), 256, &mut ret_len);
    assert!(
        st76 == 0 || st76 == 0xC000_0023,
        "NQSI(76) unexpected status {st76:#x}"
    );
    assert!(ret_len >= 16, "NQSI(76) ret_len={ret_len} too small");

    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let mut proc_buf = [0u8; 8192];
    let mut proc_ret = 0u32;
    let st5 = ntdll_nt_query_system_information(5, proc_buf.as_mut_ptr(), 8192, &mut proc_ret);
    assert_eq!(st5, 0, "NQSI(5) failed with {st5:#x}");
    assert!(proc_ret >= 256, "NQSI(5) ret_len={proc_ret} too small");
    let num_threads =
        u32::from_le_bytes([proc_buf[4], proc_buf[5], proc_buf[6], proc_buf[7]]);
    assert!(num_threads >= 1, "NQSI(5) NumberOfThreads must be >= 1");
}

#[test]
fn rtl_nt_status_to_dos_error_maps_invalid_device_request_to_invalid_function() {
    let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name("RtlNtStatusToDosError")) else {
        panic!("missing RtlNtStatusToDosError export");
    };
    // SAFETY: Signature fungsi cocok dengan ABI `extern "win64"`.
    let f: extern "win64" fn(u32) -> u32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        ))
    };
    assert_eq!(f(0), 0);
    assert_eq!(f(0xC000_0010), 1);
}

#[test]
fn review_fix_nt_query_object_type_uses_104b_layout_and_nt_queries_validate_handles_and_probes() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    // 1. NtQueryObject(ObjectTypeInformation = 2) must use 104-byte PUBLIC_OBJECT_TYPE_INFORMATION header.
    let ev_h = crate::win32::kernel32::win64_create_event_w(
        core::ptr::null_mut(),
        1,
        0,
        core::ptr::null(),
    );
    assert_ne!(ev_h, 0);
    let mut obj_buf = [0xAAu8; 256];
    let mut ret_len = 0u32;
    assert_eq!(
        ntdll_nt_query_object(ev_h, 2, obj_buf.as_mut_ptr(), 256, &mut ret_len),
        STATUS_SUCCESS
    );
    // SAFETY: `obj_buf` memuat `UnicodeStringLayout` di offset 0.
    let ty_hdr = unsafe {
        obj_buf
            .as_ptr()
            .cast::<crate::runtime::process_manager::UnicodeStringLayout>()
            .read_unaligned()
    };
    assert_eq!(
        ty_hdr.buffer,
        u64::try_from(obj_buf.as_ptr().addr()).unwrap_or(0) + 104,
        "PUBLIC_OBJECT_TYPE_INFORMATION string must start at offset 104"
    );
    assert!(ret_len >= 104 + 12, "ret_len={ret_len} must include 104B header + UTF-16 string");
    // Reserved bytes 0x10..0x68 must be zeroed.
    assert_eq!(&obj_buf[0x10..0x68], &[0u8; 88]);
    let _ = crate::win32::kernel32::win64_close_handle(ev_h);

    // 2. NtQueryInformationProcess rejects invalid handle across all info classes.
    let mut qip_buf = [0u8; 128];
    let mut qip_ret = 0u32;
    for cls in [0u32, 3, 7, 12, 26, 27, 30, 31, 34, 36, 43] {
        let st = process_info::ntdll_nt_query_information_process_impl(
            0xDEAD_BEEF,
            cls,
            qip_buf.as_mut_ptr(),
            128,
            &mut qip_ret,
        );
        assert_eq!(
            st, STATUS_INVALID_HANDLE,
            "NtQIP(0xDEAD_BEEF, class={cls}) returned {st:#x} instead of STATUS_INVALID_HANDLE"
        );
    }

    // 3. NtQueryVirtualMemory(2) supports (NULL, 0) size probe returning STATUS_INFO_LENGTH_MISMATCH + ret_len.
    let peb = match crate::runtime::thread::ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("ProcessPeb failed: {err:?}"),
    };
    let _peb_guard = crate::runtime::thread::ActiveProcessPebGuard::install(&peb);
    let base_va = {
        let mut g = lock.lock();
        crate::win32::register_core_builtins(g.module_loader.builtins_mut());
        let mut tctx = match crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("tctx failed: {err:?}"),
        };
        let Ok(h) = g.module_loader.load_library("ntdll.dll", &mut tctx) else {
            panic!("load ntdll failed");
        };
        h.0
    };
    let mut vm_ret = 0u64;
    let st_vm = file_section::ntdll_nt_query_virtual_memory_impl(
        u64::MAX,
        base_va,
        2,
        core::ptr::null_mut(),
        0,
        &mut vm_ret,
    );
    assert_eq!(st_vm, 0xC000_0004, "NtQueryVirtualMemory(2, NULL, 0) must return STATUS_INFO_LENGTH_MISMATCH");
    assert!(vm_ret > 16, "NtQueryVirtualMemory(2, NULL, 0) must write required ReturnLength");

    // 4. NtQueryValueKey(2 = KeyValuePartialInformation) returns STATUS_BUFFER_TOO_SMALL / STATUS_BUFFER_OVERFLOW.
    let key_w = windows_runtime::core::unicode::utf8_to_utf16le(r"\Registry\Machine\Software\ReviewFixKey");
    let mut key_wn = alloc::vec::Vec::with_capacity(key_w.len() + 1);
    key_wn.extend_from_slice(&key_w);
    key_wn.push(0);
    let key_u = crate::runtime::process_manager::UnicodeStringLayout {
        length: u16::try_from(key_w.len() * 2).unwrap_or(0),
        maximum_length: u16::try_from((key_w.len() + 1) * 2).unwrap_or(0),
        padding0: 0,
        buffer: u64::try_from(key_wn.as_ptr().addr()).unwrap_or(0),
    };
    #[repr(C)]
    struct OaTest {
        len: u32,
        pad0: u32,
        root: u64,
        name: u64,
        attr: u32,
        pad1: u32,
        sd: u64,
        qos: u64,
    }
    let oa = OaTest {
        len: 48,
        pad0: 0,
        root: 0,
        name: u64::try_from(core::ptr::from_ref(&key_u).addr()).unwrap_or(0),
        attr: 0x40,
        pad1: 0,
        sd: 0,
        qos: 0,
    };
    let mut hkey = 0u64;
    let mut disp = 0u32;
    assert_eq!(
        ntdll_nt_create_key(
            &mut hkey,
            0xF003F,
            core::ptr::from_ref(&oa).cast(),
            0,
            core::ptr::null(),
            0,
            &mut disp
        ),
        STATUS_SUCCESS
    );
    let val_w = windows_runtime::core::unicode::utf8_to_utf16le("Blob");
    let val_u = crate::runtime::process_manager::UnicodeStringLayout {
        length: u16::try_from(val_w.len() * 2).unwrap_or(0),
        maximum_length: u16::try_from(val_w.len() * 2).unwrap_or(0),
        padding0: 0,
        buffer: u64::try_from(val_w.as_ptr().addr()).unwrap_or(0),
    };
    let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(
        ntdll_nt_set_value_key(hkey, core::ptr::from_ref(&val_u).cast(), 0, 3, payload.as_ptr(), 8),
        STATUS_SUCCESS
    );
    let mut tiny = [0u8; 8];
    let mut vret = 0u32;
    assert_eq!(
        ntdll_nt_query_value_key(hkey, core::ptr::from_ref(&val_u).cast(), 2, tiny.as_mut_ptr(), 8, &mut vret),
        0xC000_0023,
        "NtQueryValueKey(2) with len < 12 must return STATUS_BUFFER_TOO_SMALL"
    );
    assert_eq!(vret, 20);
    let mut partial = [0u8; 16];
    assert_eq!(
        ntdll_nt_query_value_key(hkey, core::ptr::from_ref(&val_u).cast(), 2, partial.as_mut_ptr(), 16, &mut vret),
        0x8000_0005,
        "NtQueryValueKey(2) with 12 <= len < needed must return STATUS_BUFFER_OVERFLOW"
    );
    assert_eq!(vret, 20);
    let _ = ntdll_nt_close(hkey);
}
