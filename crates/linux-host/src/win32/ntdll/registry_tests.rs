// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `registry.rs`.

use super::*;
use crate::runtime::process_manager::UnicodeStringLayout;
use windows_runtime::core::unicode::utf16le_to_utf8;

fn make_oa(name_utf16: &[u16], ustr: &mut UnicodeStringLayout, oa: &mut ObjectAttributes64) {
    let len_u16 = u16::try_from(name_utf16.len() * 2).unwrap_or(0);
    *ustr = UnicodeStringLayout {
        length: len_u16,
        maximum_length: len_u16.saturating_add(2),
        padding0: 0,
        buffer: u64::try_from(name_utf16.as_ptr().addr()).unwrap_or(0),
    };
    *oa = ObjectAttributes64 {
        length: 48,
        pad0: 0,
        root_directory: 0,
        object_name: u64::try_from(core::ptr::from_ref(ustr).addr()).unwrap_or(0),
        attributes: 0x40,
        pad1: 0,
        security_descriptor: 0,
        security_qos: 0,
    };
}

#[test]
fn ntdll_registry_create_set_query_partial_and_nt_close_roundtrip() {
    let _serial = crate::runtime::state::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let Ok(ntsync) = crate::platform::ntsync_device::LinuxNtSyncDevice::open() else {
        return;
    };
    let trap = match crate::platform::trap_thunk::TrapTable::build(
        smallvec::SmallVec::new(),
        portable_executable::VirtualAddress::new(0x1000),
    ) {
        Ok(t) => t,
        Err(err) => panic!("trap table failed: {err:?}"),
    };
    let fs = crate::platform::filesystem::HostFilesystem::new(b"/tmp");
    let loader = crate::runtime::module_loader::ModuleLoader::new(
        fs,
        portable_executable::VirtualAddress::new(0x1000),
    );
    let state = crate::runtime::sync_primitives::FutexLock::new(
        crate::runtime::state::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::runtime::image_loader::SymbolTraceMode::Disabled,
            0,
        ),
    );
    let _guard = crate::runtime::state::ActiveRuntimeGuard::install(&state);

    let key_w = utf8_to_utf16le(r"\Registry\Machine\Software\TestKey");
    let mut ustr = UnicodeStringLayout::default();
    let mut oa = ObjectAttributes64 {
        length: 48,
        pad0: 0,
        root_directory: 0,
        object_name: 0,
        attributes: 0,
        pad1: 0,
        security_descriptor: 0,
        security_qos: 0,
    };
    make_oa(&key_w, &mut ustr, &mut oa);

    let mut hkey = 0u64;
    let mut disp = 0u32;
    assert_eq!(
        ntdll_nt_create_key_impl(
            &mut hkey,
            0,
            core::ptr::from_ref(&oa).cast::<u8>(),
            0,
            core::ptr::null(),
            0,
            &mut disp
        ),
        STATUS_SUCCESS
    );
    assert_ne!(hkey, 0);

    let val_w = utf8_to_utf16le("Answer");
    let val_ustr = UnicodeStringLayout {
        length: u16::try_from(val_w.len() * 2).unwrap_or(0),
        maximum_length: u16::try_from(val_w.len() * 2 + 2).unwrap_or(0),
        padding0: 0,
        buffer: u64::try_from(val_w.as_ptr().addr()).unwrap_or(0),
    };
    let dword: u32 = 42;
    assert_eq!(
        ntdll_nt_set_value_key_impl(
            hkey,
            core::ptr::from_ref(&val_ustr).cast::<u8>(),
            0,
            4, // REG_DWORD
            core::ptr::from_ref(&dword).cast::<u8>(),
            4
        ),
        STATUS_SUCCESS
    );

    let mut out = [0u8; 64];
    let mut ret = 0u32;
    assert_eq!(
        ntdll_nt_query_value_key_impl(
            hkey,
            core::ptr::from_ref(&val_ustr).cast::<u8>(),
            2, // KeyValuePartialInformation
            out.as_mut_ptr(),
            64,
            &mut ret
        ),
        STATUS_SUCCESS
    );
    assert_eq!(u32::from_le_bytes([out[4], out[5], out[6], out[7]]), 4);
    assert_eq!(u32::from_le_bytes([out[8], out[9], out[10], out[11]]), 4);
    assert_eq!(u32::from_le_bytes([out[12], out[13], out[14], out[15]]), 42);

    // Verify NtQueryObject(1) & (2) for Key handle.
    let mut obj_buf = [0u8; 256];
    assert_eq!(
        crate::win32::ntdll::ntdll_nt_query_object(hkey, 1, obj_buf.as_mut_ptr(), 256, &mut ret),
        STATUS_SUCCESS
    );
    // SAFETY: `obj_buf` berisi `UnicodeStringLayout` hasil `NtQueryObject(1)`.
    let obj_hdr = unsafe { obj_buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
    // SAFETY: Buffer nama objek berada di dalam `obj_buf`.
    let obj_name = unsafe {
        let s = core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u16>(usize::try_from(obj_hdr.buffer).unwrap_or(0)),
            usize::from(obj_hdr.length) / 2,
        );
        utf16le_to_utf8(s)
    };
    assert!(
        core::str::from_utf8(&obj_name)
            .unwrap_or("")
            .eq_ignore_ascii_case(r"\Registry\Machine\Software\TestKey")
    );

    assert_eq!(
        crate::win32::ntdll::ntdll_nt_query_object(hkey, 2, obj_buf.as_mut_ptr(), 256, &mut ret),
        STATUS_SUCCESS
    );
    // SAFETY: `obj_buf` berisi `UnicodeStringLayout` hasil `NtQueryObject(2)`.
    let ty_hdr = unsafe { obj_buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
    // SAFETY: Buffer nama tipe berada di dalam `obj_buf`.
    let ty_name = unsafe {
        let s = core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u16>(usize::try_from(ty_hdr.buffer).unwrap_or(0)),
            usize::from(ty_hdr.length) / 2,
        );
        utf16le_to_utf8(s)
    };
    assert_eq!(core::str::from_utf8(&ty_name).unwrap_or(""), "Key");

    // Close via NtClose -> handle becomes invalid.
    assert_eq!(crate::win32::ntdll::ntdll_nt_close(hkey), STATUS_SUCCESS);
    assert_eq!(
        ntdll_nt_query_value_key_impl(
            hkey,
            core::ptr::from_ref(&val_ustr).cast::<u8>(),
            2,
            out.as_mut_ptr(),
            64,
            &mut ret
        ),
        STATUS_INVALID_HANDLE
    );
}
