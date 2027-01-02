// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `process_info.rs`.

extern crate alloc;
use super::*;
use crate::runtime::thread::{ActiveProcessPebGuard, ProcessPeb};

#[test]
fn ntdll_query_info_process_supports_0_27_43_and_returns_invalid_info_class_for_unknown() {
    let peb = match ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("ProcessPeb alloc failed: {err:?}"),
    };
    let env = [0u16, 0u16];
    peb.populate_process_parameters(
        r"D:\Sample.exe",
        r#""D:\Sample.exe""#,
        r"D:\",
        r"D:\Sample.exe",
        &env,
        [0, 0, 0],
    );
    let _guard = ActiveProcessPebGuard::install(&peb);

    let mut buf = [0u8; 512];
    let mut ret: u32 = 0;

    // Class 0: ProcessBasicInformation
    assert_eq!(
        ntdll_nt_query_information_process_impl(u64::MAX, 0, buf.as_mut_ptr(), 48, &mut ret),
        STATUS_SUCCESS
    );
    assert_eq!(ret, 48);
    let peb_out = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let pid_out = u64::from_le_bytes([
        buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
    ]);
    assert_eq!(peb_out, peb.peb_addr());
    assert_eq!(pid_out, u64::from(sys_getpid()));

    // Class 27: \??\D:\Sample.exe
    assert_eq!(
        ntdll_nt_query_information_process_impl(u64::MAX, 27, buf.as_mut_ptr(), 512, &mut ret),
        STATUS_SUCCESS
    );
    // SAFETY: `buf` berisi `UnicodeStringLayout` hasil `NtQueryInformationProcess(27)`.
    let hdr27 = unsafe { buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
    // SAFETY: Buffer string berada di dalam `buf` selama panggilan test.
    let s27 = unsafe {
        let slice = core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u16>(usize::try_from(hdr27.buffer).unwrap_or(0)),
            usize::from(hdr27.length) / 2,
        );
        alloc::string::String::from_utf16_lossy(slice)
    };
    assert_eq!(s27, r"\??\D:\Sample.exe");

    // Class 43: D:\Sample.exe
    assert_eq!(
        ntdll_nt_query_information_process_impl(u64::MAX, 43, buf.as_mut_ptr(), 512, &mut ret),
        STATUS_SUCCESS
    );
    // SAFETY: `buf` berisi `UnicodeStringLayout` hasil `NtQueryInformationProcess(43)`.
    let hdr43 = unsafe { buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
    // SAFETY: Buffer string berada di dalam `buf` selama panggilan test.
    let s43 = unsafe {
        let slice = core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u16>(usize::try_from(hdr43.buffer).unwrap_or(0)),
            usize::from(hdr43.length) / 2,
        );
        alloc::string::String::from_utf16_lossy(slice)
    };
    assert_eq!(s43, r"D:\Sample.exe");

    // Unknown class -> STATUS_INVALID_INFO_CLASS (0xC000_0003)
    assert_eq!(
        ntdll_nt_query_information_process_impl(u64::MAX, 999, buf.as_mut_ptr(), 512, &mut ret),
        STATUS_INVALID_INFO_CLASS
    );
}

#[test]
fn ntdll_read_write_virtual_memory_succeeds_for_self_and_denies_remote() {
    let mut src = [0x11u8, 0x22, 0x33, 0x44];
    let mut dst = [0u8; 4];
    let mut transferred = 0u64;
    assert_eq!(
        ntdll_nt_read_virtual_memory(
            u64::MAX,
            u64::try_from(src.as_ptr().addr()).unwrap_or(0),
            dst.as_mut_ptr(),
            4,
            &mut transferred,
        ),
        STATUS_SUCCESS
    );
    assert_eq!(dst, [0x11, 0x22, 0x33, 0x44]);
    assert_eq!(transferred, 4);

    let payload = [0xAAu8, 0xBB, 0xCC, 0xDD];
    assert_eq!(
        ntdll_nt_write_virtual_memory(
            u64::MAX,
            u64::try_from(src.as_mut_ptr().addr()).unwrap_or(0),
            payload.as_ptr(),
            4,
            &mut transferred,
        ),
        STATUS_SUCCESS
    );
    assert_eq!(src, payload);

    // Remote handle denied
    assert_eq!(
        ntdll_nt_read_virtual_memory(0x1234, u64::try_from(src.as_ptr().addr()).unwrap_or(0), dst.as_mut_ptr(), 4, &mut transferred),
        STATUS_ACCESS_DENIED
    );
}

#[test]
fn ntdll_read_write_vm_handles_unmapped_and_overflow_and_qip_rejects_invalid_handle() {
    let mut dst = [0u8; 8];
    let mut xfer = 99u64;
    assert_eq!(
        ntdll_nt_read_virtual_memory(u64::MAX, 0x1000, dst.as_mut_ptr(), 8, &mut xfer),
        0x8000_000D // STATUS_PARTIAL_COPY
    );
    assert_eq!(xfer, 0);
    assert_eq!(
        ntdll_nt_read_virtual_memory(u64::MAX, u64::MAX - 4, dst.as_mut_ptr(), 8, &mut xfer),
        STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        ntdll_nt_write_virtual_memory(u64::MAX, 0x1000, dst.as_ptr(), 8, &mut xfer),
        0x8000_000D
    );
    let mut buf = [0u8; 128];
    let mut ret = 0u32;
    for cls in [0u32, 27, 43] {
        assert_eq!(
            ntdll_nt_query_information_process_impl(0xDEAD_BEEF, cls, buf.as_mut_ptr(), 128, &mut ret),
            0xC000_0008, // STATUS_INVALID_HANDLE
            "class {cls} must reject invalid process handle"
        );
    }
}
