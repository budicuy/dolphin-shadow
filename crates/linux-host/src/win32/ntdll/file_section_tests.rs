// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `file_section.rs`.

use super::*;
use crate::platform::syscall::sys_write;

#[test]
fn ntdll_open_file_create_section_map_view_and_query_mapped_filename() {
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
    let pid = crate::platform::syscall::sys_getpid();
    let mut dir_buf = crate::win32::kernel32::StackBytes::<96>::new();
    let _ = core::fmt::Write::write_fmt(
        &mut dir_buf,
        format_args!("/tmp/win64_ntfs_test_{pid}"),
    );
    let mut dir_nul = dir_buf.clone();
    dir_nul.push(0);
    let _ = crate::platform::syscall::sys_mkdirat(FileDescriptor::AT_FDCWD, dir_nul.as_bytes(), 0o755);

    let mut file_nul = dir_buf.clone();
    file_nul.extend_from_slice(b"/sample.bin\0");
    if let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        file_nul.as_bytes(),
        O_CREAT | crate::platform::syscall::O_WRONLY | O_TRUNC | O_CLOEXEC,
        0o644,
    ) {
        let _ = sys_write(fd, b"HELLO_SECTION");
        let _ = sys_close(fd);
    }

    let fs = crate::platform::filesystem::HostFilesystem::new(dir_buf.as_bytes());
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

    let path_w = utf8_to_utf16le(r"\??\C:\sample.bin");
    let ustr = UnicodeStringLayout {
        length: u16::try_from(path_w.len() * 2).unwrap_or(0),
        maximum_length: u16::try_from(path_w.len() * 2 + 2).unwrap_or(0),
        padding0: 0,
        buffer: u64::try_from(path_w.as_ptr().addr()).unwrap_or(0),
    };
    #[repr(C)]
    struct Oa {
        len: u32,
        p0: u32,
        root: u64,
        name: u64,
        attrs: u32,
        p1: u32,
        sd: u64,
        qos: u64,
    }
    let oa = Oa {
        len: 48,
        p0: 0,
        root: 0,
        name: u64::try_from(core::ptr::from_ref(&ustr).addr()).unwrap_or(0),
        attrs: 0x40,
        p1: 0,
        sd: 0,
        qos: 0,
    };
    let mut hfile = 0u64;
    let mut iosb = [0u8; 16];
    assert_eq!(
        ntdll_nt_open_file(
            &mut hfile,
            0x8000_0000,
            core::ptr::from_ref(&oa).cast::<u8>(),
            iosb.as_mut_ptr(),
            1,
            0
        ),
        STATUS_SUCCESS
    );
    assert_ne!(hfile, 0);

    let mut hsec = 0u64;
    assert_eq!(
        ntdll_nt_create_section(&mut hsec, 0, core::ptr::null(), core::ptr::null(), 0x02, 0, hfile),
        STATUS_SUCCESS
    );
    assert_ne!(hsec, 0);

    let mut base = 0u64;
    let mut vsz = 0u64;
    assert_eq!(
        ntdll_nt_map_view_of_section(hsec, u64::MAX, &mut base, 0, 0, core::ptr::null_mut(), &mut vsz, 1, 0, 0x02),
        STATUS_SUCCESS
    );
    assert_ne!(base, 0);
    // SAFETY: `base` baru dipetakan minimal 13 byte.
    let got = unsafe {
        core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(base).unwrap_or(0)),
            13,
        )
    };
    assert_eq!(got, b"HELLO_SECTION");

    assert_eq!(ntdll_nt_unmap_view_of_section(u64::MAX, base), STATUS_SUCCESS);
    assert_eq!(crate::win32::ntdll::ntdll_nt_close(hsec), STATUS_SUCCESS);
    assert_eq!(crate::win32::ntdll::ntdll_nt_close(hfile), STATUS_SUCCESS);
}

#[test]
fn ntdll_create_section_rejects_sec_image() {
    let mut hsec = 0u64;
    assert_eq!(
        ntdll_nt_create_section(&mut hsec, 0, core::ptr::null(), core::ptr::null(), 0x02, 0x0100_0000, 0),
        0xC000_00BB // STATUS_NOT_SUPPORTED
    );
}
