// Copyright (c) budicuy by dolphin developer 2026
//! Unit test Named Pipe AF_UNIX: blocking NTSync, cancel, prequeued peek, dup close, dan OVERLAPPED IOCP.

use crate::win32::kernel32::win64_create_thread;
use portable_executable::SymbolLookup;

use super::reactor::*;
use super::*;

#[test]
fn named_pipe_blocks_on_ntsync_and_wakes_on_close() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let create_va =
        portable_executable::VirtualAddress::new(u64::try_from((k32_create_named_pipe_a as *const ()).addr()).unwrap_or(0));
    let connect_va =
        portable_executable::VirtualAddress::new(u64::try_from((k32_connect_named_pipe as *const ()).addr()).unwrap_or(0));

    // SAFETY: Memanggil fungsi `extern "win64"` yang baru diresolusi.
    unsafe {
        let create_pipe: extern "win64" fn(
            *const u8,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            *const u8,
        ) -> u64 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(create_va.as_u64()).unwrap_or(0),
        ));
        let connect_pipe: extern "win64" fn(
            u64,
            *mut crate::win32::kernel32::OverlappedLayout,
        ) -> i32 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(connect_va.as_u64()).unwrap_or(0),
        ));

        // Nama NULL wajib gagal dengan INVALID_HANDLE_VALUE (bukan 0).
        assert_eq!(
            create_pipe(core::ptr::null(), 3, 0, 1, 4096, 4096, 0, core::ptr::null()),
            u64::MAX
        );

        let h = create_pipe(
            c"\\\\.\\pipe\\test_ipc_pipe".as_ptr().cast::<u8>(),
            3,
            0,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_ne!(h, 0);
        assert_ne!(h, u64::MAX);

        // ConnectNamedPipe overlapped menandai STATUS_PENDING (0x103) dan mengembalikan 0.
        let mut ov = crate::win32::kernel32::OverlappedLayout::default();
        assert_eq!(connect_pipe(h, &mut ov), 0);
        assert_eq!(ov.internal, 0x0000_0103);

        // ConnectNamedPipe sinkron memblokir pada /dev/ntsync hingga CloseHandle membangunkannya.
        static WAITER_DONE: core::sync::atomic::AtomicU32 =
            core::sync::atomic::AtomicU32::new(0);
        static PIPE_ARG: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        WAITER_DONE.store(0, core::sync::atomic::Ordering::Release);
        PIPE_ARG.store(h, core::sync::atomic::Ordering::Release);
        extern "win64" fn pipe_waiter(fn_raw: *mut u8) -> u32 {
            // SAFETY: `fn_raw` adalah alamat fungsi `ConnectNamedPipe`.
            let f: extern "win64" fn(u64, *mut crate::win32::kernel32::OverlappedLayout) -> i32 =
                unsafe { core::mem::transmute(fn_raw) };
            let _ = f(
                PIPE_ARG.load(core::sync::atomic::Ordering::Acquire),
                core::ptr::null_mut(),
            );
            WAITER_DONE.store(1, core::sync::atomic::Ordering::Release);
            0
        }
        let th = crate::win32::kernel32::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(pipe_waiter),
            core::ptr::with_exposed_provenance_mut::<u8>(
                usize::try_from(connect_va.as_u64()).unwrap_or(0),
            ),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(th, 0);
        let _ = crate::platform::syscall::sys_nanosleep(15_000_000);
        assert_eq!(
            WAITER_DONE.load(core::sync::atomic::Ordering::Acquire),
            0,
            "synchronous ConnectNamedPipe must block instead of failing immediately"
        );
        assert_eq!(crate::win32::kernel32::win64_close_handle(h), 1);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(th, 5000), 0);
        assert_eq!(WAITER_DONE.load(core::sync::atomic::Ordering::Acquire), 1);
        let _ = crate::win32::kernel32::win64_close_handle(th);
    }
}

#[test]
fn named_pipe_real_unix_socket_io_peek_wait_and_cancel() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
        0x1_4000_0000,
        0x7FFF_1000,
        0x7FFF_0000,
    ) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext failed: {err:?}"),
    };
    let self_ptr = core::ptr::from_mut(&mut thread_ctx);
    thread_ctx.set_host_context_ptr(self_ptr);
    assert_eq!(thread_ctx.install_gs(), Ok(()));

    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let pid = crate::platform::syscall::sys_getpid();
    let mut root = smallvec::SmallVec::<[u8; 128]>::new();
    root.extend_from_slice(b"/tmp/win64_pipe_test_");
    let mut digits = [0u8; 12];
    let mut n = pid;
    let mut pos = 0usize;
    if n == 0 {
        digits[0] = b'0';
        pos = 1;
    } else {
        while n > 0 {
            let d = (n % 10) as u8;
            digits[pos] = b'0'.saturating_add(d);
            n /= 10;
            pos += 1;
        }
    }
    while pos > 0 {
        pos -= 1;
        root.push(digits[pos]);
    }
    let prev_root = crate::ipc::namespace::active_ipc_root();
    crate::ipc::namespace::set_active_ipc_root(&root);
    if let Err(err) = crate::ipc::namespace::ensure_ipc_subdirs(&root) {
        panic!("ensure_ipc_subdirs failed: {err:?}");
    }

    let Some(create_a_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("CreateFileA")) else {
        panic!("missing CreateFileA");
    };
    let Some(read_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("ReadFile")) else {
        panic!("missing ReadFile");
    };
    let Some(write_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("WriteFile")) else {
        panic!("missing WriteFile");
    };
    let Some(ftype_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("GetFileType")) else {
        panic!("missing GetFileType");
    };
    let Some(ev_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("CreateEventA")) else {
        panic!("missing CreateEventA");
    };

    // SAFETY: Memanggil fungsi `extern "win64"` yang diresolusi dari tabel kernel32.
    unsafe {
        let create_file_a: extern "win64" fn(*const u8, u32, u32, *mut u8, u32, u32, u64) -> u64 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(create_a_va.as_u64()).unwrap_or(0),
            ));
        let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(read_va.as_u64()).unwrap_or(0),
            ));
        let write_file: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(write_va.as_u64()).unwrap_or(0),
            ));
        let get_file_type: extern "win64" fn(u64) -> u32 = core::mem::transmute(
            core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ftype_va.as_u64()).unwrap_or(0),
            ),
        );
        let create_event_a: extern "win64" fn(*mut u8, i32, i32, *const u8) -> u64 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ev_va.as_u64()).unwrap_or(0),
            ));

        // 1. Blocking + Cancel via CloseHandle (tanpa timeout palsu 200 ms).
        let h_cancel = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\cancel-test".as_ptr().cast(),
            3,
            0,
            1,
            4096,
            4096,
            50,
            core::ptr::null(),
        );
        assert_ne!(h_cancel, 0);
        assert_ne!(h_cancel, INVALID_HANDLE_VALUE);
        assert_eq!(get_file_type(h_cancel), 3);

        static CANCEL_RC: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(-1);
        static CANCEL_ERR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        static CANCEL_PIPE: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        CANCEL_RC.store(-1, Ordering::Release);
        CANCEL_ERR.store(0, Ordering::Release);
        CANCEL_PIPE.store(h_cancel, Ordering::Release);

        extern "win64" fn cancel_worker(_arg: *mut u8) -> u32 {
            let p = CANCEL_PIPE.load(Ordering::Acquire);
            let rc = k32_connect_named_pipe(p, core::ptr::null_mut());
            CANCEL_RC.store(rc, Ordering::Release);
            CANCEL_ERR.store(crate::win32::kernel32::win64_get_last_error(), Ordering::Release);
            0
        }

        let th_cancel = crate::win32::kernel32::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(cancel_worker),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(th_cancel, 0);
        // Wajib tetap memblokir >80 ms (tidak boleh timeout palsu).
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(th_cancel, 120), 0x102);
        assert_eq!(crate::win32::kernel32::win64_close_handle(h_cancel), 1);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(th_cancel, 2000), 0);
        assert_eq!(CANCEL_RC.load(Ordering::Acquire), 0);
        assert_eq!(CANCEL_ERR.load(Ordering::Acquire), ERROR_OPERATION_ABORTED);
        let _ = crate::win32::kernel32::win64_close_handle(th_cancel);

        // 2. Client <-> Server nyata + WaitNamedPipeW + PeekNamedPipe + ERROR_BROKEN_PIPE.
        let h_srv = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\tai-roundtrip".as_ptr().cast(),
            3,
            0,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_ne!(h_srv, INVALID_HANDLE_VALUE);
        let mut pipe_w = windows_runtime::core::unicode::utf8_to_utf16le(r"\\.\pipe\tai-roundtrip");
        pipe_w.push(0);
        let mut missing_w = windows_runtime::core::unicode::utf8_to_utf16le(r"\\.\pipe\missing-pipe");
        missing_w.push(0);
        assert_eq!(k32_wait_named_pipe_w(pipe_w.as_ptr(), 500), 1);
        assert_eq!(k32_wait_named_pipe_w(missing_w.as_ptr(), 50), 0);

        static SRV_PIPE: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        static SRV_CONNECT_OK: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
        SRV_PIPE.store(h_srv, Ordering::Release);
        SRV_CONNECT_OK.store(0, Ordering::Release);
        extern "win64" fn accept_worker(_arg: *mut u8) -> u32 {
            let p = SRV_PIPE.load(Ordering::Acquire);
            let rc = k32_connect_named_pipe(p, core::ptr::null_mut());
            let err = crate::win32::kernel32::win64_get_last_error();
            if rc == 1 || err == 535 {
                SRV_CONNECT_OK.store(1, Ordering::Release);
            }
            0
        }
        let th_acc = crate::win32::kernel32::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(accept_worker),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(th_acc, 0);

        let h_cli = create_file_a(
            c"\\\\.\\pipe\\tai-roundtrip".as_ptr().cast(),
            0xC000_0000,
            0,
            core::ptr::null_mut(),
            3,
            0,
            0,
        );
        assert_ne!(h_cli, 0);
        assert_ne!(h_cli, INVALID_HANDLE_VALUE);
        assert_eq!(get_file_type(h_cli), 3);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(th_acc, 2000), 0);
        let _ = crate::win32::kernel32::win64_close_handle(th_acc);
        assert_eq!(SRV_CONNECT_OK.load(Ordering::Acquire), 1);

        let mode = 0u32;
        assert_eq!(
            k32_set_named_pipe_handle_state(h_cli, &mode, core::ptr::null(), core::ptr::null()),
            1
        );
        assert_eq!(
            k32_set_named_pipe_handle_state(0x1234_5678, &mode, core::ptr::null(), core::ptr::null()),
            0
        );

        let mut written = 0u32;
        assert_eq!(
            write_file(h_cli, b"hello-pipe".as_ptr(), 10, &mut written, core::ptr::null_mut()),
            1
        );
        assert_eq!(written, 10);

        let mut avail = 0u32;
        assert_eq!(
            k32_peek_named_pipe(
                h_srv,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &mut avail,
                core::ptr::null_mut(),
            ),
            1
        );
        assert_eq!(avail, 10);

        let mut rbuf = [0u8; 32];
        let mut nread = 0u32;
        assert_eq!(
            read_file(h_srv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
            1
        );
        assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"hello-pipe");

        assert_eq!(
            write_file(h_srv, b"pong".as_ptr(), 4, &mut written, core::ptr::null_mut()),
            1
        );
        assert_eq!(
            read_file(h_cli, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
            1
        );
        assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"pong");

        assert_eq!(crate::win32::kernel32::win64_close_handle(h_cli), 1);
        assert_eq!(
            read_file(h_srv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
            0
        );
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), 109);
        assert_eq!(crate::win32::kernel32::win64_close_handle(h_srv), 1);

        // 3. Message mode (PIPE_TYPE_MESSAGE = 4, SOCK_SEQPACKET).
        let h_msrv = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\msg-mode".as_ptr().cast(),
            3,
            4,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_ne!(h_msrv, INVALID_HANDLE_VALUE);
        SRV_PIPE.store(h_msrv, Ordering::Release);
        SRV_CONNECT_OK.store(0, Ordering::Release);
        let th_macc = crate::win32::kernel32::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(accept_worker),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        let h_mcli = create_file_a(
            c"\\\\.\\pipe\\msg-mode".as_ptr().cast(),
            0xC000_0000,
            0,
            core::ptr::null_mut(),
            3,
            0,
            0,
        );
        assert_ne!(h_mcli, INVALID_HANDLE_VALUE);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(th_macc, 2000), 0);
        let _ = crate::win32::kernel32::win64_close_handle(th_macc);
        assert_eq!(SRV_CONNECT_OK.load(Ordering::Acquire), 1);
        assert_eq!(
            write_file(h_mcli, b"m1".as_ptr(), 2, &mut written, core::ptr::null_mut()),
            1
        );
        assert_eq!(
            write_file(h_mcli, b"m2".as_ptr(), 2, &mut written, core::ptr::null_mut()),
            1
        );
        assert_eq!(
            read_file(h_msrv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
            1
        );
        assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"m1");
        assert_eq!(
            read_file(h_msrv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
            1
        );
        assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"m2");
        let _ = crate::win32::kernel32::win64_close_handle(h_mcli);
        let _ = crate::win32::kernel32::win64_close_handle(h_msrv);

        // 4. OVERLAPPED async ConnectNamedPipe.
        let h_ov = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\ov-test".as_ptr().cast(),
            3 | 0x4000_0000,
            0,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_ne!(h_ov, INVALID_HANDLE_VALUE);
        let ev_ov = create_event_a(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_ne!(ev_ov, 0);
        let mut ov = OverlappedLayout {
            internal: 0,
            internal_high: 0,
            offset_low: 0,
            offset_high: 0,
            h_event: ev_ov,
        };
        assert_eq!(k32_connect_named_pipe(h_ov, &mut ov), 0);
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_IO_PENDING);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(ev_ov, 30), 0x102);
        let h_ov_cli = create_file_a(
            c"\\\\.\\pipe\\ov-test".as_ptr().cast(),
            0xC000_0000,
            0,
            core::ptr::null_mut(),
            3,
            0,
            0,
        );
        assert_ne!(h_ov_cli, INVALID_HANDLE_VALUE);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(ev_ov, 500), 0);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(h_ov, 500), 0);
        let _ = crate::win32::kernel32::win64_close_handle(h_ov_cli);
        let _ = crate::win32::kernel32::win64_close_handle(ev_ov);
        let _ = crate::win32::kernel32::win64_close_handle(h_ov);
    }

    let mut pipes_dir = root.clone();
    pipes_dir.extend_from_slice(b"/pipes\0");
    let mut shm_dir = root.clone();
    shm_dir.extend_from_slice(b"/shm\0");
    let mut proc_dir = root.clone();
    proc_dir.extend_from_slice(b"/proc\0");
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &pipes_dir,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &shm_dir,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &proc_dir,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &root_nul,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    crate::ipc::namespace::set_active_ipc_root(&prev_root);
}

#[test]
fn named_pipe_review_fixes_disconnect_reuse_prequeued_peek_and_write_eof() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
        0x1_4000_0000,
        0x7FFF_1000,
        0x7FFF_0000,
    ) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext failed: {err:?}"),
    };
    let self_ptr = core::ptr::from_mut(&mut thread_ctx);
    thread_ctx.set_host_context_ptr(self_ptr);
    assert_eq!(thread_ctx.install_gs(), Ok(()));

    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let pid = crate::platform::syscall::sys_getpid();
    let mut root = smallvec::SmallVec::<[u8; 128]>::new();
    root.extend_from_slice(b"/tmp/win64_pipe_rev_");
    let mut digits = [0u8; 12];
    let mut n = pid;
    let mut pos = 0usize;
    if n == 0 {
        digits[0] = b'0';
        pos = 1;
    } else {
        while n > 0 {
            let d = (n % 10) as u8;
            digits[pos] = b'0'.saturating_add(d);
            n /= 10;
            pos += 1;
        }
    }
    while pos > 0 {
        pos -= 1;
        root.push(digits[pos]);
    }
    let prev_root = crate::ipc::namespace::active_ipc_root();
    crate::ipc::namespace::set_active_ipc_root(&root);
    if let Err(err) = crate::ipc::namespace::ensure_ipc_subdirs(&root) {
        panic!("ensure_ipc_subdirs failed: {err:?}");
    }

    let Some(create_a_va) =
        crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("CreateFileA"))
    else {
        panic!("missing CreateFileA");
    };
    let Some(write_va) =
        crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("WriteFile"))
    else {
        panic!("missing WriteFile");
    };
    let Some(read_va) =
        crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("ReadFile"))
    else {
        panic!("missing ReadFile");
    };
    let Some(ev_va) =
        crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("CreateEventA"))
    else {
        panic!("missing CreateEventA");
    };

    // SAFETY: Memanggil fungsi `extern "win64"` yang diresolusi dari tabel kernel32.
    unsafe {
        let create_file_a: extern "win64" fn(
            *const u8,
            u32,
            u32,
            *mut u8,
            u32,
            u32,
            u64,
        ) -> u64 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(create_a_va.as_u64()).unwrap_or(0),
        ));
        let write_file: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(write_va.as_u64()).unwrap_or(0),
            ));
        let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(read_va.as_u64()).unwrap_or(0),
            ));
        let create_event_a: extern "win64" fn(*mut u8, i32, i32, *const u8) -> u64 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ev_va.as_u64()).unwrap_or(0),
            ));

        // 1. DisconnectNamedPipe tidak boleh meracuni cancel_eventfd; ConnectNamedPipe
        //    berikutnya + pre-queued client wajib mengembalikan ERROR_PIPE_CONNECTED (535).
        let h_srv = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
            3,
            0,
            1,
            8192,
            8192,
            0,
            core::ptr::null(),
        );
        assert_ne!(h_srv, INVALID_HANDLE_VALUE);
        assert_eq!(k32_disconnect_named_pipe(h_srv), 1);

        let h_cli = create_file_a(
            c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
            0xC000_0000,
            0,
            core::ptr::null_mut(),
            3,
            0,
            0,
        );
        assert_ne!(h_cli, INVALID_HANDLE_VALUE);
        assert_eq!(k32_connect_named_pipe(h_srv, core::ptr::null_mut()), 0);
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_PIPE_CONNECTED);

        // 2. PeekNamedPipe dengan payload > 4096 byte dan buffer null tidak boleh terpotong di 4096.
        let big = alloc::vec![0x5Au8; 5000];
        let mut written = 0u32;
        assert_eq!(
            write_file(h_cli, big.as_ptr(), 5000, &mut written, core::ptr::null_mut()),
            1
        );
        assert_eq!(written, 5000);
        let mut avail = 0u32;
        assert_eq!(
            k32_peek_named_pipe(
                h_srv,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &mut avail,
                core::ptr::null_mut(),
            ),
            1
        );
        assert_eq!(avail, 5000);
        let mut recv_buf = alloc::vec![0u8; 5000];
        let mut nread = 0u32;
        assert_eq!(
            read_file(h_srv, recv_buf.as_mut_ptr(), 5000, &mut nread, core::ptr::null_mut()),
            1
        );
        assert_eq!(nread, 5000);

        // 3. WriteFile setelah peer tutup wajib mengembalikan 0 + ERROR_BROKEN_PIPE (tanpa SIGPIPE).
        assert_eq!(crate::win32::kernel32::win64_close_handle(h_cli), 1);
        assert_eq!(
            write_file(h_srv, b"after-eof".as_ptr(), 9, &mut written, core::ptr::null_mut()),
            0
        );
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_BROKEN_PIPE);

        // 4. OVERLAPPED ConnectNamedPipe + CloseHandle harus selesai bersih (worker selesai
        //    menulis STATUS_CANCELLED sebelum CloseHandle kembali) dan recreate nama sama berhasil.
        assert_eq!(k32_disconnect_named_pipe(h_srv), 1);
        let ev_ov = create_event_a(core::ptr::null_mut(), 1, 0, core::ptr::null());
        let mut ov = OverlappedLayout {
            internal: 0,
            internal_high: 0,
            offset_low: 0,
            offset_high: 0,
            h_event: ev_ov,
        };
        assert_eq!(k32_connect_named_pipe(h_srv, &mut ov), 0);
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_IO_PENDING);
        assert_eq!(crate::win32::kernel32::win64_close_handle(h_srv), 1);
        assert_eq!(ov.internal, 0xC000_0120);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(ev_ov, 100), 0);
        let _ = crate::win32::kernel32::win64_close_handle(ev_ov);

        let h_srv2 = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
            3,
            0,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_ne!(h_srv2, INVALID_HANDLE_VALUE);
        let h_cli2 = create_file_a(
            c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
            0xC000_0000,
            0,
            core::ptr::null_mut(),
            3,
            0,
            0,
        );
        assert_ne!(h_cli2, INVALID_HANDLE_VALUE);
        let _ = crate::win32::kernel32::win64_close_handle(h_cli2);
        let _ = crate::win32::kernel32::win64_close_handle(h_srv2);

        // 5. CreateFile ke pipe yang tidak ada wajib mengembalikan ERROR_FILE_NOT_FOUND (2).
        assert_eq!(
            create_file_a(
                c"\\\\.\\pipe\\never-created-999".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            ),
            INVALID_HANDLE_VALUE
        );
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_FILE_NOT_FOUND);

        // 6. CreateNamedPipe kedua pada nama live tidak boleh menghancurkan listener pertama.
        let h_live1 = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\rev-live".as_ptr().cast(),
            3,
            0,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_ne!(h_live1, INVALID_HANDLE_VALUE);
        let h_live2 = k32_create_named_pipe_a(
            c"\\\\.\\pipe\\rev-live".as_ptr().cast(),
            3,
            0,
            1,
            4096,
            4096,
            0,
            core::ptr::null(),
        );
        assert_eq!(h_live2, INVALID_HANDLE_VALUE);
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_PIPE_BUSY);
        let h_lcli = create_file_a(
            c"\\\\.\\pipe\\rev-live".as_ptr().cast(),
            0xC000_0000,
            0,
            core::ptr::null_mut(),
            3,
            0,
            0,
        );
        assert_ne!(h_lcli, INVALID_HANDLE_VALUE);
        let _ = crate::win32::kernel32::win64_close_handle(h_lcli);
        let _ = crate::win32::kernel32::win64_close_handle(h_live1);
    }

    let mut pipes_dir = root.clone();
    pipes_dir.extend_from_slice(b"/pipes\0");
    let mut shm_dir = root.clone();
    shm_dir.extend_from_slice(b"/shm\0");
    let mut proc_dir = root.clone();
    proc_dir.extend_from_slice(b"/proc\0");
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &pipes_dir,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &shm_dir,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &proc_dir,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        FileDescriptor::AT_FDCWD,
        &root_nul,
        crate::platform::syscall::AT_REMOVEDIR,
    );
    crate::ipc::namespace::set_active_ipc_root(&prev_root);
}


#[test]
fn named_pipe_close_after_dup_preserves_peer_io() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let dev_fd = state.ntsync.device_fd().as_raw();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let pipe_name = r"\\.\pipe\test_dup_close_preserves_peer";
    let h_srv = create_named_pipe_inner(Some(pipe_name), 3, 0, true, "CreateNamedPipeA");
    assert_ne!(h_srv, INVALID_HANDLE_VALUE);

    let Some(h_cli) = open_named_pipe_client_with_inherit(pipe_name, false, true) else {
        panic!("open_named_pipe_client_with_inherit returned None");
    };
    assert_ne!(h_cli, INVALID_HANDLE_VALUE);
    let _ = k32_connect_named_pipe(h_srv, core::ptr::null_mut());

    let (srv_id, cli_id) = with_runtime(|rt| {
        let s = match rt.handles.get(Handle(h_srv)) {
            Some(HandleEntry::NamedPipe(id)) => id,
            _ => panic!("expected server NamedPipe"),
        };
        let c = match rt.handles.get(Handle(h_cli)) {
            Some(HandleEntry::NamedPipe(id)) => id,
            _ => panic!("expected client NamedPipe"),
        };
        (s, c)
    })
    .unwrap_or_else(|| panic!("runtime unavailable"));

    let Some((dup_fd, is_msg)) = named_pipe_export_info(cli_id) else {
        panic!("named_pipe_export_info failed");
    };
    let Some(dup_cli_id) = register_inherited_named_pipe(dup_fd, is_msg, dev_fd) else {
        panic!("register_inherited_named_pipe failed");
    };

    // Simulasi parent menutup handle client miliknya setelah CreateProcessW(inherit=true).
    release_named_pipe(cli_id);

    let msg = b"mojo-ping";
    let mut written = 0u32;
    assert_eq!(
        write_named_pipe(
            srv_id,
            msg.as_ptr(),
            u32::try_from(msg.len()).unwrap_or(0),
            &mut written,
            core::ptr::null_mut(),
        ),
        1,
        "server write must succeed after parent closes duplicated client handle"
    );
    assert_eq!(written, 9);

    let mut buf = [0u8; 16];
    let mut read_n = 0u32;
    assert_eq!(
        read_named_pipe(
            0,
            dup_cli_id,
            buf.as_mut_ptr(),
            16,
            &mut read_n,
            core::ptr::null_mut(),
        ),
        1,
        "duplicated client read must succeed after parent closes original handle"
    );
    assert_eq!(&buf[..usize::try_from(read_n).unwrap_or(0)], msg);

    release_named_pipe(dup_cli_id);
    release_named_pipe(srv_id);
    let _ = crate::win32::kernel32::win64_close_handle(h_srv);
    let _ = crate::win32::kernel32::win64_close_handle(h_cli);
}

#[test]
fn overlapped_named_pipe_read_returns_io_pending_and_notifies_iocp() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
        0x1_4000_0000,
        0x7FFF_1000,
        0x7FFF_0000,
    ) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext failed: {err:?}"),
    };
    let self_ptr = core::ptr::from_mut(&mut thread_ctx);
    thread_ctx.set_host_context_ptr(self_ptr);
    assert_eq!(thread_ctx.install_gs(), Ok(()));

    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let pipe_name = r"\\.\pipe\test_overlapped_iocp_read";
    let h_srv = create_named_pipe_inner(
        Some(pipe_name),
        0x4000_0003, // PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        0,
        false,
        "CreateNamedPipeA",
    );
    assert_ne!(h_srv, INVALID_HANDLE_VALUE);
    let Some(h_cli) = open_named_pipe_client_with_inherit(pipe_name, true, false) else {
        panic!("open_named_pipe_client_with_inherit returned None");
    };
    assert_ne!(h_cli, INVALID_HANDLE_VALUE);
    let _ = k32_connect_named_pipe(h_srv, core::ptr::null_mut());

    // Resolve IOCP & ReadFile via real symbol tables.
    let iocp_create_addr = crate::win32::kernel32::resolve_kernel32_iocp_symbol(
        "CreateIoCompletionPort",
    )
    .unwrap_or_else(|| panic!("missing CreateIoCompletionPort"))
    .as_u64();
    let iocp_get_addr = crate::win32::kernel32::resolve_kernel32_iocp_symbol(
        "GetQueuedCompletionStatus",
    )
    .unwrap_or_else(|| panic!("missing GetQueuedCompletionStatus"))
    .as_u64();
    let read_file_addr = crate::win32::kernel32::resolve_kernel32_symbol(
        portable_executable::SymbolLookup::Name("ReadFile"),
    )
    .unwrap_or_else(|| panic!("missing ReadFile"))
    .as_u64();
    // SAFETY: Alamat fungsi valid dari tabel simbol `kernel32.dll`.
    let create_iocp: extern "win64" fn(u64, u64, u64, u32) -> u64 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(iocp_create_addr).unwrap_or(0),
        ))
    };
    // SAFETY: Alamat fungsi valid dari tabel simbol `kernel32.dll`.
    let get_qcs: extern "win64" fn(u64, *mut u32, *mut u64, *mut u64, u32) -> i32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(iocp_get_addr).unwrap_or(0),
        ))
    };
    // SAFETY: Alamat fungsi valid dari tabel simbol `kernel32.dll`.
    let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(read_file_addr).unwrap_or(0),
        ))
    };

    let h_iocp = create_iocp(INVALID_HANDLE_VALUE, 0, 0, 0);
    assert_ne!(h_iocp, 0);
    assert_eq!(create_iocp(h_srv, h_iocp, 0x4242, 0), h_iocp);

    // Thread pengirim tertunda 80 ms agar ReadFile OVERLAPPED yang memblokir gagal cepat (tidak hang).
    static WRITE_H_CLI: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    WRITE_H_CLI.store(h_cli, Ordering::Release);
    extern "win64" fn delayed_writer(_arg: *mut u8) -> u32 {
        let _ = crate::platform::syscall::sys_poll(&mut [], 80);
        let hc = WRITE_H_CLI.load(Ordering::Acquire);
        let cli_id = with_runtime(|rt| match rt.handles.get(Handle(hc)) {
            Some(HandleEntry::NamedPipe(id)) => Some(id),
            _ => None,
        })
        .flatten();
        if let Some(id) = cli_id {
            let payload = b"hello-iocp";
            let mut written = 0u32;
            let _ = write_named_pipe(
                id,
                payload.as_ptr(),
                10,
                &mut written,
                core::ptr::null_mut(),
            );
        }
        0
    }
    let writer_th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(delayed_writer),
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
    );
    assert_ne!(writer_th, 0);

    let mut buf = [0u8; 32];
    let mut read_n = 0u32;
    let mut ov = OverlappedLayout {
        internal: 0,
        internal_high: 0,
        offset_low: 0,
        offset_high: 0,
        h_event: 0,
    };
    let t0 = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
    let rc = read_file(
        h_srv,
        buf.as_mut_ptr(),
        32,
        &mut read_n,
        core::ptr::addr_of_mut!(ov).cast::<u8>(),
    );
    let elapsed_ms = crate::platform::syscall::sys_clock_gettime_monotonic_ns()
        .unwrap_or(t0)
        .saturating_sub(t0)
        / 1_000_000;
    let err = crate::win32::kernel32::win64_get_last_error();

    assert_eq!(rc, 0, "OVERLAPPED ReadFile on empty pipe must return 0 (pending), not block");
    assert_eq!(err, ERROR_IO_PENDING, "expected ERROR_IO_PENDING (997)");
    assert!(elapsed_ms < 60, "OVERLAPPED ReadFile must not block ({elapsed_ms}ms)");

    let mut bytes = 0u32;
    let mut key = 0u64;
    let mut ov_out = 0u64;
    assert_eq!(get_qcs(h_iocp, &mut bytes, &mut key, &mut ov_out, 2000), 1);
    assert_eq!(bytes, 10);
    assert_eq!(key, 0x4242);
    assert_eq!(
        ov_out,
        u64::try_from(core::ptr::addr_of!(ov).addr()).unwrap_or(0)
    );
    assert_eq!(&buf[..10], b"hello-iocp");
    assert_eq!(ov.internal, 0);
    assert_eq!(ov.internal_high, 10);

    // Uji CancelIoEx membatalkan ReadFile OVERLAPPED tertunda secara bersih.
    let mut buf2 = [0u8; 32];
    let mut read_n2 = 0u32;
    let mut ov2 = OverlappedLayout {
        internal: 0,
        internal_high: 0,
        offset_low: 0,
        offset_high: 0,
        h_event: 0,
    };
    assert_eq!(
        read_file(
            h_srv,
            buf2.as_mut_ptr(),
            32,
            &mut read_n2,
            core::ptr::addr_of_mut!(ov2).cast::<u8>(),
        ),
        0
    );
    assert_eq!(crate::win32::kernel32::win64_get_last_error(), ERROR_IO_PENDING);
    assert_eq!(k32_cancel_io_ex(h_srv, &ov2), 1);
    assert_eq!(ov2.internal, STATUS_CANCELLED);

    let _ = crate::win32::kernel32::win64_wait_for_single_object(writer_th, 2000);
    let _ = crate::win32::kernel32::win64_close_handle(writer_th);
    let _ = crate::win32::kernel32::win64_close_handle(h_iocp);
    let _ = crate::win32::kernel32::win64_close_handle(h_cli);
    let _ = crate::win32::kernel32::win64_close_handle(h_srv);
}
