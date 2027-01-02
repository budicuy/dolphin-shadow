// Copyright (c) budicuy by dolphin developer 2026
//! Unit test IOCP, threadpool, waitable timer, `FreeLibraryWhenCallbackReturns`, dan operasi file.

extern crate alloc;
use super::*;
        use super::ActiveRuntimeGuard;
    use super::tests::{ACTIVE_RUNTIME_TEST_LOCK, make_test_state_for_sibling};

    fn resolve_fn(name: &str) -> *const () {
        let Some(va) = resolve_kernel32_iocp_symbol(name) else {
            panic!("missing kernel32 iocp/timer symbol: {name}");
        };
        assert_ne!(va.as_u64(), 0);
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    }

    #[test]
    fn iocp_ntsync_fifo_post_get_keeps_event_signaled_until_empty_then_times_out() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let create_iocp: extern "win64" fn(u64, u64, u64, u32) -> u64 =
                core::mem::transmute(resolve_fn("CreateIoCompletionPort"));
            let post_iocp: extern "win64" fn(u64, u32, u64, u64) -> i32 =
                core::mem::transmute(resolve_fn("PostQueuedCompletionStatus"));
            let get_iocp: extern "win64" fn(u64, *mut u32, *mut u64, *mut u64, u32) -> i32 =
                core::mem::transmute(resolve_fn("GetQueuedCompletionStatus"));

            let port = create_iocp(u64::MAX, 0, 0, 1);
            assert_ne!(port, 0);
            assert_eq!(post_iocp(port, 42, 0xAAAA, 0x1000), 1);
            assert_eq!(post_iocp(port, 99, 0xBBBB, 0x2000), 1);

            let mut bytes = 0u32;
            let mut key = 0u64;
            let mut ov = 0u64;
            assert_eq!(get_iocp(port, &mut bytes, &mut key, &mut ov, 100), 1);
            assert_eq!((bytes, key, ov), (42, 0xAAAA, 0x1000));

            // Event manual-reset wajib tetap signaled agar panggilan ke-2 langsung kembali tanpa blok.
            assert_eq!(get_iocp(port, &mut bytes, &mut key, &mut ov, 0), 1);
            assert_eq!((bytes, key, ov), (99, 0xBBBB, 0x2000));

            // Antrean kosong: panggilan ke-3 wajib timeout dengan WAIT_TIMEOUT (258).
            assert_eq!(get_iocp(port, &mut bytes, &mut key, &mut ov, 10), 0);
            assert_eq!(win64_close_handle(port), 1);
        }
    }

    extern "win64" fn sample_init_once_cb(
        _once: *mut u64,
        param: *mut u8,
        ctx: *mut *mut u8,
    ) -> i32 {
        // SAFETY: `param` dan `ctx` menunjuk ke variabel lokal valid pada test.
        unsafe {
            let counter = param.cast::<u32>();
            *counter += 1;
            if !ctx.is_null() {
                *ctx = param;
            }
        }
        1
    }

    #[test]
    fn kernel32_iocp_init_once_timer_queue_disk_and_all_45_symbols_resolve() {
        let names = [
            "ChangeTimerQueueTimer",
            "CreateIoCompletionPort",
            "CreateProcessA",
            "CreateSymbolicLinkW",
            "CreateTimerQueue",
            "CreateTimerQueueTimer",
            "CreateWaitableTimerW",
            "DeleteFileA",
            "DeleteTimerQueueTimer",
            "DisableThreadLibraryCalls",
            "FlushProcessWriteBuffers",
            "FreeLibraryWhenCallbackReturns",
            "FreeResource",
            "GetComputerNameExW",
            "GetCurrentProcessorNumber",
            "GetDiskFreeSpaceA",
            "GetDiskFreeSpaceW",
            "GetFullPathNameA",
            "GetNumaHighestNodeNumber",
            "GetPrivateProfileStringW",
            "GetQueuedCompletionStatus",
            "GetTempPathA",
            "GetThreadTimes",
            "HeapCompact",
            "HeapValidate",
            "InitOnceExecuteOnce",
            "IsWow64Process",
            "LockFile",
            "LockFileEx",
            "lstrcmpiA",
            "lstrcpyA",
            "MapViewOfFileEx",
            "MoveFileA",
            "MoveFileExA",
            "PostQueuedCompletionStatus",
            "QueryDepthSList",
            "QueueUserWorkItem",
            "RtlDeleteFunctionTable",
            "SearchPathW",
            "SignalObjectAndWait",
            "UnlockFile",
            "UnlockFileEx",
            "UnregisterWait",
            "UnregisterWaitEx",
            "WaitForThreadpoolTimerCallbacks",
        ];
        assert_eq!(names.len(), 45);
        for name in names {
            let _ = resolve_fn(name);
        }

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let init_once_exec: extern "win64" fn(
                *mut u64,
                Option<InitOnceCallbackFn>,
                *mut u8,
                *mut *mut u8,
            ) -> i32 = core::mem::transmute(resolve_fn("InitOnceExecuteOnce"));
            let mut once = 0u64;
            let mut count = 0u32;
            let mut out_ctx: *mut u8 = core::ptr::null_mut();
            let count_ptr = core::ptr::from_mut(&mut count).cast::<u8>();
            assert_eq!(
                init_once_exec(&mut once, Some(sample_init_once_cb), count_ptr, &mut out_ctx),
                1
            );
            assert_eq!(count, 1);
            assert_eq!(out_ctx, count_ptr);
            out_ctx = core::ptr::null_mut();
            assert_eq!(
                init_once_exec(&mut once, Some(sample_init_once_cb), count_ptr, &mut out_ctx),
                1
            );
            assert_eq!(count, 1);
            assert_eq!(out_ctx, count_ptr);

            let create_timer: extern "win64" fn(*mut u8, i32, *const u16) -> u64 =
                core::mem::transmute(resolve_fn("CreateWaitableTimerW"));
            let timer = create_timer(core::ptr::null_mut(), 1, core::ptr::null());
            assert_ne!(timer, 0);
            assert_eq!(win64_close_handle(timer), 1);

            let disk_w: extern "win64" fn(*const u16, *mut u32, *mut u32, *mut u32, *mut u32) -> i32 =
                core::mem::transmute(resolve_fn("GetDiskFreeSpaceW"));
            let (mut spc, mut bps, mut free_c, mut total_c) = (0u32, 0u32, 0u32, 0u32);
            assert_eq!(disk_w(core::ptr::null(), &mut spc, &mut bps, &mut free_c, &mut total_c), 1);
            assert!(spc > 0 && bps > 0 && free_c > 0 && total_c > 0);

            let lstrcmpi_a: extern "win64" fn(*const u8, *const u8) -> i32 =
                core::mem::transmute(resolve_fn("lstrcmpiA"));
            assert_eq!(
                lstrcmpi_a(c"Hello".as_ptr().cast::<u8>(), c"hELLO".as_ptr().cast::<u8>()),
                0
            );
            assert!(
                lstrcmpi_a(c"abc".as_ptr().cast::<u8>(), c"abd".as_ptr().cast::<u8>()) < 0
            );

            let lstrcpy_a: extern "win64" fn(*mut u8, *const u8) -> *mut u8 =
                core::mem::transmute(resolve_fn("lstrcpyA"));
            let mut buf = [0xAAu8; 8];
            let ret = lstrcpy_a(buf.as_mut_ptr(), c"hi".as_ptr().cast::<u8>());
            assert_eq!(ret, buf.as_mut_ptr());
            assert_eq!(&buf[..3], b"hi\0");

            let is_wow64: extern "win64" fn(u64, *mut i32) -> i32 =
                core::mem::transmute(resolve_fn("IsWow64Process"));
            let mut wow = 99i32;
            assert_eq!(is_wow64(u64::MAX, &mut wow), 1);
            assert_eq!(wow, 0);
        }
    }

    static TP_WORK_HIT: AtomicU32 = AtomicU32::new(0);
    static TP_TIMER_HIT: AtomicU32 = AtomicU32::new(0);
    static TP_WAIT_HIT: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn test_tp_work_cb(_inst: u64, ctx: *mut u8, _work: u64) {
        if ctx.addr() == 0x55 {
            TP_WORK_HIT.fetch_add(1, Ordering::AcqRel);
        }
    }

    extern "win64" fn test_tp_timer_cb(_inst: u64, ctx: *mut u8, _timer: u64) {
        if ctx.addr() == 0x66 {
            TP_TIMER_HIT.fetch_add(1, Ordering::AcqRel);
        }
    }

    extern "win64" fn test_reg_wait_cb(ctx: *mut u8, timed_out: u8) {
        if ctx.addr() == 0x77 && timed_out == 0 {
            TP_WAIT_HIT.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn iocp_overlapped_file_io_and_threadpool_work_timer_wait_execute_cleanly() {
        TP_WORK_HIT.store(0, Ordering::Release);
        TP_TIMER_HIT.store(0, Ordering::Release);
        TP_WAIT_HIT.store(0, Ordering::Release);

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        let path_nul = b"/tmp/win64_m5_overlapped_iocp.bin\0";
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
        let Ok(fd) = crate::platform::syscall::sys_openat(
            FileDescriptor::AT_FDCWD,
            path_nul,
            crate::platform::syscall::O_RDWR | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC | crate::platform::syscall::O_CLOEXEC,
            0o600,
        ) else {
            panic!("openat temp file failed");
        };
        let Some(file_h) = state
            .handles
            .insert(HandleEntry::File(windows_runtime::core::nt_types::FileDescriptorRaw(fd.as_raw())))
        else {
            panic!("handle insert failed");
        };
        let Ok(ev_obj) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("event create failed");
        };
        let Some(ev_h) = state.handles.insert(HandleEntry::NtSyncEvent(ev_obj)) else {
            panic!("event handle insert failed");
        };

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let to_ptr = |name: &str| {
            let Some(va) =
                super::resolve_kernel32_symbol(portable_executable::SymbolLookup::Name(name))
            else {
                panic!("missing kernel32!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Memanggil handler `extern "win64"` yang diresolusi di atas.
        unsafe {
            let create_iocp: extern "win64" fn(u64, u64, u64, u32) -> u64 =
                core::mem::transmute(to_ptr("CreateIoCompletionPort"));
            let get_iocp: extern "win64" fn(u64, *mut u32, *mut u64, *mut u64, u32) -> i32 =
                core::mem::transmute(to_ptr("GetQueuedCompletionStatus"));
            let write_file: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(to_ptr("WriteFile"));
            let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(to_ptr("ReadFile"));
            let get_ov_res: extern "win64" fn(u64, *const u8, *mut u32, i32) -> i32 =
                core::mem::transmute(to_ptr("GetOverlappedResult"));

            // Asosiasi file handle ke IOCP lalu WriteFile/ReadFile OVERLAPPED.
            let port = create_iocp(file_h.0, 0, 0xCAFE, 1);
            assert_ne!(port, 0);
            let mut ov = [0u8; 32];
            ov[16..20].copy_from_slice(&4u32.to_le_bytes()); // offset_low = 4
            let mut written = 0u32;
            assert_eq!(write_file(file_h.0, b"TEST".as_ptr(), 4, &mut written, ov.as_mut_ptr()), 1);
            assert_eq!(written, 4);
            let mut ov_bytes = 0u32;
            assert_eq!(get_ov_res(file_h.0, ov.as_ptr(), &mut ov_bytes, 1), 1);
            assert_eq!(ov_bytes, 4);

            let (mut q_bytes, mut q_key, mut q_ov) = (0u32, 0u64, 0u64);
            assert_eq!(get_iocp(port, &mut q_bytes, &mut q_key, &mut q_ov, 100), 1);
            assert_eq!((q_bytes, q_key, q_ov), (4, 0xCAFE, u64::try_from(ov.as_ptr().addr()).unwrap_or(0)));

            let mut read_buf = [0u8; 4];
            let mut read_n = 0u32;
            assert_eq!(read_file(file_h.0, read_buf.as_mut_ptr(), 4, &mut read_n, ov.as_mut_ptr()), 1);
            assert_eq!(&read_buf, b"TEST");
            assert_eq!(win64_close_handle(file_h.0), 1);
            assert_eq!(win64_close_handle(port), 1);

            // Threadpool Work, Timer, dan RegisterWaitForSingleObject berbasis /dev/ntsync.
            let create_work: extern "win64" fn(
                Option<extern "win64" fn(u64, *mut u8, u64)>,
                *mut u8,
                u64,
            ) -> u64 = core::mem::transmute(to_ptr("CreateThreadpoolWork"));
            let submit_work: extern "win64" fn(u64) = core::mem::transmute(to_ptr("SubmitThreadpoolWork"));
            let close_work: extern "win64" fn(u64) = core::mem::transmute(to_ptr("CloseThreadpoolWork"));
            let w = create_work(Some(test_tp_work_cb), core::ptr::without_provenance_mut(0x55), 0);
            assert_ne!(w, 0);
            submit_work(w);

            let create_timer: extern "win64" fn(
                Option<extern "win64" fn(u64, *mut u8, u64)>,
                *mut u8,
                u64,
            ) -> u64 = core::mem::transmute(to_ptr("CreateThreadpoolTimer"));
            let set_timer: extern "win64" fn(u64, *const i64, u32, u32) =
                core::mem::transmute(to_ptr("SetThreadpoolTimer"));
            let close_timer: extern "win64" fn(u64) = core::mem::transmute(to_ptr("CloseThreadpoolTimer"));
            let t = create_timer(Some(test_tp_timer_cb), core::ptr::without_provenance_mut(0x66), 0);
            assert_ne!(t, 0);
            let due_5ms: i64 = -50_000; // 5 ms relatif
            set_timer(t, &due_5ms, 0, 0);

            let reg_wait: extern "win64" fn(
                *mut u64,
                u64,
                Option<WaitOrTimerCallbackFn>,
                *mut u8,
                u32,
                u32,
            ) -> i32 = core::mem::transmute(to_ptr("RegisterWaitForSingleObject"));
            let unreg_wait: extern "win64" fn(u64, u64) -> i32 =
                core::mem::transmute(to_ptr("UnregisterWaitEx"));
            let mut wait_h = 0u64;
            assert_eq!(
                reg_wait(&mut wait_h, ev_h.0, Some(test_reg_wait_cb), core::ptr::without_provenance_mut(0x77), 2000, 0x8),
                1
            );
            assert_ne!(wait_h, 0);
            assert_eq!(win64_set_event(ev_h.0), 1);

            for _ in 0..200 {
                if TP_WORK_HIT.load(Ordering::Acquire) >= 1
                    && TP_TIMER_HIT.load(Ordering::Acquire) >= 1
                    && TP_WAIT_HIT.load(Ordering::Acquire) >= 1
                {
                    break;
                }
                let _ = crate::platform::syscall::sys_nanosleep(2_000_000);
            }
            assert!(TP_WORK_HIT.load(Ordering::Acquire) >= 1, "ThreadpoolWork did not run");
            assert!(TP_TIMER_HIT.load(Ordering::Acquire) >= 1, "ThreadpoolTimer did not fire");
            assert!(TP_WAIT_HIT.load(Ordering::Acquire) >= 1, "RegisterWait did not fire");

            let _ = unreg_wait(wait_h, 0);
            close_timer(t);
            close_work(w);
            assert_eq!(win64_close_handle(ev_h.0), 1);

            // UnregisterWaitEx(h, INVALID_HANDLE_VALUE) wajib memblokir sampai callback yang sedang
            // berjalan selesai sebelum kembali, dan closing `h_object` setelah RegisterWait tidak merusak FD.
            static SLOW_CB_ENTERED: AtomicU32 = AtomicU32::new(0);
            static SLOW_CB_DONE: AtomicU32 = AtomicU32::new(0);
            SLOW_CB_ENTERED.store(0, Ordering::Release);
            SLOW_CB_DONE.store(0, Ordering::Release);
            extern "win64" fn slow_wait_cb(_ctx: *mut u8, _timed_out: u8) {
                SLOW_CB_ENTERED.store(1, Ordering::Release);
                let _ = crate::platform::syscall::sys_nanosleep(30_000_000);
                SLOW_CB_DONE.store(1, Ordering::Release);
            }
            let ev2 = with_runtime(|s| {
                let id = s
                    .ntsync
                    .create_event(EventResetMode::Manual, InitialEventState::Signaled)
                    .ok()?;
                s.handles.insert(HandleEntry::NtSyncEvent(id))
            })
            .flatten()
            .unwrap_or(Handle(0));
            assert_ne!(ev2.0, 0);
            let mut wait2 = 0u64;
            assert_eq!(
                reg_wait(&mut wait2, ev2.0, Some(slow_wait_cb), core::ptr::null_mut(), 2000, 0x8),
                1
            );
            // Tutup handle sumber segera — worker harus tetap memegang dup FD valid!
            assert_eq!(win64_close_handle(ev2.0), 1);
            for _ in 0..200 {
                if SLOW_CB_ENTERED.load(Ordering::Acquire) != 0 {
                    break;
                }
                let _ = crate::platform::syscall::sys_nanosleep(2_000_000);
            }
            assert_eq!(SLOW_CB_ENTERED.load(Ordering::Acquire), 1);
            assert_eq!(unreg_wait(wait2, u64::MAX), 1);
            assert_eq!(
                SLOW_CB_DONE.load(Ordering::Acquire),
                1,
                "UnregisterWaitEx(INVALID_HANDLE_VALUE) returned before in-flight callback finished"
            );
        }
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
    }

    #[test]
    fn iocp_waitable_timer_signals_immediately_for_past_due_and_after_delay() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        let Some(set_va) =
            super::stubs::resolve_kernel32_stub("SetWaitableTimer")
        else {
            panic!("missing SetWaitableTimer");
        };
        let set_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(set_va.as_u64()).unwrap_or(0),
        );
        // SAFETY: Alamat berasal dari resolver `kernel32.dll!SetWaitableTimer` ber-ABI `extern "win64"`.
        let set_timer: extern "win64" fn(u64, *const i64, i32, *mut u8, *mut u8, i32) -> i32 =
            unsafe { core::mem::transmute(set_ptr) };

        let timer = k32_create_waitable_timer_w(core::ptr::null_mut(), 1, core::ptr::null());
        assert_ne!(timer, 0);
        // Handle tidak valid dan lpDueTime null wajib gagal (return 0).
        let past_due: i64 = 1;
        assert_eq!(set_timer(0, &past_due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0), 0);
        assert_eq!(
            set_timer(timer, core::ptr::null(), 0, core::ptr::null_mut(), core::ptr::null_mut(), 0),
            0
        );

        // `due = 1` (tahun 1601, sudah lewat) wajib langsung memicu event `WAIT_OBJECT_0`.
        assert_eq!(
            set_timer(timer, &past_due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0),
            1
        );
        assert_eq!(win64_wait_for_single_object(timer, 0), WAIT_OBJECT_0);
        assert_eq!(win64_close_handle(timer), 1);

        // Auto-reset timer dengan delay relatif 20 ms (`-200_000` * 100 ns).
        let rel_timer = k32_create_waitable_timer_w(core::ptr::null_mut(), 0, core::ptr::null());
        assert_ne!(rel_timer, 0);
        let rel_due: i64 = -200_000;
        assert_eq!(
            set_timer(rel_timer, &rel_due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0),
            1
        );
        assert_eq!(win64_wait_for_single_object(rel_timer, 250), WAIT_OBJECT_0);
        assert_eq!(win64_close_handle(rel_timer), 1);
    }

    #[test]
    fn iocp_waitable_timer_close_invalidates_worker_and_evicts_entry() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        let timer = k32_create_waitable_timer_w(core::ptr::null_mut(), 0, core::ptr::null());
        assert_ne!(timer, 0);
        let rel_due: i64 = -400_000;
        assert_eq!(
            k32_set_waitable_timer(
                timer,
                &rel_due,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0
            ),
            1
        );
        {
            let timers = WAITABLE_TIMERS.lock();
            assert!(
                timers.iter().any(|t| t.handle == timer),
                "expected active WAITABLE_TIMERS entry after SetWaitableTimer"
            );
        }
        assert_eq!(win64_close_handle(timer), 1);
        {
            let timers = WAITABLE_TIMERS.lock();
            assert!(
                !timers.iter().any(|t| t.handle == timer),
                "expected WAITABLE_TIMERS entry evicted after CloseHandle"
            );
        }
        let _ = crate::platform::syscall::sys_nanosleep(60_000_000);
    }

    static TP_DEFERRED_RC_INSIDE_CB: AtomicU32 = AtomicU32::new(0);
    static TP_DEFERRED_PCI_NONNULL: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn test_tp_free_lib_when_returns_cb(inst: u64, ctx: *mut u8, _work: u64) {
        TP_DEFERRED_PCI_NONNULL.store(u32::from(inst != 0), Ordering::Release);
        let mod_h = u64::try_from(ctx.addr()).unwrap_or(0);
        k32_free_library_when_callback_returns(inst, mod_h);
        // Selama callback masih berjalan, ref_count BELUM boleh berkurang!
        let rc_now = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(windows_runtime::core::nt_types::ModuleHandle(mod_h))
                .map(|e| e.ref_count)
        })
        .flatten()
        .unwrap_or(0);
        TP_DEFERRED_RC_INSIDE_CB.store(rc_now, Ordering::Release);
    }

    #[test]
    fn iocp_free_library_when_callback_returns_defers_until_callback_finishes() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        let fake_handle = windows_runtime::core::nt_types::ModuleHandle(0x7100_0000);
        let mut cname = smallvec::SmallVec::<[u8; 64]>::new();
        cname.extend_from_slice(b"tp_defer_test.dll");
        let mut wpath = smallvec::SmallVec::<[u16; 128]>::new();
        wpath.extend_from_slice(&windows_runtime::core::unicode::utf8_to_utf16le("C:\\tp_defer_test.dll"));
        state
            .module_loader
            .modules_mut()
            .insert(windows_runtime::ModuleEntry {
                handle: fake_handle,
                canonical_name: cname,
                full_path_utf16: wpath,
                image_size: 0x10000,
                ref_count: 2,
                tls_slot_index: None,
                origin: windows_runtime::ModuleOrigin::MappedImage,
                state: windows_runtime::ModuleInitState::Attached,
            });
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        TP_DEFERRED_RC_INSIDE_CB.store(0, Ordering::Release);
        TP_DEFERRED_PCI_NONNULL.store(0, Ordering::Release);
        let ctx_ptr = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(fake_handle.0).unwrap_or(0),
        );
        let work = k32_create_threadpool_work(Some(test_tp_free_lib_when_returns_cb), ctx_ptr, 0);
        assert_ne!(work, 0);
        k32_submit_threadpool_work(work);

        // Tunggu hingga callback selesai dan FreeLibrary tertunda selesai dijalankan.
        let mut final_rc = 2u32;
        for _ in 0..200 {
            if TP_DEFERRED_RC_INSIDE_CB.load(Ordering::Acquire) != 0 {
                let cur = with_runtime(|s| {
                    s.module_loader
                        .modules()
                        .find_by_handle(fake_handle)
                        .map(|e| e.ref_count)
                })
                .flatten()
                .unwrap_or(0);
                final_rc = cur;
                if cur == 1 {
                    break;
                }
            }
            let _ = crate::platform::syscall::sys_nanosleep(2_000_000);
        }
        k32_close_threadpool_work(work);
        assert_eq!(
            TP_DEFERRED_PCI_NONNULL.load(Ordering::Acquire),
            1,
            "PTP_CALLBACK_INSTANCE must be non-null inside threadpool callback"
        );
        assert_eq!(
            TP_DEFERRED_RC_INSIDE_CB.load(Ordering::Acquire),
            2,
            "ref_count must remain unchanged while callback is still running"
        );
        assert_eq!(
            final_rc, 1,
            "ref_count must be decremented after threadpool callback returns"
        );
    }

    #[test]
    fn iocp_move_file_w_ex_replace_and_copy_file_w_work_on_real_files() {
        use crate::platform::syscall::{O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, sys_mkdirat, sys_openat, sys_read, sys_write};
        use crate::runtime::thread::ThreadContext;
        use super::win64_get_last_error;

        struct MoveTestGsGuard(ThreadContext);
        impl Drop for MoveTestGsGuard {
            fn drop(&mut self) {
                self.0.clear_host_context_ptr();
                self.0.reset_gs();
            }
        }
        let Ok(ctx) = ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
            panic!("failed to allocate ThreadContext");
        };
        let mut gs_guard = MoveTestGsGuard(ctx);
        let self_ptr = core::ptr::from_mut(&mut gs_guard.0);
        gs_guard.0.set_host_context_ptr(self_ptr);
        assert_eq!(gs_guard.0.install_gs(), Ok(()));

        let Some(move_w_va) =
            super::resolve_kernel32_ext_symbol("MoveFileW")
        else {
            panic!("MoveFileW must resolve");
        };
        let Some(move_ex_va) =
            super::resolve_kernel32_ext_symbol("MoveFileExW")
        else {
            panic!("MoveFileExW must resolve");
        };
        let Some(replace_va) =
            super::resolve_kernel32_ext_symbol("ReplaceFileW")
        else {
            panic!("ReplaceFileW must resolve");
        };
        let Some(copy_va) =
            super::resolve_kernel32_ext_symbol("CopyFileW")
        else {
            panic!("CopyFileW must resolve");
        };

        // SAFETY: Keempat alamat berasal dari resolver `kernel32.dll` ber-ABI `extern "win64"`.
        let (move_w, move_ex_w, replace_w, copy_w) = unsafe {
            (
                core::mem::transmute::<*const (), extern "win64" fn(*const u16, *const u16) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(move_w_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u16, *const u16, u32) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(move_ex_va.as_u64()).unwrap_or(0),
                )),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u16, *const u16, *const u16, u32, u64, u64) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(replace_va.as_u64()).unwrap_or(0),
                )),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u16, *const u16, i32) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(copy_va.as_u64()).unwrap_or(0),
                )),
            )
        };

        let pid = crate::platform::syscall::sys_getpid();
        let dir = alloc::format!("/tmp/win64_movefile_test_{pid}");
        let mut dir_nul = dir.as_bytes().to_vec();
        dir_nul.push(0);
        let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o755);

        let write_all = |path: &str, data: &[u8]| {
            let mut nul = path.as_bytes().to_vec();
            nul.push(0);
            let Ok(fd) = sys_openat(
                FileDescriptor::AT_FDCWD,
                &nul,
                O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC,
                0o644,
            ) else {
                panic!("failed to create test file {path}");
            };
            assert_eq!(sys_write(fd, data).ok(), Some(data.len()));
            let _ = sys_close(fd);
        };
        let read_all = |path: &str| -> Vec<u8> {
            let mut nul = path.as_bytes().to_vec();
            nul.push(0);
            let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &nul, O_RDONLY | O_CLOEXEC, 0) else {
                panic!("failed to open test file {path}");
            };
            let mut buf = alloc::vec![0u8; 64];
            let n = sys_read(fd, &mut buf).unwrap_or(0);
            let _ = sys_close(fd);
            buf.truncate(n);
            buf
        };
        let to_w = |path: &str| {
            let mut w = utf8_to_utf16le(path);
            w.push(0);
            w
        };

        let p_a = alloc::format!("{dir}/a.tmp");
        let p_b = alloc::format!("{dir}/b.cache");
        let p_c = alloc::format!("{dir}/c.tmp");
        let p_bak = alloc::format!("{dir}/b.bak");
        let p_copy = alloc::format!("{dir}/b.copy");
        write_all(&p_a, b"first");
        write_all(&p_c, b"second");

        // 1. MoveFileW a.tmp -> b.cache
        assert_eq!(move_w(to_w(&p_a).as_ptr(), to_w(&p_b).as_ptr()), 1, "MoveFileW must succeed");
        assert_eq!(read_all(&p_b), b"first");

        // 2. MoveFileExW without MOVEFILE_REPLACE_EXISTING must fail with ERROR_ALREADY_EXISTS (183)
        assert_eq!(move_ex_w(to_w(&p_c).as_ptr(), to_w(&p_b).as_ptr(), 0), 0);
        assert_eq!(win64_get_last_error(), 183);

        // 3. MoveFileExW with MOVEFILE_REPLACE_EXISTING (0x1) overwrites b.cache
        assert_eq!(move_ex_w(to_w(&p_c).as_ptr(), to_w(&p_b).as_ptr(), 0x1), 1);
        assert_eq!(read_all(&p_b), b"second");

        // 4. CopyFileW fail_if_exists=1 fails with ERROR_FILE_EXISTS (80); fail_if_exists=0 copies
        assert_eq!(copy_w(to_w(&p_b).as_ptr(), to_w(&p_b).as_ptr(), 1), 0);
        assert_eq!(win64_get_last_error(), 80);
        assert_eq!(copy_w(to_w(&p_b).as_ptr(), to_w(&p_copy).as_ptr(), 0), 1);
        assert_eq!(read_all(&p_copy), b"second");

        // 5. ReplaceFileW moves old target -> backup and replacement -> target
        write_all(&p_a, b"third");
        assert_eq!(
            replace_w(
                to_w(&p_b).as_ptr(),
                to_w(&p_a).as_ptr(),
                to_w(&p_bak).as_ptr(),
                0,
                0,
                0,
            ),
            1
        );
        assert_eq!(read_all(&p_b), b"third");
        assert_eq!(read_all(&p_bak), b"second");

        // Cleanup
        for p in [&p_a, &p_b, &p_c, &p_bak, &p_copy] {
            let mut nul = p.as_bytes().to_vec();
            nul.push(0);
            let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &nul, 0);
        }
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &dir_nul, 0x200);
        drop(gs_guard);
    }

    #[test]
    fn kernel32_replace_file_a_path_cch_and_rtl_restore_context_resolve_and_operate() {
        use crate::platform::syscall::{
            O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, sys_mkdirat, sys_openat, sys_read,
            sys_write,
        };
        use windows_runtime::core::unicode::utf16le_to_utf8;

        let Some(replace_a_va) = super::resolve_kernel32_symbol(SymbolLookup::Name("ReplaceFileA")) else {
            panic!("missing kernel32.dll!ReplaceFileA");
        };
        let Some(combine_va) = super::resolve_kernel32_symbol(SymbolLookup::Name("PathCchCombineEx")) else {
            panic!("missing kernel32.dll!PathCchCombineEx");
        };
        let Some(remove_va) = super::resolve_kernel32_symbol(SymbolLookup::Name("PathCchRemoveFileSpec")) else {
            panic!("missing kernel32.dll!PathCchRemoveFileSpec");
        };
        assert!(super::resolve_kernel32_symbol(SymbolLookup::Name("RtlRestoreContext")).is_some());
        assert!(crate::win32::ntdll::resolve_ntdll_symbol(SymbolLookup::Name("RtlRestoreContext")).is_some());

        // SAFETY: Seluruh alamat berasal dari resolver fungsi `extern "win64"`.
        let (replace_a, combine_ex, remove_spec) = unsafe {
            (
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u8, *const u8, *const u8, u32, u64, u64) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(replace_a_va.as_u64()).unwrap_or(0),
                )),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*mut u16, u64, *const u16, *const u16, u32) -> u32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(combine_va.as_u64()).unwrap_or(0),
                )),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*mut u16, u64) -> u32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(remove_va.as_u64()).unwrap_or(0),
                )),
            )
        };

        // PathCchCombineEx + PathCchRemoveFileSpec Win64 ABI check.
        let mut out = [0u16; 64];
        let base = utf8_to_utf16le("C:\\vkd3d\0");
        let more = utf8_to_utf16le("cache\\d3d12.bin\0");
        let out_cap = u64::try_from(out.len()).unwrap_or(0);
        assert_eq!(combine_ex(out.as_mut_ptr(), out_cap, base.as_ptr(), more.as_ptr(), 0), 0);
        assert_eq!(remove_spec(out.as_mut_ptr(), out_cap), 0);
        let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
        assert_eq!(utf16le_to_utf8(&out[..len]).as_slice(), b"C:\\vkd3d\\cache");

        // ReplaceFileA check with backup.
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let pid = crate::platform::syscall::sys_getpid();
        let dir = alloc::format!("/tmp/win64_replacea_test_{pid}");
        let mut dir_nul = dir.as_bytes().to_vec();
        dir_nul.push(0);
        let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o755);
        let p_dst = alloc::format!("{dir}/dst.bin\0");
        let p_src = alloc::format!("{dir}/src.bin\0");
        let p_bak = alloc::format!("{dir}/dst.bak\0");
        for (p, data) in [(&p_dst, b"old".as_slice()), (&p_src, b"new".as_slice())] {
            let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, p.as_bytes(), O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0o644) else {
                panic!("create failed for {p}");
            };
            assert_eq!(sys_write(fd, data).ok(), Some(data.len()));
            let _ = sys_close(fd);
        }
        assert_eq!(replace_a(p_dst.as_ptr(), p_src.as_ptr(), p_bak.as_ptr(), 0, 0, 0), 1);
        for (p, expected) in [(&p_dst, b"new".as_slice()), (&p_bak, b"old".as_slice())] {
            let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, p.as_bytes(), O_RDONLY | O_CLOEXEC, 0) else {
                panic!("open failed for {p}");
            };
            let mut buf = [0u8; 16];
            let n = sys_read(fd, &mut buf).unwrap_or(0);
            let _ = sys_close(fd);
            assert_eq!(&buf[..n], expected);
            let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, p.as_bytes(), 0);
        }
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, p_src.as_bytes(), 0);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &dir_nul, 0x200);
    }

