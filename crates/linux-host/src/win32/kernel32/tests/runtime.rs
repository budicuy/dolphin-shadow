// Copyright (c) budicuy by dolphin developer 2026
//! Unit test runtime `kernel32.dll` (VirtualQuery, OpenThread, RtlUnwindEx, DuplicateHandle, GetModuleHandleEx).

use super::*;

    #[test]


    fn win64_api_system_info_reports_host_cores_and_kuser_shared_data_updates() {
        let expected_cpus = crate::platform::hw_info::logical_cpu_count();
        let expected_mask = crate::platform::hw_info::active_processor_mask();
        let mut info = SystemInfoLayout::default();
        win64_get_system_info(core::ptr::from_mut(&mut info));
        assert_eq!(info.number_of_processors, expected_cpus);
        assert_eq!(info.active_processor_mask, expected_mask);

        // Pemetaan KUSER_SHARED_DATA di 0x7FFE_0000 dan refresh clock live.
        assert!(crate::runtime::image_loader::map_kuser_shared_data().is_ok());
        refresh_kuser_shared_data();
        let base = core::ptr::with_exposed_provenance::<u8>(0x7FFE_0000);
        // SAFETY: `map_kuser_shared_data` memetakan 4096 byte RW pada `0x7FFE_0000`.
        unsafe {
            assert_eq!(base.add(0x260).cast::<u32>().read_unaligned(), 19045);
            assert_eq!(base.add(0x26C).cast::<u32>().read_unaligned(), 10);
            assert_eq!(
                base.add(0x3C0).cast::<u32>().read_unaligned(),
                expected_cpus
            );
            let mult = u128::from(base.add(0x004).cast::<u32>().read_unaligned());
            let tick_quad = u128::from(base.add(0x320).cast::<u64>().read_volatile());
            assert!(tick_quad > 0, "expected live monotonic TickCountQuad > 0");
            let win_tick_ms = u64::try_from((tick_quad * mult) >> 24).unwrap_or(0);
            let live_tick_ms = win64_get_tick_count_64();
            assert!(
                live_tick_ms.abs_diff(win_tick_ms) < 500,
                "KUSER_SHARED_DATA tick skew: win_tick_ms={win_tick_ms}, live_tick_ms={live_tick_ms}"
            );
            let sys_hi = base.add(0x018).cast::<u32>().read_volatile();
            assert!(sys_hi > 0, "expected live SystemTime high part > 0");
        }
    }

    #[test]
    fn win64_api_virtual_query_layers_stack_module_and_proc_maps() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Ok(ev) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let main_id = state.thread_manager.allocate_id();
        let tid = ThreadId(sys_gettid());
        let Ok(cb) = ThreadControlBlock::new_for_main_thread(
            main_id,
            ev,
            tid,
            0x7100_0000,
            0x7100_8000,
        ) else {
            panic!("new_for_main_thread failed");
        };
        state.thread_manager.register(cb);

        let Some(mod_len) = core::num::NonZeroUsize::new(0x2000) else {
            panic!("const size");
        };
        let Ok(mod_base) = crate::platform::syscall::sys_mmap(
            None,
            mod_len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let mod_addr = u64::try_from(mod_base.as_ptr().addr()).unwrap_or(0);
        let mod_h = ModuleHandle(mod_addr);
        state
            .module_loader
            .register_test_module_range(mod_h, VirtualAddress::new(mod_addr), 0x2000);
        state.module_loader.insert_mapped_image_for_test(
            mod_h,
            mod_base,
            mod_len,
            portable_executable::RelativeVirtualAddress::new(0x1000),
            None,
            SmallVec::new(),
        );
        state
            .module_loader
            .set_module_page_protect(mod_h, mod_addr + 0x1000, mod_addr + 0x2000, PAGE_EXECUTE_READ);

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut mbi = MemoryBasicInformation {
            base_address: 0,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            padding0: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            memory_type: 0,
            padding1: 0,
        };
        let mbi_size = u64::try_from(core::mem::size_of::<MemoryBasicInformation>()).unwrap_or(48);

        // 1. Thread stack range dari ThreadManager.
        let stack_probe = core::ptr::without_provenance::<u8>(0x7100_1234);
        assert_eq!(win64_virtual_query(stack_probe, &mut mbi, mbi_size), mbi_size);
        assert_eq!(mbi.state, MEM_COMMIT);
        assert_eq!(mbi.protect, PAGE_READWRITE);
        assert_eq!(mbi.allocation_base, 0x7100_0000);

        // 2. Halaman modul PE dari ModuleLoader (`MEM_IMAGE`).
        let mod_probe = core::ptr::with_exposed_provenance::<u8>(
            usize::try_from(mod_addr + 0x1080).unwrap_or(0),
        );
        assert_eq!(win64_virtual_query(mod_probe, &mut mbi, mbi_size), mbi_size);
        assert_eq!(mbi.state, MEM_COMMIT);
        assert_eq!(mbi.protect, PAGE_EXECUTE_READ);
        assert_eq!(mbi.memory_type, 0x0100_0000);

        // 3. Fallback `/proc/self/maps` untuk stack lokal nyata.
        let local_var = 42u64;
        assert_eq!(
            win64_virtual_query(core::ptr::from_ref(&local_var).cast::<u8>(), &mut mbi, mbi_size),
            mbi_size
        );
        assert_eq!(mbi.state, MEM_COMMIT);
        assert!(mbi.region_size >= 4096);
        assert_ne!(mbi.protect, 0);

        // 4. Error path: buffer null atau ukuran terlalu kecil.
        assert_eq!(win64_virtual_query(stack_probe, core::ptr::null_mut(), mbi_size), 0);
        assert_eq!(win64_virtual_query(stack_probe, &mut mbi, 16), 0);
    }

    #[test]
    fn win64_api_open_thread_and_duplicate_current_thread_cache_tid() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Ok(ev) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let main_id = state.thread_manager.allocate_id();
        let tid = ThreadId(sys_gettid());
        let Ok(cb) = ThreadControlBlock::new_for_main_thread(
            main_id,
            ev,
            tid,
            0x7000_0000,
            0x7001_0000,
        ) else {
            panic!("new_for_main_thread failed");
        };
        state.thread_manager.register(cb);

        let mut tc = match ThreadContext::allocate(0x1_4000_0000, 0x7001_0000, 0x7000_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let tc_ptr = core::ptr::from_mut(&mut tc);
        tc.set_host_context_ptr(tc_ptr);
        tc.set_control_block_ptr(cb.cast::<u8>().as_ptr());
        assert_eq!(tc.install_gs(), Ok(()));

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let Some(open_thread_va) =
            super::stubs::resolve_kernel32_stub("OpenThread")
        else {
            panic!("missing OpenThread");
        };
        let open_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(open_thread_va.as_u64()).unwrap_or(0),
        );
        // SAFETY: Signature `OpenThread(DWORD, BOOL, DWORD) -> HANDLE`.
        let open_thread: extern "win64" fn(u32, i32, u32) -> u64 =
            unsafe { core::mem::transmute(open_ptr) };

        let h_opened = open_thread(0x001F_FFFF, 0, tid.0);
        assert_ne!(h_opened, 0);
        assert_eq!(open_thread(0x001F_FFFF, 0, 0x7FFF_FFFE), 0);

        let mut ctx = X64Context::default();
        assert_eq!(crate::runtime::thread::suspend::k32_get_thread_context(h_opened, &mut ctx), 1);

        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                CURRENT_THREAD_PSEUDO_HANDLE,
                Handle::CURRENT_PROCESS.0,
                &mut h_dup,
                0,
                0,
                2,
            ),
            1
        );
        assert_ne!(h_dup, 0);
        assert_ne!(h_dup, CURRENT_THREAD_PSEUDO_HANDLE);
        assert_eq!(crate::runtime::thread::suspend::k32_get_thread_context(h_dup, &mut ctx), 1);

        assert_eq!(win64_close_handle(h_opened), 1);
        assert_eq!(win64_close_handle(h_dup), 1);
        tc.clear_host_context_ptr();
        tc.reset_gs();
    }

    #[test]
    fn win64_api_rtl_unwind_ex_runs_consolidate_callback_and_jumps_to_returned_ip() {
        static CONSOLIDATE_CALLED: AtomicU64 = AtomicU64::new(0);
        static LANDING_TARGET_IP: AtomicU64 = AtomicU64::new(0);
        CONSOLIDATE_CALLED.store(0, Ordering::Release);

        extern "win64" fn test_consolidate_cb(rec: *const ExceptionRecord) -> u64 {
            // SAFETY: `rec` valid selama panggilan `RtlUnwindEx`.
            let code = unsafe { (*rec).exception_code };
            CONSOLIDATE_CALLED.store(u64::from(code), Ordering::Release);
            LANDING_TARGET_IP.load(Ordering::Acquire)
        }

        let mut rec = ExceptionRecord {
            exception_code: 0x8000_0029, // STATUS_UNWIND_CONSOLIDATE
            exception_flags: 0,
            exception_record: 0,
            exception_address: 0,
            number_parameters: 1,
            padding0: 0,
            exception_information: [0; EXCEPTION_MAXIMUM_PARAMETERS],
        };
        rec.exception_information[0] =
            u64::try_from((test_consolidate_cb as *const ()).addr()).unwrap_or(0);

        let mut ctx = X64Context::default();
        let mut landed_rax = 0u64;
        // SAFETY: Memanggil `win64_rtl_unwind_ex` dengan `STATUS_UNWIND_CONSOLIDATE`;
        // callback mengembalikan label `2:` di dalam blok `asm!` sehingga eksekusi kembali utuh.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "lea rax, [rip + 2f]",
                "mov [rsi], rax",
                "sub rsp, 0x30",
                "xor rcx, rcx",
                "xor rdx, rdx",
                "mov r9, 0x1337",
                "mov [rsp + 0x20], rdi",
                "mov qword ptr [rsp + 0x28], 0",
                "call {unwind_ex}",
                "2:",
                "add rsp, 0x30",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("rsi") LANDING_TARGET_IP.as_ptr(),
                in("rdi") core::ptr::from_mut(&mut ctx),
                inout("r8") core::ptr::from_ref(&rec) => _,
                unwind_ex = sym win64_rtl_unwind_ex,
                lateout("rax") landed_rax,
                out("rcx") _, out("rdx") _,
                out("r9") _, out("r10") _, out("r11") _,
            );
        }
        assert_eq!(CONSOLIDATE_CALLED.load(Ordering::Acquire), 0x8000_0029);
        assert_eq!(landed_rax, 0x1337);
    }

    #[test]
    fn win64_api_rtl_unwind_ex_preserves_precaptured_context_when_targetless() {
        static SAVED_RSP: AtomicU64 = AtomicU64::new(0);
        let mut ctx = X64Context::default();
        win64_rtl_capture_context(core::ptr::from_mut(&mut ctx));
        assert_eq!(ctx.context_flags, CONTEXT_FULL);
        // Tambahkan bit ekstra (mis. CONTEXT_ALL / CONTEXT_XSTATE) untuk menguji pemeriksaan bitmask.
        ctx.context_flags |= 0x0010_0040;

        let mut landed_rax = 0u64;
        let mut landed_rbx = 0u64;
        let mut landed_rsp = 0u64;
        let mut expected_rsp = 0u64;
        // SAFETY: Memanggil `win64_rtl_unwind_ex(0, label_2, null, 0x12345678, &ctx, null)` dengan
        // `ctx` yang telah di-capture dan dimodifikasi `rsp`/`rbx`-nya; setelah mendarat di `2:`,
        // `rsp` dikembalikan dari `SAVED_RSP` dan seluruh register callee-saved dipulihkan.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "sub rsp, 0x50",
                "mov [rip + {saved_rsp}], rsp",
                // Siapkan rsp target ter-align `16n + 8` di bawah rsp saat ini dan sentinel rbx.
                "mov rax, rsp",
                "sub rax, 0x18",
                "mov [rdi + 0x98], rax",
                "mov [rsi], rax",
                "mov rax, 0x1122334455667788",
                "mov [rdi + 0x90], rax",
                "xor rcx, rcx",
                "lea rdx, [rip + 2f]",
                "xor r8, r8",
                "mov r9, 0x12345678",
                "mov [rsp + 0x20], rdi",
                "mov qword ptr [rsp + 0x28], 0",
                "call {unwind_ex}",
                "2:",
                "mov r11, rsp",
                "mov r9, rbx",
                "mov rsp, [rip + {saved_rsp}]",
                "add rsp, 0x50",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("rdi") core::ptr::from_mut(&mut ctx),
                in("rsi") core::ptr::from_mut(&mut expected_rsp),
                saved_rsp = sym SAVED_RSP,
                unwind_ex = sym win64_rtl_unwind_ex,
                lateout("rax") landed_rax,
                lateout("r9") landed_rbx,
                lateout("r11") landed_rsp,
                lateout("rcx") _,
                lateout("rdx") _,
                lateout("r8") _,
                lateout("r10") _,
            );
        }
        assert_eq!(landed_rax, 0x1234_5678);
        assert_eq!(landed_rbx, 0x1122_3344_5566_7788);
        assert_eq!(landed_rsp, expected_rsp);
    }

    #[test]
    fn win64_duplicate_handle_preserves_inherit_flag_and_supports_remote_process_handle() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let cur_pid = crate::platform::syscall::sys_getpid();
        let h_self = super::k32_open_process(0, 0, cur_pid);
        assert_ne!(h_self, 0);
        let h_ev = win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_ne!(h_ev, 0);
        let mut h_dup = 0u64;
        assert_eq!(win64_duplicate_handle(h_self, h_ev, h_self, &mut h_dup, 0, 1, 0), 1);
        assert_ne!(h_dup, 0);
        assert_eq!(
            with_runtime(|s| s.handles.is_inheritable(Handle(h_dup))).flatten(),
            Some(true)
        );
        let _ = win64_close_handle(h_dup);
        let _ = win64_close_handle(h_ev);

        let h_remote = with_runtime(|s| {
            s.handles
                .insert(HandleEntry::RemoteProcess(windows_runtime::core::nt_types::ProcessId(999_998)))
                .map(|h| h.0)
        })
        .flatten()
        .unwrap_or(0);
        assert_ne!(h_remote, 0);
        let h_ev2 = win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_eq!(win64_duplicate_handle(h_self, h_ev2, h_remote, &mut h_dup, 0, 0, 0), 0);
        let _ = win64_close_handle(h_ev2);
        let _ = win64_close_handle(h_remote);
        if h_self != Handle::CURRENT_PROCESS.0 {
            let _ = win64_close_handle(h_self);
        }
    }

    #[test]
    fn win64_get_module_handle_ex_increments_refcount_and_respects_unchanged_and_pin_flags() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        let fake_handle = ModuleHandle(0x7000_0000);
        let mut cname = smallvec::SmallVec::<[u8; 64]>::new();
        cname.extend_from_slice(b"hypass_test.dll");
        let mut wpath = smallvec::SmallVec::<[u16; 128]>::new();
        wpath.extend_from_slice(&windows_runtime::core::unicode::utf8_to_utf16le("C:\\hypass_test.dll"));
        state
            .module_loader
            .modules_mut()
            .insert(windows_runtime::ModuleEntry {
                handle: fake_handle,
                canonical_name: cname,
                full_path_utf16: wpath,
                image_size: 0x10000,
                ref_count: 1,
                tls_slot_index: None,
                origin: windows_runtime::ModuleOrigin::MappedImage,
                state: windows_runtime::ModuleInitState::Attached,
            });
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut out = 0u64;
        let addr_ptr = core::ptr::with_exposed_provenance::<u16>(0x7000_0100);
        // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS (0x4) tanpa UNCHANGED_REFCOUNT wajib menambah ref_count -> 2.
        assert_eq!(win64_get_module_handle_ex_w(0x4, addr_ptr, &mut out), 1);
        assert_eq!(out, fake_handle.0);
        let rc_after_ex = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| e.ref_count)
        })
        .flatten();
        assert_eq!(
            rc_after_ex,
            Some(2),
            "GetModuleHandleExW without UNCHANGED_REFCOUNT must increment module ref_count"
        );

        // Dengan UNCHANGED_REFCOUNT (0x2 | 0x4 = 0x6), ref_count tetap 2.
        assert_eq!(win64_get_module_handle_ex_w(0x6, addr_ptr, &mut out), 1);
        let rc_unchanged = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| e.ref_count)
        })
        .flatten();
        assert_eq!(rc_unchanged, Some(2));

        // Satu FreeLibrary menurunkan ref_count ke 1 (modul tetap Attached, belum Detached!).
        assert_eq!(win64_free_library(fake_handle.0), 1);
        let st_after_one_free = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| (e.ref_count, e.state))
        })
        .flatten();
        assert_eq!(
            st_after_one_free,
            Some((1, windows_runtime::ModuleInitState::Attached))
        );

        // GET_MODULE_HANDLE_EX_FLAG_PIN (0x1 | 0x4 = 0x5) membuat modul tidak pernah detach meski FreeLibrary dipanggil berulang.
        assert_eq!(win64_get_module_handle_ex_w(0x5, addr_ptr, &mut out), 1);
        assert_eq!(win64_free_library(fake_handle.0), 1);
        assert_eq!(win64_free_library(fake_handle.0), 1);
        let st_pinned = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| e.state)
        })
        .flatten();
        assert_eq!(st_pinned, Some(windows_runtime::ModuleInitState::Attached));

        // Error path: PIN | UNCHANGED_REFCOUNT sekaligus (0x3) dan out_module null wajib gagal.
        assert_eq!(win64_get_module_handle_ex_w(0x3 | 0x4, addr_ptr, &mut out), 0);
        assert_eq!(win64_get_module_handle_ex_w(0x4, addr_ptr, core::ptr::null_mut()), 0);
    }

    #[test]
    fn win64_duplicate_handle_terminated_remote_sets_access_denied_and_process_terminating_ntstatus() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext allocate failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let Some(rtl_status_va) = crate::win32::ntdll::resolve_ntdll_symbol(
            portable_executable::SymbolLookup::Name("RtlGetLastNtStatus"),
        ) else {
            panic!("ntdll.dll!RtlGetLastNtStatus must resolve");
        };
        let rtl_status_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(rtl_status_va.as_u64()).unwrap_or(0),
        );
        // SAFETY: `rtl_status_va` berasal dari resolver `ntdll.dll!RtlGetLastNtStatus` ber-ABI `extern "win64"`.
        let rtl_get_last_nt_status: extern "win64" fn() -> u32 =
            unsafe { core::mem::transmute(rtl_status_ptr) };

        let h_dead_remote = with_runtime(|s| {
            s.handles
                .insert(HandleEntry::RemoteProcess(windows_runtime::core::nt_types::ProcessId(
                    u32::try_from(i32::MAX).unwrap_or(0x7FFF_FFFF),
                )))
                .map(|h| h.0)
        })
        .flatten()
        .unwrap_or(0);
        assert_ne!(h_dead_remote, 0);
        let h_ev = win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_ne!(h_ev, 0);
        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ev,
                h_dead_remote,
                &mut h_dup,
                0,
                0,
                0x2, // DUPLICATE_SAME_ACCESS
            ),
            0
        );
        assert_eq!(
            win64_get_last_error(),
            5,
            "DuplicateHandle to terminated target process must set ERROR_ACCESS_DENIED (5)"
        );
        assert_eq!(
            rtl_get_last_nt_status(),
            0xC000_010A,
            "RtlGetLastNtStatus must report STATUS_PROCESS_IS_TERMINATING (0xC000010A)"
        );
        let _ = win64_close_handle(h_ev);
        let _ = win64_close_handle(h_dead_remote);
    }

    #[test]
    fn win64_duplicate_handle_supports_self_file_mapping_and_semaphore_inherit() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        #[repr(C)]
        struct SecAttr {
            len: u32,
            pad: u32,
            sd: u64,
            inherit: i32,
            pad2: i32,
        }
        let sa = SecAttr { len: 24, pad: 0, sd: 0, inherit: 1, pad2: 0 };
        let h_sem = win64_create_semaphore_w(
            core::ptr::from_ref(&sa).cast::<u8>().cast_mut(),
            0,
            1,
            core::ptr::null(),
        );
        assert_ne!(h_sem, 0);
        assert_eq!(with_runtime(|s| s.handles.is_inheritable(Handle(h_sem))).flatten(), Some(true));
        let _ = win64_close_handle(h_sem);

        let h_shm = super::k32_create_file_mapping_w(
            Handle::INVALID_HANDLE_VALUE.0,
            0,
            0x04,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_shm, 0);
        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_shm,
                Handle::CURRENT_PROCESS.0,
                &mut h_dup,
                0,
                1,
                0,
            ),
            1
        );
        assert_ne!(h_dup, 0);
        assert_eq!(with_runtime(|s| s.handles.is_inheritable(Handle(h_dup))).flatten(), Some(true));
        let _ = win64_close_handle(h_dup);
        let _ = win64_close_handle(h_shm);
    }

    #[test]
    fn duplicate_handle_enforces_file_mapping_readonly_for_write_access() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match ThreadContext::allocate(0, 0x1000, 0) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        const PAGE_READONLY: u32 = 0x02;
        const PAGE_READWRITE: u32 = 0x04;
        const SECTION_QUERY: u32 = 0x0001;
        const FILE_MAP_WRITE: u32 = 0x0002;
        const FILE_MAP_READ: u32 = 0x0004;
        const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
        const ERROR_ACCESS_DENIED: u32 = 5;

        let h_rw = super::k32_create_file_mapping_w(
            u64::MAX,
            0,
            PAGE_READWRITE,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_rw, 0);

        // Downgrade RW mapping to read-only via DuplicateHandle(FILE_MAP_READ | SECTION_QUERY).
        let mut h_ro = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_rw,
                Handle::CURRENT_PROCESS.0,
                &mut h_ro,
                FILE_MAP_READ | SECTION_QUERY,
                0,
                0,
            ),
            1
        );
        assert_ne!(h_ro, 0);

        // Chromium's IsSectionSafeToMapAsWritable check: DuplicateHandle(FILE_MAP_WRITE) on RO MUST fail.
        let mut h_bad = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ro,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );
        assert_eq!(win64_get_last_error(), ERROR_ACCESS_DENIED);

        // DUPLICATE_SAME_ACCESS on RO succeeds and stays RO.
        let mut h_ro2 = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ro,
                Handle::CURRENT_PROCESS.0,
                &mut h_ro2,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ),
            1
        );
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ro2,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );

        // Export/import round-trip preserves readonly flag.
        let Some((kind, dup_fd, meta)) = crate::ipc::handle_passing::export_handle_fd(h_ro) else {
            panic!("export_handle_fd failed for RO FileMapping");
        };
        let Some(h_imp) = crate::ipc::handle_passing::import_handle_fd(kind, dup_fd, meta, false)
        else {
            panic!("import_handle_fd failed for RO FileMapping");
        };
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_imp,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );

        // RW handle still allows DuplicateHandle(FILE_MAP_WRITE).
        let mut h_rw2 = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_rw,
                Handle::CURRENT_PROCESS.0,
                &mut h_rw2,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            1
        );

        // CreateFileMappingW(PAGE_READONLY) also rejects DuplicateHandle(FILE_MAP_WRITE).
        let h_created_ro = super::k32_create_file_mapping_w(
            u64::MAX,
            0,
            PAGE_READONLY,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_created_ro, 0);
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_created_ro,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );

        for h in [h_created_ro, h_rw2, h_imp, h_ro2, h_ro, h_rw] {
            let _ = win64_close_handle(h);
        }
    }

    #[test]
    fn virtual_alloc_mem_reset_and_reset_undo_succeed_without_unmapping() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_RESET: u32 = 0x0008_0000;
        const MEM_RESET_UNDO: u32 = 0x0100_0000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_READWRITE: u32 = 0x04;

        let base = win64_virtual_alloc(
            core::ptr::null_mut(),
            4096,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
        assert!(!base.is_null());
        let reset = win64_virtual_alloc(base, 4096, MEM_RESET, PAGE_READWRITE);
        assert_eq!(reset, base);
        let undo = win64_virtual_alloc(base, 4096, MEM_RESET_UNDO, PAGE_READWRITE);
        assert_eq!(undo, base);
        let bad = win64_virtual_alloc(core::ptr::null_mut(), 4096, MEM_RESET, PAGE_READWRITE);
        assert!(bad.is_null());
        assert_eq!(win64_virtual_free(base, 0, MEM_RELEASE), 1);
    }

    #[test]
    fn duplicate_child_process_handle_retains_and_closes_safely() {
        extern crate alloc;
        struct StubChildSpawner;
        impl crate::runtime::process_manager::ProcessSpawner for StubChildSpawner {
            fn spawn_child(
                &self,
                _request: &crate::runtime::process_manager::ProcessSpawnRequest<'_>,
                shared: alloc::sync::Arc<crate::runtime::process_manager::ChildExitShared>,
            ) -> Result<crate::runtime::process_manager::SpawnedProcessInfo, crate::HostError> {
                shared.exit_code.store(7, Ordering::Release);
                let _ = LinuxNtSyncDevice::set_event_raw_fd(shared.done_event_fd);
                Ok(crate::runtime::process_manager::SpawnedProcessInfo { child_pid: 42424 })
            }
        }

        static SPAWNER: StubChildSpawner = StubChildSpawner;
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        state.process_manager.set_spawner(Some(&SPAWNER));
        let req = crate::runtime::process_manager::ProcessSpawnRequest {
            executable_host_path: b"/bin/true",
            command_line_utf8: "true",
            current_dir_host_path: None,
            ntsync_device_fd: None,
            inherited_handles: &[],
        };
        let Ok((proc_id, pid)) = state.process_manager.spawn_child_with_refs(&mut state.ntsync, &req, 1)
        else {
            panic!("spawn_child_with_refs failed");
        };
        assert_eq!(pid, 42424);
        let Some(h_proc) = state.handles.insert(HandleEntry::ChildProcess(proc_id)) else {
            panic!("handle insert failed");
        };
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_proc.0,
                Handle::CURRENT_PROCESS.0,
                &mut h_dup,
                0,
                0,
                2, // DUPLICATE_SAME_ACCESS
            ),
            1,
            "DuplicateHandle must succeed for ChildProcess handles (needed by MojoSendInvitation)"
        );
        assert_ne!(h_dup, 0);
        assert_ne!(h_dup, h_proc.0);

        // Tutup handle asli; handle duplikat wajib tetap menunjuk ke PID yang sama.
        assert_eq!(win64_close_handle(h_proc.0), 1);
        let dup_pid = with_runtime(|st| match st.handles.get(Handle(h_dup)) {
            Some(HandleEntry::ChildProcess(id)) => st.process_manager.pid_for(id),
            _ => None,
        })
        .flatten();
        assert_eq!(dup_pid, Some(42424));
        assert_eq!(win64_close_handle(h_dup), 1);
    }

    #[test]
    fn virtual_free_decommit_zeroes_pages_before_recommit() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let base = win64_virtual_alloc(core::ptr::null_mut(), 0x2000, MEM_RESERVE, PAGE_NOACCESS);
        assert!(!base.is_null());
        let committed = win64_virtual_alloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(committed, base);
        // SAFETY: `committed` baru di-commit RW sepanjang 4 KiB.
        unsafe {
            core::ptr::write_bytes(committed, 0x5A, 0x1000);
        }
        assert_eq!(win64_virtual_free(base, 0x1000, MEM_DECOMMIT), 1);
        let recommitted = win64_virtual_alloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(recommitted, base);
        // SAFETY: `recommitted` baru di-commit ulang RW sepanjang 4 KiB.
        let bytes = unsafe { core::slice::from_raw_parts(recommitted, 0x1000) };
        assert!(
            bytes.iter().all(|&b| b == 0),
            "MEM_DECOMMIT + re-MEM_COMMIT must zero-fill physical pages (PartitionAlloc invariant)"
        );
        assert_eq!(win64_virtual_free(base, 0, MEM_RELEASE), 1);
    }

    #[test]
    fn win64_virtual_query_free_region_advances_and_stops_at_user_max() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut mbi = MemoryBasicInformation {
            base_address: 0,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            padding0: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            memory_type: 0,
            padding1: 0,
        };
        let len = u64::try_from(core::mem::size_of::<MemoryBasicInformation>()).unwrap_or(48);
        // Alamat 0x1_0000 biasanya MEM_FREE; VirtualQuery wajib mengembalikan region_size > 0.
        let rc = win64_virtual_query(core::ptr::with_exposed_provenance(0x1_0000), &mut mbi, len);
        assert_eq!(rc, len);
        assert!(
            mbi.region_size >= 0x1000,
            "VirtualQuery must never return region_size == 0 (causes infinite address-space walk)"
        );

        // Di atas batas maksimum ruang pengguna Win64 (0x7FFF_FFFF_0000), VirtualQuery wajib mengembalikan 0.
        let top_rc = win64_virtual_query(
            core::ptr::with_exposed_provenance(0x0000_7FFF_FFFF_0000),
            &mut mbi,
            len,
        );
        assert_eq!(top_rc, 0);
    }

