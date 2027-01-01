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
    fn win64_api_rtl_unwind_ex_preserves_target_handler_rdx() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        static TARGET_HANDLER_CALLED: AtomicU64 = AtomicU64::new(0);
        static TARGET_RDX_SENTINEL: u64 = 0xDEAD_BEEF_CAFE_BABE;
        TARGET_HANDLER_CALLED.store(0, Ordering::Release);

        extern "win64" fn target_uhandler(
            rec: *mut ExceptionRecord,
            _est: u64,
            _ctx: *mut X64Context,
            disp: *mut DispatcherContext,
        ) -> u32 {
            // SAFETY: `rec` dan `disp` valid selama `RtlUnwindEx`.
            unsafe {
                if ((*rec).exception_flags & 0x20) != 0 {
                    TARGET_HANDLER_CALLED.store(1, Ordering::Release);
                    let target_ctx = (*disp).context_record as *mut X64Context;
                    (*target_ctx).rdx = TARGET_RDX_SENTINEL;
                }
            }
            1 // ExceptionContinueSearch
        }

        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ
                | crate::platform::syscall::PROT_WRITE
                | crate::platform::syscall::PROT_EXEC,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        let handler_fn_addr = (target_uhandler as *const ()).addr() as u64;
        // SAFETY: `base` adalah mapping anonim RWX 4096 byte.
        unsafe {
            // `.pdata` di +0x200: 1 entry untuk [0x100, 0x180) dengan unwind info di +0x300
            let rf = RuntimeFunction {
                begin_address: portable_executable::RelativeVirtualAddress::new(0x100),
                end_address: portable_executable::RelativeVirtualAddress::new(0x180),
                unwind_data: portable_executable::RelativeVirtualAddress::new(0x300),
            };
            core::ptr::write_unaligned(base.byte_add(0x200).as_ptr().cast::<RuntimeFunction>(), rf);
            // `.xdata` di +0x300: UNW_FLAG_UHANDLER, prolog=0, codes=0, frame_reg=0, handler_rva=0x450
            let p = base.byte_add(0x300).as_ptr();
            p.write(0x01 | (windows_runtime::core::unwind::UNW_FLAG_UHANDLER << 3));
            p.add(1).write(0);
            p.add(2).write(0);
            p.add(3).write(0);
            core::ptr::copy_nonoverlapping(0x450u32.to_le_bytes().as_ptr(), p.add(4), 4);
            // Trampoline `movabs rax, handler_fn_addr; jmp rax` di +0x450
            let t = base.byte_add(0x450).as_ptr();
            t.write(0x48);
            t.add(1).write(0xB8);
            core::ptr::copy_nonoverlapping(handler_fn_addr.to_le_bytes().as_ptr(), t.add(2), 8);
            t.add(10).write(0xFF);
            t.add(11).write(0xE0);
        }

        let mut state = make_test_state();
        let mut spans = SmallVec::new();
        spans.push((0x200u32, 0x500u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            Some((portable_executable::RelativeVirtualAddress::new(0x200), 1)),
            spans,
        );
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut cur_rsp = 0u64;
        // SAFETY: hanya membaca `rsp` saat ini.
        unsafe { core::arch::asm!("mov {}, rsp", out(reg) cur_rsp) };
        let mut thread_ctx = match ThreadContext::allocate(
            base_u64,
            cur_rsp.saturating_add(0x4000),
            cur_rsp.saturating_sub(0x4000),
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        static TARGET_SAVED_RSP: AtomicU64 = AtomicU64::new(0);
        let mut landed_rdx = 0u64;
        let mut landed_rax = 0u64;
        // Letakkan `outer_ctx` pada stack yang jelas di atas `rsp` pemanggil `win64_rtl_unwind_ex`.
        let outer_ctx = X64Context {
            context_flags: CONTEXT_FULL,
            rsp: cur_rsp.saturating_add(0x200),
            rip: base_u64 + 0x120,
            ..X64Context::default()
        };
        assert!(thread_ctx.push_exception_dispatch_context(outer_ctx));
        let mut orig_ctx = X64Context::default();
        // SAFETY: `win64_rtl_unwind_ex` menjembatani `outer_ctx` ke frame fake PE di `[base+0x100, base+0x180)`
        // lalu mendarat kembali ke label `2:` dengan `rdx` yang ditulis handler.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov [rip + {saved_rsp}], rsp",
                "and rsp, -16",
                "sub rsp, 0x30",
                "mov rcx, r12",
                "lea rdx, [rip + 2f]",
                "xor r8, r8",
                "mov r9, 0x42",
                "mov [rsp + 0x20], r13",
                "mov qword ptr [rsp + 0x28], 0",
                "call {unwind_ex}",
                "2:",
                "mov r11, rdx",
                "mov rsp, [rip + {saved_rsp}]",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("r12") outer_ctx.rsp,
                in("r13") core::ptr::from_mut(&mut orig_ctx),
                saved_rsp = sym TARGET_SAVED_RSP,
                unwind_ex = sym win64_rtl_unwind_ex,
                lateout("rax") landed_rax,
                lateout("r11") landed_rdx,
                out("rcx") _, out("rdx") _, out("r8") _, out("r9") _,
                out("r10") _, out("rsi") _, out("rdi") _,
            );
        }
        assert_eq!(TARGET_HANDLER_CALLED.load(Ordering::Acquire), 1);
        assert_eq!(landed_rax, 0x42);
        assert_eq!(landed_rdx, TARGET_RDX_SENTINEL);
    }

    #[test]
    fn win64_api_raise_exception_bridges_nested_dispatch_context_across_host_frame() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        static OUTER_EHANDLER_CALLED: AtomicU64 = AtomicU64::new(0);
        static NESTED_RESUMED_FLAG: AtomicU64 = AtomicU64::new(0);
        OUTER_EHANDLER_CALLED.store(0, Ordering::Release);
        NESTED_RESUMED_FLAG.store(0, Ordering::Release);

        extern "win64" fn outer_ehandler(
            rec: *mut ExceptionRecord,
            _est: u64,
            _ctx: *mut X64Context,
            _disp: *mut DispatcherContext,
        ) -> u32 {
            // SAFETY: `rec` valid selama `RaiseException`.
            let code = unsafe { (*rec).exception_code };
            if code == 0x2147_4343 {
                OUTER_EHANDLER_CALLED.store(1, Ordering::Release);
                return 0; // ExceptionContinueExecution
            }
            1
        }

        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ
                | crate::platform::syscall::PROT_WRITE
                | crate::platform::syscall::PROT_EXEC,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        let handler_fn_addr = (outer_ehandler as *const ()).addr() as u64;
        // SAFETY: `base` adalah mapping anonim RWX 4096 byte.
        unsafe {
            let rf = RuntimeFunction {
                begin_address: portable_executable::RelativeVirtualAddress::new(0x100),
                end_address: portable_executable::RelativeVirtualAddress::new(0x180),
                unwind_data: portable_executable::RelativeVirtualAddress::new(0x300),
            };
            core::ptr::write_unaligned(base.byte_add(0x200).as_ptr().cast::<RuntimeFunction>(), rf);
            let p = base.byte_add(0x300).as_ptr();
            p.write(0x01 | (windows_runtime::core::unwind::UNW_FLAG_EHANDLER << 3));
            p.add(1).write(0);
            p.add(2).write(0);
            p.add(3).write(0);
            core::ptr::copy_nonoverlapping(0x450u32.to_le_bytes().as_ptr(), p.add(4), 4);
            let t = base.byte_add(0x450).as_ptr();
            t.write(0x48);
            t.add(1).write(0xB8);
            core::ptr::copy_nonoverlapping(handler_fn_addr.to_le_bytes().as_ptr(), t.add(2), 8);
            t.add(10).write(0xFF);
            t.add(11).write(0xE0);
        }

        let mut state = make_test_state();
        let mut spans = SmallVec::new();
        spans.push((0x200u32, 0x500u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            Some((portable_executable::RelativeVirtualAddress::new(0x200), 1)),
            spans,
        );
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut cur_rsp = 0u64;
        // SAFETY: hanya membaca `rsp` saat ini.
        unsafe { core::arch::asm!("mov {}, rsp", out(reg) cur_rsp) };
        let mut thread_ctx = match ThreadContext::allocate(
            base_u64,
            cur_rsp.saturating_add(0x4000),
            cur_rsp.saturating_sub(0x4000),
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        static NESTED_SAVED_RSP: AtomicU64 = AtomicU64::new(0);
        let outer_ctx = X64Context {
            context_flags: CONTEXT_FULL,
            rsp: cur_rsp.saturating_add(0x100),
            rip: base_u64 + 0x120,
            ..X64Context::default()
        };
        assert!(thread_ctx.push_exception_dispatch_context(outer_ctx));
        let mut inner_ctx = X64Context::default();
        win64_rtl_capture_context(core::ptr::from_mut(&mut inner_ctx));
        // SAFETY: bila `raise_exception_impl` menjembatani `outer_ctx`, `outer_ehandler`
        // mengembalikan `0` dan `resume_full_x64_context` mendarat di label `2:`.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov [rip + {saved_rsp}], rsp",
                "and rsp, -16",
                "sub rsp, 0x30",
                "lea rax, [rip + 2f]",
                "mov [r12 + 0xF8], rax",
                "mov [r12 + 0x98], rsp",
                "mov ecx, 0x21474343",
                "xor edx, edx",
                "xor r8d, r8d",
                "xor r9d, r9d",
                "mov [rsp + 0x20], r12",
                "call {raise_impl}",
                "2:",
                "mov qword ptr [rip + {flag}], 1",
                "mov rsp, [rip + {saved_rsp}]",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("r12") core::ptr::from_mut(&mut inner_ctx),
                saved_rsp = sym NESTED_SAVED_RSP,
                flag = sym NESTED_RESUMED_FLAG,
                raise_impl = sym raise_exception_impl,
                out("rax") _, out("rcx") _, out("rdx") _, out("r8") _, out("r9") _,
                out("r10") _, out("r11") _, out("rsi") _, out("rdi") _,
            );
        }
        assert_eq!(OUTER_EHANDLER_CALLED.load(Ordering::Acquire), 1);
        assert_eq!(NESTED_RESUMED_FLAG.load(Ordering::Acquire), 1);
        assert_eq!(thread_ctx.exception_dispatch_depth(), 1);
    }

    #[test]
    fn win64_api_rtl_unwind_ex_bridges_nested_raise_exception_from_unwind_handler() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        static UNWIND_CALLED: AtomicU64 = AtomicU64::new(0);
        static NESTED_CAUGHT: AtomicU64 = AtomicU64::new(0);
        static UNWIND_SAVED_RSP: AtomicU64 = AtomicU64::new(0);
        static UNWIND_LANDING_IP: AtomicU64 = AtomicU64::new(0);
        UNWIND_CALLED.store(0, Ordering::Release);
        NESTED_CAUGHT.store(0, Ordering::Release);

        extern "win64" fn gcc_like_handler(
            rec: *mut ExceptionRecord,
            _est: u64,
            _ctx: *mut X64Context,
            _disp: *mut DispatcherContext,
        ) -> u32 {
            // SAFETY: `rec` valid selama dispatch SEH/Unwind.
            let (code, flags) = unsafe { ((*rec).exception_code, (*rec).exception_flags) };
            if (flags & 0x02) != 0 && code == 0x2047_4343 {
                UNWIND_CALLED.store(1, Ordering::Release);
                let mut inner_ctx = X64Context::default();
                win64_rtl_capture_context(core::ptr::from_mut(&mut inner_ctx));
                let target_ip = UNWIND_LANDING_IP.load(Ordering::Acquire);
                // SAFETY: memanggil `raise_exception_impl(0x21474343)` secara nested dari dalam
                // unwind handler (meniru `_GCC_specific_handler` saat `RtlUnwindEx` dari `_Unwind_Resume`).
                unsafe {
                    core::arch::asm!(
                        "push rbp",
                        "push rbx",
                        "push r12",
                        "push r13",
                        "push r14",
                        "push r15",
                        "and rsp, -16",
                        "sub rsp, 0x30",
                        "mov [r12 + 0xF8], {target_ip}",
                        "mov [r12 + 0x98], rsp",
                        "mov ecx, 0x21474343",
                        "xor edx, edx",
                        "xor r8d, r8d",
                        "xor r9d, r9d",
                        "mov [rsp + 0x20], r12",
                        "call {raise_impl}",
                        "pop r15",
                        "pop r14",
                        "pop r13",
                        "pop r12",
                        "pop rbx",
                        "pop rbp",
                        in("r12") core::ptr::from_mut(&mut inner_ctx),
                        target_ip = in(reg) target_ip,
                        raise_impl = sym raise_exception_impl,
                        out("rax") _, out("rcx") _, out("rdx") _, out("r8") _, out("r9") _,
                        out("r10") _, out("r11") _, out("rsi") _, out("rdi") _,
                    );
                }
                return 1;
            }
            if (flags & 0x02) == 0 && code == 0x2147_4343 {
                NESTED_CAUGHT.store(1, Ordering::Release);
                return 0; // ExceptionContinueExecution
            }
            1
        }

        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ
                | crate::platform::syscall::PROT_WRITE
                | crate::platform::syscall::PROT_EXEC,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        let handler_fn_addr = (gcc_like_handler as *const ()).addr() as u64;
        // SAFETY: `base` adalah mapping anonim RWX 4096 byte.
        unsafe {
            let rf = RuntimeFunction {
                begin_address: portable_executable::RelativeVirtualAddress::new(0x100),
                end_address: portable_executable::RelativeVirtualAddress::new(0x180),
                unwind_data: portable_executable::RelativeVirtualAddress::new(0x300),
            };
            core::ptr::write_unaligned(base.byte_add(0x200).as_ptr().cast::<RuntimeFunction>(), rf);
            let p = base.byte_add(0x300).as_ptr();
            let both_flags = windows_runtime::core::unwind::UNW_FLAG_EHANDLER
                | windows_runtime::core::unwind::UNW_FLAG_UHANDLER;
            p.write(0x01 | (both_flags << 3));
            p.add(1).write(0);
            p.add(2).write(0);
            p.add(3).write(0);
            core::ptr::copy_nonoverlapping(0x450u32.to_le_bytes().as_ptr(), p.add(4), 4);
            let t = base.byte_add(0x450).as_ptr();
            t.write(0x48);
            t.add(1).write(0xB8);
            core::ptr::copy_nonoverlapping(handler_fn_addr.to_le_bytes().as_ptr(), t.add(2), 8);
            t.add(10).write(0xFF);
            t.add(11).write(0xE0);
        }

        let mut state = make_test_state();
        let mut spans = SmallVec::new();
        spans.push((0x200u32, 0x500u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            Some((portable_executable::RelativeVirtualAddress::new(0x200), 1)),
            spans,
        );
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut cur_rsp = 0u64;
        // SAFETY: hanya membaca `rsp` saat ini.
        unsafe { core::arch::asm!("mov {}, rsp", out(reg) cur_rsp) };
        let mut thread_ctx = match ThreadContext::allocate(
            base_u64,
            cur_rsp.saturating_add(0x4000),
            cur_rsp.saturating_sub(0x4000),
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        assert_eq!(thread_ctx.exception_dispatch_depth(), 0);

        let rec = ExceptionRecord {
            exception_code: 0x2047_4343,
            exception_flags: 0,
            exception_record: 0,
            exception_address: base_u64 + 0x120,
            number_parameters: 0,
            padding0: 0,
            exception_information: [0; EXCEPTION_MAXIMUM_PARAMETERS],
        };
        let mut orig_ctx = X64Context::default();
        let mut fake_captured = X64Context {
            context_flags: CONTEXT_FULL,
            rsp: cur_rsp.saturating_add(0x200),
            rip: base_u64 + 0x120,
            ..X64Context::default()
        };
        // SAFETY: `rtl_unwind_ex_impl` mulai langsung di frame fake PE tanpa `exception_dispatch_stack`
        // (persis seperti `_Unwind_Resume` -> `RtlUnwindEx`), memanggil handler unwind yang melempar
        // nested `0x2147_4343`, lalu harus mendarat di label `2:`.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov [rip + {saved_rsp}], rsp",
                "and rsp, -16",
                "sub rsp, 0x40",
                "lea rax, [rip + 2f]",
                "mov [rip + {landing_ip}], rax",
                "mov rcx, r12",
                "mov rdx, rax",
                "mov r8, r13",
                "xor r9d, r9d",
                "mov [rsp + 0x20], r14",
                "mov qword ptr [rsp + 0x28], 0",
                "mov [rsp + 0x30], r15",
                "call {unwind_impl}",
                "2:",
                "mov rsp, [rip + {saved_rsp}]",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("r12") fake_captured.rsp,
                in("r13") core::ptr::from_ref(&rec),
                in("r14") core::ptr::from_mut(&mut orig_ctx),
                in("r15") core::ptr::from_mut(&mut fake_captured),
                saved_rsp = sym UNWIND_SAVED_RSP,
                landing_ip = sym UNWIND_LANDING_IP,
                unwind_impl = sym rtl_unwind_ex_impl,
                out("rax") _, out("rcx") _, out("rdx") _, out("r8") _, out("r9") _,
                out("r10") _, out("r11") _, out("rsi") _, out("rdi") _,
            );
        }
        assert_eq!(UNWIND_CALLED.load(Ordering::Acquire), 1);
        assert_eq!(NESTED_CAUGHT.load(Ordering::Acquire), 1);
    }

