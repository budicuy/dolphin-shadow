// Copyright (c) budicuy by dolphin developer 2026
//! Unit test inti `kernel32.dll` (handle, heap, VirtualAlloc/Protect, TLS/FLS, unwind dasar).

use super::*;

    #[test]
    fn win64_api_handler_address_covers_all_registered_core_symbols_uniquely() {
        let mut seen = SmallVec::<[VirtualAddress; 64]>::new();
        for entry in CRT_CORE_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 69);
    }

    #[cfg(test)]
    pub(crate) fn make_test_state_for_sibling() -> RuntimeState {
        make_test_state()
    }

    pub(crate) fn make_test_state() -> RuntimeState {
        let ntsync = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync available: {err:?}"),
        };
        let trap_table = match TrapTable::build(SmallVec::new(), common_trap_stub_address()) {
            Ok(table) => table,
            Err(err) => panic!("expected empty trap table: {err:?}"),
        };
        let loader = ModuleLoader::new(HostFilesystem::new(b"/tmp"), common_trap_stub_address());
        RuntimeState::new(
            ntsync,
            trap_table,
            loader,
            SymbolTraceMode::Disabled,
            0x1_4000_0000,
        )
    }

    #[test]
    fn win64_api_close_pseudo_handle_and_double_close_event_behave_safely() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();

        assert_eq!(state.close_handle_inner(Handle::STD_OUTPUT_HANDLE).ok, 1);

        let object_id = match state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        {
            Ok(id) => id,
            Err(err) => panic!("expected kernel event: {err:?}"),
        };
        let handle = match state.handles.insert(HandleEntry::NtSyncEvent(object_id)) {
            Some(h) => h,
            None => panic!("expected handle insert"),
        };

        assert_eq!(state.close_handle_inner(handle).ok, 1);
        assert_eq!(state.close_handle_inner(handle).ok, 0);
    }

    #[test]
    fn win64_api_rejects_write_to_standard_input_handle() {
        assert_eq!(console_output_fd(Handle::STD_INPUT_HANDLE), None);
        assert_eq!(
            console_output_fd(Handle::STD_OUTPUT_HANDLE),
            Some(FileDescriptor::STANDARD_OUTPUT)
        );
        assert_eq!(
            console_output_fd(Handle::STD_ERROR_HANDLE),
            Some(FileDescriptor::STANDARD_ERROR)
        );
    }

    #[test]
    fn win64_api_runtime_drop_closes_remaining_ntsync_events() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let object_id = match state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        {
            Ok(id) => id,
            Err(err) => panic!("expected kernel event: {err:?}"),
        };
        let _handle = state.handles.insert(HandleEntry::NtSyncEvent(object_id));
        drop(state);

        assert_eq!(
            crate::platform::syscall::sys_close(FileDescriptor::from_raw(
                i32::try_from(object_id.0).unwrap_or(-1)
            )),
            Err(Errno(9))
        );
    }

    #[test]
    fn win64_api_handler_address_covers_all_ninety_eight_runtime_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in windows_runtime::symbols::THREADS_VM_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 98);
    }

    #[test]
    fn win64_api_handler_address_covers_all_one_hundred_four_seh_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in windows_runtime::symbols::SEH_CORE_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 104);
    }

    #[test]
    fn win64_api_virtual_alloc_protect_query_decommit_release_round_trip() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();

        // `size == 0` wajib ditolak sesuai kontrak Win32.
        assert!(
            virtual_alloc_inner(
                &mut state,
                core::ptr::null_mut(),
                0,
                MEM_RESERVE,
                PAGE_READWRITE
            )
            .is_null()
        );

        let base = virtual_alloc_inner(
            &mut state,
            core::ptr::null_mut(),
            0x4000,
            MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert!(!base.is_null());
        let base_u64 = u64::try_from(base.addr()).unwrap_or(0);
        assert_eq!(state.virtual_memory.query(base_u64).state, MEM_RESERVE);

        // Commit sub-rentang tidak selaras di akhir region tidak boleh melebar melewati batas reserve.
        // SAFETY: `base` baru di-reserve sepanjang `0x4000` byte.
        let tail_unaligned = unsafe { base.byte_add(0x3F00) };
        assert!(!virtual_alloc_inner(&mut state, tail_unaligned, 0x100, MEM_COMMIT, PAGE_READWRITE).is_null());

        let committed = virtual_alloc_inner(&mut state, base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(committed, base);
        let mut old_prot = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                base,
                0x1000,
                PAGE_READONLY,
                core::ptr::from_mut(&mut old_prot)
            ),
            1
        );
        assert_eq!(old_prot, PAGE_READWRITE);
        assert_eq!(state.virtual_memory.query(base_u64).protect, PAGE_READONLY);
        assert_eq!(virtual_free_inner(&mut state, base, 0x1000, MEM_DECOMMIT), 1);
        assert_eq!(state.virtual_memory.query(base_u64).state, MEM_RESERVE);
        assert_eq!(virtual_free_inner(&mut state, base, 0x1000, MEM_RELEASE), 0);
        assert_eq!(virtual_free_inner(&mut state, base, 0, MEM_RELEASE), 1);
    }

    #[test]
    fn win64_api_virtual_protect_allows_loaded_pe_module_page() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(page) = NonZeroUsize::new(4096) else {
            panic!("invalid page size");
        };
        let Ok(mapped) = sys_mmap(
            None,
            page,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(mapped.as_ptr().addr()).unwrap_or(0);
        // Daftarkan rentang halaman sebagai modul PE termuat sementara (tidak di `virtual_memory`).
        state.module_loader.register_test_module_range(
            ModuleHandle(base_u64),
            VirtualAddress::new(base_u64),
            4096,
        );
        let mut old_prot = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                PAGE_READONLY,
                core::ptr::from_mut(&mut old_prot),
            ),
            1
        );
        assert_ne!(old_prot, 0);
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                PAGE_READWRITE,
                core::ptr::from_mut(&mut old_prot),
            ),
            1
        );
        let _ = sys_munmap(mapped, page);
    }

    #[test]
    fn win64_api_heap_size_returns_real_allocation_size_or_max_on_invalid() {
        let mut pool = ProcessHeapPool::new();
        let Some(nn) = pool.alloc(128, false) else {
            panic!("alloc failed");
        };
        let raw = nn.as_ptr();
        assert_eq!(
            heap_size_inner(&pool, Handle::PROCESS_HEAP_HANDLE.0, raw),
            Some(128)
        );
        assert_eq!(heap_size_inner(&pool, 0, raw), None);
        assert_eq!(
            heap_size_inner(&pool, Handle::PROCESS_HEAP_HANDLE.0, core::ptr::null()),
            None
        );
    }

    #[test]
    fn win64_api_virtual_protect_rejects_cross_module_range_and_preserves_prior_protect() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(two_pages) = NonZeroUsize::new(8192) else {
            panic!("invalid page size");
        };
        let Ok(mapped) = sys_mmap(
            None,
            two_pages,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_a = u64::try_from(mapped.as_ptr().addr()).unwrap_or(0);
        let base_b = base_a.saturating_add(4096);
        state
            .module_loader
            .register_test_module_range_with_prot(ModuleHandle(base_a), 4096, PAGE_READONLY);
        state
            .module_loader
            .register_test_module_range_with_prot(ModuleHandle(base_b), 4096, PAGE_READWRITE);

        // Rentang lintas dua modul berbeda wajib ditolak.
        let mut old_prot = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                8192,
                PAGE_READWRITE,
                core::ptr::from_mut(&mut old_prot),
            ),
            0
        );

        // Protect-and-restore pada satu modul harus mengembalikan proteksi sebelumnya yang akurat.
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                PAGE_READWRITE,
                core::ptr::from_mut(&mut old_prot),
            ),
            1
        );
        assert_eq!(old_prot, PAGE_READONLY);
        let mut old_prot_second = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                old_prot,
                core::ptr::from_mut(&mut old_prot_second),
            ),
            1
        );
        assert_eq!(old_prot_second, PAGE_READWRITE);
        let _ = sys_munmap(mapped, two_pages);
    }

    #[test]
    fn win64_api_duplicate_handle_for_event_has_independent_lifetime() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();

        let Ok(ev_id) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
        else {
            panic!("expected event");
        };
        let Some(h1) = state.handles.insert(HandleEntry::NtSyncEvent(ev_id)) else {
            panic!("expected handle");
        };
        let Some(h2) = duplicate_handle_inner(&mut state, h1) else {
            panic!("expected duplicated handle");
        };
        assert_ne!(h1, h2);
        assert_eq!(state.close_handle_inner(h1).ok, 1);
        let Some(HandleEntry::NtSyncEvent(dup_id)) = state.handles.get(h2) else {
            panic!("expected dup event still live");
        };
        assert_eq!(
            LinuxNtSyncDevice::wait_single_raw(state.ntsync.device_fd(), dup_id, 0),
            Ok(NtSyncWaitOutcome::Signaled)
        );
        assert_eq!(state.close_handle_inner(h2).ok, 1);
    }

    #[test]
    fn win64_api_tls_and_fls_generation_reset_prevents_stale_values() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("expected ThreadContext: {err:?}"),
        };
        let mut sentinel: u32 = 42;
        let ptr = core::ptr::from_mut(&mut sentinel).cast::<u8>();
        assert!(ctx.tls_set_ptr_slot_gen(3, ptr, 1));
        assert_eq!(ctx.tls_get_ptr_slot_gen(3, 1), Some(ptr));
        assert_eq!(ctx.tls_get_ptr_slot_gen(3, 2), Some(core::ptr::null_mut()));

        let mut fls = ProcessFlsTable::new();
        let Some((idx, g1)) = fls.alloc(None) else {
            panic!("expected FLS slot");
        };
        assert!(ctx.fls_set_value_gen(idx, ptr, g1));
        assert_eq!(ctx.fls_get_value_gen(idx, g1), Some(ptr));
        assert!(fls.free(idx).is_some());
        let Some((idx2, g2)) = fls.alloc(None) else {
            panic!("expected reused FLS slot");
        };
        assert_eq!(idx, idx2);
        assert_ne!(g1, g2);
        assert_eq!(ctx.fls_get_value_gen(idx2, g2), Some(core::ptr::null_mut()));
    }

    #[test]
    fn win64_api_read_guest_stack_u64_rejects_address_outside_bounds() {
        let mut slot: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let addr = u64::try_from(core::ptr::from_mut(&mut slot).addr()).unwrap_or(0);
        assert_eq!(
            read_guest_stack_u64_in_bounds(addr, addr, addr + 8),
            Some(0xDEAD_BEEF_CAFE_BABE)
        );
        assert_eq!(
            read_guest_stack_u64_in_bounds(addr, addr + 8, addr + 64),
            None
        );
        assert_eq!(
            read_guest_stack_u64_in_bounds(addr, addr.saturating_sub(64), addr + 7),
            None
        );
        assert_eq!(read_guest_stack_u64_in_bounds(addr + 4, addr, addr + 64), None);
    }

    #[test]
    fn win64_api_handler_address_covers_all_one_hundred_ninety_five_dxvk_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in windows_runtime::symbols::DXVK_PREP_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}!{}", entry.library, entry.name);
            assert!(
                !seen.contains(&addr),
                "duplicate handler for {}!{}",
                entry.library,
                entry.name
            );
            seen.push(addr);
        }
        assert_eq!(seen.len(), 195);
    }

    #[test]
    fn win64_api_get_system_info_and_filetime_and_wide_to_multibyte_succeed() {
        let mut info = SystemInfoLayout::default();
        win64_get_system_info(&mut info);
        assert_eq!(info.processor_architecture, 9);
        assert_eq!(info.page_size, 4096);

        let mut ft = FileTimeLayout::default();
        win64_get_system_time_as_file_time(&mut ft);
        let ticks = (u64::from(ft.high_date_time) << 32) | u64::from(ft.low_date_time);
        assert!(ticks > 130_000_000_000_000_000);

        let wide: [u16; 6] = [b'H'.into(), b'e'.into(), b'l'.into(), b'l'.into(), b'o'.into(), 0];
        let mut out = [0u8; 16];
        let n = win64_wide_char_to_multi_byte(
            65001,
            0,
            wide.as_ptr(),
            -1,
            out.as_mut_ptr(),
            16,
            core::ptr::null(),
            core::ptr::null_mut(),
        );
        assert_eq!(n, 6);
        assert_eq!(&out[..6], b"Hello\0");
    }

    #[test]
    fn win64_api_try_enter_critical_section_and_local_free_behave_safely() {
        let mut cs = CriticalSectionLayout {
            debug_info: 0,
            lock_count: AtomicU32::new(0),
            recursion_count: AtomicU32::new(0),
            owning_thread: AtomicU64::new(0),
            lock_semaphore: 0,
            spin_count: 0,
        };
        // SAFETY: `cs` valid 40 byte di stack.
        unsafe {
            CriticalSectionLayout::initialize(&mut cs);
            assert_eq!(win64_try_enter_critical_section(&mut cs), 1);
            assert_eq!(win64_try_enter_critical_section(&mut cs), 1);
            CriticalSectionLayout::leave(&mut cs);
            CriticalSectionLayout::leave(&mut cs);
        }
        assert!(win64_local_free(core::ptr::null_mut()).is_null());

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state();
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let block = win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 0, 64);
        assert!(!block.is_null());
        assert!(win64_local_free(block).is_null());
    }

    #[test]
    fn win64_api_format_loader_miss_handles_name_and_ordinal_safely() {
        let mut load_msg = StackWriter::new();
        assert!(format_load_miss(&mut load_msg, "missing_x.dll").is_ok());
        assert_eq!(
            load_msg.as_bytes(),
            b"[LOAD-MISS] LoadLibrary(\"missing_x.dll\")\n"
        );

        let mut proc_name_msg = StackWriter::new();
        assert!(
            format_proc_miss(
                &mut proc_name_msg,
                "advapi32.dll",
                SymbolLookup::Name("MissingFn")
            )
            .is_ok()
        );
        assert_eq!(
            proc_name_msg.as_bytes(),
            b"[PROC-MISS] GetProcAddress(advapi32.dll, \"MissingFn\")\n"
        );

        let mut proc_ord_msg = StackWriter::new();
        assert!(
            format_proc_miss(&mut proc_ord_msg, "xinput1_4.dll", SymbolLookup::Ordinal(42))
                .is_ok()
        );
        assert_eq!(
            proc_ord_msg.as_bytes(),
            b"[PROC-MISS] GetProcAddress(xinput1_4.dll, #42)\n"
        );

        crate::debug::with_debug_flag_for_test(false, || {
            install_loader_trace_mode(windows_runtime::core::trace_filter::LoaderTraceMode::Disabled);
            assert!(!loader_trace_enabled());
            install_loader_trace_mode(
                windows_runtime::core::trace_filter::LoaderTraceMode::MissesOnly,
            );
            assert!(loader_trace_enabled());
            install_loader_trace_mode(windows_runtime::core::trace_filter::LoaderTraceMode::Disabled);
        });
    }

    #[test]
    fn win64_api_rtl_virtual_unwind_returns_ehandler_and_handler_data_pointer() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        let rf = RuntimeFunction {
            begin_address: portable_executable::RelativeVirtualAddress::new(0x100),
            end_address: portable_executable::RelativeVirtualAddress::new(0x200),
            unwind_data: portable_executable::RelativeVirtualAddress::new(0x300),
        };
        let handler_rva = 0x0000_0450u32;
        let handler_data_magic = 0x1993_0522u32;
        // SAFETY: `base` berukuran 4096 byte writable dan anonim.
        unsafe {
            let p = base.byte_add(0x300).as_ptr();
            // v1 | (UNW_FLAG_EHANDLER << 3), prolog=0, codes=0, frame_reg=0
            p.write(0x01 | (windows_runtime::core::unwind::UNW_FLAG_EHANDLER << 3));
            p.add(1).write(0);
            p.add(2).write(0);
            p.add(3).write(0);
            core::ptr::copy_nonoverlapping(handler_rva.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(handler_data_magic.to_le_bytes().as_ptr(), p.add(8), 4);
        }
        let mut spans = SmallVec::new();
        spans.push((0x300u32, 0x800u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            None,
            spans,
        );

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let mut ctx = X64Context {
            rsp: base_u64 + 0xF00,
            ..X64Context::default()
        };
        let mut thread_ctx = match ThreadContext::allocate(base_u64, base_u64 + 0xFF0, base_u64 + 0xE00) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let mut handler_data = 0u64;
        let mut establisher = 0u64;
        let got_e = win64_rtl_virtual_unwind(
            u32::from(windows_runtime::core::unwind::UNW_FLAG_EHANDLER),
            base_u64,
            base_u64 + 0x120,
            core::ptr::from_ref(&rf),
            core::ptr::from_mut(&mut ctx),
            core::ptr::from_mut(&mut handler_data),
            core::ptr::from_mut(&mut establisher),
            core::ptr::null_mut(),
        );
        let handler_data_e = handler_data;
        let got_u = win64_rtl_virtual_unwind(
            u32::from(windows_runtime::core::unwind::UNW_FLAG_UHANDLER),
            base_u64,
            base_u64 + 0x120,
            core::ptr::from_ref(&rf),
            core::ptr::from_mut(&mut ctx),
            core::ptr::from_mut(&mut handler_data),
            core::ptr::from_mut(&mut establisher),
            core::ptr::null_mut(),
        );
        thread_ctx.clear_host_context_ptr();
        thread_ctx.reset_gs();

        assert_eq!(got_e, base_u64 + u64::from(handler_rva));
        assert_eq!(handler_data_e, base_u64 + 0x308);
        assert_eq!(got_u, 0);
        assert_eq!(handler_data, 0);
    }

    #[test]
    fn win64_api_lookup_function_entry_for_return_addr_hits_exact_end_address() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        // Tulis satu entri `.pdata` `[0x100, 0x200)` di offset `0x400`.
        // SAFETY: `base` berukuran 4096 byte writable.
        unsafe {
            let p = base.byte_add(0x400).as_ptr();
            core::ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), p, 4);
            core::ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(0x300u32.to_le_bytes().as_ptr(), p.add(8), 4);
        }
        let mut spans = SmallVec::new();
        spans.push((0x400u32, 0x800u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            Some((portable_executable::RelativeVirtualAddress::new(0x400), 1)),
            spans,
        );
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let mut img_base = 0u64;
        assert!(
            lookup_function_entry_for_pc(base_u64 + 0x200, false, &mut img_base, core::ptr::null_mut())
                .is_null()
        );
        assert!(
            !lookup_function_entry_for_pc(base_u64 + 0x200, true, &mut img_base, core::ptr::null_mut())
                .is_null()
        );
        assert_eq!(img_base, base_u64);
    }

    #[test]
    fn win64_api_resume_full_x64_context_restores_volatile_regs_and_eflags() {
        #[repr(C)]
        struct CaptureOut {
            _return_slot: [u64; 2],
            rax: u64,
            rcx: u64,
            rdx: u64,
            r8: u64,
            r9: u64,
            r10: u64,
            r11: u64,
            eflags: u64,
        }
        // Trampoline simpan register hasil restore ke stack lalu kembali ke caller via `r12` (`jmp r12`).
        #[unsafe(naked)]
        extern "C" fn capture_and_return() {
            core::arch::naked_asm!(
                "mov [rsp], rax",
                "mov [rsp + 8], rcx",
                "mov [rsp + 16], rdx",
                "mov [rsp + 24], r8",
                "mov [rsp + 32], r9",
                "mov [rsp + 40], r10",
                "mov [rsp + 48], r11",
                "pushfq",
                "pop rax",
                "mov [rsp + 56], rax",
                "mov rsp, r13",
                "jmp r12",
            );
        }
        let mut out = CaptureOut {
            _return_slot: [0; 2],
            rax: 0,
            rcx: 0,
            rdx: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            eflags: 0,
        };
        let target_rsp = u64::try_from(core::ptr::from_mut(&mut out.rax).addr()).unwrap_or(0);
        let mut ctx = X64Context {
            rax: 0x1111_2222_3333_4444,
            rcx: 0x2222_3333_4444_5555,
            rdx: 0x3333_4444_5555_6666,
            r8: 0x4444_5555_6666_7777,
            r9: 0x5555_6666_7777_8888,
            r10: 0x6666_7777_8888_9999,
            r11: 0x7777_8888_9999_AAAA,
            rsp: target_rsp,
            rip: u64::try_from((capture_and_return as *const ()).addr()).unwrap_or(0),
            eflags: 0x0246,
            ..X64Context::default()
        };
        // SAFETY: Memanggil `resume_full_x64_context` lalu melompat kembali ke label lokal `2:`.
        // `ctx.r12` diisi alamat label `2:` dan `ctx.r13` diisi `rsp` host sebelum melompat.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "lea r12, [rip + 2f]",
                "mov [{ctx_ptr} + 0xD8], r12",
                "mov [{ctx_ptr} + 0xE0], rsp",
                "mov rcx, {ctx_ptr}",
                "call {resume}",
                "2:",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                ctx_ptr = in(reg) core::ptr::from_mut(&mut ctx),
                resume = sym resume_full_x64_context,
                out("rax") _, out("rcx") _, out("rdx") _,
                out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            );
        }
        assert_eq!(out.rax, 0x1111_2222_3333_4444);
        assert_eq!(out.rcx, 0x2222_3333_4444_5555);
        assert_eq!(out.rdx, 0x3333_4444_5555_6666);
        assert_eq!(out.r8, 0x4444_5555_6666_7777);
        assert_eq!(out.r9, 0x5555_6666_7777_8888);
        assert_eq!(out.r10, 0x6666_7777_8888_9999);
        assert_eq!(out.r11, 0x7777_8888_9999_AAAA);
        assert_eq!(out.eflags & 0x0040, 0x0040); // ZF preserved
    }

    #[test]
    fn win64_api_exit_stack_slot_in_bounds_rejects_out_of_range_addresses() {
        assert!(exit_stack_slot_in_bounds(0x1000, 0x1000, 0x2000));
        assert!(exit_stack_slot_in_bounds(0x1FF8, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x1FF9, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x2000, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x0FF8, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x1000, 0, 0));
        assert!(!exit_stack_slot_in_bounds(u64::MAX - 2, 0x1000, u64::MAX));
    }

    #[test]
    fn virtual_alloc_null_returns_64k_aligned_below_guest_va_limit() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        const MEM_COMMIT_RESERVE: u32 = 0x3000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_READWRITE: u32 = 0x04;
        const GUEST_VA_LIMIT: u64 = 0x5000_0000_0000;

        let sizes = [0x1000u64, 0x3000, 0x1_2000, 0x1000, 0x5000];
        let mut addrs = [0u64; 5];
        for (idx, &sz) in sizes.iter().enumerate() {
            let ptr = super::memory::win64_virtual_alloc(
                core::ptr::null_mut(),
                sz,
                MEM_COMMIT_RESERVE,
                PAGE_READWRITE,
            );
            assert!(!ptr.is_null(), "VirtualAlloc({sz:#x}) returned NULL");
            let addr = u64::try_from(ptr.addr()).unwrap_or(u64::MAX);
            assert_eq!(
                addr % 0x1_0000,
                0,
                "VirtualAlloc(NULL, {sz:#x}) returned non-64KiB-aligned address {addr:#x}"
            );
            assert!(
                addr < GUEST_VA_LIMIT,
                "VirtualAlloc(NULL, {sz:#x}) returned address {addr:#x} >= 0x5000_0000_0000"
            );
            addrs[idx] = addr;
        }
        for addr in addrs {
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(addr).unwrap_or(0));
            assert_eq!(super::memory::win64_virtual_free(ptr, 0, MEM_RELEASE), 1);
        }
    }

    #[test]
    fn kernel32_compat_ansi_and_find_resource_ex_and_affinity_resolve() {
        for sym in [
            "FindResourceExW",
            "FindResourceExA",
            "EnumResourceNamesA",
            "EnumResourceLanguagesA",
            "EnumResourceLanguagesW",
            "EnumResourceTypesA",
            "EnumResourceTypesW",
            "SetProcessAffinityMask",
            "GetEnvironmentStrings",
            "FreeEnvironmentStringsA",
            "LCMapStringA",
            "GetStringTypeA",
            "GetLocaleInfoA",
        ] {
            assert!(
                super::resolve_kernel32_symbol(portable_executable::SymbolLookup::Name(sym))
                    .is_some(),
                "missing kernel32!{sym}"
            );
        }
    }

