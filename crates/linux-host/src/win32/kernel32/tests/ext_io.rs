// Copyright (c) budicuy by dolphin developer 2026
//! Unit test file mapping, handle inheritance, `CreateProcess`, `OpenProcess`, waktu, dan `VerifyVersionInfo`.

use super::*;
    #[test]
    fn kernel32_and_ntdll_resolve_every_registry_symbol() {
        let registry = SymbolRegistry::os_core();
        let mut checked_k32 = 0usize;
        let mut checked_nt = 0usize;
        for entry in registry.entries() {
            if entry.library == "kernel32.dll" {
                assert!(
                    super::resolve_kernel32_symbol(SymbolLookup::Name(entry.name))
                        .is_some(),
                    "missing kernel32.dll!{}",
                    entry.name
                );
                checked_k32 += 1;
            } else if entry.library == "ntdll.dll" {
                assert!(
                    crate::win32::ntdll::resolve_ntdll_symbol(SymbolLookup::Name(entry.name))
                        .is_some(),
                    "missing ntdll.dll!{}",
                    entry.name
                );
                checked_nt += 1;
            }
        }
        assert!(checked_k32 >= 300);
        assert_eq!(checked_nt, 5);
    }

    #[test]
    fn kernel32_ext_slist_init_once_pointer_codec_and_find_file_succeed() {
        let mut slist = SListHeaderLayout::default();
        k32_initialize_slist_head(&mut slist);
        let mut item_a = SListEntryLayout::default();
        let mut item_b = SListEntryLayout::default();
        assert!(k32_interlocked_push_entry_slist(&mut slist, &mut item_a).is_null());
        assert_eq!(
            k32_interlocked_push_entry_slist(&mut slist, &mut item_b),
            core::ptr::from_mut(&mut item_a)
        );
        assert_eq!(
            k32_interlocked_pop_entry_slist(&mut slist),
            core::ptr::from_mut(&mut item_b)
        );
        assert_eq!(
            k32_interlocked_flush_slist(&mut slist),
            core::ptr::from_mut(&mut item_a)
        );
        assert!(k32_interlocked_pop_entry_slist(&mut slist).is_null());

        let ptr = core::ptr::from_mut(&mut item_a).cast::<u8>();
        let encoded = k32_encode_pointer(ptr);
        assert_ne!(encoded, ptr);
        assert_eq!(k32_decode_pointer(encoded), ptr);

        let mut init_once = 0u64;
        let mut pending = 0i32;
        assert_eq!(
            k32_init_once_begin_initialize(&mut init_once, 0, &mut pending, core::ptr::null_mut()),
            1
        );
        assert_eq!(pending, 1);
        assert_eq!(
            k32_init_once_complete(&mut init_once, 0, core::ptr::null_mut()),
            1
        );
        pending = 99;
        assert_eq!(
            k32_init_once_begin_initialize(&mut init_once, 0, &mut pending, core::ptr::null_mut()),
            1
        );
        assert_eq!(pending, 0);
    }

    #[test]
    fn kernel32_and_setupapi_extras_resolve_and_behave_safely() {
        let lookup_k32 = |name: &str| {
            let Some(va) = super::resolve_kernel32_symbol(SymbolLookup::Name(name))
            else {
                panic!("missing kernel32.dll!{name}");
            };
            assert_ne!(va.as_u64(), 0);
            va.as_u64()
        };

        let affinity_addr = lookup_k32("SetThreadAffinityMask");
        let handle_cnt_addr = lookup_k32("SetHandleCount");
        let heap_info_addr = lookup_k32("HeapSetInformation");
        let get_ver_addr = lookup_k32("GetVersion");
        let heap_destroy_addr = lookup_k32("HeapDestroy");

        let setup_inst_w = match crate::win32::advapi32::dxvk_base::resolve_setupapi_symbol(
            SymbolLookup::Name("SetupDiGetDeviceInstanceIdW"),
        ) {
            Some(va) => {
                assert_ne!(va.as_u64(), 0);
                va.as_u64()
            }
            None => panic!("missing setupapi.dll!SetupDiGetDeviceInstanceIdW"),
        };

        let to_ptr = |addr: u64| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(addr).unwrap_or(0))
        };

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let set_affinity: extern "win64" fn(u64, u64) -> u64 =
                core::mem::transmute(to_ptr(affinity_addr));
            assert_eq!(set_affinity(0, 0x3), 1);
            assert_eq!(set_affinity(0, 0), 0);

            let set_handle_count: extern "win64" fn(u32) -> u32 =
                core::mem::transmute(to_ptr(handle_cnt_addr));
            assert_eq!(set_handle_count(512), 512);

            let heap_set_info: extern "win64" fn(u64, u32, *const u8, u64) -> i32 =
                core::mem::transmute(to_ptr(heap_info_addr));
            assert_eq!(heap_set_info(0, 0, core::ptr::null(), 0), 1);

            let get_version: extern "win64" fn() -> u32 =
                core::mem::transmute(to_ptr(get_ver_addr));
            let ver = get_version();
            assert_eq!(ver & 0xFF, 10);
            assert_eq!(ver, 0x4A65_000A);

            let heap_destroy: extern "win64" fn(u64) -> i32 =
                core::mem::transmute(to_ptr(heap_destroy_addr));
            assert_eq!(heap_destroy(Handle::PROCESS_HEAP_HANDLE.0), 0);
            assert_eq!(heap_destroy(0x9000_0000), 1);

            let setup_id_w: extern "win64" fn(u64, u64, *mut u16, u32, *mut u32) -> i32 =
                core::mem::transmute(to_ptr(setup_inst_w));
            assert_eq!(setup_id_w(0, 0, core::ptr::null_mut(), 0, core::ptr::null_mut()), 0);
        }
    }

    #[test]
    fn kernel32_ext_file_info_ex_locale_ex_and_module_info_validate_abi_and_buffers() {
        let Some(file_info_va) = resolve_kernel32_ext_symbol("GetFileInformationByHandleEx") else {
            panic!("missing GetFileInformationByHandleEx");
        };
        let Some(locale_va) = resolve_kernel32_ext_symbol("GetLocaleInfoEx") else {
            panic!("missing GetLocaleInfoEx");
        };
        let Some(mod_info_va) = resolve_kernel32_ext_symbol("K32GetModuleInformation") else {
            panic!("missing K32GetModuleInformation");
        };

        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = super::tests::make_test_state_for_sibling();
        let path_nul = b"/tmp/win64_w4b_file_info_ex_test.bin\0";
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
        let Ok(fd) = crate::platform::syscall::sys_openat(
            FileDescriptor::AT_FDCWD,
            path_nul,
            crate::platform::syscall::O_RDWR | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_CLOEXEC,
            0o600,
        ) else {
            panic!("openat temp file failed");
        };
        let _ = crate::platform::syscall::sys_write(fd, b"hello-wave4b-data");
        let Some(file_handle) = state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::File(windows_runtime::core::nt_types::FileDescriptorRaw(fd.as_raw())))
        else {
            panic!("handle insert failed");
        };

        let Some(page_len) = core::num::NonZeroUsize::new(4096) else {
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
        let mod_h = windows_runtime::core::nt_types::ModuleHandle(
            u64::try_from(base.as_ptr().addr()).unwrap_or(0),
        );
        state.module_loader.insert_mapped_image_for_test(
            mod_h,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x120),
            None,
            smallvec::SmallVec::new(),
        );

        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);
        let to_ptr = |va: VirtualAddress| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Memanggil fungsi ABI `extern "win64"` yang diresolusi di atas.
        unsafe {
            let get_file_info_ex: extern "win64" fn(u64, u32, *mut u8, u32) -> i32 =
                core::mem::transmute(to_ptr(file_info_va));
            let get_locale_info_ex: extern "win64" fn(*const u16, u32, *mut u16, i32) -> i32 =
                core::mem::transmute(to_ptr(locale_va));
            let get_mod_info: extern "win64" fn(u64, u64, *mut u8, u32) -> i32 =
                core::mem::transmute(to_ptr(mod_info_va));

            let mut basic = [0u8; 40];
            assert_eq!(get_file_info_ex(file_handle.0, 0, basic.as_mut_ptr(), 40), 1);
            let mut std_info = [0u8; 24];
            assert_eq!(get_file_info_ex(file_handle.0, 1, std_info.as_mut_ptr(), 24), 1);
            let end_of_file = i64::from_le_bytes([
                std_info[8], std_info[9], std_info[10], std_info[11],
                std_info[12], std_info[13], std_info[14], std_info[15],
            ]);
            assert_eq!(end_of_file, 17);
            let mut attr_tag = [0u8; 8];
            assert_eq!(get_file_info_ex(file_handle.0, 9, attr_tag.as_mut_ptr(), 8), 1);
            // Error cases: buffer kecil, null, handle invalid, class tak dikenal.
            assert_eq!(get_file_info_ex(file_handle.0, 1, std_info.as_mut_ptr(), 8), 0);
            assert_eq!(get_file_info_ex(file_handle.0, 1, core::ptr::null_mut(), 24), 0);
            assert_eq!(get_file_info_ex(0, 1, std_info.as_mut_ptr(), 24), 0);
            assert_eq!(get_file_info_ex(file_handle.0, 99, basic.as_mut_ptr(), 40), 0);

            // GetLocaleInfoEx: query size + value.
            let en_us: [u16; 6] = [b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into(), 0];
            let needed = get_locale_info_ex(en_us.as_ptr(), 0x5C, core::ptr::null_mut(), 0);
            assert_eq!(needed, 6);
            let mut lbuf = [0u16; 16];
            assert_eq!(get_locale_info_ex(en_us.as_ptr(), 0x5C, lbuf.as_mut_ptr(), 16), 6);
            assert_eq!(&lbuf[..6], &en_us);
            assert_eq!(get_locale_info_ex(core::ptr::null(), 0x59, lbuf.as_mut_ptr(), 16), 3);
            assert_eq!(&lbuf[..3], &[b'e'.into(), b'n'.into(), 0]);
            assert_eq!(get_locale_info_ex(core::ptr::null(), 0x5A, lbuf.as_mut_ptr(), 16), 3);
            assert_eq!(&lbuf[..3], &[b'U'.into(), b'S'.into(), 0]);

            // K32GetModuleInformation: valid + buffer kecil + handle invalid.
            let mut minfo = [0u8; 24];
            assert_eq!(get_mod_info(Handle::CURRENT_PROCESS.0, mod_h.0, minfo.as_mut_ptr(), 24), 1);
            let out_base = u64::from_le_bytes([
                minfo[0], minfo[1], minfo[2], minfo[3],
                minfo[4], minfo[5], minfo[6], minfo[7],
            ]);
            let out_size = u32::from_le_bytes([minfo[8], minfo[9], minfo[10], minfo[11]]);
            let out_entry = u64::from_le_bytes([
                minfo[16], minfo[17], minfo[18], minfo[19],
                minfo[20], minfo[21], minfo[22], minfo[23],
            ]);
            assert_eq!(out_base, mod_h.0);
            assert_eq!(out_size, 4096);
            assert_eq!(out_entry, mod_h.0 + 0x120);
            assert_eq!(get_mod_info(Handle::CURRENT_PROCESS.0, mod_h.0, minfo.as_mut_ptr(), 12), 0);
            assert_eq!(get_mod_info(Handle::CURRENT_PROCESS.0, 0xDEAD, minfo.as_mut_ptr(), 24), 0);
        }
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
    }

    #[test]
    fn kernel32_ext_env_cwd_cmdline_and_k32_enum_process_modules_work() {
        // Environment lookup membaca variabel host dari `/proc/self/environ` (`PATH` selalu ada).
        let path_env = lookup_env_value(b"PATH");
        assert!(path_env.is_some_and(|v| !v.is_empty()));

        // CWD & CommandLine awal terpropagasi ke GetCurrentDirectoryW & GetCommandLineW/A.
        set_initial_current_dir(r"D:\SampleApp");
        let mut cwd_buf = [0u16; 64];
        let cwd_len = k32_get_current_dir_w(64, cwd_buf.as_mut_ptr());
        let cwd_utf8 = windows_runtime::core::unicode::utf16le_to_utf8(&cwd_buf[..usize::try_from(cwd_len).unwrap_or(0)]);
        assert_eq!(core::str::from_utf8(&cwd_utf8).ok(), Some(r"D:\SampleApp"));

        set_initial_command_line(r"D:\SampleApp\sample.exe");
        let cmd_a = k32_get_command_line_a();
        let cmd_a_bytes = read_ansi_string(cmd_a).unwrap_or_default();
        assert_eq!(
            core::str::from_utf8(&cmd_a_bytes).ok(),
            Some("\"D:\\SampleApp\\sample.exe\"")
        );

        // K32EnumProcessModules & K32EnumProcessModulesEx mencacah modul & builtin aktif.
        let Some(enum_va) = resolve_kernel32_ext_symbol("K32EnumProcessModules") else {
            panic!("missing K32EnumProcessModules");
        };
        let Some(enum_ex_va) = resolve_kernel32_ext_symbol("K32EnumProcessModulesEx") else {
            panic!("missing K32EnumProcessModulesEx");
        };
        let Ok(ntsync) = crate::platform::ntsync_device::LinuxNtSyncDevice::open() else {
            return;
        };
        let common_trap = super::common_trap_stub_address();
        let Ok(trap_table) = crate::platform::trap_thunk::TrapTable::build(smallvec::SmallVec::new(), common_trap) else {
            panic!("trap table failed");
        };
        let fs = crate::platform::filesystem::HostFilesystem::new(b"/tmp");
        let mut loader = crate::runtime::module_loader::ModuleLoader::new(fs, common_trap);
        loader.builtins_mut().register(
            "kernel32.dll",
            crate::win32::handles::pe64_module_handle_for(super::BUILTIN_KERNEL32_HANDLE),
            super::resolve_kernel32_symbol,
        );
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let Ok(peb) = crate::runtime::thread::ProcessPeb::allocate(0x1_4000_0000, 4) else {
            panic!("process peb failed");
        };
        let _peb_guard = crate::runtime::thread::ActiveProcessPebGuard::install(&peb);
        let Ok(mut ctx) = crate::runtime::thread::ThreadContext::allocate(2, 0x7FFF_0000, 0x7FFE_0000) else {
            panic!("thread ctx failed");
        };
        let Ok(promoted_k32) = loader.load_library("kernel32.dll", &mut ctx) else {
            panic!("promote kernel32 failed");
        };
        let state = super::RuntimeState::new(
            ntsync,
            trap_table,
            loader,
            crate::SymbolTraceMode::Disabled,
            0,
        );
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);
        let to_ptr = |va: VirtualAddress| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Signature cocok dengan `K32EnumProcessModules` / `K32EnumProcessModulesEx`.
        unsafe {
            let enum_fn: extern "win64" fn(u64, *mut u64, u32, *mut u32) -> i32 =
                core::mem::transmute(to_ptr(enum_va));
            let enum_ex_fn: extern "win64" fn(u64, *mut u64, u32, *mut u32, u32) -> i32 =
                core::mem::transmute(to_ptr(enum_ex_va));
            let mut needed = 0u32;
            let mut out = [0u64; 4];
            assert_eq!(enum_fn(u64::MAX, out.as_mut_ptr(), 32, &mut needed), 1);
            assert!(needed >= 8);
            assert_eq!(out[0], promoted_k32.0);
            assert!(out[0] < 0x5000_0000_0000);
            assert_eq!(enum_ex_fn(u64::MAX, out.as_mut_ptr(), 32, &mut needed, 3), 1);
            assert_eq!(enum_fn(u64::MAX, out.as_mut_ptr(), 32, core::ptr::null_mut()), 0);
        }
    }

    #[test]
    fn kernel32_cpu_topology_file_info_time_map_view_and_modern_apis_succeed() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        let resolve_k32 = |name: &str| {
            let Some(va) =
                super::resolve_kernel32_symbol(portable_executable::SymbolLookup::Name(name))
            else {
                panic!("missing kernel32!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Memanggil handler `extern "win64"` yang baru diresolusi.
        unsafe {
            // 1. GetLogicalProcessorInformationEx (RelationGroup=4, RelationProcessorCore=0, RelationAll=0xFFFF)
            let expected_cpus = crate::platform::hw_info::logical_cpu_count();
            let expected_mask = crate::platform::hw_info::active_processor_mask();
            let get_lpi_ex: extern "win64" fn(u32, *mut u8, *mut u32) -> i32 =
                core::mem::transmute(resolve_k32("GetLogicalProcessorInformationEx"));
            let mut len = 0u32;
            assert_eq!(get_lpi_ex(4, core::ptr::null_mut(), &mut len), 0);
            assert_eq!(len, 80);
            let mut grp_buf = [0u8; 80];
            assert_eq!(get_lpi_ex(4, grp_buf.as_mut_ptr(), &mut len), 1);
            assert_eq!(u32::from_le_bytes([grp_buf[0], grp_buf[1], grp_buf[2], grp_buf[3]]), 4);
            assert_eq!(u32::from_le_bytes([grp_buf[4], grp_buf[5], grp_buf[6], grp_buf[7]]), 80);
            assert_eq!(grp_buf[33], u8::try_from(expected_cpus).unwrap_or(64));
            assert_eq!(
                u64::from_le_bytes([grp_buf[72], grp_buf[73], grp_buf[74], grp_buf[75], grp_buf[76], grp_buf[77], grp_buf[78], grp_buf[79]]),
                expected_mask
            );

            let mut core_len = 0u32;
            assert_eq!(get_lpi_ex(0, core::ptr::null_mut(), &mut core_len), 0);
            assert_eq!(core_len, expected_cpus * 48);
            let mut core_buf = [0u8; 64 * 48];
            assert_eq!(get_lpi_ex(0, core_buf.as_mut_ptr(), &mut core_len), 1);

            let mut all_len = 0u32;
            assert_eq!(get_lpi_ex(0xFFFF, core::ptr::null_mut(), &mut all_len), 0);
            assert!(all_len >= expected_cpus * 48 + 48 + 48 + 80);

            // 2. FileTimeToSystemTime + GetSystemTime live UTC + GetDynamicTimeZoneInformation
            let ft_to_st: extern "win64" fn(*const [u32; 2], *mut [u16; 8]) -> i32 =
                core::mem::transmute(resolve_k32("FileTimeToSystemTime"));
            let unix_epoch_ft: u64 = 116_444_736_000_000_000;
            let ft_in = [
                u32::try_from(unix_epoch_ft & 0xFFFF_FFFF).unwrap_or(0),
                u32::try_from(unix_epoch_ft >> 32).unwrap_or(0),
            ];
            let mut st = [0u16; 8];
            assert_eq!(ft_to_st(&ft_in, &mut st), 1);
            assert_eq!((st[0], st[1], st[2], st[3], st[4], st[5], st[6]), (1970, 1, 4, 1, 0, 0, 0));

            let mut live_st = [0u16; 8];
            k32_get_system_time(&mut live_st);
            assert!(live_st[0] >= 2024 && (1..=12).contains(&live_st[1]));

            let get_dtzi: extern "win64" fn(*mut u8) -> u32 =
                core::mem::transmute(resolve_k32("GetDynamicTimeZoneInformation"));
            let mut tz = [0xFFu8; 432];
            assert_eq!(get_dtzi(tz.as_mut_ptr()), 0);
            assert_eq!(i32::from_le_bytes([tz[0], tz[1], tz[2], tz[3]]), 0); // Bias == 0 (UTC)

            // 3. GlobalMemoryStatus (56 byte) + GetDiskFreeSpaceExA + modern helpers
            let global_mem: extern "win64" fn(*mut u8) =
                core::mem::transmute(resolve_k32("GlobalMemoryStatus"));
            let mut ms = [0u8; 56];
            global_mem(ms.as_mut_ptr());
            assert_eq!(u32::from_le_bytes([ms[0], ms[1], ms[2], ms[3]]), 56);
            let total_phys = u64::from_le_bytes([ms[8], ms[9], ms[10], ms[11], ms[12], ms[13], ms[14], ms[15]]);
            assert!(total_phys > 0);

            let disk_ex_a: extern "win64" fn(*const u8, *mut u64, *mut u64, *mut u64) -> i32 =
                core::mem::transmute(resolve_k32("GetDiskFreeSpaceExA"));
            let (mut av, mut tot, mut fr) = (0u64, 0u64, 0u64);
            assert_eq!(disk_ex_a(c"C:\\".as_ptr().cast::<u8>(), &mut av, &mut tot, &mut fr), 1);
            assert!(av > 0 && tot > 0 && fr > 0);

            // 4. Threadpool/Thread/Process modern symbols resolve dan berfungsi.
            for sym in [
                "CreateThreadpool",
                "CreateThreadpoolCleanupGroup",
                "SetThreadpoolThreadMinimum",
                "SetThreadInformation",
                "GetThreadInformation",
                "SetProcessInformation",
                "GetProcessInformation",
                "SetThreadDescription",
                "GetThreadDescription",
                "FlsGetValue2",
                "GetSystemTimePreciseAsFileTime",
                "GetTempPath2W",
                "GetFileInformationByHandle",
                "FileTimeToLocalFileTime",
            ] {
                let _ = resolve_k32(sym);
            }
            let set_tp_min: extern "win64" fn(u64, u32) -> i32 =
                core::mem::transmute(resolve_k32("SetThreadpoolThreadMinimum"));
            assert_eq!(set_tp_min(1, 2), 1);

            // 5. GetOverlappedResult wajib menolak STATUS_PENDING (ERROR_IO_INCOMPLETE=996)
            //    dan melakukan saturasi >4 GiB (bukan truncation ke 0).
            let get_ov_res: extern "win64" fn(
                u64,
                *const super::OverlappedLayout,
                *mut u32,
                i32,
            ) -> i32 = core::mem::transmute(resolve_k32("GetOverlappedResult"));
            let pending_ov = super::OverlappedLayout {
                internal: 0x0000_0103, // STATUS_PENDING
                internal_high: 42,
                offset_low: 0,
                offset_high: 0,
                h_event: 0,
            };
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
            let mut xfer = 0xDEADu32;
            assert_eq!(get_ov_res(0, &pending_ov, &mut xfer, 0), 0);
            assert_eq!(super::try_get_current_last_error(), Some(996));

            let huge_ov = super::OverlappedLayout {
                internal: 0,
                internal_high: u64::from(u32::MAX) + 100,
                offset_low: 0,
                offset_high: 0,
                h_event: 0,
            };
            assert_eq!(get_ov_res(0, &huge_ov, &mut xfer, 0), 1);
            assert_eq!(xfer, u32::MAX);

            // 6. GetCommandLineW/A mengembalikan pointer imutabel yang tetap utuh setelah update.
            set_initial_command_line("C:\\first_path\\alpha.exe");
            let first_w = k32_get_command_line_w();
            let first_a = k32_get_command_line_a();
            set_initial_command_line(
                "D:\\second_much_longer_path_forcing_reallocation\\beta_program_name.exe",
            );
            let second_w = k32_get_command_line_w();
            let second_a = k32_get_command_line_a();
            assert_ne!(first_w, second_w);
            assert_ne!(first_a, second_a);
            assert_eq!(first_a.read(), b'"');
            assert_eq!(first_a.add(1).read(), b'C');
            assert_eq!(first_w.read(), u16::from(b'"'));
            assert_eq!(first_w.add(1).read(), u16::from(b'C'));
        }
    }

    #[test]


    fn kernel32_named_and_anonymous_file_mapping_share_memory_across_handles() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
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
        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        let pid = crate::platform::syscall::sys_getpid();
        let mut root = SmallVec::<[u8; 128]>::new();
        root.extend_from_slice(b"/tmp/win64_shm_test_");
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

        let shm_file = crate::ipc::namespace::format_shm_filename(r"Local\ZfbTex_Test");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let _ = crate::ipc::namespace::unlink_in_dir(&shm_dir, &shm_file);

        let h1 = k32_create_file_mapping_a(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            4096,
            c"Local\\ZfbTex_Test".as_ptr().cast(),
        );
        assert_ne!(h1, 0);
        assert_eq!(super::try_get_current_last_error(), Some(0));

        let mut wide_name = utf8_to_utf16le(r"global\zfbtex_test");
        wide_name.push(0);
        let h2 = k32_create_file_mapping_w(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            0,
            wide_name.as_ptr(),
        );
        assert_ne!(h2, 0);
        assert_eq!(super::try_get_current_last_error(), Some(183));

        let h3 = k32_open_file_mapping_a(0x0002, 0, c"Local\\ZfbTex_Test".as_ptr().cast());
        assert_ne!(h3, 0);

        let v1 = k32_map_view_of_file(h1, 0x0002, 0, 0, 4096);
        let v3 = k32_map_view_of_file(h3, 0x0004, 0, 0, 4096);
        assert!(!v1.is_null());
        assert!(!v3.is_null());
        // SAFETY: `v1` dan `v3` dipetakan `MAP_SHARED` sepanjang 4096 byte.
        unsafe {
            core::ptr::copy_nonoverlapping([0xDEu8, 0xAD, 0xBE, 0xEF].as_ptr(), v1, 4);
            let mut readback = [0u8; 4];
            core::ptr::copy_nonoverlapping(v3, readback.as_mut_ptr(), 4);
            assert_eq!(readback, [0xDE, 0xAD, 0xBE, 0xEF]);
        }
        assert_eq!(k32_unmap_view_of_file(v1), 1);
        assert_eq!(k32_unmap_view_of_file(v3), 1);

        let mut missing_w = utf8_to_utf16le(r"Global\DoesNotExist_999");
        missing_w.push(0);
        assert_eq!(k32_open_file_mapping_w(0x0004, 0, missing_w.as_ptr()), 0);
        assert_eq!(super::try_get_current_last_error(), Some(2));

        // Mapping anonim wajib memakai memfd (`fd.is_some()`).
        let h_anon = k32_create_file_mapping_w(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_anon, 0);
        let anon_id = with_active_runtime(|s| match s.handles.get(Handle(h_anon)) {
            Some(windows_runtime::core::handle_table::HandleEntry::FileMapping(mid)) => Some(mid.0),
            _ => None,
        })
        .flatten();
        let Some(anon_mid) = anon_id else {
            panic!("expected FileMapping handle for anonymous mapping");
        };
        assert!(
            FILE_MAPPINGS
                .lock()
                .iter()
                .any(|r| r.id == anon_mid && r.fd.is_some())
        );
        let va = k32_map_view_of_file(h_anon, 0x0002, 0, 0, 4096);
        assert!(!va.is_null());
        // SAFETY: `va` dipetakan `PROT_READ | PROT_WRITE` sepanjang 4096 byte.
        unsafe {
            va.write(0x77);
            assert_eq!(va.read(), 0x77);
        }
        assert_eq!(k32_unmap_view_of_file(va), 1);

        let _ = super::win64_close_handle(h_anon);
        let _ = super::win64_close_handle(h3);
        let _ = super::win64_close_handle(h2);
        let _ = super::win64_close_handle(h1);
        let _ = crate::ipc::namespace::unlink_in_dir(&shm_dir, &shm_file);
        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, AT_REMOVEDIR);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, AT_REMOVEDIR);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, AT_REMOVEDIR);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, AT_REMOVEDIR);
        crate::ipc::namespace::set_active_ipc_root(&prev_root);
    }

    #[test]
    fn kernel32_set_handle_information_and_create_process_handle_list_collects_exact_specs() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        #[repr(C)]
        struct SecAttr {
            len: u32,
            pad: u32,
            sec_desc: u64,
            inherit: i32,
            pad2: i32,
        }
        let sa_inh = SecAttr {
            len: 24,
            pad: 0,
            sec_desc: 0,
            inherit: 1,
            pad2: 0,
        };
        let sa_ptr = core::ptr::from_ref(&sa_inh).cast::<u8>().cast_mut();
        let h_ev1 = super::win64_create_event_w(sa_ptr, 1, 0, core::ptr::null());
        let h_ev2 =
            super::win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        let h_shm = k32_create_file_mapping_w(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_ev1, 0);
        assert_ne!(h_ev2, 0);
        assert_ne!(h_shm, 0);
        assert_eq!(k32_set_handle_information(h_shm, 1, 1), 1);

        let all_specs = collect_inheritable_specs(None);
        assert!(all_specs.iter().any(|s| s.win32_handle == h_ev1));
        assert!(all_specs.iter().any(|s| s.win32_handle == h_shm));
        assert!(!all_specs.iter().any(|s| s.win32_handle == h_ev2));

        let filtered = collect_inheritable_specs(Some(&[h_ev1]));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].win32_handle, h_ev1);

        let _ = super::win64_close_handle(h_shm);
        let _ = super::win64_close_handle(h_ev2);
        let _ = super::win64_close_handle(h_ev1);
    }

    #[test]
    fn k32_terminate_process_rejects_invalid_handle_instead_of_killing_self() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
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
        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);
        assert_eq!(k32_terminate_process(0, 7), 0);
        assert_eq!(
            super::try_get_current_last_error(),
            Some(windows_runtime::core::nt_types::Win32Error::ERROR_INVALID_HANDLE.0)
        );
    }

    #[test]
    fn k32_get_native_system_info_sets_allocation_granularity_at_offset_40() {
        let mut info = [0xAAu8; 48];
        k32_get_native_system_info(info.as_mut_ptr());
        assert_eq!(u16::from_le_bytes([info[0], info[1]]), 9);
        assert_eq!(u32::from_le_bytes([info[4], info[5], info[6], info[7]]), 4096);
        assert_eq!(u32::from_le_bytes([info[32], info[33], info[34], info[35]]), 8);
        assert_eq!(u32::from_le_bytes([info[36], info[37], info[38], info[39]]), 8664);
        assert_eq!(u32::from_le_bytes([info[40], info[41], info[42], info[43]]), 65536);
    }

    #[test]
    fn k32_get_process_id_and_open_process_return_real_handles_and_target_pids() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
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

        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        let cur_pid = crate::platform::syscall::sys_getpid();
        assert_eq!(k32_get_process_id(Handle::CURRENT_PROCESS.0), cur_pid);
        assert_eq!(k32_get_process_id(0), 0);

        // OpenProcess(pid=0) wajib gagal (0), bukan pseudo-handle -1.
        assert_eq!(k32_open_process(0x0010_0451, 0, 0), 0);

        // OpenProcess(cur_pid) wajib mengembalikan handle asli != -1 agar CHECK_NE Chromium lulus.
        let h_self = k32_open_process(0x0010_0451, 0, cur_pid);
        assert_ne!(h_self, 0);
        assert_ne!(h_self, Handle::CURRENT_PROCESS.0);
        assert_eq!(k32_get_process_id(h_self), cur_pid);
        let mut exit_code = 0u32;
        assert_eq!(k32_get_exit_code_process(h_self, &mut exit_code), 1);
        assert_eq!(exit_code, crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE);
        assert_eq!(super::win64_close_handle(h_self), 1);

        // GetProcessId pada RemoteProcess handle wajib mengembalikan PID target, bukan PID sendiri.
        let remote_pid = cur_pid.wrapping_add(777);
        let h_remote = k32_open_process(0x0010_0451, 0, remote_pid);
        assert_ne!(h_remote, 0);
        assert_ne!(h_remote, Handle::CURRENT_PROCESS.0);
        assert_eq!(k32_get_process_id(h_remote), remote_pid);
        assert_eq!(super::win64_close_handle(h_remote), 1);
    }

    #[test]
    fn k32_get_exit_code_process_reports_still_active_for_synthetic_parent_and_live_remote_pid() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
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

        let mut state = super::tests::make_test_state_for_sibling();
        let mut parent_name = smallvec::SmallVec::<[u8; 64]>::new();
        parent_name.extend_from_slice(b"steam.exe");
        state.process_manager = crate::runtime::process_manager::ProcessManager::new(
            windows_runtime::CompatOptions {
                parent_process_name: Some(parent_name),
                ..windows_runtime::CompatOptions::default()
            },
        );
        let lock = crate::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        // Happy path 1: synthetic parent PID wajib melaporkan STILL_ACTIVE (259) agar watchdog anak tidak langsung keluar.
        let h_parent = k32_open_process(0x1000, 0, crate::runtime::process_manager::SYNTHETIC_PARENT_PID);
        assert_ne!(h_parent, 0);
        let mut code = 0u32;
        assert_eq!(
            k32_get_exit_code_process(h_parent, &mut code),
            1,
            "GetExitCodeProcess on synthetic parent must succeed"
        );
        assert_eq!(code, crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE);
        assert_eq!(super::win64_close_handle(h_parent), 1);

        // Happy path 2: PID sistem hidup (PID 1 / init) -> sys_kill(1, 0) Ok/EPERM -> STILL_ACTIVE.
        let h_init = k32_open_process(0x1000, 0, 1);
        assert_ne!(h_init, 0);
        code = 0;
        assert_eq!(k32_get_exit_code_process(h_init, &mut code), 1);
        assert_eq!(code, crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE);
        assert_eq!(super::win64_close_handle(h_init), 1);

        // Boundary path: PID yang sudah tidak ada (ESRCH) -> berhasil dengan exit code 0 (bukan STILL_ACTIVE).
        let h_dead = k32_open_process(0x1000, 0, u32::try_from(i32::MAX).unwrap_or(0x7FFF_FFFF));
        assert_ne!(h_dead, 0);
        code = crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE;
        assert_eq!(k32_get_exit_code_process(h_dead, &mut code), 1);
        assert_eq!(code, 0);
        assert_eq!(super::win64_close_handle(h_dead), 1);

        // Error path: pointer null dan handle tidak valid gagal.
        assert_eq!(k32_get_exit_code_process(u64::MAX, core::ptr::null_mut()), 0);
        assert_eq!(k32_get_exit_code_process(0xDEAD_BEEF, &mut code), 0);
    }

    #[test]
    fn k32_map_view_of_file_all_access_is_shared_while_copy_is_private() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = super::tests::make_test_state_for_sibling();
        let lock = crate::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        const FILE_MAP_COPY: u32 = 0x0001;
        const FILE_MAP_READ: u32 = 0x0004;
        const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;

        let h_map = k32_create_file_mapping_w(INVALID_HANDLE_VALUE, 0, 0x04, 0, 4096, core::ptr::null());
        assert_ne!(h_map, 0);

        let view_all = k32_map_view_of_file(h_map, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        let view_ro = k32_map_view_of_file(h_map, FILE_MAP_READ, 0, 0, 4096);
        let view_cow = k32_map_view_of_file(h_map, FILE_MAP_COPY, 0, 0, 4096);
        assert!(!view_all.is_null());
        assert!(!view_ro.is_null());
        assert!(!view_cow.is_null());

        // Menulis melalui FILE_MAP_ALL_ACCESS wajib tampak di view MAP_SHARED lain.
        // SAFETY: Ketiga view baru dipetakan sepanjang 4096 byte dari mapping yang sama.
        unsafe {
            view_all.cast::<u32>().write(0xCAFE_BABE);
            assert_eq!(
                view_ro.cast::<u32>().read(),
                0xCAFE_BABE,
                "FILE_MAP_ALL_ACCESS (0xF001F) must use MAP_SHARED, not MAP_PRIVATE"
            );
            // Menulis melalui FILE_MAP_COPY wajib bersifat copy-on-write (MAP_PRIVATE).
            view_cow.cast::<u32>().write(0x1122_3344);
            assert_eq!(view_cow.cast::<u32>().read(), 0x1122_3344);
            assert_eq!(view_ro.cast::<u32>().read(), 0xCAFE_BABE);
        }

        assert_eq!(k32_unmap_view_of_file(view_cow), 1);
        assert_eq!(k32_unmap_view_of_file(view_ro), 1);
        assert_eq!(k32_unmap_view_of_file(view_all), 1);
        assert_eq!(super::win64_close_handle(h_map), 1);
    }

    #[test]
    fn kernel32_system_time_to_file_time_and_tz_round_trip() {
        let Some(va_st2ft) = resolve_kernel32_ext_symbol("SystemTimeToFileTime") else {
            panic!("missing SystemTimeToFileTime");
        };
        let Some(va_ft2st) = resolve_kernel32_ext_symbol("FileTimeToSystemTime") else {
            panic!("missing FileTimeToSystemTime");
        };
        let Some(va_tz) = resolve_kernel32_ext_symbol("SystemTimeToTzSpecificLocalTime") else {
            panic!("missing SystemTimeToTzSpecificLocalTime");
        };
        // SAFETY: Ketiga alamat berasal dari `resolve_kernel32_ext_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let st2ft: extern "win64" fn(*const [u16; 8], *mut [u32; 2]) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va_st2ft.as_u64()).unwrap_or(0),
                ));
            let ft2st: extern "win64" fn(*const [u32; 2], *mut [u16; 8]) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va_ft2st.as_u64()).unwrap_or(0),
                ));
            let st2tz: extern "win64" fn(*const u8, *const [u16; 8], *mut [u16; 8]) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va_tz.as_u64()).unwrap_or(0),
                ));

            // 1970-01-01 00:00:00.000 UTC == 116444736000000000 (100ns)
            let epoch = [1970u16, 1, 4, 1, 0, 0, 0, 0];
            let mut ft = [0u32; 2];
            assert_eq!(st2ft(&epoch, &mut ft), 1);
            let ft_u64 = (u64::from(ft[1]) << 32) | u64::from(ft[0]);
            assert_eq!(ft_u64, 116_444_736_000_000_000);

            // Leap day 2024-02-29 12:34:56.789 round-trips cleanly.
            let leap = [2024u16, 2, 0, 29, 12, 34, 56, 789];
            assert_eq!(st2ft(&leap, &mut ft), 1);
            let mut back = [0u16; 8];
            assert_eq!(ft2st(&ft, &mut back), 1);
            assert_eq!((back[0], back[1], back[3], back[4], back[5], back[6], back[7]), (2024, 2, 29, 12, 34, 56, 789));

            // Invalid non-leap 2025-02-29 must fail with 0.
            let bad = [2025u16, 2, 0, 29, 0, 0, 0, 0];
            assert_eq!(st2ft(&bad, &mut ft), 0);

            // TZ conversion with NULL tz_info copies UTC cleanly.
            let mut local = [0u16; 8];
            assert_eq!(st2tz(core::ptr::null(), &leap, &mut local), 1);
            assert_eq!((local[0], local[1], local[3], local[4]), (2024, 2, 29, 12));
        }
    }

    #[test]
    fn kernel32_verify_version_info_evaluates_win10_hierarchical_and_rejects_nt4() {
        // VER_MINORVERSION=0x01, VER_MAJORVERSION=0x02, VER_BUILDNUMBER=0x04, VER_PLATFORMID=0x08
        // VER_EQUAL=1, VER_GREATER=2, VER_GREATER_EQUAL=3, VER_LESS_EQUAL=5
        let nt4_cond = k32_ver_set_condition_mask(
            k32_ver_set_condition_mask(
                k32_ver_set_condition_mask(0, 0x02, 1),
                0x01,
                1,
            ),
            0x08,
            1,
        );
        assert_ne!(nt4_cond, 0, "VerSetConditionMask must encode condition bits");

        // OSVERSIONINFOEXA: size=156, major=4, minor=0, build=0, platform=2 (NT 4.0)
        let mut nt4_info = [0u8; 156];
        nt4_info[0..4].copy_from_slice(&156u32.to_le_bytes());
        nt4_info[4..8].copy_from_slice(&4u32.to_le_bytes());
        nt4_info[8..12].copy_from_slice(&0u32.to_le_bytes());
        nt4_info[16..20].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            k32_verify_version_info(
                nt4_info.as_ptr().addr() as u64,
                0x02 | 0x01 | 0x08,
                nt4_cond,
            ),
            0,
            "Windows 10.0 must NOT match Windows NT 4.0 equality check"
        );

        // Windows 7+ check: >= (6, 1) on Windows 10.0 must succeed hierarchically (10 > 6 even though 0 < 1).
        let win7_cond = k32_ver_set_condition_mask(
            k32_ver_set_condition_mask(0, 0x02, 3),
            0x01,
            3,
        );
        let mut win7_info = [0u8; 284];
        win7_info[0..4].copy_from_slice(&284u32.to_le_bytes());
        win7_info[4..8].copy_from_slice(&6u32.to_le_bytes());
        win7_info[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            k32_verify_version_info(
                win7_info.as_ptr().addr() as u64,
                0x02 | 0x01,
                win7_cond,
            ),
            1,
            "Windows 10.0 must satisfy >= 6.1"
        );

        // Windows 11 build check: >= (10, 0, build 22000) must return 0 on build 19045.
        let win11_cond = k32_ver_set_condition_mask(win7_cond, 0x04, 3);
        let mut win11_info = [0u8; 284];
        win11_info[0..4].copy_from_slice(&284u32.to_le_bytes());
        win11_info[4..8].copy_from_slice(&10u32.to_le_bytes());
        win11_info[8..12].copy_from_slice(&0u32.to_le_bytes());
        win11_info[12..16].copy_from_slice(&22000u32.to_le_bytes());
        assert_eq!(
            k32_verify_version_info(
                win11_info.as_ptr().addr() as u64,
                0x02 | 0x01 | 0x04,
                win11_cond,
            ),
            0,
            "Windows 10.0.19045 must NOT satisfy build >= 22000"
        );
    }

    #[test]
    fn kernel32_set_env_value_overrides_and_returns_via_lookup_env_value() {
        set_env_value(b"DXVK_STATE_CACHE_PATH", br"C:\dxvk_cache");
        assert_eq!(
            lookup_env_value(b"dxvk_state_cache_path").as_deref(),
            Some(br"C:\dxvk_cache".as_slice())
        );
        set_env_value(b"DXVK_STATE_CACHE_PATH", br"C:\dxvk_cache_v2");
        assert_eq!(
            lookup_env_value(b"DXVK_STATE_CACHE_PATH").as_deref(),
            Some(br"C:\dxvk_cache_v2".as_slice())
        );
    }

    #[test]
    fn review_fix_query_full_process_image_name_rejects_invalid_handle() {
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = super::tests::make_test_state_for_sibling();
        let main_h = ModuleHandle(0x1_4000_0000);
        state.module_loader.modules_mut().insert(windows_runtime::ModuleEntry {
            handle: main_h,
            canonical_name: windows_runtime::normalize_ascii_lower("self.exe"),
            full_path_utf16: utf8_to_utf16le(r"D:\Self\self.exe"),
            image_size: 0x1000,
            ref_count: 1,
            tls_slot_index: None,
            origin: windows_runtime::ModuleOrigin::MappedImage,
            state: windows_runtime::ModuleInitState::Attached,
        });
        state.set_main_module(main_h);
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        let mut wbuf = [0u16; 128];
        let mut cap = 128u32;
        assert_eq!(
            super::k32_query_full_process_image_name_w(0xDEAD_BEEF, 0, wbuf.as_mut_ptr(), &mut cap),
            0,
            "QueryFullProcessImageNameW must reject invalid process handle"
        );
        assert_eq!(
            super::k32_k32_get_module_file_name_ex_w(0xDEAD_BEEF, 0, wbuf.as_mut_ptr(), 128),
            0,
            "K32GetModuleFileNameExW must reject invalid process handle"
        );
        let mut abuf = [0u8; 128];
        assert_eq!(
            super::k32_k32_get_module_file_name_ex_a(0xDEAD_BEEF, 0, abuf.as_mut_ptr(), 128),
            0,
            "K32GetModuleFileNameExA must reject invalid process handle"
        );
    }

