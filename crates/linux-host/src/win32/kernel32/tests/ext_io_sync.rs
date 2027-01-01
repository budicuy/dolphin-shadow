// Copyright (c) budicuy by dolphin developer 2026
//! Unit test file mapping, handle inheritance, `CreateProcess`, `OpenProcess`, waktu, dan `VerifyVersionInfo`.

use super::*;


    #[test]
    fn k32_ro_initialize_sets_teb_reserved_for_ole_mta_flags() {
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

        let Some(ro_init_va) = resolve_kernel32_ext_symbol("RoInitialize") else {
            panic!("RoInitialize must resolve");
        };
        let Some(ro_uninit_va) = resolve_kernel32_ext_symbol("RoUninitialize") else {
            panic!("RoUninitialize must resolve");
        };
        // SAFETY: `RoInitialize` dan `RoUninitialize` memakai ABI `extern "win64"`.
        let ro_init: extern "win64" fn(u32) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ro_init_va.as_u64()).unwrap_or(0),
            ))
        };
        // SAFETY: `RoUninitialize` memakai ABI `extern "win64" fn()`.
        let ro_uninit: extern "win64" fn() = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ro_uninit_va.as_u64()).unwrap_or(0),
            ))
        };

        assert_eq!(ro_init(1), 0); // RO_INIT_MULTITHREADED
        let tls_ptr = thread_ctx.get_reserved_for_ole();
        assert_ne!(
            tls_ptr, 0,
            "kernel32!RoInitialize(RO_INIT_MULTITHREADED) must populate TEB->ReservedForOle (gs:[0x1758])"
        );
        // SAFETY: `tls_ptr` menunjuk `OleTlsData` valid minimal 0x28 byte.
        let flags = unsafe {
            core::ptr::with_exposed_provenance::<u32>(usize::try_from(tls_ptr + 0x14).unwrap_or(0))
                .read_unaligned()
        };
        assert_eq!(flags & 0x140, 0x140);
        ro_uninit();
        assert_eq!(thread_ctx.get_reserved_for_ole(), 0);
    }

    #[test]
    fn named_semaphore_create_open_release_and_wait() {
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

        const ERROR_FILE_NOT_FOUND: u32 = 2;
        const ERROR_ALREADY_EXISTS: u32 = 183;
        const ERROR_TOO_MANY_POSTS: u32 = 298;
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT: u32 = 0x102;

        let pid = crate::platform::syscall::sys_getpid();
        let ipc_root_str = alloc::format!("/tmp/ds_sem_test_{pid}");
        let ipc_root = ipc_root_str.as_bytes();
        let prev_root = crate::ipc::namespace::active_ipc_root();
        crate::ipc::namespace::set_active_ipc_root(ipc_root);
        assert!(crate::ipc::namespace::ensure_ipc_subdirs(ipc_root).is_ok());

        let name = alloc::format!("Local\\RuntimeSemTest_{pid}");
        let mut name_w = windows_runtime::core::unicode::utf8_to_utf16le(&name);
        name_w.push(0);
        let missing_name = alloc::format!("Local\\RuntimeSemMissing_{pid}");
        let mut missing_w = windows_runtime::core::unicode::utf8_to_utf16le(&missing_name);
        missing_w.push(0);

        let Some(open_va) = resolve_kernel32_ext_symbol("OpenSemaphoreW") else {
            panic!("OpenSemaphoreW must resolve");
        };
        // SAFETY: `OpenSemaphoreW` adalah fungsi ABI `extern "win64" fn(u32, i32, *const u16) -> u64`.
        let open_sem_w: extern "win64" fn(u32, i32, *const u16) -> u64 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(open_va.as_u64()).unwrap_or(0),
            ))
        };

        assert_eq!(open_sem_w(0x001F_0003, 0, missing_w.as_ptr()), 0);
        assert_eq!(super::get_current_last_error(), ERROR_FILE_NOT_FOUND);

        let h1 = super::sync::win64_create_semaphore_w(core::ptr::null_mut(), 1, 3, name_w.as_ptr());
        assert_ne!(h1, 0);
        assert_eq!(super::get_current_last_error(), 0);

        let h2 = super::sync::win64_create_semaphore_w(core::ptr::null_mut(), 0, 3, name_w.as_ptr());
        assert_ne!(h2, 0);
        assert_eq!(super::get_current_last_error(), ERROR_ALREADY_EXISTS);

        let h_open = open_sem_w(0x001F_0003, 0, name_w.as_ptr());
        assert_ne!(h_open, 0, "OpenSemaphoreW must open existing named semaphore");
        assert_eq!(super::get_current_last_error(), 0);

        assert_eq!(super::win64_wait_for_single_object(h_open, 0), WAIT_OBJECT_0);
        assert_eq!(super::win64_wait_for_single_object(h1, 0), WAIT_TIMEOUT);

        let mut prev: i32 = -1;
        assert_eq!(super::win64_release_semaphore(h2, 2, &raw mut prev), 1);
        assert_eq!(prev, 0);

        assert_eq!(super::win64_release_semaphore(h2, 2, &raw mut prev), 0);
        assert_eq!(super::get_current_last_error(), ERROR_TOO_MANY_POSTS);

        assert_eq!(super::win64_wait_for_single_object(h_open, 0), WAIT_OBJECT_0);
        assert_eq!(super::win64_wait_for_single_object(h_open, 0), WAIT_OBJECT_0);
        assert_eq!(super::win64_wait_for_single_object(h_open, 0), WAIT_TIMEOUT);

        assert_eq!(super::win64_close_handle(h_open), 1);
        assert_eq!(super::win64_close_handle(h2), 1);
        assert_eq!(super::win64_close_handle(h1), 1);

        crate::ipc::namespace::set_active_ipc_root(&prev_root);
        let shm_path = alloc::format!("{ipc_root_str}/shm/sem_{:016x}\0",
            crate::ipc::namespace::normalize_ipc_object_hash(&name));
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            shm_path.as_bytes(),
            0,
        );
        for sub in ["/pipes\0", "/shm\0", "/proc\0", "/dev\0", "\0"] {
            let p = alloc::format!("{ipc_root_str}{sub}");
            let _ = crate::platform::syscall::sys_unlinkat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                p.as_bytes(),
                0x200, // AT_REMOVEDIR
            );
        }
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

    #[test]
    fn critical_section_debug_info_stays_non_null_and_unique_past_512() {
        const RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO: u32 = 0x1000_0000;
        let mut sections = alloc::vec::Vec::with_capacity(520);
        let mut seen = alloc::collections::BTreeSet::new();
        for _ in 0..520 {
            // SAFETY: `CriticalSectionLayout` is POD (`#[repr(C)]` integers/atomics), all-zeros is valid.
            let mut cs: CriticalSectionLayout =
                unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
            assert_eq!(
                super::ext_types::k32_init_cs_ex(
                    &mut cs,
                    0,
                    RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO,
                ),
                1
            );
            assert_ne!(
                cs.debug_info, 0,
                "FORCE_DEBUG_INFO must always provide non-null DebugInfo even past 512 live sections"
            );
            assert!(
                seen.insert(cs.debug_info),
                "live CRITICAL_SECTION DebugInfo pointers must never alias"
            );
            // SAFETY: `cs.debug_info` must point to a writable 64-byte debug info slot (msvcp140 writes +0x28).
            unsafe {
                let p = core::ptr::with_exposed_provenance_mut::<u64>(
                    usize::try_from(cs.debug_info + 0x28).unwrap_or(0),
                );
                p.write_unaligned(0xCAFE_BABE);
            }
            sections.push(cs);
        }
        for cs in &mut sections {
            super::sync::win64_delete_critical_section(cs);
        }
    }

