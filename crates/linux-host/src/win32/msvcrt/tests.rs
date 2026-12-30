// Copyright (c) budicuy by dolphin developer 2026
//! Unit test keluarga CRT (`msvcrt`, UCRT, `vcruntime140`, `msvcp140`, `concrt140`).

mod msvcrt_tests {
    use super::super::*;
    
    #[test]
    fn msvcrt_wcsicmp_compares_ascii_case_insensitively() {
        let a: [u16; 6] = [b'H'.into(), b'e'.into(), b'L'.into(), b'l'.into(), b'o'.into(), 0];
        let b: [u16; 6] = [b'h'.into(), b'E'.into(), b'l'.into(), b'L'.into(), b'O'.into(), 0];
        let c: [u16; 6] = [b'w'.into(), b'o'.into(), b'r'.into(), b'l'.into(), b'd'.into(), 0];
        assert_eq!(compare_wcsicmp(a.as_ptr(), b.as_ptr()), 0);
        assert!(compare_wcsicmp(a.as_ptr(), c.as_ptr()) < 0);
    }
    
    #[test]
    fn msvcrt_aligned_malloc_rejects_zero_and_non_power_of_two_alignment() {
        set_crt_errno(0);
        assert!(msvcrt_aligned_malloc(64, 0).is_null());
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), CRT_EINVAL);
        set_crt_errno(0);
        assert!(msvcrt_aligned_malloc(64, 48).is_null());
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), CRT_EINVAL);
    }
    
    #[test]
    fn msvcrt_aligned_malloc_and_free_honors_sixty_four_byte_alignment() {
        let ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("expected ThreadContext: {err:?}"),
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            SmallVec::new(),
            crate::win32::kernel32::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            crate::platform::filesystem::HostFilesystem::new(b"/tmp"),
            crate::win32::kernel32::common_trap_stub_address(),
        );
        let state = crate::win32::kernel32::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::runtime::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let _ = ctx;
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
    
        let ptr = msvcrt_aligned_malloc(128, 64);
        assert!(!ptr.is_null());
        assert_eq!(ptr.addr() % 64, 0);
        msvcrt_aligned_free(ptr);
    }
    
    #[test]
    fn msvcrt_api_handler_address_covers_all_seventy_six_msvcrt_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in SymbolRegistry::dxvk_prep().entries() {
            if entry.library == "msvcrt.dll" {
                let Some(addr) = handler_address(entry.id) else {
                    panic!("missing msvcrt handler for {}", entry.name);
                };
                assert_ne!(addr.as_u64(), 0);
                assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
                seen.push(addr);
            }
        }
        assert_eq!(seen.len(), 76);
    }
    
    #[test]
    fn msvcrt_api_memmove_handles_overlapping_buffers_and_strtoul_parses_hex_and_overflow() {
        let mut buf = *b"abcdefg\0";
        // SAFETY: Rentang sumber [0..5] dan tujuan [2..7] tumpang tindih di dalam `buf`.
        unsafe {
            msvcrt_memmove(buf.as_mut_ptr().add(2), buf.as_ptr(), 5);
        }
        assert_eq!(&buf[..7], b"ababcde");
    
        let mut end = core::ptr::null::<u8>();
        assert_eq!(
            msvcrt_strtoul(c"0x2A!".as_ptr().cast::<u8>(), &mut end, 0),
            42
        );
        // SAFETY: `end` menunjuk ke byte `'!'` di dalam string literal input.
        assert_eq!(unsafe { *end }, b'!');
        assert_eq!(
            msvcrt_strtoui64(
                c"999999999999999999999999".as_ptr().cast::<u8>(),
                core::ptr::null_mut(),
                10
            ),
            u64::MAX
        );
        set_crt_errno(0);
        assert_eq!(
            msvcrt_strtoul(c"0x100000000".as_ptr().cast::<u8>(), core::ptr::null_mut(), 0),
            u32::MAX
        );
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), 34);
        assert_eq!(
            msvcrt_strtoul(c"-2".as_ptr().cast::<u8>(), core::ptr::null_mut(), 10),
            u32::MAX - 1
        );
        set_crt_errno(0);
        assert_eq!(
            msvcrt_strtoul(c"10".as_ptr().cast::<u8>(), core::ptr::null_mut(), -5),
            0
        );
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), CRT_EINVAL);
    
        let formatted = format_minimal_bytes(b"val=%d hex=0x%x %%", &[42, 0xAB]);
        assert_eq!(formatted.as_slice(), b"val=42 hex=0xab %");
        assert_eq!(core::mem::size_of::<CrtLconv>(), 152);
    }
    
    #[test]
    fn msvcrt_api_malloc_realloc_aligned_64_roundtrip_on_slab_heap() {
        use crate::runtime::sync_primitives::FutexLock;
        use crate::win32::kernel32::ActiveRuntimeGuard;
        use crate::win32::kernel32::tests::{ACTIVE_RUNTIME_TEST_LOCK, make_test_state_for_sibling};
    
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&state);
    
        // Uji malloc + realloc + free pada slab heap terpisah (O(1) tanpa crt_allocs).
        let p = msvcrt_malloc(100);
        assert!(!p.is_null());
        // SAFETY: `p` valid sepanjang 100 byte.
        unsafe {
            core::ptr::write_bytes(p, 0x3C, 100);
        }
        let p2 = msvcrt_realloc(p, 512);
        assert!(!p2.is_null());
        // SAFETY: 100 byte awal wajib terpelihara setelah realloc.
        unsafe {
            assert_eq!(p2.read(), 0x3C);
            assert_eq!(p2.add(99).read(), 0x3C);
        }
        msvcrt_free(p2);
    
        // Uji _aligned_malloc(128, 64) dan _aligned_free O(1).
        let pa = msvcrt_aligned_malloc(128, 64);
        assert!(!pa.is_null());
        assert_eq!(pa.addr() % 64, 0, "_aligned_malloc must honor 64-byte alignment");
        // SAFETY: `pa` writable sepanjang 128 byte.
        unsafe {
            core::ptr::write_bytes(pa, 0xAB, 128);
            assert_eq!(pa.add(127).read(), 0xAB);
        }
        msvcrt_aligned_free(pa);
    
        // Pastikan pool heap aktif mencatat reuse O(1) dan tidak bergantung pada `crt_allocs`.
        let r1 = msvcrt_malloc(48);
        msvcrt_free(r1);
        let r2 = msvcrt_malloc(48);
        assert_eq!(r2, r1, "msvcrt malloc/free must reuse O(1) slab slot");
        msvcrt_free(r2);
    }
    
}

mod crt_plugins_tests {
    use crate::runtime::sync_primitives::FutexLock;
    use super::super::*;
    use super::super::ucrt::*;
    use super::super::vcruntime::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use windows_runtime::symbols::SymbolRegistry;
    
    
    static ONEXIT_HIT: AtomicU32 = AtomicU32::new(0);
    
    extern "win64" fn onexit_probe_a() -> i32 {
        ONEXIT_HIT.store(ONEXIT_HIT.load(Ordering::Relaxed) * 10 + 1, Ordering::Relaxed);
        0
    }
    
    extern "win64" fn onexit_probe_b() -> i32 {
        ONEXIT_HIT.store(ONEXIT_HIT.load(Ordering::Relaxed) * 10 + 2, Ordering::Relaxed);
        0
    }
    
    #[test]
    fn crt_ext_resolves_all_ucrt_vcruntime_msvcp_concrt_and_executes_math_onexit() {
        let reg = SymbolRegistry::crt_plugins();
        let mut ucrt_count = 0usize;
        let mut vcr_count = 0usize;
        let mut msvcp_count = 0usize;
        let mut concrt_count = 0usize;
        for entry in reg.entries() {
            match entry.library {
                "msvcrt.dll" => {
                    if let Some(addr) = resolve_ucrt_symbol(entry.name) {
                        assert_ne!(addr.as_u64(), 0);
                        ucrt_count += 1;
                    }
                }
                "vcruntime140.dll" => {
                    let Some(addr) = resolve_vcruntime140_symbol(SymbolLookup::Name(entry.name)) else {
                        panic!("missing vcruntime140 symbol {}", entry.name);
                    };
                    assert_ne!(addr.as_u64(), 0);
                    vcr_count += 1;
                }
                "msvcp140.dll" => {
                    let Some(addr) = resolve_msvcp140_symbol(SymbolLookup::Name(entry.name)) else {
                        panic!("missing msvcp140 symbol {}", entry.name);
                    };
                    assert_ne!(addr.as_u64(), 0);
                    msvcp_count += 1;
                }
                "concrt140.dll" => {
                    let Some(addr) = resolve_concrt140_symbol(SymbolLookup::Name(entry.name)) else {
                        panic!("missing concrt140 symbol {}", entry.name);
                    };
                    assert_ne!(addr.as_u64(), 0);
                    concrt_count += 1;
                }
                _ => {}
            }
        }
        assert_eq!(ucrt_count, 36);
        assert_eq!(vcr_count, 15);
        assert_eq!(msvcp_count, 118);
        assert_eq!(concrt_count, 6);
    
        assert_eq!(ucrt_atoi(c"  -42abc".as_ptr().cast::<u8>()), -42);
        assert_eq!(ucrt_atoi(core::ptr::null()), 0);
        assert!((ucrt_atof(c"3.5".as_ptr().cast::<u8>()) - 3.5).abs() < 1e-9);
        assert!((ucrt_atof(c"-1.25e2".as_ptr().cast::<u8>()) + 125.0).abs() < 1e-9);
        assert_eq!(ucrt_sqrt(9.0), 3.0);
        assert_eq!(ucrt_sqrtf(16.0), 4.0);
        assert!(ucrt_sin(0.0).abs() < 1e-9);
        assert!((ucrt_cos(0.0) - 1.0).abs() < 1e-9);
        assert!((ucrt_atan2(1.0, 1.0) - core::f64::consts::FRAC_PI_4).abs() < 1e-6);
        assert!((ucrt_acosf(1.0)).abs() < 1e-5);
        let mut ipart = 0.0f64;
        let frac = ucrt_modf(-3.75, &mut ipart);
        assert_eq!(ipart, -3.0);
        assert!((frac + 0.75).abs() < 1e-9);
    
        // Uji null-safety & urutan LIFO onexit table.
        assert_eq!(ucrt_initialize_onexit_table(core::ptr::null_mut()), -1);
        assert_eq!(ucrt_register_onexit_function(core::ptr::null_mut(), 0), -1);
        assert_eq!(ucrt_execute_onexit_table(core::ptr::null_mut()), -1);
        ONEXIT_HIT.store(0, Ordering::Relaxed);
        let mut table = OnexitTableLayout::default();
        assert_eq!(ucrt_initialize_onexit_table(&mut table), 0);
        assert_eq!(
            ucrt_register_onexit_function(
                &mut table,
                u64::try_from((onexit_probe_a as *const ()).addr()).unwrap_or(0)
            ),
            0
        );
        assert_eq!(
            ucrt_register_onexit_function(
                &mut table,
                u64::try_from((onexit_probe_b as *const ()).addr()).unwrap_or(0)
            ),
            0
        );
        assert_eq!(ucrt_execute_onexit_table(&mut table), 0);
        assert_eq!(ONEXIT_HIT.load(Ordering::Relaxed), 21);
    
        // Uji resolusi melalui `resolve_vcruntime140_symbol` (termasuk `noreturn` & `_DecoratedName`).
        let mut buf = [0u8; 8];
        msvcrt_memset(buf.as_mut_ptr(), 0x5A, 8);
        assert_eq!(buf, [0x5Au8; 8]);
        let src = [1u8, 2, 3, 4];
        msvcrt_memcpy(buf.as_mut_ptr(), src.as_ptr(), 4);
        assert_eq!(msvcrt_memcmp(buf.as_ptr(), src.as_ptr(), 4), 0);
    }
    
    #[test]
    fn crt_ext_review_fixes_fd_isolation_vsprintf_bound_type_info_and_fseek_pushback() {
        // Finding #1: `_close(4)` tidak boleh menutup FD host arbitrer; `_open_osfhandle` hanya menerima HandleEntry::File valid.
        let (read_fd, write_fd) = match crate::platform::syscall::sys_pipe2(crate::platform::syscall::O_CLOEXEC) {
            Ok(fds) => fds,
            Err(err) => panic!("pipe2 failed: {err:?}"),
        };
        assert_eq!(ucrt_close(read_fd.as_raw()), -1);
        assert_eq!(crate::platform::syscall::sys_write(write_fd, b"x"), Ok(1));
        let mut probe = [0u8; 1];
        assert_eq!(crate::platform::syscall::sys_read(read_fd, &mut probe), Ok(1));
        assert_eq!(probe[0], b'x');
        let _ = crate::platform::syscall::sys_close(read_fd);
        let _ = crate::platform::syscall::sys_close(write_fd);
        assert_eq!(ucrt_open_osfhandle(-1, 0), -1);
        assert_eq!(ucrt_open_osfhandle(0, 0), -1);
    
        // Finding #1 (jalur kepemilikan sah): `_open_osfhandle` memindahkan kepemilikan dari HandleTable ke tabel CRT.
        let ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            SmallVec::new(),
            crate::win32::kernel32::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            crate::platform::filesystem::HostFilesystem::new(b"/tmp"),
            crate::win32::kernel32::common_trap_stub_address(),
        );
        let state = crate::win32::kernel32::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::runtime::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let lock = FutexLock::new(state);
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
    
        let (p_read, p_write) = match crate::platform::syscall::sys_pipe2(crate::platform::syscall::O_CLOEXEC) {
            Ok(fds) => fds,
            Err(err) => panic!("pipe2 failed: {err:?}"),
        };
        let Some(win_handle) = lock.lock().handles.insert(
            windows_runtime::core::handle_table::HandleEntry::File(
                windows_runtime::core::nt_types::FileDescriptorRaw(p_read.as_raw()),
            ),
        ) else {
            panic!("failed to insert test handle");
        };
        let crt_fd = ucrt_open_osfhandle(i64::from_ne_bytes(win_handle.0.to_ne_bytes()), 0);
        assert!(crt_fd >= 3);
        assert!(lock.lock().handles.get(win_handle).is_none());
        assert_eq!(ucrt_close(crt_fd), 0);
        // Double-close wajib gagal aman dengan -1.
        assert_eq!(ucrt_close(crt_fd), -1);
        let _ = crate::platform::syscall::sys_close(p_write);
    
        // Finding #4: `count_format_args` hanya menghitung argumen yang benar-benar dikonsumsi.
        assert_eq!(super::super::count_format_args(b"hello %% world"), 0);
        assert_eq!(super::super::count_format_args(b"a=%d b=%lld c=%s"), 3);
        let mut out = [0u8; 32];
        assert_eq!(
            ucrt_stdio_common_vsprintf(
                0,
                out.as_mut_ptr(),
                32,
                c"literal %%".as_ptr().cast::<u8>(),
                core::ptr::null(),
                core::ptr::null(),
            ),
            9
        );
        assert_eq!(&out[..9], b"literal %");
    
        // Finding #6: `__std_type_info_compare` membandingkan `_DecoratedName + 1` (offset 9).
        #[repr(C)]
        struct FakeTypeInfo {
            undecorated: u64,
            decorated: [u8; 16],
        }
        let t1 = FakeTypeInfo {
            undecorated: 0,
            decorated: *b"?AVFoo@@\0\0\0\0\0\0\0\0",
        };
        let t2 = FakeTypeInfo {
            undecorated: 0,
            decorated: *b"?AVFoo@@\0\0\0\0\0\0\0\0",
        };
        let t3 = FakeTypeInfo {
            undecorated: 0,
            decorated: *b"?AVBar@@\0\0\0\0\0\0\0\0",
        };
        assert_eq!(
            vcr_std_type_info_compare(
                core::ptr::addr_of!(t1).cast::<u8>(),
                core::ptr::addr_of!(t2).cast::<u8>(),
            ),
            0
        );
        assert!(
            vcr_std_type_info_compare(
                core::ptr::addr_of!(t1).cast::<u8>(),
                core::ptr::addr_of!(t3).cast::<u8>(),
            ) > 0
        );
    
        // Finding #7: `ucrt_fseeki64` wajib mereset `pushback`/`pushback_w`.
        let tmp_path = c"/tmp/win64_ucrt_fseek_probe.bin";
        let fd = match crate::platform::syscall::sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            tmp_path.to_bytes_with_nul(),
            crate::platform::syscall::O_CLOEXEC
                | crate::platform::syscall::O_RDWR
                | crate::platform::syscall::O_CREAT
                | crate::platform::syscall::O_TRUNC,
            0o644,
        ) {
            Ok(f) => f,
            Err(err) => panic!("open temp file failed: {err:?}"),
        };
        assert_eq!(crate::platform::syscall::sys_write(fd, b"ABC"), Ok(3));
        let mut fake_file = CrtFile {
            fd,
            open: true,
            pushback: i32::from(b'Z'),
            pushback_w: i32::from(b'Z'),
            reserved: [0; 32],
        };
        let file_ptr = core::ptr::from_mut(&mut fake_file);
        let nn = match core::ptr::NonNull::new(file_ptr) {
            Some(p) => p,
            None => panic!("non-null stack pointer"),
        };
        lock.lock().crt_files.push(nn);
        assert_eq!(ucrt_fseeki64(file_ptr, 0, 0), 0);
        assert_eq!(fake_file.pushback, -1);
        assert_eq!(fake_file.pushback_w, -1);
        assert_eq!(ucrt_fgetc(file_ptr), i32::from(b'A'));
        lock.lock().crt_files.retain(|p| p.as_ptr() != file_ptr);
        let _ = crate::platform::syscall::sys_close(fd);
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            tmp_path.to_bytes_with_nul(),
            0,
        );
    }
    
}
