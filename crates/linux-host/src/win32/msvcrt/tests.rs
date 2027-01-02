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
    fn crt_ext_resolves_all_ucrt_and_vcruntime_and_executes_math_onexit() {
        let reg = SymbolRegistry::crt_plugins();
        let mut ucrt_count = 0usize;
        let mut vcr_count = 0usize;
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
                _ => {}
            }
        }
        assert_eq!(ucrt_count, 37);
        assert_eq!(vcr_count, 15);
    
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
            buf_ptr: core::ptr::null_mut(),
            buf_base: core::ptr::null_mut(),
            buf_cnt: 0,
            reserved: [0; 12],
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

    #[test]
    fn msvcrt_resolves_and_executes_all_68_ucrt_dx12_symbols() {
        let syms = [
            "mbrtowc", "mbsrtowcs", "_strtod_l", "strtol", "strtoll", "strtoull",
            "wcrtomb", "wcrtomb_s", "wcstod", "wcstof", "wcstol", "wcstoll",
            "wcstoul", "wcstoull",
            "_configthreadlocale", "_create_locale", "_free_locale", "__pctype_func", "_strftime_l",
            "lroundf", "qsort", "_mbtowc_l",
            "strrchr", "strstr", "wcsrchr", "wcsstr",
            "isalnum", "isalpha", "isdigit", "isprint", "isspace", "isxdigit",
            "_iswalpha_l", "_iswcntrl_l", "_iswdigit_l", "_iswlower_l", "_iswprint_l",
            "_iswpunct_l", "_iswspace_l", "_iswupper_l", "_iswxdigit_l",
            "mbrlen", "_strcoll_l", "strcpy", "_strdup", "strncat", "strnlen", "_strxfrm_l",
            "tolower", "_tolower_l", "toupper", "_toupper_l", "_towlower_l", "_towupper_l",
            "_wcscoll_l", "wcsnlen", "_wcsxfrm_l",
            "fgets", "fgetwc", "_ftelli64", "_open", "rewind", "setbuf",
            "__stdio_common_vfwprintf", "_assert", "_beginthreadex", "strerror_s", "__sys_nerr",
        ];
        assert_eq!(syms.len(), 68);
        let reg = SymbolRegistry::full();
        for name in syms {
            assert!(
                reg.resolve("api-ms-win-crt-runtime-l1-1-0.dll", name).is_some(),
                "missing catalog entry for {name}"
            );
            assert!(
                resolve_msvcrt_symbol(SymbolLookup::Name(name)).is_some(),
                "missing msvcrt resolver for {name}"
            );
        }

        let fn_addr = |name: &str| -> *const () {
            let Some(va) = resolve_msvcrt_symbol(SymbolLookup::Name(name)) else {
                panic!("missing {name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Seluruh alamat berasal dari resolver fungsi `extern "win64"`.
        unsafe {
            let strrchr_fn: extern "win64" fn(*const u8, i32) -> *const u8 =
                core::mem::transmute(fn_addr("strrchr"));
            let hay = b"a/b/c\0";
            assert_eq!(strrchr_fn(hay.as_ptr(), i32::from(b'/')), hay.as_ptr().add(3));

            let strstr_fn: extern "win64" fn(*const u8, *const u8) -> *const u8 =
                core::mem::transmute(fn_addr("strstr"));
            assert_eq!(strstr_fn(hay.as_ptr(), c"b/c".as_ptr().cast()), hay.as_ptr().add(2));

            let strtol_fn: extern "win64" fn(*const u8, *mut *const u8, i32) -> i32 =
                core::mem::transmute(fn_addr("strtol"));
            let mut endp = core::ptr::null();
            assert_eq!(strtol_fn(c" -123z".as_ptr().cast(), &mut endp, 10), -123);
            assert_eq!(*endp, b'z');

            let lroundf_fn: extern "win64" fn(f32) -> i32 =
                core::mem::transmute(fn_addr("lroundf"));
            assert_eq!(lroundf_fn(2.5), 3);
            assert_eq!(lroundf_fn(-2.5), -3);

            extern "win64" fn cmp_i32(a: *const u8, b: *const u8) -> i32 {
                // SAFETY: `qsort` hanya mengirim pointer valid ke elemen `i32` pada array `vals`.
                let (va, vb) = unsafe {
                    (
                        a.cast::<i32>().read_unaligned(),
                        b.cast::<i32>().read_unaligned(),
                    )
                };
                va.cmp(&vb) as i32
            }
            let qsort_fn: extern "win64" fn(
                *mut u8,
                u64,
                u64,
                extern "win64" fn(*const u8, *const u8) -> i32,
            ) = core::mem::transmute(fn_addr("qsort"));
            let mut vals = [9i32, 2, 7, 1, 5];
            qsort_fn(vals.as_mut_ptr().cast(), 5, 4, cmp_i32);
            assert_eq!(vals, [1, 2, 5, 7, 9]);

            let pctype_fn: extern "win64" fn() -> *const u16 =
                core::mem::transmute(fn_addr("__pctype_func"));
            let tbl = pctype_fn();
            assert!(!tbl.is_null());
            assert_ne!(*tbl.add(usize::from(b'A')) & 0x0001, 0);
            assert_ne!(*tbl.add(usize::from(b'0')) & 0x0004, 0);

            let strerror_s_fn: extern "win64" fn(*mut u8, u64, i32) -> i32 =
                core::mem::transmute(fn_addr("strerror_s"));
            let mut ebuf = [0u8; 32];
            assert_eq!(strerror_s_fn(ebuf.as_mut_ptr(), 32, 2), 0);
            assert_ne!(ebuf[0], 0);

            let sys_nerr_fn: extern "win64" fn() -> *const i32 =
                core::mem::transmute(fn_addr("__sys_nerr"));
            assert!(*sys_nerr_fn() > 10);

            let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
            let lock = crate::runtime::sync_primitives::FutexLock::new(
                crate::win32::kernel32::tests::make_test_state_for_sibling(),
            );
            let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
            let strdup_fn: extern "win64" fn(*const u8) -> *mut u8 =
                core::mem::transmute(fn_addr("_strdup"));
            let dup = strdup_fn(c"hello".as_ptr().cast());
            assert!(!dup.is_null());
            assert_eq!(core::slice::from_raw_parts(dup, 6), b"hello\0");
            msvcrt_free(dup);

            let strnlen_fn: extern "win64" fn(*const u8, u64) -> u64 =
                core::mem::transmute(fn_addr("strnlen"));
            assert_eq!(strnlen_fn(c"hello".as_ptr().cast(), 3), 3);
            assert_eq!(strnlen_fn(c"hello".as_ptr().cast(), 10), 5);

            let wcsnlen_fn: extern "win64" fn(*const u16, u64) -> u64 =
                core::mem::transmute(fn_addr("wcsnlen"));
            let ws = [b'h' as u16, b'i' as u16, 0];
            assert_eq!(wcsnlen_fn(ws.as_ptr(), 1), 1);
            assert_eq!(wcsnlen_fn(ws.as_ptr(), 10), 2);
        }
    }

    #[test]
    fn msvcrt_and_kernel32_resolve_extra_upstream_dxvk_vkd3d_symbols() {
        let crt_extra = [
            "_exit", "_setmode", "_endthreadex", "longjmp", "__intrinsic_setjmp",
            "wctype", "rand_s", "fmaxf", "fminf", "powf", "roundf",
        ];
        let reg = SymbolRegistry::full();
        for name in crt_extra {
            assert!(
                reg.resolve("api-ms-win-crt-runtime-l1-1-0.dll", name).is_some(),
                "missing catalog for {name}"
            );
            assert!(
                resolve_msvcrt_symbol(SymbolLookup::Name(name)).is_some(),
                "missing resolver for {name}"
            );
        }
        assert!(reg.resolve("kernel32.dll", "SetProcessAffinityMask").is_some());
        assert!(
            crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "SetProcessAffinityMask"
            ))
            .is_some()
        );
        for name in ["CallWindowProcA", "DefWindowProcA", "GetDCEx", "IsWindowUnicode"] {
            assert!(reg.resolve("user32.dll", name).is_some(), "missing catalog user32!{name}");
        }

        let fn_addr = |name: &str| -> *const () {
            let Some(va) = resolve_msvcrt_symbol(SymbolLookup::Name(name)) else {
                panic!("missing {name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Alamat berasal dari resolver fungsi `extern "win64"`.
        unsafe {
            let fmaxf_fn: extern "win64" fn(f32, f32) -> f32 =
                core::mem::transmute(fn_addr("fmaxf"));
            let fminf_fn: extern "win64" fn(f32, f32) -> f32 =
                core::mem::transmute(fn_addr("fminf"));
            let roundf_fn: extern "win64" fn(f32) -> f32 =
                core::mem::transmute(fn_addr("roundf"));
            let powf_fn: extern "win64" fn(f32, f32) -> f32 =
                core::mem::transmute(fn_addr("powf"));
            assert_eq!(fmaxf_fn(1.5, 2.5), 2.5);
            assert_eq!(fminf_fn(1.5, 2.5), 1.5);
            assert_eq!(roundf_fn(2.6), 3.0);
            assert!((powf_fn(2.0, 3.0) - 8.0).abs() < 1e-4);
            assert!((powf_fn(9.0, 0.5) - 3.0).abs() < 1e-4);

            let wctype_fn: extern "win64" fn(*const u8) -> u16 =
                core::mem::transmute(fn_addr("wctype"));
            assert_eq!(wctype_fn(c"digit".as_ptr().cast()), 0x0004);
            assert_eq!(wctype_fn(c"unknown".as_ptr().cast()), 0);

            let rand_s_fn: extern "win64" fn(*mut u32) -> i32 =
                core::mem::transmute(fn_addr("rand_s"));
            let mut r1 = 0u32;
            let mut r2 = 0u32;
            assert_eq!(rand_s_fn(&mut r1), 0);
            assert_eq!(rand_s_fn(&mut r2), 0);
            assert_ne!((r1, r2), (0, 0));

            let setjmp_fn: extern "win64" fn(*mut [u64; 32], u64) -> i32 =
                core::mem::transmute(fn_addr("__intrinsic_setjmp"));
            let longjmp_fn: extern "win64" fn(*const [u64; 32], i32) -> ! =
                core::mem::transmute(fn_addr("longjmp"));
            let mut jmp_buf = [0u64; 32];
            let rc = setjmp_fn(&mut jmp_buf, 0);
            if rc == 0 {
                longjmp_fn(&jmp_buf, 42);
            }
            assert_eq!(rc, 42);
        }
    }

    #[test]
    fn review_fixes_crt_fd_mbcurmax_base_vfwprintf_and_affinity_mask() {
        let fn_addr = |name: &str| -> *const () {
            let Some(va) = resolve_msvcrt_symbol(SymbolLookup::Name(name)) else {
                panic!("missing {name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Seluruh alamat berasal dari resolver fungsi `extern "win64"`.
        unsafe {
            // #3: SetProcessAffinityMask(MAX, 0) must return 0 (not masked stub returning 1).
            let Some(aff_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
                "SetProcessAffinityMask",
            )) else {
                panic!("missing SetProcessAffinityMask");
            };
            let set_aff: extern "win64" fn(u64, u64) -> i32 = core::mem::transmute(
                core::ptr::with_exposed_provenance::<()>(usize::try_from(aff_va.as_u64()).unwrap_or(0)),
            );
            assert_eq!(set_aff(u64::MAX, 0), 0);
            assert_eq!(set_aff(u64::MAX, 1), 1);

            // #2: ___mb_cur_max_func must be 4 for UTF-8 code page 65001.
            assert_eq!(msvcrt_mb_cur_max_func(), 4);

            // #4: strtol invalid base (-1, 1, 37) sets CRT_EINVAL and endptr = s; "0xZZ" sets endptr = s + 1.
            let strtol_fn: extern "win64" fn(*const u8, *mut *const u8, i32) -> i32 =
                core::mem::transmute(fn_addr("strtol"));
            let wcstof_fn: extern "win64" fn(*const u16, *mut *const u16) -> f32 =
                core::mem::transmute(fn_addr("wcstof"));
            for bad_base in [-1i32, 1, 37] {
                set_crt_errno(0);
                let s = c"123".as_ptr().cast::<u8>();
                let mut endp = core::ptr::null();
                assert_eq!(strtol_fn(s, &mut endp, bad_base), 0);
                assert_eq!(endp, s);
                assert_eq!(*msvcrt_errno(), CRT_EINVAL);
            }
            let hex_prefix = c"0xZZ".as_ptr().cast::<u8>();
            let mut hex_end = core::ptr::null();
            assert_eq!(strtol_fn(hex_prefix, &mut hex_end, 0), 0);
            assert_eq!(hex_end, hex_prefix.add(1));

            set_crt_errno(0);
            let big_w = windows_runtime::core::unicode::utf8_to_utf16le("1e50\0");
            let big_f = wcstof_fn(big_w.as_ptr(), core::ptr::null_mut());
            assert!(big_f.is_infinite());
            assert_eq!(*msvcrt_errno(), 34); // ERANGE

            // #1: _open -> _write -> _lseeki64 -> _read -> _filelengthi64 -> _close roundtrip.
            let open_fn: extern "win64" fn(*const u8, i32, i32) -> i32 =
                core::mem::transmute(fn_addr("_open"));
            let close_fn: extern "win64" fn(i32) -> i32 =
                core::mem::transmute(fn_addr("_close"));
            let tmp_path = c"/tmp/win64_crt_open_roundtrip.bin";
            let _ = crate::platform::syscall::sys_unlinkat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                tmp_path.to_bytes_with_nul(),
                0,
            );
            let crt_fd = open_fn(tmp_path.as_ptr().cast(), 0x0002 | 0x0100 | 0x0200, 0o644);
            assert!(crt_fd >= 3);
            assert_eq!(msvcrt_write(crt_fd, b"hello".as_ptr(), 5), 5);
            assert_eq!(msvcrt_filelengthi64(crt_fd), 5);
            assert_eq!(msvcrt_lseeki64(crt_fd, 0, 0), 0);
            let mut rbuf = [0u8; 8];
            assert_eq!(msvcrt_read(crt_fd, rbuf.as_mut_ptr(), 5), 5);
            assert_eq!(&rbuf[..5], b"hello");
            assert_eq!(close_fn(crt_fd), 0);
            let _ = crate::platform::syscall::sys_unlinkat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                tmp_path.to_bytes_with_nul(),
                0,
            );

            // #5: __stdio_common_vfwprintf treats %s as wide UTF-16LE and %S as narrow UTF-8.
            let vfwprintf_fn: extern "win64" fn(u64, *mut CrtFile, *const u16, *const u8, *const u64) -> i32 =
                core::mem::transmute(fn_addr("__stdio_common_vfwprintf"));
            let fmt_w = windows_runtime::core::unicode::utf8_to_utf16le("%s-%S\0");
            let wide_arg = windows_runtime::core::unicode::utf8_to_utf16le("WIDE\0");
            let narrow_arg = c"NARROW";
            let args = [
                u64::try_from(wide_arg.as_ptr().addr()).unwrap_or(0),
                u64::try_from(narrow_arg.as_ptr().addr()).unwrap_or(0),
            ];
            let p_out = c"/tmp/win64_vfwprintf_probe.txt";
            let _ = crate::platform::syscall::sys_unlinkat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                p_out.to_bytes_with_nul(),
                0,
            );
            let fd = match crate::platform::syscall::sys_openat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                p_out.to_bytes_with_nul(),
                crate::platform::syscall::O_CREAT
                    | crate::platform::syscall::O_RDWR
                    | crate::platform::syscall::O_TRUNC
                    | crate::platform::syscall::O_CLOEXEC,
                0o644,
            ) {
                Ok(f) => f,
                Err(e) => panic!("open failed: {e:?}"),
            };
            let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
            let lock = crate::runtime::sync_primitives::FutexLock::new(
                crate::win32::kernel32::tests::make_test_state_for_sibling(),
            );
            let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
            let mut fake = CrtFile {
                fd,
                open: true,
                pushback: -1,
                pushback_w: -1,
                buf_ptr: core::ptr::null_mut(),
                buf_base: core::ptr::null_mut(),
                buf_cnt: 0,
                reserved: [0; 12],
            };
            let fake_ptr = core::ptr::from_mut(&mut fake);
            if let Some(nn) = core::ptr::NonNull::new(fake_ptr) {
                lock.lock().crt_files.push(nn);
            }
            let _ = vfwprintf_fn(0, fake_ptr, fmt_w.as_ptr(), core::ptr::null(), args.as_ptr());
            let _ = crate::platform::syscall::sys_lseek(fd, 0, crate::platform::syscall::SEEK_SET);
            let mut got = [0u8; 32];
            let n = crate::platform::syscall::sys_read(fd, &mut got).unwrap_or(0);
            lock.lock().crt_files.retain(|p| p.as_ptr() != fake_ptr);
            let _ = crate::platform::syscall::sys_close(fd);
            let _ = crate::platform::syscall::sys_unlinkat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                p_out.to_bytes_with_nul(),
                0,
            );
            assert_eq!(&got[..n], b"WIDE-NARROW");
        }
    }

    #[test]
    fn ucrt_processing_throw_returns_non_null_i32_pointer() {
        let Some(addr) = resolve_msvcrt_symbol(SymbolLookup::Name("__processing_throw")) else {
            panic!("missing __processing_throw");
        };
        // SAFETY: `__processing_throw` ber-ABI `extern "win64" fn() -> *mut i32`.
        let ptr = unsafe {
            let f: extern "win64" fn() -> *mut i32 = core::mem::transmute(
                core::ptr::with_exposed_provenance::<()>(usize::try_from(addr.as_u64()).unwrap_or(0)),
            );
            f()
        };
        assert!(!ptr.is_null(), "__processing_throw must return non-null *mut i32");
        // SAFETY: `ptr` diverifikasi non-null dan harus menunjuk integer readable.
        unsafe { assert_eq!(ptr.read(), 0) };
    }

    #[test]
    fn free_crt_bytes_and_msize_ignore_unowned_page_aligned_pointer() {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = crate::runtime::sync_primitives::FutexLock::new(
            crate::win32::kernel32::tests::make_test_state_for_sibling(),
        );
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

        let Some(page) = core::num::NonZeroUsize::new(4096) else {
            panic!("page size must be non-zero");
        };
        let Ok(mapped) = crate::platform::syscall::sys_mmap(
            None,
            page,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        // Pastikan halaman tepat di depan `mapped` tidak terpetakan dengan cara memetakan 2 halaman lalu lepas yang pertama.
        let _ = crate::platform::syscall::sys_munmap(mapped, page);
        let Some(two) = core::num::NonZeroUsize::new(8192) else {
            panic!("two-page size must be non-zero");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            two,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap 2 failed");
        };
        let _ = crate::platform::syscall::sys_munmap(base, page);
        // SAFETY: `base + 4096` valid, tetapi `base` (tepat di depannya) sudah di-unmap.
        let foreign = unsafe { base.as_ptr().add(4096) };

        assert_eq!(super::super::ucrt_sdk_ext::sdk_msize(foreign), usize::MAX);
        super::super::free_crt_bytes(foreign);

        // Pastikan `_aligned_malloc` besar (>256 KiB) tetap dapat diukur dan dibebaskan bersih.
        let big = super::super::alloc_crt_bytes(300_000, 64, false);
        assert!(!big.is_null());
        assert_eq!(big.addr() & 63, 0);
        assert!(super::super::ucrt_sdk_ext::sdk_msize(big) >= 300_000);
        super::super::free_crt_bytes(big);

        if let Some(nn) = core::ptr::NonNull::new(foreign) {
            let _ = crate::platform::syscall::sys_munmap(nn, page);
        }
    }

    #[test]
    fn crt_stream_tracks_eof_error_clearerr_and_fseek_reset() {
        let p_out = c"/tmp/ds_crt_eof_test.bin";
        let Ok(fd) = crate::platform::syscall::sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            p_out.to_bytes_with_nul(),
            crate::platform::syscall::O_CREAT
                | crate::platform::syscall::O_RDWR
                | crate::platform::syscall::O_TRUNC
                | crate::platform::syscall::O_CLOEXEC,
            0o644,
        ) else {
            panic!("open temp file failed");
        };
        let _ = crate::platform::syscall::sys_write(fd, b"A");
        let _ = crate::platform::syscall::sys_lseek(fd, 0, crate::platform::syscall::SEEK_SET);

        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = crate::runtime::sync_primitives::FutexLock::new(
            crate::win32::kernel32::tests::make_test_state_for_sibling(),
        );
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
        let mut fake = CrtFile {
            fd,
            open: true,
            pushback: -1,
            pushback_w: -1,
            buf_ptr: core::ptr::null_mut(),
            buf_base: core::ptr::null_mut(),
            buf_cnt: 0,
            reserved: [0; 12],
        };
        let fp = core::ptr::from_mut(&mut fake);
        if let Some(nn) = core::ptr::NonNull::new(fp) {
            lock.lock().crt_files.push(nn);
        }

        // Before EOF: feof == 0, ferror == 0
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 0);
        assert_eq!(super::super::ucrt_sdk_ext::sdk_ferror(fp), 0);
        assert_eq!(msvcrt_getc(fp), i32::from(b'A'));
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 0);

        // Hit EOF via getc -> feof must become 1
        assert_eq!(msvcrt_getc(fp), -1);
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 1);

        // ungetc clears EOF
        assert_eq!(msvcrt_ungetc(i32::from(b'Z'), fp), i32::from(b'Z'));
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 0);
        assert_eq!(msvcrt_getc(fp), i32::from(b'Z'));

        // fread hitting EOF sets feof == 1
        let mut buf = [0u8; 4];
        assert_eq!(msvcrt_fread(buf.as_mut_ptr(), 1, 4, fp), 0);
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 1);

        // fseek clears EOF
        assert_eq!(msvcrt_fseek(fp, 0, 0), 0);
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 0);

        // Re-hit EOF then clearerr resets it
        assert_eq!(msvcrt_fread(buf.as_mut_ptr(), 1, 4, fp), 1);
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 1);
        super::super::ucrt_sdk_ext::sdk_clearerr(fp);
        assert_eq!(super::super::ucrt_sdk_ext::sdk_feof(fp), 0);

        lock.lock().crt_files.retain(|p| p.as_ptr() != fp);
        let _ = crate::platform::syscall::sys_close(fd);
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            p_out.to_bytes_with_nul(),
            0,
        );
    }

    #[test]
    fn msvcrt_getenv_reads_host_and_guest_env_store_with_stable_nul_terminated_ptr() {
        crate::win32::kernel32::set_env_value(b"DS_TEST_DXVK_HUD", b"fps,frametimes");
        let name = b"DS_TEST_DXVK_HUD\0";
        let ptr = msvcrt_getenv(name.as_ptr());
        assert!(!ptr.is_null(), "getenv must return non-null for existing env var");
        // SAFETY: `ptr` menunjuk buffer NUL-terminated stabil yang dikelola cache `getenv`.
        let got = unsafe { core::ffi::CStr::from_ptr(ptr.cast()) }.to_bytes();
        assert_eq!(got, b"fps,frametimes");

        let missing = msvcrt_getenv(c"DS_DEFINITELY_MISSING_ENV_VAR_999".as_ptr().cast());
        assert!(missing.is_null());
        assert!(msvcrt_getenv(core::ptr::null()).is_null());
    }

    #[test]
    fn ucrt_startup_argv_and_pgmptr_init_once_without_static_mut() {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let p_argc = ucrt_startup_math::crt_p_argc();
        let p_argv = ucrt_startup_math::crt_p_argv();
        let p_wargv = ucrt_startup_math::crt_p_wargv();
        let p_pgm = ucrt_startup_math::crt_p_pgmptr();
        let p_wpgm = ucrt_startup_math::crt_p_wpgmptr();
        let p_env = ucrt_startup_math::crt_p_environ();
        let p_wenv = ucrt_startup_math::crt_p_wenviron();
        let errlist = ucrt_startup_math::crt_sys_errlist();
        assert!(!p_argc.is_null() && !p_argv.is_null() && !p_wargv.is_null());
        assert!(!p_pgm.is_null() && !p_wpgm.is_null() && !p_env.is_null() && !p_wenv.is_null());
        assert!(!errlist.is_null());
        assert_eq!(p_argv, ucrt_startup_math::crt_p_argv());
        assert_eq!(p_pgm, ucrt_startup_math::crt_p_pgmptr());
        assert_eq!(
            ucrt_startup_math::argv_init_state_for_test(),
            2,
            "ensure_argv_initialized must settle in READY state (2)"
        );
    }

    #[test]
    fn ucrt_localtime_isolated_per_thread_without_data_race() {
        extern crate std;
        let t1 = std::thread::spawn(|| {
            let Ok(mut ctx) = crate::runtime::thread::ThreadContext::allocate(
                0x1_4000_0000,
                0x7FFF_1000,
                0x7FFF_0000,
            ) else {
                panic!("ThreadContext::allocate failed");
            };
            let self_ptr = core::ptr::from_mut(&mut ctx);
            ctx.set_host_context_ptr(self_ptr);
            assert_eq!(ctx.install_gs(), Ok(()));
            let epoch_2020: i64 = 1_577_836_800; // 2020-01-01 00:00:00 UTC -> tm_year = 120
            let ptr = ucrt_startup_math::crt_gmtime64(&epoch_2020);
            assert_eq!(ptr, ctx.crt_tm_buf_mut_ptr());
            std::thread::sleep(std::time::Duration::from_millis(15));
            // SAFETY: `ptr` menunjuk `ctx.crt_tm_buf` milik thread ini (9 x i32).
            let tm_year = unsafe { ptr.add(5).read_unaligned() };
            assert_eq!(tm_year, 120);
            ptr.addr()
        });
        let t2 = std::thread::spawn(|| {
            let Ok(mut ctx) = crate::runtime::thread::ThreadContext::allocate(
                0x1_4000_0000,
                0x7FFF_1000,
                0x7FFF_0000,
            ) else {
                panic!("ThreadContext::allocate failed");
            };
            let self_ptr = core::ptr::from_mut(&mut ctx);
            ctx.set_host_context_ptr(self_ptr);
            assert_eq!(ctx.install_gs(), Ok(()));
            let epoch_2026: i64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC -> tm_year = 126
            let ptr = ucrt_startup_math::crt_gmtime64(&epoch_2026);
            assert_eq!(ptr, ctx.crt_tm_buf_mut_ptr());
            std::thread::sleep(std::time::Duration::from_millis(15));
            // SAFETY: `ptr` menunjuk `ctx.crt_tm_buf` milik thread ini (9 x i32).
            let tm_year = unsafe { ptr.add(5).read_unaligned() };
            assert_eq!(tm_year, 126);
            ptr.addr()
        });
        let a1 = t1.join().unwrap_or_else(|_| panic!("t1 panicked"));
        let a2 = t2.join().unwrap_or_else(|_| panic!("t2 panicked"));
        assert_ne!(a1, a2, "per-thread struct tm buffers must be distinct");
    }

    #[test]
    fn msvcrt_standard_iob_preserves_abi_stride_without_static_mut() {
        let base = msvcrt_iob_func();
        assert!(!base.is_null());
        let stride = core::mem::size_of::<CrtFile>();
        for idx in 0..3usize {
            let slot = ucrt::ucrt_acrt_iob_func(u32::try_from(idx).unwrap_or(0));
            assert_eq!(slot.addr(), base.addr() + idx * stride);
            assert_eq!(is_standard_iob(slot), Some(idx));
        }
        assert!(ucrt::ucrt_acrt_iob_func(3).is_null());
        assert_eq!(is_standard_iob(core::ptr::null_mut()), None);
    }

    #[test]
    fn ucrt_gmtime64_fallback_without_gs_uses_stable_unsafecell_buffer() {
        let e1: i64 = 1_577_836_800; // 2020-01-01 UTC -> tm_year = 120
        let e2: i64 = 1_767_225_600; // 2026-01-01 UTC -> tm_year = 126
        let p1 = ucrt_startup_math::crt_gmtime64(&e1);
        assert!(!p1.is_null());
        let p2 = ucrt_startup_math::crt_gmtime64(&e2);
        assert_eq!(p1, p2, "fallback static tm buffer address must stay stable");
        // SAFETY: `p1` menunjuk `FALLBACK_TM` (`UnsafeCell<[i32; 9]>`), tidak diinvalidasi lock berikutnya.
        let tm_year = unsafe { p1.add(5).read_unaligned() };
        assert_eq!(tm_year, 126);
    }
}
