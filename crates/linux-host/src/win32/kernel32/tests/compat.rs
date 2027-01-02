// Copyright (c) budicuy by dolphin developer 2026
//! Unit test kompatibilitas lintas 14 modul OS non-grafis.

use super::*;
use crate::win32::crypt32::resolve_crypt32_ext_symbol;
use crate::win32::misc::{
    os_support::{resolve_dbghelp_ext_symbol, resolve_iphlpapi_ext_symbol},
    secur32::resolve_secur32_ext_symbol,
    system_stubs::{
        resolve_hid_ext_symbol, resolve_imm32_ext_symbol, resolve_propsys_ext_symbol,
        resolve_userenv_ext_symbol, resolve_wininet_ext_symbol,
    },
    winmm::resolve_winmm_ext_symbol,
};
use crate::win32::shell::{
    shell32::{resolve_shell32_ext_symbol, sh32_ord_680},
    shlwapi::{resolve_shlwapi_ext_symbol, shlwapi_path_find_extension_w, shlwapi_path_remove_extension_w},
};
use crate::win32::kernel32::compat::*;
use crate::win32::kernel32::stubs::GroupAffinityLayout;
use crate::win32::ws2_32::resolve_ws2_32_ext_symbol;
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;


    #[test]
    fn os_compat_resolves_all_170_named_and_5_ordinals_and_enforces_hot_contracts() {
        let a: [u16; 4] = [b'A'.into(), b'b'.into(), b'c'.into(), 0];
        let b: [u16; 4] = [b'a'.into(), b'b'.into(), b'c'.into(), 0];
        assert_eq!(k32_lstrcmp_w(a.as_ptr(), a.as_ptr()), 0);
        assert!(k32_lstrcmp_w(a.as_ptr(), b.as_ptr()) < 0);

        let mut dbg = 1i32;
        assert_eq!(k32_check_remote_debugger_present(u64::MAX, &mut dbg), 1);
        assert_eq!(dbg, 0);

        let mut in_job = 1i32;
        assert_eq!(crate::runtime::job_object::k32_is_process_in_job(u64::MAX, 0, &mut in_job), 1);
        assert_eq!(in_job, 0);

        let mut loc_buf = [0u16; 16];
        let loc_len = k32_lcid_to_locale_name(0x0409, loc_buf.as_mut_ptr(), 16, 0);
        assert_eq!(loc_len, 6);
        assert_eq!(
            &loc_buf[..5],
            &[b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into()]
        );

        let mut unbiased = 0u64;
        assert_eq!(k32_query_unbiased_interrupt_time(&mut unbiased), 1);
        assert!(unbiased > 0);

        let src = [1u8, 2, 3, 4];
        let mut dst = [0u8; 4];
        let mut written = 0u64;
        assert_eq!(
            k32_write_process_memory(0x1234, dst.as_mut_ptr(), src.as_ptr(), 4, &mut written),
            0
        );
        assert_eq!(
            k32_write_process_memory(u64::MAX, dst.as_mut_ptr(), src.as_ptr(), 4, &mut written),
            1
        );
        assert_eq!(dst, src);
        assert_eq!(written, 4);
        assert!(k32_virtual_alloc_ex(0x1234, core::ptr::null_mut(), 4096, 0x3000, 4).is_null());
        assert_eq!(k32_virtual_free_ex(0x1234, dst.as_mut_ptr(), 0, 0x8000), 0);

        let mut path: [u16; 8] = [
            b'f'.into(),
            b'o'.into(),
            b'o'.into(),
            b'.'.into(),
            b'd'.into(),
            b'l'.into(),
            b'l'.into(),
            0,
        ];
        let ext = shlwapi_path_find_extension_w(path.as_ptr());
        // SAFETY: `path` memiliki panjang 8 unit UTF-16LE dengan titik di indeks 3.
        assert_eq!(ext, unsafe { path.as_ptr().add(3) });
        shlwapi_path_remove_extension_w(path.as_mut_ptr());
        assert_eq!(&path[..4], &[b'f'.into(), b'o'.into(), b'o'.into(), 0]);

        assert_eq!(sh32_ord_680(), 0);

        let reg = SymbolRegistry::full();
        let mut named_ok = 0usize;
        for entry in reg.entries() {
            let va = match entry.library {
                "kernel32.dll" => resolve_kernel32_compat_symbol(entry.name),
                "winmm.dll" => resolve_winmm_ext_symbol(entry.name),
                "shell32.dll" => resolve_shell32_ext_symbol(SymbolLookup::Name(entry.name)),
                "ws2_32.dll" => resolve_ws2_32_ext_symbol(entry.name),
                "secur32.dll" => resolve_secur32_ext_symbol(entry.name),
                "crypt32.dll" => resolve_crypt32_ext_symbol(entry.name),
                "iphlpapi.dll" => resolve_iphlpapi_ext_symbol(entry.name),
                "userenv.dll" => resolve_userenv_ext_symbol(entry.name),
                "imm32.dll" => resolve_imm32_ext_symbol(entry.name),
                "propsys.dll" => resolve_propsys_ext_symbol(entry.name),
                "dbghelp.dll" => resolve_dbghelp_ext_symbol(entry.name),
                "hid.dll" => resolve_hid_ext_symbol(entry.name),
                "shlwapi.dll" => resolve_shlwapi_ext_symbol(SymbolLookup::Name(entry.name)),
                "wininet.dll" => resolve_wininet_ext_symbol(entry.name),
                _ => continue,
            };
            if let Some(addr) = va {
                assert_ne!(addr.as_u64(), 0, "null handler for {}!{}", entry.library, entry.name);
                named_ok += 1;
            }
        }
        assert_eq!(named_ok, 171);

        for (dll, ord) in [
            ("shell32.dll", 2u16),
            ("shell32.dll", 4),
            ("shell32.dll", 680),
            ("shlwapi.dll", 12),
            ("shlwapi.dll", 437),
        ] {
            let va = match dll {
                "shell32.dll" => crate::win32::shell::resolve_shell32_symbol(SymbolLookup::Ordinal(ord)),
                "shlwapi.dll" => crate::win32::shell::resolve_shlwapi_symbol(SymbolLookup::Ordinal(ord)),
                _ => None,
            };
            assert!(va.is_some(), "missing ordinal {dll}!#{ord}");
        }
    }

    #[test]
    fn os_compat_review_fixes_global_size_heaps_write_pm_path_ext_and_stub_returns() {
        // Critical #1: GlobalSize(0) & invalid pointer return 0 (never u64::MAX).
        assert_eq!(k32_global_size(0), 0);
        let ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            smallvec::SmallVec::new(),
            super::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            crate::platform::filesystem::HostFilesystem::new(b"/tmp"),
            super::common_trap_stub_address(),
        );
        let state = super::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::runtime::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _serial = super::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = super::ActiveRuntimeGuard::install(&lock);

        let ptr = super::win64_heap_alloc(
            windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            0,
            64,
        );
        assert!(!ptr.is_null());
        assert_eq!(k32_global_size(u64::try_from(ptr.addr()).unwrap_or(0)), 64);
        assert_eq!(k32_global_size(0x1234), 0);
        // SAFETY: `ptr` dialokasikan langsung oleh `win64_heap_alloc` pada `PROCESS_HEAP_HANDLE`.
        let _ = unsafe {
            super::win64_heap_free(
                windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
                0,
                ptr,
            )
        };

        // Important #1: GetProcessHeaps returns PROCESS_HEAP_HANDLE (0x10_0000).
        let mut heap_out = 0u64;
        assert_eq!(k32_get_process_heaps(1, &mut heap_out), 1);
        assert_eq!(heap_out, windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0);

        // Important #2: WriteProcessMemory rejects size > isize::MAX.
        let mut dst = [0u8; 4];
        let src = [1u8; 4];
        assert_eq!(
            k32_write_process_memory(
                u64::MAX,
                dst.as_mut_ptr(),
                src.as_ptr(),
                u64::try_from(isize::MAX).unwrap_or(0).saturating_add(1),
                core::ptr::null_mut(),
            ),
            0
        );

        // Important #3: PathRemoveExtensionW on >=4096-unit string without dot must not wipe index 0.
        let mut long_buf = [b'a' as u16; 4100];
        long_buf[4099] = 0;
        shlwapi_path_remove_extension_w(long_buf.as_mut_ptr());
        assert_eq!(long_buf[0], b'a' as u16);

        // Critical #2 & Important #4: stub return values must signify failure (non-zero for winmm/ws2_32, E_NOTIMPL for shell32/shlwapi, 0 for GetUserNameExW).
        use windows_runtime::core::com_types::E_NOTIMPL;
        let call_stub = |va: VirtualAddress| -> u64 {
            // SAFETY: Alamat berasal dari resolver `extern "win64"` stub nol-argumen.
            let f: extern "win64" fn() -> u64 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va.as_u64()).unwrap_or(0),
                ))
            };
            f()
        };
        assert_ne!(call_stub(resolve_winmm_ext_symbol("midiInOpen").unwrap_or(VirtualAddress::new(0))), 0); // midiInOpen -> MMSYSERR_NOTSUPPORTED
        assert_eq!(call_stub(resolve_ws2_32_ext_symbol("WSALookupServiceBeginW").unwrap_or(VirtualAddress::new(0))), u64::from(u32::MAX)); // WSALookupServiceBeginW -> SOCKET_ERROR
        assert_eq!(call_stub(resolve_shell32_ext_symbol(SymbolLookup::Name("SHCreateItemFromParsingName")).unwrap_or(VirtualAddress::new(0))), u64::from(E_NOTIMPL)); // SHCreateItemFromParsingName
        assert_eq!(call_stub(resolve_secur32_ext_symbol("GetUserNameExW").unwrap_or(VirtualAddress::new(0))), 0); // GetUserNameExW -> FALSE
        assert_eq!(call_stub(resolve_shlwapi_ext_symbol(SymbolLookup::Name("AssocQueryStringW")).unwrap_or(VirtualAddress::new(0))), u64::from(E_NOTIMPL)); // AssocQueryStringW
    }

    #[test]
    fn compat_kernel32_compat_contracts() {
        let resolve = |name: &str| {
            let Some(va) = resolve_kernel32_compat_symbol(name) else {
                panic!("missing kernel32.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Alamat berasal dari `resolve_kernel32_compat_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let get_pkg_id: extern "win64" fn(*mut u32, *mut u8) -> i32 =
                core::mem::transmute(resolve("GetCurrentPackageId"));
            let mut pkg_len = 64u32;
            assert_eq!(get_pkg_id(&mut pkg_len, core::ptr::null_mut()), 15_700);
            assert_eq!(pkg_len, 0);
            assert_eq!(get_pkg_id(core::ptr::null_mut(), core::ptr::null_mut()), 15_700);

            let is_valid_loc: extern "win64" fn(*const u16) -> i32 =
                core::mem::transmute(resolve("IsValidLocaleName"));
            let loc_ok = windows_runtime::core::unicode::utf8_to_utf16le("en-US");
            let mut loc_ok_z = loc_ok.to_vec();
            loc_ok_z.push(0);
            let mut loc_empty = [0u16; 1];
            loc_empty[0] = 0;
            let mut loc_bad = windows_runtime::core::unicode::utf8_to_utf16le("en_US!").to_vec();
            loc_bad.push(0);
            assert_eq!(is_valid_loc(loc_ok_z.as_ptr()), 1);
            assert_eq!(is_valid_loc(loc_empty.as_ptr()), 0);
            assert_eq!(is_valid_loc(loc_bad.as_ptr()), 0);
            assert_eq!(is_valid_loc(core::ptr::null()), 0);

            let is_wow64_2: extern "win64" fn(u64, *mut u16, *mut u16) -> i32 =
                core::mem::transmute(resolve("IsWow64Process2"));
            let mut proc_m = 0xFFFFu16;
            let mut nat_m = 0u16;
            assert_eq!(is_wow64_2(u64::MAX, core::ptr::null_mut(), &mut nat_m), 0);
            assert_eq!(is_wow64_2(u64::MAX, &mut proc_m, core::ptr::null_mut()), 0);
            assert_eq!(is_wow64_2(u64::MAX, &mut proc_m, &mut nat_m), 1);
            assert_eq!(proc_m, 0);
            assert_eq!(nat_m, 0x8664);

            let get_mitigation: extern "win64" fn(u64, i32, *mut u8, usize) -> i32 =
                core::mem::transmute(resolve("GetProcessMitigationPolicy"));
            let mut pol_buf = [0xAAu8; 8];
            assert_eq!(get_mitigation(u64::MAX, 0, core::ptr::null_mut(), 4), 0);
            assert_eq!(get_mitigation(u64::MAX, 0, pol_buf.as_mut_ptr(), 0), 0);
            assert_eq!(get_mitigation(u64::MAX, 0, pol_buf.as_mut_ptr(), 128), 0);
            assert_eq!(get_mitigation(u64::MAX, 99, pol_buf.as_mut_ptr(), 4), 0);
            assert_eq!(get_mitigation(u64::MAX, 0, pol_buf.as_mut_ptr(), 4), 1);
            assert_eq!(&pol_buf[..4], &[0, 0, 0, 0]);

            let rtl_bt: extern "win64" fn(u32, u32, *mut u64, *mut u32) -> u16 =
                core::mem::transmute(resolve("RtlCaptureStackBackTrace"));
            let mut hash = 0xBEEFu32;
            assert_eq!(rtl_bt(0, 4, core::ptr::null_mut(), &mut hash), 0);
            assert_eq!(hash, 0);

            let app_policy: extern "win64" fn(u64, *mut u32) -> i32 =
                core::mem::transmute(resolve("AppPolicyGetProcessTerminationMethod"));
            let mut method = 99u32;
            assert_eq!(app_policy(0, core::ptr::null_mut()), 87);
            assert_eq!(app_policy(0, &mut method), 0);
            assert_eq!(method, 0);

            let thread_policy: extern "win64" fn(u64, *mut u32) -> i32 =
                core::mem::transmute(resolve("AppPolicyGetThreadInitializationType"));
            let mut tmethod = 99u32;
            assert_eq!(thread_policy(0, core::ptr::null_mut()), 87);
            assert_eq!(thread_policy(0, &mut tmethod), 0);
            assert_eq!(tmethod, 0);

            let find_change: extern "win64" fn(*const u16, i32, u32) -> u64 =
                core::mem::transmute(resolve("FindFirstChangeNotificationW"));
            assert_eq!(find_change(core::ptr::null(), 0, 0), INVALID_HANDLE_VALUE);
        }
    }

    fn with_test_thread_context<F: FnOnce()>(f: F) {
        let _serial = super::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext allocate failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let mut state = super::make_test_state_for_sibling();
        let main_handle = windows_runtime::core::nt_types::ModuleHandle(0x1_4000_0000);
        let mut cname = smallvec::SmallVec::<[u8; 64]>::new();
        cname.extend_from_slice(b"main_app.exe");
        let mut wpath = smallvec::SmallVec::<[u16; 128]>::new();
        wpath.extend_from_slice(&windows_runtime::core::unicode::utf8_to_utf16le(
            r"D:\App\main_app.exe",
        ));
        state
            .module_loader
            .modules_mut()
            .insert(windows_runtime::ModuleEntry {
                handle: main_handle,
                canonical_name: cname,
                full_path_utf16: wpath,
                image_size: 0x1000,
                ref_count: 1,
                tls_slot_index: None,
                origin: windows_runtime::ModuleOrigin::MappedImage,
                state: windows_runtime::ModuleInitState::Attached,
            });
        state.set_main_module(main_handle);
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        f();
    }

    #[test]
    fn kernel32_query_full_process_image_name_a_happy_truncates_and_rejects_null() {
        with_test_thread_context(|| {
            let mut buf = [0xAAu8; 512];
            let mut size = 512u32;
            set_current_last_error(0);
            assert_eq!(
                k32_query_full_process_image_name_a(
                    u64::MAX,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                ),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);

            set_current_last_error(0);
            assert_eq!(
                k32_query_full_process_image_name_a(
                    u64::MAX,
                    0,
                    core::ptr::null_mut(),
                    &mut size,
                ),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);

            let ret =
                k32_query_full_process_image_name_a(u64::MAX, 0, buf.as_mut_ptr(), &mut size);
            assert_eq!(ret, 1);
            let expected = b"D:\\App\\main_app.exe";
            assert_eq!(size, u32::try_from(expected.len()).unwrap_or(0));
            assert_eq!(&buf[..expected.len()], expected);
            assert_eq!(buf[expected.len()], 0);

            // Boundary: `cap == len` (no room for NUL) must fail with ERROR_INSUFFICIENT_BUFFER.
            let mut exact_no_nul = [0u8; 64];
            let mut cap_no_nul = u32::try_from(expected.len()).unwrap_or(0);
            set_current_last_error(0);
            assert_eq!(
                k32_query_full_process_image_name_a(
                    u64::MAX,
                    0,
                    exact_no_nul.as_mut_ptr(),
                    &mut cap_no_nul,
                ),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INSUFFICIENT_BUFFER);

            // Boundary: `cap == len + 1` succeeds cleanly.
            let mut cap_with_nul = u32::try_from(expected.len() + 1).unwrap_or(0);
            assert_eq!(
                k32_query_full_process_image_name_a(
                    u64::MAX,
                    0,
                    exact_no_nul.as_mut_ptr(),
                    &mut cap_with_nul,
                ),
                1
            );
            assert_eq!(cap_with_nul, u32::try_from(expected.len()).unwrap_or(0));
            assert_eq!(exact_no_nul[expected.len()], 0);
            assert!(
                resolve_kernel32_symbol(SymbolLookup::Name("QueryFullProcessImageNameA")).is_some()
            );
        });
    }

    #[test]
    fn kernel32_numa_and_group_count_return_single_node_mask_0xff() {
        with_test_thread_context(|| {
            assert_eq!(k32_get_active_processor_group_count(), 1);
            let mut mask = 0u64;
            assert_eq!(k32_get_numa_node_processor_mask(0, &mut mask), 1);
            assert_eq!(mask, 0x00FF);
            set_current_last_error(0);
            assert_eq!(k32_get_numa_node_processor_mask(1, &mut mask), 0);
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);
            set_current_last_error(0);
            assert_eq!(k32_get_numa_node_processor_mask(0, core::ptr::null_mut()), 0);
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);
            assert!(
                resolve_kernel32_symbol(SymbolLookup::Name("GetActiveProcessorGroupCount"))
                    .is_some()
            );
            assert!(
                resolve_kernel32_symbol(SymbolLookup::Name("GetNumaNodeProcessorMask")).is_some()
            );
        });
    }

    #[test]
    fn kernel32_set_thread_group_affinity_validates_group_zero_and_writes_previous() {
        with_test_thread_context(|| {
            let ga_ok = GroupAffinityLayout {
                mask: 0x000F,
                group: 0,
                reserved: [0; 3],
            };
            let mut prev = GroupAffinityLayout {
                mask: 0,
                group: 9,
                reserved: [1; 3],
            };
            assert_eq!(k32_set_thread_group_affinity(0, &ga_ok, &mut prev), 1);
            assert_eq!(prev.mask, 0x00FF);
            assert_eq!(prev.group, 0);
            assert_eq!(prev.reserved, [0; 3]);

            let ga_bad = GroupAffinityLayout {
                mask: 0x000F,
                group: 1,
                reserved: [0; 3],
            };
            set_current_last_error(0);
            assert_eq!(k32_set_thread_group_affinity(0, &ga_bad, &mut prev), 0);
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);
            set_current_last_error(0);
            assert_eq!(
                k32_set_thread_group_affinity(0, core::ptr::null(), &mut prev),
                0
            );
            assert_eq!(get_current_last_error(), ERROR_INVALID_PARAMETER);
            assert!(
                resolve_kernel32_symbol(SymbolLookup::Name("SetThreadGroupAffinity")).is_some()
            );
        });
    }



