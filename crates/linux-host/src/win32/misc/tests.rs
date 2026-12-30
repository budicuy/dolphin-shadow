// Copyright (c) budicuy by dolphin developer 2026
//! Unit test DLL pendukung tipis pada `win32/misc/`.

mod desktop_stubs_tests {
    use super::super::desktop_stubs::*;
    use crate::win32::dwrite::resolve_dwrite_symbol;
    use windows_runtime::symbols::SymbolRegistry;
    use portable_executable::SymbolLookup;
    
    
    #[test]
    fn desktop_stubs_resolves_all_82_named_and_2_ordinals_with_safe_out_params() {
        let mut enabled = 1i32;
        assert_eq!(dwm_is_composition_enabled(&mut enabled), 0);
        assert_eq!(enabled, 0);
        assert_eq!(dwm_is_composition_enabled(core::ptr::null_mut()), 0x8007_0057);
        assert_eq!(comctl32_init_common_controls_ex(core::ptr::null()), 1);
        let mut d3d9_out = 0xDEAD_BEEFu64;
        assert_eq!(d3d9_direct3d_create9_ex(32, &mut d3d9_out), 0x8000_4002);
        assert_eq!(d3d9_out, 0);
        let mut dw_out = 0xDEAD_BEEFu64;
        assert_eq!(
            crate::win32::dwrite::dwrite_create_factory_impl(0, core::ptr::null(), &mut dw_out),
            0x8000_4001
        );
        assert_eq!(dw_out, 0);
        // IID_IDWriteFactory: b859ee5a-d838-4b5b-a2e8-1adc7d93db48
        let iid_dwrite_factory: [u8; 16] = [
            0x5a, 0xee, 0x59, 0xb8, 0x38, 0xd8, 0x5b, 0x4b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93,
            0xdb, 0x48,
        ];
        assert_eq!(
            crate::win32::dwrite::dwrite_create_factory_impl(0, iid_dwrite_factory.as_ptr(), &mut dw_out),
            0
        );
        assert_ne!(dw_out, 0);
        // Verify QueryInterface(IID_IDWriteFactory) and Release work cleanly.
        let vtbl_ptr = core::ptr::with_exposed_provenance::<*const *const ()>(
            usize::try_from(dw_out).unwrap_or(0),
        );
        // SAFETY: `dw_out` menunjuk objek COM `IDWriteFactory` statis dengan vtable valid.
        unsafe {
            let vtbl = *vtbl_ptr;
            let qi: extern "win64" fn(u64, *const u8, *mut u64) -> u32 =
                core::mem::transmute(*vtbl);
            let rel: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(2));
            let mut qi_out = 0u64;
            assert_eq!(qi(dw_out, iid_dwrite_factory.as_ptr(), &mut qi_out), 0);
            assert_eq!(qi_out, dw_out);
            assert_eq!(rel(qi_out), 1);
            let get_fonts: extern "win64" fn(u64, *mut u64, i32) -> u32 =
                core::mem::transmute(*vtbl.add(3));
            let mut coll = 0u64;
            assert_eq!(get_fonts(dw_out, &mut coll, 0), 0);
            assert_ne!(coll, 0);
            let coll_vtbl = *core::ptr::with_exposed_provenance::<*const *const ()>(
                usize::try_from(coll).unwrap_or(0),
            );
            let get_count: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(*coll_vtbl.add(3));
            assert_eq!(get_count(coll), 1);
        }
        let mut printer_out = 0xDEAD_BEEFu64;
        assert_eq!(winspool_open_printer_w(core::ptr::null(), &mut printer_out, core::ptr::null()), 0);
        assert_eq!(printer_out, 0);
    
        let reg = SymbolRegistry::full();
        let mut named_count = 0usize;
        for entry in reg.entries() {
            let va = match entry.library {
                "comctl32.dll" => resolve_comctl32_symbol(SymbolLookup::Name(entry.name)),
                "comdlg32.dll" => resolve_comdlg32_symbol(SymbolLookup::Name(entry.name)),
                "credui.dll" => resolve_credui_symbol(SymbolLookup::Name(entry.name)),
                "cryptui.dll" => resolve_cryptui_symbol(SymbolLookup::Name(entry.name)),
                "d3d9.dll" => resolve_d3d9_symbol(SymbolLookup::Name(entry.name)),
                "dhcpcsvc.dll" => resolve_dhcpcsvc_symbol(SymbolLookup::Name(entry.name)),
                "dwmapi.dll" => resolve_dwmapi_symbol(SymbolLookup::Name(entry.name)),
                "dwrite.dll" => resolve_dwrite_symbol(SymbolLookup::Name(entry.name)),
                "dxva2.dll" => resolve_dxva2_symbol(SymbolLookup::Name(entry.name)),
                "esent.dll" => resolve_esent_symbol(SymbolLookup::Name(entry.name)),
                "ncrypt.dll" => resolve_ncrypt_symbol(SymbolLookup::Name(entry.name)),
                "netapi32.dll" => resolve_netapi32_symbol(SymbolLookup::Name(entry.name)),
                "oleacc.dll" => resolve_oleacc_symbol(SymbolLookup::Name(entry.name)),
                "uiautomationcore.dll" => resolve_uiautomationcore_symbol(SymbolLookup::Name(entry.name)),
                "urlmon.dll" => resolve_urlmon_symbol(SymbolLookup::Name(entry.name)),
                "usp10.dll" => resolve_usp10_symbol(SymbolLookup::Name(entry.name)),
                "uxtheme.dll" => resolve_uxtheme_symbol(SymbolLookup::Name(entry.name)),
                "wevtapi.dll" => resolve_wevtapi_symbol(SymbolLookup::Name(entry.name)),
                "winspool.drv" => resolve_winspool_symbol(SymbolLookup::Name(entry.name)),
                "wtsapi32.dll" => resolve_wtsapi32_symbol(SymbolLookup::Name(entry.name)),
                _ => continue,
            };
            let Some(addr) = va else {
                panic!("missing thin module symbol {}!{}", entry.library, entry.name);
            };
            assert_ne!(addr.as_u64(), 0);
            named_count += 1;
        }
        assert_eq!(named_count, 82);
        assert!(resolve_uxtheme_symbol(SymbolLookup::Ordinal(47)).is_some());
        assert!(resolve_winspool_symbol(SymbolLookup::Ordinal(203)).is_some());
    
        // Critical #2, #3 & Important #4: esent negative JET_ERR, winspool!#203 FALSE, PrintDlgExW/uxtheme E_NOTIMPL, credui ERROR_CANCELLED.
        let call_stub = |resolver: fn(SymbolLookup<'_>) -> Option<portable_executable::VirtualAddress>, lookup: SymbolLookup<'_>| -> u64 {
            let Some(va) = resolver(lookup) else {
                panic!("missing thin stub: {lookup:?}");
            };
            // SAFETY: Alamat berasal dari resolver stub `extern "win64" fn() -> u64`.
            let f: extern "win64" fn() -> u64 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0)))
            };
            f()
        };
        let jet_rc = i32::from_ne_bytes(
            u32::try_from(call_stub(resolve_esent_symbol, SymbolLookup::Name("JetInit")) & 0xFFFF_FFFF)
                .unwrap_or(0)
                .to_ne_bytes(),
        );
        assert!(jet_rc < 0, "JetInit must return negative JET_ERR, got {jet_rc}");
        assert_eq!(call_stub(resolve_winspool_symbol, SymbolLookup::Ordinal(203)), 0);
        assert_eq!(call_stub(resolve_comdlg32_symbol, SymbolLookup::Name("PrintDlgExW")), u64::from(E_NOTIMPL));
        assert_eq!(call_stub(resolve_credui_symbol, SymbolLookup::Name("CredUIPromptForWindowsCredentialsW")), 1223);
        assert_eq!(call_stub(resolve_uxtheme_symbol, SymbolLookup::Name("CloseThemeData")), u64::from(E_NOTIMPL));
    }
    
    
}

mod media_tests {
    use super::super::system_stubs::*;
    use super::super::winmm::*;
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;
    
    #[test]
    fn media_stubs_resolve_all_winmm_hid_imm32_opengl32_and_time_get_time_monotonic() {
        let registry = SymbolRegistry::net_media();
        let mut count = 0usize;
        for entry in registry.entries() {
            let found = match entry.library {
                "winmm.dll" => resolve_winmm_symbol(SymbolLookup::Name(entry.name)),
                "hid.dll" => resolve_hid_symbol(SymbolLookup::Name(entry.name)),
                "imm32.dll" => resolve_imm32_symbol(SymbolLookup::Name(entry.name)),
                "opengl32.dll" => resolve_opengl32_symbol(SymbolLookup::Name(entry.name)),
                _ => continue,
            };
            assert!(found.is_some(), "missing {}!{}", entry.library, entry.name);
            count += 1;
        }
        assert_eq!(count, 51);
        let t1 = winmm_time_get_time();
        let t2 = winmm_time_get_time();
        assert!(t2 >= t1);
    }
    
}

mod thin_core_tests {
    use portable_executable::{SymbolLookup, VirtualAddress};
    use super::super::system_stubs::*;
    
    fn resolve_fn(resolver: fn(SymbolLookup<'_>) -> Option<VirtualAddress>, name: &str) -> *const () {
        let Some(va) = resolver(SymbolLookup::Name(name)) else {
            panic!("missing thin module symbol: {name}");
        };
        assert_ne!(va.as_u64(), 0);
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    }
    
    #[test]
    fn thin_modules_psapi_statm_uuid_v4_and_all_resolvers_work() {
        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let get_mem: extern "win64" fn(u64, *mut u8, u32) -> i32 =
                core::mem::transmute(resolve_fn(resolve_psapi_symbol, "GetProcessMemoryInfo"));
            let mut counters = [0u8; 72];
            assert_eq!(get_mem(u64::MAX, counters.as_mut_ptr(), 72), 1);
            let working_set = u64::from_le_bytes([
                counters[16], counters[17], counters[18], counters[19],
                counters[20], counters[21], counters[22], counters[23],
            ]);
            assert!(working_set > 0);
            assert_eq!(get_mem(u64::MAX, counters.as_mut_ptr(), 40), 0);
    
            let uuid_create: extern "win64" fn(*mut [u8; 16]) -> i32 =
                core::mem::transmute(resolve_fn(resolve_rpcrt4_symbol, "UuidCreate"));
            let mut u1 = [0u8; 16];
            let mut u2 = [0u8; 16];
            assert_eq!(uuid_create(&mut u1), 0);
            assert_eq!(uuid_create(&mut u2), 0);
            assert_ne!(u1, u2);
            assert_eq!(u1[7] >> 4, 4);
            assert_eq!(u1[8] & 0xC0, 0x80);
    
            let _ = resolve_fn(resolve_avrt_symbol, "AvSetMmThreadCharacteristicsA");
            let _ = resolve_fn(resolve_avrt_symbol, "AvRevertMmThreadCharacteristics");
            let _ = resolve_fn(resolve_propsys_symbol, "PropVariantToStringAlloc");
            for mf in [
                "MFCreateAlignedMemoryBuffer",
                "MFCreateMediaType",
                "MFCreateMemoryBuffer",
                "MFCreateSample",
                "MFShutdown",
                "MFStartup",
            ] {
                let _ = resolve_fn(resolve_mfplat_symbol, mf);
            }
        }
    }

    #[test]
    fn d3d9_builtin_uses_fallback_after_disk_priority() {
        let mut builtins = windows_runtime::core::module_table::BuiltinModuleRegistry::new();
        crate::win32::register_core_builtins(&mut builtins);
        let Some(entry) = builtins.find("d3d9.dll") else {
            panic!("d3d9.dll must be registered in core builtins");
        };
        assert_eq!(
            entry.priority,
            windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk
        );
    }
    
}
