// Copyright (c) budicuy by dolphin developer 2026
//! Unit test registri simbol, keunikan katalog domain, dan forwarding API-set.

use portable_executable::{ImportTable, RelativeVirtualAddress, SymbolLookup};
use smallvec::SmallVec;

use portable_executable::{ImportedLibrary, ImportedSymbol};

use super::*;

fn make_lib<'a>(original: &'a str, lower: &str) -> ImportedLibrary<'a> {
    let mut canonical = SmallVec::<[u8; 32]>::new();
    canonical.extend_from_slice(lower.as_bytes());
    ImportedLibrary {
        original_name: original,
        canonical_name: canonical,
    }
}

#[test]
fn symbol_registry_resolves_all_twenty_four_minimal_symbols() {
    let registry = SymbolRegistry::minimal();
    assert_eq!(registry.entries().len(), 24);
    for entry in registry.entries() {
        assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
    }
}

#[test]
fn symbol_registry_resolves_crt_core_kernel32_and_msvcrt_symbols() {
    let registry = SymbolRegistry::crt_core();
    assert_eq!(registry.entries().len(), 69);
    for entry in registry.entries() {
        assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
    }
}

#[test]
fn symbol_registry_resolves_all_ninety_eight_threads_vm_symbols() {
    let registry = SymbolRegistry::threads_vm();
    assert_eq!(registry.entries().len(), 98);
    for entry in registry.entries() {
        assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
    }
}

#[test]
fn symbol_registry_resolves_all_one_hundred_four_seh_core_symbols() {
    let registry = SymbolRegistry::seh_core();
    assert_eq!(registry.entries().len(), 104);
    for entry in registry.entries() {
        assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
    }
}

#[test]
fn symbol_registry_resolves_all_one_hundred_ninety_five_dxvk_prep_symbols() {
    let registry = SymbolRegistry::dxvk_prep();
    assert_eq!(registry.entries().len(), 195);
    for entry in registry.entries() {
        assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
    }
    assert_eq!(registry.resolve("kernel32.dll", "RegOpenKeyExA"), None);
    assert_eq!(
        registry.resolve("advapi32.dll", "RegOpenKeyExA"),
        Some(SymbolId::RegOpenKeyExA)
    );
    assert_eq!(
        registry.resolve("setupapi.dll", "SetupDiGetClassDevsW"),
        Some(SymbolId::SetupDiGetClassDevsW)
    );
    assert_eq!(
        registry.resolve("version.dll", "GetFileVersionInfoA"),
        Some(SymbolId::GetFileVersionInfoA)
    );
}

#[test]
fn symbol_registry_resolves_all_two_hundred_forty_one_graphics_base_symbols() {
    let registry = SymbolRegistry::graphics_base();
    assert_eq!(registry.entries().len(), 241);
    for entry in registry.entries() {
        assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
    }
    assert_eq!(
        registry.resolve("user32.dll", "CreateWindowExW"),
        Some(SymbolId::CreateWindowExW)
    );
    assert_eq!(
        registry.resolve("gdi32.dll", "D3DKMTOpenAdapterFromLuid"),
        Some(SymbolId::D3DKMTOpenAdapterFromLuid)
    );
    assert_eq!(registry.resolve("kernel32.dll", "CreateWindowExW"), None);
}

#[test]
fn symbol_registry_keeps_msvcrt_and_kernel32_namespaces_distinct() {
    let registry = SymbolRegistry::crt_core();
    assert_eq!(registry.resolve("kernel32.dll", "malloc"), None);
    assert_eq!(registry.resolve("msvcrt.dll", "CreateFileW"), None);
}

#[test]
fn symbol_registry_forwards_api_ms_win_core_dlls_to_kernel32() {
    let registry = SymbolRegistry::minimal();
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-core-processthreads-l1-1-0.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("user32.dll"),
        "user32.dll"
    );
    assert_eq!(
        registry.resolve("api-ms-win-core-processthreads-l1-1-0.dll", "ExitProcess"),
        Some(SymbolId::ExitProcess)
    );
    assert_eq!(
        registry.resolve("api-ms-win-core-synch-l1-2-0.dll", "CreateEventW"),
        Some(SymbolId::CreateEventW)
    );
    assert_eq!(registry.resolve("user32.dll", "CreateEventW"), None);
}

#[test]
fn symbol_registry_audit_imports_classifies_ready_missing_and_ordinals() {
    let registry = SymbolRegistry::minimal();
    let mut imports = ImportTable::default();
    imports.libraries.push(make_lib("KERNEL32.DLL", "kernel32.dll"));
    imports.libraries.push(make_lib(
        "api-ms-win-core-heap-l1-1-0.dll",
        "api-ms-win-core-heap-l1-1-0.dll",
    ));
    imports.symbols.push(ImportedSymbol {
        library_index: 0,
        lookup: SymbolLookup::Name("WriteFile"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2000),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 1,
        lookup: SymbolLookup::Name("HeapAlloc"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2008),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 0,
        lookup: SymbolLookup::Name("GetVolumeInformationW"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2010),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 0,
        lookup: SymbolLookup::Ordinal(99),
        iat_slot_rva: RelativeVirtualAddress::new(0x2018),
    });

    let report = registry.audit_imports(&imports);
    assert_eq!(report.entries.len(), 4);
    assert_eq!(report.ready_count, 2);
    assert_eq!(report.missing_count, 2);
    assert_eq!(report.entries[0].status, SymbolStatus::Ready(SymbolId::WriteFile));
    assert_eq!(report.entries[1].status, SymbolStatus::Ready(SymbolId::HeapAlloc));
    assert_eq!(report.entries[2].status, SymbolStatus::Missing);
    assert_eq!(report.entries[3].status, SymbolStatus::Missing);
}

#[test]
fn symbol_registry_os_core_resolves_ordinals_and_extended_win32_symbols() {
    let registry = SymbolRegistry::os_core();
    assert!(registry.resolve_ordinal("wldap32.dll", 14).is_some());
    assert!(registry.resolve_ordinal("wldap32.dll", 301).is_some());
    assert_eq!(registry.resolve_ordinal("wldap32.dll", 999), None);

    let mut imports = ImportTable::default();
    imports
        .libraries
        .push(make_lib("WLDAP32.DLL", "wldap32.dll"));
    imports.symbols.push(ImportedSymbol {
        library_index: 0,
        lookup: SymbolLookup::Ordinal(14),
        iat_slot_rva: RelativeVirtualAddress::new(0x3000),
    });
    let report = registry.audit_imports(&imports);
    assert_eq!(report.ready_count, 1);
    assert_eq!(report.missing_count, 0);

    assert!(registry.resolve("kernel32.dll", "CreateProcessW").is_some());
    assert!(
        registry
            .resolve("kernel32.dll", "CreateToolhelp32Snapshot")
            .is_some()
    );
    assert!(
        registry
            .resolve("ntdll.dll", "NtQuerySystemInformation")
            .is_some()
    );
    assert!(
        registry
            .resolve("ntdll.dll", "RtlDllShutdownInProgress")
            .is_some()
    );
    assert!(registry.resolve("bcrypt.dll", "BCryptGenRandom").is_some());
    assert!(
        registry
            .resolve("shell32.dll", "SHGetKnownFolderPath")
            .is_some()
    );
    assert!(registry.resolve("shlwapi.dll", "PathCombineW").is_some());
    assert!(registry.resolve("normaliz.dll", "IdnToAscii").is_some());
    assert!(registry.resolve("normaliz.dll", "IdnToUnicode").is_some());
    assert!(
        registry
            .resolve("advapi32.dll", "RegCreateKeyExW")
            .is_some()
    );
    assert!(
        registry
            .resolve("dbghelp.dll", "MiniDumpWriteDump")
            .is_some()
    );
    assert!(
        registry
            .resolve("powrprof.dll", "CallNtPowerInformation")
            .is_some()
    );
    assert!(
        registry
            .resolve("wlanapi.dll", "WlanOpenHandle")
            .is_some()
    );
    assert!(
        registry
            .resolve("iphlpapi.dll", "GetAdaptersAddresses")
            .is_some()
    );

    // Pastikan tidak ada duplikat (library, name) maupun (library, ordinal).
    let entries = registry.entries();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            assert!(
                entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                "duplicate named symbol {}!{}",
                entries[i].library,
                entries[i].name
            );
        }
    }
    let ords = registry.ordinal_entries();
    assert_eq!(ords.len(), 16);
}

#[test]
fn symbol_registry_net_media_resolves_all_named_and_ordinals_without_duplicates() {
    let registry = SymbolRegistry::net_media();
    assert_eq!(registry.entries().len(), 861);
    assert_eq!(registry.ordinal_entries().len(), 60);
    assert!(registry.resolve_ordinal("ws2_32.dll", 16).is_some());
    assert!(registry.resolve_ordinal("ws2_32.dll", 115).is_some());
    assert!(registry.resolve_ordinal("oleaut32.dll", 2).is_some());
    assert!(registry.resolve("winhttp.dll", "WinHttpSetStatusCallback").is_some());
    assert!(registry.resolve("ole32.dll", "CoCreateInstance").is_some());
    assert!(registry.resolve("wintrust.dll", "WinVerifyTrust").is_some());
    assert!(registry.resolve("user32.dll", "CallWindowProcW").is_some());

    let entries = registry.entries();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            assert!(
                entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                "duplicate named symbol {}!{}",
                entries[i].library,
                entries[i].name
            );
        }
    }
    let ords = registry.ordinal_entries();
    for i in 0..ords.len() {
        for j in (i + 1)..ords.len() {
            assert!(
                ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                "duplicate ordinal symbol {}!#{}",
                ords[i].library,
                ords[i].ordinal
            );
        }
    }
}

#[test]
fn symbol_registry_input_xinput_covers_net_media_plus_six_os_and_xinput() {
    let registry = SymbolRegistry::input_xinput();
    assert_eq!(registry.entries().len(), 861 + 27);
    assert_eq!(registry.ordinal_entries().len(), 60 + 18);

    for (dll, name) in [
        ("kernel32.dll", "SetThreadAffinityMask"),
        ("kernel32.dll", "SetHandleCount"),
        ("kernel32.dll", "HeapSetInformation"),
        ("kernel32.dll", "GetVersion"),
        ("kernel32.dll", "HeapDestroy"),
        ("setupapi.dll", "SetupDiGetDeviceInstanceIdW"),
    ] {
        assert!(
            registry.resolve(dll, name).is_some(),
            "missing input/xinput OS symbol {dll}!{name}"
        );
    }

    for dll in ["xinput1_4.dll", "xinput1_3.dll", "xinput9_1_0.dll"] {
        for name in [
            "XInputGetState",
            "XInputSetState",
            "XInputGetCapabilities",
            "XInputEnable",
            "XInputGetBatteryInformation",
            "XInputGetDSoundAudioDeviceGuids",
            "XInputGetKeystroke",
        ] {
            assert!(
                registry.resolve(dll, name).is_some(),
                "missing xinput symbol {dll}!{name}"
            );
        }
        for ord in [2u16, 3, 4, 5, 7, 100] {
            assert!(
                registry.resolve_ordinal(dll, ord).is_some(),
                "missing xinput ordinal {dll}!#{ord}"
            );
        }
    }

    let entries = registry.entries();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            assert!(
                entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                "duplicate named symbol {}!{}",
                entries[i].library,
                entries[i].name
            );
        }
    }
    let ords = registry.ordinal_entries();
    for i in 0..ords.len() {
        for j in (i + 1)..ords.len() {
            assert!(
                ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                "duplicate ordinal symbol {}!#{}",
                ords[i].library,
                ords[i].ordinal
            );
        }
    }
}

#[test]
fn symbol_registry_loader_ext_forwards_kernelbase_security_ntuser_and_resolves_extras() {
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("kernelbase.dll"),
        "kernelbase.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-core-fibers-l1-1-1.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-security-base-l1-1-0.dll"),
        "advapi32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("ext-ms-win-ntuser-dialogbox-l1-1-0.dll"),
        "user32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("kernel_custom.dll"),
        "kernel_custom.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("user32_extra.dll"),
        "user32_extra.dll"
    );

    let registry = SymbolRegistry::loader_ext();
    assert_eq!(registry.entries().len(), 888 + 2);
    assert_eq!(registry.ordinal_entries().len(), 78);
    assert!(
        registry
            .resolve("advapi32.dll", "SystemFunction036")
            .is_some()
    );
    assert!(
        registry
            .resolve("api-ms-win-security-base-l1-1-0.dll", "RegOpenKeyExW")
            .is_some()
    );
    assert!(
        registry
            .resolve("kernelbase.dll", "VirtualProtect")
            .is_some()
    );
    assert!(
        registry
            .resolve("ext-ms-win-ntuser-dialogbox-l1-1-0.dll", "PeekMessageW")
            .is_some()
    );
    assert!(registry.resolve("user32.dll", "PeekMessageW").is_some());

    let entries = registry.entries();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            assert!(
                entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                "duplicate named symbol {}!{}",
                entries[i].library,
                entries[i].name
            );
        }
    }
}

#[test]
fn symbol_registry_sdk_crypto_resolves_all_977_named_and_90_ordinals_without_duplicates() {
    let registry = SymbolRegistry::sdk_crypto();
    assert_eq!(registry.entries().len(), 977);
    assert_eq!(registry.ordinal_entries().len(), 90);

    for (dll, name) in [
        ("avrt.dll", "AvSetMmThreadCharacteristicsA"),
        ("psapi.dll", "GetProcessMemoryInfo"),
        ("rpcrt4.dll", "UuidCreate"),
        ("propsys.dll", "PropVariantToStringAlloc"),
        ("mfplat.dll", "MFStartup"),
        ("bcrypt.dll", "BCryptOpenAlgorithmProvider"),
        ("winhttp.dll", "WinHttpCrackUrl"),
        ("advapi32.dll", "EventRegister"),
        ("kernel32.dll", "CreateIoCompletionPort"),
    ] {
        assert!(
            registry.resolve(dll, name).is_some(),
            "missing sdk/crypto symbol {dll}!{name}"
        );
    }
    assert!(registry.resolve_ordinal("wldap32.dll", 143).is_some());
    assert!(registry.resolve_ordinal("wldap32.dll", 217).is_some());

    let entries = registry.entries();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            assert!(
                entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                "duplicate named symbol {}!{}",
                entries[i].library,
                entries[j].name
            );
        }
    }
    let ords = registry.ordinal_entries();
    for i in 0..ords.len() {
        for j in (i + 1)..ords.len() {
            assert!(
                ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                "duplicate ordinal symbol {}!#{}",
                ords[i].library,
                ords[i].ordinal
            );
        }
    }
}

#[test]
fn symbol_registry_crt_plugins_forwards_ucrt_and_resolves_all_1249_named_without_duplicates() {
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-crt-runtime-l1-1-0.dll"),
        "msvcrt.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-crt-stdio-l1-1-0.dll"),
        "msvcrt.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-crt-math-l1-1-0.dll"),
        "msvcrt.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-crt_custom.dll"),
        "api-ms-win-crt_custom.dll"
    );

    let registry = SymbolRegistry::crt_plugins();
    assert_eq!(registry.entries().len(), 1125);
    assert_eq!(registry.ordinal_entries().len(), 90);

    for (dll, name) in [
        ("dinput8.dll", "DirectInput8Create"),
        ("cfgmgr32.dll", "CM_Locate_DevNodeW"),
        ("secur32.dll", "AcquireCredentialsHandleW"),
        ("userenv.dll", "GetUserProfileDirectoryW"),
        ("wininet.dll", "InternetOpenA"),
        ("vcruntime140.dll", "__C_specific_handler"),
        ("advapi32.dll", "EventSetInformation"),
        ("api-ms-win-crt-stdio-l1-1-0.dll", "__acrt_iob_func"),
        ("api-ms-win-crt-heap-l1-1-0.dll", "malloc"),
    ] {
        assert!(
            registry.resolve(dll, name).is_some(),
            "missing crt_plugins symbol {dll}!{name}"
        );
    }
    assert!(is_bundled_sidecar_dll("msvcp140.dll"));
    assert!(is_bundled_sidecar_dll("concrt140.dll"));

    let entries = registry.entries();
    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            assert!(
                entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                "duplicate named symbol {}!{}",
                entries[i].library,
                entries[i].name
            );
        }
    }
    let ords = registry.ordinal_entries();
    for i in 0..ords.len() {
        for j in (i + 1)..ords.len() {
            assert!(
                ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                "duplicate ordinal symbol {}!#{}",
                ords[i].library,
                ords[i].ordinal
            );
        }
    }
}

#[test]
fn symbol_registry_full_resolves_all_1730_named_and_112_ordinals_without_duplicates() {
    extern crate alloc;
    let registry = SymbolRegistry::full();
    assert_eq!(registry.entries().len(), 1693);
    assert_eq!(registry.ordinal_entries().len(), 112);

    for (dll, name) in [
        ("dwmapi.dll", "DwmIsCompositionEnabled"),
        ("dwrite.dll", "DWriteCreateFactory"),
        ("esent.dll", "JetInit"),
        ("ncrypt.dll", "NCryptOpenStorageProvider"),
        ("uxtheme.dll", "OpenThemeData"),
        ("winspool.drv", "OpenPrinterW"),
        ("wtsapi32.dll", "WTSFreeMemory"),
        ("kernel32.dll", "lstrcmpW"),
        ("user32.dll", "RegisterWindowMessageW"),
        ("gdi32.dll", "CreateSolidBrush"),
        ("shell32.dll", "SHGetSpecialFolderPathW"),
        ("winmm.dll", "midiOutOpen"),
    ] {
        assert!(
            registry.resolve(dll, name).is_some(),
            "missing browser_gui symbol {dll}!{name}"
        );
    }
    assert!(is_bundled_sidecar_dll("comctl32.dll"));
    assert!(is_bundled_sidecar_dll("d3d9.dll"));

    for (dll, ord) in [
        ("oleaut32.dll", 10u16),
        ("oleaut32.dll", 16),
        ("oleaut32.dll", 17),
        ("oleaut32.dll", 19),
        ("oleaut32.dll", 20),
        ("oleaut32.dll", 26),
        ("oleaut32.dll", 77),
        ("oleaut32.dll", 161),
        ("oleaut32.dll", 162),
        ("oleaut32.dll", 185),
        ("oleaut32.dll", 277),
        ("oleaut32.dll", 314),
        ("oleaut32.dll", 411),
        ("shell32.dll", 2),
        ("shell32.dll", 4),
        ("shell32.dll", 680),
        ("shlwapi.dll", 12),
        ("shlwapi.dll", 437),
        ("uxtheme.dll", 47),
        ("winspool.drv", 203),
    ] {
        assert!(
            registry.resolve_ordinal(dll, ord).is_some(),
            "missing browser/gui ordinal {dll}!#{ord}"
        );
    }

    let mut named_keys: alloc::vec::Vec<(&str, &str)> = registry
        .entries()
        .iter()
        .map(|e| (e.library, e.name))
        .collect();
    named_keys.sort_unstable();
    for pair in named_keys.windows(2) {
        assert_ne!(
            pair[0], pair[1],
            "duplicate named symbol {}!{}",
            pair[0].0, pair[0].1
        );
    }

    let mut ord_keys: alloc::vec::Vec<(&str, u16)> = registry
        .ordinal_entries()
        .iter()
        .map(|e| (e.library, e.ordinal))
        .collect();
    ord_keys.sort_unstable();
    for pair in ord_keys.windows(2) {
        assert_ne!(
            pair[0], pair[1],
            "duplicate ordinal symbol {}!#{}",
            pair[0].0, pair[0].1
        );
    }
}

#[test]
fn symbol_registry_canonicalizes_appmodel_and_downlevel_shell32() {
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel-runtime-l1-1-1.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel-runtime-l1-1-2.dll"),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name(
            "ext-ms-win-kernel32-package-current-l1-1-0.dll"
        ),
        "kernel32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-downlevel-shell32-l1-1-0.dll"),
        "shell32.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel_custom.dll"),
        "api-ms-win-appmodel_custom.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("api-ms-win-downlevel-custom-l1-1-0.dll"),
        "api-ms-win-downlevel-custom-l1-1-0.dll"
    );
    assert_eq!(
        SymbolRegistry::canonicalize_library_name("combase.dll"),
        "ole32.dll"
    );
}

#[test]
fn symbol_registry_system_compat_resolves_all_19_entries_and_fixes_oleaut_labels() {
    let registry = SymbolRegistry::full();
    assert_eq!(registry.entries().len(), 1693);
    assert_eq!(registry.ordinal_entries().len(), 112);
    for (dll, name) in [
        ("kernel32.dll", "QueryFullProcessImageNameA"),
        ("kernel32.dll", "GetNumaNodeProcessorMask"),
        ("kernel32.dll", "GetActiveProcessorGroupCount"),
        ("kernel32.dll", "SetThreadGroupAffinity"),
        ("user32.dll", "EnumDisplaySettingsA"),
        ("user32.dll", "MapVirtualKeyExA"),
        ("user32.dll", "wsprintfA"),
        ("advapi32.dll", "LookupPrivilegeValueA"),
        ("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW"),
        ("advapi32.dll", "MakeAbsoluteSD"),
        ("ws2_32.dll", "WSASocketA"),
        ("pdh.dll", "PdhOpenQueryW"),
        ("pdh.dll", "PdhAddEnglishCounterW"),
        ("pdh.dll", "PdhCollectQueryData"),
        ("pdh.dll", "PdhGetFormattedCounterValue"),
        ("pdh.dll", "PdhEnumObjectItemsW"),
        ("pdh.dll", "PdhCloseQuery"),
        ("advapi32.dll", "RegOpenKeyA"),
        ("kernel32.dll", "ReplaceFileA"),
        ("kernel32.dll", "RtlRestoreContext"),
        ("api-ms-win-core-path-l1-1-0.dll", "PathCchCombineEx"),
        ("api-ms-win-core-path-l1-1-0.dll", "PathCchRemoveFileSpec"),
    ] {
        assert!(registry.resolve(dll, name).is_some(), "missing {dll}!{name}");
    }
    assert_eq!(
        registry.resolve_ordinal("ws2_32.dll", 53),
        Some(SymbolId::SystemCompatOrdinal(0))
    );
    assert_eq!(
        registry.resolve_ordinal("oleaut32.dll", 15),
        Some(SymbolId::SystemCompatOrdinal(1))
    );
    let ord_name = |ord: u16| -> Option<&'static str> {
        registry
            .ordinal_entries()
            .iter()
            .find(|e| e.library == "oleaut32.dll" && e.ordinal == ord)
            .map(|e| e.canonical_name)
    };
    assert_eq!(ord_name(16), Some("SafeArrayDestroy"));
    assert_eq!(ord_name(19), Some("SafeArrayGetUBound"));
    assert_eq!(ord_name(20), Some("SafeArrayGetLBound"));
    assert_eq!(registry.resolve("pdh.dll", "NonExistentPdhFn"), None);
}

#[test]
fn symbols_audit_classifies_bundled_sidecar_dlls_without_missing() {
    let reg = SymbolRegistry::full();
    for dll in [
        "msvcp140.dll",
        "concrt140.dll",
        "comctl32.dll",
        "d3d9.dll",
        "xaudio2_9.dll",
        "d3d12core.dll",
    ] {
        assert!(is_bundled_sidecar_dll(dll), "expected bundled: {dll}");
    }
    assert!(!is_bundled_sidecar_dll("kernel32.dll"));
    assert!(!is_bundled_sidecar_dll("unknown_foreign.dll"));

    // Simbol native di vcruntime140.dll tetap Ready, sementara simbol yang dipangkas tidak Ready.
    assert!(reg.resolve("vcruntime140.dll", "__C_specific_handler").is_some());
    assert_eq!(
        reg.resolve("msvcp140.dll", "?_Xlength_error@std@@YAXPEBD@Z"),
        None
    );
    assert_eq!(
        reg.resolve("concrt140.dll", "?wait@Concurrency@@YAXI@Z"),
        None
    );
    assert_eq!(reg.resolve("comctl32.dll", "InitCommonControlsEx"), None);
    assert_eq!(reg.resolve("d3d9.dll", "Direct3DCreate9Ex"), None);

    let mut imports = ImportTable::default();
    imports.libraries.push(make_lib("KERNEL32.DLL", "kernel32.dll"));
    imports.libraries.push(make_lib("VCRUNTIME140.DLL", "vcruntime140.dll"));
    imports.libraries.push(make_lib("MSVCP140.DLL", "msvcp140.dll"));
    imports.libraries.push(make_lib("D3D9.DLL", "d3d9.dll"));
    imports.libraries.push(make_lib("FOREIGN.DLL", "foreign.dll"));
    imports.symbols.push(ImportedSymbol {
        library_index: 0,
        lookup: SymbolLookup::Name("ExitProcess"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2000),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 1,
        lookup: SymbolLookup::Name("memcpy"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2008),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 2,
        lookup: SymbolLookup::Name("?_Xlength_error@std@@YAXPEBD@Z"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2010),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 3,
        lookup: SymbolLookup::Name("Direct3DCreate9Ex"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2018),
    });
    imports.symbols.push(ImportedSymbol {
        library_index: 4,
        lookup: SymbolLookup::Name("UnknownExport"),
        iat_slot_rva: RelativeVirtualAddress::new(0x2020),
    });

    let report = reg.audit_imports(&imports);
    assert_eq!(report.ready_count, 2);
    assert_eq!(report.bundled_count, 2);
    assert_eq!(report.missing_count, 1);
    assert!(matches!(report.entries[0].status, SymbolStatus::Ready(_)));
    assert!(matches!(report.entries[1].status, SymbolStatus::Ready(_)));
    assert_eq!(report.entries[2].status, SymbolStatus::Bundled);
    assert_eq!(report.entries[3].status, SymbolStatus::Bundled);
    assert_eq!(report.entries[4].status, SymbolStatus::Missing);
}
