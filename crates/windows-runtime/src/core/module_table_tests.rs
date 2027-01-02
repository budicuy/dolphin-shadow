// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `module_table.rs`.

use super::*;

fn sample_resolver(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    match lookup {
        SymbolLookup::Name("ProbePing") => Some(VirtualAddress::new(0x0000_7000_0000_1234)),
        _ => None,
    }
}

#[test]
fn module_table_lookup_by_name_handle_and_address_succeeds() {
    let mut table = ModuleTable::new();
    table.insert(ModuleEntry {
        handle: ModuleHandle(0x1_4000_0000),
        canonical_name: normalize_ascii_lower("App.exe"),
        full_path_utf16: SmallVec::new(),
        image_size: 0x3000,
        ref_count: 1,
        tls_slot_index: None,
        origin: ModuleOrigin::MappedImage,
        state: ModuleInitState::Attached,
    });
    table.insert(ModuleEntry {
        handle: ModuleHandle(0x1_8000_0000),
        canonical_name: normalize_ascii_lower("Plugin_Core.DLL"),
        full_path_utf16: SmallVec::new(),
        image_size: 0x2000,
        ref_count: 1,
        tls_slot_index: Some(0),
        origin: ModuleOrigin::MappedImage,
        state: ModuleInitState::Attached,
    });

    assert_eq!(
        table.find_by_name("plugin_core.dll").map(|e| e.handle),
        Some(ModuleHandle(0x1_8000_0000))
    );
    assert_eq!(
        table
            .find_by_address(VirtualAddress::new(0x1_8000_1040))
            .map(|e| e.canonical_str()),
        Some("plugin_core.dll")
    );
    assert_eq!(
        table.detach_order_reversed().as_slice(),
        &[ModuleHandle(0x1_8000_0000), ModuleHandle(0x1_4000_0000)]
    );
    assert!(table.remove_by_handle(ModuleHandle(0x1_8000_0000)).is_some());
    assert!(table.find_by_handle(ModuleHandle(0x1_8000_0000)).is_none());
}

#[test]
fn builtin_module_registry_resolves_registered_virtual_module_and_symbol() {
    let mut registry = BuiltinModuleRegistry::new();
    let handle = ModuleHandle(0xFFFF_0000_0000_0001);
    registry.register("Host_Virtual_Probe.DLL", handle, sample_resolver);

    let found = registry.find("host_virtual_probe.dll");
    assert_eq!(found.map(|e| e.handle), Some(handle));
    assert_eq!(
        registry.resolve_symbol(handle, SymbolLookup::Name("ProbePing")),
        Some(VirtualAddress::new(0x0000_7000_0000_1234))
    );
    assert_eq!(
        registry.resolve_symbol(handle, SymbolLookup::Name("Unknown")),
        None
    );
}

#[test]
fn builtin_module_registry_extracts_basename_from_full_windows_and_unix_paths() {
    assert_eq!(
        extract_module_basename(r"D:\App\SampleApp_Data\Plugins\x86_64\vulkan-1.dll"),
        "vulkan-1.dll"
    );
    assert_eq!(
        extract_module_basename("/tmp/pfx/drive_c/windows/system32/VULKAN-1.DLL"),
        "VULKAN-1.DLL"
    );
    assert_eq!(extract_module_basename("kernel32.dll"), "kernel32.dll");

    let mut registry = BuiltinModuleRegistry::new();
    let handle = ModuleHandle(0xFFFF_0000_0000_0008);
    registry.register("vulkan-1.dll", handle, sample_resolver);
    assert_eq!(
        registry
            .find_by_path_or_name(r"D:\App\SampleApp_Data\Plugins\x86_64\VULKAN-1.DLL")
            .map(|entry| (entry.handle, entry.priority)),
        Some((handle, BuiltinPriority::OverrideDisk))
    );
}

#[test]
fn builtin_module_registry_preserves_override_and_fallback_after_disk_priorities() {
    let mut registry = BuiltinModuleRegistry::new();
    let override_handle = ModuleHandle(0xFFFF_0000_0000_0023);
    let fallback_handle = ModuleHandle(0xFFFF_0000_0000_0027);
    registry.register_with_priority(
        "dinput8.dll",
        override_handle,
        sample_resolver,
        BuiltinPriority::OverrideDisk,
    );
    registry.register_with_priority(
        "VCRUNTIME140.DLL",
        fallback_handle,
        sample_resolver,
        BuiltinPriority::FallbackAfterDisk,
    );

    assert_eq!(
        registry.find("DINPUT8.DLL").map(|entry| (entry.handle, entry.priority)),
        Some((override_handle, BuiltinPriority::OverrideDisk))
    );
    assert_eq!(
        registry.find("vcruntime140.dll").map(|entry| (entry.handle, entry.priority)),
        Some((fallback_handle, BuiltinPriority::FallbackAfterDisk))
    );

    // Re-registrasi wajib memperbarui priority bila modul sama didaftarkan ulang.
    registry.register_with_priority(
        "vcruntime140.dll",
        fallback_handle,
        sample_resolver,
        BuiltinPriority::OverrideDisk,
    );
    assert_eq!(
        registry.find("vcruntime140.dll").map(|entry| entry.priority),
        Some(BuiltinPriority::OverrideDisk)
    );
}

#[test]
fn builtin_module_registry_entries_exposes_all_registered_builtins() {
    let mut registry = BuiltinModuleRegistry::new();
    assert!(registry.entries().is_empty());
    let h1 = ModuleHandle(0xFFFF_0000_0000_0001);
    let h2 = ModuleHandle(0xFFFF_0000_0000_0002);
    registry.register("kernel32.dll", h1, sample_resolver);
    registry.register("ntdll.dll", h2, sample_resolver);
    assert_eq!(registry.entries().len(), 2);
    assert_eq!(registry.entries()[0].handle, h1);
    assert_eq!(registry.entries()[1].handle, h2);
}
