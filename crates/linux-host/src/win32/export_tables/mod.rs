// Copyright (c) budicuy by dolphin developer 2026
//! Katalog ekspor sumber tunggal untuk citra PE64 sintetis builtin (`ntdll`, `ws2_32`, dll.).

extern crate alloc;

mod ntdll_ws2;
mod win32_tables;

use alloc::vec::Vec;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::module_table::BuiltinSymbolResolver;
use windows_runtime::core::pe_synth::{PeExportSpec, PeStubKind};
use windows_runtime::symbols::SymbolRegistry;

pub use ntdll_ws2::{NTDLL_USER_EXPORTS, WS2_32_BSD_ORDINALS};

pub(super) fn push_unique<'a>(
    out: &mut Vec<(PeExportSpec<'a>, VirtualAddress)>,
    name: &'a str,
    ordinal: Option<u16>,
    stub_kind: PeStubKind,
    target: VirtualAddress,
) {
    if out.iter().any(|(s, _)| s.name == name) {
        return;
    }
    if let Some(ord) = ordinal
        && out.iter().any(|(s, _)| s.ordinal == Some(ord))
    {
        return;
    }
    out.push((
        PeExportSpec {
            name,
            ordinal,
            stub_kind,
        },
        target,
    ));
}

pub(super) fn push_resolved_names(
    out: &mut Vec<(PeExportSpec<'static>, VirtualAddress)>,
    resolver: BuiltinSymbolResolver,
    names: &'static [&'static str],
) {
    for &name in names {
        if let Some(va) = resolver(SymbolLookup::Name(name)) {
            push_unique(out, name, None, PeStubKind::IndirectHdisp, va);
        }
    }
}

pub(super) extern "win64" fn placeholder_export() -> u32 {
    0
}

/// export_specs_for_builtin - Menghasilkan daftar spesifikasi ekspor tunggal untuk citra PE64 builtin.
pub fn export_specs_for_builtin(
    dll_name: &str,
    resolver: BuiltinSymbolResolver,
) -> Vec<(PeExportSpec<'static>, VirtualAddress)> {
    let mut out: Vec<(PeExportSpec<'static>, VirtualAddress)> = Vec::new();
    let registry = SymbolRegistry::full();
    let canonical = match dll_name.to_ascii_lowercase().as_str() {
        "kernelbase.dll" => "kernel32.dll",
        "ucrtbase.dll" => "msvcrt.dll",
        _ => dll_name,
    };

    if dll_name.eq_ignore_ascii_case("ntdll.dll") {
        ntdll_ws2::push_ntdll_exports(&mut out, resolver);
        return out;
    }

    if dll_name.eq_ignore_ascii_case("ws2_32.dll") {
        ntdll_ws2::push_ws2_32_exports(&mut out, resolver);
    }

    for entry in registry.entries() {
        if entry.library.eq_ignore_ascii_case(canonical)
            && let Some(va) = resolver(SymbolLookup::Name(entry.name))
        {
            push_unique(&mut out, entry.name, None, PeStubKind::IndirectHdisp, va);
        }
    }

    win32_tables::push_win32_extra_exports(&mut out, canonical, resolver);

    if out.is_empty() {
        push_unique(
            &mut out,
            "DllCanUnloadNow",
            Some(1),
            PeStubKind::IndirectHdisp,
            VirtualAddress::new(u64::try_from((placeholder_export as *const ()).addr()).unwrap_or(0)),
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_tables_ntdll_contains_all_implemented_nt_zw_rtl_pairs() {
        let specs = export_specs_for_builtin("ntdll.dll", crate::win32::ntdll::resolve_ntdll_symbol);
        for &(nt_name, zw_name, ssn) in crate::win32::ntdll_syscalls::NTDLL_CONTIGUOUS_SYSCALLS {
            let nt_entry = specs.iter().find(|(s, _)| s.name == nt_name);
            let zw_entry = specs.iter().find(|(s, _)| s.name == zw_name);
            assert!(nt_entry.is_some(), "missing {nt_name}");
            assert!(zw_entry.is_some(), "missing {zw_name}");
            assert_eq!(nt_entry.map(|(s, _)| s.stub_kind), Some(PeStubKind::Win10Syscall { ssn }));
            assert_eq!(zw_entry.map(|(s, _)| s.stub_kind), Some(PeStubKind::Win10Syscall { ssn }));
        }
        assert!(specs.iter().any(|(s, _)| s.name == "RtlGetVersion"));
        assert!(specs.iter().any(|(s, _)| s.name == "NtClose"));
        assert!(specs.iter().any(|(s, _)| s.name == "NtOpenKeyEx"));
        assert!(specs.iter().any(|(s, _)| s.name == "NtQueryObject"));
        assert!(specs.iter().any(|(s, _)| s.name == "ZwQueryInformationProcess"));
        assert!(specs.iter().any(|(s, _)| s.name == "NtQueryInformationProcess"));
        assert!(specs.len() >= 520);
    }
}
