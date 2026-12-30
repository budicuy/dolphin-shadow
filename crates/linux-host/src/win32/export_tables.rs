// Copyright (c) budicuy by dolphin developer 2026
//! Katalog ekspor sumber tunggal untuk citra PE64 sintetis builtin (`ntdll`, `ws2_32`, dll.).

extern crate alloc;

use alloc::vec::Vec;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::module_table::BuiltinSymbolResolver;
use windows_runtime::core::pe_synth::{PeExportSpec, PeStubKind};
use windows_runtime::symbols::SymbolRegistry;

/// Seluruh simbol non-syscall (`Rtl*`, `Ldr*`, `Dbg*`, `__C_specific_handler`) pada `ntdll.dll`.
pub const NTDLL_USER_EXPORTS: &[&str] = &[
    "DbgBreakPoint",
    "LdrRegisterDllNotification",
    "LdrUnregisterDllNotification",
    "RtlAddGrowableFunctionTable",
    "RtlAddVectoredExceptionHandler",
    "RtlCaptureStackBackTrace",
    "RtlDeleteGrowableFunctionTable",
    "RtlDllShutdownInProgress",
    "RtlFormatCurrentUserKeyPath",
    "RtlFreeUnicodeString",
    "RtlGetLastNtStatus",
    "RtlGetNtVersionNumbers",
    "RtlGetVersion",
    "RtlNtStatusToDosError",
    "RtlSetLastWin32Error",
    "wine_get_version",
    "RtlGrowFunctionTable",
    "RtlInitUnicodeString",
    "RtlPcToFileHeader",
    "RtlRemoveVectoredExceptionHandler",
    "RtlVerifyVersionInfo",
    "__C_specific_handler",
];

/// Pasangan `(nama_bsd, ordinal_resmi)` untuk `ws2_32.dll`.
pub const WS2_32_BSD_ORDINALS: &[(&str, u16)] = &[
    ("accept", 1),
    ("bind", 2),
    ("closesocket", 3),
    ("connect", 4),
    ("getpeername", 5),
    ("getsockname", 6),
    ("getsockopt", 7),
    ("htonl", 8),
    ("htons", 9),
    ("ioctlsocket", 10),
    ("inet_addr", 11),
    ("inet_ntoa", 12),
    ("listen", 13),
    ("ntohl", 14),
    ("ntohs", 15),
    ("recv", 16),
    ("recvfrom", 17),
    ("select", 18),
    ("send", 19),
    ("sendto", 20),
    ("setsockopt", 21),
    ("shutdown", 22),
    ("socket", 23),
    ("gethostbyaddr", 51),
    ("gethostbyname", 52),
    ("getprotobyname", 53),
    ("getservbyname", 55),
    ("getservbyport", 56),
    ("gethostname", 57),
    ("WSAAsyncGetHostByName", 103),
    ("WSACancelAsyncRequest", 108),
    ("WSAGetLastError", 111),
    ("WSASetLastError", 112),
    ("WSAStartup", 115),
    ("WSACleanup", 116),
    ("__WSAFDIsSet", 151),
];

fn push_unique<'a>(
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

/// export_specs_for_builtin - Menghasilkan daftar spesifikasi ekspor tunggal untuk citra PE64 builtin.
///
/// # Parameters
/// - `dll_name`: Nama kanonis DLL (mis. `"ntdll.dll"`, `"ws2_32.dll"`, `"kernel32.dll"`).
/// - `resolver`: Resolver simbol host untuk DLL terkait.
///
/// # Returns
/// Daftar `(PeExportSpec, VirtualAddress)` yang mencakup seluruh simbol bernama dan ordinal.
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
        let fallback_va = VirtualAddress::new(
            u64::try_from((placeholder_export as *const ()).addr()).unwrap_or(0),
        );
        for &(nt_name, zw_name, ssn) in crate::win32::ntdll_syscalls::NTDLL_CONTIGUOUS_SYSCALLS {
            let va_nt = resolver(SymbolLookup::Name(nt_name)).unwrap_or(fallback_va);
            let va_zw = resolver(SymbolLookup::Name(zw_name)).unwrap_or(va_nt);
            push_unique(&mut out, nt_name, None, PeStubKind::Win10Syscall { ssn }, va_nt);
            push_unique(&mut out, zw_name, None, PeStubKind::Win10Syscall { ssn }, va_zw);
        }
        for &user_name in NTDLL_USER_EXPORTS {
            if let Some(va) = resolver(SymbolLookup::Name(user_name)) {
                push_unique(&mut out, user_name, None, PeStubKind::IndirectHdisp, va);
            }
        }
        return out;
    }

    if dll_name.eq_ignore_ascii_case("ws2_32.dll") {
        for &(name, ord) in WS2_32_BSD_ORDINALS {
            let va_opt = resolver(SymbolLookup::Name(name))
                .or_else(|| resolver(SymbolLookup::Ordinal(ord)));
            if let Some(va) = va_opt {
                push_unique(&mut out, name, Some(ord), PeStubKind::IndirectHdisp, va);
            }
        }
        if let Some(va) = resolver(SymbolLookup::Name("WSAConnect")) {
            push_unique(&mut out, "WSAConnect", None, PeStubKind::IndirectHdisp, va);
        }
    }

    for entry in registry.entries() {
        if entry.library.eq_ignore_ascii_case(canonical)
            && let Some(va) = resolver(SymbolLookup::Name(entry.name))
        {
            push_unique(&mut out, entry.name, None, PeStubKind::IndirectHdisp, va);
        }
    }

    if canonical.eq_ignore_ascii_case("kernel32.dll") {
        for extra in [
            "SetProcessAffinityMask",
            "FindResourceExW",
            "FindResourceExA",
            "EnumResourceNamesA",
            "EnumResourceLanguagesA",
            "EnumResourceLanguagesW",
            "EnumResourceTypesA",
            "EnumResourceTypesW",
            "EnumResourceNamesW",
            "FindResourceA",
            "GetEnvironmentStrings",
            "FreeEnvironmentStringsA",
            "LCMapStringA",
            "GetStringTypeA",
            "GetLocaleInfoA",
            "GetCommandLineA",
            "lstrcpynA",
            "lstrcmpA",
            "lstrcatA",
            "K32GetModuleFileNameExA",
            "K32GetModuleFileNameExW",
            "QueryFullProcessImageNameA",
            "QueryFullProcessImageNameW",
            "Process32First",
            "Process32Next",
            "Process32FirstW",
            "Process32NextW",
            "OpenProcess",
        ] {
            if let Some(va) = resolver(SymbolLookup::Name(extra)) {
                push_unique(&mut out, extra, None, PeStubKind::IndirectHdisp, va);
            }
        }
    }

    if canonical.eq_ignore_ascii_case("psapi.dll") {
        for extra in [
            "GetProcessMemoryInfo",
            "GetModuleFileNameExA",
            "GetModuleFileNameExW",
            "GetProcessImageFileNameA",
            "GetProcessImageFileNameW",
            "EnumProcessModules",
            "EnumProcessModulesEx",
            "GetModuleInformation",
        ] {
            if let Some(va) = resolver(SymbolLookup::Name(extra)) {
                push_unique(&mut out, extra, None, PeStubKind::IndirectHdisp, va);
            }
        }
    }

    // Minimal placeholder export for stub-only DLLs so PE64 image always carries a valid `.edata`.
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

extern "win64" fn placeholder_export() -> u32 {
    0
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
