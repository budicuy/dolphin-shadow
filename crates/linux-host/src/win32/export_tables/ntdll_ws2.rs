// Copyright (c) budicuy by dolphin developer 2026
//! Katalog dan helper ekspor `ntdll.dll` (non-syscall + SSN Win10) serta `ws2_32.dll` (ordinal BSD).

use super::alloc::vec::Vec;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::module_table::BuiltinSymbolResolver;
use windows_runtime::core::pe_synth::{PeExportSpec, PeStubKind};

use super::{placeholder_export, push_resolved_names, push_unique};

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
    "RtlAcquireSRWLockExclusive",
    "RtlAcquireSRWLockShared",
    "RtlReleaseSRWLockExclusive",
    "RtlReleaseSRWLockShared",
    "RtlInitializeSRWLock",
    "RtlTryAcquireSRWLockExclusive",
    "RtlInitializeCriticalSection",
    "RtlEnterCriticalSection",
    "RtlLeaveCriticalSection",
    "RtlDeleteCriticalSection",
    "RtlTryEnterCriticalSection",
    "RtlAllocateHeap",
    "RtlReAllocateHeap",
    "RtlSizeHeap",
    "RtlEncodePointer",
    "RtlExitUserThread",
    "RtlInitializeSListHead",
    "RtlInterlockedPushEntrySList",
    "RtlInterlockedPopEntrySList",
    "RtlInterlockedFlushSList",
    "RtlQueryDepthSList",
    "RtlUnwindEx",
    "RtlVirtualUnwind",
    "RtlFreeHeap",
    "RtlLookupFunctionEntry",
    "RtlCaptureContext",
    "RtlRestoreContext",
    "RtlInitializeCriticalSectionEx",
    "RtlInitializeCriticalSectionAndSpinCount",
    "RtlInitializeConditionVariable",
    "RtlWakeConditionVariable",
    "RtlWakeAllConditionVariable",
    "RtlRestoreLastWin32Error",
    "RtlRaiseException",
    "RtlUnwind",
    "RtlRunOnceExecuteOnce",
    "RtlQueryPerformanceCounter",
    "RtlQueryPerformanceFrequency",
    "RtlExitUserProcess",
    "wine_get_build_id",
    "wine_get_host_version",
    "__wine_dbg_output",
    "VerSetConditionMask",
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

pub(super) fn push_ntdll_exports(
    out: &mut Vec<(PeExportSpec<'static>, VirtualAddress)>,
    resolver: BuiltinSymbolResolver,
) {
    let fallback_va = VirtualAddress::new(
        u64::try_from((placeholder_export as *const ()).addr()).unwrap_or(0),
    );
    for &(nt_name, zw_name, ssn) in crate::win32::ntdll_syscalls::NTDLL_CONTIGUOUS_SYSCALLS {
        let va_nt = resolver(SymbolLookup::Name(nt_name)).unwrap_or(fallback_va);
        let va_zw = resolver(SymbolLookup::Name(zw_name)).unwrap_or(va_nt);
        push_unique(out, nt_name, None, PeStubKind::Win10Syscall { ssn }, va_nt);
        push_unique(out, zw_name, None, PeStubKind::Win10Syscall { ssn }, va_zw);
    }
    push_resolved_names(out, resolver, NTDLL_USER_EXPORTS);
    push_resolved_names(
        out,
        resolver,
        crate::win32::ntdll::compat_exports::EXTRA_NTDLL_EXPORTS,
    );
}

pub(super) fn push_ws2_32_exports(
    out: &mut Vec<(PeExportSpec<'static>, VirtualAddress)>,
    resolver: BuiltinSymbolResolver,
) {
    for &(name, ord) in WS2_32_BSD_ORDINALS {
        let va_opt = resolver(SymbolLookup::Name(name))
            .or_else(|| resolver(SymbolLookup::Ordinal(ord)));
        if let Some(va) = va_opt {
            push_unique(out, name, Some(ord), PeStubKind::IndirectHdisp, va);
        }
    }
    push_resolved_names(
        out,
        resolver,
        &[
            "WSAConnect",
            "InetNtopW",
            "WSAAddressToStringA",
            "WSAAddressToStringW",
            "WSAStringToAddressA",
            "WSAStringToAddressW",
            "GetAddrInfoExW",
            "FreeAddrInfoExW",
        ],
    );
}
