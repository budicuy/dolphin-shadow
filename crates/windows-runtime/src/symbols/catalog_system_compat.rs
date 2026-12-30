// Copyright (c) budicuy by dolphin developer 2026
//! Katalog simbol domain kompatibilitas sistem dan telemetri (`SystemCompat` + 2 ordinal).

use super::types::{OrdinalSymbolEntry, SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan domain kompatibilitas sistem di luar `FULL_SYMBOLS`.
pub const SYSTEM_COMPAT_EXTRA_COUNT: usize = 22;

/// Jumlah entri simbol ordinal tambahan domain kompatibilitas sistem (`ws2_32`, `oleaut32`).
pub const SYSTEM_COMPAT_ORDINAL_COUNT: usize = 2;

/// SYSTEM_COMPAT_EXTRA_SYMBOLS - 17 simbol bernama tambahan untuk kompatibilitas OS, jaringan, dan PDH.
pub static SYSTEM_COMPAT_EXTRA_SYMBOLS: [SymbolEntry; SYSTEM_COMPAT_EXTRA_COUNT] = [
    // kernel32.dll (4)
    SymbolEntry {
        id: SymbolId::SystemCompat(0),
        library: "kernel32.dll",
        name: "QueryFullProcessImageNameA",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(1),
        library: "kernel32.dll",
        name: "GetNumaNodeProcessorMask",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(2),
        library: "kernel32.dll",
        name: "GetActiveProcessorGroupCount",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(3),
        library: "kernel32.dll",
        name: "SetThreadGroupAffinity",
    },
    // user32.dll (3)
    SymbolEntry {
        id: SymbolId::SystemCompat(4),
        library: "user32.dll",
        name: "EnumDisplaySettingsA",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(5),
        library: "user32.dll",
        name: "MapVirtualKeyExA",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(6),
        library: "user32.dll",
        name: "wsprintfA",
    },
    // advapi32.dll (3)
    SymbolEntry {
        id: SymbolId::SystemCompat(7),
        library: "advapi32.dll",
        name: "LookupPrivilegeValueA",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(8),
        library: "advapi32.dll",
        name: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(9),
        library: "advapi32.dll",
        name: "MakeAbsoluteSD",
    },
    // ws2_32.dll (1)
    SymbolEntry {
        id: SymbolId::SystemCompat(10),
        library: "ws2_32.dll",
        name: "WSASocketA",
    },
    // pdh.dll (6)
    SymbolEntry {
        id: SymbolId::SystemCompat(11),
        library: "pdh.dll",
        name: "PdhOpenQueryW",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(12),
        library: "pdh.dll",
        name: "PdhAddEnglishCounterW",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(13),
        library: "pdh.dll",
        name: "PdhCollectQueryData",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(14),
        library: "pdh.dll",
        name: "PdhGetFormattedCounterValue",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(15),
        library: "pdh.dll",
        name: "PdhEnumObjectItemsW",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(16),
        library: "pdh.dll",
        name: "PdhCloseQuery",
    },
    // Non-CRT Win32 additions for DX12 / vkd3d-proton (5)
    SymbolEntry {
        id: SymbolId::SystemCompat(17),
        library: "advapi32.dll",
        name: "RegOpenKeyA",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(18),
        library: "kernel32.dll",
        name: "ReplaceFileA",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(19),
        library: "kernel32.dll",
        name: "RtlRestoreContext",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(20),
        library: "kernel32.dll",
        name: "PathCchCombineEx",
    },
    SymbolEntry {
        id: SymbolId::SystemCompat(21),
        library: "kernel32.dll",
        name: "PathCchRemoveFileSpec",
    },
];

/// SYSTEM_COMPAT_ORDINALS - 2 entri ordinal tambahan (`ws2_32!#53` `getprotobyname`, `oleaut32!#15` `SafeArrayCreate`).
pub static SYSTEM_COMPAT_ORDINALS: [OrdinalSymbolEntry; SYSTEM_COMPAT_ORDINAL_COUNT] = [
    OrdinalSymbolEntry {
        id: SymbolId::SystemCompatOrdinal(0),
        library: "ws2_32.dll",
        ordinal: 53,
        canonical_name: "getprotobyname",
    },
    OrdinalSymbolEntry {
        id: SymbolId::SystemCompatOrdinal(1),
        library: "oleaut32.dll",
        ordinal: 15,
        canonical_name: "SafeArrayCreate",
    },
];
