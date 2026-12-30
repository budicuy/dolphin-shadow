// Copyright (c) budicuy by dolphin developer 2026
//! Katalog simbol domain kompatibilitas sistem dan telemetri (`SystemCompat` + 2 ordinal).

use super::types::{OrdinalSymbolEntry, SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan domain kompatibilitas sistem di luar `FULL_SYMBOLS`.
pub const SYSTEM_COMPAT_EXTRA_COUNT: usize = 106;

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
    // UCRT additions for DX12 / vkd3d-proton (68)
    // Convert (14)
    SymbolEntry { id: SymbolId::SystemCompat(22), library: "msvcrt.dll", name: "mbrtowc" },
    SymbolEntry { id: SymbolId::SystemCompat(23), library: "msvcrt.dll", name: "mbsrtowcs" },
    SymbolEntry { id: SymbolId::SystemCompat(24), library: "msvcrt.dll", name: "_strtod_l" },
    SymbolEntry { id: SymbolId::SystemCompat(25), library: "msvcrt.dll", name: "strtol" },
    SymbolEntry { id: SymbolId::SystemCompat(26), library: "msvcrt.dll", name: "strtoll" },
    SymbolEntry { id: SymbolId::SystemCompat(27), library: "msvcrt.dll", name: "strtoull" },
    SymbolEntry { id: SymbolId::SystemCompat(28), library: "msvcrt.dll", name: "wcrtomb" },
    SymbolEntry { id: SymbolId::SystemCompat(29), library: "msvcrt.dll", name: "wcrtomb_s" },
    SymbolEntry { id: SymbolId::SystemCompat(30), library: "msvcrt.dll", name: "wcstod" },
    SymbolEntry { id: SymbolId::SystemCompat(31), library: "msvcrt.dll", name: "wcstof" },
    SymbolEntry { id: SymbolId::SystemCompat(32), library: "msvcrt.dll", name: "wcstol" },
    SymbolEntry { id: SymbolId::SystemCompat(33), library: "msvcrt.dll", name: "wcstoll" },
    SymbolEntry { id: SymbolId::SystemCompat(34), library: "msvcrt.dll", name: "wcstoul" },
    SymbolEntry { id: SymbolId::SystemCompat(35), library: "msvcrt.dll", name: "wcstoull" },
    // Locale & Time (5)
    SymbolEntry { id: SymbolId::SystemCompat(36), library: "msvcrt.dll", name: "_configthreadlocale" },
    SymbolEntry { id: SymbolId::SystemCompat(37), library: "msvcrt.dll", name: "_create_locale" },
    SymbolEntry { id: SymbolId::SystemCompat(38), library: "msvcrt.dll", name: "_free_locale" },
    SymbolEntry { id: SymbolId::SystemCompat(39), library: "msvcrt.dll", name: "__pctype_func" },
    SymbolEntry { id: SymbolId::SystemCompat(40), library: "msvcrt.dll", name: "_strftime_l" },
    // Math, Utility & Multibyte (3)
    SymbolEntry { id: SymbolId::SystemCompat(41), library: "msvcrt.dll", name: "lroundf" },
    SymbolEntry { id: SymbolId::SystemCompat(42), library: "msvcrt.dll", name: "qsort" },
    SymbolEntry { id: SymbolId::SystemCompat(43), library: "msvcrt.dll", name: "_mbtowc_l" },
    // String & Ctype (35)
    SymbolEntry { id: SymbolId::SystemCompat(44), library: "msvcrt.dll", name: "strrchr" },
    SymbolEntry { id: SymbolId::SystemCompat(45), library: "msvcrt.dll", name: "strstr" },
    SymbolEntry { id: SymbolId::SystemCompat(46), library: "msvcrt.dll", name: "wcsrchr" },
    SymbolEntry { id: SymbolId::SystemCompat(47), library: "msvcrt.dll", name: "wcsstr" },
    SymbolEntry { id: SymbolId::SystemCompat(48), library: "msvcrt.dll", name: "isalnum" },
    SymbolEntry { id: SymbolId::SystemCompat(49), library: "msvcrt.dll", name: "isalpha" },
    SymbolEntry { id: SymbolId::SystemCompat(50), library: "msvcrt.dll", name: "isdigit" },
    SymbolEntry { id: SymbolId::SystemCompat(51), library: "msvcrt.dll", name: "isprint" },
    SymbolEntry { id: SymbolId::SystemCompat(52), library: "msvcrt.dll", name: "isspace" },
    SymbolEntry { id: SymbolId::SystemCompat(53), library: "msvcrt.dll", name: "isxdigit" },
    SymbolEntry { id: SymbolId::SystemCompat(54), library: "msvcrt.dll", name: "_iswalpha_l" },
    SymbolEntry { id: SymbolId::SystemCompat(55), library: "msvcrt.dll", name: "_iswcntrl_l" },
    SymbolEntry { id: SymbolId::SystemCompat(56), library: "msvcrt.dll", name: "_iswdigit_l" },
    SymbolEntry { id: SymbolId::SystemCompat(57), library: "msvcrt.dll", name: "_iswlower_l" },
    SymbolEntry { id: SymbolId::SystemCompat(58), library: "msvcrt.dll", name: "_iswprint_l" },
    SymbolEntry { id: SymbolId::SystemCompat(59), library: "msvcrt.dll", name: "_iswpunct_l" },
    SymbolEntry { id: SymbolId::SystemCompat(60), library: "msvcrt.dll", name: "_iswspace_l" },
    SymbolEntry { id: SymbolId::SystemCompat(61), library: "msvcrt.dll", name: "_iswupper_l" },
    SymbolEntry { id: SymbolId::SystemCompat(62), library: "msvcrt.dll", name: "_iswxdigit_l" },
    SymbolEntry { id: SymbolId::SystemCompat(63), library: "msvcrt.dll", name: "mbrlen" },
    SymbolEntry { id: SymbolId::SystemCompat(64), library: "msvcrt.dll", name: "_strcoll_l" },
    SymbolEntry { id: SymbolId::SystemCompat(65), library: "msvcrt.dll", name: "strcpy" },
    SymbolEntry { id: SymbolId::SystemCompat(66), library: "msvcrt.dll", name: "_strdup" },
    SymbolEntry { id: SymbolId::SystemCompat(67), library: "msvcrt.dll", name: "strncat" },
    SymbolEntry { id: SymbolId::SystemCompat(68), library: "msvcrt.dll", name: "strnlen" },
    SymbolEntry { id: SymbolId::SystemCompat(69), library: "msvcrt.dll", name: "_strxfrm_l" },
    SymbolEntry { id: SymbolId::SystemCompat(70), library: "msvcrt.dll", name: "tolower" },
    SymbolEntry { id: SymbolId::SystemCompat(71), library: "msvcrt.dll", name: "_tolower_l" },
    SymbolEntry { id: SymbolId::SystemCompat(72), library: "msvcrt.dll", name: "toupper" },
    SymbolEntry { id: SymbolId::SystemCompat(73), library: "msvcrt.dll", name: "_toupper_l" },
    SymbolEntry { id: SymbolId::SystemCompat(74), library: "msvcrt.dll", name: "_towlower_l" },
    SymbolEntry { id: SymbolId::SystemCompat(75), library: "msvcrt.dll", name: "_towupper_l" },
    SymbolEntry { id: SymbolId::SystemCompat(76), library: "msvcrt.dll", name: "_wcscoll_l" },
    SymbolEntry { id: SymbolId::SystemCompat(77), library: "msvcrt.dll", name: "wcsnlen" },
    SymbolEntry { id: SymbolId::SystemCompat(78), library: "msvcrt.dll", name: "_wcsxfrm_l" },
    // Stdio & Runtime (11)
    SymbolEntry { id: SymbolId::SystemCompat(79), library: "msvcrt.dll", name: "fgets" },
    SymbolEntry { id: SymbolId::SystemCompat(80), library: "msvcrt.dll", name: "fgetwc" },
    SymbolEntry { id: SymbolId::SystemCompat(81), library: "msvcrt.dll", name: "_ftelli64" },
    SymbolEntry { id: SymbolId::SystemCompat(82), library: "msvcrt.dll", name: "_open" },
    SymbolEntry { id: SymbolId::SystemCompat(83), library: "msvcrt.dll", name: "rewind" },
    SymbolEntry { id: SymbolId::SystemCompat(84), library: "msvcrt.dll", name: "setbuf" },
    SymbolEntry { id: SymbolId::SystemCompat(85), library: "msvcrt.dll", name: "__stdio_common_vfwprintf" },
    SymbolEntry { id: SymbolId::SystemCompat(86), library: "msvcrt.dll", name: "_assert" },
    SymbolEntry { id: SymbolId::SystemCompat(87), library: "msvcrt.dll", name: "_beginthreadex" },
    SymbolEntry { id: SymbolId::SystemCompat(88), library: "msvcrt.dll", name: "strerror_s" },
    SymbolEntry { id: SymbolId::SystemCompat(89), library: "msvcrt.dll", name: "__sys_nerr" },
    // Additional upstream DXVK 3.2.1 / vkd3d-proton 3.2 imports (16)
    SymbolEntry { id: SymbolId::SystemCompat(90), library: "msvcrt.dll", name: "_exit" },
    SymbolEntry { id: SymbolId::SystemCompat(91), library: "msvcrt.dll", name: "_setmode" },
    SymbolEntry { id: SymbolId::SystemCompat(92), library: "msvcrt.dll", name: "_endthreadex" },
    SymbolEntry { id: SymbolId::SystemCompat(93), library: "msvcrt.dll", name: "longjmp" },
    SymbolEntry { id: SymbolId::SystemCompat(94), library: "msvcrt.dll", name: "__intrinsic_setjmp" },
    SymbolEntry { id: SymbolId::SystemCompat(95), library: "msvcrt.dll", name: "wctype" },
    SymbolEntry { id: SymbolId::SystemCompat(96), library: "msvcrt.dll", name: "rand_s" },
    SymbolEntry { id: SymbolId::SystemCompat(97), library: "msvcrt.dll", name: "fmaxf" },
    SymbolEntry { id: SymbolId::SystemCompat(98), library: "msvcrt.dll", name: "fminf" },
    SymbolEntry { id: SymbolId::SystemCompat(99), library: "msvcrt.dll", name: "powf" },
    SymbolEntry { id: SymbolId::SystemCompat(100), library: "msvcrt.dll", name: "roundf" },
    SymbolEntry { id: SymbolId::SystemCompat(101), library: "kernel32.dll", name: "SetProcessAffinityMask" },
    SymbolEntry { id: SymbolId::SystemCompat(102), library: "user32.dll", name: "CallWindowProcA" },
    SymbolEntry { id: SymbolId::SystemCompat(103), library: "user32.dll", name: "DefWindowProcA" },
    SymbolEntry { id: SymbolId::SystemCompat(104), library: "user32.dll", name: "GetDCEx" },
    SymbolEntry { id: SymbolId::SystemCompat(105), library: "user32.dll", name: "IsWindowUnicode" },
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
