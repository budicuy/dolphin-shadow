// Copyright (c) budicuy by dolphin developer 2026
//! Daftar statis simbol tambahan Wave 4C (87 simbol bernama + 12 ordinal `wldap32.dll`).

use crate::symbol_registry::{OrdinalSymbolEntry, SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan Wave 4C di luar `WAVE_FOUR_A_SYMBOLS`.
pub const WAVE_FOUR_C_EXTRA_COUNT: usize = 87;

/// Jumlah entri simbol ordinal tambahan Wave 4C (`wldap32.dll`).
pub const WAVE_FOUR_C_ORDINAL_COUNT: usize = 12;

/// WAVE_FOUR_C_EXTRA_SYMBOLS - 87 simbol bernama Wave 4C (84 dari 13 DLL target + 3 ETW `advapi32.dll`).
pub static WAVE_FOUR_C_EXTRA_SYMBOLS: [SymbolEntry; WAVE_FOUR_C_EXTRA_COUNT] = [
    // advapi32.dll (13: 3 Reg + 3 ETW + 7 legacy CryptoAPI traced stubs per Keputusan 2A)
    SymbolEntry { id: SymbolId::WaveFourC(0), library: "advapi32.dll", name: "CryptEnumProvidersW" },
    SymbolEntry { id: SymbolId::WaveFourC(1), library: "advapi32.dll", name: "CryptExportKey" },
    SymbolEntry { id: SymbolId::WaveFourC(2), library: "advapi32.dll", name: "CryptGetProvParam" },
    SymbolEntry { id: SymbolId::WaveFourC(3), library: "advapi32.dll", name: "CryptGetUserKey" },
    SymbolEntry { id: SymbolId::WaveFourC(4), library: "advapi32.dll", name: "CryptImportKey" },
    SymbolEntry { id: SymbolId::WaveFourC(5), library: "advapi32.dll", name: "CryptSetHashParam" },
    SymbolEntry { id: SymbolId::WaveFourC(6), library: "advapi32.dll", name: "CryptSignHashW" },
    SymbolEntry { id: SymbolId::WaveFourC(7), library: "advapi32.dll", name: "RegDeleteValueW" },
    SymbolEntry { id: SymbolId::WaveFourC(8), library: "advapi32.dll", name: "RegEnumKeyExA" },
    SymbolEntry { id: SymbolId::WaveFourC(9), library: "advapi32.dll", name: "RegOpenKeyW" },
    SymbolEntry { id: SymbolId::WaveFourC(10), library: "advapi32.dll", name: "EventRegister" },
    SymbolEntry { id: SymbolId::WaveFourC(11), library: "advapi32.dll", name: "EventUnregister" },
    SymbolEntry { id: SymbolId::WaveFourC(12), library: "advapi32.dll", name: "EventWrite" },
    // avrt.dll (2)
    SymbolEntry { id: SymbolId::WaveFourC(13), library: "avrt.dll", name: "AvRevertMmThreadCharacteristics" },
    SymbolEntry { id: SymbolId::WaveFourC(14), library: "avrt.dll", name: "AvSetMmThreadCharacteristicsA" },
    // bcrypt.dll (11)
    SymbolEntry { id: SymbolId::WaveFourC(15), library: "bcrypt.dll", name: "BCryptCloseAlgorithmProvider" },
    SymbolEntry { id: SymbolId::WaveFourC(16), library: "bcrypt.dll", name: "BCryptCreateHash" },
    SymbolEntry { id: SymbolId::WaveFourC(17), library: "bcrypt.dll", name: "BCryptDestroyHash" },
    SymbolEntry { id: SymbolId::WaveFourC(18), library: "bcrypt.dll", name: "BCryptDestroyKey" },
    SymbolEntry { id: SymbolId::WaveFourC(19), library: "bcrypt.dll", name: "BCryptEncrypt" },
    SymbolEntry { id: SymbolId::WaveFourC(20), library: "bcrypt.dll", name: "BCryptFinishHash" },
    SymbolEntry { id: SymbolId::WaveFourC(21), library: "bcrypt.dll", name: "BCryptGenerateSymmetricKey" },
    SymbolEntry { id: SymbolId::WaveFourC(22), library: "bcrypt.dll", name: "BCryptGetProperty" },
    SymbolEntry { id: SymbolId::WaveFourC(23), library: "bcrypt.dll", name: "BCryptHashData" },
    SymbolEntry { id: SymbolId::WaveFourC(24), library: "bcrypt.dll", name: "BCryptOpenAlgorithmProvider" },
    SymbolEntry { id: SymbolId::WaveFourC(25), library: "bcrypt.dll", name: "BCryptSetProperty" },
    // kernel32.dll (45)
    SymbolEntry { id: SymbolId::WaveFourC(26), library: "kernel32.dll", name: "ChangeTimerQueueTimer" },
    SymbolEntry { id: SymbolId::WaveFourC(27), library: "kernel32.dll", name: "CreateIoCompletionPort" },
    SymbolEntry { id: SymbolId::WaveFourC(28), library: "kernel32.dll", name: "CreateProcessA" },
    SymbolEntry { id: SymbolId::WaveFourC(29), library: "kernel32.dll", name: "CreateSymbolicLinkW" },
    SymbolEntry { id: SymbolId::WaveFourC(30), library: "kernel32.dll", name: "CreateTimerQueue" },
    SymbolEntry { id: SymbolId::WaveFourC(31), library: "kernel32.dll", name: "CreateTimerQueueTimer" },
    SymbolEntry { id: SymbolId::WaveFourC(32), library: "kernel32.dll", name: "CreateWaitableTimerW" },
    SymbolEntry { id: SymbolId::WaveFourC(33), library: "kernel32.dll", name: "DeleteFileA" },
    SymbolEntry { id: SymbolId::WaveFourC(34), library: "kernel32.dll", name: "DeleteTimerQueueTimer" },
    SymbolEntry { id: SymbolId::WaveFourC(35), library: "kernel32.dll", name: "DisableThreadLibraryCalls" },
    SymbolEntry { id: SymbolId::WaveFourC(36), library: "kernel32.dll", name: "FlushProcessWriteBuffers" },
    SymbolEntry { id: SymbolId::WaveFourC(37), library: "kernel32.dll", name: "FreeLibraryWhenCallbackReturns" },
    SymbolEntry { id: SymbolId::WaveFourC(38), library: "kernel32.dll", name: "FreeResource" },
    SymbolEntry { id: SymbolId::WaveFourC(39), library: "kernel32.dll", name: "GetComputerNameExW" },
    SymbolEntry { id: SymbolId::WaveFourC(40), library: "kernel32.dll", name: "GetCurrentProcessorNumber" },
    SymbolEntry { id: SymbolId::WaveFourC(41), library: "kernel32.dll", name: "GetDiskFreeSpaceA" },
    SymbolEntry { id: SymbolId::WaveFourC(42), library: "kernel32.dll", name: "GetDiskFreeSpaceW" },
    SymbolEntry { id: SymbolId::WaveFourC(43), library: "kernel32.dll", name: "GetFullPathNameA" },
    SymbolEntry { id: SymbolId::WaveFourC(44), library: "kernel32.dll", name: "GetNumaHighestNodeNumber" },
    SymbolEntry { id: SymbolId::WaveFourC(45), library: "kernel32.dll", name: "GetPrivateProfileStringW" },
    SymbolEntry { id: SymbolId::WaveFourC(46), library: "kernel32.dll", name: "GetQueuedCompletionStatus" },
    SymbolEntry { id: SymbolId::WaveFourC(47), library: "kernel32.dll", name: "GetTempPathA" },
    SymbolEntry { id: SymbolId::WaveFourC(48), library: "kernel32.dll", name: "GetThreadTimes" },
    SymbolEntry { id: SymbolId::WaveFourC(49), library: "kernel32.dll", name: "HeapCompact" },
    SymbolEntry { id: SymbolId::WaveFourC(50), library: "kernel32.dll", name: "HeapValidate" },
    SymbolEntry { id: SymbolId::WaveFourC(51), library: "kernel32.dll", name: "InitOnceExecuteOnce" },
    SymbolEntry { id: SymbolId::WaveFourC(52), library: "kernel32.dll", name: "IsWow64Process" },
    SymbolEntry { id: SymbolId::WaveFourC(53), library: "kernel32.dll", name: "LockFile" },
    SymbolEntry { id: SymbolId::WaveFourC(54), library: "kernel32.dll", name: "LockFileEx" },
    SymbolEntry { id: SymbolId::WaveFourC(55), library: "kernel32.dll", name: "lstrcmpiA" },
    SymbolEntry { id: SymbolId::WaveFourC(56), library: "kernel32.dll", name: "lstrcpyA" },
    SymbolEntry { id: SymbolId::WaveFourC(57), library: "kernel32.dll", name: "MapViewOfFileEx" },
    SymbolEntry { id: SymbolId::WaveFourC(58), library: "kernel32.dll", name: "MoveFileA" },
    SymbolEntry { id: SymbolId::WaveFourC(59), library: "kernel32.dll", name: "MoveFileExA" },
    SymbolEntry { id: SymbolId::WaveFourC(60), library: "kernel32.dll", name: "PostQueuedCompletionStatus" },
    SymbolEntry { id: SymbolId::WaveFourC(61), library: "kernel32.dll", name: "QueryDepthSList" },
    SymbolEntry { id: SymbolId::WaveFourC(62), library: "kernel32.dll", name: "QueueUserWorkItem" },
    SymbolEntry { id: SymbolId::WaveFourC(63), library: "kernel32.dll", name: "RtlDeleteFunctionTable" },
    SymbolEntry { id: SymbolId::WaveFourC(64), library: "kernel32.dll", name: "SearchPathW" },
    SymbolEntry { id: SymbolId::WaveFourC(65), library: "kernel32.dll", name: "SignalObjectAndWait" },
    SymbolEntry { id: SymbolId::WaveFourC(66), library: "kernel32.dll", name: "UnlockFile" },
    SymbolEntry { id: SymbolId::WaveFourC(67), library: "kernel32.dll", name: "UnlockFileEx" },
    SymbolEntry { id: SymbolId::WaveFourC(68), library: "kernel32.dll", name: "UnregisterWait" },
    SymbolEntry { id: SymbolId::WaveFourC(69), library: "kernel32.dll", name: "UnregisterWaitEx" },
    SymbolEntry { id: SymbolId::WaveFourC(70), library: "kernel32.dll", name: "WaitForThreadpoolTimerCallbacks" },
    // mfplat.dll (6)
    SymbolEntry { id: SymbolId::WaveFourC(71), library: "mfplat.dll", name: "MFCreateAlignedMemoryBuffer" },
    SymbolEntry { id: SymbolId::WaveFourC(72), library: "mfplat.dll", name: "MFCreateMediaType" },
    SymbolEntry { id: SymbolId::WaveFourC(73), library: "mfplat.dll", name: "MFCreateMemoryBuffer" },
    SymbolEntry { id: SymbolId::WaveFourC(74), library: "mfplat.dll", name: "MFCreateSample" },
    SymbolEntry { id: SymbolId::WaveFourC(75), library: "mfplat.dll", name: "MFShutdown" },
    SymbolEntry { id: SymbolId::WaveFourC(76), library: "mfplat.dll", name: "MFStartup" },
    // opengl32.dll (3)
    SymbolEntry { id: SymbolId::WaveFourC(77), library: "opengl32.dll", name: "glBindTexture" },
    SymbolEntry { id: SymbolId::WaveFourC(78), library: "opengl32.dll", name: "glGetIntegerv" },
    SymbolEntry { id: SymbolId::WaveFourC(79), library: "opengl32.dll", name: "glTexSubImage2D" },
    // propsys.dll (1)
    SymbolEntry { id: SymbolId::WaveFourC(80), library: "propsys.dll", name: "PropVariantToStringAlloc" },
    // psapi.dll (1)
    SymbolEntry { id: SymbolId::WaveFourC(81), library: "psapi.dll", name: "GetProcessMemoryInfo" },
    // rpcrt4.dll (1)
    SymbolEntry { id: SymbolId::WaveFourC(82), library: "rpcrt4.dll", name: "UuidCreate" },
    // user32.dll (3)
    SymbolEntry { id: SymbolId::WaveFourC(83), library: "user32.dll", name: "EnumThreadWindows" },
    SymbolEntry { id: SymbolId::WaveFourC(84), library: "user32.dll", name: "SendMessageCallbackW" },
    SymbolEntry { id: SymbolId::WaveFourC(85), library: "user32.dll", name: "wvsprintfA" },
    // winhttp.dll (1)
    SymbolEntry { id: SymbolId::WaveFourC(86), library: "winhttp.dll", name: "WinHttpCrackUrl" },
];

/// WAVE_FOUR_C_ORDINALS - 12 simbol ordinal tambahan Wave 4C (`wldap32.dll`).
pub static WAVE_FOUR_C_ORDINALS: [OrdinalSymbolEntry; WAVE_FOUR_C_ORDINAL_COUNT] = [
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(0), library: "wldap32.dll", ordinal: 22, canonical_name: "ldap_simple_bind_sA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(1), library: "wldap32.dll", ordinal: 30, canonical_name: "ldap_add_sA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(2), library: "wldap32.dll", ordinal: 32, canonical_name: "ldap_delete_sA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(3), library: "wldap32.dll", ordinal: 33, canonical_name: "ldap_modify_sA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(4), library: "wldap32.dll", ordinal: 35, canonical_name: "ldap_compare_sA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(5), library: "wldap32.dll", ordinal: 45, canonical_name: "ldap_searchA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(6), library: "wldap32.dll", ordinal: 50, canonical_name: "ldap_first_attributeA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(7), library: "wldap32.dll", ordinal: 60, canonical_name: "ldap_get_valuesA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(8), library: "wldap32.dll", ordinal: 143, canonical_name: "ldap_get_optionA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(9), library: "wldap32.dll", ordinal: 200, canonical_name: "ldap_start_tls_sA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(10), library: "wldap32.dll", ordinal: 211, canonical_name: "ldap_create_sort_controlA" },
    OrdinalSymbolEntry { id: SymbolId::WaveFourCOrdinal(11), library: "wldap32.dll", ordinal: 217, canonical_name: "ldap_parse_resultA" },
];
