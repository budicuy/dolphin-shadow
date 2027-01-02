// Copyright (c) budicuy by dolphin developer 2026
//! Katalog simbol gabungan loader ekstensi (`SdkCrypto(0..2)`) dan SDK/kriptografi (`SdkCrypto(2..89)` + 12 ordinal).

use super::types::{OrdinalSymbolEntry, SymbolEntry, SymbolId};

/// Jumlah simbol bernama tambahan loader_ext di luar `INPUT_XINPUT_SYMBOLS`.
pub const LOADER_EXT_EXTRA_COUNT: usize = 2;

/// LOADER_EXT_EXTRA_SYMBOLS - 2 simbol tambahan loader_ext untuk audit dan resolusi dinamis.
pub static LOADER_EXT_EXTRA_SYMBOLS: [SymbolEntry; LOADER_EXT_EXTRA_COUNT] = [
    SymbolEntry {
        id: SymbolId::SdkCrypto(0),
        library: "advapi32.dll",
        name: "SystemFunction036",
    },
    SymbolEntry {
        id: SymbolId::SdkCrypto(1),
        library: "user32.dll",
        name: "PeekMessageW",
    },
];

/// Jumlah simbol bernama tambahan sdk_crypto di luar `LOADER_EXT_SYMBOLS`.
pub const SDK_CRYPTO_EXTRA_COUNT: usize = 87;

/// Jumlah entri simbol ordinal tambahan sdk_crypto (`wldap32.dll`).
pub const SDK_CRYPTO_ORDINAL_COUNT: usize = 12;

/// SDK_CRYPTO_EXTRA_SYMBOLS - 87 simbol bernama sdk_crypto (84 dari 13 DLL target + 3 ETW `advapi32.dll`).
pub static SDK_CRYPTO_EXTRA_SYMBOLS: [SymbolEntry; SDK_CRYPTO_EXTRA_COUNT] = [
    // advapi32.dll (13: 3 Reg + 3 ETW + 7 legacy CryptoAPI traced stubs per Keputusan 2A)
    SymbolEntry { id: SymbolId::SdkCrypto(2), library: "advapi32.dll", name: "CryptEnumProvidersW" },
    SymbolEntry { id: SymbolId::SdkCrypto(3), library: "advapi32.dll", name: "CryptExportKey" },
    SymbolEntry { id: SymbolId::SdkCrypto(4), library: "advapi32.dll", name: "CryptGetProvParam" },
    SymbolEntry { id: SymbolId::SdkCrypto(5), library: "advapi32.dll", name: "CryptGetUserKey" },
    SymbolEntry { id: SymbolId::SdkCrypto(6), library: "advapi32.dll", name: "CryptImportKey" },
    SymbolEntry { id: SymbolId::SdkCrypto(7), library: "advapi32.dll", name: "CryptSetHashParam" },
    SymbolEntry { id: SymbolId::SdkCrypto(8), library: "advapi32.dll", name: "CryptSignHashW" },
    SymbolEntry { id: SymbolId::SdkCrypto(9), library: "advapi32.dll", name: "RegDeleteValueW" },
    SymbolEntry { id: SymbolId::SdkCrypto(10), library: "advapi32.dll", name: "RegEnumKeyExA" },
    SymbolEntry { id: SymbolId::SdkCrypto(11), library: "advapi32.dll", name: "RegOpenKeyW" },
    SymbolEntry { id: SymbolId::SdkCrypto(12), library: "advapi32.dll", name: "EventRegister" },
    SymbolEntry { id: SymbolId::SdkCrypto(13), library: "advapi32.dll", name: "EventUnregister" },
    SymbolEntry { id: SymbolId::SdkCrypto(14), library: "advapi32.dll", name: "EventWrite" },
    // avrt.dll (2)
    SymbolEntry { id: SymbolId::SdkCrypto(15), library: "avrt.dll", name: "AvRevertMmThreadCharacteristics" },
    SymbolEntry { id: SymbolId::SdkCrypto(16), library: "avrt.dll", name: "AvSetMmThreadCharacteristicsA" },
    // bcrypt.dll (11)
    SymbolEntry { id: SymbolId::SdkCrypto(17), library: "bcrypt.dll", name: "BCryptCloseAlgorithmProvider" },
    SymbolEntry { id: SymbolId::SdkCrypto(18), library: "bcrypt.dll", name: "BCryptCreateHash" },
    SymbolEntry { id: SymbolId::SdkCrypto(19), library: "bcrypt.dll", name: "BCryptDestroyHash" },
    SymbolEntry { id: SymbolId::SdkCrypto(20), library: "bcrypt.dll", name: "BCryptDestroyKey" },
    SymbolEntry { id: SymbolId::SdkCrypto(21), library: "bcrypt.dll", name: "BCryptEncrypt" },
    SymbolEntry { id: SymbolId::SdkCrypto(22), library: "bcrypt.dll", name: "BCryptFinishHash" },
    SymbolEntry { id: SymbolId::SdkCrypto(23), library: "bcrypt.dll", name: "BCryptGenerateSymmetricKey" },
    SymbolEntry { id: SymbolId::SdkCrypto(24), library: "bcrypt.dll", name: "BCryptGetProperty" },
    SymbolEntry { id: SymbolId::SdkCrypto(25), library: "bcrypt.dll", name: "BCryptHashData" },
    SymbolEntry { id: SymbolId::SdkCrypto(26), library: "bcrypt.dll", name: "BCryptOpenAlgorithmProvider" },
    SymbolEntry { id: SymbolId::SdkCrypto(27), library: "bcrypt.dll", name: "BCryptSetProperty" },
    // kernel32.dll (45)
    SymbolEntry { id: SymbolId::SdkCrypto(28), library: "kernel32.dll", name: "ChangeTimerQueueTimer" },
    SymbolEntry { id: SymbolId::SdkCrypto(29), library: "kernel32.dll", name: "CreateIoCompletionPort" },
    SymbolEntry { id: SymbolId::SdkCrypto(30), library: "kernel32.dll", name: "CreateProcessA" },
    SymbolEntry { id: SymbolId::SdkCrypto(31), library: "kernel32.dll", name: "CreateSymbolicLinkW" },
    SymbolEntry { id: SymbolId::SdkCrypto(32), library: "kernel32.dll", name: "CreateTimerQueue" },
    SymbolEntry { id: SymbolId::SdkCrypto(33), library: "kernel32.dll", name: "CreateTimerQueueTimer" },
    SymbolEntry { id: SymbolId::SdkCrypto(34), library: "kernel32.dll", name: "CreateWaitableTimerW" },
    SymbolEntry { id: SymbolId::SdkCrypto(35), library: "kernel32.dll", name: "DeleteFileA" },
    SymbolEntry { id: SymbolId::SdkCrypto(36), library: "kernel32.dll", name: "DeleteTimerQueueTimer" },
    SymbolEntry { id: SymbolId::SdkCrypto(37), library: "kernel32.dll", name: "DisableThreadLibraryCalls" },
    SymbolEntry { id: SymbolId::SdkCrypto(38), library: "kernel32.dll", name: "FlushProcessWriteBuffers" },
    SymbolEntry { id: SymbolId::SdkCrypto(39), library: "kernel32.dll", name: "FreeLibraryWhenCallbackReturns" },
    SymbolEntry { id: SymbolId::SdkCrypto(40), library: "kernel32.dll", name: "FreeResource" },
    SymbolEntry { id: SymbolId::SdkCrypto(41), library: "kernel32.dll", name: "GetComputerNameExW" },
    SymbolEntry { id: SymbolId::SdkCrypto(42), library: "kernel32.dll", name: "GetCurrentProcessorNumber" },
    SymbolEntry { id: SymbolId::SdkCrypto(43), library: "kernel32.dll", name: "GetDiskFreeSpaceA" },
    SymbolEntry { id: SymbolId::SdkCrypto(44), library: "kernel32.dll", name: "GetDiskFreeSpaceW" },
    SymbolEntry { id: SymbolId::SdkCrypto(45), library: "kernel32.dll", name: "GetFullPathNameA" },
    SymbolEntry { id: SymbolId::SdkCrypto(46), library: "kernel32.dll", name: "GetNumaHighestNodeNumber" },
    SymbolEntry { id: SymbolId::SdkCrypto(47), library: "kernel32.dll", name: "GetPrivateProfileStringW" },
    SymbolEntry { id: SymbolId::SdkCrypto(48), library: "kernel32.dll", name: "GetQueuedCompletionStatus" },
    SymbolEntry { id: SymbolId::SdkCrypto(49), library: "kernel32.dll", name: "GetTempPathA" },
    SymbolEntry { id: SymbolId::SdkCrypto(50), library: "kernel32.dll", name: "GetThreadTimes" },
    SymbolEntry { id: SymbolId::SdkCrypto(51), library: "kernel32.dll", name: "HeapCompact" },
    SymbolEntry { id: SymbolId::SdkCrypto(52), library: "kernel32.dll", name: "HeapValidate" },
    SymbolEntry { id: SymbolId::SdkCrypto(53), library: "kernel32.dll", name: "InitOnceExecuteOnce" },
    SymbolEntry { id: SymbolId::SdkCrypto(54), library: "kernel32.dll", name: "IsWow64Process" },
    SymbolEntry { id: SymbolId::SdkCrypto(55), library: "kernel32.dll", name: "LockFile" },
    SymbolEntry { id: SymbolId::SdkCrypto(56), library: "kernel32.dll", name: "LockFileEx" },
    SymbolEntry { id: SymbolId::SdkCrypto(57), library: "kernel32.dll", name: "lstrcmpiA" },
    SymbolEntry { id: SymbolId::SdkCrypto(58), library: "kernel32.dll", name: "lstrcpyA" },
    SymbolEntry { id: SymbolId::SdkCrypto(59), library: "kernel32.dll", name: "MapViewOfFileEx" },
    SymbolEntry { id: SymbolId::SdkCrypto(60), library: "kernel32.dll", name: "MoveFileA" },
    SymbolEntry { id: SymbolId::SdkCrypto(61), library: "kernel32.dll", name: "MoveFileExA" },
    SymbolEntry { id: SymbolId::SdkCrypto(62), library: "kernel32.dll", name: "PostQueuedCompletionStatus" },
    SymbolEntry { id: SymbolId::SdkCrypto(63), library: "kernel32.dll", name: "QueryDepthSList" },
    SymbolEntry { id: SymbolId::SdkCrypto(64), library: "kernel32.dll", name: "QueueUserWorkItem" },
    SymbolEntry { id: SymbolId::SdkCrypto(65), library: "kernel32.dll", name: "RtlDeleteFunctionTable" },
    SymbolEntry { id: SymbolId::SdkCrypto(66), library: "kernel32.dll", name: "SearchPathW" },
    SymbolEntry { id: SymbolId::SdkCrypto(67), library: "kernel32.dll", name: "SignalObjectAndWait" },
    SymbolEntry { id: SymbolId::SdkCrypto(68), library: "kernel32.dll", name: "UnlockFile" },
    SymbolEntry { id: SymbolId::SdkCrypto(69), library: "kernel32.dll", name: "UnlockFileEx" },
    SymbolEntry { id: SymbolId::SdkCrypto(70), library: "kernel32.dll", name: "UnregisterWait" },
    SymbolEntry { id: SymbolId::SdkCrypto(71), library: "kernel32.dll", name: "UnregisterWaitEx" },
    SymbolEntry { id: SymbolId::SdkCrypto(72), library: "kernel32.dll", name: "WaitForThreadpoolTimerCallbacks" },
    // mfplat.dll (6)
    SymbolEntry { id: SymbolId::SdkCrypto(73), library: "mfplat.dll", name: "MFCreateAlignedMemoryBuffer" },
    SymbolEntry { id: SymbolId::SdkCrypto(74), library: "mfplat.dll", name: "MFCreateMediaType" },
    SymbolEntry { id: SymbolId::SdkCrypto(75), library: "mfplat.dll", name: "MFCreateMemoryBuffer" },
    SymbolEntry { id: SymbolId::SdkCrypto(76), library: "mfplat.dll", name: "MFCreateSample" },
    SymbolEntry { id: SymbolId::SdkCrypto(77), library: "mfplat.dll", name: "MFShutdown" },
    SymbolEntry { id: SymbolId::SdkCrypto(78), library: "mfplat.dll", name: "MFStartup" },
    // opengl32.dll (3)
    SymbolEntry { id: SymbolId::SdkCrypto(79), library: "opengl32.dll", name: "glBindTexture" },
    SymbolEntry { id: SymbolId::SdkCrypto(80), library: "opengl32.dll", name: "glGetIntegerv" },
    SymbolEntry { id: SymbolId::SdkCrypto(81), library: "opengl32.dll", name: "glTexSubImage2D" },
    // propsys.dll (1)
    SymbolEntry { id: SymbolId::SdkCrypto(82), library: "propsys.dll", name: "PropVariantToStringAlloc" },
    // psapi.dll (1)
    SymbolEntry { id: SymbolId::SdkCrypto(83), library: "psapi.dll", name: "GetProcessMemoryInfo" },
    // rpcrt4.dll (1)
    SymbolEntry { id: SymbolId::SdkCrypto(84), library: "rpcrt4.dll", name: "UuidCreate" },
    // user32.dll (3)
    SymbolEntry { id: SymbolId::SdkCrypto(85), library: "user32.dll", name: "EnumThreadWindows" },
    SymbolEntry { id: SymbolId::SdkCrypto(86), library: "user32.dll", name: "SendMessageCallbackW" },
    SymbolEntry { id: SymbolId::SdkCrypto(87), library: "user32.dll", name: "wvsprintfA" },
    // winhttp.dll (1)
    SymbolEntry { id: SymbolId::SdkCrypto(88), library: "winhttp.dll", name: "WinHttpCrackUrl" },
];

/// SDK_CRYPTO_ORDINALS - 12 simbol ordinal tambahan sdk_crypto (`wldap32.dll`).
pub static SDK_CRYPTO_ORDINALS: [OrdinalSymbolEntry; SDK_CRYPTO_ORDINAL_COUNT] = [
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(0), library: "wldap32.dll", ordinal: 22, canonical_name: "ldap_simple_bind_sA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(1), library: "wldap32.dll", ordinal: 30, canonical_name: "ldap_add_sA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(2), library: "wldap32.dll", ordinal: 32, canonical_name: "ldap_delete_sA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(3), library: "wldap32.dll", ordinal: 33, canonical_name: "ldap_modify_sA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(4), library: "wldap32.dll", ordinal: 35, canonical_name: "ldap_compare_sA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(5), library: "wldap32.dll", ordinal: 45, canonical_name: "ldap_searchA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(6), library: "wldap32.dll", ordinal: 50, canonical_name: "ldap_first_attributeA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(7), library: "wldap32.dll", ordinal: 60, canonical_name: "ldap_get_valuesA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(8), library: "wldap32.dll", ordinal: 143, canonical_name: "ldap_get_optionA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(9), library: "wldap32.dll", ordinal: 200, canonical_name: "ldap_start_tls_sA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(10), library: "wldap32.dll", ordinal: 211, canonical_name: "ldap_create_sort_controlA" },
    OrdinalSymbolEntry { id: SymbolId::SdkCryptoOrdinal(11), library: "wldap32.dll", ordinal: 217, canonical_name: "ldap_parse_resultA" },
];
