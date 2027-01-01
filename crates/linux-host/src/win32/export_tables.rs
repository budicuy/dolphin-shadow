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

const EXTRA_KERNEL32_EXPORTS: &[&str] = &[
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
    "wine_get_unix_file_name",
    "wine_get_dos_file_name",
    "ReadDirectoryChangesW",
    "GetSystemWow64DirectoryW",
    "GetSystemWindowsDirectoryW",
    "IsBadCodePtr",
    "IsBadStringPtrW",
    "GlobalAddAtomA",
    "GlobalAddAtomW",
    "GlobalFindAtomA",
    "GlobalFindAtomW",
    "GlobalDeleteAtom",
    "GlobalGetAtomNameA",
    "GlobalGetAtomNameW",
    "CompareStringA",
    "MulDiv",
    "ResolveDelayLoadedAPI",
    "DelayLoadFailureHook",
    "GetSystemPowerStatus",
    "CreateJobObjectA",
    "GetCurrentPackageId",
    "SetFileInformationByHandle",
    "GetFileInformationByHandleEx",
    "CreateSymbolicLinkW",
    "GetCurrentProcessorNumber",
    "FreeLibraryWhenCallbackReturns",
    "FlushProcessWriteBuffers",
    "IsBadStringPtrA",
    "LocalSize",
    "LocalLock",
    "LocalReAlloc",
    "LocalUnlock",
    "StrCmpIW",
    "StrCmpNIW",
    "GetDiskFreeSpaceExA",
    "GetCPInfoExW",
    "GlobalReAlloc",
    "DosDateTimeToFileTime",
    "OpenMutexW",
    "IsThreadAFiber",
    "ReadFileEx",
    "EnumUILanguagesW",
    "GetSystemDefaultLangID",
    "SetFileAttributesA",
    "OpenSemaphoreW",
    "SetupComm",
    "GetCommTimeouts",
    "SetCommMask",
    "QueryDosDeviceA",
    "Module32First",
    "Module32Next",
    "Wow64RevertWow64FsRedirection",
];

const EXTRA_USER32_EXPORTS: &[&str] = &[
    "AdjustWindowRect",
    "AppendMenuW",
    "BeginDeferWindowPos",
    "ChangeDisplaySettingsA",
    "ChangeDisplaySettingsW",
    "CharLowerBuffW",
    "CharNextA",
    "CharUpperBuffW",
    "CheckMenuItem",
    "ChildWindowFromPoint",
    "CopyIcon",
    "CopyImage",
    "CountClipboardFormats",
    "CreateDesktopA",
    "CreateDialogIndirectParamW",
    "CreateWindowStationA",
    "DeferWindowPos",
    "DeleteMenu",
    "DisableProcessWindowsGhosting",
    "DrawIcon",
    "DrawStateW",
    "DrawTextA",
    "DrawTextW",
    "EnableNonClientDpiScaling",
    "EnableScrollBar",
    "EndDeferWindowPos",
    "EnumClipboardFormats",
    "FindWindowExA",
    "GetCaretPos",
    "GetClassInfoA",
    "GetClipCursor",
    "GetClipboardFormatNameW",
    "GetComboBoxInfo",
    "GetDialogBaseUnits",
    "GetDpiForWindow",
    "GetPointerDevice",
    "GetPointerDevices",
    "GetPointerPenInfo",
    "GetPointerType",
    "GetRawInputDeviceInfoA",
    "GetScrollInfo",
    "GetScrollPos",
    "GetScrollRange",
    "GetTouchInputInfo",
    "GetUpdateRect",
    "GetWindowDisplayAffinity",
    "GetWindowInfo",
    "GetWindowTextA",
    "GetWindowTextLengthA",
    "GrayStringW",
    "HideCaret",
    "InternalGetWindowText",
    "InvalidateRgn",
    "KillSystemTimer",
    "LoadBitmapW",
    "LoadCursorFromFileW",
    "LoadImageA",
    "LoadMenuA",
    "LoadStringA",
    "LockWindowUpdate",
    "MessageBoxTimeoutW",
    "OemToCharBuffW",
    "OpenDesktopA",
    "OpenDesktopW",
    "OpenWindowStationA",
    "OpenWindowStationW",
    "PostMessageA",
    "PrivateExtractIconsW",
    "RegisterClassA",
    "RegisterClassExA",
    "RegisterClipboardFormatA",
    "RegisterPointerDeviceNotifications",
    "RegisterSuspendResumeNotification",
    "ScrollWindow",
    "ScrollWindowEx",
    "SetActiveWindow",
    "SetLayeredWindowAttributes",
    "SetScrollInfo",
    "SetScrollPos",
    "SetScrollRange",
    "SetSystemTimer",
    "SetWindowDisplayAffinity",
    "ShowCaret",
    "ShowOwnedPopups",
    "ShowScrollBar",
    "SubtractRect",
    "TabbedTextOutW",
    "UnionRect",
    "UnregisterSuspendResumeNotification",
    "CreateDialogIndirectParamA",
    "DialogBoxIndirectParamW",
    "GetDlgCtrlID",
    "GetNextDlgGroupItem",
    "GetNextDlgTabItem",
    "MapDialogRect",
    "SetWindowTextA",
    "SetWindowsHookExA",
    "GetClassNameA",
];

const EXTRA_GDI32_EXPORTS: &[&str] = &[
    "CreateDIBitmap",
    "CreateRoundRectRgn",
    "D3DKMTQueryAdapterInfo",
    "DPtoLP",
    "Escape",
    "ExcludeClipRect",
    "ExtCreateRegion",
    "ExtSelectClipRgn",
    "FillRgn",
    "FrameRgn",
    "GdiGetCharDimensions",
    "GdiGetCodePage",
    "GetCharWidthInfo",
    "GetClipRgn",
    "GetDIBColorTable",
    "GetDeviceGammaRamp",
    "GetLayout",
    "GetNearestColor",
    "GetObjectA",
    "GetPixel",
    "GetTextCharsetInfo",
    "GetTextExtentExPointW",
    "GetTextExtentPoint32A",
    "GetTextExtentPoint32W",
    "GetTextExtentPointA",
    "IntersectClipRect",
    "OffsetWindowOrgEx",
    "PolyPolyline",
    "Polygon",
    "PtInRegion",
    "Rectangle",
    "ScriptBreak",
    "ScriptCPtoX",
    "ScriptFreeCache",
    "ScriptGetFontProperties",
    "ScriptGetLogicalWidths",
    "ScriptGetProperties",
    "ScriptItemize",
    "ScriptItemizeOpenType",
    "ScriptLayout",
    "ScriptPlace",
    "ScriptPlaceOpenType",
    "ScriptShape",
    "ScriptShapeOpenType",
    "ScriptStringAnalyse",
    "ScriptStringCPtoX",
    "ScriptStringFree",
    "ScriptStringGetLogicalWidths",
    "ScriptStringOut",
    "ScriptStringXtoCP",
    "ScriptString_pSize",
    "ScriptString_pcOutChars",
    "ScriptTextOut",
    "ScriptXtoCP",
    "SelectClipRgn",
    "SelectPalette",
    "SetDIBColorTable",
    "SetDeviceGammaRamp",
    "SetPixel",
    "SetWinMetaFileBits",
    "TextOutW",
    "TranslateCharsetInfo",
    "CreatePatternBrush",
    "CreatePenIndirect",
    "GetBkMode",
    "GetTextColor",
    "GetTextExtentPointW",
    "PatBlt",
    "RectVisible",
    "SetViewportOrgEx",
    "SetWindowOrgEx",
];

const D3DCOMPILER47_NAMES: &[&str] = &[
    "D3DAssemble",
    "D3DCompile",
    "D3DCompile2",
    "D3DCompileFromFile",
    "D3DCompressShaders",
    "D3DCreateBlob",
    "D3DCreateFunctionLinkingGraph",
    "D3DCreateLinker",
    "D3DDecompressShaders",
    "D3DDisassemble",
    "D3DDisassemble10Effect",
    "D3DDisassemble11Trace",
    "D3DDisassembleRegion",
    "D3DGetBlobPart",
    "D3DGetDebugInfo",
    "D3DGetInputAndOutputSignatureBlob",
    "D3DGetInputSignatureBlob",
    "D3DGetOutputSignatureBlob",
    "D3DGetTraceInstructionOffsets",
    "D3DLoadModule",
    "D3DPreprocess",
    "D3DReadFileToBlob",
    "D3DReflect",
    "D3DReflectLibrary",
    "D3DReturnFailure1",
    "D3DSetBlobPart",
    "D3DStripShader",
    "D3DWriteBlobToFile",
    "DebugSetMute",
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

fn push_resolved_names(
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
        let fallback_va = VirtualAddress::new(
            u64::try_from((placeholder_export as *const ()).addr()).unwrap_or(0),
        );
        for &(nt_name, zw_name, ssn) in crate::win32::ntdll_syscalls::NTDLL_CONTIGUOUS_SYSCALLS {
            let va_nt = resolver(SymbolLookup::Name(nt_name)).unwrap_or(fallback_va);
            let va_zw = resolver(SymbolLookup::Name(zw_name)).unwrap_or(va_nt);
            push_unique(&mut out, nt_name, None, PeStubKind::Win10Syscall { ssn }, va_nt);
            push_unique(&mut out, zw_name, None, PeStubKind::Win10Syscall { ssn }, va_zw);
        }
        push_resolved_names(&mut out, resolver, NTDLL_USER_EXPORTS);
        push_resolved_names(
            &mut out,
            resolver,
            crate::win32::ntdll::compat_exports::EXTRA_NTDLL_EXPORTS,
        );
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
        push_resolved_names(
            &mut out,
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

    for entry in registry.entries() {
        if entry.library.eq_ignore_ascii_case(canonical)
            && let Some(va) = resolver(SymbolLookup::Name(entry.name))
        {
            push_unique(&mut out, entry.name, None, PeStubKind::IndirectHdisp, va);
        }
    }

    match canonical.to_ascii_lowercase().as_str() {
        "kernel32.dll" => {
            push_resolved_names(&mut out, resolver, EXTRA_KERNEL32_EXPORTS);
            push_resolved_names(
                &mut out,
                resolver,
                crate::win32::kernel32::compat_ext::KERNEL32_COMPAT_EXT_EXPORTS,
            );
        }
        "msvcrt.dll" => {
            push_resolved_names(
                &mut out,
                resolver,
                crate::win32::msvcrt::ucrt_wine_compat::UCRT_WINE_COMPAT_EXPORTS,
            );
            push_resolved_names(
                &mut out,
                resolver,
                crate::win32::msvcrt::ucrt_eh_rtti::UCRT_EH_RTTI_EXPORTS,
            );
            push_resolved_names(
                &mut out,
                resolver,
                &[
                    "fopen_s", "strcat", "strncat", "wcscat", "wcsncat", "bsearch",
                    "_vsnprintf", "_vsnwprintf", "_Getdays", "_Getmonths", "_Gettnames",
                    "_Strftime", "_W_Getdays", "_W_Getmonths", "___lc_collate_cp_func",
                    "___lc_locale_name_func", "_fsopen", "cosh", "sinh", "wcscpy",
                ],
            );
        }
        "advapi32.dll" => {
            push_resolved_names(
                &mut out,
                resolver,
                crate::win32::advapi32::security_etw::ADVAPI32_SECURITY_ETW_EXPORTS,
            );
            push_resolved_names(&mut out, resolver, &["RevertToSelf", "ImpersonateLoggedOnUser"]);
        }
        "user32.dll" => push_resolved_names(&mut out, resolver, EXTRA_USER32_EXPORTS),
        "gdi32.dll" => push_resolved_names(&mut out, resolver, EXTRA_GDI32_EXPORTS),
        "shlwapi.dll" => {
            push_resolved_names(
                &mut out,
                resolver,
                crate::win32::shell::shlwapi_path_reg::SHLWAPI_PATH_REG_EXPORTS,
            );
            push_resolved_names(&mut out, resolver, &["StrCmpW", "StrCmpIW", "StrCmpNW", "StrCmpNIW"]);
        }
        "shell32.dll" => {
            push_resolved_names(
                &mut out,
                resolver,
                &[
                    "DragAcceptFiles",
                    "DragFinish",
                    "ExtractIconW",
                    "InitNetworkAddressControl",
                    "SHAddToRecentDocs",
                    "SHCreateAssociationRegistration",
                    "SHCreateDirectoryExW",
                    "SHGetFolderPathAndSubDirW",
                    "SHGetSpecialFolderPathA",
                ],
            );
            for &(name, ord) in &[("SHCreateDirectory", 165u16), ("IsUserAnAdmin", 680)] {
                if let Some(va) = resolver(SymbolLookup::Ordinal(ord)) {
                    push_unique(&mut out, name, Some(ord), PeStubKind::IndirectHdisp, va);
                }
            }
        }
        "ole32.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "CLSIDFromString",
                "CoGetMalloc",
                "CoTaskMemRealloc",
                "CreateStreamOnHGlobal",
                "GetHGlobalFromStream",
                "IIDFromString",
                "OleCreateDefaultHandler",
                "OleFlushClipboard",
                "OleGetClipboard",
                "OleInitialize",
                "OleSetClipboard",
                "OleUninitialize",
                "RegisterDragDrop",
                "ReleaseStgMedium",
                "RevokeDragDrop",
                "StgCreateDocfile",
                "StringFromCLSID",
            ],
        ),
        "imm32.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "ImmCreateContext",
                "ImmDestroyContext",
                "ImmGetDescriptionW",
                "ImmGetProperty",
                "ImmSetCompositionFontW",
            ],
        ),
        "pdh.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "PdhAddCounterW",
                "PdhCalculateCounterFromRawValue",
                "PdhGetRawCounterValue",
            ],
        ),
        "setupapi.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "SetupDiGetClassDevsExW",
                "SetupDiGetDevicePropertyW",
                "SetupDiGetDeviceInterfaceDetailA",
                "SetupDiCreateDeviceInterfaceW",
                "SetupGetInfDriverStoreLocationW",
                "CM_Get_DevNode_Status",
                "CM_Get_Device_IDW",
                "CM_Get_Device_ID_ListW",
                "CM_Get_Device_ID_List_SizeW",
            ],
        ),
        "winmm.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "midiInGetDevCapsA",
                "midiInGetErrorTextA",
                "midiInStop",
                "midiOutGetDevCapsA",
                "midiOutGetErrorTextA",
                "midiStreamClose",
                "midiStreamOpen",
                "midiStreamOut",
                "midiStreamPosition",
                "midiStreamProperty",
                "midiStreamRestart",
                "midiStreamStop",
                "timeSetEvent",
            ],
        ),
        "oleaut32.dll" => {
            for &(name, ord) in &[
                ("SysAllocString", 2u16),
                ("SysReAllocString", 3),
                ("SysAllocStringLen", 4),
                ("SysReAllocStringLen", 5),
                ("SysFreeString", 6),
                ("SysStringLen", 7),
                ("VariantInit", 8),
                ("VariantClear", 9),
                ("VariantCopy", 10),
                ("VariantCopyInd", 11),
                ("VariantChangeType", 12),
                ("SafeArrayCreate", 15),
                ("SafeArrayDestroy", 16),
                ("SafeArrayGetDim", 17),
                ("SafeArrayGetElemsize", 18),
                ("SafeArrayGetUBound", 19),
                ("SafeArrayGetLBound", 20),
                ("SafeArrayLock", 21),
                ("SafeArrayUnlock", 22),
                ("SafeArrayAccessData", 23),
                ("SafeArrayUnaccessData", 24),
                ("SafeArrayGetElement", 25),
                ("SafeArrayPutElement", 26),
                ("SafeArrayCopy", 27),
                ("DispGetIDsOfNames", 29),
                ("DispInvoke", 30),
                ("RegisterActiveObject", 33),
                ("RevokeActiveObject", 34),
                ("GetActiveObject", 35),
                ("SafeArrayRedim", 40),
                ("SafeArrayGetVartype", 77),
                ("VariantChangeTypeEx", 147),
                ("SysStringByteLen", 149),
                ("SysAllocStringByteLen", 150),
                ("LoadTypeLib", 161),
                ("LoadRegTypeLib", 162),
                ("LoadTypeLibEx", 183),
                ("SystemTimeToVariantTime", 184),
                ("VariantTimeToSystemTime", 185),
                ("GetErrorInfo", 200),
                ("SetErrorInfo", 201),
                ("CreateErrorInfo", 202),
                ("VarUI4FromStr", 277),
                ("VarBstrCmp", 314),
                ("SafeArrayCreateVector", 411),
            ] {
                if let Some(va) = resolver(SymbolLookup::Ordinal(ord)) {
                    push_unique(&mut out, name, Some(ord), PeStubKind::IndirectHdisp, va);
                }
            }
        }
        "rpcrt4.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "RpcStringFreeA",
                "RpcStringFreeW",
                "UuidCreate",
                "UuidCreateSequential",
                "UuidFromStringA",
                "UuidToStringA",
                "UuidToStringW",
            ],
        ),
        "propsys.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "InitPropVariantFromCLSID",
                "PSCreateMemoryPropertyStore",
                "PSGetPropertyKeyFromName",
                "PropVariantToInt32",
                "PropVariantToInt64",
                "PropVariantToStringAlloc",
                "PropVariantToUInt32",
                "PropVariantToUInt64",
                "VariantCompare",
            ],
        ),
        "mfplat.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "MFCreateAlignedMemoryBuffer",
                "MFCreateAttributes",
                "MFCreateMediaType",
                "MFCreateMemoryBuffer",
                "MFCreateSample",
                "MFShutdown",
                "MFStartup",
            ],
        ),
        "dbghelp.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "ImageDirectoryEntryToData",
                "ImageNtHeader",
                "MiniDumpWriteDump",
                "StackWalk64",
                "SymFunctionTableAccess64",
                "SymGetModuleBase64",
                "SymGetModuleInfo64",
                "SymGetModuleInfoW64",
                "SymGetOptions",
                "SymGetSymFromAddr64",
                "SymInitializeW",
                "SymLoadModuleExW",
            ],
        ),
        "powrprof.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "CallNtPowerInformation",
                "PowerDeterminePlatformRoleEx",
                "PowerGetActiveScheme",
                "PowerReadACValue",
                "PowerReadDCValue",
                "PowerReadFriendlyName",
            ],
        ),
        "iphlpapi.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "CancelIPChangeNotify",
                "FreeMibTable",
                "GetAdaptersAddresses",
                "GetAdaptersInfo",
                "GetExtendedTcpTable",
                "GetExtendedUdpTable",
                "GetIfEntry",
                "GetIfTable",
                "GetIfTable2",
                "GetInterfaceInfo",
                "GetIpAddrTable",
                "GetIpForwardTable",
                "GetNetworkParams",
                "IcmpCloseHandle",
                "IcmpCreateFile",
                "IcmpSendEcho",
                "IcmpSendEcho2",
                "IpReleaseAddress",
                "IpRenewAddress",
                "NotifyAddrChange",
                "SendARP",
            ],
        ),
        "crypt32.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "CertAddCertificateContextToStore",
                "CertFindChainInStore",
                "CertVerifyTimeValidity",
                "CryptAcquireCertificatePrivateKey",
                "CryptMsgOpenToDecode",
                "CryptMsgUpdate",
                "CryptProtectData",
                "CryptProtectMemory",
                "CryptUnprotectData",
            ],
        ),
        "wldap32.dll" => {
            for &(name, ord) in &[
                ("ldap_open", 14u16),
                ("ldap_init", 22),
                ("ldap_unbind", 26),
                ("ldap_unbind_s", 27),
                ("ldap_bind_s", 30),
                ("ldap_simple_bind_s", 32),
                ("ldap_set_option", 33),
                ("ldap_get_option", 35),
                ("ldap_search_s", 41),
                ("ldap_search_ext_s", 45),
                ("ldap_count_entries", 46),
                ("ldap_first_entry", 50),
                ("ldap_next_entry", 60),
                ("ldap_msgfree", 79),
                ("ldap_get_values", 117),
                ("ldap_value_free", 127),
                ("ldap_get_values_len", 133),
                ("ldap_value_free_len", 142),
                ("ldap_first_attribute", 143),
                ("ldap_next_attribute", 145),
                ("ldap_memfree", 147),
                ("ldap_err2string", 167),
                ("LdapGetLastError", 200),
                ("ldap_connect", 208),
                ("ldap_start_tls_sW", 211),
                ("ldap_initW", 216),
                ("ldap_openW", 217),
                ("ldap_sslinitW", 219),
                ("ldap_unbind_sW", 301),
            ] {
                if let Some(va) = resolver(SymbolLookup::Ordinal(ord)) {
                    push_unique(&mut out, name, Some(ord), PeStubKind::IndirectHdisp, va);
                }
            }
        }
        "avrt.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "AvQuerySystemResponsiveness",
                "AvRevertMmThreadCharacteristics",
                "AvSetMmMaxThreadCharacteristicsA",
                "AvSetMmMaxThreadCharacteristicsW",
                "AvSetMmThreadCharacteristicsA",
                "AvSetMmThreadCharacteristicsW",
                "AvSetMmThreadPriority",
            ],
        ),
        "bcryptprimitives.dll" => push_resolved_names(&mut out, resolver, &["ProcessPrng"]),
        "shcore.dll" => push_resolved_names(
            &mut out,
            resolver,
            &["GetDpiForMonitor", "SetProcessDpiAwareness", "GetProcessDpiAwareness", "GetScaleFactorForMonitor"],
        ),
        "msimg32.dll" => push_resolved_names(&mut out, resolver, &["AlphaBlend", "GradientFill", "TransparentBlt"]),
        "x3daudio1_7.dll" => push_resolved_names(&mut out, resolver, &["X3DAudioInitialize", "X3DAudioCalculate"]),
        "xapofx1_5.dll" => push_resolved_names(&mut out, resolver, &["CreateFX"]),
        "dcomp.dll" => push_resolved_names(&mut out, resolver, &["DCompositionCreateDevice", "DCompositionCreateDevice2", "DCompositionCreateDevice3"]),
        "rasapi32.dll" => push_resolved_names(&mut out, resolver, &["RasEnumConnectionsA", "RasEnumConnectionsW"]),
        "tbs.dll" => push_resolved_names(&mut out, resolver, &["Tbsi_Context_Create", "Tbsip_Context_Close", "Tbsip_Submit_Command"]),
        "tdh.dll" => push_resolved_names(&mut out, resolver, &["TdhGetEventInformation", "TdhGetPropertySize", "TdhGetProperty"]),
        "avicap32.dll" => push_resolved_names(&mut out, resolver, &["capCreateCaptureWindowA", "capCreateCaptureWindowW", "capGetDriverDescriptionA", "capGetDriverDescriptionW"]),
        "netapi32.dll" => push_resolved_names(&mut out, resolver, &["Netbios"]),
        "wintrust.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "WTHelperGetProvCertFromChain",
                "WinVerifyTrustEx",
                "CryptCATAdminAcquireContext2",
                "CryptCATAdminCalcHashFromFileHandle2",
            ],
        ),
        "psapi.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "GetProcessMemoryInfo",
                "GetModuleFileNameExA",
                "GetModuleFileNameExW",
                "GetProcessImageFileNameA",
                "GetProcessImageFileNameW",
                "EnumProcessModules",
                "EnumProcessModulesEx",
                "GetModuleInformation",
                "GetMappedFileNameW",
                "InitializeProcessForWsWatch",
                "EnumDeviceDrivers",
                "GetDeviceDriverBaseNameA",
                "GetDeviceDriverBaseNameW",
                "GetModuleBaseNameA",
                "GetModuleBaseNameW",
            ],
        ),
        "uiautomationcore.dll" => push_resolved_names(&mut out, resolver, &["UiaClientsAreListening"]),
        "dwmapi.dll" => push_resolved_names(&mut out, resolver, &["DwmFlush"]),
        "uxtheme.dll" => push_resolved_names(
            &mut out,
            resolver,
            &[
                "CloseThemeData",
                "DrawThemeBackground",
                "DrawThemeEdge",
                "DrawThemeParentBackground",
                "DrawThemeText",
                "DrawThemeTextEx",
                "EnableThemeDialogTexture",
                "GetCurrentThemeName",
                "GetThemeBackgroundContentRect",
                "GetThemeBackgroundExtent",
                "GetThemeColor",
                "GetThemeFont",
                "GetThemeInt",
                "GetThemeMargins",
                "GetThemePartSize",
                "GetThemeSysColor",
                "GetThemeTextExtent",
                "GetWindowTheme",
                "IsAppThemed",
                "IsThemeBackgroundPartiallyTransparent",
                "IsThemePartDefined",
                "OpenThemeData",
                "OpenThemeDataForDpi",
                "SetWindowTheme",
            ],
        ),
        "d3dcompiler_47.dll" => push_resolved_names(&mut out, resolver, D3DCOMPILER47_NAMES),
        "mswsock.dll" => push_resolved_names(
            &mut out,
            resolver,
            crate::win32::ws2_32::mswsock::MSWSOCK_EXPORTS,
        ),
        _ => {}
    }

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
