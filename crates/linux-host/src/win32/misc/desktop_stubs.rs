// Copyright (c) budicuy by dolphin developer 2026
//! 19 modul builtin tipis desktop/GUI kelompok Chromium (`comctl32`..`wtsapi32`, selain `dwrite`).

use crate::define_stub_resolver;
use crate::debug::stub_log::StubReturnKind;

pub(super) use windows_runtime::core::com_types::{E_INVALIDARG, E_NOTIMPL, S_OK};
const NTE_NOT_SUPPORTED: u32 = 0x8009_0029;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_CANCELLED: u64 = 1223;
const JET_ERR_FEATURE_NOT_AVAILABLE: u64 = u32::from_ne_bytes((-1003i32).to_ne_bytes()) as u64;

/// Handle sintetis modul builtin `comdlg32.dll`.
pub use crate::win32::handles::BUILTIN_COMDLG32_HANDLE;
/// Handle sintetis modul builtin `credui.dll`.
pub use crate::win32::handles::BUILTIN_CREDUI_HANDLE;
/// Handle sintetis modul builtin `cryptui.dll`.
pub use crate::win32::handles::BUILTIN_CRYPTUI_HANDLE;
/// Handle sintetis modul builtin `dhcpcsvc.dll`.
pub use crate::win32::handles::BUILTIN_DHCPCSVC_HANDLE;
/// Handle sintetis modul builtin `dwmapi.dll`.
pub use crate::win32::handles::BUILTIN_DWMAPI_HANDLE;
/// Handle sintetis modul builtin `dwrite.dll`.
pub use crate::win32::handles::BUILTIN_DWRITE_HANDLE;

/// Handle sintetis modul builtin `dxva2.dll`.
pub use crate::win32::handles::BUILTIN_DXVA2_HANDLE;
/// Handle sintetis modul builtin `esent.dll`.
pub use crate::win32::handles::BUILTIN_ESENT_HANDLE;
/// Handle sintetis modul builtin `ncrypt.dll`.
pub use crate::win32::handles::BUILTIN_NCRYPT_HANDLE;
/// Handle sintetis modul builtin `netapi32.dll`.
pub use crate::win32::handles::BUILTIN_NETAPI32_HANDLE;
/// Handle sintetis modul builtin `oleacc.dll`.
pub use crate::win32::handles::BUILTIN_OLEACC_HANDLE;
/// Handle sintetis modul builtin `uiautomationcore.dll`.
pub use crate::win32::handles::BUILTIN_UIAUTOMATIONCORE_HANDLE;
/// Handle sintetis modul builtin `urlmon.dll`.
pub use crate::win32::handles::BUILTIN_URLMON_HANDLE;
/// Handle sintetis modul builtin `usp10.dll`.
pub use crate::win32::handles::BUILTIN_USP10_HANDLE;
/// Handle sintetis modul builtin `uxtheme.dll`.
pub use crate::win32::handles::BUILTIN_UXTHEME_HANDLE;
/// Handle sintetis modul builtin `wevtapi.dll`.
pub use crate::win32::handles::BUILTIN_WEVTAPI_HANDLE;
/// Handle sintetis modul builtin `winspool.drv`.
pub use crate::win32::handles::BUILTIN_WINSPOOL_HANDLE;
/// Handle sintetis modul builtin `wtsapi32.dll`.
pub use crate::win32::handles::BUILTIN_WTSAPI32_HANDLE;

pub(super) extern "win64" fn dwm_is_composition_enabled(pf_enabled: *mut i32) -> u32 {
    if pf_enabled.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: Pemanggil `DwmIsCompositionEnabled` menjamin `pf_enabled` writable 4 byte.
    unsafe { pf_enabled.write(0) };
    S_OK
}


extern "win64" fn dxva2_create_device_manager9(reset_token: *mut u32, manager_out: *mut u64) -> u32 {
    if !reset_token.is_null() {
        // SAFETY: `reset_token` non-null dan writable 4 byte.
        unsafe { reset_token.write(0) };
    }
    if !manager_out.is_null() {
        // SAFETY: `manager_out` non-null dan writable 8 byte.
        unsafe { manager_out.write(0) };
    }
    E_NOTIMPL
}

extern "win64" fn dxva2_create_video_service(
    _device: u64,
    _riid: *const u8,
    service_out: *mut u64,
) -> u32 {
    if !service_out.is_null() {
        // SAFETY: `service_out` non-null dan writable 8 byte.
        unsafe { service_out.write(0) };
    }
    E_NOTIMPL
}

extern "win64" fn urlmon_create_security_manager(
    _site: u64,
    manager_out: *mut u64,
    _reserved: u32,
) -> u32 {
    if !manager_out.is_null() {
        // SAFETY: `manager_out` non-null dan writable 8 byte.
        unsafe { manager_out.write(0) };
    }
    E_NOTIMPL
}

extern "win64" fn oleacc_accessible_object_from_window(
    _hwnd: u64,
    _dw_id: u32,
    _riid: *const u8,
    object_out: *mut u64,
) -> u32 {
    if !object_out.is_null() {
        // SAFETY: `object_out` non-null dan writable 8 byte.
        unsafe { object_out.write(0) };
    }
    E_NOTIMPL
}

extern "win64" fn oleacc_create_std_accessible_object(
    _hwnd: u64,
    _id_object: i32,
    _riid: *const u8,
    object_out: *mut u64,
) -> u32 {
    if !object_out.is_null() {
        // SAFETY: `object_out` non-null dan writable 8 byte.
        unsafe { object_out.write(0) };
    }
    E_NOTIMPL
}

pub(super) extern "win64" fn winspool_open_printer_w(
    _name: *const u16,
    printer_out: *mut u64,
    _defaults: *const u8,
) -> i32 {
    if !printer_out.is_null() {
        // SAFETY: `printer_out` non-null dan writable 8 byte.
        unsafe { printer_out.write(0) };
    }
    crate::win32::kernel32::set_last_error_code(ERROR_CALL_NOT_IMPLEMENTED);
    0
}

// --- `comdlg32.dll` (3 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_comdlg32_symbol - Resolver modul builtin `comdlg32.dll`.
    pub fn resolve_comdlg32_symbol(lookup: SymbolLookup) for "comdlg32.dll" {
        traced {
            "GetOpenFileNameW" => thin5b_comdlg32_000 => StubReturnKind::Zero,
            "GetSaveFileNameW" => thin5b_comdlg32_001 => StubReturnKind::Zero,
            "PrintDlgExW" => thin5b_comdlg32_002 => StubReturnKind::Hresult(E_NOTIMPL),
        }
    }
}

// --- `credui.dll` (1 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_credui_symbol - Resolver modul builtin `credui.dll`.
    pub fn resolve_credui_symbol(lookup: SymbolLookup) for "credui.dll" {
        traced {
            "CredUIPromptForWindowsCredentialsW" => thin5b_credui_003 => StubReturnKind::Raw(ERROR_CANCELLED),
        }
    }
}

// --- `cryptui.dll` (2 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_cryptui_symbol - Resolver modul builtin `cryptui.dll`.
    pub fn resolve_cryptui_symbol(lookup: SymbolLookup) for "cryptui.dll" {
        traced {
            "CryptUIDlgCertMgr" => thin5b_cryptui_004 => StubReturnKind::Zero,
            "CryptUIDlgViewCertificateW" => thin5b_cryptui_005 => StubReturnKind::Zero,
        }
    }
}

// --- `dhcpcsvc.dll` (2 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_dhcpcsvc_symbol - Resolver modul builtin `dhcpcsvc.dll`.
    pub fn resolve_dhcpcsvc_symbol(lookup: SymbolLookup) for "dhcpcsvc.dll" {
        traced {
            "DhcpCApiInitialize" => thin5b_dhcpcsvc_006 => StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED),
            "DhcpRequestParams" => thin5b_dhcpcsvc_007 => StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED),
        }
    }
}

// --- `dwmapi.dll` (6 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_dwmapi_symbol - Resolver modul builtin `dwmapi.dll`.
    pub fn resolve_dwmapi_symbol(lookup: SymbolLookup) for "dwmapi.dll" {
        custom {
            "DwmIsCompositionEnabled" => dwm_is_composition_enabled,
        }
        traced {
            "DwmDefWindowProc" => thin5b_dwmapi_008 => StubReturnKind::Hresult(E_NOTIMPL),
            "DwmExtendFrameIntoClientArea" => thin5b_dwmapi_009 => StubReturnKind::Hresult(E_NOTIMPL),
            "DwmFlush" => thin5b_dwmapi_flush => StubReturnKind::Zero,
            "DwmGetCompositionTimingInfo" => thin5b_dwmapi_010 => StubReturnKind::Hresult(E_NOTIMPL),
            "DwmGetWindowAttribute" => thin5b_dwmapi_011 => StubReturnKind::Hresult(E_NOTIMPL),
            "DwmSetWindowAttribute" => thin5b_dwmapi_012 => StubReturnKind::Hresult(E_NOTIMPL),
        }
    }
}

// --- `dxva2.dll` (2 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_dxva2_symbol - Resolver modul builtin `dxva2.dll`.
    pub fn resolve_dxva2_symbol(lookup: SymbolLookup) for "dxva2.dll" {
        custom {
            "DXVA2CreateDirect3DDeviceManager9" => dxva2_create_device_manager9,
            "DXVA2CreateVideoService" => dxva2_create_video_service,
        }
    }
}

// --- `esent.dll` (12 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_esent_symbol - Resolver modul builtin `esent.dll`.
    pub fn resolve_esent_symbol(lookup: SymbolLookup) for "esent.dll" {
        traced {
            "JetAttachDatabase2W" => thin5b_esent_013 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetBeginSessionW" => thin5b_esent_014 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetCloseTable" => thin5b_esent_015 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetCreateInstanceW" => thin5b_esent_016 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetGetTableColumnInfoW" => thin5b_esent_017 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetInit" => thin5b_esent_018 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetMove" => thin5b_esent_019 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetOpenDatabaseW" => thin5b_esent_020 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetOpenTableW" => thin5b_esent_021 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetRetrieveColumn" => thin5b_esent_022 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetSetSystemParameterW" => thin5b_esent_023 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
            "JetTerm" => thin5b_esent_024 => StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE),
        }
    }
}

// --- `ncrypt.dll` (9 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_ncrypt_symbol - Resolver modul builtin `ncrypt.dll`.
    pub fn resolve_ncrypt_symbol(lookup: SymbolLookup) for "ncrypt.dll" {
        traced {
            "NCryptCreatePersistedKey" => thin5b_ncrypt_025 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptExportKey" => thin5b_ncrypt_026 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptFinalizeKey" => thin5b_ncrypt_027 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptFreeObject" => thin5b_ncrypt_028 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptGetProperty" => thin5b_ncrypt_029 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptImportKey" => thin5b_ncrypt_030 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptIsAlgSupported" => thin5b_ncrypt_031 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptOpenStorageProvider" => thin5b_ncrypt_032 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
            "NCryptSignHash" => thin5b_ncrypt_033 => StubReturnKind::Hresult(NTE_NOT_SUPPORTED),
        }
    }
}

// --- `netapi32.dll` (5 bernama, 0 ordinal) ---
extern "win64" fn netapi32_netbios(ncb: *mut u8) -> u8 {
    // Layout NCB on x64 (Windows SDK nb30.h):
    //   0x00: ncb_command (u8)
    //   0x01: ncb_retcode (u8)
    //   0x02: ncb_lsn (u8)
    //   0x03: ncb_num (u8)
    //   0x08: ncb_buffer (*mut u8)
    //   0x10: ncb_length (u16)
    //   0x38: ncb_lana_num (u8)
    //   0x39: ncb_cmd_cplt (u8)
    const NRC_GOODRET: u8 = 0x00;
    const NRC_INVADDRESS: u8 = 0x0C;
    const NRC_BUFLEN: u8 = 0x01;
    const NCBENUM: u8 = 0x37;
    const NCBRESET: u8 = 0x32;
    const NCBASTAT: u8 = 0x33;
    if ncb.is_null() {
        return NRC_INVADDRESS;
    }
    // SAFETY: `ncb` diverifikasi non-null, minimal 64 byte sesuai ABI `NCB` x64.
    let (cmd, buf_ptr, buf_len) = unsafe {
        (
            ncb.read() & 0x7F,
            ncb.add(0x08).cast::<*mut u8>().read_unaligned(),
            usize::from(ncb.add(0x10).cast::<u16>().read_unaligned()),
        )
    };
    let ret = match cmd {
        NCBENUM => {
            if buf_ptr.is_null() || buf_len < 2 {
                NRC_BUFLEN
            } else {
                // SAFETY: `buf_len >= 2`.
                unsafe {
                    buf_ptr.write(1); // length = 1 adapter
                    buf_ptr.add(1).write(0); // lana[0] = 0
                }
                NRC_GOODRET
            }
        }
        NCBRESET => NRC_GOODRET,
        NCBASTAT => {
            if buf_ptr.is_null() || buf_len < 60 {
                NRC_BUFLEN
            } else {
                // SAFETY: `buf_len >= 60` (`sizeof(ADAPTER_STATUS)` = 60 byte).
                unsafe {
                    core::ptr::write_bytes(buf_ptr, 0, 60);
                    let mac: [u8; 6] = [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01];
                    core::ptr::copy_nonoverlapping(mac.as_ptr(), buf_ptr, 6);
                }
                NRC_GOODRET
            }
        }
        _ => NRC_GOODRET,
    };
    // SAFETY: `ncb` non-null writable 64 byte.
    unsafe {
        ncb.add(0x01).write(ret);
        ncb.add(0x39).write(ret);
    }
    ret
}

define_stub_resolver! {
    /// resolve_netapi32_symbol - Resolver modul builtin `netapi32.dll`.
    pub fn resolve_netapi32_symbol(lookup: SymbolLookup) for "netapi32.dll" {
        custom {
            "Netbios" => netapi32_netbios,
        }
        traced {
            "DsRoleFreeMemory" => thin5b_netapi32_034 => StubReturnKind::Zero,
            "DsRoleGetPrimaryDomainInformation" => thin5b_netapi32_035 => StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED),
            "NetApiBufferFree" => thin5b_netapi32_036 => StubReturnKind::Zero,
            "NetGetJoinInformation" => thin5b_netapi32_037 => StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED),
            "NetUserGetInfo" => thin5b_netapi32_038 => StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED),
        }
    }
}

// --- `oleacc.dll` (5 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_oleacc_symbol - Resolver modul builtin `oleacc.dll`.
    pub fn resolve_oleacc_symbol(lookup: SymbolLookup) for "oleacc.dll" {
        custom {
            "AccessibleObjectFromWindow" => oleacc_accessible_object_from_window,
            "CreateStdAccessibleObject" => oleacc_create_std_accessible_object,
        }
        traced {
            "AccessibleChildren" => thin5b_oleacc_039 => StubReturnKind::Hresult(E_NOTIMPL),
            "LresultFromObject" => thin5b_oleacc_040 => StubReturnKind::Hresult(E_NOTIMPL),
            "WindowFromAccessibleObject" => thin5b_oleacc_041 => StubReturnKind::Hresult(E_NOTIMPL),
        }
    }
}

// --- `uiautomationcore.dll` (7 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_uiautomationcore_symbol - Resolver modul builtin `uiautomationcore.dll`.
    pub fn resolve_uiautomationcore_symbol(lookup: SymbolLookup) for "uiautomationcore.dll" {
        traced {
            "UiaGetReservedMixedAttributeValue" => thin5b_uiautomationcore_042 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaGetReservedNotSupportedValue" => thin5b_uiautomationcore_043 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaHostProviderFromHwnd" => thin5b_uiautomationcore_044 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaRaiseAutomationEvent" => thin5b_uiautomationcore_045 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaRaiseAutomationPropertyChangedEvent" => thin5b_uiautomationcore_046 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaRaiseStructureChangedEvent" => thin5b_uiautomationcore_047 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaReturnRawElementProvider" => thin5b_uiautomationcore_048 => StubReturnKind::Hresult(E_NOTIMPL),
            "UiaClientsAreListening" => thin5b_uiautomationcore_049 => StubReturnKind::Zero,
        }
    }
}

// --- `urlmon.dll` (1 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_urlmon_symbol - Resolver modul builtin `urlmon.dll`.
    pub fn resolve_urlmon_symbol(lookup: SymbolLookup) for "urlmon.dll" {
        custom {
            "CoInternetCreateSecurityManager" => urlmon_create_security_manager,
        }
    }
}

// --- `usp10.dll` (3 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_usp10_symbol - Resolver modul builtin `usp10.dll`.
    pub fn resolve_usp10_symbol(lookup: SymbolLookup) for "usp10.dll" {
        traced {
            "ScriptFreeCache" => thin5b_usp10_049 => StubReturnKind::Hresult(E_NOTIMPL),
            "ScriptItemize" => thin5b_usp10_050 => StubReturnKind::Hresult(E_NOTIMPL),
            "ScriptShape" => thin5b_usp10_051 => StubReturnKind::Hresult(E_NOTIMPL),
        }
    }
}

// --- `uxtheme.dll` (5 bernama, 1 ordinal) ---
extern "win64" fn uxtheme_ret_zero() -> u32 {
    0
}

extern "win64" fn uxtheme_e_fail() -> u32 {
    0x8000_4005
}

define_stub_resolver! {
    /// resolve_uxtheme_symbol - Resolver modul builtin `uxtheme.dll`.
    pub fn resolve_uxtheme_symbol(lookup: SymbolLookup) for "uxtheme.dll" {
        custom {
            "DrawThemeEdge"
            | "DrawThemeParentBackground"
            | "DrawThemeText"
            | "DrawThemeTextEx"
            | "GetCurrentThemeName"
            | "GetThemeBackgroundExtent"
            | "GetThemeColor"
            | "GetThemeFont"
            | "GetThemeInt"
            | "GetThemeMargins"
            | "GetThemeTextExtent" => uxtheme_e_fail,
            "EnableThemeDialogTexture"
            | "GetThemeSysColor"
            | "GetWindowTheme"
            | "IsAppThemed"
            | "IsThemeBackgroundPartiallyTransparent"
            | "IsThemePartDefined"
            | "OpenThemeDataForDpi"
            | "SetWindowTheme" => uxtheme_ret_zero,
        }
        traced {
            "CloseThemeData" => thin5b_uxtheme_052 => StubReturnKind::Hresult(E_NOTIMPL),
            "DrawThemeBackground" => thin5b_uxtheme_053 => StubReturnKind::Hresult(E_NOTIMPL),
            "GetThemeBackgroundContentRect" => thin5b_uxtheme_054 => StubReturnKind::Hresult(E_NOTIMPL),
            "GetThemePartSize" => thin5b_uxtheme_055 => StubReturnKind::Hresult(E_NOTIMPL),
            "OpenThemeData" => thin5b_uxtheme_056 => StubReturnKind::Zero,
        }
        ordinal {
            47 => thin5b_uxtheme_ord_47 => StubReturnKind::Hresult(E_NOTIMPL),
        }
    }
}

// --- `wevtapi.dll` (5 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_wevtapi_symbol - Resolver modul builtin `wevtapi.dll`.
    pub fn resolve_wevtapi_symbol(lookup: SymbolLookup) for "wevtapi.dll" {
        traced {
            "EvtClose" => thin5b_wevtapi_057 => StubReturnKind::Zero,
            "EvtCreateRenderContext" => thin5b_wevtapi_058 => StubReturnKind::Zero,
            "EvtNext" => thin5b_wevtapi_059 => StubReturnKind::Zero,
            "EvtQuery" => thin5b_wevtapi_060 => StubReturnKind::Zero,
            "EvtRender" => thin5b_wevtapi_061 => StubReturnKind::Zero,
        }
    }
}

// --- `winspool.drv` (7 bernama, 1 ordinal) ---
define_stub_resolver! {
    /// resolve_winspool_symbol - Resolver modul builtin `winspool.drv`.
    pub fn resolve_winspool_symbol(lookup: SymbolLookup) for "winspool.drv" {
        custom {
            "OpenPrinterW" => winspool_open_printer_w,
        }
        traced {
            "ClosePrinter" => thin5b_winspool_062 => StubReturnKind::Zero,
            "DeviceCapabilitiesW" => thin5b_winspool_063 => StubReturnKind::Zero,
            "DocumentPropertiesW" => thin5b_winspool_064 => StubReturnKind::Zero,
            "EnumPrintersW" => thin5b_winspool_065 => StubReturnKind::Zero,
            "GetPrinterDriverW" => thin5b_winspool_066 => StubReturnKind::Zero,
            "GetPrinterW" => thin5b_winspool_067 => StubReturnKind::Zero,
        }
        ordinal {
            203 => thin5b_winspool_ord_203 => StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED),
        }
    }
}

// --- `wtsapi32.dll` (4 bernama, 0 ordinal) ---
define_stub_resolver! {
    /// resolve_wtsapi32_symbol - Resolver modul builtin `wtsapi32.dll`.
    pub fn resolve_wtsapi32_symbol(lookup: SymbolLookup) for "wtsapi32.dll" {
        traced {
            "WTSFreeMemory" => thin5b_wtsapi32_068 => StubReturnKind::Zero,
            "WTSQuerySessionInformationW" => thin5b_wtsapi32_069 => StubReturnKind::Zero,
            "WTSRegisterSessionNotification" => thin5b_wtsapi32_070 => StubReturnKind::Zero,
            "WTSUnRegisterSessionNotification" => thin5b_wtsapi32_071 => StubReturnKind::Zero,
        }
    }
}

