// Copyright (c) budicuy by dolphin developer 2026
//! 19 modul builtin tipis desktop/GUI kelompok Chromium (`comctl32`..`wtsapi32`, selain `dwrite`).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::runtime::traced_stub::StubReturnKind;

const S_OK: u32 = 0;
const E_INVALIDARG: u32 = 0x8007_0057;
pub(super) const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const NTE_NOT_SUPPORTED: u32 = 0x8009_0029;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_CANCELLED: u64 = 1223;
const JET_ERR_FEATURE_NOT_AVAILABLE: u64 = u32::from_ne_bytes((-1003i32).to_ne_bytes()) as u64;

/// Handle sintetis modul builtin `comctl32.dll`.
pub use crate::win32::handles::BUILTIN_COMCTL32_HANDLE;
/// Handle sintetis modul builtin `comdlg32.dll`.
pub use crate::win32::handles::BUILTIN_COMDLG32_HANDLE;
/// Handle sintetis modul builtin `credui.dll`.
pub use crate::win32::handles::BUILTIN_CREDUI_HANDLE;
/// Handle sintetis modul builtin `cryptui.dll`.
pub use crate::win32::handles::BUILTIN_CRYPTUI_HANDLE;
/// Handle sintetis modul builtin `d3d9.dll`.
pub use crate::win32::handles::BUILTIN_D3D9_HANDLE;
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

pub(super) extern "win64" fn comctl32_init_common_controls_ex(_icce: *const u8) -> i32 {
    1
}

pub(super) extern "win64" fn dwm_is_composition_enabled(pf_enabled: *mut i32) -> u32 {
    if pf_enabled.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: Pemanggil `DwmIsCompositionEnabled` menjamin `pf_enabled` writable 4 byte.
    unsafe { pf_enabled.write(0) };
    S_OK
}

pub(super) extern "win64" fn d3d9_direct3d_create9_ex(_sdk_version: u32, pp_d3d9: *mut u64) -> u32 {
    if !pp_d3d9.is_null() {
        // SAFETY: `pp_d3d9` non-null dan writable 8 byte.
        unsafe { pp_d3d9.write(0) };
    }
    E_NOINTERFACE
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

// --- `comctl32.dll` (1 bernama, 0 ordinal) ---

/// resolve_comctl32_symbol - Resolver modul builtin `comctl32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_comctl32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("InitCommonControlsEx") => (comctl32_init_common_controls_ex as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `comdlg32.dll` (3 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_comdlg32_000, "comdlg32.dll", "GetOpenFileNameW", StubReturnKind::Zero);
define_traced_stub!(thin5b_comdlg32_001, "comdlg32.dll", "GetSaveFileNameW", StubReturnKind::Zero);
define_traced_stub!(thin5b_comdlg32_002, "comdlg32.dll", "PrintDlgExW", StubReturnKind::Hresult(E_NOTIMPL));

/// resolve_comdlg32_symbol - Resolver modul builtin `comdlg32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_comdlg32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("GetOpenFileNameW") => (thin5b_comdlg32_000 as *const ()).addr(),
        SymbolLookup::Name("GetSaveFileNameW") => (thin5b_comdlg32_001 as *const ()).addr(),
        SymbolLookup::Name("PrintDlgExW") => (thin5b_comdlg32_002 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `credui.dll` (1 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_credui_003, "credui.dll", "CredUIPromptForWindowsCredentialsW", StubReturnKind::Raw(ERROR_CANCELLED));

/// resolve_credui_symbol - Resolver modul builtin `credui.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_credui_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("CredUIPromptForWindowsCredentialsW") => (thin5b_credui_003 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `cryptui.dll` (2 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_cryptui_004, "cryptui.dll", "CryptUIDlgCertMgr", StubReturnKind::Zero);
define_traced_stub!(thin5b_cryptui_005, "cryptui.dll", "CryptUIDlgViewCertificateW", StubReturnKind::Zero);

/// resolve_cryptui_symbol - Resolver modul builtin `cryptui.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_cryptui_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("CryptUIDlgCertMgr") => (thin5b_cryptui_004 as *const ()).addr(),
        SymbolLookup::Name("CryptUIDlgViewCertificateW") => (thin5b_cryptui_005 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `d3d9.dll` (1 bernama, 0 ordinal) ---

/// resolve_d3d9_symbol - Resolver modul builtin `d3d9.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_d3d9_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("Direct3DCreate9Ex") => (d3d9_direct3d_create9_ex as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `dhcpcsvc.dll` (2 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_dhcpcsvc_006, "dhcpcsvc.dll", "DhcpCApiInitialize", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(thin5b_dhcpcsvc_007, "dhcpcsvc.dll", "DhcpRequestParams", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));

/// resolve_dhcpcsvc_symbol - Resolver modul builtin `dhcpcsvc.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_dhcpcsvc_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DhcpCApiInitialize") => (thin5b_dhcpcsvc_006 as *const ()).addr(),
        SymbolLookup::Name("DhcpRequestParams") => (thin5b_dhcpcsvc_007 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `dwmapi.dll` (6 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_dwmapi_008, "dwmapi.dll", "DwmDefWindowProc", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_dwmapi_009, "dwmapi.dll", "DwmExtendFrameIntoClientArea", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_dwmapi_flush, "dwmapi.dll", "DwmFlush", StubReturnKind::Zero);
define_traced_stub!(thin5b_dwmapi_010, "dwmapi.dll", "DwmGetCompositionTimingInfo", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_dwmapi_011, "dwmapi.dll", "DwmGetWindowAttribute", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_dwmapi_012, "dwmapi.dll", "DwmSetWindowAttribute", StubReturnKind::Hresult(E_NOTIMPL));

/// resolve_dwmapi_symbol - Resolver modul builtin `dwmapi.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_dwmapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DwmDefWindowProc") => (thin5b_dwmapi_008 as *const ()).addr(),
        SymbolLookup::Name("DwmExtendFrameIntoClientArea") => (thin5b_dwmapi_009 as *const ()).addr(),
        SymbolLookup::Name("DwmFlush") => (thin5b_dwmapi_flush as *const ()).addr(),
        SymbolLookup::Name("DwmGetCompositionTimingInfo") => (thin5b_dwmapi_010 as *const ()).addr(),
        SymbolLookup::Name("DwmGetWindowAttribute") => (thin5b_dwmapi_011 as *const ()).addr(),
        SymbolLookup::Name("DwmIsCompositionEnabled") => (dwm_is_composition_enabled as *const ()).addr(),
        SymbolLookup::Name("DwmSetWindowAttribute") => (thin5b_dwmapi_012 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `dxva2.dll` (2 bernama, 0 ordinal) ---

/// resolve_dxva2_symbol - Resolver modul builtin `dxva2.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_dxva2_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DXVA2CreateDirect3DDeviceManager9") => (dxva2_create_device_manager9 as *const ()).addr(),
        SymbolLookup::Name("DXVA2CreateVideoService") => (dxva2_create_video_service as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `esent.dll` (12 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_esent_013, "esent.dll", "JetAttachDatabase2W", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_014, "esent.dll", "JetBeginSessionW", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_015, "esent.dll", "JetCloseTable", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_016, "esent.dll", "JetCreateInstanceW", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_017, "esent.dll", "JetGetTableColumnInfoW", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_018, "esent.dll", "JetInit", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_019, "esent.dll", "JetMove", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_020, "esent.dll", "JetOpenDatabaseW", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_021, "esent.dll", "JetOpenTableW", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_022, "esent.dll", "JetRetrieveColumn", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_023, "esent.dll", "JetSetSystemParameterW", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));
define_traced_stub!(thin5b_esent_024, "esent.dll", "JetTerm", StubReturnKind::Raw(JET_ERR_FEATURE_NOT_AVAILABLE));

/// resolve_esent_symbol - Resolver modul builtin `esent.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_esent_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("JetAttachDatabase2W") => (thin5b_esent_013 as *const ()).addr(),
        SymbolLookup::Name("JetBeginSessionW") => (thin5b_esent_014 as *const ()).addr(),
        SymbolLookup::Name("JetCloseTable") => (thin5b_esent_015 as *const ()).addr(),
        SymbolLookup::Name("JetCreateInstanceW") => (thin5b_esent_016 as *const ()).addr(),
        SymbolLookup::Name("JetGetTableColumnInfoW") => (thin5b_esent_017 as *const ()).addr(),
        SymbolLookup::Name("JetInit") => (thin5b_esent_018 as *const ()).addr(),
        SymbolLookup::Name("JetMove") => (thin5b_esent_019 as *const ()).addr(),
        SymbolLookup::Name("JetOpenDatabaseW") => (thin5b_esent_020 as *const ()).addr(),
        SymbolLookup::Name("JetOpenTableW") => (thin5b_esent_021 as *const ()).addr(),
        SymbolLookup::Name("JetRetrieveColumn") => (thin5b_esent_022 as *const ()).addr(),
        SymbolLookup::Name("JetSetSystemParameterW") => (thin5b_esent_023 as *const ()).addr(),
        SymbolLookup::Name("JetTerm") => (thin5b_esent_024 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `ncrypt.dll` (9 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_ncrypt_025, "ncrypt.dll", "NCryptCreatePersistedKey", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_026, "ncrypt.dll", "NCryptExportKey", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_027, "ncrypt.dll", "NCryptFinalizeKey", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_028, "ncrypt.dll", "NCryptFreeObject", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_029, "ncrypt.dll", "NCryptGetProperty", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_030, "ncrypt.dll", "NCryptImportKey", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_031, "ncrypt.dll", "NCryptIsAlgSupported", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_032, "ncrypt.dll", "NCryptOpenStorageProvider", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));
define_traced_stub!(thin5b_ncrypt_033, "ncrypt.dll", "NCryptSignHash", StubReturnKind::Hresult(NTE_NOT_SUPPORTED));

/// resolve_ncrypt_symbol - Resolver modul builtin `ncrypt.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_ncrypt_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("NCryptCreatePersistedKey") => (thin5b_ncrypt_025 as *const ()).addr(),
        SymbolLookup::Name("NCryptExportKey") => (thin5b_ncrypt_026 as *const ()).addr(),
        SymbolLookup::Name("NCryptFinalizeKey") => (thin5b_ncrypt_027 as *const ()).addr(),
        SymbolLookup::Name("NCryptFreeObject") => (thin5b_ncrypt_028 as *const ()).addr(),
        SymbolLookup::Name("NCryptGetProperty") => (thin5b_ncrypt_029 as *const ()).addr(),
        SymbolLookup::Name("NCryptImportKey") => (thin5b_ncrypt_030 as *const ()).addr(),
        SymbolLookup::Name("NCryptIsAlgSupported") => (thin5b_ncrypt_031 as *const ()).addr(),
        SymbolLookup::Name("NCryptOpenStorageProvider") => (thin5b_ncrypt_032 as *const ()).addr(),
        SymbolLookup::Name("NCryptSignHash") => (thin5b_ncrypt_033 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `netapi32.dll` (5 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_netapi32_034, "netapi32.dll", "DsRoleFreeMemory", StubReturnKind::Zero);
define_traced_stub!(thin5b_netapi32_035, "netapi32.dll", "DsRoleGetPrimaryDomainInformation", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(thin5b_netapi32_036, "netapi32.dll", "NetApiBufferFree", StubReturnKind::Zero);
define_traced_stub!(thin5b_netapi32_037, "netapi32.dll", "NetGetJoinInformation", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(thin5b_netapi32_038, "netapi32.dll", "NetUserGetInfo", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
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

/// resolve_netapi32_symbol - Resolver modul builtin `netapi32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_netapi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DsRoleFreeMemory") => (thin5b_netapi32_034 as *const ()).addr(),
        SymbolLookup::Name("DsRoleGetPrimaryDomainInformation") => (thin5b_netapi32_035 as *const ()).addr(),
        SymbolLookup::Name("NetApiBufferFree") => (thin5b_netapi32_036 as *const ()).addr(),
        SymbolLookup::Name("NetGetJoinInformation") => (thin5b_netapi32_037 as *const ()).addr(),
        SymbolLookup::Name("NetUserGetInfo") => (thin5b_netapi32_038 as *const ()).addr(),
        SymbolLookup::Name("Netbios") => (netapi32_netbios as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `oleacc.dll` (5 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_oleacc_039, "oleacc.dll", "AccessibleChildren", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_oleacc_040, "oleacc.dll", "LresultFromObject", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_oleacc_041, "oleacc.dll", "WindowFromAccessibleObject", StubReturnKind::Hresult(E_NOTIMPL));

/// resolve_oleacc_symbol - Resolver modul builtin `oleacc.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_oleacc_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("AccessibleChildren") => (thin5b_oleacc_039 as *const ()).addr(),
        SymbolLookup::Name("AccessibleObjectFromWindow") => (oleacc_accessible_object_from_window as *const ()).addr(),
        SymbolLookup::Name("CreateStdAccessibleObject") => (oleacc_create_std_accessible_object as *const ()).addr(),
        SymbolLookup::Name("LresultFromObject") => (thin5b_oleacc_040 as *const ()).addr(),
        SymbolLookup::Name("WindowFromAccessibleObject") => (thin5b_oleacc_041 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `uiautomationcore.dll` (7 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_uiautomationcore_042, "uiautomationcore.dll", "UiaGetReservedMixedAttributeValue", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_043, "uiautomationcore.dll", "UiaGetReservedNotSupportedValue", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_044, "uiautomationcore.dll", "UiaHostProviderFromHwnd", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_045, "uiautomationcore.dll", "UiaRaiseAutomationEvent", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_046, "uiautomationcore.dll", "UiaRaiseAutomationPropertyChangedEvent", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_047, "uiautomationcore.dll", "UiaRaiseStructureChangedEvent", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_048, "uiautomationcore.dll", "UiaReturnRawElementProvider", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uiautomationcore_049, "uiautomationcore.dll", "UiaClientsAreListening", StubReturnKind::Zero);

/// resolve_uiautomationcore_symbol - Resolver modul builtin `uiautomationcore.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_uiautomationcore_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("UiaGetReservedMixedAttributeValue") => (thin5b_uiautomationcore_042 as *const ()).addr(),
        SymbolLookup::Name("UiaGetReservedNotSupportedValue") => (thin5b_uiautomationcore_043 as *const ()).addr(),
        SymbolLookup::Name("UiaHostProviderFromHwnd") => (thin5b_uiautomationcore_044 as *const ()).addr(),
        SymbolLookup::Name("UiaRaiseAutomationEvent") => (thin5b_uiautomationcore_045 as *const ()).addr(),
        SymbolLookup::Name("UiaRaiseAutomationPropertyChangedEvent") => (thin5b_uiautomationcore_046 as *const ()).addr(),
        SymbolLookup::Name("UiaRaiseStructureChangedEvent") => (thin5b_uiautomationcore_047 as *const ()).addr(),
        SymbolLookup::Name("UiaReturnRawElementProvider") => (thin5b_uiautomationcore_048 as *const ()).addr(),
        SymbolLookup::Name("UiaClientsAreListening") => (thin5b_uiautomationcore_049 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `urlmon.dll` (1 bernama, 0 ordinal) ---

/// resolve_urlmon_symbol - Resolver modul builtin `urlmon.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_urlmon_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("CoInternetCreateSecurityManager") => (urlmon_create_security_manager as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `usp10.dll` (3 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_usp10_049, "usp10.dll", "ScriptFreeCache", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_usp10_050, "usp10.dll", "ScriptItemize", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_usp10_051, "usp10.dll", "ScriptShape", StubReturnKind::Hresult(E_NOTIMPL));

/// resolve_usp10_symbol - Resolver modul builtin `usp10.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_usp10_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("ScriptFreeCache") => (thin5b_usp10_049 as *const ()).addr(),
        SymbolLookup::Name("ScriptItemize") => (thin5b_usp10_050 as *const ()).addr(),
        SymbolLookup::Name("ScriptShape") => (thin5b_usp10_051 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `uxtheme.dll` (5 bernama, 1 ordinal) ---
define_traced_stub!(thin5b_uxtheme_052, "uxtheme.dll", "CloseThemeData", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uxtheme_053, "uxtheme.dll", "DrawThemeBackground", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uxtheme_054, "uxtheme.dll", "GetThemeBackgroundContentRect", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uxtheme_055, "uxtheme.dll", "GetThemePartSize", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(thin5b_uxtheme_056, "uxtheme.dll", "OpenThemeData", StubReturnKind::Zero);
define_traced_stub!(thin5b_uxtheme_ord_47, "uxtheme.dll", "#47", StubReturnKind::Hresult(E_NOTIMPL));

extern "win64" fn uxtheme_ret_zero() -> u32 {
    0
}

extern "win64" fn uxtheme_e_fail() -> u32 {
    0x8000_4005
}

/// resolve_uxtheme_symbol - Resolver modul builtin `uxtheme.dll`.
pub fn resolve_uxtheme_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("CloseThemeData") => (thin5b_uxtheme_052 as *const ()).addr(),
        SymbolLookup::Name("DrawThemeBackground") => (thin5b_uxtheme_053 as *const ()).addr(),
        SymbolLookup::Name("GetThemeBackgroundContentRect") => (thin5b_uxtheme_054 as *const ()).addr(),
        SymbolLookup::Name("GetThemePartSize") => (thin5b_uxtheme_055 as *const ()).addr(),
        SymbolLookup::Name("OpenThemeData") => (thin5b_uxtheme_056 as *const ()).addr(),
        SymbolLookup::Name("DrawThemeEdge")
        | SymbolLookup::Name("DrawThemeParentBackground")
        | SymbolLookup::Name("DrawThemeText")
        | SymbolLookup::Name("DrawThemeTextEx")
        | SymbolLookup::Name("GetCurrentThemeName")
        | SymbolLookup::Name("GetThemeBackgroundExtent")
        | SymbolLookup::Name("GetThemeColor")
        | SymbolLookup::Name("GetThemeFont")
        | SymbolLookup::Name("GetThemeInt")
        | SymbolLookup::Name("GetThemeMargins")
        | SymbolLookup::Name("GetThemeTextExtent") => (uxtheme_e_fail as *const ()).addr(),
        SymbolLookup::Name("EnableThemeDialogTexture")
        | SymbolLookup::Name("GetThemeSysColor")
        | SymbolLookup::Name("GetWindowTheme")
        | SymbolLookup::Name("IsAppThemed")
        | SymbolLookup::Name("IsThemeBackgroundPartiallyTransparent")
        | SymbolLookup::Name("IsThemePartDefined")
        | SymbolLookup::Name("OpenThemeDataForDpi")
        | SymbolLookup::Name("SetWindowTheme") => (uxtheme_ret_zero as *const ()).addr(),
        SymbolLookup::Ordinal(47) => (thin5b_uxtheme_ord_47 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wevtapi.dll` (5 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_wevtapi_057, "wevtapi.dll", "EvtClose", StubReturnKind::Zero);
define_traced_stub!(thin5b_wevtapi_058, "wevtapi.dll", "EvtCreateRenderContext", StubReturnKind::Zero);
define_traced_stub!(thin5b_wevtapi_059, "wevtapi.dll", "EvtNext", StubReturnKind::Zero);
define_traced_stub!(thin5b_wevtapi_060, "wevtapi.dll", "EvtQuery", StubReturnKind::Zero);
define_traced_stub!(thin5b_wevtapi_061, "wevtapi.dll", "EvtRender", StubReturnKind::Zero);

/// resolve_wevtapi_symbol - Resolver modul builtin `wevtapi.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_wevtapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("EvtClose") => (thin5b_wevtapi_057 as *const ()).addr(),
        SymbolLookup::Name("EvtCreateRenderContext") => (thin5b_wevtapi_058 as *const ()).addr(),
        SymbolLookup::Name("EvtNext") => (thin5b_wevtapi_059 as *const ()).addr(),
        SymbolLookup::Name("EvtQuery") => (thin5b_wevtapi_060 as *const ()).addr(),
        SymbolLookup::Name("EvtRender") => (thin5b_wevtapi_061 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `winspool.drv` (7 bernama, 1 ordinal) ---
define_traced_stub!(thin5b_winspool_062, "winspool.drv", "ClosePrinter", StubReturnKind::Zero);
define_traced_stub!(thin5b_winspool_063, "winspool.drv", "DeviceCapabilitiesW", StubReturnKind::Zero);
define_traced_stub!(thin5b_winspool_064, "winspool.drv", "DocumentPropertiesW", StubReturnKind::Zero);
define_traced_stub!(thin5b_winspool_065, "winspool.drv", "EnumPrintersW", StubReturnKind::Zero);
define_traced_stub!(thin5b_winspool_066, "winspool.drv", "GetPrinterDriverW", StubReturnKind::Zero);
define_traced_stub!(thin5b_winspool_067, "winspool.drv", "GetPrinterW", StubReturnKind::Zero);
define_traced_stub!(thin5b_winspool_ord_203, "winspool.drv", "#203", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));

/// resolve_winspool_symbol - Resolver modul builtin `winspool.drv`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_winspool_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("ClosePrinter") => (thin5b_winspool_062 as *const ()).addr(),
        SymbolLookup::Name("DeviceCapabilitiesW") => (thin5b_winspool_063 as *const ()).addr(),
        SymbolLookup::Name("DocumentPropertiesW") => (thin5b_winspool_064 as *const ()).addr(),
        SymbolLookup::Name("EnumPrintersW") => (thin5b_winspool_065 as *const ()).addr(),
        SymbolLookup::Name("GetPrinterDriverW") => (thin5b_winspool_066 as *const ()).addr(),
        SymbolLookup::Name("GetPrinterW") => (thin5b_winspool_067 as *const ()).addr(),
        SymbolLookup::Name("OpenPrinterW") => (winspool_open_printer_w as *const ()).addr(),
        SymbolLookup::Ordinal(203) => (thin5b_winspool_ord_203 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wtsapi32.dll` (4 bernama, 0 ordinal) ---
define_traced_stub!(thin5b_wtsapi32_068, "wtsapi32.dll", "WTSFreeMemory", StubReturnKind::Zero);
define_traced_stub!(thin5b_wtsapi32_069, "wtsapi32.dll", "WTSQuerySessionInformationW", StubReturnKind::Zero);
define_traced_stub!(thin5b_wtsapi32_070, "wtsapi32.dll", "WTSRegisterSessionNotification", StubReturnKind::Zero);
define_traced_stub!(thin5b_wtsapi32_071, "wtsapi32.dll", "WTSUnRegisterSessionNotification", StubReturnKind::Zero);

/// resolve_wtsapi32_symbol - Resolver modul builtin `wtsapi32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_wtsapi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("WTSFreeMemory") => (thin5b_wtsapi32_068 as *const ()).addr(),
        SymbolLookup::Name("WTSQuerySessionInformationW") => (thin5b_wtsapi32_069 as *const ()).addr(),
        SymbolLookup::Name("WTSRegisterSessionNotification") => (thin5b_wtsapi32_070 as *const ()).addr(),
        SymbolLookup::Name("WTSUnRegisterSessionNotification") => (thin5b_wtsapi32_071 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

