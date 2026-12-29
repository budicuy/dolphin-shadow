// Copyright (c) budicuy by dolphin developer 2026
//! 20 modul builtin tipis baru Wave 5B kelompok Chromium/CEF (`0x2B..0x3E`, 82 bernama + 2 ordinal).

extern crate alloc;

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::nt_types::ModuleHandle;

use crate::define_traced_stub;
use crate::traced_stub::StubReturnKind;

const S_OK: u32 = 0;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const NTE_NOT_SUPPORTED: u32 = 0x8009_0029;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_CANCELLED: u64 = 1223;
const JET_ERR_FEATURE_NOT_AVAILABLE: u64 = u32::from_ne_bytes((-1003i32).to_ne_bytes()) as u64;

/// Handle sintetis modul builtin `comctl32.dll`.
pub const BUILTIN_COMCTL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002B);
/// Handle sintetis modul builtin `comdlg32.dll`.
pub const BUILTIN_COMDLG32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002C);
/// Handle sintetis modul builtin `credui.dll`.
pub const BUILTIN_CREDUI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002D);
/// Handle sintetis modul builtin `cryptui.dll`.
pub const BUILTIN_CRYPTUI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002E);
/// Handle sintetis modul builtin `d3d9.dll`.
pub const BUILTIN_D3D9_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002F);
/// Handle sintetis modul builtin `dhcpcsvc.dll`.
pub const BUILTIN_DHCPCSVC_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0030);
/// Handle sintetis modul builtin `dwmapi.dll`.
pub const BUILTIN_DWMAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0031);
/// Handle sintetis modul builtin `dwrite.dll`.
pub const BUILTIN_DWRITE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0032);

#[repr(C, align(4096))]
struct AlignedPeStub([u8; 4096]);

const fn build_minimal_pe64_stub() -> AlignedPeStub {
    let mut b = [0u8; 4096];
    // DOS header: "MZ" + e_lfanew = 0x40.
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C] = 0x40;
    // PE signature: "PE\0\0".
    b[0x40] = b'P';
    b[0x41] = b'E';
    // IMAGE_FILE_HEADER: AMD64, SizeOfOptionalHeader=0xF0, DLL.
    b[0x44] = 0x64;
    b[0x45] = 0x86;
    b[0x54] = 0xF0;
    b[0x56] = 0x22;
    b[0x57] = 0x20;
    // IMAGE_OPTIONAL_HEADER64: Magic=0x020B, SizeOfImage=0x1000, SizeOfHeaders=0x200, 16 dirs.
    b[0x58] = 0x0B;
    b[0x59] = 0x02;
    b[0x91] = 0x10;
    b[0x95] = 0x02;
    b[0xC4] = 16;
    AlignedPeStub(b)
}

static DWRITE_PE_STUB: AlignedPeStub = build_minimal_pe64_stub();

/// dwrite_module_handle - Mengembalikan `HMODULE` `dwrite.dll` ber-header PE64 minimal valid.
///
/// # Returns
/// `ModuleHandle` yang menunjuk halaman header PE64 statis tanpa tabel impor/ekspor agar
/// inspeksi `PEImage::VerifyMagic` dan `IATPatchFunction` berjalan aman tanpa `SIGSEGV`.
pub fn dwrite_module_handle() -> ModuleHandle {
    let addr = core::ptr::addr_of!(DWRITE_PE_STUB.0).addr();
    ModuleHandle(u64::try_from(addr).unwrap_or(BUILTIN_DWRITE_HANDLE.0))
}
/// Handle sintetis modul builtin `dxva2.dll`.
pub const BUILTIN_DXVA2_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0033);
/// Handle sintetis modul builtin `esent.dll`.
pub const BUILTIN_ESENT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0034);
/// Handle sintetis modul builtin `ncrypt.dll`.
pub const BUILTIN_NCRYPT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0035);
/// Handle sintetis modul builtin `netapi32.dll`.
pub const BUILTIN_NETAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0036);
/// Handle sintetis modul builtin `oleacc.dll`.
pub const BUILTIN_OLEACC_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0037);
/// Handle sintetis modul builtin `uiautomationcore.dll`.
pub const BUILTIN_UIAUTOMATIONCORE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0038);
/// Handle sintetis modul builtin `urlmon.dll`.
pub const BUILTIN_URLMON_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0039);
/// Handle sintetis modul builtin `usp10.dll`.
pub const BUILTIN_USP10_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003A);
/// Handle sintetis modul builtin `uxtheme.dll`.
pub const BUILTIN_UXTHEME_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003B);
/// Handle sintetis modul builtin `wevtapi.dll`.
pub const BUILTIN_WEVTAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003C);
/// Handle sintetis modul builtin `winspool.drv`.
pub const BUILTIN_WINSPOOL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003D);
/// Handle sintetis modul builtin `wtsapi32.dll`.
pub const BUILTIN_WTSAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003E);

extern "win64" fn comctl32_init_common_controls_ex(_icce: *const u8) -> i32 {
    1
}

extern "win64" fn dwm_is_composition_enabled(pf_enabled: *mut i32) -> u32 {
    if pf_enabled.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: Pemanggil `DwmIsCompositionEnabled` menjamin `pf_enabled` writable 4 byte.
    unsafe { pf_enabled.write(0) };
    S_OK
}

extern "win64" fn d3d9_direct3d_create9_ex(_sdk_version: u32, pp_d3d9: *mut u64) -> u32 {
    if !pp_d3d9.is_null() {
        // SAFETY: `pp_d3d9` non-null dan writable 8 byte.
        unsafe { pp_d3d9.write(0) };
    }
    E_NOINTERFACE
}

const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_IDWRITE_FACTORY: [u8; 16] = [
    0x5A, 0xEE, 0x59, 0xB8, 0x38, 0xD8, 0x5B, 0x4B, 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48,
];
const IID_IDWRITE_FONT_COLLECTION: [u8; 16] = [
    0x02, 0xEE, 0x4C, 0xA8, 0xEA, 0x3E, 0xEE, 0x4E, 0xA8, 0x27, 0x87, 0xC1, 0xA0, 0x2A, 0x0F, 0xCC,
];

fn matches_iid(iid_ptr: *const u8, expected: &[u8; 16]) -> bool {
    if iid_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win64 menjamin `iid_ptr` readable 16 byte bila non-null.
    let bytes = unsafe { core::slice::from_raw_parts(iid_ptr, 16) };
    bytes == expected
}

#[repr(C)]
struct ComVtblPtr(*const usize);
// SAFETY: `ComVtblPtr` hanya menunjuk array vtable statis imutabel.
unsafe impl Sync for ComVtblPtr {}

extern "win64" fn dwrite_add_ref(_this: u64) -> u32 {
    1
}

extern "win64" fn dwrite_release(_this: u64) -> u32 {
    1
}

extern "win64" fn dwrite_stub_not_impl() -> u32 {
    E_NOTIMPL
}

extern "win64" fn dwrite_coll_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    if ppv.is_null() {
        return 0x8000_4003;
    }
    // SAFETY: `ppv` non-null dan writable 8 byte.
    unsafe { ppv.write(0) };
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FONT_COLLECTION) {
        // SAFETY: `ppv` non-null dan writable 8 byte.
        unsafe { ppv.write(this) };
        S_OK
    } else {
        E_NOINTERFACE
    }
}

extern "win64" fn dwrite_coll_get_family_count(_this: u64) -> u32 {
    0
}

extern "win64" fn dwrite_coll_get_family(_this: u64, _index: u32, pp_family: *mut u64) -> u32 {
    if !pp_family.is_null() {
        // SAFETY: `pp_family` non-null writable 8 byte.
        unsafe { pp_family.write(0) };
    }
    0x8007_0057
}

extern "win64" fn dwrite_coll_find_family(
    _this: u64,
    _name: *const u16,
    index_out: *mut u32,
    exists_out: *mut i32,
) -> u32 {
    if !index_out.is_null() {
        // SAFETY: `index_out` non-null writable 4 byte.
        unsafe { index_out.write(0) };
    }
    if !exists_out.is_null() {
        // SAFETY: `exists_out` non-null writable 4 byte.
        unsafe { exists_out.write(0) };
    }
    S_OK
}

extern "win64" fn dwrite_coll_get_font_from_face(
    _this: u64,
    _font_face: u64,
    pp_font: *mut u64,
) -> u32 {
    if !pp_font.is_null() {
        // SAFETY: `pp_font` non-null writable 8 byte.
        unsafe { pp_font.write(0) };
    }
    0x8000_4005
}

extern "win64" fn dwrite_factory_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    if ppv.is_null() {
        return 0x8000_4003;
    }
    // SAFETY: `ppv` non-null dan writable 8 byte.
    unsafe { ppv.write(0) };
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FACTORY) {
        // SAFETY: `ppv` non-null dan writable 8 byte.
        unsafe { ppv.write(this) };
        S_OK
    } else {
        E_NOINTERFACE
    }
}

extern "win64" fn dwrite_factory_get_system_font_collection(
    _this: u64,
    pp_collection: *mut u64,
    _check_for_updates: i32,
) -> u32 {
    if pp_collection.is_null() {
        return 0x8000_4003;
    }
    let (_factory_addr, coll_addr) = dwrite_init_static();
    // SAFETY: `pp_collection` non-null writable 8 byte; objek statis hidup permanen.
    unsafe { pp_collection.write(coll_addr) };
    S_OK
}

struct InitDwriteVtbls {
    factory_vtbl: [usize; 24],
    coll_vtbl: [usize; 7],
}

fn dwrite_init_static() -> (u64, u64) {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    static READY: AtomicBool = AtomicBool::new(false);
    static FACTORY_ADDR: AtomicU64 = AtomicU64::new(0);
    static COLL_ADDR: AtomicU64 = AtomicU64::new(0);
    static INIT_LOCK: AtomicBool = AtomicBool::new(false);
    if READY.load(Ordering::Acquire) {
        return (
            FACTORY_ADDR.load(Ordering::Acquire),
            COLL_ADDR.load(Ordering::Acquire),
        );
    }
    while INIT_LOCK
        .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        core::hint::spin_loop();
    }
    if !READY.load(Ordering::Acquire) {
        let stub = (dwrite_stub_not_impl as *const ()).addr();
        let boxed = alloc::boxed::Box::new(InitDwriteVtbls {
            factory_vtbl: [
                (dwrite_factory_qi as *const ()).addr(),
                (dwrite_add_ref as *const ()).addr(),
                (dwrite_release as *const ()).addr(),
                (dwrite_factory_get_system_font_collection as *const ()).addr(),
                stub, stub, stub, stub, stub, stub, stub, stub, stub, stub,
                stub, stub, stub, stub, stub, stub, stub, stub, stub, stub,
            ],
            coll_vtbl: [
                (dwrite_coll_qi as *const ()).addr(),
                (dwrite_add_ref as *const ()).addr(),
                (dwrite_release as *const ()).addr(),
                (dwrite_coll_get_family_count as *const ()).addr(),
                (dwrite_coll_get_family as *const ()).addr(),
                (dwrite_coll_find_family as *const ()).addr(),
                (dwrite_coll_get_font_from_face as *const ()).addr(),
            ],
        });
        let leaked = alloc::boxed::Box::leak(boxed);
        let coll_obj = alloc::boxed::Box::leak(alloc::boxed::Box::new(ComVtblPtr(
            leaked.coll_vtbl.as_ptr(),
        )));
        let factory_obj = alloc::boxed::Box::leak(alloc::boxed::Box::new(ComVtblPtr(
            leaked.factory_vtbl.as_ptr(),
        )));
        COLL_ADDR.store(
            u64::try_from(core::ptr::from_ref(coll_obj).addr()).unwrap_or(0),
            Ordering::Release,
        );
        FACTORY_ADDR.store(
            u64::try_from(core::ptr::from_ref(factory_obj).addr()).unwrap_or(0),
            Ordering::Release,
        );
        READY.store(true, Ordering::Release);
    }
    INIT_LOCK.store(false, Ordering::Release);
    (
        FACTORY_ADDR.load(Ordering::Acquire),
        COLL_ADDR.load(Ordering::Acquire),
    )
}

extern "win64" fn dwrite_create_factory(
    _factory_type: u32,
    iid: *const u8,
    factory_out: *mut u64,
) -> u32 {
    if factory_out.is_null() {
        return 0x8000_4003;
    }
    // SAFETY: `factory_out` non-null dan writable 8 byte.
    unsafe { factory_out.write(0) };
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FACTORY) {
        let (factory_addr, _coll_addr) = dwrite_init_static();
        // SAFETY: `factory_out` non-null dan writable 8 byte.
        unsafe { factory_out.write(factory_addr) };
        S_OK
    } else {
        E_NOTIMPL
    }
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

extern "win64" fn winspool_open_printer_w(
    _name: *const u16,
    printer_out: *mut u64,
    _defaults: *const u8,
) -> i32 {
    if !printer_out.is_null() {
        // SAFETY: `printer_out` non-null dan writable 8 byte.
        unsafe { printer_out.write(0) };
    }
    crate::win64_api::set_last_error_code(ERROR_CALL_NOT_IMPLEMENTED);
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
        SymbolLookup::Name("DwmGetCompositionTimingInfo") => (thin5b_dwmapi_010 as *const ()).addr(),
        SymbolLookup::Name("DwmGetWindowAttribute") => (thin5b_dwmapi_011 as *const ()).addr(),
        SymbolLookup::Name("DwmIsCompositionEnabled") => (dwm_is_composition_enabled as *const ()).addr(),
        SymbolLookup::Name("DwmSetWindowAttribute") => (thin5b_dwmapi_012 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `dwrite.dll` (1 bernama, 0 ordinal) ---

/// resolve_dwrite_symbol - Resolver modul builtin `dwrite.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_dwrite_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DWriteCreateFactory") => (dwrite_create_factory as *const ()).addr(),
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

/// resolve_uxtheme_symbol - Resolver modul builtin `uxtheme.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh modul builtin ini.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_uxtheme_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("CloseThemeData") => (thin5b_uxtheme_052 as *const ()).addr(),
        SymbolLookup::Name("DrawThemeBackground") => (thin5b_uxtheme_053 as *const ()).addr(),
        SymbolLookup::Name("GetThemeBackgroundContentRect") => (thin5b_uxtheme_054 as *const ()).addr(),
        SymbolLookup::Name("GetThemePartSize") => (thin5b_uxtheme_055 as *const ()).addr(),
        SymbolLookup::Name("OpenThemeData") => (thin5b_uxtheme_056 as *const ()).addr(),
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

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;

    use super::*;

    #[test]
    fn cef_thin_modules_wave5b_resolves_all_82_named_and_2_ordinals_with_safe_out_params() {
        let mut enabled = 1i32;
        assert_eq!(dwm_is_composition_enabled(&mut enabled), 0);
        assert_eq!(enabled, 0);
        assert_eq!(dwm_is_composition_enabled(core::ptr::null_mut()), 0x8007_0057);
        assert_eq!(comctl32_init_common_controls_ex(core::ptr::null()), 1);
        let mut d3d9_out = 0xDEAD_BEEFu64;
        assert_eq!(d3d9_direct3d_create9_ex(32, &mut d3d9_out), 0x8000_4002);
        assert_eq!(d3d9_out, 0);
        let mut dw_out = 0xDEAD_BEEFu64;
        assert_eq!(dwrite_create_factory(0, core::ptr::null(), &mut dw_out), 0x8000_4001);
        assert_eq!(dw_out, 0);
        // IID_IDWriteFactory: b859ee5a-d838-4b5b-a2e8-1adc7d93db48
        let iid_dwrite_factory: [u8; 16] = [
            0x5a, 0xee, 0x59, 0xb8, 0x38, 0xd8, 0x5b, 0x4b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93,
            0xdb, 0x48,
        ];
        assert_eq!(
            dwrite_create_factory(0, iid_dwrite_factory.as_ptr(), &mut dw_out),
            0
        );
        assert_ne!(dw_out, 0);
        // Verify QueryInterface(IID_IDWriteFactory) and Release work cleanly.
        let vtbl_ptr = core::ptr::with_exposed_provenance::<*const *const ()>(
            usize::try_from(dw_out).unwrap_or(0),
        );
        // SAFETY: `dw_out` menunjuk objek COM `IDWriteFactory` statis dengan vtable valid.
        unsafe {
            let vtbl = *vtbl_ptr;
            let qi: extern "win64" fn(u64, *const u8, *mut u64) -> u32 =
                core::mem::transmute(*vtbl);
            let rel: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(2));
            let mut qi_out = 0u64;
            assert_eq!(qi(dw_out, iid_dwrite_factory.as_ptr(), &mut qi_out), 0);
            assert_eq!(qi_out, dw_out);
            assert_eq!(rel(qi_out), 1);
            let get_fonts: extern "win64" fn(u64, *mut u64, i32) -> u32 =
                core::mem::transmute(*vtbl.add(3));
            let mut coll = 0u64;
            assert_eq!(get_fonts(dw_out, &mut coll, 0), 0);
            assert_ne!(coll, 0);
            let coll_vtbl = *core::ptr::with_exposed_provenance::<*const *const ()>(
                usize::try_from(coll).unwrap_or(0),
            );
            let get_count: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(*coll_vtbl.add(3));
            assert_eq!(get_count(coll), 0);
        }
        let mut printer_out = 0xDEAD_BEEFu64;
        assert_eq!(winspool_open_printer_w(core::ptr::null(), &mut printer_out, core::ptr::null()), 0);
        assert_eq!(printer_out, 0);

        let reg = SymbolRegistry::wave_five_b();
        let mut named_count = 0usize;
        for entry in reg.entries() {
            let va = match entry.library {
                "comctl32.dll" => resolve_comctl32_symbol(SymbolLookup::Name(entry.name)),
                "comdlg32.dll" => resolve_comdlg32_symbol(SymbolLookup::Name(entry.name)),
                "credui.dll" => resolve_credui_symbol(SymbolLookup::Name(entry.name)),
                "cryptui.dll" => resolve_cryptui_symbol(SymbolLookup::Name(entry.name)),
                "d3d9.dll" => resolve_d3d9_symbol(SymbolLookup::Name(entry.name)),
                "dhcpcsvc.dll" => resolve_dhcpcsvc_symbol(SymbolLookup::Name(entry.name)),
                "dwmapi.dll" => resolve_dwmapi_symbol(SymbolLookup::Name(entry.name)),
                "dwrite.dll" => resolve_dwrite_symbol(SymbolLookup::Name(entry.name)),
                "dxva2.dll" => resolve_dxva2_symbol(SymbolLookup::Name(entry.name)),
                "esent.dll" => resolve_esent_symbol(SymbolLookup::Name(entry.name)),
                "ncrypt.dll" => resolve_ncrypt_symbol(SymbolLookup::Name(entry.name)),
                "netapi32.dll" => resolve_netapi32_symbol(SymbolLookup::Name(entry.name)),
                "oleacc.dll" => resolve_oleacc_symbol(SymbolLookup::Name(entry.name)),
                "uiautomationcore.dll" => resolve_uiautomationcore_symbol(SymbolLookup::Name(entry.name)),
                "urlmon.dll" => resolve_urlmon_symbol(SymbolLookup::Name(entry.name)),
                "usp10.dll" => resolve_usp10_symbol(SymbolLookup::Name(entry.name)),
                "uxtheme.dll" => resolve_uxtheme_symbol(SymbolLookup::Name(entry.name)),
                "wevtapi.dll" => resolve_wevtapi_symbol(SymbolLookup::Name(entry.name)),
                "winspool.drv" => resolve_winspool_symbol(SymbolLookup::Name(entry.name)),
                "wtsapi32.dll" => resolve_wtsapi32_symbol(SymbolLookup::Name(entry.name)),
                _ => continue,
            };
            let Some(addr) = va else {
                panic!("missing thin module symbol {}!{}", entry.library, entry.name);
            };
            assert_ne!(addr.as_u64(), 0);
            named_count += 1;
        }
        assert_eq!(named_count, 82);
        assert!(resolve_uxtheme_symbol(SymbolLookup::Ordinal(47)).is_some());
        assert!(resolve_winspool_symbol(SymbolLookup::Ordinal(203)).is_some());

        // Critical #2, #3 & Important #4: esent negative JET_ERR, winspool!#203 FALSE, PrintDlgExW/uxtheme E_NOTIMPL, credui ERROR_CANCELLED.
        let jet_rc = i32::from_ne_bytes(u32::try_from(thin5b_esent_018() & 0xFFFF_FFFF).unwrap_or(0).to_ne_bytes());
        assert!(jet_rc < 0, "JetInit must return negative JET_ERR, got {jet_rc}");
        assert_eq!(thin5b_winspool_ord_203(), 0);
        assert_eq!(thin5b_comdlg32_002(), u64::from(E_NOTIMPL));
        assert_eq!(thin5b_credui_003(), 1223);
        assert_eq!(thin5b_uxtheme_052(), u64::from(E_NOTIMPL));
    }

    #[test]
    fn dwrite_module_handle_points_to_valid_minimal_pe64_header() {
        let h = dwrite_module_handle();
        let base = h.0 as *const u8;
        assert!(!base.is_null());
        // SAFETY: `dwrite_module_handle()` harus mengarah ke halaman header PE64 statis 4 KiB terbaca.
        let hdr = unsafe { core::slice::from_raw_parts(base, 0x150) };
        assert_eq!(&hdr[0..2], b"MZ");
        let e_lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
        assert_eq!(e_lfanew, 0x40);
        assert_eq!(&hdr[e_lfanew..e_lfanew + 4], b"PE\0\0");
        assert_eq!(u16::from_le_bytes([hdr[e_lfanew + 0x14], hdr[e_lfanew + 0x15]]), 0xF0);
        assert_eq!(u16::from_le_bytes([hdr[e_lfanew + 0x18], hdr[e_lfanew + 0x19]]), 0x020B);
        // Import directory (RVA + Size) wajib 0 agar IATPatchFunction keluar bersih.
        assert_eq!(&hdr[e_lfanew + 0x90..e_lfanew + 0x98], &[0u8; 8]);
    }
}
