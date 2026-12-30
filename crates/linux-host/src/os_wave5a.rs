// Copyright (c) budicuy by dolphin developer 2026
//! 5 modul builtin baru (`dinput8`, `secur32`, `userenv`, `wininet`, `cfgmgr32`) dan perluasan OS Wave 5A.

use core::sync::atomic::{AtomicU32, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::ModuleHandle;

use crate::define_traced_stub;
use crate::runtime::sync_primitives::SrwLockLayout;
use crate::thin_modules_wave4c::ProcessMemoryCountersLayout;
use crate::runtime::traced_stub::StubReturnKind;

/// Handle sintetis modul builtin `dinput8.dll`.
pub const BUILTIN_DINPUT8_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0023);
/// Handle sintetis modul builtin `secur32.dll`.
pub const BUILTIN_SECUR32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0024);
/// Handle sintetis modul builtin `security.dll` (alias forwarder Win32 ke `secur32.dll`).
pub const BUILTIN_SECURITY_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003F);
/// Handle sintetis modul builtin `userenv.dll`.
pub const BUILTIN_USERENV_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0025);
/// Handle sintetis modul builtin `wininet.dll`.
pub const BUILTIN_WININET_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0026);
/// Handle sintetis modul builtin `cfgmgr32.dll`.
pub const BUILTIN_CFGMGR32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002A);

const E_NOINTERFACE: u32 = 0x8000_4002;
const ES_CONTINUOUS: u32 = 0x8000_0000;
const PRODUCT_PROFESSIONAL: u32 = 0x0000_0030;
const CR_NO_SUCH_DEVNODE: u32 = 13;
const SEC_E_UNSUPPORTED_FUNCTION: u32 = 0x8009_0302;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_NO_MORE_ITEMS: u32 = 259;

static THREAD_EXECUTION_STATE: AtomicU32 = AtomicU32::new(ES_CONTINUOUS);

// --- `dinput8.dll` (1 simbol) ---

extern "win64" fn dinput8_direct_input8_create(
    _hinst: u64,
    _dw_version: u32,
    _riidltf: *const u8,
    ppv_out: *mut u64,
    _punk_outer: u64,
) -> u32 {
    if !ppv_out.is_null() {
        // SAFETY: Kontrak `DirectInput8Create` menjamin `ppv_out` writable 8 byte.
        unsafe { ppv_out.write(0) };
    }
    E_NOINTERFACE
}

/// resolve_dinput8_symbol - Resolver modul builtin `dinput8.dll` (1 simbol).
pub fn resolve_dinput8_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("DirectInput8Create") = lookup else {
        return None;
    };
    let addr = (dinput8_direct_input8_create as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `secur32.dll` / `security.dll` (SSPI dispatch table + traced stubs) ---

define_traced_stub!(sec32_acquire_creds, "secur32.dll", "AcquireCredentialsHandleW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_delete_ctx, "secur32.dll", "DeleteSecurityContext", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_free_buf, "secur32.dll", "FreeContextBuffer", StubReturnKind::Zero);
define_traced_stub!(sec32_free_creds, "secur32.dll", "FreeCredentialsHandle", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_init_ctx, "secur32.dll", "InitializeSecurityContextW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_query_attr, "secur32.dll", "QueryContextAttributesW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_query_pkg, "secur32.dll", "QuerySecurityPackageInfoW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_enum_pkgs, "secur32.dll", "EnumerateSecurityPackagesW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_query_cred_attr, "secur32.dll", "QueryCredentialsAttributesW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_accept_ctx, "secur32.dll", "AcceptSecurityContext", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_complete_auth, "secur32.dll", "CompleteAuthToken", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_apply_ctrl, "secur32.dll", "ApplyControlToken", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_impersonate_ctx, "secur32.dll", "ImpersonateSecurityContext", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_revert_ctx, "secur32.dll", "RevertSecurityContext", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_make_sig, "secur32.dll", "MakeSignature", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_verify_sig, "secur32.dll", "VerifySignature", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_export_ctx, "secur32.dll", "ExportSecurityContext", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_import_ctx, "secur32.dll", "ImportSecurityContextW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_add_creds, "secur32.dll", "AddCredentialsW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_query_ctx_tok, "secur32.dll", "QuerySecurityContextToken", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_encrypt_msg, "secur32.dll", "EncryptMessage", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_decrypt_msg, "secur32.dll", "DecryptMessage", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_set_ctx_attr, "secur32.dll", "SetContextAttributesW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_set_cred_attr, "secur32.dll", "SetCredentialsAttributesW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(sec32_change_pwd, "secur32.dll", "ChangeAccountPasswordW", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));

type SspiStubFn = extern "win64" fn() -> u64;

/// SecurityFunctionTableLayout - Layout ABI x64 Win32 `SecurityFunctionTable{A,W}` (264 byte).
#[repr(C)]
pub struct SecurityFunctionTableLayout {
    /// Versi tabel SSPI (`SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION = 1`).
    pub dw_version: u32,
    /// Padding alignment x64.
    pub _pad0: u32,
    /// Slot `+0x08`: `EnumerateSecurityPackages`.
    pub enumerate_security_packages: SspiStubFn,
    /// Slot `+0x10`: `QueryCredentialsAttributes`.
    pub query_credentials_attributes: SspiStubFn,
    /// Slot `+0x18`: `AcquireCredentialsHandle`.
    pub acquire_credentials_handle: SspiStubFn,
    /// Slot `+0x20`: `FreeCredentialsHandle`.
    pub free_credentials_handle: SspiStubFn,
    /// Slot `+0x28`: `Reserved2`.
    pub reserved2: usize,
    /// Slot `+0x30`: `InitializeSecurityContext`.
    pub initialize_security_context: SspiStubFn,
    /// Slot `+0x38`: `AcceptSecurityContext`.
    pub accept_security_context: SspiStubFn,
    /// Slot `+0x40`: `CompleteAuthToken`.
    pub complete_auth_token: SspiStubFn,
    /// Slot `+0x48`: `DeleteSecurityContext`.
    pub delete_security_context: SspiStubFn,
    /// Slot `+0x50`: `ApplyControlToken`.
    pub apply_control_token: SspiStubFn,
    /// Slot `+0x58`: `QueryContextAttributes`.
    pub query_context_attributes: SspiStubFn,
    /// Slot `+0x60`: `ImpersonateSecurityContext`.
    pub impersonate_security_context: SspiStubFn,
    /// Slot `+0x68`: `RevertSecurityContext`.
    pub revert_security_context: SspiStubFn,
    /// Slot `+0x70`: `MakeSignature`.
    pub make_signature: SspiStubFn,
    /// Slot `+0x78`: `VerifySignature`.
    pub verify_signature: SspiStubFn,
    /// Slot `+0x80`: `FreeContextBuffer`.
    pub free_context_buffer: SspiStubFn,
    /// Slot `+0x88`: `QuerySecurityPackageInfo`.
    pub query_security_package_info: SspiStubFn,
    /// Slot `+0x90`: `Reserved3`.
    pub reserved3: usize,
    /// Slot `+0x98`: `Reserved4`.
    pub reserved4: usize,
    /// Slot `+0xA0`: `ExportSecurityContext`.
    pub export_security_context: SspiStubFn,
    /// Slot `+0xA8`: `ImportSecurityContext`.
    pub import_security_context: SspiStubFn,
    /// Slot `+0xB0`: `AddCredentials`.
    pub add_credentials: SspiStubFn,
    /// Slot `+0xB8`: `Reserved8`.
    pub reserved8: usize,
    /// Slot `+0xC0`: `QuerySecurityContextToken`.
    pub query_security_context_token: SspiStubFn,
    /// Slot `+0xC8`: `EncryptMessage`.
    pub encrypt_message: SspiStubFn,
    /// Slot `+0xD0`: `DecryptMessage`.
    pub decrypt_message: SspiStubFn,
    /// Slot `+0xD8`: `SetContextAttributes`.
    pub set_context_attributes: SspiStubFn,
    /// Slot `+0xE0`: `SetCredentialsAttributes`.
    pub set_credentials_attributes: SspiStubFn,
    /// Slot `+0xE8`: `ChangeAccountPassword`.
    pub change_account_password: SspiStubFn,
    /// Slot `+0xF0`: `Reserved9`.
    pub reserved9: usize,
    /// Slot `+0xF8`: `QueryContextAttributesEx`.
    pub query_context_attributes_ex: SspiStubFn,
    /// Slot `+0x100`: `QueryCredentialsAttributesEx`.
    pub query_credentials_attributes_ex: SspiStubFn,
}

const _: () = assert!(core::mem::size_of::<SecurityFunctionTableLayout>() == 0x108);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, acquire_credentials_handle) == 0x18);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, free_credentials_handle) == 0x20);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, initialize_security_context) == 0x30);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, delete_security_context) == 0x48);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, query_context_attributes) == 0x58);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, free_context_buffer) == 0x80);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, query_security_package_info) == 0x88);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, encrypt_message) == 0xC8);
const _: () = assert!(core::mem::offset_of!(SecurityFunctionTableLayout, decrypt_message) == 0xD0);

static SECURITY_FUNCTION_TABLE: SecurityFunctionTableLayout = SecurityFunctionTableLayout {
    dw_version: 1,
    _pad0: 0,
    enumerate_security_packages: sec32_enum_pkgs,
    query_credentials_attributes: sec32_query_cred_attr,
    acquire_credentials_handle: sec32_acquire_creds,
    free_credentials_handle: sec32_free_creds,
    reserved2: 0,
    initialize_security_context: sec32_init_ctx,
    accept_security_context: sec32_accept_ctx,
    complete_auth_token: sec32_complete_auth,
    delete_security_context: sec32_delete_ctx,
    apply_control_token: sec32_apply_ctrl,
    query_context_attributes: sec32_query_attr,
    impersonate_security_context: sec32_impersonate_ctx,
    revert_security_context: sec32_revert_ctx,
    make_signature: sec32_make_sig,
    verify_signature: sec32_verify_sig,
    free_context_buffer: sec32_free_buf,
    query_security_package_info: sec32_query_pkg,
    reserved3: 0,
    reserved4: 0,
    export_security_context: sec32_export_ctx,
    import_security_context: sec32_import_ctx,
    add_credentials: sec32_add_creds,
    reserved8: 0,
    query_security_context_token: sec32_query_ctx_tok,
    encrypt_message: sec32_encrypt_msg,
    decrypt_message: sec32_decrypt_msg,
    set_context_attributes: sec32_set_ctx_attr,
    set_credentials_attributes: sec32_set_cred_attr,
    change_account_password: sec32_change_pwd,
    reserved9: 0,
    query_context_attributes_ex: sec32_query_attr,
    query_credentials_attributes_ex: sec32_query_cred_attr,
};

extern "win64" fn sec32_init_security_interface() -> *const SecurityFunctionTableLayout {
    core::ptr::from_ref(&SECURITY_FUNCTION_TABLE)
}

/// resolve_secur32_symbol - Resolver modul builtin `secur32.dll` dan alias `security.dll`.
pub fn resolve_secur32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "InitSecurityInterfaceA" | "InitSecurityInterfaceW" => {
            (sec32_init_security_interface as *const ()).addr()
        }
        "AcquireCredentialsHandleW" => (sec32_acquire_creds as *const ()).addr(),
        "DeleteSecurityContext" => (sec32_delete_ctx as *const ()).addr(),
        "FreeContextBuffer" => (sec32_free_buf as *const ()).addr(),
        "FreeCredentialsHandle" => (sec32_free_creds as *const ()).addr(),
        "InitializeSecurityContextW" => (sec32_init_ctx as *const ()).addr(),
        "QueryContextAttributesA" | "QueryContextAttributesW" => {
            (sec32_query_attr as *const ()).addr()
        }
        "QuerySecurityPackageInfoA" | "QuerySecurityPackageInfoW" => {
            (sec32_query_pkg as *const ()).addr()
        }
        "EnumerateSecurityPackagesA" | "EnumerateSecurityPackagesW" => {
            (sec32_enum_pkgs as *const ()).addr()
        }
        "QueryCredentialsAttributesA" | "QueryCredentialsAttributesW" => {
            (sec32_query_cred_attr as *const ()).addr()
        }
        "ApplyControlToken" => (sec32_apply_ctrl as *const ()).addr(),
        "EncryptMessage" => (sec32_encrypt_msg as *const ()).addr(),
        "DecryptMessage" => (sec32_decrypt_msg as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_secur32_wave5b_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `userenv.dll` (1 simbol) ---

extern "win64" fn userenv_get_user_profile_directory_w(
    _token: u64,
    out_buf: *mut u16,
    cch_size: *mut u32,
) -> i32 {
    let profile = windows_runtime::core::unicode::utf8_to_utf16le(r"C:\users\player");
    let needed = u32::try_from(profile.len().saturating_add(1)).unwrap_or(0);
    if cch_size.is_null() {
        return 0;
    }
    // SAFETY: `cch_size` non-null dan readable/writable 4 byte.
    let cap = unsafe { cch_size.read() };
    // SAFETY: Menulis ukuran buffer yang dibutuhkan.
    unsafe { cch_size.write(needed) };
    if out_buf.is_null() || cap < needed {
        return 0;
    }
    // SAFETY: `out_buf` writable sepanjang `needed` unit UTF-16LE.
    unsafe {
        core::ptr::copy_nonoverlapping(profile.as_ptr(), out_buf, profile.len());
        out_buf.add(profile.len()).write(0);
    }
    1
}

/// resolve_userenv_symbol - Resolver modul builtin `userenv.dll` (1 simbol).
pub fn resolve_userenv_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "GetUserProfileDirectoryW" {
        let addr = (userenv_get_user_profile_directory_w as *const ()).addr();
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    crate::cef_os_wave5b::resolve_userenv_wave5b_symbol(name)
}

// --- `wininet.dll` (11 traced stubs) ---

define_traced_stub!(inet_add_hdr, "wininet.dll", "HttpAddRequestHeadersA", StubReturnKind::Zero);
define_traced_stub!(inet_end_req, "wininet.dll", "HttpEndRequestA", StubReturnKind::Zero);
define_traced_stub!(inet_open_req, "wininet.dll", "HttpOpenRequestA", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(inet_query_info, "wininet.dll", "HttpQueryInfoA", StubReturnKind::Zero);
define_traced_stub!(inet_send_req_ex, "wininet.dll", "HttpSendRequestExA", StubReturnKind::Zero);
define_traced_stub!(inet_close_h, "wininet.dll", "InternetCloseHandle", StubReturnKind::One);
define_traced_stub!(inet_connect_a, "wininet.dll", "InternetConnectA", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(inet_open_a, "wininet.dll", "InternetOpenA", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(inet_read_file, "wininet.dll", "InternetReadFile", StubReturnKind::Zero);
define_traced_stub!(inet_set_opt, "wininet.dll", "InternetSetOptionA", StubReturnKind::One);
define_traced_stub!(inet_write_file, "wininet.dll", "InternetWriteFile", StubReturnKind::Zero);

/// resolve_wininet_symbol - Resolver modul builtin `wininet.dll` (11 traced stubs).
pub fn resolve_wininet_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "HttpAddRequestHeadersA" => (inet_add_hdr as *const ()).addr(),
        "HttpEndRequestA" => (inet_end_req as *const ()).addr(),
        "HttpOpenRequestA" => (inet_open_req as *const ()).addr(),
        "HttpQueryInfoA" => (inet_query_info as *const ()).addr(),
        "HttpSendRequestExA" => (inet_send_req_ex as *const ()).addr(),
        "InternetCloseHandle" => (inet_close_h as *const ()).addr(),
        "InternetConnectA" => (inet_connect_a as *const ()).addr(),
        "InternetOpenA" => (inet_open_a as *const ()).addr(),
        "InternetReadFile" => (inet_read_file as *const ()).addr(),
        "InternetSetOptionA" => (inet_set_opt as *const ()).addr(),
        "InternetWriteFile" => (inet_write_file as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_wininet_wave5b_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `cfgmgr32.dll` (11 traced stubs) ---

define_traced_stub!(cm_get_child, "cfgmgr32.dll", "CM_Get_Child", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_devnode_property_w, "cfgmgr32.dll", "CM_Get_DevNode_PropertyW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_devnode_prop_w, "cfgmgr32.dll", "CM_Get_DevNode_Registry_PropertyW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_devnode_status, "cfgmgr32.dll", "CM_Get_DevNode_Status", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_device_id_w, "cfgmgr32.dll", "CM_Get_Device_IDW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_device_id_list_w, "cfgmgr32.dll", "CM_Get_Device_ID_ListW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_device_id_list_size_w, "cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_parent, "cfgmgr32.dll", "CM_Get_Parent", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_get_sibling, "cfgmgr32.dll", "CM_Get_Sibling", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_locate_devnode_w, "cfgmgr32.dll", "CM_Locate_DevNodeW", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));
define_traced_stub!(cm_open_devnode_key, "cfgmgr32.dll", "CM_Open_DevNode_Key", StubReturnKind::Hresult(CR_NO_SUCH_DEVNODE));

/// resolve_cfgmgr32_symbol - Resolver modul builtin `cfgmgr32.dll` (11 traced stubs).
pub fn resolve_cfgmgr32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CM_Get_Child" => (cm_get_child as *const ()).addr(),
        "CM_Get_DevNode_PropertyW" => (cm_get_devnode_property_w as *const ()).addr(),
        "CM_Get_DevNode_Registry_PropertyW" => (cm_get_devnode_prop_w as *const ()).addr(),
        "CM_Get_DevNode_Status" => (cm_get_devnode_status as *const ()).addr(),
        "CM_Get_Device_IDW" => (cm_get_device_id_w as *const ()).addr(),
        "CM_Get_Device_ID_ListW" => (cm_get_device_id_list_w as *const ()).addr(),
        "CM_Get_Device_ID_List_SizeW" => (cm_get_device_id_list_size_w as *const ()).addr(),
        "CM_Get_Parent" => (cm_get_parent as *const ()).addr(),
        "CM_Get_Sibling" => (cm_get_sibling as *const ()).addr(),
        "CM_Locate_DevNodeW" => (cm_locate_devnode_w as *const ()).addr(),
        "CM_Open_DevNode_Key" => (cm_open_devnode_key as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- Perluasan `kernel32.dll` (+21 simbol Wave 5A) ---

extern "win64" fn k32_set_thread_execution_state(es_flags: u32) -> u32 {
    if es_flags == 0 {
        return THREAD_EXECUTION_STATE.load(Ordering::Acquire);
    }
    THREAD_EXECUTION_STATE.swap(es_flags, Ordering::AcqRel)
}

extern "win64" fn k32_lstrlen_a(text: *const u8) -> i32 {
    if text.is_null() {
        return 0;
    }
    let mut len = 0usize;
    // SAFETY: String C berakhir null sesuai kontrak `lstrlenA`.
    while unsafe { text.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    i32::try_from(len).unwrap_or(i32::MAX)
}

extern "win64" fn k32_get_product_info(
    _os_major: u32,
    _os_minor: u32,
    _sp_major: u32,
    _sp_minor: u32,
    returned_product_type: *mut u32,
) -> i32 {
    if !returned_product_type.is_null() {
        // SAFETY: `returned_product_type` writable 4 byte.
        unsafe { returned_product_type.write(PRODUCT_PROFESSIONAL) };
    }
    1
}

extern "win64" fn k32_try_acquire_srw_lock_shared(srw: *mut SrwLockLayout) -> u8 {
    // SAFETY: Kontrak Win64 menjamin `srw` null atau menunjuk `SRWLOCK` 8 byte valid.
    u8::from(unsafe { SrwLockLayout::try_acquire_shared(srw) })
}

extern "win64" fn k32_k32_get_process_memory_info(
    process: u64,
    counters: *mut ProcessMemoryCountersLayout,
    cb: u32,
) -> i32 {
    crate::thin_modules_wave4c::psapi_get_process_memory_info(process, counters, cb)
}

extern "win64" fn k32_get_process_times(
    _process: u64,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> i32 {
    for ptr in [creation, exit, kernel, user] {
        if !ptr.is_null() {
            // SAFETY: Setiap pointer `FILETIME` non-null writable 8 byte.
            unsafe { ptr.write(0) };
        }
    }
    1
}

extern "win64" fn k32_query_thread_cycle_time(_thread: u64, cycle_time: *mut u64) -> i32 {
    if cycle_time.is_null() {
        return 0;
    }
    // SAFETY: `cycle_time` non-null writable 8 byte.
    unsafe { cycle_time.write(1) };
    1
}

extern "win64" fn k32_alloc_console() -> i32 {
    1
}
extern "win64" fn k32_callback_may_run_long(_instance: u64) -> i32 {
    0
}
extern "win64" fn k32_set_console_title_a(_title: *const u8) -> i32 {
    1
}
extern "win64" fn k32_wait_for_threadpool_work_callbacks(_wk: u64, _cancel: i32) {}
/// Nilai konstanta Win32 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
pub(crate) const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: u64 = 0x0002_0002;
const PROC_ATTR_MAGIC: u32 = 0x5054_414C;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
use crate::win64_api::set_last_error_code;

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcThreadAttrListHeader {
    magic: u32,
    max_entries: u32,
    handle_list_ptr: u64,
    handle_list_bytes: u64,
}

const _: () = assert!(core::mem::size_of::<ProcThreadAttrListHeader>() == 24);

extern "win64" fn k32_initialize_proc_thread_attribute_list(
    list: *mut u8,
    attr_count: u32,
    flags: u32,
    size_out: *mut u64,
) -> i32 {
    if flags != 0 || size_out.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let required = u64::try_from(core::mem::size_of::<ProcThreadAttrListHeader>()).unwrap_or(24);
    // SAFETY: `size_out` sudah diverifikasi non-null writable 8 byte.
    let provided = unsafe { size_out.read() };
    // SAFETY: Menulis ukuran wajib ke `size_out` sesuai kontrak Win32.
    unsafe { size_out.write(required) };
    if list.is_null() || provided < required {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let header = ProcThreadAttrListHeader {
        magic: PROC_ATTR_MAGIC,
        max_entries: attr_count,
        handle_list_ptr: 0,
        handle_list_bytes: 0,
    };
    // SAFETY: `list` non-null dan memiliki kapasitas minimal `required` (24 byte).
    unsafe { list.cast::<ProcThreadAttrListHeader>().write_unaligned(header) };
    1
}

extern "win64" fn k32_update_proc_thread_attribute(
    list: *mut u8,
    flags: u32,
    attribute: u64,
    value: *const u8,
    size: u64,
    _prev_value: *mut u8,
    _return_size: *mut u64,
) -> i32 {
    if list.is_null() || flags != 0 {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: Pemanggil menyerahkan buffer hasil `InitializeProcThreadAttributeList`.
    let mut header = unsafe { list.cast::<ProcThreadAttrListHeader>().read_unaligned() };
    if header.magic != PROC_ATTR_MAGIC {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if attribute == PROC_THREAD_ATTRIBUTE_HANDLE_LIST {
        if value.is_null() || !size.is_multiple_of(8) {
            set_last_error_code(ERROR_INVALID_PARAMETER);
            return 0;
        }
        header.handle_list_ptr = u64::try_from(value.addr()).unwrap_or(0);
        header.handle_list_bytes = size;
        // SAFETY: `list` writable minimal 24 byte.
        unsafe { list.cast::<ProcThreadAttrListHeader>().write_unaligned(header) };
        return 1;
    }
    1
}

extern "win64" fn k32_delete_proc_thread_attribute_list(list: u64) {
    if list == 0 {
        return;
    }
    let Ok(addr) = usize::try_from(list) else {
        return;
    };
    let ptr = core::ptr::with_exposed_provenance_mut::<ProcThreadAttrListHeader>(addr);
    // SAFETY: `ptr` berasal dari `InitializeProcThreadAttributeList` pemanggil.
    let header = unsafe { ptr.read_unaligned() };
    if header.magic == PROC_ATTR_MAGIC {
        // SAFETY: Menghapus magic dan pointer daftar handle.
        unsafe {
            ptr.write_unaligned(ProcThreadAttrListHeader {
                magic: 0,
                max_entries: 0,
                handle_list_ptr: 0,
                handle_list_bytes: 0,
            });
        }
    }
}

/// read_handle_list_from_attr_list - Membaca daftar handle eksplisit dari `LPPROC_THREAD_ATTRIBUTE_LIST`.
pub(crate) fn read_handle_list_from_attr_list(
    list_addr: u64,
) -> Option<smallvec::SmallVec<[u64; 16]>> {
    if list_addr == 0 {
        return None;
    }
    let addr = usize::try_from(list_addr).ok()?;
    let ptr = core::ptr::with_exposed_provenance::<ProcThreadAttrListHeader>(addr);
    // SAFETY: `ptr` menunjuk buffer hasil `InitializeProcThreadAttributeList` yang masih hidup.
    let header = unsafe { ptr.read_unaligned() };
    if header.magic != PROC_ATTR_MAGIC
        || header.handle_list_ptr == 0
        || header.handle_list_bytes == 0
        || !header.handle_list_bytes.is_multiple_of(8)
    {
        return None;
    }
    let count = usize::try_from(header.handle_list_bytes / 8).ok()?;
    let list_ptr =
        core::ptr::with_exposed_provenance::<u64>(usize::try_from(header.handle_list_ptr).ok()?);
    let mut out = smallvec::SmallVec::new();
    for idx in 0..count {
        // SAFETY: Pemanggil `UpdateProcThreadAttribute` menjamin array valid sepanjang `size` byte.
        out.push(unsafe { list_ptr.add(idx).read_unaligned() });
    }
    Some(out)
}

define_traced_stub!(k32_stub_conv_fiber_ex, "kernel32.dll", "ConvertThreadToFiberEx", StubReturnKind::Zero);
define_traced_stub!(k32_stub_create_fiber_ex, "kernel32.dll", "CreateFiberEx", StubReturnKind::Zero);
define_traced_stub!(k32_stub_create_remote_thread_ex, "kernel32.dll", "CreateRemoteThreadEx", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(k32_stub_get_console_window, "kernel32.dll", "GetConsoleWindow", StubReturnKind::Zero);
define_traced_stub!(k32_stub_get_temp_file_name_a, "kernel32.dll", "GetTempFileNameA", StubReturnKind::Zero);
extern "win64" fn k32_tz_specific_local_time_to_system_time(
    tz_info: *const i32,
    local_time: *const [u16; 8],
    utc_time: *mut [u16; 8],
) -> i32 {
    if local_time.is_null() || utc_time.is_null() {
        return 0;
    }
    // SAFETY: `local_time` menunjuk 16 byte `SYSTEMTIME` valid.
    let st = unsafe { local_time.read_unaligned() };
    let Some(ft_local) = crate::kernel32_wave3a::system_time_fields_to_filetime(st) else {
        return 0;
    };
    let bias_mins: i64 = if tz_info.is_null() {
        0
    } else {
        // SAFETY: Field pertama `TIME_ZONE_INFORMATION` adalah `Bias: LONG (i32)`.
        i64::from(unsafe { tz_info.read_unaligned() })
    };
    let delta_100ns = bias_mins.saturating_mul(600_000_000);
    let ft_utc = if delta_100ns >= 0 {
        ft_local.saturating_add(u64::try_from(delta_100ns).unwrap_or(0))
    } else {
        ft_local.saturating_sub(delta_100ns.unsigned_abs())
    };
    // SAFETY: `utc_time` menunjuk 16 byte `SYSTEMTIME` writable.
    unsafe { utc_time.write_unaligned(crate::kernel32_wave3a::filetime_to_system_time_fields(ft_utc)) };
    1
}

/// resolve_kernel32_wave5a_symbol - Resolver 21 simbol tambahan `kernel32.dll` Wave 5A.
pub fn resolve_kernel32_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AllocConsole" => (k32_alloc_console as *const ()).addr(),
        "CallbackMayRunLong" => (k32_callback_may_run_long as *const ()).addr(),
        "ConvertThreadToFiberEx" => (k32_stub_conv_fiber_ex as *const ()).addr(),
        "CreateFiberEx" => (k32_stub_create_fiber_ex as *const ()).addr(),
        "CreateRemoteThreadEx" => (k32_stub_create_remote_thread_ex as *const ()).addr(),
        "DeleteProcThreadAttributeList" => (k32_delete_proc_thread_attribute_list as *const ()).addr(),
        "GetConsoleWindow" => (k32_stub_get_console_window as *const ()).addr(),
        "GetProcessTimes" => (k32_get_process_times as *const ()).addr(),
        "GetProductInfo" => (k32_get_product_info as *const ()).addr(),
        "GetTempFileNameA" => (k32_stub_get_temp_file_name_a as *const ()).addr(),
        "InitializeProcThreadAttributeList" => (k32_initialize_proc_thread_attribute_list as *const ()).addr(),
        "K32GetProcessMemoryInfo" => (k32_k32_get_process_memory_info as *const ()).addr(),
        "QueryThreadCycleTime" => (k32_query_thread_cycle_time as *const ()).addr(),
        "SetConsoleTitleA" => (k32_set_console_title_a as *const ()).addr(),
        "SetThreadExecutionState" => (k32_set_thread_execution_state as *const ()).addr(),
        "TryAcquireSRWLockShared" => (k32_try_acquire_srw_lock_shared as *const ()).addr(),
        "TzSpecificLocalTimeToSystemTime" => {
            (k32_tz_specific_local_time_to_system_time as *const ()).addr()
        }
        "UpdateProcThreadAttribute" => (k32_update_proc_thread_attribute as *const ()).addr(),
        "WaitForThreadpoolWorkCallbacks" => (k32_wait_for_threadpool_work_callbacks as *const ()).addr(),
        "WaitNamedPipeW" => (crate::ipc::named_pipe::k32_wait_named_pipe_w as *const ()).addr(),
        "lstrlenA" => (k32_lstrlen_a as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- Perluasan `advapi32.dll` (+2), `bcrypt.dll` (+3), `crypt32.dll` (+13), `dbghelp.dll` (+7), `shlwapi.dll` (+2), `ws2_32.dll` (+3) ---

define_traced_stub!(adv_stub_get_sid_sub_count, "advapi32.dll", "GetSidSubAuthorityCount", StubReturnKind::Zero);

extern "win64" fn adv_reg_enum_value_a() -> u32 {
    ERROR_NO_MORE_ITEMS
}

/// resolve_advapi32_wave5a_symbol - Resolver 2 simbol tambahan `advapi32.dll` Wave 5A.
pub fn resolve_advapi32_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetSidSubAuthorityCount" => (adv_stub_get_sid_sub_count as *const ()).addr(),
        "RegEnumValueA" => (adv_reg_enum_value_a as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(bcrypt_stub_decrypt, "bcrypt.dll", "BCryptDecrypt", StubReturnKind::NtStatus(0xC000_0002));
define_traced_stub!(bcrypt_stub_export_key, "bcrypt.dll", "BCryptExportKey", StubReturnKind::NtStatus(0xC000_0002));
define_traced_stub!(bcrypt_stub_import_key, "bcrypt.dll", "BCryptImportKey", StubReturnKind::NtStatus(0xC000_0002));

/// resolve_bcrypt_wave5a_symbol - Resolver 3 simbol tambahan `bcrypt.dll` Wave 5A.
pub fn resolve_bcrypt_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "BCryptDecrypt" => (bcrypt_stub_decrypt as *const ()).addr(),
        "BCryptExportKey" => (bcrypt_stub_export_key as *const ()).addr(),
        "BCryptImportKey" => (bcrypt_stub_import_key as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(c32_cmp_cert_name, "crypt32.dll", "CertCompareCertificateName", StubReturnKind::Zero);
define_traced_stub!(c32_control_store, "crypt32.dll", "CertControlStore", StubReturnKind::One);
define_traced_stub!(c32_create_ctl, "crypt32.dll", "CertCreateCTLContext", StubReturnKind::Zero);
define_traced_stub!(c32_create_chain_eng, "crypt32.dll", "CertCreateCertificateChainEngine", StubReturnKind::Zero);
define_traced_stub!(c32_find_ext, "crypt32.dll", "CertFindExtension", StubReturnKind::Zero);
define_traced_stub!(c32_free_ctl, "crypt32.dll", "CertFreeCTLContext", StubReturnKind::One);
define_traced_stub!(c32_free_chain_eng, "crypt32.dll", "CertFreeCertificateChainEngine", StubReturnKind::Zero);
define_traced_stub!(c32_get_issuer, "crypt32.dll", "CertGetIssuerCertificateFromStore", StubReturnKind::Zero);
define_traced_stub!(c32_set_cert_prop, "crypt32.dll", "CertSetCertificateContextProperty", StubReturnKind::One);
define_traced_stub!(c32_decode_obj_ex, "crypt32.dll", "CryptDecodeObjectEx", StubReturnKind::Zero);
define_traced_stub!(c32_install_oid, "crypt32.dll", "CryptInstallOIDFunctionAddress", StubReturnKind::Zero);
define_traced_stub!(c32_verify_sig_ex, "crypt32.dll", "CryptVerifyCertificateSignatureEx", StubReturnKind::Zero);

/// resolve_crypt32_wave5a_symbol - Resolver 13 simbol tambahan `crypt32.dll` Wave 5A.
pub fn resolve_crypt32_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CertAddStoreToCollection" => (crate::crypto_wintrust_api::crypt32_add_store_to_collection as *const ()).addr(),
        "CertCompareCertificateName" => (c32_cmp_cert_name as *const ()).addr(),
        "CertControlStore" => (c32_control_store as *const ()).addr(),
        "CertCreateCTLContext" => (c32_create_ctl as *const ()).addr(),
        "CertCreateCertificateChainEngine" => (c32_create_chain_eng as *const ()).addr(),
        "CertFindExtension" => (c32_find_ext as *const ()).addr(),
        "CertFreeCTLContext" => (c32_free_ctl as *const ()).addr(),
        "CertFreeCertificateChainEngine" => (c32_free_chain_eng as *const ()).addr(),
        "CertGetIssuerCertificateFromStore" => (c32_get_issuer as *const ()).addr(),
        "CertSetCertificateContextProperty" => (c32_set_cert_prop as *const ()).addr(),
        "CryptDecodeObjectEx" => (c32_decode_obj_ex as *const ()).addr(),
        "CryptInstallOIDFunctionAddress" => (c32_install_oid as *const ()).addr(),
        "CryptVerifyCertificateSignatureEx" => (c32_verify_sig_ex as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(dbg_sym_cleanup, "dbghelp.dll", "SymCleanup", StubReturnKind::One);
define_traced_stub!(dbg_sym_from_addr, "dbghelp.dll", "SymFromAddr", StubReturnKind::Zero);
define_traced_stub!(dbg_sym_line_64, "dbghelp.dll", "SymGetLineFromAddr64", StubReturnKind::Zero);
define_traced_stub!(dbg_sym_get_path_w, "dbghelp.dll", "SymGetSearchPathW", StubReturnKind::Zero);
define_traced_stub!(dbg_sym_init, "dbghelp.dll", "SymInitialize", StubReturnKind::One);
define_traced_stub!(dbg_sym_set_opts, "dbghelp.dll", "SymSetOptions", StubReturnKind::Zero);
define_traced_stub!(dbg_sym_set_path_w, "dbghelp.dll", "SymSetSearchPathW", StubReturnKind::One);

/// resolve_dbghelp_wave5a_symbol - Resolver 7 simbol `Sym*` tambahan `dbghelp.dll` Wave 5A.
pub fn resolve_dbghelp_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "SymCleanup" => (dbg_sym_cleanup as *const ()).addr(),
        "SymFromAddr" => (dbg_sym_from_addr as *const ()).addr(),
        "SymGetLineFromAddr64" => (dbg_sym_line_64 as *const ()).addr(),
        "SymGetSearchPathW" => (dbg_sym_get_path_w as *const ()).addr(),
        "SymInitialize" => (dbg_sym_init as *const ()).addr(),
        "SymSetOptions" => (dbg_sym_set_opts as *const ()).addr(),
        "SymSetSearchPathW" => (dbg_sym_set_path_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

fn read_wide_slice(ptr: *const u16) -> &'static [u16] {
    if ptr.is_null() {
        return &[];
    }
    let mut len = 0usize;
    // SAFETY: Kontrak string UTF-16LE berakhir dengan `0u16`.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Rentang valid dan immutable selama pemanggilan fungsi ini.
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

fn wildcard_match_ci_u16(text: &[u16], pattern: &[u16]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == u16::from(b'*') {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pattern.len()
            && (pattern[pi] == u16::from(b'?')
                || windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(pattern[pi])
                    == windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(text[ti]))
        {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == u16::from(b'*') {
        pi += 1;
    }
    pi == pattern.len()
}

extern "win64" fn shlwapi_str_cmp_w(lhs: *const u16, rhs: *const u16) -> i32 {
    if lhs.is_null() || rhs.is_null() {
        return 0;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE berakhir nol.
        let (a, b) = unsafe { (lhs.add(idx).read(), rhs.add(idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

extern "win64" fn shlwapi_path_match_spec_w(file: *const u16, spec: *const u16) -> i32 {
    if file.is_null() || spec.is_null() {
        return 0;
    }
    let text = read_wide_slice(file);
    let specs = read_wide_slice(spec);
    for pat in specs.split(|&ch| ch == u16::from(b';')) {
        if wildcard_match_ci_u16(text, pat) {
            return 1;
        }
    }
    0
}

/// resolve_shlwapi_wave5a_symbol - Resolver 2 simbol tambahan `shlwapi.dll` Wave 5A.
pub fn resolve_shlwapi_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "PathMatchSpecW" => (shlwapi_path_match_spec_w as *const ()).addr(),
        "StrCmpW" => (shlwapi_str_cmp_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// resolve_ws2_32_wave5a_symbol - Resolver 3 simbol tambahan `ws2_32.dll` Wave 5A.
pub fn resolve_ws2_32_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "WSAGetOverlappedResult" => (crate::ws2_32_api::ws2_get_overlapped_result as *const ()).addr(),
        "WSARecvFrom" => (crate::ws2_32_api::ws2_wsa_recv_from as *const ()).addr(),
        "WSASendTo" => (crate::ws2_32_api::ws2_wsa_send_to as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    #[test]
    fn os_wave5a_dinput8_execution_state_strcmp_w_and_all_79_os_symbols_resolve() {
        let mut out_ptr = 0xDEAD_BEEFu64;
        assert_eq!(
            dinput8_direct_input8_create(0, 0x0800, core::ptr::null(), &mut out_ptr, 0),
            0x8000_4002
        );
        assert_eq!(out_ptr, 0);

        // Reset dan uji SetThreadExecutionState.
        let _ = k32_set_thread_execution_state(0x8000_0000);
        assert_eq!(k32_set_thread_execution_state(0x8000_0003), 0x8000_0000);
        assert_eq!(k32_set_thread_execution_state(0), 0x8000_0003);
        assert_eq!(k32_set_thread_execution_state(0x8000_0000), 0x8000_0003);

        let a: [u16; 4] = [b'A'.into(), b'b'.into(), b'c'.into(), 0];
        let b: [u16; 4] = [b'a'.into(), b'b'.into(), b'c'.into(), 0];
        assert_eq!(shlwapi_str_cmp_w(a.as_ptr(), a.as_ptr()), 0);
        assert!(shlwapi_str_cmp_w(a.as_ptr(), b.as_ptr()) < 0);

        let file: [u16; 8] = [
            b'f'.into(),
            b'o'.into(),
            b'o'.into(),
            b'.'.into(),
            b'd'.into(),
            b'l'.into(),
            b'l'.into(),
            0,
        ];
        let pat: [u16; 6] = [b'*'.into(), b'.'.into(), b'd'.into(), b'l'.into(), b'l'.into(), 0];
        assert_eq!(shlwapi_path_match_spec_w(file.as_ptr(), pat.as_ptr()), 1);

        assert_eq!(k32_lstrlen_a(c"hello".as_ptr().cast::<u8>()), 5);
        let mut prod = 0u32;
        assert_eq!(k32_get_product_info(10, 0, 0, 0, &mut prod), 1);
        assert_eq!(prod, 0x30);

        let mut srw = SrwLockLayout {
            state: core::sync::atomic::AtomicU32::new(0),
            reserved: core::sync::atomic::AtomicU32::new(0),
        };
        assert_eq!(k32_try_acquire_srw_lock_shared(&mut srw), 1);
        // SAFETY: `srw` valid lokal 8 byte.
        unsafe { SrwLockLayout::release_shared(&mut srw) };
        // SAFETY: `srw` valid lokal 8 byte.
        unsafe { SrwLockLayout::acquire_exclusive(&mut srw) };
        assert_eq!(k32_try_acquire_srw_lock_shared(&mut srw), 0);
        // SAFETY: `srw` valid lokal 8 byte.
        unsafe { SrwLockLayout::release_exclusive(&mut srw) };

        let mut buf = [0u16; 64];
        let mut len = 64u32;
        assert_eq!(userenv_get_user_profile_directory_w(0, buf.as_mut_ptr(), &mut len), 1);
        assert!(len > 10);

        let reg = SymbolRegistry::crt_plugins();
        let mut resolved = 0usize;
        for entry in reg.entries() {
            let va = match entry.library {
                "dinput8.dll" => resolve_dinput8_symbol(SymbolLookup::Name(entry.name)),
                "secur32.dll" => resolve_secur32_symbol(SymbolLookup::Name(entry.name)),
                "userenv.dll" => resolve_userenv_symbol(SymbolLookup::Name(entry.name)),
                "wininet.dll" => resolve_wininet_symbol(SymbolLookup::Name(entry.name)),
                "cfgmgr32.dll" => resolve_cfgmgr32_symbol(SymbolLookup::Name(entry.name)),
                "kernel32.dll" => resolve_kernel32_wave5a_symbol(entry.name),
                "advapi32.dll" => resolve_advapi32_wave5a_symbol(entry.name),
                "bcrypt.dll" => resolve_bcrypt_wave5a_symbol(entry.name),
                "crypt32.dll" => resolve_crypt32_wave5a_symbol(entry.name),
                "dbghelp.dll" => resolve_dbghelp_wave5a_symbol(entry.name),
                "shlwapi.dll" => resolve_shlwapi_wave5a_symbol(entry.name),
                "ws2_32.dll" => resolve_ws2_32_wave5a_symbol(entry.name),
                _ => continue,
            };
            if let Some(addr) = va {
                assert_ne!(addr.as_u64(), 0, "null handler for {}!{}", entry.library, entry.name);
                resolved += 1;
            }
        }
        assert_eq!(resolved, 80);
    }

    #[test]
    fn proc_thread_attribute_list_stores_explicit_handle_list() {
        extern crate alloc;
        let mut size = 0u64;
        assert_eq!(
            k32_initialize_proc_thread_attribute_list(core::ptr::null_mut(), 1, 0, &mut size),
            0
        );
        assert!(size > 0);
        let mut buf = alloc::vec![0u8; usize::try_from(size).unwrap_or(0)];
        assert_eq!(
            k32_initialize_proc_thread_attribute_list(buf.as_mut_ptr(), 1, 0, &mut size),
            1
        );
        let handles = [0x4u64, 0x10u64, 0x18u64];
        assert_eq!(
            k32_update_proc_thread_attribute(
                buf.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                u64::try_from(core::mem::size_of_val(&handles)).unwrap_or(0),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            1
        );
        let got = read_handle_list_from_attr_list(buf.as_mut_ptr().addr() as u64);
        assert_eq!(got.as_deref(), Some(handles.as_slice()));
        k32_delete_proc_thread_attribute_list(buf.as_mut_ptr().addr() as u64);
        assert_eq!(read_handle_list_from_attr_list(buf.as_mut_ptr().addr() as u64), None);
    }

    #[test]
    fn secur32_init_security_interface_returns_valid_function_table() {
        let Some(init_a_va) = resolve_secur32_symbol(SymbolLookup::Name("InitSecurityInterfaceA"))
        else {
            panic!("InitSecurityInterfaceA must resolve via secur32.dll");
        };
        let Some(init_w_va) = resolve_secur32_symbol(SymbolLookup::Name("InitSecurityInterfaceW"))
        else {
            panic!("InitSecurityInterfaceW must resolve via secur32.dll");
        };
        // SAFETY: Kedua alamat berasal dari resolver `secur32.dll` ber-ABI `extern "win64"`.
        let (init_a, init_w) = unsafe {
            (
                core::mem::transmute::<*const (), extern "win64" fn() -> *const u64>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(init_a_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> *const u64>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(init_w_va.as_u64()).unwrap_or(0),
                    ),
                ),
            )
        };
        let tbl_a = init_a();
        let tbl_w = init_w();
        assert!(!tbl_a.is_null(), "InitSecurityInterfaceA must return non-null table");
        assert!(!tbl_w.is_null(), "InitSecurityInterfaceW must return non-null table");

        // SAFETY: `tbl_a` adalah tabel statis `SecurityFunctionTableA` yang valid hingga akhir proses.
        unsafe {
            // Offset 0x00: dwVersion = 1 (SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION)
            assert_eq!(tbl_a.cast::<u32>().read(), 1);
            // Offset 0x18 (slot 3): AcquireCredentialsHandleA harus non-null dan mengembalikan SEC_E_UNSUPPORTED_FUNCTION
            let acquire_ptr = tbl_a.add(3).read();
            assert_ne!(acquire_ptr, 0, "AcquireCredentialsHandle slot (+0x18) must be non-null");
            let acquire_fn = core::mem::transmute::<*const (), extern "win64" fn() -> u32>(
                core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(acquire_ptr).unwrap_or(0),
                ),
            );
            assert_eq!(acquire_fn(), SEC_E_UNSUPPORTED_FUNCTION);
            // Offset 0x80 (slot 16): FreeContextBuffer harus mengembalikan SEC_E_OK (0)
            let free_buf_ptr = tbl_a.add(16).read();
            assert_ne!(free_buf_ptr, 0, "FreeContextBuffer slot (+0x80) must be non-null");
            let free_buf_fn = core::mem::transmute::<*const (), extern "win64" fn() -> u32>(
                core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(free_buf_ptr).unwrap_or(0),
                ),
            );
            assert_eq!(free_buf_fn(), 0);
        }
    }

    #[test]
    fn cfgmgr32_delay_load_symbols_resolve_cleanly() {
        for sym in [
            "CM_Get_DevNode_PropertyW",
            "CM_Get_Device_IDW",
            "CM_Get_Parent",
            "CM_Locate_DevNodeW",
        ] {
            assert!(
                resolve_cfgmgr32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing cfgmgr32.dll delay-load export: {sym}"
            );
        }
    }
}
