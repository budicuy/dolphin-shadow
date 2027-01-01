// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `secur32.dll` / `security.dll` (tabel dispatch SSPI dan stub terinstrumentasi).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::runtime::traced_stub::StubReturnKind;

pub use crate::win32::handles::{BUILTIN_SECUR32_HANDLE, BUILTIN_SECURITY_HANDLE};

const SEC_E_UNSUPPORTED_FUNCTION: u32 = 0x8009_0302;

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

extern "win64" fn sec32_lsa_get_logon_session_data(_luid: *const u8, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write_unaligned(core::ptr::null_mut()) };
    }
    0xC000_005F // STATUS_NO_SUCH_LOGON_SESSION
}

/// resolve_secur32_symbol - Resolver modul builtin `secur32.dll` dan alias `security.dll`.
pub fn resolve_secur32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "LsaGetLogonSessionData" => (sec32_lsa_get_logon_session_data as *const ()).addr(),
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
        _ => return resolve_secur32_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}



// --- `secur32.dll` (+8 bernama, +0 ordinal) ---
define_traced_stub!(secur32_ext_096, "secur32.dll", "AcquireCredentialsHandleA", StubReturnKind::Hresult(0x8009_0302u32));
define_traced_stub!(secur32_ext_097, "secur32.dll", "CompleteAuthToken", StubReturnKind::Hresult(0x8009_0302u32));
define_traced_stub!(secur32_ext_098, "secur32.dll", "GetUserNameExW", StubReturnKind::Win32Error(120u32));
define_traced_stub!(secur32_ext_099, "secur32.dll", "InitializeSecurityContextA", StubReturnKind::Hresult(0x8009_0302u32));
define_traced_stub!(secur32_ext_100, "secur32.dll", "LsaConnectUntrusted", StubReturnKind::Hresult(0x8009_0302u32));
define_traced_stub!(secur32_ext_101, "secur32.dll", "LsaDeregisterLogonProcess", StubReturnKind::Hresult(0x8009_0302u32));
define_traced_stub!(secur32_ext_102, "secur32.dll", "LsaFreeReturnBuffer", StubReturnKind::Zero);
define_traced_stub!(secur32_ext_103, "secur32.dll", "LsaLogonUser", StubReturnKind::Hresult(0x8009_0302u32));

/// resolve_secur32_ext_symbol - Resolver perluasan `secur32.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `secur32.dll`.
pub fn resolve_secur32_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AcquireCredentialsHandleA" => (secur32_ext_096 as *const ()).addr(),
        "CompleteAuthToken" => (secur32_ext_097 as *const ()).addr(),
        "GetUserNameExW" => (secur32_ext_098 as *const ()).addr(),
        "InitializeSecurityContextA" => (secur32_ext_099 as *const ()).addr(),
        "LsaConnectUntrusted" => (secur32_ext_100 as *const ()).addr(),
        "LsaDeregisterLogonProcess" => (secur32_ext_101 as *const ()).addr(),
        "LsaFreeReturnBuffer" => (secur32_ext_102 as *const ()).addr(),
        "LsaLogonUser" => (secur32_ext_103 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

