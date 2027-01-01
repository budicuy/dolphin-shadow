// Copyright (c) budicuy by dolphin developer 2026
//! 5 modul builtin baru (`dinput8`, `secur32`, `userenv`, `wininet`, `cfgmgr32`) dan perluasan OS Wave 5A.

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use portable_executable::VirtualAddress;

use crate::define_traced_stub;
use crate::runtime::sync_primitives::SrwLockLayout;
use crate::win32::misc::ProcessMemoryCountersLayout;
use crate::runtime::traced_stub::StubReturnKind;

/// Handle sintetis modul builtin `dinput8.dll`..`cfgmgr32.dll` (diekspor ulang dari `win32::misc`).
pub use crate::win32::misc::{
    BUILTIN_CFGMGR32_HANDLE, BUILTIN_DINPUT8_HANDLE, BUILTIN_SECUR32_HANDLE,
    BUILTIN_SECURITY_HANDLE, BUILTIN_USERENV_HANDLE, BUILTIN_WININET_HANDLE,
    resolve_cfgmgr32_symbol, resolve_dinput8_symbol, resolve_secur32_symbol,
    resolve_userenv_symbol, resolve_wininet_symbol,
};

pub(super) const ES_CONTINUOUS: u32 = 0x8000_0000;
pub(super) const PRODUCT_PROFESSIONAL: u32 = 0x0000_0030;

pub(super) static THREAD_EXECUTION_STATE: AtomicU32 = AtomicU32::new(ES_CONTINUOUS);

// --- Perluasan `kernel32.dll` (+21 simbol Wave 5A) ---

pub(super) extern "win64" fn k32_set_thread_execution_state(es_flags: u32) -> u32 {
    if es_flags == 0 {
        return THREAD_EXECUTION_STATE.load(Ordering::Acquire);
    }
    THREAD_EXECUTION_STATE.swap(es_flags, Ordering::AcqRel)
}

pub(super) extern "win64" fn k32_lstrlen_a(text: *const u8) -> i32 {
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

pub(super) extern "win64" fn k32_get_product_info(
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

pub(super) extern "win64" fn k32_try_acquire_srw_lock_shared(srw: *mut SrwLockLayout) -> u8 {
    // SAFETY: Kontrak Win64 menjamin `srw` null atau menunjuk `SRWLOCK` 8 byte valid.
    u8::from(unsafe { SrwLockLayout::try_acquire_shared(srw) })
}

pub(super) extern "win64" fn k32_k32_get_process_memory_info(
    process: u64,
    counters: *mut ProcessMemoryCountersLayout,
    cb: u32,
) -> i32 {
    crate::win32::misc::psapi_get_process_memory_info(process, counters, cb)
}

pub(super) extern "win64" fn k32_get_process_times(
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

pub(super) extern "win64" fn k32_query_thread_cycle_time(_thread: u64, cycle_time: *mut u64) -> i32 {
    if cycle_time.is_null() {
        return 0;
    }
    // SAFETY: `cycle_time` non-null writable 8 byte.
    unsafe { cycle_time.write(1) };
    1
}

pub(super) extern "win64" fn k32_alloc_console() -> i32 {
    1
}
pub(super) extern "win64" fn k32_callback_may_run_long(_instance: u64) -> i32 {
    0
}
pub(super) extern "win64" fn k32_set_console_title_a(_title: *const u8) -> i32 {
    1
}
pub(super) extern "win64" fn k32_wait_for_threadpool_work_callbacks(_wk: u64, _cancel: i32) {}
/// Nilai konstanta Win32 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
pub(crate) const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: u64 = 0x0002_0002;
pub(super) const PROC_ATTR_MAGIC: u32 = 0x5054_414C;
use crate::win32::kernel32::set_last_error_code;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ProcThreadAttrListHeader {
    pub(super) magic: u32,
    pub(super) max_entries: u32,
    pub(super) handle_list_ptr: u64,
    pub(super) handle_list_bytes: u64,
}

const _: () = assert!(core::mem::size_of::<ProcThreadAttrListHeader>() == 24);

pub(super) extern "win64" fn k32_initialize_proc_thread_attribute_list(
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

pub(super) extern "win64" fn k32_update_proc_thread_attribute(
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

pub(super) extern "win64" fn k32_delete_proc_thread_attribute_list(list: u64) {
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
pub(super) extern "win64" fn k32_tz_specific_local_time_to_system_time(
    tz_info: *const i32,
    local_time: *const [u16; 8],
    utc_time: *mut [u16; 8],
) -> i32 {
    if local_time.is_null() || utc_time.is_null() {
        return 0;
    }
    // SAFETY: `local_time` menunjuk 16 byte `SYSTEMTIME` valid.
    let st = unsafe { local_time.read_unaligned() };
    let Some(ft_local) = crate::win32::kernel32::system_time_fields_to_filetime(st) else {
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
    unsafe { utc_time.write_unaligned(crate::win32::kernel32::filetime_to_system_time_fields(ft_utc)) };
    1
}

/// resolve_kernel32_ext_a_symbol - Resolver 21 simbol tambahan `kernel32.dll` Wave 5A.
pub fn resolve_kernel32_ext_a_symbol(name: &str) -> Option<VirtualAddress> {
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

pub(super) extern "win64" fn adv_reg_enum_value_a() -> u32 {
    ERROR_NO_MORE_ITEMS
}

/// resolve_advapi32_compat_symbol - Resolver 2 simbol tambahan `advapi32.dll` Wave 5A.
pub fn resolve_advapi32_compat_symbol(name: &str) -> Option<VirtualAddress> {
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

/// resolve_bcrypt_compat_symbol - Resolver 3 simbol tambahan `bcrypt.dll` Wave 5A.
pub fn resolve_bcrypt_compat_symbol(name: &str) -> Option<VirtualAddress> {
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

/// resolve_crypt32_compat_symbol - Resolver 13 simbol tambahan `crypt32.dll` Wave 5A.
pub fn resolve_crypt32_compat_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CertAddStoreToCollection" => (crate::win32::crypt32::crypt32_add_store_to_collection as *const ()).addr(),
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

/// resolve_dbghelp_compat_symbol - Resolver 7 simbol `Sym*` tambahan `dbghelp.dll` Wave 5A.
pub fn resolve_dbghelp_compat_symbol(name: &str) -> Option<VirtualAddress> {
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

pub(super) fn read_wide_slice(ptr: *const u16) -> &'static [u16] {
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

pub(super) fn wildcard_match_ci_u16(text: &[u16], pattern: &[u16]) -> bool {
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

pub(crate) extern "win64" fn shlwapi_str_cmp_w(lhs: *const u16, rhs: *const u16) -> i32 {
    if lhs.is_null() || rhs.is_null() {
        return 0;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE berakhir nol.
        let (a, b) = unsafe { (lhs.add(idx).read_unaligned(), rhs.add(idx).read_unaligned()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

pub(crate) extern "win64" fn shlwapi_str_cmp_iw(lhs: *const u16, rhs: *const u16) -> i32 {
    if lhs.is_null() || rhs.is_null() {
        return 0;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE berakhir nol.
        let (ra, rb) = unsafe { (lhs.add(idx).read_unaligned(), rhs.add(idx).read_unaligned()) };
        let a = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(ra);
        let b = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(rb);
        if a != b || ra == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

pub(crate) extern "win64" fn shlwapi_str_cmp_nw(
    lhs: *const u16,
    rhs: *const u16,
    max_chars: i32,
) -> i32 {
    if lhs.is_null() || rhs.is_null() || max_chars <= 0 {
        return 0;
    }
    let limit = usize::try_from(max_chars).unwrap_or(0);
    for idx in 0..limit {
        // SAFETY: Pemanggil menjamin `lhs`/`rhs` readable hingga `max_chars` atau NUL.
        let (a, b) = unsafe { (lhs.add(idx).read_unaligned(), rhs.add(idx).read_unaligned()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
    }
    0
}

pub(crate) extern "win64" fn shlwapi_str_cmp_niw(
    lhs: *const u16,
    rhs: *const u16,
    max_chars: i32,
) -> i32 {
    if lhs.is_null() || rhs.is_null() || max_chars <= 0 {
        return 0;
    }
    let limit = usize::try_from(max_chars).unwrap_or(0);
    for idx in 0..limit {
        // SAFETY: Pemanggil menjamin `lhs`/`rhs` readable hingga `max_chars` atau NUL.
        let (ra, rb) = unsafe { (lhs.add(idx).read_unaligned(), rhs.add(idx).read_unaligned()) };
        let a = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(ra);
        let b = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(rb);
        if a != b || ra == 0 {
            return i32::from(a) - i32::from(b);
        }
    }
    0
}

pub(super) extern "win64" fn shlwapi_path_match_spec_w(file: *const u16, spec: *const u16) -> i32 {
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

/// resolve_shlwapi_compat_symbol - Resolver simbol tambahan `shlwapi.dll`.
pub fn resolve_shlwapi_compat_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "PathMatchSpecW" => (shlwapi_path_match_spec_w as *const ()).addr(),
        "StrCmpW" => (shlwapi_str_cmp_w as *const ()).addr(),
        "StrCmpIW" => (shlwapi_str_cmp_iw as *const ()).addr(),
        "StrCmpNW" => (shlwapi_str_cmp_nw as *const ()).addr(),
        "StrCmpNIW" => (shlwapi_str_cmp_niw as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// resolve_ws2_32_compat_symbol - Resolver 3 simbol tambahan `ws2_32.dll` Wave 5A.
pub fn resolve_ws2_32_compat_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "WSAGetOverlappedResult" => (crate::win32::ws2_32::ws2_get_overlapped_result as *const ()).addr(),
        "WSARecvFrom" => (crate::win32::ws2_32::ws2_wsa_recv_from as *const ()).addr(),
        "WSASendTo" => (crate::win32::ws2_32::ws2_wsa_send_to as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use windows_runtime::symbols::SymbolRegistry;

    use portable_executable::SymbolLookup;
    use super::*;

    #[test]
    fn os_ext_a_dinput8_execution_state_strcmp_w_and_all_79_os_symbols_resolve() {
        let mut out_ptr = 0xDEAD_BEEFu64;
        let di_va = resolve_dinput8_symbol(SymbolLookup::Name("DirectInput8Create"))
            .unwrap_or_else(|| panic!("missing DirectInput8Create"));
        // SAFETY: Alamat berasal dari resolver `dinput8.dll` ber-ABI `extern "win64"`.
        let di_create: extern "win64" fn(u64, u32, *const u8, *mut u64, u64) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(di_va.as_u64()).unwrap_or(0),
            ))
        };
        assert_eq!(di_create(0, 0x0800, core::ptr::null(), &mut out_ptr, 0), 0x8000_4002);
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
        let ue_va = resolve_userenv_symbol(SymbolLookup::Name("GetUserProfileDirectoryW"))
            .unwrap_or_else(|| panic!("missing GetUserProfileDirectoryW"));
        // SAFETY: Alamat berasal dari resolver `userenv.dll` ber-ABI `extern "win64"`.
        let ue_get: extern "win64" fn(u64, *mut u16, *mut u32) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ue_va.as_u64()).unwrap_or(0),
            ))
        };
        assert_eq!(ue_get(0, buf.as_mut_ptr(), &mut len), 1);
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
                "kernel32.dll" => resolve_kernel32_ext_a_symbol(entry.name),
                "advapi32.dll" => resolve_advapi32_compat_symbol(entry.name),
                "bcrypt.dll" => resolve_bcrypt_compat_symbol(entry.name),
                "crypt32.dll" => resolve_crypt32_compat_symbol(entry.name),
                "dbghelp.dll" => resolve_dbghelp_compat_symbol(entry.name),
                "shlwapi.dll" => resolve_shlwapi_compat_symbol(entry.name),
                "ws2_32.dll" => resolve_ws2_32_compat_symbol(entry.name),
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
            assert_eq!(acquire_fn(), 0x8009_0302);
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
