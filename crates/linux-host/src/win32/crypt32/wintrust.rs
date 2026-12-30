// Copyright (c) budicuy by dolphin developer 2026
//! Verifikasi katalog `CryptCATAdmin*`, `WinVerifyTrust[Ex]`, dan `WTHelper*` untuk `wintrust.dll`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};
use windows_runtime::net_crypto::digest::compute_pe_authenticode_digest;

use super::authenticode::{
    TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE, WT_ERROR_SUCCESS, WinTrustCatalogInfoLayout,
    WinTrustDataLayout, WinTrustFileInfoLayout, close_wvt_state, lookup_wvt_cert,
    lookup_wvt_prov_data, lookup_wvt_signer, store_wvt_state, verify_pe_authenticode_bytes,
};
use super::cert_store::*;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_DIRECTORY, O_RDONLY, sys_close, sys_fstat_size,
    sys_getdents64, sys_mkdirat, sys_openat, sys_pread64,
};
use crate::runtime::sync_primitives::FutexLock;
use crate::win32::kernel32::{set_last_error_code_inner, with_active_runtime};
use crate::win32::ws2_32::is_system32_process;

const CATROOT_SUBDIR_DOS: &str =
    r"C:\windows\system32\catroot\{127d0a1d-4ef2-11d1-8608-00c04fc295ee}";
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NOT_FOUND: u32 = 1168;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_CHOICE_CATALOG: u32 = 2;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const MAX_READ_PE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
struct CatAdminEntry {
    handle: u64,
    sha256: bool,
}

static NEXT_CAT_ADMIN: AtomicU64 = AtomicU64::new(0xC000_0001);
static CAT_ADMINS: FutexLock<Vec<CatAdminEntry>> = FutexLock::new(Vec::new());

fn stub_wintrust_applies() -> bool {
    STUB_WINTRUST_ENABLED.load(Ordering::Acquire) && !is_system32_process()
}

fn ensure_dir_recursive(host_path_nul: &[u8]) {
    let bytes = host_path_nul
        .strip_suffix(&[0])
        .unwrap_or(host_path_nul);
    if bytes.is_empty() {
        return;
    }
    let mut cur = SmallVec::<[u8; 512]>::new();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'/' && idx > 0 {
            cur.push(0);
            let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &cur, 0o755);
            cur.pop();
        }
        cur.push(b);
    }
    cur.push(0);
    let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &cur, 0o755);
}

fn ensure_catroot_dir() -> Option<SmallVec<[u8; 256]>> {
    let path = with_active_runtime(|st| {
        let fs = st.module_loader.filesystem();
        if let Ok(resolved) = fs.resolve_path_for_create(CATROOT_SUBDIR_DOS) {
            return Some(resolved);
        }
        let c_root = fs
            .drive_map()
            .find_drive(windows_runtime::core::path::DriveLetter::C)?
            .host_root();
        let mut p = SmallVec::<[u8; 256]>::new();
        p.extend_from_slice(c_root);
        if p.last() != Some(&b'/') {
            p.push(b'/');
        }
        p.extend_from_slice(b"windows/system32/catroot/{127d0a1d-4ef2-11d1-8608-00c04fc295ee}\0");
        Some(p)
    })
    .flatten()?;
    ensure_dir_recursive(&path);
    Some(path)
}

fn catroot_has_any_cat_file() -> bool {
    let Some(catroot_nul) = with_active_runtime(|st| {
        st.module_loader
            .filesystem()
            .resolve_existing_path(CATROOT_SUBDIR_DOS)
            .ok()
    })
    .flatten() else {
        return false;
    };
    let Ok(dir_fd) = sys_openat(FileDescriptor::AT_FDCWD, &catroot_nul, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) else {
        return false;
    };
    let mut buf = [0u8; 4096];
    let mut found = false;
    loop {
        match sys_getdents64(dir_fd, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut pos = 0usize;
                while pos + 19 <= n {
                    let reclen = usize::from(u16::from_le_bytes([buf[pos + 16], buf[pos + 17]]));
                    if reclen == 0 || pos + reclen > n {
                        break;
                    }
                    let name_start = pos + 19;
                    let name_slice = &buf[name_start..pos + reclen];
                    let end = name_slice.iter().position(|&b| b == 0).unwrap_or(name_slice.len());
                    let name = &name_slice[..end];
                    if name.len() >= 4
                        && name[name.len() - 4..].eq_ignore_ascii_case(b".cat")
                    {
                        found = true;
                        break;
                    }
                    pos += reclen;
                }
                if found {
                    break;
                }
            }
        }
    }
    let _ = sys_close(dir_fd);
    found
}

fn read_all_bytes_from_fd(fd: FileDescriptor) -> Option<Vec<u8>> {
    let size_u64 = sys_fstat_size(fd).ok()?;
    let size = usize::try_from(size_u64).ok()?;
    if size > MAX_READ_PE_BYTES {
        return None;
    }
    let mut buf = vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        let rem = size - off;
        let chunk_end = off + rem.min(1024 * 1024);
        let Ok(off_i64) = i64::try_from(off) else {
            return None;
        };
        let got = sys_pread64(fd, &mut buf[off..chunk_end], off_i64).ok()?;
        if got == 0 {
            buf.truncate(off);
            break;
        }
        off += got;
    }
    Some(buf)
}

fn read_all_bytes_from_win_handle(h_file: u64) -> Option<Vec<u8>> {
    let raw_fd = with_active_runtime(|st| match st.handles.get(Handle(h_file)) {
        Some(HandleEntry::File(fd)) => Some(fd.0),
        _ => None,
    })
    .flatten()?;
    read_all_bytes_from_fd(FileDescriptor::from_raw(raw_fd))
}

fn read_all_bytes_from_wide_path(path_ptr: u64) -> Option<Vec<u8>> {
    if path_ptr == 0 {
        return None;
    }
    let ptr = core::ptr::with_exposed_provenance::<u16>(usize::try_from(path_ptr).ok()?);
    let mut units = SmallVec::<[u16; 256]>::new();
    for idx in 0..512usize {
        // SAFETY: `ptr` berasal dari `WINTRUST_FILE_INFO`/`WINTRUST_CATALOG_INFO` UTF-16LE null-terminated.
        let ch = unsafe { ptr.add(idx).read_unaligned() };
        if ch == 0 {
            break;
        }
        units.push(ch);
    }
    let utf8_bytes = utf16le_to_utf8(&units);
    let dos_path = core::str::from_utf8(&utf8_bytes).ok()?;
    let host_nul = with_active_runtime(|st| {
        st.module_loader
            .filesystem()
            .resolve_existing_path(dos_path)
            .ok()
    })
    .flatten()?;
    let fd = sys_openat(FileDescriptor::AT_FDCWD, &host_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let data = read_all_bytes_from_fd(fd);
    let _ = sys_close(fd);
    data
}

fn read_wide_is_sha256(alg_ptr: u64) -> bool {
    if alg_ptr == 0 {
        return false;
    }
    let Ok(addr) = usize::try_from(alg_ptr) else {
        return false;
    };
    let ptr = core::ptr::with_exposed_provenance::<u16>(addr);
    let mut units = SmallVec::<[u16; 16]>::new();
    for idx in 0..16usize {
        // SAFETY: `pwszHashAlgorithm` adalah string UTF-16LE null-terminated opsional.
        let ch = unsafe { ptr.add(idx).read_unaligned() };
        if ch == 0 {
            break;
        }
        units.push(ch);
    }
    let bytes = utf16le_to_utf8(&units);
    core::str::from_utf8(&bytes).is_ok_and(|s| s.eq_ignore_ascii_case("SHA256"))
}

pub(super) extern "win64" fn wintrust_enum_catalog_from_hash(
    _admin: u64,
    _hash: *const u8,
    _hash_len: u32,
    _flags: u32,
    _prev: *mut u64,
) -> u64 {
    if stub_wintrust_applies() {
        return 1; // (HCATINFO)1
    }
    if !catroot_has_any_cat_file() {
        set_last_error_code_inner(ERROR_NOT_FOUND);
        return 0;
    }
    set_last_error_code_inner(ERROR_NOT_FOUND);
    0
}

pub(super) extern "win64" fn wintrust_release_catalog_context(
    _admin: u64,
    cat_info: u64,
    _flags: u32,
) -> i32 {
    if cat_info == 0 {
        return 0;
    }
    i32::from(stub_wintrust_applies())
}

pub(super) extern "win64" fn wintrust_catalog_info_from_context(
    _cat_info: u64,
    info_out: *mut CatalogInfoLayout,
    _flags: u32,
) -> i32 {
    if !stub_wintrust_applies() {
        return 0;
    }
    if !info_out.is_null() {
        let mut info = CatalogInfoLayout::default();
        let wide = utf8_to_utf16le(r"C:\windows\system32\catroot\stub.cat");
        let n = wide.len().min(259);
        info.wsz_catalog_file[..n].copy_from_slice(&wide[..n]);
        // SAFETY: `info_out` non-null writable 524 byte.
        unsafe { info_out.write(info) };
    }
    1
}

pub(super) extern "win64" fn wintrust_acquire_context(
    admin_out: *mut u64,
    _subsys: u64,
    _flags: u32,
) -> i32 {
    if admin_out.is_null() {
        return 0;
    }
    let _ = ensure_catroot_dir();
    let handle = NEXT_CAT_ADMIN.fetch_add(1, Ordering::Relaxed);
    CAT_ADMINS.lock().push(CatAdminEntry { handle, sha256: false });
    // SAFETY: `admin_out` sudah diverifikasi non-null writable 8 byte.
    unsafe { admin_out.write(handle) };
    1
}

pub(super) extern "win64" fn wintrust_acquire_context2(
    admin_out: *mut u64,
    _subsys: u64,
    hash_alg_w: u64,
    _strong_policy: u64,
    _flags: u32,
) -> i32 {
    if admin_out.is_null() {
        return 0;
    }
    let _ = ensure_catroot_dir();
    let sha256 = read_wide_is_sha256(hash_alg_w);
    let handle = NEXT_CAT_ADMIN.fetch_add(1, Ordering::Relaxed);
    CAT_ADMINS.lock().push(CatAdminEntry { handle, sha256 });
    // SAFETY: `admin_out` sudah diverifikasi non-null writable 8 byte.
    unsafe { admin_out.write(handle) };
    1
}

pub(super) extern "win64" fn wintrust_release_context(admin: u64, _flags: u32) -> i32 {
    let mut guard = CAT_ADMINS.lock();
    let before = guard.len();
    guard.retain(|e| e.handle != admin);
    i32::from(guard.len() != before)
}

fn calc_hash_impl(file: u64, hash_len: *mut u32, hash_out: *mut u8, sha256: bool) -> i32 {
    if hash_len.is_null() {
        return 0;
    }
    let needed = if sha256 { 32u32 } else { 20u32 };
    // SAFETY: `hash_len` sudah dicek non-null dan valid dibaca/ditulis 4 byte.
    let cap = unsafe { hash_len.read() };
    // SAFETY: `hash_len` sudah dicek non-null writable 4 byte.
    unsafe { hash_len.write(needed) };
    if hash_out.is_null() {
        return 1;
    }
    if cap < needed {
        set_last_error_code_inner(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if let Some(bytes) = read_all_bytes_from_win_handle(file) {
        let dig = compute_pe_authenticode_digest(&bytes, sha256);
        let d_bytes = dig.as_bytes();
        // SAFETY: `cap >= needed == d_bytes.len()` dan `hash_out` non-null.
        unsafe { core::ptr::copy_nonoverlapping(d_bytes.as_ptr(), hash_out, d_bytes.len()) };
        return 1;
    }
    if stub_wintrust_applies() {
        // SAFETY: `cap >= needed` dan `hash_out` non-null.
        unsafe { core::ptr::write_bytes(hash_out, 0xAA, usize::try_from(needed).unwrap_or(20)) };
        return 1;
    }
    0
}

pub(super) extern "win64" fn wintrust_calc_hash(
    file: u64,
    hash_len: *mut u32,
    hash_out: *mut u8,
    _flags: u32,
) -> i32 {
    calc_hash_impl(file, hash_len, hash_out, false)
}

pub(super) extern "win64" fn wintrust_calc_hash2(
    admin: u64,
    file: u64,
    hash_len: *mut u32,
    hash_out: *mut u8,
    _flags: u32,
) -> i32 {
    let sha256 = CAT_ADMINS
        .lock()
        .iter()
        .find(|e| e.handle == admin)
        .is_some_and(|e| e.sha256);
    calc_hash_impl(file, hash_len, hash_out, sha256)
}

pub(super) extern "win64" fn wintrust_helper_prov_data_from_state_data(state_data: u64) -> u64 {
    lookup_wvt_prov_data(state_data)
}

pub(super) extern "win64" fn wintrust_helper_get_prov_signer_from_chain(
    prov_data: u64,
    idx_signer: u32,
    _is_counter_signer: i32,
    _idx_counter_signer: u32,
) -> u64 {
    lookup_wvt_signer(prov_data, idx_signer)
}

pub(super) extern "win64" fn wintrust_helper_get_prov_cert_from_chain(
    sgnr: u64,
    idx_cert: u32,
) -> u64 {
    lookup_wvt_cert(sgnr, idx_cert)
}

fn read_target_bytes_for_wvt(wd: &WinTrustDataLayout) -> Option<Vec<u8>> {
    let union_addr = usize::try_from(wd.p_union).ok()?;
    if union_addr == 0 {
        return None;
    }
    match wd.dw_union_choice {
        WTD_CHOICE_FILE => {
            let fi_ptr = core::ptr::with_exposed_provenance::<WinTrustFileInfoLayout>(union_addr);
            // SAFETY: Pemanggil Win64 menjamin `pFile` valid bila `dwUnionChoice == WTD_CHOICE_FILE`.
            let fi = unsafe { fi_ptr.read_unaligned() };
            if fi.h_file != 0 {
                read_all_bytes_from_win_handle(fi.h_file)
            } else {
                read_all_bytes_from_wide_path(fi.pcwsz_file_path)
            }
        }
        WTD_CHOICE_CATALOG => {
            let ci_ptr = core::ptr::with_exposed_provenance::<WinTrustCatalogInfoLayout>(union_addr);
            // SAFETY: Pemanggil Win64 menjamin `pCatalog` valid bila `dwUnionChoice == WTD_CHOICE_CATALOG`.
            let ci = unsafe { ci_ptr.read_unaligned() };
            if ci.h_member_file != 0 {
                read_all_bytes_from_win_handle(ci.h_member_file)
            } else {
                read_all_bytes_from_wide_path(ci.pcwsz_catalog_file_path)
                    .or_else(|| read_all_bytes_from_wide_path(ci.pcwsz_member_file_path))
            }
        }
        _ => None,
    }
}

pub(super) extern "win64" fn wintrust_win_verify_trust(
    _hwnd: u64,
    _action_guid: u64,
    data_ptr: u64,
) -> u32 {
    if data_ptr == 0 {
        return if stub_wintrust_applies() {
            WT_ERROR_SUCCESS
        } else {
            TRUST_E_NOSIGNATURE
        };
    }
    let Ok(addr) = usize::try_from(data_ptr) else {
        return TRUST_E_NOSIGNATURE;
    };
    let wd_ptr = core::ptr::with_exposed_provenance_mut::<WinTrustDataLayout>(addr);
    // SAFETY: Pemanggil Win64 menjamin `pWVTData` valid sepanjang 88 byte.
    let mut wd = unsafe { wd_ptr.read_unaligned() };

    if wd.dw_state_action == WTD_STATEACTION_CLOSE {
        if wd.h_wvt_state_data != 0 {
            close_wvt_state(wd.h_wvt_state_data);
            wd.h_wvt_state_data = 0;
            // SAFETY: Menulis kembali `hWVTStateData = 0`.
            unsafe { wd_ptr.write_unaligned(wd) };
        }
        return WT_ERROR_SUCCESS;
    }

    if stub_wintrust_applies() {
        if wd.dw_state_action == WTD_STATEACTION_VERIFY {
            let certs = read_target_bytes_for_wvt(&wd)
                .and_then(|bytes| super::cert_store::extract_pe_authenticode_pkcs7(&bytes))
                .map(|pkcs7| super::cert_store::extract_pkcs7_certificates(&pkcs7))
                .unwrap_or_default();
            let h_state = store_wvt_state(data_ptr, certs, WT_ERROR_SUCCESS);
            wd.h_wvt_state_data = h_state;
            // SAFETY: Menyimpan handle state agar `WTHelper*` tetap berfungsi saat `STUB_WINTRUST=1`.
            unsafe { wd_ptr.write_unaligned(wd) };
        }
        return WT_ERROR_SUCCESS;
    }

    let Some(bytes) = read_target_bytes_for_wvt(&wd) else {
        return TRUST_E_NOSIGNATURE;
    };
    let (status, certs) = match verify_pe_authenticode_bytes(&bytes) {
        Ok(c) => (WT_ERROR_SUCCESS, c),
        Err(TRUST_E_BAD_DIGEST) => (TRUST_E_BAD_DIGEST, Vec::new()),
        Err(err) => (err, Vec::new()),
    };
    if wd.dw_state_action == WTD_STATEACTION_VERIFY {
        let h_state = store_wvt_state(data_ptr, certs, status);
        wd.h_wvt_state_data = h_state;
        // SAFETY: Menulis `hWVTStateData` kembali ke `WINTRUST_DATA`.
        unsafe { wd_ptr.write_unaligned(wd) };
    }
    status
}

pub(super) extern "win64" fn wintrust_win_verify_trust_ex(
    hwnd: u64,
    action_guid: u64,
    data_ptr: u64,
) -> u32 {
    wintrust_win_verify_trust(hwnd, action_guid, data_ptr)
}

/// resolve_wintrust_symbol - Resolver modul builtin `wintrust.dll` (13 simbol).
pub fn resolve_wintrust_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CryptCATAdminAcquireContext" => (wintrust_acquire_context as *const ()).addr(),
        "CryptCATAdminAcquireContext2" => (wintrust_acquire_context2 as *const ()).addr(),
        "CryptCATAdminCalcHashFromFileHandle" => (wintrust_calc_hash as *const ()).addr(),
        "CryptCATAdminCalcHashFromFileHandle2" => (wintrust_calc_hash2 as *const ()).addr(),
        "CryptCATAdminEnumCatalogFromHash" => (wintrust_enum_catalog_from_hash as *const ()).addr(),
        "CryptCATAdminReleaseCatalogContext" => (wintrust_release_catalog_context as *const ()).addr(),
        "CryptCATAdminReleaseContext" => (wintrust_release_context as *const ()).addr(),
        "CryptCATCatalogInfoFromContext" => (wintrust_catalog_info_from_context as *const ()).addr(),
        "WTHelperGetProvCertFromChain" => (wintrust_helper_get_prov_cert_from_chain as *const ()).addr(),
        "WTHelperGetProvSignerFromChain" => (wintrust_helper_get_prov_signer_from_chain as *const ()).addr(),
        "WTHelperProvDataFromStateData" => (wintrust_helper_prov_data_from_state_data as *const ()).addr(),
        "WinVerifyTrust" => (wintrust_win_verify_trust as *const ()).addr(),
        "WinVerifyTrustEx" => (wintrust_win_verify_trust_ex as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
