// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin OS Wave 3A (`advapi32` +51, `shell32` 6, `shlwapi` 18, `bcrypt` 1,
//! `version` +3, `setupapi` +6, `normaliz` 2, `wldap32` 16 ordinal, `dbghelp`, `powrprof`,
//! `wlanapi`, `iphlpapi`).

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use crate::define_traced_stub;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, sys_close, sys_getrandom,
    sys_openat, sys_read, sys_renameat, sys_write,
};
use crate::runtime::traced_stub::StubReturnKind;
use crate::win64_api::win64_heap_alloc;

/// Handle sintetis modul builtin `shell32.dll`.
pub const BUILTIN_SHELL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000D);
/// Handle sintetis modul builtin `shlwapi.dll`.
pub const BUILTIN_SHLWAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000E);
/// Handle sintetis modul builtin `bcrypt.dll`.
pub const BUILTIN_BCRYPT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000F);
/// Handle sintetis modul builtin `iphlpapi.dll`.
pub const BUILTIN_IPHLPAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0011);
/// Handle sintetis modul builtin `wldap32.dll`.
pub const BUILTIN_WLDAP32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0012);
/// Handle sintetis modul builtin `dbghelp.dll`.
pub const BUILTIN_DBGHELP_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0013);
/// Handle sintetis modul builtin `powrprof.dll`.
pub const BUILTIN_POWRPROF_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0014);
/// Handle sintetis modul builtin `normaliz.dll`.
pub const BUILTIN_NORMALIZ_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0015);
/// Handle sintetis modul builtin `wlanapi.dll`.
pub const BUILTIN_WLANAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0016);

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;

/// GUID `FOLDERID_LocalAppDataLow` (`{A520A1A4-1780-4FF6-BD18-167343C5AF16}`).
pub const FOLDERID_LOCAL_APP_DATA_LOW: [u8; 16] = [
    0xA4, 0xA1, 0x20, 0xA5, 0x80, 0x17, 0xF6, 0x4F, 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16,
];
/// GUID `FOLDERID_LocalAppData` (`{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}`).
const FOLDERID_LOCAL_APP_DATA: [u8; 16] = [
    0x85, 0x27, 0xB3, 0xF1, 0xBA, 0x6F, 0xCF, 0x4F, 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91,
];
/// GUID `FOLDERID_RoamingAppData` (`{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}`).
const FOLDERID_ROAMING_APP_DATA: [u8; 16] = [
    0xDB, 0x85, 0xB6, 0x3E, 0xF9, 0x65, 0xF6, 0x4C, 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D,
];

// --- Registry In-Memory Sederhana untuk `advapi32.dll` & `shlwapi.dll` ---

struct RegValue {
    name: Vec<u8>,
    value_type: u32,
    data: Vec<u8>,
}

struct RegKeyNode {
    handle: u64,
    path_lower: Vec<u8>,
    values: Vec<RegValue>,
}

const REG_MAGIC: &[u8; 8] = b"W64R0001";
const ERROR_NO_MORE_ITEMS: u32 = 259;

static NEXT_HKEY: AtomicU64 = AtomicU64::new(0x9000_0001);
static REG_STORE: FutexLock<Vec<RegKeyNode>> = FutexLock::new(Vec::new());
static REG_BACKING_PATH: FutexLock<Vec<u8>> = FutexLock::new(Vec::new());

fn read_u32_cursor(buf: &[u8], cursor: &mut usize) -> Option<u32> {
    let end = cursor.checked_add(4)?;
    let slice = buf.get(*cursor..end)?;
    *cursor = end;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_bytes_cursor<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = cursor.checked_add(len)?;
    let slice = buf.get(*cursor..end)?;
    *cursor = end;
    Some(slice)
}

fn persist_reg_store_snapshot(store: &[RegKeyNode]) {
    let base_path = {
        let guard = REG_BACKING_PATH.lock();
        if guard.is_empty() {
            return;
        }
        guard.clone()
    };
    let mut data = Vec::new();
    data.extend_from_slice(REG_MAGIC);
    let key_count = u32::try_from(store.len()).unwrap_or(0);
    data.extend_from_slice(&key_count.to_le_bytes());
    for node in store.iter().take(usize::try_from(key_count).unwrap_or(0)) {
        let path_len = u32::try_from(node.path_lower.len()).unwrap_or(0);
        data.extend_from_slice(&path_len.to_le_bytes());
        data.extend_from_slice(&node.path_lower[..usize::try_from(path_len).unwrap_or(0)]);
        let val_count = u32::try_from(node.values.len()).unwrap_or(0);
        data.extend_from_slice(&val_count.to_le_bytes());
        for val in node.values.iter().take(usize::try_from(val_count).unwrap_or(0)) {
            let name_len = u32::try_from(val.name.len()).unwrap_or(0);
            data.extend_from_slice(&name_len.to_le_bytes());
            data.extend_from_slice(&val.name[..usize::try_from(name_len).unwrap_or(0)]);
            data.extend_from_slice(&val.value_type.to_le_bytes());
            let data_len = u32::try_from(val.data.len()).unwrap_or(0);
            data.extend_from_slice(&data_len.to_le_bytes());
            data.extend_from_slice(&val.data[..usize::try_from(data_len).unwrap_or(0)]);
        }
    }
    let mut dst_nul = base_path.clone();
    dst_nul.push(0);
    let mut tmp_nul = base_path;
    tmp_nul.extend_from_slice(b".tmp\0");
    let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &tmp_nul,
        O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC,
        0o644,
    ) else {
        return;
    };
    let mut written = 0usize;
    let mut ok = true;
    while written < data.len() {
        match sys_write(fd, &data[written..]) {
            Ok(0) => {
                ok = false;
                break;
            }
            Ok(n) => written = written.saturating_add(n),
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => {
                ok = false;
                break;
            }
        }
    }
    let _ = sys_close(fd);
    if ok {
        let _ = sys_renameat(
            FileDescriptor::AT_FDCWD,
            &tmp_nul,
            FileDescriptor::AT_FDCWD,
            &dst_nul,
        );
    }
}

/// configure_registry_backing_file - Mengatur berkas persistensi registry prefix dan memuat data yang tersimpan.
///
/// # Parameters
/// - `path`: Path berkas Linux (UTF-8 tanpa `\0`), atau slice kosong untuk menonaktifkan persistensi disk.
///
/// # Context
/// Dipanggil oleh runner sebelum eksekusi PE64 agar `PlayerPrefs` (bahasa, grafis, audio, sesi)
/// bertahan antar sesi restart.
pub fn configure_registry_backing_file(path: &[u8]) {
    {
        let mut backing = REG_BACKING_PATH.lock();
        backing.clear();
        backing.extend_from_slice(path);
    }
    if path.is_empty() {
        return;
    }
    let mut path_nul = Vec::with_capacity(path.len().saturating_add(1));
    path_nul.extend_from_slice(path);
    path_nul.push(0);
    let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &path_nul,
        O_RDONLY | O_CLOEXEC,
        0,
    ) else {
        return;
    };
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match sys_read(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 8 * 1024 * 1024 {
                    break;
                }
            }
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
    let _ = sys_close(fd);
    if raw.len() < 12 || &raw[..8] != REG_MAGIC {
        return;
    }
    let mut cursor = 8usize;
    let Some(key_count) = read_u32_cursor(&raw, &mut cursor) else {
        return;
    };
    let mut store = REG_STORE.lock();
    for _ in 0..key_count {
        let Some(path_len) = read_u32_cursor(&raw, &mut cursor).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some(path_bytes) = read_bytes_cursor(&raw, &mut cursor, path_len) else {
            break;
        };
        let Some(val_count) = read_u32_cursor(&raw, &mut cursor) else {
            break;
        };
        let mut parsed_vals = Vec::new();
        let mut parse_ok = true;
        for _ in 0..val_count {
            let Some(name_len) =
                read_u32_cursor(&raw, &mut cursor).and_then(|v| usize::try_from(v).ok())
            else {
                parse_ok = false;
                break;
            };
            let Some(name_bytes) = read_bytes_cursor(&raw, &mut cursor, name_len) else {
                parse_ok = false;
                break;
            };
            let Some(value_type) = read_u32_cursor(&raw, &mut cursor) else {
                parse_ok = false;
                break;
            };
            let Some(data_len) =
                read_u32_cursor(&raw, &mut cursor).and_then(|v| usize::try_from(v).ok())
            else {
                parse_ok = false;
                break;
            };
            let Some(data_bytes) = read_bytes_cursor(&raw, &mut cursor, data_len) else {
                parse_ok = false;
                break;
            };
            parsed_vals.push(RegValue {
                name: name_bytes.to_vec(),
                value_type,
                data: data_bytes.to_vec(),
            });
        }
        if !parse_ok {
            break;
        }
        if let Some(existing) = store.iter_mut().find(|n| n.path_lower == path_bytes) {
            for val in parsed_vals {
                existing.values.retain(|v| !v.name.eq_ignore_ascii_case(&val.name));
                existing.values.push(val);
            }
        } else {
            let handle = NEXT_HKEY.fetch_add(1, Ordering::Relaxed);
            store.push(RegKeyNode {
                handle,
                path_lower: path_bytes.to_vec(),
                values: parsed_vals,
            });
        }
    }
}

fn read_wide_bytes(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut units = SmallVec::<[u16; 128]>::new();
    for i in 0..2048usize {
        // SAFETY: String UTF-16LE null-terminated.
        let u = unsafe { ptr.add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let utf8 = utf16le_to_utf8(&units);
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(&utf8);
    Some(out)
}

fn read_ansi_bytes(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u8; 256]>::new();
    for i in 0..2048usize {
        // SAFETY: String C null-terminated.
        let b = unsafe { ptr.add(i).read() };
        if b == 0 {
            break;
        }
        out.push(b);
    }
    Some(out)
}

fn write_wide_out(dst: *mut u16, cap: u32, text: &str) -> u32 {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let wide = utf8_to_utf16le(text);
    let max_copy = usize::try_from(cap.saturating_sub(1)).unwrap_or(0);
    let n = wide.len().min(max_copy);
    for (i, &u) in wide.iter().take(n).enumerate() {
        // SAFETY: `i < n < cap`.
        unsafe { dst.add(i).write_unaligned(u) };
    }
    // SAFETY: `n < cap`.
    unsafe { dst.add(n).write_unaligned(0) };
    u32::try_from(n).unwrap_or(0)
}

fn write_ansi_out(dst: *mut u8, cap: u32, text: &str) -> u32 {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let bytes = text.as_bytes();
    let max_copy = usize::try_from(cap.saturating_sub(1)).unwrap_or(0);
    let n = bytes.len().min(max_copy);
    // SAFETY: `n < cap`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
        dst.add(n).write(0);
    }
    u32::try_from(n).unwrap_or(0)
}

fn reg_key_path(parent: u64, subkey: &[u8]) -> Vec<u8> {
    let mut path = Vec::new();
    let store = REG_STORE.lock();
    if let Some(node) = store.iter().find(|n| n.handle == parent) {
        path.extend_from_slice(&node.path_lower);
        path.push(b'\\');
    } else {
        let prefix = match parent {
            0x8000_0000 => b"hkcr".as_slice(),
            0x8000_0001 => b"hkcu".as_slice(),
            0x8000_0002 => b"hklm".as_slice(),
            _ => b"root".as_slice(),
        };
        path.extend_from_slice(prefix);
        path.push(b'\\');
    }
    for &b in subkey {
        path.push(b.to_ascii_lowercase());
    }
    path
}

fn reg_create_key_inner(parent: u64, subkey: &[u8]) -> u64 {
    let path = reg_key_path(parent, subkey);
    let mut store = REG_STORE.lock();
    if let Some(existing) = store.iter().find(|n| n.path_lower == path) {
        return existing.handle;
    }
    let handle = NEXT_HKEY.fetch_add(1, Ordering::Relaxed);
    store.push(RegKeyNode {
        handle,
        path_lower: path,
        values: Vec::new(),
    });
    persist_reg_store_snapshot(&store);
    handle
}

fn reg_open_key_inner(parent: u64, subkey: &[u8]) -> Option<u64> {
    let path = reg_key_path(parent, subkey);
    let store = REG_STORE.lock();
    store
        .iter()
        .find(|n| n.path_lower == path)
        .map(|n| n.handle)
}

extern "win64" fn advapi32_reg_create_key_ex_w(
    hkey: u64,
    sub_key: *const u16,
    _res: u32,
    _class: *mut u16,
    _opts: u32,
    _sam: u32,
    _sec: u64,
    out_hkey: *mut u64,
    disp: *mut u32,
) -> u32 {
    let Some(sub) = read_wide_bytes(sub_key) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let h = reg_create_key_inner(hkey, &sub);
    if !out_hkey.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { out_hkey.write(h) };
    }
    if !disp.is_null() {
        // SAFETY: writable 4 byte (`REG_CREATED_NEW_KEY = 1`).
        unsafe { disp.write(1) };
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_create_key_w(
    hkey: u64,
    sub_key: *const u16,
    out_hkey: *mut u64,
) -> u32 {
    advapi32_reg_create_key_ex_w(
        hkey,
        sub_key,
        0,
        core::ptr::null_mut(),
        0,
        0,
        0,
        out_hkey,
        core::ptr::null_mut(),
    )
}

extern "win64" fn advapi32_reg_open_key_ex_w(
    hkey: u64,
    sub_key: *const u16,
    _opts: u32,
    _sam: u32,
    out_hkey: *mut u64,
) -> u32 {
    let Some(sub) = read_wide_bytes(sub_key) else {
        return ERROR_FILE_NOT_FOUND;
    };
    match reg_open_key_inner(hkey, &sub) {
        Some(h) => {
            if !out_hkey.is_null() {
                // SAFETY: writable 8 byte.
                unsafe { out_hkey.write(h) };
            }
            ERROR_SUCCESS
        }
        None => {
            if !out_hkey.is_null() {
                // SAFETY: writable 8 byte.
                unsafe { out_hkey.write(0) };
            }
            ERROR_FILE_NOT_FOUND
        }
    }
}

extern "win64" fn advapi32_reg_set_value_ex_w(
    hkey: u64,
    val_name: *const u16,
    _res: u32,
    val_type: u32,
    data: *const u8,
    cb_data: u32,
) -> u32 {
    let name = read_wide_bytes(val_name).unwrap_or_default();
    let len = usize::try_from(cb_data).unwrap_or(0);
    let mut payload = Vec::new();
    if !data.is_null() && len > 0 {
        // SAFETY: `data` readable sepanjang `len`.
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        payload.extend_from_slice(slice);
    }
    let mut store = REG_STORE.lock();
    let Some(node) = store.iter_mut().find(|n| n.handle == hkey) else {
        return ERROR_FILE_NOT_FOUND;
    };
    node.values.retain(|v| !v.name.eq_ignore_ascii_case(&name));
    node.values.push(RegValue {
        name: name.to_vec(),
        value_type: val_type,
        data: payload,
    });
    persist_reg_store_snapshot(&store);
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_set_value_ex_a(
    hkey: u64,
    val_name: *const u8,
    _res: u32,
    val_type: u32,
    data: *const u8,
    cb_data: u32,
) -> u32 {
    let name = read_ansi_bytes(val_name).unwrap_or_default();
    let len = usize::try_from(cb_data).unwrap_or(0);
    let mut payload = Vec::new();
    if !data.is_null() && len > 0 {
        // SAFETY: `data` readable sepanjang `len`.
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        payload.extend_from_slice(slice);
    }
    let mut store = REG_STORE.lock();
    let Some(node) = store.iter_mut().find(|n| n.handle == hkey) else {
        return ERROR_FILE_NOT_FOUND;
    };
    node.values.retain(|v| !v.name.eq_ignore_ascii_case(&name));
    node.values.push(RegValue {
        name: name.to_vec(),
        value_type: val_type,
        data: payload,
    });
    persist_reg_store_snapshot(&store);
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_get_value_w(
    hkey: u64,
    sub_key: *const u16,
    val_name: *const u16,
    _flags: u32,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    let target_handle = if !sub_key.is_null() {
        let Some(sub) = read_wide_bytes(sub_key) else {
            return ERROR_FILE_NOT_FOUND;
        };
        let Some(h) = reg_open_key_inner(hkey, &sub) else {
            return ERROR_FILE_NOT_FOUND;
        };
        h
    } else {
        hkey
    };
    let name = read_wide_bytes(val_name).unwrap_or_default();
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == target_handle) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let Some(val) = node.values.iter().find(|v| v.name.eq_ignore_ascii_case(&name)) else {
        return ERROR_FILE_NOT_FOUND;
    };
    if !type_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { type_out.write(val.value_type) };
    }
    let needed = u32::try_from(val.data.len()).unwrap_or(0);
    if !cb_data.is_null() {
        // SAFETY: `cb_data` non-null readable/writable 4 byte.
        let cap = unsafe { cb_data.read() };
        // SAFETY: `cb_data` non-null writable 4 byte.
        unsafe { cb_data.write(needed) };
        if !data_out.is_null() {
            if cap >= needed {
                if !val.data.is_empty() {
                    // SAFETY: `val.data.len() <= cap`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(val.data.as_ptr(), data_out, val.data.len());
                    }
                }
            } else {
                return ERROR_MORE_DATA;
            }
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_delete_value_a(hkey: u64, val_name: *const u8) -> u32 {
    let name = read_ansi_bytes(val_name).unwrap_or_default();
    let mut store = REG_STORE.lock();
    let Some(node) = store.iter_mut().find(|n| n.handle == hkey) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let prev = node.values.len();
    node.values.retain(|v| !v.name.eq_ignore_ascii_case(&name));
    if node.values.len() < prev {
        persist_reg_store_snapshot(&store);
        ERROR_SUCCESS
    } else {
        ERROR_FILE_NOT_FOUND
    }
}

extern "win64" fn advapi32_reg_open_key_ex_a(
    hkey: u64,
    sub_key: *const u8,
    _opts: u32,
    _sam: u32,
    out_hkey: *mut u64,
) -> u32 {
    let Some(sub) = read_ansi_bytes(sub_key) else {
        return ERROR_FILE_NOT_FOUND;
    };
    match reg_open_key_inner(hkey, &sub) {
        Some(h) => {
            if !out_hkey.is_null() {
                // SAFETY: writable 8 byte.
                unsafe { out_hkey.write(h) };
            }
            ERROR_SUCCESS
        }
        None => {
            if !out_hkey.is_null() {
                // SAFETY: writable 8 byte.
                unsafe { out_hkey.write(0) };
            }
            ERROR_FILE_NOT_FOUND
        }
    }
}

extern "win64" fn advapi32_reg_query_value_ex_w(
    hkey: u64,
    val_name: *const u16,
    _res: u64,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    advapi32_reg_get_value_w(
        hkey,
        core::ptr::null(),
        val_name,
        0,
        type_out,
        data_out,
        cb_data,
    )
}

extern "win64" fn advapi32_reg_query_value_ex_a(
    hkey: u64,
    val_name: *const u8,
    _res: u64,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    let name = read_ansi_bytes(val_name).unwrap_or_default();
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == hkey) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let Some(val) = node.values.iter().find(|v| v.name.eq_ignore_ascii_case(&name)) else {
        return ERROR_FILE_NOT_FOUND;
    };
    if !type_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { type_out.write(val.value_type) };
    }
    let needed = u32::try_from(val.data.len()).unwrap_or(0);
    if !cb_data.is_null() {
        // SAFETY: readable/writable 4 byte.
        let cap = unsafe { cb_data.read() };
        // SAFETY: writable 4 byte.
        unsafe { cb_data.write(needed) };
        if !data_out.is_null() {
            if cap >= needed {
                if !val.data.is_empty() {
                    // SAFETY: `val.data.len() <= cap`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(val.data.as_ptr(), data_out, val.data.len());
                    }
                }
            } else {
                return ERROR_MORE_DATA;
            }
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_close_key_store(_hkey: u64) -> u32 {
    ERROR_SUCCESS
}

fn collect_direct_subkeys<'a>(store: &'a [RegKeyNode], parent_path: &[u8]) -> Vec<&'a [u8]> {
    let mut out: Vec<&'a [u8]> = Vec::new();
    for node in store {
        let Some(rest) = node.path_lower.strip_prefix(parent_path) else {
            continue;
        };
        let Some(child_rest) = rest.strip_prefix(b"\\") else {
            continue;
        };
        let child = match child_rest.iter().position(|&b| b == b'\\') {
            Some(pos) => &child_rest[..pos],
            None => child_rest,
        };
        if !child.is_empty() && !out.iter().any(|existing| existing.eq_ignore_ascii_case(child)) {
            out.push(child);
        }
    }
    out
}

extern "win64" fn advapi32_reg_enum_value_w(
    hkey: u64,
    index: u32,
    name_out: *mut u16,
    cch_name: *mut u32,
    _reserved: u64,
    type_out: *mut u32,
    data_out: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    if cch_name.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == hkey) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let Some(val) = node.values.get(usize::try_from(index).unwrap_or(usize::MAX)) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let name_str = core::str::from_utf8(&val.name).unwrap_or("");
    let wide = utf8_to_utf16le(name_str);
    let name_units = u32::try_from(wide.len()).unwrap_or(0);
    // SAFETY: `cch_name` telah diverifikasi non-null readable/writable 4 byte.
    let cap_units = unsafe { cch_name.read() };
    if name_out.is_null() || cap_units <= name_units {
        // SAFETY: Menulis kapasitas dibutuhkan tanpa NUL (atau dengan NUL pada buffer kecil).
        unsafe { cch_name.write(name_units.saturating_add(1)) };
        return ERROR_MORE_DATA;
    }
    // SAFETY: `name_out` writable sepanjang `cap_units > wide.len()`.
    unsafe {
        if !wide.is_empty() {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), name_out, wide.len());
        }
        name_out.add(wide.len()).write(0);
        cch_name.write(name_units);
    }
    if !type_out.is_null() {
        // SAFETY: `type_out` non-null writable 4 byte.
        unsafe { type_out.write(val.value_type) };
    }
    if !cb_data.is_null() {
        let needed = u32::try_from(val.data.len()).unwrap_or(0);
        // SAFETY: `cb_data` non-null readable/writable 4 byte.
        let cap_bytes = unsafe { cb_data.read() };
        // SAFETY: Menulis panjang data aktual dalam byte.
        unsafe { cb_data.write(needed) };
        if !data_out.is_null() {
            if cap_bytes < needed {
                return ERROR_MORE_DATA;
            }
            if !val.data.is_empty() {
                // SAFETY: `val.data.len() <= cap_bytes`.
                unsafe {
                    core::ptr::copy_nonoverlapping(val.data.as_ptr(), data_out, val.data.len());
                }
            }
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_enum_key_ex_w(
    hkey: u64,
    index: u32,
    name_out: *mut u16,
    cch_name: *mut u32,
    _reserved: u64,
    _class: *mut u16,
    _cch_class: *mut u32,
    _last_write: *mut u64,
) -> u32 {
    if cch_name.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let store = REG_STORE.lock();
    let parent_path = if let Some(node) = store.iter().find(|n| n.handle == hkey) {
        node.path_lower.as_slice()
    } else {
        return ERROR_NO_MORE_ITEMS;
    };
    let children = collect_direct_subkeys(&store, parent_path);
    let Some(child) = children.get(usize::try_from(index).unwrap_or(usize::MAX)) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let child_str = core::str::from_utf8(child).unwrap_or("");
    let wide = utf8_to_utf16le(child_str);
    let needed = u32::try_from(wide.len()).unwrap_or(0);
    // SAFETY: `cch_name` non-null readable/writable 4 byte.
    let cap = unsafe { cch_name.read() };
    if name_out.is_null() || cap <= needed {
        // SAFETY: Menulis ukuran buffer dibutuhkan.
        unsafe { cch_name.write(needed.saturating_add(1)) };
        return ERROR_MORE_DATA;
    }
    // SAFETY: `name_out` writable sepanjang `cap > wide.len()`.
    unsafe {
        if !wide.is_empty() {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), name_out, wide.len());
        }
        name_out.add(wide.len()).write(0);
        cch_name.write(needed);
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_enum_key_ex_a(
    hkey: u64,
    index: u32,
    name_out: *mut u8,
    cch_name: *mut u32,
    _reserved: u64,
    _class: *mut u8,
    _cch_class: *mut u32,
    _last_write: *mut u64,
) -> u32 {
    if cch_name.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    let store = REG_STORE.lock();
    let Some(node) = store.iter().find(|n| n.handle == hkey) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let children = collect_direct_subkeys(&store, &node.path_lower);
    let Some(child) = children.get(usize::try_from(index).unwrap_or(usize::MAX)) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let needed = u32::try_from(child.len()).unwrap_or(0);
    // SAFETY: `cch_name` non-null readable/writable 4 byte.
    let cap = unsafe { cch_name.read() };
    if name_out.is_null() || cap <= needed {
        // SAFETY: Menulis ukuran buffer dibutuhkan.
        unsafe { cch_name.write(needed.saturating_add(1)) };
        return ERROR_MORE_DATA;
    }
    // SAFETY: `name_out` writable sepanjang `cap > child.len()`.
    unsafe {
        if !child.is_empty() {
            core::ptr::copy_nonoverlapping(child.as_ptr(), name_out, child.len());
        }
        name_out.add(child.len()).write(0);
        cch_name.write(needed);
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_enum_key_a(
    hkey: u64,
    index: u32,
    name_out: *mut u8,
    cch_name: u32,
) -> u32 {
    let mut cap = cch_name;
    advapi32_reg_enum_key_ex_a(
        hkey,
        index,
        name_out,
        &mut cap,
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    )
}

extern "win64" fn advapi32_reg_query_info_key_w(
    hkey: u64,
    _class: u64,
    _class_len: u64,
    _res: u64,
    subkeys: *mut u32,
    max_sub: *mut u32,
    max_cls: *mut u32,
    values: *mut u32,
    max_val_name: *mut u32,
    max_val: *mut u32,
) -> u32 {
    let store = REG_STORE.lock();
    let (sub_cnt, max_sub_len, val_cnt, max_vname_len, max_vdata_len) =
        if let Some(node) = store.iter().find(|n| n.handle == hkey) {
            let children = collect_direct_subkeys(&store, &node.path_lower);
            let sc = u32::try_from(children.len()).unwrap_or(0);
            let msl = children
                .iter()
                .map(|c| {
                    let s = core::str::from_utf8(c).unwrap_or("");
                    u32::try_from(utf8_to_utf16le(s).len()).unwrap_or(0)
                })
                .max()
                .unwrap_or(0);
            let vc = u32::try_from(node.values.len()).unwrap_or(0);
            let mvn = node
                .values
                .iter()
                .map(|v| {
                    let s = core::str::from_utf8(&v.name).unwrap_or("");
                    u32::try_from(utf8_to_utf16le(s).len()).unwrap_or(0)
                })
                .max()
                .unwrap_or(0);
            let mvd = node
                .values
                .iter()
                .map(|v| u32::try_from(v.data.len()).unwrap_or(0))
                .max()
                .unwrap_or(0);
            (sc, msl, vc, mvn, mvd)
        } else {
            (0, 0, 0, 0, 0)
        };
    for (ptr, val) in [
        (subkeys, sub_cnt),
        (max_sub, max_sub_len),
        (max_cls, 0),
        (values, val_cnt),
        (max_val_name, max_vname_len),
        (max_val, max_vdata_len),
    ] {
        if !ptr.is_null() {
            // SAFETY: Setiap pointer output non-null writable 4 byte sesuai kontrak `RegQueryInfoKey*`.
            unsafe { ptr.write(val) };
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn advapi32_get_user_name_w(buf: *mut u16, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let n = write_wide_out(buf, cap, "player");
    // SAFETY: `size_ptr` writable 4 byte.
    unsafe { size_ptr.write(n.saturating_add(1)) };
    1
}

extern "win64" fn advapi32_get_user_name_a(buf: *mut u8, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let n = write_ansi_out(buf, cap, "player");
    // SAFETY: `size_ptr` writable 4 byte.
    unsafe { size_ptr.write(n.saturating_add(1)) };
    1
}

extern "win64" fn advapi32_crypt_gen_random(_prov: u64, len: u32, buf: *mut u8) -> i32 {
    if buf.is_null() || len == 0 {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    // SAFETY: `buf` writable sepanjang `n`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    i32::from(sys_getrandom(slice, 0).is_ok())
}

/// fill_random_with - Mengisi seluruh `buf` sambil mengulang short read dan `EINTR`.
fn fill_random_with<F>(buf: &mut [u8], mut fill: F) -> bool
where
    F: FnMut(&mut [u8]) -> Result<usize, crate::platform::syscall::Errno>,
{
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(tail) = buf.get_mut(filled..) else {
            return false;
        };
        match fill(tail) {
            Ok(0) => return false,
            Ok(written) => {
                if written > tail.len() {
                    return false;
                }
                let Some(next) = filled.checked_add(written) else {
                    return false;
                };
                filled = next;
            }
            Err(err) if err == crate::platform::syscall::Errno::EINTR => continue,
            Err(_) => return false,
        }
    }
    true
}

/// advapi32_system_function_036 - Implementasi `RtlGenRandom` (ABI 2 argumen Win64).
extern "win64" fn advapi32_system_function_036(buf: *mut u8, len: u32) -> u8 {
    if len == 0 {
        return 1;
    }
    if buf.is_null() {
        return 0;
    }
    let n = usize::try_from(len).unwrap_or(0);
    // SAFETY: `buf` non-null dan writable sepanjang `n` byte sesuai kontrak `RtlGenRandom`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    u8::from(fill_random_with(slice, |dst| sys_getrandom(dst, 0)))
}

// Stubs dingin advapi32 (SCM, CryptoAPI legacy, Token/SID, EventLog)
define_traced_stub!(adv_stub_adj_tok, "advapi32.dll", "AdjustTokenPrivileges", StubReturnKind::One);

extern "win64" fn advapi32_convert_sid_to_string_sid_w(
    sid: *const u8,
    string_sid_out: *mut *mut u16,
) -> i32 {
    if sid.is_null() || string_sid_out.is_null() {
        crate::win64_api::set_current_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    // SAFETY: Struktur `SID` biner minimal 8 byte (revision, sub_auth_count, 6-byte BE authority).
    let (revision, raw_sub_count, auth) = unsafe {
        let rev = sid.read();
        let cnt = usize::from(sid.add(1).read());
        let mut auth_val = 0u64;
        for idx in 0..6usize {
            auth_val = (auth_val << 8) | u64::from(sid.add(2 + idx).read());
        }
        (rev, cnt, auth_val)
    };
    if raw_sub_count > 15 {
        crate::win64_api::set_current_last_error(1337); // ERROR_INVALID_SID
        return 0;
    }
    let sub_count = raw_sub_count;
    let mut text = SmallVec::<[u8; 96]>::new();
    let _ = core::fmt::Write::write_fmt(
        &mut crate::win64_api::StackFmtBuf(&mut text),
        format_args!("S-{revision}-{auth}"),
    );
    for idx in 0..sub_count {
        // SAFETY: Pemanggil menjamin `sid` memuat `sub_count` sub-authority `u32` mulai offset 8.
        let sub = unsafe { sid.add(8 + idx * 4).cast::<u32>().read_unaligned() };
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win64_api::StackFmtBuf(&mut text),
            format_args!("-{sub}"),
        );
    }
    let text_str = core::str::from_utf8(&text).unwrap_or("S-1-5-18");
    let mut wide = windows_runtime::core::unicode::utf8_to_utf16le(text_str);
    wide.push(0);
    let bytes_needed = u64::try_from(wide.len().saturating_mul(2)).unwrap_or(2);
    let alloc_ptr = crate::win64_api::win64_heap_alloc(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0x0000_0008,
        bytes_needed,
    );
    if alloc_ptr.is_null() {
        return 0;
    }
    let dst = alloc_ptr.cast::<u16>();
    // SAFETY: `dst` baru dialokasikan sepanjang `wide.len() * 2` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
        string_sid_out.write_unaligned(dst);
    }
    1
}
define_traced_stub!(adv_stub_crypt_dec, "advapi32.dll", "CryptDecrypt", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_der, "advapi32.dll", "CryptDeriveKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_dk, "advapi32.dll", "CryptDestroyKey", StubReturnKind::One);
define_traced_stub!(adv_stub_crypt_enc, "advapi32.dll", "CryptEncrypt", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_skp, "advapi32.dll", "CryptSetKeyParam", StubReturnKind::Win32Error(120));
extern "win64" fn advapi32_reg_open_key_w(
    hkey: u64,
    sub_key: *const u16,
    phk_result: *mut u64,
) -> u32 {
    advapi32_reg_open_key_ex_w(hkey, sub_key, 0, 0, phk_result)
}

extern "win64" fn advapi32_reg_delete_value_w(hkey: u64, value_name: *const u16) -> u32 {
    let Some(name_bytes) = read_wide_bytes(value_name) else {
        return 2; // ERROR_FILE_NOT_FOUND
    };
    let mut nul = SmallVec::<[u8; 128]>::new();
    nul.extend_from_slice(&name_bytes);
    nul.push(0);
    advapi32_reg_delete_value_a(hkey, nul.as_ptr())
}

extern "win64" fn advapi32_event_register(
    _provider_id: u64,
    _enable_callback: u64,
    _callback_context: u64,
    reg_handle_out: *mut u64,
) -> u32 {
    if !reg_handle_out.is_null() {
        // SAFETY: `reg_handle_out` valid dan writable 8 byte sesuai kontrak ETW `EventRegister`.
        unsafe { *reg_handle_out = 1 };
    }
    0 // ERROR_SUCCESS
}

extern "win64" fn advapi32_event_unregister(_reg_handle: u64) -> u32 {
    0 // ERROR_SUCCESS
}

extern "win64" fn advapi32_event_write(
    _reg_handle: u64,
    _event_descriptor: u64,
    _user_data_count: u32,
    _user_data: u64,
) -> u32 {
    0 // ERROR_SUCCESS
}

extern "win64" fn advapi32_event_set_information(
    _reg_handle: u64,
    _info_class: u32,
    _event_info: u64,
    _info_len: u32,
) -> u32 {
    0 // ERROR_SUCCESS
}

define_traced_stub!(adv_stub_crypt_enum_prov, "advapi32.dll", "CryptEnumProvidersW", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_exp_key, "advapi32.dll", "CryptExportKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_get_pp, "advapi32.dll", "CryptGetProvParam", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_get_uk, "advapi32.dll", "CryptGetUserKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_imp_key, "advapi32.dll", "CryptImportKey", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_set_hp, "advapi32.dll", "CryptSetHashParam", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_crypt_sign_hw, "advapi32.dll", "CryptSignHashW", StubReturnKind::Win32Error(120));

define_traced_stub!(adv_stub_dereg_ev, "advapi32.dll", "DeregisterEventSource", StubReturnKind::One);
define_traced_stub!(adv_stub_hw_prof, "advapi32.dll", "GetCurrentHwProfileA", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_sid_sub, "advapi32.dll", "GetSidSubAuthority", StubReturnKind::Zero);
define_traced_stub!(adv_stub_lk_acct_n, "advapi32.dll", "LookupAccountNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_lk_acct_s, "advapi32.dll", "LookupAccountSidW", StubReturnKind::Win32Error(120));
define_traced_stub!(adv_stub_lk_priv, "advapi32.dll", "LookupPrivilegeValueW", StubReturnKind::One);
define_traced_stub!(adv_stub_open_ttok, "advapi32.dll", "OpenThreadToken", StubReturnKind::Win32Error(1008));
define_traced_stub!(adv_stub_reg_ev, "advapi32.dll", "RegisterEventSourceW", StubReturnKind::Zero);
define_traced_stub!(adv_stub_rep_ev, "advapi32.dll", "ReportEventW", StubReturnKind::One);

/// resolve_advapi32_wave3a_symbol - Meresolusi 51 simbol tambahan `advapi32.dll` Wave 3A.
pub fn resolve_advapi32_wave3a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "RegCreateKeyExW" => (advapi32_reg_create_key_ex_w as *const ()).addr(),
        "RegCreateKeyW" => (advapi32_reg_create_key_w as *const ()).addr(),
        "RegOpenKeyExW" => (advapi32_reg_open_key_ex_w as *const ()).addr(),
        "RegOpenKeyExA" => (advapi32_reg_open_key_ex_a as *const ()).addr(),
        "RegQueryValueExW" => (advapi32_reg_query_value_ex_w as *const ()).addr(),
        "RegQueryValueExA" => (advapi32_reg_query_value_ex_a as *const ()).addr(),
        "RegCloseKey" => (advapi32_reg_close_key_store as *const ()).addr(),
        "RegSetValueExW" => (advapi32_reg_set_value_ex_w as *const ()).addr(),
        "RegSetValueExA" => (advapi32_reg_set_value_ex_a as *const ()).addr(),
        "RegGetValueW" => (advapi32_reg_get_value_w as *const ()).addr(),
        "RegDeleteValueA" => (advapi32_reg_delete_value_a as *const ()).addr(),
        "RegEnumKeyA" => (advapi32_reg_enum_key_a as *const ()).addr(),
        "RegEnumKeyExW" => (advapi32_reg_enum_key_ex_w as *const ()).addr(),
        "RegEnumValueW" => (advapi32_reg_enum_value_w as *const ()).addr(),
        "RegQueryInfoKeyA" | "RegQueryInfoKeyW" => (advapi32_reg_query_info_key_w as *const ()).addr(),
        "GetUserNameW" => (advapi32_get_user_name_w as *const ()).addr(),
        "GetUserNameA" => (advapi32_get_user_name_a as *const ()).addr(),
        "CryptGenRandom" => (advapi32_crypt_gen_random as *const ()).addr(),
        "SystemFunction036" => (advapi32_system_function_036 as *const ()).addr(),
        "AdjustTokenPrivileges" => (adv_stub_adj_tok as *const ()).addr(),
        "ChangeServiceConfigW" => (crate::scm_device_api::advapi32_change_service_config_w as *const ()).addr(),
        "CloseServiceHandle" => (crate::scm_device_api::advapi32_close_service_handle as *const ()).addr(),
        "ControlService" => (crate::scm_device_api::advapi32_control_service as *const ()).addr(),
        "ConvertSidToStringSidW" => (advapi32_convert_sid_to_string_sid_w as *const ()).addr(),
        "CreateServiceW" => (crate::scm_device_api::advapi32_create_service_w as *const ()).addr(),
        "CryptDecrypt" => (adv_stub_crypt_dec as *const ()).addr(),
        "CryptDeriveKey" => (adv_stub_crypt_der as *const ()).addr(),
        "CryptDestroyKey" => (adv_stub_crypt_dk as *const ()).addr(),
        "CryptEncrypt" => (adv_stub_crypt_enc as *const ()).addr(),
        "CryptSetKeyParam" => (adv_stub_crypt_skp as *const ()).addr(),
        "DeleteService" => (crate::scm_device_api::advapi32_delete_service as *const ()).addr(),
        "DeregisterEventSource" => (adv_stub_dereg_ev as *const ()).addr(),
        "EnumServicesStatusExW" => (crate::scm_device_api::advapi32_enum_services_status_ex_w as *const ()).addr(),
        "GetCurrentHwProfileA" => (adv_stub_hw_prof as *const ()).addr(),
        "GetSidSubAuthority" => (adv_stub_sid_sub as *const ()).addr(),
        "LookupAccountNameW" => (adv_stub_lk_acct_n as *const ()).addr(),
        "LookupAccountSidW" => (adv_stub_lk_acct_s as *const ()).addr(),
        "LookupPrivilegeValueW" => (adv_stub_lk_priv as *const ()).addr(),
        "OpenSCManagerW" => (crate::scm_device_api::advapi32_open_sc_manager_w as *const ()).addr(),
        "OpenServiceW" => (crate::scm_device_api::advapi32_open_service_w as *const ()).addr(),
        "OpenThreadToken" => (adv_stub_open_ttok as *const ()).addr(),
        "QueryServiceStatus" => (crate::scm_device_api::advapi32_query_service_status as *const ()).addr(),
        "QueryServiceStatusEx" => (crate::scm_device_api::advapi32_query_service_status_ex as *const ()).addr(),
        "RegisterEventSourceW" => (adv_stub_reg_ev as *const ()).addr(),
        "ReportEventW" => (adv_stub_rep_ev as *const ()).addr(),
        "StartServiceW" => (crate::scm_device_api::advapi32_start_service_w as *const ()).addr(),
        "RegOpenKeyW" => (advapi32_reg_open_key_w as *const ()).addr(),
        "RegDeleteValueW" => (advapi32_reg_delete_value_w as *const ()).addr(),
        "RegEnumKeyExA" => (advapi32_reg_enum_key_ex_a as *const ()).addr(),
        "EventRegister" => (advapi32_event_register as *const ()).addr(),
        "EventSetInformation" => (advapi32_event_set_information as *const ()).addr(),
        "EventUnregister" => (advapi32_event_unregister as *const ()).addr(),
        "EventWrite" => (advapi32_event_write as *const ()).addr(),
        "CryptEnumProvidersW" => (adv_stub_crypt_enum_prov as *const ()).addr(),
        "CryptExportKey" => (adv_stub_crypt_exp_key as *const ()).addr(),
        "CryptGetProvParam" => (adv_stub_crypt_get_pp as *const ()).addr(),
        "CryptGetUserKey" => (adv_stub_crypt_get_uk as *const ()).addr(),
        "CryptImportKey" => (adv_stub_crypt_imp_key as *const ()).addr(),
        "CryptSetHashParam" => (adv_stub_crypt_set_hp as *const ()).addr(),
        "CryptSignHashW" => (adv_stub_crypt_sign_hw as *const ()).addr(),
        _ => {
            if let Some(va) = crate::token_crypto_wave5c::resolve_token_crypto_wave5c_symbol(name) {
                return Some(va);
            }
            return crate::os_wave5a::resolve_advapi32_wave5a_symbol(name);
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `bcrypt.dll` ---

extern "win64" fn bcrypt_gen_random(
    _alg: u64,
    buf: *mut u8,
    len: u32,
    _flags: u32,
) -> u32 {
    if buf.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    let n = usize::try_from(len).unwrap_or(0);
    if n == 0 {
        return 0;
    }
    // SAFETY: `buf` writable sepanjang `n`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    if sys_getrandom(slice, 0).is_ok() {
        0
    } else {
        0xC000_0001
    }
}

/// resolve_bcrypt_symbol - Resolver modul builtin `bcrypt.dll` (12 simbol).
pub fn resolve_bcrypt_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "BCryptGenRandom" {
        let addr = (bcrypt_gen_random as *const ()).addr();
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    crate::crypto_provider::resolve_bcrypt_wave4c_symbol(name)
        .or_else(|| crate::os_wave5a::resolve_bcrypt_wave5a_symbol(name))
}

// --- `shell32.dll` ---

extern "win64" fn shell32_sh_get_known_folder_path(
    rfid: *const [u8; 16],
    _flags: u32,
    _token: u64,
    path_out: *mut *mut u16,
) -> u32 {
    if rfid.is_null() || path_out.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    // SAFETY: `rfid` menunjuk GUID 16 byte.
    let guid = unsafe { rfid.read() };
    let path_str = if guid == FOLDERID_LOCAL_APP_DATA_LOW {
        r"C:\users\player\AppData\LocalLow"
    } else if guid == FOLDERID_LOCAL_APP_DATA {
        r"C:\users\player\AppData\Local"
    } else if guid == FOLDERID_ROAMING_APP_DATA {
        r"C:\users\player\AppData\Roaming"
    } else {
        r"C:\users\player"
    };
    let wide = utf8_to_utf16le(path_str);
    let byte_len = u64::try_from((wide.len() + 1) * 2).unwrap_or(64);
    let buf = win64_heap_alloc(windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0, 8, byte_len)
        .cast::<u16>();
    if buf.is_null() {
        return 0x8007_000E;
    }
    for (i, &u) in wide.iter().enumerate() {
        // SAFETY: `buf` dialokasikan sepanjang `(wide.len() + 1) * 2` byte.
        unsafe { buf.add(i).write_unaligned(u) };
    }
    // SAFETY: null terminator di akhir buffer.
    unsafe { buf.add(wide.len()).write_unaligned(0) };
    // SAFETY: `path_out` non-null writable 8 byte.
    unsafe { path_out.write(buf) };
    0
}

extern "win64" fn shell32_sh_get_folder_path_w(
    _hwnd: u64,
    csidl: i32,
    _token: u64,
    _flags: u32,
    out: *mut u16,
) -> u32 {
    let base = csidl & 0xFF;
    let path = match base {
        0x1A => r"C:\users\player\AppData\Roaming",
        0x1C => r"C:\users\player\AppData\Local",
        _ => r"C:\users\player",
    };
    let _ = write_wide_out(out, 260, path);
    0
}

extern "win64" fn shell32_sh_get_folder_path_a(
    _hwnd: u64,
    csidl: i32,
    _token: u64,
    _flags: u32,
    out: *mut u8,
) -> u32 {
    let base = csidl & 0xFF;
    let path = match base {
        0x1A => r"C:\users\player\AppData\Roaming",
        0x1C => r"C:\users\player\AppData\Local",
        _ => r"C:\users\player",
    };
    let _ = write_ansi_out(out, 260, path);
    0
}

/// parse_windows_command_line_argv - Mengurai command line sesuai aturan resmi `CommandLineToArgvW`.
///
/// Menangani `argv[0]` tanpa escaping backslash, aturan `2n`/`2n+1` backslash sebelum tanda kutip
/// ganda (`\"`, `\\"`), double-quote `""` di dalam kutipan, serta argumen kosong `""`.
fn parse_windows_command_line_argv(s: &str) -> alloc::vec::Vec<alloc::string::String> {
    let mut parts = alloc::vec::Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let len = bytes.len();

    while i < len && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i >= len {
        parts.push(alloc::string::String::from("app.exe"));
        return parts;
    }

    // `argv[0]`: backslash diperlakukan literal; hanya tanda kutip ganda yang membatasi spasi.
    let mut first = alloc::string::String::new();
    if bytes[i] == b'"' {
        i += 1;
        let start = i;
        while i < len && bytes[i] != b'"' {
            i += 1;
        }
        first.push_str(s.get(start..i).unwrap_or(""));
        if i < len && bytes[i] == b'"' {
            i += 1;
        }
    } else {
        let start = i;
        while i < len && !matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        first.push_str(s.get(start..i).unwrap_or(""));
    }
    parts.push(first);

    // Argumen selanjutnya mengikuti aturan escaping `2n` / `2n+1` backslash Windows CRT.
    loop {
        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let mut arg = alloc::string::String::new();
        let mut in_quote = false;
        while i < len {
            let mut bs = 0usize;
            while i < len && bytes[i] == b'\\' {
                bs += 1;
                i += 1;
            }
            if i < len && bytes[i] == b'"' {
                for _ in 0..(bs / 2) {
                    arg.push('\\');
                }
                if bs % 2 == 1 {
                    arg.push('"');
                } else if in_quote && i + 1 < len && bytes[i + 1] == b'"' {
                    arg.push('"');
                    i += 1;
                } else {
                    in_quote = !in_quote;
                }
                i += 1;
            } else {
                for _ in 0..bs {
                    arg.push('\\');
                }
                if i >= len || (!in_quote && matches!(bytes[i], b' ' | b'\t')) {
                    break;
                }
                if let Some(ch) = s.get(i..).and_then(|rest| rest.chars().next()) {
                    arg.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
        parts.push(arg);
    }
    parts
}

extern "win64" fn shell32_command_line_to_argv_w(
    cmd: *const u16,
    argc_out: *mut i32,
) -> *mut *mut u16 {
    if argc_out.is_null() {
        return core::ptr::null_mut();
    }
    let text = read_wide_bytes(cmd).unwrap_or_default();
    let s = core::str::from_utf8(&text).unwrap_or("app.exe");
    let parts = parse_windows_command_line_argv(s);
    let ptr_table_bytes = u64::try_from(parts.len() * 8).unwrap_or(8);
    let table = win64_heap_alloc(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        8,
        ptr_table_bytes,
    )
    .cast::<*mut u16>();
    if table.is_null() {
        return core::ptr::null_mut();
    }
    for (i, part) in parts.iter().enumerate() {
        let wide = utf8_to_utf16le(part);
        let buf = win64_heap_alloc(
            windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            8,
            u64::try_from((wide.len() + 1) * 2).unwrap_or(2),
        )
        .cast::<u16>();
        if !buf.is_null() {
            for (j, &u) in wide.iter().enumerate() {
                // SAFETY: `j < wide.len()`.
                unsafe { buf.add(j).write_unaligned(u) };
            }
            // SAFETY: null terminator.
            unsafe { buf.add(wide.len()).write_unaligned(0) };
        }
        // SAFETY: `i < parts.len()`.
        unsafe { table.add(i).write(buf) };
    }
    // SAFETY: `argc_out` writable 4 byte.
    unsafe { argc_out.write(i32::try_from(parts.len()).unwrap_or(1)) };
    table
}

define_traced_stub!(sh32_stub_file_op, "shell32.dll", "SHFileOperationW", StubReturnKind::Zero);
define_traced_stub!(sh32_stub_exec, "shell32.dll", "ShellExecuteW", StubReturnKind::Win32Error(120));

/// resolve_shell32_symbol - Resolver modul builtin `shell32.dll`.
pub fn resolve_shell32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let name = match lookup {
        SymbolLookup::Name(n) => n,
        SymbolLookup::Ordinal(_) => return crate::cef_os_wave5b::resolve_shell32_wave5b_symbol(lookup),
    };
    let addr = match name {
        "SHGetKnownFolderPath" => (shell32_sh_get_known_folder_path as *const ()).addr(),
        "SHGetFolderPathW" => (shell32_sh_get_folder_path_w as *const ()).addr(),
        "SHGetFolderPathA" => (shell32_sh_get_folder_path_a as *const ()).addr(),
        "CommandLineToArgvW" => (shell32_command_line_to_argv_w as *const ()).addr(),
        "SHFileOperationW" => (sh32_stub_file_op as *const ()).addr(),
        "ShellExecuteW" => (sh32_stub_exec as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_shell32_wave5b_symbol(lookup),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `shlwapi.dll` (18 simbol) ---

extern "win64" fn shlwapi_path_find_file_name_w(path: *const u16) -> *const u16 {
    if path.is_null() {
        return core::ptr::null();
    }
    let mut last = path;
    for i in 0..4096usize {
        // SAFETY: String UTF-16LE null-terminated.
        let u = unsafe { path.add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        if u == u16::from(b'\\') || u == u16::from(b'/') {
            // SAFETY: Posisi tepat setelah separator.
            last = unsafe { path.add(i + 1) };
        }
    }
    last
}

extern "win64" fn shlwapi_path_find_file_name_a(path: *const u8) -> *const u8 {
    if path.is_null() {
        return core::ptr::null();
    }
    let mut last = path;
    for i in 0..4096usize {
        // SAFETY: String C null-terminated.
        let b = unsafe { path.add(i).read() };
        if b == 0 {
            break;
        }
        if b == b'\\' || b == b'/' {
            // SAFETY: Posisi tepat setelah separator.
            last = unsafe { path.add(i + 1) };
        }
    }
    last
}

extern "win64" fn shlwapi_path_remove_file_spec_w(path: *mut u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let mut last_sep: Option<usize> = None;
    for i in 0..4096usize {
        // SAFETY: String UTF-16LE null-terminated.
        let u = unsafe { path.add(i).read_unaligned() };
        if u == 0 {
            break;
        }
        if u == u16::from(b'\\') || u == u16::from(b'/') {
            last_sep = Some(i);
        }
    }
    if let Some(pos) = last_sep {
        // SAFETY: `pos` berada dalam string `path`.
        unsafe { path.add(pos).write_unaligned(0) };
        return 1;
    }
    0
}

extern "win64" fn shlwapi_path_append_w(path: *mut u16, more: *const u16) -> i32 {
    let Some(base) = read_wide_bytes(path.cast_const()) else {
        return 0;
    };
    let Some(ext) = read_wide_bytes(more) else {
        return 0;
    };
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(&base);
    if !out.is_empty() && !out.ends_with(b"\\") && !out.ends_with(b"/") {
        out.push(b'\\');
    }
    out.extend_from_slice(ext.strip_prefix(b"\\").unwrap_or(&ext));
    let text = core::str::from_utf8(&out).unwrap_or("");
    let _ = write_wide_out(path, 260, text);
    1
}

extern "win64" fn shlwapi_path_append_a(path: *mut u8, more: *const u8) -> i32 {
    let Some(base) = read_ansi_bytes(path.cast_const()) else {
        return 0;
    };
    let Some(ext) = read_ansi_bytes(more) else {
        return 0;
    };
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(&base);
    if !out.is_empty() && !out.ends_with(b"\\") && !out.ends_with(b"/") {
        out.push(b'\\');
    }
    out.extend_from_slice(ext.strip_prefix(b"\\").unwrap_or(&ext));
    let text = core::str::from_utf8(&out).unwrap_or("");
    let _ = write_ansi_out(path, 260, text);
    1
}

extern "win64" fn shlwapi_path_combine_w(dst: *mut u16, dir: *const u16, file: *const u16) -> *mut u16 {
    if dst.is_null() {
        return core::ptr::null_mut();
    }
    let d = read_wide_bytes(dir).unwrap_or_default();
    let f = read_wide_bytes(file).unwrap_or_default();
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(&d);
    if !out.is_empty() && !out.ends_with(b"\\") && !out.ends_with(b"/") && !f.is_empty() {
        out.push(b'\\');
    }
    out.extend_from_slice(f.strip_prefix(b"\\").unwrap_or(&f));
    let text = core::str::from_utf8(&out).unwrap_or("");
    let _ = write_wide_out(dst, 260, text);
    dst
}

extern "win64" fn shlwapi_path_combine_a(dst: *mut u8, dir: *const u8, file: *const u8) -> *mut u8 {
    if dst.is_null() {
        return core::ptr::null_mut();
    }
    let d = read_ansi_bytes(dir).unwrap_or_default();
    let f = read_ansi_bytes(file).unwrap_or_default();
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(&d);
    if !out.is_empty() && !out.ends_with(b"\\") && !out.ends_with(b"/") && !f.is_empty() {
        out.push(b'\\');
    }
    out.extend_from_slice(f.strip_prefix(b"\\").unwrap_or(&f));
    let text = core::str::from_utf8(&out).unwrap_or("");
    let _ = write_ansi_out(dst, 260, text);
    dst
}

extern "win64" fn shlwapi_str_str_ia(haystack: *const u8, needle: *const u8) -> *const u8 {
    let Some(h) = read_ansi_bytes(haystack) else {
        return core::ptr::null();
    };
    let Some(n) = read_ansi_bytes(needle) else {
        return core::ptr::null();
    };
    if n.is_empty() {
        return haystack;
    }
    for i in 0..=h.len().saturating_sub(n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(&n) {
            // SAFETY: `i <= h.len()`.
            return unsafe { haystack.add(i) };
        }
    }
    core::ptr::null()
}

extern "win64" fn shlwapi_str_str_iw(haystack: *const u16, needle: *const u16) -> *const u16 {
    if haystack.is_null() || needle.is_null() {
        return core::ptr::null();
    }
    let mut h_len = 0usize;
    while h_len < 4096 {
        // SAFETY: String UTF-16LE null-terminated.
        if unsafe { haystack.add(h_len).read_unaligned() } == 0 {
            break;
        }
        h_len += 1;
    }
    let mut n_len = 0usize;
    while n_len < 4096 {
        // SAFETY: String UTF-16LE null-terminated.
        if unsafe { needle.add(n_len).read_unaligned() } == 0 {
            break;
        }
        n_len += 1;
    }
    if n_len == 0 {
        return haystack;
    }
    if n_len > h_len {
        return core::ptr::null();
    }
    for i in 0..=(h_len - n_len) {
        let mut matched = true;
        for j in 0..n_len {
            // SAFETY: `i + j < h_len` dan `j < n_len`.
            let hc = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(unsafe {
                haystack.add(i + j).read_unaligned()
            });
            // SAFETY: `j < n_len`.
            let nc = windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(unsafe {
                needle.add(j).read_unaligned()
            });
            if hc != nc {
                matched = false;
                break;
            }
        }
        if matched {
            // SAFETY: `i <= h_len - n_len` adalah indeks code unit UTF-16LE yang valid.
            return unsafe { haystack.add(i) };
        }
    }
    core::ptr::null()
}

define_traced_stub!(shlw_stub_canon, "shlwapi.dll", "PathCanonicalizeW", StubReturnKind::Win32Error(120));
define_traced_stub!(shlw_stub_exists_a, "shlwapi.dll", "PathFileExistsA", StubReturnKind::Zero);
define_traced_stub!(shlw_stub_isdir_w, "shlwapi.dll", "PathIsDirectoryW", StubReturnKind::Zero);
define_traced_stub!(shlw_stub_same_root, "shlwapi.dll", "PathIsSameRootA", StubReturnKind::Zero);
define_traced_stub!(shlw_stub_strip, "shlwapi.dll", "PathStripPathW", StubReturnKind::Zero);
define_traced_stub!(shlw_stub_del_key, "shlwapi.dll", "SHDeleteKeyW", StubReturnKind::Win32Error(2));
define_traced_stub!(shlw_stub_enum_key, "shlwapi.dll", "SHEnumKeyExW", StubReturnKind::Win32Error(259));
define_traced_stub!(shlw_stub_get_val, "shlwapi.dll", "SHGetValueW", StubReturnKind::Win32Error(2));
define_traced_stub!(shlw_stub_rstriw, "shlwapi.dll", "StrRStrIW", StubReturnKind::Zero);

/// resolve_shlwapi_symbol - Resolver modul builtin `shlwapi.dll` (18 simbol).
pub fn resolve_shlwapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let name = match lookup {
        SymbolLookup::Name(n) => n,
        SymbolLookup::Ordinal(_) => return crate::cef_os_wave5b::resolve_shlwapi_wave5b_symbol(lookup),
    };
    let addr = match name {
        "PathFindFileNameW" => (shlwapi_path_find_file_name_w as *const ()).addr(),
        "PathFindFileNameA" => (shlwapi_path_find_file_name_a as *const ()).addr(),
        "PathRemoveFileSpecW" => (shlwapi_path_remove_file_spec_w as *const ()).addr(),
        "PathAppendW" => (shlwapi_path_append_w as *const ()).addr(),
        "PathAppendA" => (shlwapi_path_append_a as *const ()).addr(),
        "PathCombineW" => (shlwapi_path_combine_w as *const ()).addr(),
        "PathCombineA" => (shlwapi_path_combine_a as *const ()).addr(),
        "StrStrIA" => (shlwapi_str_str_ia as *const ()).addr(),
        "StrStrIW" => (shlwapi_str_str_iw as *const ()).addr(),
        "PathCanonicalizeW" => (shlw_stub_canon as *const ()).addr(),
        "PathFileExistsA" => (shlw_stub_exists_a as *const ()).addr(),
        "PathIsDirectoryW" => (shlw_stub_isdir_w as *const ()).addr(),
        "PathIsSameRootA" => (shlw_stub_same_root as *const ()).addr(),
        "PathStripPathW" => (shlw_stub_strip as *const ()).addr(),
        "SHDeleteKeyW" => (shlw_stub_del_key as *const ()).addr(),
        "SHEnumKeyExW" => (shlw_stub_enum_key as *const ()).addr(),
        "SHGetValueW" => (shlw_stub_get_val as *const ()).addr(),
        "StrRStrIW" => (shlw_stub_rstriw as *const ()).addr(),
        _ => {
            return crate::os_wave5a::resolve_shlwapi_wave5a_symbol(name)
                .or_else(|| crate::cef_os_wave5b::resolve_shlwapi_wave5b_symbol(lookup));
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `version.dll` (+3) & `setupapi.dll` (+6) ---

define_traced_stub!(ver_stub_size_w, "version.dll", "GetFileVersionInfoSizeW", StubReturnKind::Zero);
define_traced_stub!(ver_stub_info_w, "version.dll", "GetFileVersionInfoW", StubReturnKind::Zero);
define_traced_stub!(ver_stub_query_w, "version.dll", "VerQueryValueW", StubReturnKind::Zero);

/// resolve_version_wave3a_symbol - Resolver tambahan `version.dll` Wave 3A.
pub fn resolve_version_wave3a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetFileVersionInfoSizeW" => (ver_stub_size_w as *const ()).addr(),
        "GetFileVersionInfoW" => (ver_stub_info_w as *const ()).addr(),
        "VerQueryValueW" => (ver_stub_query_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

extern "win64" fn setupapi_destroy_list(_list: u64) -> i32 {
    1
}

define_traced_stub!(setup_stub_enum_info, "setupapi.dll", "SetupDiEnumDeviceInfo", StubReturnKind::Win32Error(259));
extern "win64" fn setup_stub_class_a(
    _class_guid: u64,
    _enumerator: u64,
    _hwnd_parent: u64,
    _flags: u32,
) -> u64 {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = crate::runtime::traced_stub::log_traced_stub_once(
        "setupapi.dll",
        "SetupDiGetClassDevsA",
        u64::MAX,
        &SEEN,
    );
    u64::MAX
}
define_traced_stub!(setup_stub_inst_id_a, "setupapi.dll", "SetupDiGetDeviceInstanceIdA", StubReturnKind::Win32Error(122));
define_traced_stub!(setup_stub_inst_id_w, "setupapi.dll", "SetupDiGetDeviceInstanceIdW", StubReturnKind::Win32Error(122));
define_traced_stub!(setup_stub_prop_a, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyA", StubReturnKind::Win32Error(13));
define_traced_stub!(setup_stub_prop_w, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyW", StubReturnKind::Win32Error(13));

/// resolve_setupapi_wave3a_symbol - Resolver tambahan `setupapi.dll` Wave 3A.
pub fn resolve_setupapi_wave3a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "SetupDiDestroyDeviceInfoList" => (setupapi_destroy_list as *const ()).addr(),
        "SetupDiEnumDeviceInfo" => (setup_stub_enum_info as *const ()).addr(),
        "SetupDiGetClassDevsA" => (setup_stub_class_a as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdA" => (setup_stub_inst_id_a as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdW" => (setup_stub_inst_id_w as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyA" => (setup_stub_prop_a as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyW" => (setup_stub_prop_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `normaliz.dll` (2) ---

extern "win64" fn normaliz_idn_copy(
    _flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
) -> i32 {
    if src.is_null() {
        return 0;
    }
    let mut len = 0usize;
    if cch_src < 0 {
        while len < 512 {
            // SAFETY: String UTF-16LE null-terminated.
            if unsafe { src.add(len).read_unaligned() } == 0 {
                break;
            }
            len += 1;
        }
        len += 1;
    } else {
        len = usize::try_from(cch_src).unwrap_or(0);
    }
    let needed = i32::try_from(len).unwrap_or(0);
    if dst.is_null() || cch_dst == 0 {
        return needed;
    }
    let n = len.min(usize::try_from(cch_dst.max(0)).unwrap_or(0));
    for i in 0..n {
        // SAFETY: `i < n <= cch_dst`.
        unsafe { dst.add(i).write_unaligned(src.add(i).read_unaligned()) };
    }
    i32::try_from(n).unwrap_or(0)
}

/// resolve_normaliz_symbol - Resolver modul builtin `normaliz.dll`.
pub fn resolve_normaliz_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("IdnToAscii" | "IdnToUnicode") = lookup else {
        return None;
    };
    let addr = (normaliz_idn_copy as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- Stub dingin terinstrumentasi: `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi`, `wldap32` ---

define_traced_stub!(dbg_stub_minidump, "dbghelp.dll", "MiniDumpWriteDump", StubReturnKind::Zero);
/// resolve_dbghelp_symbol - Resolver modul builtin `dbghelp.dll`.
pub fn resolve_dbghelp_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "MiniDumpWriteDump" {
        return Some(VirtualAddress::new(u64::try_from((dbg_stub_minidump as *const ()).addr()).ok()?));
    }
    crate::os_wave5a::resolve_dbghelp_wave5a_symbol(name)
        .or_else(|| crate::cef_os_wave5b::resolve_dbghelp_wave5b_symbol(name))
}

define_traced_stub!(pwr_stub_call, "powrprof.dll", "CallNtPowerInformation", StubReturnKind::NtStatus(0xC000_0002));
/// resolve_powrprof_symbol - Resolver modul builtin `powrprof.dll`.
pub fn resolve_powrprof_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("CallNtPowerInformation") = lookup else {
        return None;
    };
    Some(VirtualAddress::new(u64::try_from((pwr_stub_call as *const ()).addr()).ok()?))
}

define_traced_stub!(wlan_stub_close, "wlanapi.dll", "WlanCloseHandle", StubReturnKind::Zero);
define_traced_stub!(wlan_stub_enum, "wlanapi.dll", "WlanEnumInterfaces", StubReturnKind::Win32Error(120));
define_traced_stub!(wlan_stub_free, "wlanapi.dll", "WlanFreeMemory", StubReturnKind::Zero);
define_traced_stub!(wlan_stub_avail, "wlanapi.dll", "WlanGetAvailableNetworkList", StubReturnKind::Win32Error(120));
define_traced_stub!(wlan_stub_bss, "wlanapi.dll", "WlanGetNetworkBssList", StubReturnKind::Win32Error(120));
define_traced_stub!(wlan_stub_open, "wlanapi.dll", "WlanOpenHandle", StubReturnKind::Win32Error(120));

/// resolve_wlanapi_symbol - Resolver modul builtin `wlanapi.dll`.
pub fn resolve_wlanapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "WlanCloseHandle" => (wlan_stub_close as *const ()).addr(),
        "WlanEnumInterfaces" => (wlan_stub_enum as *const ()).addr(),
        "WlanFreeMemory" => (wlan_stub_free as *const ()).addr(),
        "WlanGetAvailableNetworkList" => (wlan_stub_avail as *const ()).addr(),
        "WlanGetNetworkBssList" => (wlan_stub_bss as *const ()).addr(),
        "WlanOpenHandle" => (wlan_stub_open as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// SockAddrInLayout - Layout ABI `SOCKADDR_IN` IPv4 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrInLayout {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<SockAddrInLayout>() == 16);

/// IpAdapterUnicastAddressLayout - Layout ABI `IP_ADAPTER_UNICAST_ADDRESS_LH` Win64 (64 byte).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IpAdapterUnicastAddressLayout {
    length: u32,
    flags: u32,
    next: u64,
    // `SOCKET_ADDRESS` Win64 berukuran 16 byte (`align(8)`): `lpSockaddr` (8B) + `iSockaddrLength` (4B) + 4B padding.
    sockaddr_ptr: u64,
    sockaddr_len: i32,
    address_pad: u32,
    prefix_origin: u32,
    suffix_origin: u32,
    dad_state: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
    padding0: [u8; 7],
}

const _: () = assert!(core::mem::size_of::<IpAdapterUnicastAddressLayout>() == 64);
const _: () = assert!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, sockaddr_ptr) == 0x10);
const _: () = assert!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, prefix_origin) == 0x20);
const _: () =
    assert!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, on_link_prefix_length) == 0x38);

fn parse_ipv4_octets(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.trim().split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn read_system_dns_ipv4() -> [u8; 4] {
    let Ok(fd) = crate::platform::syscall::sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        b"/etc/resolv.conf\0",
        crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
        0,
    ) else {
        return [127, 0, 0, 1];
    };
    let mut buf = [0u8; 512];
    let n = crate::platform::syscall::sys_read(fd, &mut buf).unwrap_or(0);
    let _ = crate::platform::syscall::sys_close(fd);
    if let Ok(text) = core::str::from_utf8(&buf[..n]) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(ip) = parse_ipv4_octets(rest)
            {
                return ip;
            }
        }
    }
    [127, 0, 0, 1]
}

extern "win64" fn iphlpapi_get_adapters_addresses(
    _family: u32,
    _flags: u32,
    _reserved: u64,
    adapter_addresses: *mut u8,
    size_pointer: *mut u32,
) -> u32 {
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const ADAPTER_HDR_SIZE: usize = 448;
    const UNICAST_OFF: usize = ADAPTER_HDR_SIZE;
    const SOCKADDR_OFF: usize = UNICAST_OFF + core::mem::size_of::<IpAdapterUnicastAddressLayout>();
    const NAME_OFF: usize = SOCKADDR_OFF + core::mem::size_of::<SockAddrInLayout>();
    const FRIENDLY_OFF: usize = NAME_OFF + 16;
    const DNS_OFF: usize = FRIENDLY_OFF + 32;
    const DNS_SOCKADDR_OFF: usize = DNS_OFF + 32;
    const DNS_SUFFIX_OFF: usize = DNS_SOCKADDR_OFF + core::mem::size_of::<SockAddrInLayout>();
    const TOTAL_NEEDED: usize = DNS_SUFFIX_OFF + 4;

    if size_pointer.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let needed_u32 = u32::try_from(TOTAL_NEEDED).unwrap_or(576);
    // SAFETY: `size_pointer` diverifikasi non-null dan readable 4 byte.
    let cap = unsafe { size_pointer.read_unaligned() };
    if adapter_addresses.is_null() || cap < needed_u32 {
        // SAFETY: `size_pointer` diverifikasi non-null dan writable 4 byte.
        unsafe { size_pointer.write_unaligned(needed_u32) };
        return ERROR_BUFFER_OVERFLOW;
    }
    let base_addr = u64::try_from(adapter_addresses.addr()).unwrap_or(0);
    let unicast_addr = base_addr.saturating_add(u64::try_from(UNICAST_OFF).unwrap_or(448));
    let sockaddr_addr = base_addr.saturating_add(u64::try_from(SOCKADDR_OFF).unwrap_or(512));
    let name_addr = base_addr.saturating_add(u64::try_from(NAME_OFF).unwrap_or(528));
    let friendly_addr = base_addr.saturating_add(u64::try_from(FRIENDLY_OFF).unwrap_or(544));
    let dns_addr = base_addr.saturating_add(u64::try_from(DNS_OFF).unwrap_or(576));
    let dns_sockaddr_addr = base_addr.saturating_add(u64::try_from(DNS_SOCKADDR_OFF).unwrap_or(608));
    let dns_suffix_addr = base_addr.saturating_add(u64::try_from(DNS_SUFFIX_OFF).unwrap_or(624));

    // SAFETY: `cap >= TOTAL_NEEDED` menjamin `adapter_addresses` writable sepanjang `TOTAL_NEEDED` byte.
    unsafe {
        core::ptr::write_bytes(adapter_addresses, 0, TOTAL_NEEDED);
        // `IP_ADAPTER_ADDRESSES_LH` field ABI x64:
        // +0x00 Length = 448, +0x04 IfIndex = 1, +0x10 AdapterName, +0x18 FirstUnicastAddress,
        // +0x40 Description, +0x48 FriendlyName, +0x50 PhysicalAddress[6], +0x58 PhysicalAddressLength = 6,
        // +0x60 Mtu = 1500, +0x64 IfType = 6 (Ethernet), +0x68 OperStatus = 1 (IfOperStatusUp),
        // juga tulis +0x64/+0x68 dengan tepat:
        // Verifikasi offset standar Windows x64 `IP_ADAPTER_ADDRESSES_LH`:
        // +0x00 Length(4), +0x04 IfIndex(4), +0x08 Next(8), +0x10 AdapterName(8), +0x18 FirstUnicastAddress(8),
        // +0x20 FirstAnycast(8), +0x28 FirstMulticast(8), +0x30 FirstDnsServer(8), +0x38 DnsSuffix(8),
        // +0x40 Description(8), +0x48 FriendlyName(8), +0x50 PhysicalAddress[8], +0x58 PhysicalAddressLength(4),
        // +0x5C Flags(4), +0x60 Mtu(4), +0x64 OperStatus? (IfType=+0x64, OperStatus=+0x68; beberapa SDK memetakan +0x64=IfType/OperStatus).
        adapter_addresses
            .cast::<u32>()
            .write_unaligned(u32::try_from(ADAPTER_HDR_SIZE).unwrap_or(448));
        adapter_addresses.add(4).cast::<u32>().write_unaligned(1); // IfIndex
        adapter_addresses.add(16).cast::<u64>().write_unaligned(name_addr); // AdapterName
        adapter_addresses.add(24).cast::<u64>().write_unaligned(unicast_addr); // FirstUnicastAddress
        adapter_addresses.add(48).cast::<u64>().write_unaligned(dns_addr); // FirstDnsServerAddress
        adapter_addresses.add(56).cast::<u64>().write_unaligned(dns_suffix_addr); // DnsSuffix (L"")
        adapter_addresses.add(64).cast::<u64>().write_unaligned(friendly_addr); // Description
        adapter_addresses.add(72).cast::<u64>().write_unaligned(friendly_addr); // FriendlyName
        let mac: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        core::ptr::copy_nonoverlapping(mac.as_ptr(), adapter_addresses.add(80), mac.len());
        adapter_addresses.add(88).cast::<u32>().write_unaligned(6); // PhysicalAddressLength
        adapter_addresses.add(96).cast::<u32>().write_unaligned(1500); // Mtu
        adapter_addresses.add(100).cast::<u32>().write_unaligned(6); // IfType = IF_TYPE_ETHERNET_CSMACD
        adapter_addresses.add(104).cast::<u32>().write_unaligned(1); // OperStatus = IfOperStatusUp

        let unicast = IpAdapterUnicastAddressLayout {
            length: u32::try_from(core::mem::size_of::<IpAdapterUnicastAddressLayout>()).unwrap_or(64),
            flags: 0,
            next: 0,
            sockaddr_ptr: sockaddr_addr,
            sockaddr_len: 16,
            address_pad: 0,
            prefix_origin: 1,
            suffix_origin: 1,
            dad_state: 4, // IpDadStatePreferred
            valid_lifetime: 0xFFFF_FFFF,
            preferred_lifetime: 0xFFFF_FFFF,
            lease_lifetime: 0xFFFF_FFFF,
            on_link_prefix_length: 8,
            padding0: [0; 7],
        };
        adapter_addresses
            .add(UNICAST_OFF)
            .cast::<IpAdapterUnicastAddressLayout>()
            .write_unaligned(unicast);

        let sockaddr = SockAddrInLayout {
            sin_family: 2, // AF_INET
            sin_port: 0,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        adapter_addresses
            .add(SOCKADDR_OFF)
            .cast::<SockAddrInLayout>()
            .write_unaligned(sockaddr);

        // `IP_ADAPTER_DNS_SERVER_ADDRESS_XP` (32 byte): Length(4), Reserved(4), Next(8), lpSockaddr(8), iSockaddrLength(4), Pad(4).
        adapter_addresses.add(DNS_OFF).cast::<u32>().write_unaligned(32);
        adapter_addresses
            .add(DNS_OFF + 16)
            .cast::<u64>()
            .write_unaligned(dns_sockaddr_addr);
        adapter_addresses
            .add(DNS_OFF + 24)
            .cast::<i32>()
            .write_unaligned(16);
        let dns_sockaddr = SockAddrInLayout {
            sin_family: 2, // AF_INET
            sin_port: 0,
            sin_addr: read_system_dns_ipv4(),
            sin_zero: [0; 8],
        };
        adapter_addresses
            .add(DNS_SOCKADDR_OFF)
            .cast::<SockAddrInLayout>()
            .write_unaligned(dns_sockaddr);

        let name_bytes = b"eth0\0";
        core::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            adapter_addresses.add(NAME_OFF),
            name_bytes.len(),
        );
        let friendly_w: [u16; 9] = [
            u16::from(b'E'),
            u16::from(b't'),
            u16::from(b'h'),
            u16::from(b'e'),
            u16::from(b'r'),
            u16::from(b'n'),
            u16::from(b'e'),
            u16::from(b't'),
            0,
        ];
        for (idx, &ch) in friendly_w.iter().enumerate() {
            adapter_addresses
                .add(FRIENDLY_OFF + idx * 2)
                .cast::<u16>()
                .write_unaligned(ch);
        }
        size_pointer.write_unaligned(needed_u32);
    }
    0 // ERROR_SUCCESS
}

define_traced_stub!(iphlp_stub_info, "iphlpapi.dll", "GetAdaptersInfo", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_tcp, "iphlpapi.dll", "GetExtendedTcpTable", StubReturnKind::Win32Error(120));
define_traced_stub!(iphlp_stub_udp, "iphlpapi.dll", "GetExtendedUdpTable", StubReturnKind::Win32Error(120));
define_traced_stub!(iphlp_stub_if_entry, "iphlpapi.dll", "GetIfEntry", StubReturnKind::Win32Error(120));
define_traced_stub!(iphlp_stub_if_tbl, "iphlpapi.dll", "GetIfTable", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_iface_info, "iphlpapi.dll", "GetInterfaceInfo", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_ip_addr, "iphlpapi.dll", "GetIpAddrTable", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_ip_fwd, "iphlpapi.dll", "GetIpForwardTable", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_net_params, "iphlpapi.dll", "GetNetworkParams", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_icmp_close, "iphlpapi.dll", "IcmpCloseHandle", StubReturnKind::One);
define_traced_stub!(iphlp_stub_icmp_create, "iphlpapi.dll", "IcmpCreateFile", StubReturnKind::Zero);
define_traced_stub!(iphlp_stub_icmp_send, "iphlpapi.dll", "IcmpSendEcho", StubReturnKind::Zero);
define_traced_stub!(iphlp_stub_send_arp, "iphlpapi.dll", "SendARP", StubReturnKind::Win32Error(120));

/// resolve_iphlpapi_symbol - Resolver modul builtin `iphlpapi.dll`.
pub fn resolve_iphlpapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "GetAdaptersAddresses" => (iphlpapi_get_adapters_addresses as *const ()).addr(),
        "GetAdaptersInfo" => (iphlp_stub_info as *const ()).addr(),
        "GetExtendedTcpTable" => (iphlp_stub_tcp as *const ()).addr(),
        "GetExtendedUdpTable" => (iphlp_stub_udp as *const ()).addr(),
        "GetIfEntry" => (iphlp_stub_if_entry as *const ()).addr(),
        "GetIfTable" => (iphlp_stub_if_tbl as *const ()).addr(),
        "GetInterfaceInfo" => (iphlp_stub_iface_info as *const ()).addr(),
        "GetIpAddrTable" => (iphlp_stub_ip_addr as *const ()).addr(),
        "GetIpForwardTable" => (iphlp_stub_ip_fwd as *const ()).addr(),
        "GetNetworkParams" => (iphlp_stub_net_params as *const ()).addr(),
        "IcmpCloseHandle" => (iphlp_stub_icmp_close as *const ()).addr(),
        "IcmpCreateFile" => (iphlp_stub_icmp_create as *const ()).addr(),
        "IcmpSendEcho" => (iphlp_stub_icmp_send as *const ()).addr(),
        "SendARP" => (iphlp_stub_send_arp as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_iphlpapi_wave5b_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(ldap_ord_14, "wldap32.dll", "#14", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_26, "wldap32.dll", "#26", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_27, "wldap32.dll", "#27", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_41, "wldap32.dll", "#41", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_46, "wldap32.dll", "#46", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_79, "wldap32.dll", "#79", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_117, "wldap32.dll", "#117", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_127, "wldap32.dll", "#127", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_133, "wldap32.dll", "#133", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_142, "wldap32.dll", "#142", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_145, "wldap32.dll", "#145", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_147, "wldap32.dll", "#147", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_167, "wldap32.dll", "#167", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_208, "wldap32.dll", "#208", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_216, "wldap32.dll", "#216", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_22, "wldap32.dll", "#22", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_30, "wldap32.dll", "#30", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_32, "wldap32.dll", "#32", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_33, "wldap32.dll", "#33", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_35, "wldap32.dll", "#35", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_45, "wldap32.dll", "#45", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_50, "wldap32.dll", "#50", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_60, "wldap32.dll", "#60", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_143, "wldap32.dll", "#143", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_200, "wldap32.dll", "#200", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_211, "wldap32.dll", "#211", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_217, "wldap32.dll", "#217", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_301, "wldap32.dll", "#301", StubReturnKind::Zero);

/// resolve_wldap32_symbol - Resolver modul builtin `wldap32.dll` (28 ordinal terinstrumentasi).
pub fn resolve_wldap32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Ordinal(ord) = lookup else {
        return None;
    };
    let addr = match ord {
        14 => (ldap_ord_14 as *const ()).addr(),
        22 => (ldap_ord_22 as *const ()).addr(),
        26 => (ldap_ord_26 as *const ()).addr(),
        27 => (ldap_ord_27 as *const ()).addr(),
        30 => (ldap_ord_30 as *const ()).addr(),
        32 => (ldap_ord_32 as *const ()).addr(),
        33 => (ldap_ord_33 as *const ()).addr(),
        35 => (ldap_ord_35 as *const ()).addr(),
        41 => (ldap_ord_41 as *const ()).addr(),
        45 => (ldap_ord_45 as *const ()).addr(),
        46 => (ldap_ord_46 as *const ()).addr(),
        50 => (ldap_ord_50 as *const ()).addr(),
        60 => (ldap_ord_60 as *const ()).addr(),
        79 => (ldap_ord_79 as *const ()).addr(),
        117 => (ldap_ord_117 as *const ()).addr(),
        127 => (ldap_ord_127 as *const ()).addr(),
        133 => (ldap_ord_133 as *const ()).addr(),
        142 => (ldap_ord_142 as *const ()).addr(),
        143 => (ldap_ord_143 as *const ()).addr(),
        145 => (ldap_ord_145 as *const ()).addr(),
        147 => (ldap_ord_147 as *const ()).addr(),
        167 => (ldap_ord_167 as *const ()).addr(),
        200 => (ldap_ord_200 as *const ()).addr(),
        208 => (ldap_ord_208 as *const ()).addr(),
        211 => (ldap_ord_211 as *const ()).addr(),
        216 => (ldap_ord_216 as *const ()).addr(),
        217 => (ldap_ord_217 as *const ()).addr(),
        301 => (ldap_ord_301 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    #[test]
    fn os_builtins_wave3a_resolve_all_registered_names_and_wldap32_ordinals() {
        let registry = SymbolRegistry::os_core();
        let resolve = |lib: &str, name: &str| match lib {
            "advapi32.dll" => {
                crate::dxvk_support_api::resolve_advapi32_symbol(SymbolLookup::Name(name))
            }
            "version.dll" => {
                crate::dxvk_support_api::resolve_version_symbol(SymbolLookup::Name(name))
            }
            "setupapi.dll" => {
                crate::dxvk_support_api::resolve_setupapi_symbol(SymbolLookup::Name(name))
            }
            "shell32.dll" => resolve_shell32_symbol(SymbolLookup::Name(name)),
            "shlwapi.dll" => resolve_shlwapi_symbol(SymbolLookup::Name(name)),
            "bcrypt.dll" => resolve_bcrypt_symbol(SymbolLookup::Name(name)),
            "normaliz.dll" => resolve_normaliz_symbol(SymbolLookup::Name(name)),
            "dbghelp.dll" => resolve_dbghelp_symbol(SymbolLookup::Name(name)),
            "powrprof.dll" => resolve_powrprof_symbol(SymbolLookup::Name(name)),
            "wlanapi.dll" => resolve_wlanapi_symbol(SymbolLookup::Name(name)),
            "iphlpapi.dll" => resolve_iphlpapi_symbol(SymbolLookup::Name(name)),
            _ => None,
        };
        let mut checked = 0usize;
        for entry in registry.entries() {
            if matches!(
                entry.library,
                "advapi32.dll"
                    | "version.dll"
                    | "setupapi.dll"
                    | "shell32.dll"
                    | "shlwapi.dll"
                    | "bcrypt.dll"
                    | "normaliz.dll"
                    | "dbghelp.dll"
                    | "powrprof.dll"
                    | "wlanapi.dll"
                    | "iphlpapi.dll"
            ) {
                let Some(found) = resolve(entry.library, entry.name) else {
                    panic!("missing {}!{}", entry.library, entry.name);
                };
                assert_ne!(found.as_u64(), 0);
                checked += 1;
            }
        }
        assert!(checked >= 120);
        for ord in registry.ordinal_entries() {
            if ord.library == "wldap32.dll" {
                assert!(
                    resolve_wldap32_symbol(SymbolLookup::Ordinal(ord.ordinal)).is_some(),
                    "missing wldap32.dll!#{}",
                    ord.ordinal
                );
            }
        }
    }

    #[test]
    fn os_builtins_wave3a_registry_bcrypt_shell32_and_shlwapi_behave_correctly() {
        let mut rand_a = [0u8; 32];
        let mut rand_b = [0u8; 32];
        assert_eq!(bcrypt_gen_random(0, rand_a.as_mut_ptr(), 32, 2), 0);
        assert_eq!(bcrypt_gen_random(0, rand_b.as_mut_ptr(), 32, 2), 0);
        assert_ne!(rand_a, rand_b);

        // In-memory registry roundtrip
        let mut hkey = 0u64;
        let sub_w = utf8_to_utf16le(r"Software\ProbeTest\0");
        assert_eq!(
            advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut hkey),
            ERROR_SUCCESS
        );
        assert_ne!(hkey, 0);
        let val_name = utf8_to_utf16le("Count\0");
        let dword_val = 77u32.to_le_bytes();
        assert_eq!(
            advapi32_reg_set_value_ex_w(hkey, val_name.as_ptr(), 0, 4, dword_val.as_ptr(), 4),
            ERROR_SUCCESS
        );
        let mut read_buf = [0u8; 4];
        let mut cb = 4u32;
        assert_eq!(
            advapi32_reg_get_value_w(
                hkey,
                core::ptr::null(),
                val_name.as_ptr(),
                0,
                core::ptr::null_mut(),
                read_buf.as_mut_ptr(),
                &mut cb,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(u32::from_le_bytes(read_buf), 77);
        assert_eq!(
            advapi32_reg_delete_value_a(hkey, c"Count".as_ptr().cast::<u8>()),
            ERROR_SUCCESS
        );

        // SHLWAPI path helpers
        let mut combined = [0u16; 64];
        let dir = utf8_to_utf16le("C:\\dir\0");
        let file = utf8_to_utf16le("app.exe\0");
        let _ = shlwapi_path_combine_w(combined.as_mut_ptr(), dir.as_ptr(), file.as_ptr());
        assert_eq!(
            utf16le_to_utf8(&combined[..14]).as_slice(),
            b"C:\\dir\\app.exe".as_slice()
        );
    }

    #[test]
    fn os_builtins_wave3a_fix_pass_registry_interop_more_data_and_utf16_strstr() {
        // Critical #5: RegCreateKeyExW/RegSetValueExW must be visible to RegOpenKeyExA/RegQueryValueExW/A.
        let mut hkey = 0u64;
        let mut sub_w = utf8_to_utf16le(r"Software\InteropFix");
        sub_w.push(0);
        assert_eq!(
            advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut hkey),
            ERROR_SUCCESS
        );
        let val_w = utf8_to_utf16le("Num\0");
        let payload = 0x1234_5678u32.to_le_bytes();
        assert_eq!(
            advapi32_reg_set_value_ex_w(hkey, val_w.as_ptr(), 0, 4, payload.as_ptr(), 4),
            ERROR_SUCCESS
        );
        // Important #6: RegGetValueW with small buffer returns ERROR_MORE_DATA (234).
        let mut tiny = [0u8; 2];
        let mut cb_tiny = 2u32;
        assert_eq!(
            advapi32_reg_get_value_w(
                hkey,
                core::ptr::null(),
                val_w.as_ptr(),
                0,
                core::ptr::null_mut(),
                tiny.as_mut_ptr(),
                &mut cb_tiny,
            ),
            234
        );
        assert_eq!(cb_tiny, 4);

        let open_a_addr = match crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("RegOpenKeyExA"),
        ) {
            Some(va) => va.as_u64(),
            None => panic!("expected RegOpenKeyExA"),
        };
        let open_a_ptr =
            core::ptr::with_exposed_provenance::<()>(usize::try_from(open_a_addr).unwrap_or(0));
        // SAFETY: Signature matches `RegOpenKeyExA`.
        let reg_open_a: extern "win64" fn(u64, *const u8, u32, u32, *mut u64) -> u32 =
            unsafe { core::mem::transmute(open_a_ptr) };
        let mut hkey_a = 0u64;
        assert_eq!(
            reg_open_a(
                0x8000_0001,
                c"Software\\InteropFix".as_ptr().cast::<u8>(),
                0,
                0,
                &mut hkey_a,
            ),
            ERROR_SUCCESS
        );
        assert_ne!(hkey_a, 0);

        // Critical #6: shlwapi_str_str_iw must return UTF-16 unit index 3, not UTF-8 byte index 6.
        let haystack: [u16; 5] = [0x00E9, 0x00E9, 0x00E9, b'x' as u16, 0];
        let needle: [u16; 2] = [b'x' as u16, 0];
        let found = shlwapi_str_str_iw(haystack.as_ptr(), needle.as_ptr());
        // SAFETY: Both pointers refer to `haystack`.
        let offset = unsafe { found.offset_from(haystack.as_ptr()) };
        assert_eq!(offset, 3);
    }

    #[test]
    fn advapi32_system_function_036_fills_random_bytes_and_handles_null_or_zero() {
        let Some(va) = crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("SystemFunction036"),
        ) else {
            panic!("missing advapi32.dll!SystemFunction036");
        };
        assert_ne!(va.as_u64(), 0);
        let ptr =
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0));
        // SAFETY: ABI Windows `BOOLEAN SystemFunction036(PVOID buf, ULONG len)` (2 parameter).
        let rtl_gen_random: extern "win64" fn(*mut u8, u32) -> u8 =
            unsafe { core::mem::transmute(ptr) };
        assert_eq!(rtl_gen_random(core::ptr::null_mut(), 16), 0);
        assert_eq!(rtl_gen_random(core::ptr::null_mut(), 0), 1);
        let mut buf_a = [0u8; 32];
        let mut buf_b = [0u8; 32];
        assert_eq!(rtl_gen_random(buf_a.as_mut_ptr(), 32), 1);
        assert_eq!(rtl_gen_random(buf_b.as_mut_ptr(), 32), 1);
        assert_ne!(buf_a, buf_b);

        let mut large_a = [0u8; 1024];
        assert_eq!(rtl_gen_random(large_a.as_mut_ptr(), 1024), 1);
        assert!(large_a[512..].iter().any(|&b| b != 0));
    }

    #[test]
    fn fill_random_with_loops_short_reads_retries_eintr_and_rejects_eof_or_error() {
        let mut out = [0u8; 1024];
        let mut step = 0u8;
        let ok = fill_random_with(&mut out, |dst| {
            step = step.saturating_add(1);
            match step {
                1 => {
                    dst[..200].fill(0x11);
                    Ok(200)
                }
                2 => Err(crate::platform::syscall::Errno::EINTR),
                3 => {
                    dst[..300].fill(0x22);
                    Ok(300)
                }
                _ => {
                    let n = dst.len();
                    dst.fill(0x33);
                    Ok(n)
                }
            }
        });
        assert!(ok);
        assert_eq!(step, 4);
        assert!(out[..200].iter().all(|&b| b == 0x11));
        assert!(out[200..500].iter().all(|&b| b == 0x22));
        assert!(out[500..].iter().all(|&b| b == 0x33));

        let mut eof_buf = [0u8; 16];
        assert!(!fill_random_with(&mut eof_buf, |_| Ok(0)));
        assert!(!fill_random_with(&mut eof_buf, |_| Err(crate::platform::syscall::Errno::EAGAIN)));
    }

    #[test]
    fn os_builtins_wave4c_resolves_etw_registry_crypto_stubs_and_12_wldap32_ordinals() {
        for name in [
            "CryptEnumProvidersW",
            "CryptExportKey",
            "CryptGetProvParam",
            "CryptGetUserKey",
            "CryptImportKey",
            "CryptSetHashParam",
            "CryptSignHashW",
            "RegDeleteValueW",
            "RegEnumKeyExA",
            "RegOpenKeyW",
            "EventRegister",
            "EventSetInformation",
            "EventUnregister",
            "EventWrite",
        ] {
            assert!(
                crate::dxvk_support_api::resolve_advapi32_symbol(SymbolLookup::Name(name)).is_some(),
                "missing advapi32.dll!{name}"
            );
        }
        let Some(ev_reg_va) =
            crate::dxvk_support_api::resolve_advapi32_symbol(SymbolLookup::Name("EventRegister"))
        else {
            panic!("missing EventRegister");
        };
        // SAFETY: Signature `EventRegister(LPCGUID, PENABLECALLBACK, PVOID, PREGHANDLE) -> ULONG`.
        unsafe {
            let ev_reg: extern "win64" fn(u64, u64, u64, *mut u64) -> u32 = core::mem::transmute(
                core::ptr::with_exposed_provenance::<()>(usize::try_from(ev_reg_va.as_u64()).unwrap_or(0)),
            );
            let mut reg_handle = 0u64;
            assert_eq!(ev_reg(0, 0, 0, &mut reg_handle), 0);
            assert_ne!(reg_handle, 0);
        }
        for bname in [
            "BCryptOpenAlgorithmProvider",
            "BCryptCloseAlgorithmProvider",
            "BCryptGetProperty",
            "BCryptSetProperty",
            "BCryptCreateHash",
            "BCryptHashData",
            "BCryptFinishHash",
            "BCryptDestroyHash",
            "BCryptGenerateSymmetricKey",
            "BCryptEncrypt",
            "BCryptDestroyKey",
        ] {
            assert!(
                resolve_bcrypt_symbol(SymbolLookup::Name(bname)).is_some(),
                "missing bcrypt.dll!{bname}"
            );
        }
        for ord in [22u16, 30, 32, 33, 35, 45, 50, 60, 143, 200, 211, 217] {
            assert!(
                resolve_wldap32_symbol(SymbolLookup::Ordinal(ord)).is_some(),
                "missing wldap32.dll!#{ord}"
            );
        }
    }

    #[test]
    fn os_builtins_wave3a_convert_sid_to_string_and_get_adapters_addresses_succeed() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = crate::runtime::sync_primitives::FutexLock::new(
            crate::win64_api::tests::make_test_state_for_sibling(),
        );
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let Some(sid_va) = crate::dxvk_support_api::resolve_advapi32_symbol(SymbolLookup::Name(
            "ConvertSidToStringSidW",
        )) else {
            panic!("missing ConvertSidToStringSidW");
        };
        let Some(addr_va) =
            resolve_iphlpapi_symbol(SymbolLookup::Name("GetAdaptersAddresses"))
        else {
            panic!("missing GetAdaptersAddresses");
        };

        // SAFETY: Memanggil fungsi `extern "win64"` yang baru diresolusi.
        unsafe {
            let convert_sid: extern "win64" fn(*const u8, *mut *mut u16) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(sid_va.as_u64()).unwrap_or(0),
                ));
            // SID S-1-5-21-100-200-300-1001
            let mut sid_bytes = [0u8; 28];
            sid_bytes[0] = 1; // Revision
            sid_bytes[1] = 5; // SubAuthorityCount
            sid_bytes[7] = 5; // NT Authority
            sid_bytes[8..12].copy_from_slice(&21u32.to_le_bytes());
            sid_bytes[12..16].copy_from_slice(&100u32.to_le_bytes());
            sid_bytes[16..20].copy_from_slice(&200u32.to_le_bytes());
            sid_bytes[20..24].copy_from_slice(&300u32.to_le_bytes());
            sid_bytes[24..28].copy_from_slice(&1001u32.to_le_bytes());
            let mut out_wstr: *mut u16 = core::ptr::null_mut();
            assert_eq!(convert_sid(sid_bytes.as_ptr(), &mut out_wstr), 1);
            assert!(!out_wstr.is_null());
            let mut units = SmallVec::<[u16; 64]>::new();
            let mut idx = 0usize;
            loop {
                let u = out_wstr.add(idx).read();
                if u == 0 {
                    break;
                }
                units.push(u);
                idx += 1;
            }
            let utf8 = windows_runtime::core::unicode::utf16le_to_utf8(&units);
            assert_eq!(core::str::from_utf8(&utf8).ok(), Some("S-1-5-21-100-200-300-1001"));
            assert_eq!(convert_sid(core::ptr::null(), &mut out_wstr), 0);

            // SID dengan SubAuthorityCount > 15 wajib ditolak dengan ERROR_INVALID_SID (1337).
            let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
                0x1_4000_0000,
                0x7FFF_1000,
                0x7FFF_0000,
            ) {
                Ok(c) => c,
                Err(err) => panic!("ThreadContext failed: {err:?}"),
            };
            let self_ptr = core::ptr::from_mut(&mut thread_ctx);
            thread_ctx.set_host_context_ptr(self_ptr);
            assert_eq!(thread_ctx.install_gs(), Ok(()));
            let mut bad_sid = [0u8; 16];
            bad_sid[0] = 1;
            bad_sid[1] = 16;
            assert_eq!(convert_sid(bad_sid.as_ptr(), &mut out_wstr), 0);
            assert_eq!(crate::win64_api::try_get_current_last_error(), Some(1337));

            // Verifikasi offset ABI `IP_ADAPTER_UNICAST_ADDRESS_LH` Win64 (SOCKET_ADDRESS 16B padded).
            assert_eq!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, prefix_origin), 0x20);
            assert_eq!(
                core::mem::offset_of!(IpAdapterUnicastAddressLayout, on_link_prefix_length),
                0x38
            );

            let get_adapters: extern "win64" fn(u32, u32, u64, *mut u8, *mut u32) -> u32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(addr_va.as_u64()).unwrap_or(0),
                ));
            assert_eq!(get_adapters(0, 0, 0, core::ptr::null_mut(), core::ptr::null_mut()), 87);
            let mut buf_len = 0u32;
            assert_eq!(get_adapters(0, 0, 0, core::ptr::null_mut(), &mut buf_len), 111);
            assert!(buf_len >= 448);
            let mut buf = alloc::vec![0u8; usize::try_from(buf_len).unwrap_or(1024)];
            assert_eq!(get_adapters(0, 0, 0, buf.as_mut_ptr(), &mut buf_len), 0);
            // IfIndex (+4) == 1, FirstUnicastAddress (+24) != 0, IfType (+100) == 6, OperStatus (+104) == 1.
            assert_eq!(u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]), 1);
            let unicast_ptr = u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]);
            assert_ne!(unicast_ptr, 0);
            assert_eq!(u32::from_le_bytes([buf[100], buf[101], buf[102], buf[103]]), 6);
            assert_eq!(u32::from_le_bytes([buf[104], buf[105], buf[106], buf[107]]), 1);
            let dns_srv_ptr = u64::from_le_bytes([
                buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
            ]);
            let dns_suffix_ptr = u64::from_le_bytes([
                buf[56], buf[57], buf[58], buf[59], buf[60], buf[61], buf[62], buf[63],
            ]);
            assert_ne!(dns_srv_ptr, 0);
            assert_ne!(dns_suffix_ptr, 0);
        }
    }

    #[test]
    fn shell32_command_line_to_argv_w_handles_escaped_json_quotes() {
        let cmd = r#""D:\App\browser.exe" --proxy ch-1 "{\"path\":\".\\a.dll\",\"dir\":\"D:\\x\\y\"}" "trail\\" "" plain"#;
        let args = parse_windows_command_line_argv(cmd);
        assert_eq!(
            args,
            alloc::vec![
                r"D:\App\browser.exe",
                "--proxy",
                "ch-1",
                r#"{"path":".\\a.dll","dir":"D:\\x\\y"}"#,
                r"trail\",
                "",
                "plain",
            ]
        );
    }

    #[test]
    fn advapi32_registry_persists_to_disk_and_enumerates_values_and_subkeys() {
        let pid = crate::platform::syscall::sys_getpid();
        let path = alloc::format!("/tmp/win64_reg_test_{pid}.bin");
        let mut path_nul = path.as_bytes().to_vec();
        path_nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &path_nul, 0);

        configure_registry_backing_file(path.as_bytes());
        let mut hkey = 0u64;
        let sub_w = utf8_to_utf16le("Software\\PersistTest\\App\0");
        assert_eq!(
            advapi32_reg_create_key_w(0x8000_0001, sub_w.as_ptr(), &mut hkey),
            ERROR_SUCCESS
        );
        let lang_name = utf8_to_utf16le("Language_h1234\0");
        let lang_val = 2u32.to_le_bytes();
        assert_eq!(
            advapi32_reg_set_value_ex_w(hkey, lang_name.as_ptr(), 0, 4, lang_val.as_ptr(), 4),
            ERROR_SUCCESS
        );

        // Simulasikan restart proses: kosongkan store in-memory lalu muat ulang dari file backing.
        REG_STORE.lock().clear();
        configure_registry_backing_file(path.as_bytes());

        let mut reopened = 0u64;
        assert_eq!(
            advapi32_reg_open_key_ex_w(0x8000_0001, sub_w.as_ptr(), 0, 0, &mut reopened),
            ERROR_SUCCESS
        );
        assert_ne!(reopened, 0);

        // RegQueryInfoKeyW wajib melaporkan 1 value dan max value len = 4.
        let (mut subkeys, mut max_sub, mut max_cls, mut values, mut max_vname, mut max_vlen) =
            (99u32, 99u32, 99u32, 99u32, 99u32, 99u32);
        assert_eq!(
            advapi32_reg_query_info_key_w(
                reopened,
                0,
                0,
                0,
                &mut subkeys,
                &mut max_sub,
                &mut max_cls,
                &mut values,
                &mut max_vname,
                &mut max_vlen,
            ),
            ERROR_SUCCESS
        );
        assert_eq!(values, 1, "RegQueryInfoKeyW must report 1 persisted value");
        assert_eq!(max_vlen, 4);

        // RegEnumValueW wajib mengembalikan nama UTF-16 "Language_h1234" dan data DWORD=2.
        let mut name_buf = [0u16; 64];
        let mut cch = 64u32;
        let mut vtype = 0u32;
        let mut vdata = [0u8; 8];
        let mut vcb = 8u32;
        assert_eq!(
            advapi32_reg_enum_value_w(
                reopened,
                0,
                name_buf.as_mut_ptr(),
                &mut cch,
                0,
                &mut vtype,
                vdata.as_mut_ptr(),
                &mut vcb,
            ),
            ERROR_SUCCESS
        );
        let got_name = utf16le_to_utf8(&name_buf[..usize::try_from(cch).unwrap_or(0)]);
        assert_eq!(got_name.as_slice(), b"Language_h1234");
        assert_eq!(vtype, 4);
        assert_eq!(vcb, 4);
        assert_eq!(&vdata[..4], &lang_val);
        // Index 1 harus mengembalikan ERROR_NO_MORE_ITEMS (259).
        cch = 64;
        assert_eq!(
            advapi32_reg_enum_value_w(
                reopened,
                1,
                name_buf.as_mut_ptr(),
                &mut cch,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            259
        );

        configure_registry_backing_file(b"");
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &path_nul, 0);
    }
}
