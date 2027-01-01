// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin OS Wave 3A (`advapi32` +51, `shell32` 6, `shlwapi` 18, `bcrypt` 1,
//! `version` +3, `setupapi` +6, `normaliz` 2, `wldap32` 16 ordinal, `dbghelp`, `powrprof`,
//! `wlanapi`, `iphlpapi`).

extern crate alloc;

pub(crate) use alloc::vec::Vec;
pub(crate) use core::sync::atomic::{AtomicU64, Ordering};
pub(crate) use portable_executable::{SymbolLookup, VirtualAddress};
pub(crate) use smallvec::SmallVec;
pub(crate) use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

pub(crate) use crate::define_traced_stub;
pub(crate) use crate::runtime::sync_primitives::FutexLock;
pub(crate) use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, sys_close, sys_getrandom,
    sys_openat, sys_read, sys_renameat, sys_write,
};
pub(crate) use crate::runtime::traced_stub::StubReturnKind;
pub(crate) use crate::win32::kernel32::win64_heap_alloc;

/// Handle sintetis modul builtin `shell32.dll`.
pub use crate::win32::handles::BUILTIN_SHELL32_HANDLE;
/// Handle sintetis modul builtin `shlwapi.dll`.
pub use crate::win32::handles::BUILTIN_SHLWAPI_HANDLE;
/// Handle sintetis modul builtin `bcrypt.dll`.
pub use crate::win32::handles::BUILTIN_BCRYPT_HANDLE;
/// Handle sintetis modul builtin `iphlpapi.dll`.
pub use crate::win32::handles::BUILTIN_IPHLPAPI_HANDLE;
/// Handle sintetis modul builtin `wldap32.dll`.
pub use crate::win32::handles::BUILTIN_WLDAP32_HANDLE;
/// Handle sintetis modul builtin `dbghelp.dll`.
pub use crate::win32::handles::BUILTIN_DBGHELP_HANDLE;
/// Handle sintetis modul builtin `powrprof.dll`.
pub use crate::win32::handles::BUILTIN_POWRPROF_HANDLE;
/// Handle sintetis modul builtin `normaliz.dll`.
pub use crate::win32::handles::BUILTIN_NORMALIZ_HANDLE;
/// Handle sintetis modul builtin `wlanapi.dll`.
pub use crate::win32::handles::BUILTIN_WLANAPI_HANDLE;

pub(crate) const ERROR_SUCCESS: u32 = 0;
pub(crate) const ERROR_FILE_NOT_FOUND: u32 = 2;
pub(crate) const ERROR_MORE_DATA: u32 = 234;

/// GUID `FOLDERID_LocalAppDataLow` (`{A520A1A4-1780-4FF6-BD18-167343C5AF16}`).
pub const FOLDERID_LOCAL_APP_DATA_LOW: [u8; 16] = [
    0xA4, 0xA1, 0x20, 0xA5, 0x80, 0x17, 0xF6, 0x4F, 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16,
];
/// GUID `FOLDERID_LocalAppData` (`{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}`).
pub(crate) const FOLDERID_LOCAL_APP_DATA: [u8; 16] = [
    0x85, 0x27, 0xB3, 0xF1, 0xBA, 0x6F, 0xCF, 0x4F, 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91,
];
/// GUID `FOLDERID_RoamingAppData` (`{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}`).
pub(crate) const FOLDERID_ROAMING_APP_DATA: [u8; 16] = [
    0xDB, 0x85, 0xB6, 0x3E, 0xF9, 0x65, 0xF6, 0x4C, 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D,
];

// --- Registry In-Memory Sederhana untuk `advapi32.dll` & `shlwapi.dll` ---

pub(crate) struct RegValue {
    pub(super) name: Vec<u8>,
    pub(super) value_type: u32,
    pub(super) data: Vec<u8>,
}

pub(crate) struct RegKeyNode {
    pub(super) handle: u64,
    pub(super) path_lower: Vec<u8>,
    pub(super) values: Vec<RegValue>,
}

pub(crate) const REG_MAGIC: &[u8; 8] = b"W64R0001";
pub(crate) const ERROR_NO_MORE_ITEMS: u32 = 259;

pub(crate) static NEXT_HKEY: AtomicU64 = AtomicU64::new(0x9000_0001);
pub(crate) static REG_STORE: FutexLock<Vec<RegKeyNode>> = FutexLock::new(Vec::new());
pub(crate) static REG_BACKING_PATH: FutexLock<Vec<u8>> = FutexLock::new(Vec::new());

pub(crate) fn read_u32_cursor(buf: &[u8], cursor: &mut usize) -> Option<u32> {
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

pub(crate) fn persist_reg_store_snapshot(store: &[RegKeyNode]) {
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

pub(crate) fn read_wide_bytes(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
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

pub(crate) fn read_ansi_bytes(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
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

pub(crate) fn write_wide_out(dst: *mut u16, cap: u32, text: &str) -> u32 {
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

pub(crate) fn write_ansi_out(dst: *mut u8, cap: u32, text: &str) -> u32 {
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

pub(crate) fn reg_key_path(parent: u64, subkey: &[u8]) -> Vec<u8> {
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

pub(crate) fn reg_create_key_inner(parent: u64, subkey: &[u8]) -> u64 {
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

pub(crate) const HKEY_VIRTUAL_VC_RUNTIMES_X64: u64 = 0x8FFE_0001;

fn virtual_vc_runtime_value(name: &[u8]) -> Option<(u32, [u8; 4])> {
    const REG_DWORD: u32 = 4;
    if name.eq_ignore_ascii_case(b"Installed") {
        Some((REG_DWORD, 1u32.to_le_bytes()))
    } else if name.eq_ignore_ascii_case(b"Major") {
        Some((REG_DWORD, 14u32.to_le_bytes()))
    } else if name.eq_ignore_ascii_case(b"Minor") {
        Some((REG_DWORD, 40u32.to_le_bytes()))
    } else if name.eq_ignore_ascii_case(b"Bld") {
        Some((REG_DWORD, 33810u32.to_le_bytes()))
    } else {
        None
    }
}

pub(crate) fn reg_open_key_inner(parent: u64, subkey: &[u8]) -> Option<u64> {
    if (parent == 0x8000_0002 || parent == 0xFFFF_FFFF_8000_0002)
        && (subkey.eq_ignore_ascii_case(b"software\\microsoft\\visualstudio\\14.0\\vc\\runtimes\\x64")
            || subkey.eq_ignore_ascii_case(
                b"software\\wow6432node\\microsoft\\visualstudio\\14.0\\vc\\runtimes\\x64",
            ))
    {
        return Some(HKEY_VIRTUAL_VC_RUNTIMES_X64);
    }
    let path = reg_key_path(parent, subkey);
    let store = REG_STORE.lock();
    store
        .iter()
        .find(|n| n.path_lower == path)
        .map(|n| n.handle)
}

pub(crate) extern "win64" fn advapi32_reg_create_key_ex_w(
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

pub(crate) extern "win64" fn advapi32_reg_create_key_w(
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

pub(crate) extern "win64" fn advapi32_reg_open_key_ex_w(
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

pub(crate) extern "win64" fn advapi32_reg_set_value_ex_w(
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

pub(crate) extern "win64" fn advapi32_reg_set_value_ex_a(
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

pub(crate) extern "win64" fn advapi32_reg_get_value_w(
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
    if target_handle == HKEY_VIRTUAL_VC_RUNTIMES_X64 {
        let Some((vtype, bytes)) = virtual_vc_runtime_value(&name) else {
            return ERROR_FILE_NOT_FOUND;
        };
        if !type_out.is_null() {
            // SAFETY: writable 4 byte.
            unsafe { type_out.write(vtype) };
        }
        if !cb_data.is_null() {
            // SAFETY: `cb_data` non-null readable/writable 4 byte.
            let cap = unsafe { cb_data.read() };
            // SAFETY: `cb_data` non-null writable 4 byte.
            unsafe { cb_data.write(4) };
            if !data_out.is_null() {
                if cap >= 4 {
                    // SAFETY: `cap >= 4`.
                    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), data_out, 4) };
                } else {
                    return ERROR_MORE_DATA;
                }
            }
        }
        return ERROR_SUCCESS;
    }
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

/// nt_reg_open_or_create - Membuka atau membuat key pada `REG_STORE` berdasarkan path lowercase (`hklm\...`).
pub(crate) fn nt_reg_open_or_create(path_lower: &[u8], create: bool) -> Option<(u64, bool)> {
    let mut store = REG_STORE.lock();
    if let Some(existing) = store.iter().find(|n| n.path_lower == path_lower) {
        return Some((existing.handle, false));
    }
    if !create {
        return None;
    }
    let handle = NEXT_HKEY.fetch_add(1, Ordering::Relaxed);
    store.push(RegKeyNode {
        handle,
        path_lower: path_lower.to_vec(),
        values: Vec::new(),
    });
    persist_reg_store_snapshot(&store);
    Some((handle, true))
}

/// nt_reg_path_for_id - Mengembalikan salinan path lowercase untuk key ID `advapi32::registry_store`.
pub(crate) fn nt_reg_path_for_id(key_id: u64) -> Option<Vec<u8>> {
    REG_STORE
        .lock()
        .iter()
        .find(|n| n.handle == key_id)
        .map(|n| n.path_lower.clone())
}

/// nt_reg_delete_key - Menghapus key dari `REG_STORE` berdasarkan key ID.
pub(crate) fn nt_reg_delete_key(key_id: u64) {
    let mut store = REG_STORE.lock();
    let before = store.len();
    store.retain(|n| n.handle != key_id);
    if store.len() != before {
        persist_reg_store_snapshot(&store);
    }
}

/// nt_reg_query_key_counts - Mengembalikan `(subkey_count, value_count)` untuk key ID.
pub(crate) fn nt_reg_query_key_counts(key_id: u64) -> Option<(u32, u32)> {
    let store = REG_STORE.lock();
    let node = store.iter().find(|n| n.handle == key_id)?;
    let mut prefix = node.path_lower.clone();
    prefix.push(b'\\');
    let mut subkeys = 0u32;
    for other in store.iter() {
        if let Some(rest) = other.path_lower.strip_prefix(prefix.as_slice())
            && !rest.is_empty()
            && !rest.contains(&b'\\')
        {
            subkeys = subkeys.saturating_add(1);
        }
    }
    Some((subkeys, u32::try_from(node.values.len()).unwrap_or(0)))
}

/// nt_reg_enumerate_subkey - Mengembalikan nama subkey langsung ke-`index`.
pub(crate) fn nt_reg_enumerate_subkey(key_id: u64, index: u32) -> Option<Vec<u8>> {
    let store = REG_STORE.lock();
    let node = store.iter().find(|n| n.handle == key_id)?;
    let mut prefix = node.path_lower.clone();
    prefix.push(b'\\');
    let mut cur = 0u32;
    for other in store.iter() {
        if let Some(rest) = other.path_lower.strip_prefix(prefix.as_slice())
            && !rest.is_empty()
            && !rest.contains(&b'\\')
        {
            if cur == index {
                return Some(rest.to_vec());
            }
            cur = cur.saturating_add(1);
        }
    }
    None
}

/// nt_reg_query_value - Membaca `(type, data)` sebuah value registry secara case-insensitive.
pub(crate) fn nt_reg_query_value(key_id: u64, value_name: &[u8]) -> Option<(u32, Vec<u8>)> {
    let store = REG_STORE.lock();
    let node = store.iter().find(|n| n.handle == key_id)?;
    let val = node
        .values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(value_name))?;
    Some((val.value_type, val.data.clone()))
}

/// nt_reg_set_value - Menyimpan atau memperbarui value registry pada key ID.
pub(crate) fn nt_reg_set_value(key_id: u64, value_name: &[u8], val_type: u32, data: &[u8]) {
    let mut store = REG_STORE.lock();
    let Some(node) = store.iter_mut().find(|n| n.handle == key_id) else {
        return;
    };
    if let Some(val) = node
        .values
        .iter_mut()
        .find(|v| v.name.eq_ignore_ascii_case(value_name))
    {
        val.value_type = val_type;
        val.data.clear();
        val.data.extend_from_slice(data);
    } else {
        node.values.push(RegValue {
            name: value_name.to_vec(),
            value_type: val_type,
            data: data.to_vec(),
        });
    }
    persist_reg_store_snapshot(&store);
}

