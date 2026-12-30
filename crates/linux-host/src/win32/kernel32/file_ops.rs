// Copyright (c) budicuy by dolphin developer 2026
//! Operasi berkas tambahan (`MoveFile*`, `ReplaceFileW`, `CopyFileW`, `GetDiskFreeSpace*`, `GetFullPathNameA`).

use smallvec::SmallVec;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use super::*;
use crate::platform::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_CREAT, O_PATH, O_RDONLY, O_TRUNC, O_WRONLY, sys_symlinkat, sys_close, sys_openat, sys_read, sys_renameat, sys_unlinkat,
    sys_write,
};

pub(super) fn read_ansi_bytes(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u8; 256]>::new();
    for offset in 0..MAX_ANSI_PATH_BYTES {
        // SAFETY: Pembacaan berhenti pada byte terminator `\0` atau batas `MAX_ANSI_PATH_BYTES`.
        let byte = unsafe { *ptr.add(offset) };
        if byte == 0 {
            return Some(out);
        }
        out.push(byte);
    }
    None
}

pub(super) fn ansi_to_wide_nul(ansi: &[u8]) -> SmallVec<[u16; 128]> {
    let text = core::str::from_utf8(ansi).unwrap_or("");
    let mut wide = utf8_to_utf16le(text);
    wide.push(0);
    wide
}

pub(super) fn translate_str_to_host_existing_nul(text: &str) -> SmallVec<[u8; 256]> {
    let host_path = with_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .resolve_existing_path(text)
            .or_else(|_| state.module_loader.filesystem().resolve_path_for_create(text))
    })
    .and_then(Result::ok);
    let mut nul = SmallVec::<[u8; 256]>::new();
    match host_path {
        Some(resolved) => nul.extend_from_slice(&resolved),
        None => nul.extend_from_slice(text.as_bytes()),
    }
    if nul.last() != Some(&0) {
        nul.push(0);
    }
    nul
}

pub(super) fn translate_str_to_host_dest_nul(text: &str) -> SmallVec<[u8; 256]> {
    let host_path = with_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .resolve_path_for_create(text)
    })
    .and_then(Result::ok);
    let mut nul = SmallVec::<[u8; 256]>::new();
    match host_path {
        Some(resolved) => nul.extend_from_slice(&resolved),
        None => nul.extend_from_slice(text.as_bytes()),
    }
    if nul.last() != Some(&0) {
        nul.push(0);
    }
    nul
}

pub(super) fn translate_to_host_nul(ansi: &[u8]) -> Option<SmallVec<[u8; 256]>> {
    let text = core::str::from_utf8(ansi).ok()?;
    Some(translate_str_to_host_existing_nul(text))
}

pub(super) fn host_path_exists(path_nul: &[u8]) -> bool {
    match sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_PATH | O_CLOEXEC, 0) {
        Ok(fd) => {
            let _ = sys_close(fd);
            true
        }
        Err(_) => false,
    }
}

pub(super) fn copy_host_file(src_nul: &[u8], dst_nul: &[u8]) -> Result<(), Errno> {
    let src_fd = sys_openat(FileDescriptor::AT_FDCWD, src_nul, O_RDONLY | O_CLOEXEC, 0)?;
    let dst_fd = match sys_openat(
        FileDescriptor::AT_FDCWD,
        dst_nul,
        O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC,
        0o644,
    ) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = sys_close(src_fd);
            return Err(err);
        }
    };
    let mut buf = [0u8; 8192];
    let mut result = Ok(());
    loop {
        match sys_read(src_fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut written = 0usize;
                while written < n {
                    match sys_write(dst_fd, &buf[written..n]) {
                        Ok(0) => {
                            result = Err(Errno(5)); // EIO
                            break;
                        }
                        Ok(w) => written = written.saturating_add(w),
                        Err(err) => {
                            result = Err(err);
                            break;
                        }
                    }
                }
                if result.is_err() {
                    break;
                }
            }
            Err(err) => {
                result = Err(err);
                break;
            }
        }
    }
    let _ = sys_close(dst_fd);
    let _ = sys_close(src_fd);
    result
}

pub(super) fn rename_or_copy_host_file(src_nul: &[u8], dst_nul: &[u8], allow_copy: bool) -> Result<(), Errno> {
    match sys_renameat(
        FileDescriptor::AT_FDCWD,
        src_nul,
        FileDescriptor::AT_FDCWD,
        dst_nul,
    ) {
        Ok(()) => Ok(()),
        Err(Errno(18)) if allow_copy => {
            copy_host_file(src_nul, dst_nul)?;
            sys_unlinkat(FileDescriptor::AT_FDCWD, src_nul, 0)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn win32_err_from_errno(err: Errno) -> u32 {
    match err.0 {
        2 => ERROR_FILE_NOT_FOUND,
        13 => ERROR_ACCESS_DENIED,
        17 => ERROR_ALREADY_EXISTS,
        _ => ERROR_INVALID_PARAMETER,
    }
}


// --- File, Path, Move, Lock, Disk, Map (14 simbol) ---

pub(super) extern "win64" fn k32_delete_file_a(path_ptr: *const u8) -> i32 {
    let Some(ansi) = read_ansi_bytes(path_ptr) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let wide = ansi_to_wide_nul(&ansi);
    let ret = win64_delete_file_w(wide.as_ptr());
    trace_named_call("kernel32.dll", "DeleteFileA", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) fn move_utf8_paths(src_utf8: &str, dst_utf8: Option<&str>, flags: u32) -> i32 {
    if src_utf8.is_empty() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let src_nul = translate_str_to_host_existing_nul(src_utf8);
    let Some(dst_str) = dst_utf8.filter(|s| !s.is_empty()) else {
        if (flags & MOVEFILE_DELAY_UNTIL_REBOOT) != 0 {
            return 1;
        }
        return match sys_unlinkat(FileDescriptor::AT_FDCWD, &src_nul, 0) {
            Ok(()) => 1,
            Err(err) => {
                set_current_last_error(win32_err_from_errno(err));
                0
            }
        };
    };
    let dst_nul = translate_str_to_host_dest_nul(dst_str);
    if (flags & MOVEFILE_REPLACE_EXISTING) == 0 && host_path_exists(&dst_nul) {
        set_current_last_error(ERROR_ALREADY_EXISTS);
        return 0;
    }
    let allow_copy = (flags & MOVEFILE_COPY_ALLOWED) != 0;
    match rename_or_copy_host_file(&src_nul, &dst_nul, allow_copy) {
        Ok(()) => 1,
        Err(err) => {
            set_current_last_error(win32_err_from_errno(err));
            0
        }
    }
}

pub(super) extern "win64" fn k32_move_file_ex_a(existing_ptr: *const u8, new_ptr: *const u8, flags: u32) -> i32 {
    let Some(src_ansi) = read_ansi_bytes(existing_ptr) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(src_str) = core::str::from_utf8(&src_ansi) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let dst_ansi = read_ansi_bytes(new_ptr);
    let dst_str = dst_ansi.as_deref().and_then(|b| core::str::from_utf8(b).ok());
    let ret = move_utf8_paths(src_str, dst_str, flags);
    trace_named_call("kernel32.dll", "MoveFileExA", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn k32_move_file_a(existing_ptr: *const u8, new_ptr: *const u8) -> i32 {
    k32_move_file_ex_a(existing_ptr, new_ptr, MOVEFILE_COPY_ALLOWED)
}

/// k32_move_file_ex_w - Memindahkan atau mengganti nama berkas UTF-16 secara atomik.
///
/// # Parameters
/// - `existing_ptr`: Path sumber UTF-16LE null-terminated.
/// - `new_ptr`: Path tujuan UTF-16LE null-terminated (boleh null bila `MOVEFILE_DELAY_UNTIL_REBOOT`).
/// - `flags`: Bitmask `MOVEFILE_REPLACE_EXISTING` (`0x1`), `MOVEFILE_COPY_ALLOWED` (`0x2`), dsb.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) dengan kode error Win32 di `GetLastError`.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!MoveFileExW`.
pub(crate) extern "win64" fn k32_move_file_ex_w(
    existing_ptr: *const u16,
    new_ptr: *const u16,
    flags: u32,
) -> i32 {
    let Some(src_bytes) = read_wide_c_str(existing_ptr) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "MoveFileExW", 0);
        return 0;
    };
    let Ok(src_utf8) = core::str::from_utf8(&src_bytes) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "MoveFileExW", 0);
        return 0;
    };
    let dst_bytes = read_wide_c_str(new_ptr);
    let dst_utf8 = dst_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let ret = move_utf8_paths(src_utf8, dst_utf8, flags);
    trace_named_call("kernel32.dll", "MoveFileExW", u64::try_from(ret).unwrap_or(0));
    ret
}

/// k32_move_file_w - Memindahkan berkas UTF-16 tanpa menimpa tujuan yang sudah ada.
///
/// # Parameters
/// - `existing_ptr`: Path sumber UTF-16LE null-terminated.
/// - `new_ptr`: Path tujuan UTF-16LE null-terminated.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) bila gagal (mis. `ERROR_ALREADY_EXISTS`).
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!MoveFileW`.
pub(crate) extern "win64" fn k32_move_file_w(existing_ptr: *const u16, new_ptr: *const u16) -> i32 {
    k32_move_file_ex_w(existing_ptr, new_ptr, MOVEFILE_COPY_ALLOWED)
}

/// k32_replace_file_w - Mengganti satu berkas dengan berkas lain secara atomik dengan backup opsional.
///
/// # Parameters
/// - `replaced_ptr`: Path berkas target yang akan diganti.
/// - `replacement_ptr`: Path berkas baru pengganti.
/// - `backup_ptr`: Path backup opsional untuk berkas lama (boleh null).
/// - `_flags`, `_exclude`, `_reserved`: Parameter opsional Win32.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) dengan `SetLastError`.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!ReplaceFileW`.
pub(crate) extern "win64" fn k32_replace_file_w(
    replaced_ptr: *const u16,
    replacement_ptr: *const u16,
    backup_ptr: *const u16,
    _flags: u32,
    _exclude: u64,
    _reserved: u64,
) -> i32 {
    let (Some(dst_bytes), Some(src_bytes)) =
        (read_wide_c_str(replaced_ptr), read_wide_c_str(replacement_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    };
    let (Ok(dst_utf8), Ok(src_utf8)) = (
        core::str::from_utf8(&dst_bytes),
        core::str::from_utf8(&src_bytes),
    ) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    };
    if dst_utf8.is_empty() || src_utf8.is_empty() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    }
    let src_nul = translate_str_to_host_existing_nul(src_utf8);
    let dst_nul = translate_str_to_host_dest_nul(dst_utf8);
    if !host_path_exists(&src_nul) {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    }
    if let Some(bak_bytes) = read_wide_c_str(backup_ptr)
        && let Ok(bak_utf8) = core::str::from_utf8(&bak_bytes)
        && !bak_utf8.is_empty()
        && host_path_exists(&dst_nul)
    {
        let bak_nul = translate_str_to_host_dest_nul(bak_utf8);
        let _ = rename_or_copy_host_file(&dst_nul, &bak_nul, true);
    }
    let ret = match rename_or_copy_host_file(&src_nul, &dst_nul, true) {
        Ok(()) => 1,
        Err(err) => {
            set_current_last_error(win32_err_from_errno(err));
            0
        }
    };
    trace_named_call("kernel32.dll", "ReplaceFileW", u64::try_from(ret).unwrap_or(0));
    ret
}

/// k32_replace_file_a - Wrapper ANSI `ReplaceFileA` yang meneruskan ke `ReplaceFileW`.
pub(crate) extern "win64" fn k32_replace_file_a(
    replaced_ptr: *const u8,
    replacement_ptr: *const u8,
    backup_ptr: *const u8,
    flags: u32,
    exclude: u64,
    reserved: u64,
) -> i32 {
    let (Some(dst_ansi), Some(src_ansi)) =
        (read_ansi_bytes(replaced_ptr), read_ansi_bytes(replacement_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileA", 0);
        return 0;
    };
    let dst_w = ansi_to_wide_nul(&dst_ansi);
    let src_w = ansi_to_wide_nul(&src_ansi);
    let bak_w = read_ansi_bytes(backup_ptr).map(|b| ansi_to_wide_nul(&b));
    let bak_ptr = bak_w.as_ref().map_or(core::ptr::null(), |b| b.as_ptr());
    let ret = k32_replace_file_w(dst_w.as_ptr(), src_w.as_ptr(), bak_ptr, flags, exclude, reserved);
    trace_named_call("kernel32.dll", "ReplaceFileA", u64::try_from(ret).unwrap_or(0));
    ret
}

fn read_wide_slice(ptr: *const u16) -> Option<SmallVec<[u16; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u16; 256]>::new();
    for offset in 0..32_767usize {
        // SAFETY: Pemanggil Win32 menjamin `ptr` null-terminated UTF-16LE.
        let ch = unsafe { ptr.add(offset).read_unaligned() };
        if ch == 0 {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

/// k32_path_cch_combine_ex - Implementasi ABI Win64 untuk `PathCchCombineEx`.
pub(crate) extern "win64" fn k32_path_cch_combine_ex(
    out_ptr: *mut u16,
    out_len: u64,
    base_ptr: *const u16,
    more_ptr: *const u16,
    flags: u32,
) -> u32 {
    if out_ptr.is_null() || out_len == 0 {
        return windows_runtime::core::path_cch::E_INVALIDARG;
    }
    let Ok(cap) = usize::try_from(out_len) else {
        return windows_runtime::core::path_cch::E_INVALIDARG;
    };
    if cap > (isize::MAX as usize) / 2 {
        return windows_runtime::core::path_cch::E_INVALIDARG;
    }
    let base = read_wide_slice(base_ptr);
    let more = read_wide_slice(more_ptr);
    // SAFETY: `out_ptr` non-null, `cap * 2 <= isize::MAX`, dan pemanggil menjamin kapasitas `cap` elemen `u16`.
    let out = unsafe { core::slice::from_raw_parts_mut(out_ptr, cap) };
    let hr = windows_runtime::core::path_cch::path_cch_combine_ex(
        out,
        base.as_deref(),
        more.as_deref(),
        flags,
    );
    trace_named_call("kernel32.dll", "PathCchCombineEx", u64::from(hr));
    hr
}

/// k32_path_cch_remove_file_spec - Implementasi ABI Win64 untuk `PathCchRemoveFileSpec`.
pub(crate) extern "win64" fn k32_path_cch_remove_file_spec(
    buf_ptr: *mut u16,
    buf_len: u64,
) -> u32 {
    if buf_ptr.is_null() || buf_len == 0 {
        return windows_runtime::core::path_cch::E_INVALIDARG;
    }
    let Ok(cap) = usize::try_from(buf_len) else {
        return windows_runtime::core::path_cch::E_INVALIDARG;
    };
    if cap > (isize::MAX as usize) / 2 {
        return windows_runtime::core::path_cch::E_INVALIDARG;
    }
    // SAFETY: `buf_ptr` non-null, `cap * 2 <= isize::MAX`, dan pemanggil menjamin kapasitas `cap` elemen `u16`.
    let buf = unsafe { core::slice::from_raw_parts_mut(buf_ptr, cap) };
    let hr = windows_runtime::core::path_cch::path_cch_remove_file_spec(buf);
    trace_named_call("kernel32.dll", "PathCchRemoveFileSpec", u64::from(hr));
    hr
}

/// k32_copy_file_w - Menyalin isi berkas UTF-16 dari sumber ke tujuan.
///
/// # Parameters
/// - `existing_ptr`: Path sumber UTF-16LE null-terminated.
/// - `new_ptr`: Path tujuan UTF-16LE null-terminated.
/// - `fail_if_exists`: Non-nol untuk gagal dengan `ERROR_FILE_EXISTS` (80) bila tujuan sudah ada.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) dengan `SetLastError`.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!CopyFileW`.
pub(crate) extern "win64" fn k32_copy_file_w(
    existing_ptr: *const u16,
    new_ptr: *const u16,
    fail_if_exists: i32,
) -> i32 {
    let (Some(src_bytes), Some(dst_bytes)) =
        (read_wide_c_str(existing_ptr), read_wide_c_str(new_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    };
    let (Ok(src_utf8), Ok(dst_utf8)) = (
        core::str::from_utf8(&src_bytes),
        core::str::from_utf8(&dst_bytes),
    ) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    };
    if src_utf8.is_empty() || dst_utf8.is_empty() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    }
    let src_nul = translate_str_to_host_existing_nul(src_utf8);
    let dst_nul = translate_str_to_host_dest_nul(dst_utf8);
    if fail_if_exists != 0 && host_path_exists(&dst_nul) {
        set_current_last_error(ERROR_FILE_EXISTS);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    }
    if src_nul == dst_nul {
        trace_named_call("kernel32.dll", "CopyFileW", 1);
        return 1;
    }
    let ret = match copy_host_file(&src_nul, &dst_nul) {
        Ok(()) => 1,
        Err(err) => {
            set_current_last_error(win32_err_from_errno(err));
            0
        }
    };
    trace_named_call("kernel32.dll", "CopyFileW", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn k32_get_full_path_name_a(
    file_name: *const u8,
    buffer_len: u32,
    buffer: *mut u8,
    file_part: *mut *mut u8,
) -> u32 {
    let Some(ansi) = read_ansi_bytes(file_name) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let wide_in = ansi_to_wide_nul(&ansi);
    let mut wide_out = [0u16; 260];
    let wide_len = k32_get_full_path_name_w(
        wide_in.as_ptr(),
        u32::try_from(wide_out.len()).unwrap_or(260),
        wide_out.as_mut_ptr(),
        core::ptr::null_mut(),
    );
    if wide_len == 0 {
        return 0;
    }
    let utf8 = utf16le_to_utf8(&wide_out[..usize::try_from(wide_len).unwrap_or(0).min(wide_out.len())]);
    let needed = u32::try_from(utf8.len()).unwrap_or(0);
    if buffer.is_null() || buffer_len <= needed {
        return needed.saturating_add(1);
    }
    // SAFETY: `buffer` memiliki kapasitas minimal `utf8.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(utf8.as_ptr(), buffer, utf8.len());
        *buffer.add(utf8.len()) = 0;
        if !file_part.is_null() {
            let last_sep = utf8.iter().rposition(|&b| b == b'\\' || b == b'/');
            let off = last_sep.map_or(0, |p| p + 1);
            *file_part = buffer.add(off);
        }
    }
    trace_named_call("kernel32.dll", "GetFullPathNameA", u64::from(needed));
    needed
}

pub(super) extern "win64" fn k32_get_temp_path_a(buffer_len: u32, buffer: *mut u8) -> u32 {
    let mut wide = [0u16; 260];
    let wide_len = win64_get_temp_path_w(260, wide.as_mut_ptr());
    let utf8 = utf16le_to_utf8(&wide[..usize::try_from(wide_len).unwrap_or(0).min(wide.len())]);
    let needed = u32::try_from(utf8.len()).unwrap_or(0);
    if buffer.is_null() || buffer_len <= needed {
        return needed.saturating_add(1);
    }
    // SAFETY: `buffer` memiliki kapasitas minimal `utf8.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(utf8.as_ptr(), buffer, utf8.len());
        *buffer.add(utf8.len()) = 0;
    }
    trace_named_call("kernel32.dll", "GetTempPathA", u64::from(needed));
    needed
}

pub(super) fn fill_disk_free_space(
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> i32 {
    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !sectors_per_cluster.is_null() {
            *sectors_per_cluster = 8;
        }
        if !bytes_per_sector.is_null() {
            *bytes_per_sector = 512;
        }
        if !free_clusters.is_null() {
            *free_clusters = 10_000_000;
        }
        if !total_clusters.is_null() {
            *total_clusters = 20_000_000;
        }
    }
    1
}

pub(super) extern "win64" fn k32_get_disk_free_space_w(
    _root: *const u16,
    spc: *mut u32,
    bps: *mut u32,
    free_c: *mut u32,
    total_c: *mut u32,
) -> i32 {
    let ret = fill_disk_free_space(spc, bps, free_c, total_c);
    trace_named_call("kernel32.dll", "GetDiskFreeSpaceW", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn k32_get_disk_free_space_a(
    _root: *const u8,
    spc: *mut u32,
    bps: *mut u32,
    free_c: *mut u32,
    total_c: *mut u32,
) -> i32 {
    let ret = fill_disk_free_space(spc, bps, free_c, total_c);
    trace_named_call("kernel32.dll", "GetDiskFreeSpaceA", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn k32_create_symbolic_link_w(
    link_ptr: *const u16,
    target_ptr: *const u16,
    _flags: u32,
) -> u8 {
    let (Some(link_u8), Some(target_u8)) =
        (read_wide_c_str(link_ptr), read_wide_c_str(target_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let (Some(link_nul), Some(target_nul)) =
        (translate_to_host_nul(&link_u8), translate_to_host_nul(&target_u8))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let ok = sys_symlinkat(&target_nul, FileDescriptor::AT_FDCWD, &link_nul).is_ok();
    let ret = u8::from(ok);
    if !ok {
        set_current_last_error(ERROR_ACCESS_DENIED);
    }
    trace_named_call("kernel32.dll", "CreateSymbolicLinkW", u64::from(ret));
    ret
}

pub(super) extern "win64" fn k32_lock_file(_h: u64, _lo: u32, _hi: u32, _nlo: u32, _nhi: u32) -> i32 {
    trace_named_call("kernel32.dll", "LockFile", 1);
    1
}

pub(super) extern "win64" fn k32_lock_file_ex(_h: u64, _f: u32, _r: u32, _nlo: u32, _nhi: u32, _ov: u64) -> i32 {
    trace_named_call("kernel32.dll", "LockFileEx", 1);
    1
}

pub(super) extern "win64" fn k32_unlock_file(_h: u64, _lo: u32, _hi: u32, _nlo: u32, _nhi: u32) -> i32 {
    trace_named_call("kernel32.dll", "UnlockFile", 1);
    1
}

pub(super) extern "win64" fn k32_unlock_file_ex(_h: u64, _r: u32, _nlo: u32, _nhi: u32, _ov: u64) -> i32 {
    trace_named_call("kernel32.dll", "UnlockFileEx", 1);
    1
}

pub(super) extern "win64" fn k32_map_view_of_file_ex(
    mapping_handle: u64,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    num_bytes: u64,
    _base_address: u64,
) -> *mut u8 {
    let ptr = k32_map_view_of_file(
        mapping_handle,
        desired_access,
        offset_high,
        offset_low,
        num_bytes,
    );
    trace_named_call("kernel32.dll", "MapViewOfFileEx", u64::try_from(ptr.addr()).unwrap_or(0));
    ptr
}

pub(super) extern "win64" fn k32_search_path_w(
    path: *const u16,
    file_name: *const u16,
    extension: *const u16,
    buf_len: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    let Some(name_bytes) = read_wide_string(file_name) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(name_raw) = core::str::from_utf8(&name_bytes) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let mut target_name = SmallVec::<[u8; 128]>::new();
    target_name.extend_from_slice(name_raw.as_bytes());
    if !name_raw.contains('.')
        && !extension.is_null()
        && let Some(ext_bytes) = read_wide_string(extension)
    {
        target_name.extend_from_slice(&ext_bytes);
    }
    let Ok(target_str) = core::str::from_utf8(&target_name) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };

    let custom_path_opt = if path.is_null() {
        None
    } else {
        read_wide_string(path)
    };
    let found_win = with_active_runtime(|state| {
        let try_dir = |dir: &str| -> Option<SmallVec<[u8; 256]>> {
            let trimmed = dir.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut cand = SmallVec::<[u8; 256]>::new();
            cand.extend_from_slice(trimmed.as_bytes());
            if !cand.ends_with(b"\\") && !cand.ends_with(b"/") {
                cand.push(b'\\');
            }
            cand.extend_from_slice(target_str.as_bytes());
            let cand_s = core::str::from_utf8(&cand).ok()?;
            let _ = state.module_loader.filesystem().resolve_existing_path(cand_s).ok()?;
            Some(cand)
        };
        if let Some(ref custom_bytes) = custom_path_opt
            && let Ok(custom_s) = core::str::from_utf8(custom_bytes)
        {
            for dir in custom_s.split(';') {
                if let Some(hit) = try_dir(dir) {
                    return Some(hit);
                }
            }
            return None;
        }
        if let Some(hit) = try_dir(r"C:\windows\system32") {
            return Some(hit);
        }
        if let Some(hit) = try_dir(r"C:\windows") {
            return Some(hit);
        }
        let mut cur_buf = [0u16; 260];
        let cwd_len = super::ext_env::k32_get_current_dir_w(260, cur_buf.as_mut_ptr());
        if cwd_len > 0 && usize::try_from(cwd_len).unwrap_or(0) < cur_buf.len() {
            let mut utf8 = SmallVec::<[u8; 256]>::new();
            for &w in &cur_buf[..usize::try_from(cwd_len).unwrap_or(0)] {
                if let Ok(b) = u8::try_from(w) {
                    utf8.push(b);
                }
            }
            if let Ok(cwd_s) = core::str::from_utf8(&utf8)
                && let Some(hit) = try_dir(cwd_s)
            {
                return Some(hit);
            }
        }
        None
    })
    .flatten();

    let Some(win_bytes) = found_win else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        trace_named_call("kernel32.dll", "SearchPathW", 0);
        return 0;
    };
    let Ok(win_str) = core::str::from_utf8(&win_bytes) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let wide = windows_runtime::core::unicode::utf8_to_utf16le(win_str);
    let required = u32::try_from(wide.len().saturating_add(1)).unwrap_or(u32::MAX);
    if buffer.is_null() || buf_len < required {
        trace_named_call("kernel32.dll", "SearchPathW", u64::from(required));
        return required;
    }
    // SAFETY: `buffer` writable minimal `buf_len >= wide.len() + 1` elemen `u16`.
    unsafe {
        for (i, &w) in wide.iter().enumerate() {
            buffer.add(i).write_unaligned(w);
        }
        buffer.add(wide.len()).write_unaligned(0);
        if !file_part.is_null() {
            let sep_pos = wide.iter().rposition(|&c| c == u16::from(b'\\') || c == u16::from(b'/'));
            let part_idx = sep_pos.map_or(0, |p| p + 1);
            file_part.write(buffer.add(part_idx));
        }
    }
    let written = u32::try_from(wide.len()).unwrap_or(0);
    trace_named_call("kernel32.dll", "SearchPathW", u64::from(written));
    written
}

