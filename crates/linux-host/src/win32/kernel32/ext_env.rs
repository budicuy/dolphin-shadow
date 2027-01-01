// Copyright (c) budicuy by dolphin developer 2026
//! Command line, current directory, environment variables, dan enumerasi `FindFirstFile`/`Toolhelp32`.

extern crate alloc;

use core::sync::atomic::Ordering;
use smallvec::SmallVec;
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::utf8_to_utf16le;

use super::*;
use crate::platform::filesystem::DirectoryEntryKind;
use crate::runtime::process_manager::StartupInfoWLayout;
use crate::platform::syscall::{
    AT_REMOVEDIR, FileDescriptor, O_CLOEXEC, S_IFDIR,
    S_IFMT, SEEK_CUR, SEEK_END, SEEK_SET, sys_close, sys_fstat_size, sys_ftruncate, sys_lseek, sys_lstat, sys_unlinkat,
};

/// set_initial_command_line - Menetapkan command line proses awal dari path executable Windows.
///
/// # Parameters
/// - `exe_windows_path`: Path Windows executable utama (mis. `D:\App\app.exe`).
///
/// # Context
/// Menyimpan salinan ANSI dan UTF-16LE dengan tanda kutip ganda agar `GetCommandLineA/W`
/// selalu mengembalikan pointer stabil selama proses hidup.
pub(crate) fn set_initial_command_line(exe_windows_path: &str) {
    let mut ansi = alloc::vec::Vec::with_capacity(exe_windows_path.len().saturating_add(4));

    ansi.push(b'"');
    ansi.extend_from_slice(exe_windows_path.as_bytes());
    ansi.push(b'"');
    let text = core::str::from_utf8(&ansi).unwrap_or("\"app.exe\"");
    let mut wide = utf8_to_utf16le(text);
    wide.push(0);
    ansi.push(0);
    // Alokasikan salinan imutabel yang tidak pernah direalokasi/dibebaskan agar pointer
    // yang sudah dikembalikan oleh `GetCommandLineA/W` selalu valid bebas UAF.
    let ansi_leaked = alloc::boxed::Box::leak(ansi.into_boxed_slice());
    let wide_leaked = alloc::boxed::Box::leak(wide.into_vec().into_boxed_slice());
    CMD_LINE_UTF8_PTR.store(ansi_leaked.as_mut_ptr(), Ordering::Release);
    CMD_LINE_WIDE_PTR.store(wide_leaked.as_mut_ptr(), Ordering::Release);
}

/// set_initial_command_line_raw - Menetapkan command line proses awal secara bit-exact tanpa quoting ulang.
///
/// # Parameters
/// - `full_cmdline`: String command line Windows penuh dari `CreateProcessW` atau rekonstruksi CLI.
///
/// # Context
/// Dipakai oleh runner saat `WIN64_GUEST_CMDLINE_UTF8` atau argumen guest diteruskan agar
/// `GetCommandLineA/W` menerima isi persis termasuk tanda kutip dan switch `--...`.
pub(crate) fn set_initial_command_line_raw(full_cmdline: &str) {
    let mut ansi = alloc::vec::Vec::with_capacity(full_cmdline.len().saturating_add(1));
    ansi.extend_from_slice(full_cmdline.as_bytes());
    let mut wide = utf8_to_utf16le(full_cmdline);
    wide.push(0);
    ansi.push(0);
    let ansi_leaked = alloc::boxed::Box::leak(ansi.into_boxed_slice());
    let wide_leaked = alloc::boxed::Box::leak(wide.into_vec().into_boxed_slice());
    CMD_LINE_UTF8_PTR.store(ansi_leaked.as_mut_ptr(), Ordering::Release);
    CMD_LINE_WIDE_PTR.store(wide_leaked.as_mut_ptr(), Ordering::Release);
}

/// set_initial_current_dir - Menetapkan direktori kerja awal proses saat executable dimuat.
///
/// # Parameters
/// - `dir`: Path direktori Windows awal.
///
/// # Context
/// Dipanggil sekali pada saat inisialisasi image utama untuk mengisi `CURRENT_DIR`.
pub(crate) fn set_initial_current_dir(dir: &str) {
    let mut guard = CURRENT_DIR.lock();
    guard.clear();
    guard.extend_from_slice(dir.as_bytes());
}

pub(crate) extern "win64" fn k32_get_command_line_w() -> *const u16 {
    static FALLBACK_W: [u16; 9] = [
        b'a' as u16,
        b'p' as u16,
        b'p' as u16,
        b'.' as u16,
        b'e' as u16,
        b'x' as u16,
        b'e' as u16,
        0,
        0,
    ];
    let ptr = CMD_LINE_WIDE_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        FALLBACK_W.as_ptr()
    } else {
        ptr.cast_const()
    }
}

pub(crate) extern "win64" fn k32_get_command_line_a() -> *const u8 {
    static FALLBACK_A: &[u8] = b"app.exe\0";
    let ptr = CMD_LINE_UTF8_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        FALLBACK_A.as_ptr()
    } else {
        ptr.cast_const()
    }
}

pub(super) extern "win64" fn k32_get_startup_info_w(info: *mut StartupInfoWLayout) {
    if !info.is_null() {
        // SAFETY: `info` non-null writable 104 byte.
        unsafe {
            info.write(StartupInfoWLayout {
                cb: 104,
                ..StartupInfoWLayout::default()
            });
        }
    }
}

pub(super) extern "win64" fn k32_get_startup_info_a(info: *mut StartupInfoWLayout) {
    k32_get_startup_info_w(info);
}

pub(super) extern "win64" fn k32_get_environment_strings_w() -> *mut u16 {
    // Check if ENV_STORE has entries; otherwise return minimal valid block.
    let store = ENV_STORE.lock();
    let mut words: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
    for (k, v) in store.iter() {
        if let (Ok(ks), Ok(vs)) = (core::str::from_utf8(k), core::str::from_utf8(v)) {
            words.extend_from_slice(&utf8_to_utf16le(ks));
            words.push(b'=' as u16);
            words.extend_from_slice(&utf8_to_utf16le(vs));
            words.push(0);
        }
    }
    drop(store);
    if words.is_empty() {
        words.push(0);
    }
    words.push(0);
    let bytes = words.len().saturating_mul(2);
    let raw = win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, u64::try_from(bytes).unwrap_or(4)).cast::<u16>();
    if !raw.is_null() {
        // SAFETY: Dialokasikan `words.len() * 2` byte.
        unsafe {
            core::ptr::copy_nonoverlapping(words.as_ptr(), raw, words.len());
        }
    }
    raw
}

pub(super) extern "win64" fn k32_free_environment_strings_w(ptr: *mut u16) -> i32 {
    if !ptr.is_null() {
        // SAFETY: `ptr` berasal dari `GetEnvironmentStringsW` (`win64_heap_alloc`).
        let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr.cast::<u8>()) };
    }
    1
}

pub(super) extern "win64" fn k32_set_env_a(name: *const u8, value: *const u8) -> i32 {
    let Some(k) = read_ansi_string(name) else {
        return 0;
    };
    let mut store = ENV_STORE.lock();
    store.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&k));
    if let Some(v) = read_ansi_string(value) {
        store.push((k.to_vec(), v.to_vec()));
    }
    1
}

pub(super) extern "win64" fn k32_set_env_w(name: *const u16, value: *const u16) -> i32 {
    let Some(k) = read_wide_string(name) else {
        return 0;
    };
    let mut store = ENV_STORE.lock();
    store.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&k));
    if let Some(v) = read_wide_string(value) {
        store.push((k.to_vec(), v.to_vec()));
    }
    1
}

/// lookup_env_value - Membaca variabel lingkungan dari `ENV_STORE` lalu `/proc/self/environ`.
///
pub(super) static PROC_ENVIRON_CACHE: crate::runtime::sync_primitives::FutexLock<Option<alloc::vec::Vec<u8>>> =
    crate::runtime::sync_primitives::FutexLock::new(None);

/// set_env_value - Menetapkan/menimpa variabel lingkungan guest di `ENV_STORE` agar terbaca `GetEnvironmentVariable*`.
///
/// # Parameters
/// - `key`: Nama variabel ASCII (perbandingan tidak sensitif huruf besar/kecil).
/// - `val`: Nilai variabel dalam UTF-8/ASCII.
///
/// # Context
/// Dipakai oleh runner sebelum eksekusi PE64 agar variabel seperti `DXVK_STATE_CACHE_PATH`
/// terbaca DLL guest tanpa bergantung pada `/proc/self/environ` yang statis sejak `execve`.
pub fn set_env_value(key: &[u8], val: &[u8]) {
    if key.is_empty() {
        return;
    }
    let mut store = ENV_STORE.lock();
    if let Some(slot) = store
        .iter_mut()
        .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
    {
        slot.1 = val.to_vec();
    } else {
        store.push((key.to_vec(), val.to_vec()));
    }
}

pub(super) fn load_proc_environ_once() -> alloc::vec::Vec<u8> {
    let mut raw = alloc::vec::Vec::new();
    let Ok(fd) = crate::platform::syscall::sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/proc/self/environ\0",
        crate::platform::syscall::O_RDONLY | O_CLOEXEC,
        0,
    ) else {
        return raw;
    };
    let mut chunk = [0u8; 4096];
    loop {
        match crate::platform::syscall::sys_read(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 256 * 1024 {
                    break;
                }
            }
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
    let _ = sys_close(fd);
    raw
}

/// # Parameters
/// - `key`: Nama variabel ASCII (perbandingan tidak sensitif huruf besar/kecil).
///
/// # Returns
/// `Some(Vec<u8>)` nilai variabel jika ditemukan.
///
/// # Context
/// Memungkinkan DLL guest (seperti DXVK) membaca variabel lingkungan host tanpa `libc`.
pub(crate) fn lookup_env_value(key: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    if key.is_empty() {
        return None;
    }
    {
        let store = ENV_STORE.lock();
        if let Some((_, val)) = store
            .iter()
            .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
        {
            return Some(val.clone());
        }
    }
    let mut cache = PROC_ENVIRON_CACHE.lock();
    let raw = cache.get_or_insert_with(load_proc_environ_once);
    for entry in raw.split(|&b| b == 0) {
        if let Some(eq_pos) = entry.iter().position(|&b| b == b'=') {
            let (k, rest) = entry.split_at(eq_pos);
            if k.eq_ignore_ascii_case(key)
                && let Some(val) = rest.get(1..)
            {
                return Some(val.to_vec());
            }
        }
    }
    None
}

pub(super) extern "win64" fn k32_get_env_a(name: *const u8, buf: *mut u8, size: u32) -> u32 {
    let Some(k) = read_ansi_string(name) else {
        set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    };
    if let Some(val) = lookup_env_value(&k)
        && let Ok(val_str) = core::str::from_utf8(&val)
    {
        let needed = u32::try_from(val_str.len().saturating_add(1)).unwrap_or(0);
        if buf.is_null() || size < needed {
            return needed;
        }
        return write_ansi_cstr(buf, size, val_str);
    }
    set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
    0
}

pub(super) extern "win64" fn k32_expand_env_a(src: *const u8, dst: *mut u8, size: u32) -> u32 {
    let Some(s) = read_ansi_string(src) else {
        return 0;
    };
    let text = core::str::from_utf8(&s).unwrap_or("");
    let needed = u32::try_from(text.len().saturating_add(1)).unwrap_or(0);
    if !dst.is_null() && size >= needed {
        let _ = write_ansi_cstr(dst, size, text);
    }
    needed
}

pub(super) extern "win64" fn k32_expand_env_w(src: *const u16, dst: *mut u16, size: u32) -> u32 {
    let Some(s) = read_wide_string(src) else {
        return 0;
    };
    let text = core::str::from_utf8(&s).unwrap_or("");
    let wide = utf8_to_utf16le(text);
    let needed = u32::try_from(wide.len().saturating_add(1)).unwrap_or(0);
    if !dst.is_null() && size >= needed {
        let _ = write_wide_cstr(dst, size, text);
    }
    needed
}

fn write_sys_dir_w(buf: *mut u16, size: u32, text: &str) -> u32 {
    let needed = u32::try_from(text.encode_utf16().count().saturating_add(1)).unwrap_or(0);
    if buf.is_null() || size < needed {
        return needed;
    }
    write_wide_cstr(buf, size, text)
}

fn write_sys_dir_a(buf: *mut u8, size: u32, text: &str) -> u32 {
    let needed = u32::try_from(text.len().saturating_add(1)).unwrap_or(0);
    if buf.is_null() || size < needed {
        return needed;
    }
    write_ansi_cstr(buf, size, text)
}

pub(super) extern "win64" fn k32_get_windows_dir_w(buf: *mut u16, size: u32) -> u32 {
    write_sys_dir_w(buf, size, r"C:\windows")
}

pub(super) extern "win64" fn k32_get_windows_dir_a(buf: *mut u8, size: u32) -> u32 {
    write_sys_dir_a(buf, size, r"C:\windows")
}

pub(super) extern "win64" fn k32_get_system_dir_w(buf: *mut u16, size: u32) -> u32 {
    write_sys_dir_w(buf, size, r"C:\windows\system32")
}

pub(super) extern "win64" fn k32_get_computer_name_w(buf: *mut u16, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` non-null readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let written = write_wide_cstr(buf, cap, "LINUXHOST");
    // SAFETY: `size_ptr` telah divalidasi non-null dan writable 4 byte.
    unsafe { size_ptr.write(written) };
    1
}

pub(super) extern "win64" fn k32_get_computer_name_a(buf: *mut u8, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` non-null readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let written = write_ansi_cstr(buf, cap, "LINUXHOST");
    // SAFETY: `size_ptr` telah divalidasi non-null dan writable 4 byte.
    unsafe { size_ptr.write(written) };
    1
}

pub(super) extern "win64" fn k32_get_current_dir_w(len: u32, buf: *mut u16) -> u32 {
    let guard = CURRENT_DIR.lock();
    let s = if guard.is_empty() {
        r"C:\"
    } else {
        core::str::from_utf8(&guard).unwrap_or(r"C:\")
    };
    write_wide_cstr(buf, len, s)
}

pub(super) extern "win64" fn k32_get_current_dir_a(len: u32, buf: *mut u8) -> u32 {
    let guard = CURRENT_DIR.lock();
    let s = if guard.is_empty() {
        r"C:\"
    } else {
        core::str::from_utf8(&guard).unwrap_or(r"C:\")
    };
    write_ansi_cstr(buf, len, s)
}

pub(super) extern "win64" fn k32_set_current_dir_w(path: *const u16) -> i32 {
    let Some(bytes) = read_wide_string(path) else {
        return 0;
    };
    let mut guard = CURRENT_DIR.lock();
    guard.clear();
    guard.extend_from_slice(&bytes);
    if let Ok(s) = core::str::from_utf8(&bytes) {
        crate::runtime::thread::update_active_current_directory(s);
    }
    1
}

pub(super) extern "win64" fn k32_set_dll_dir_w(path: *const u16) -> i32 {
    let dir_opt = if path.is_null() {
        None
    } else {
        read_wide_string(path)
    };
    with_active_runtime(|state| {
        let s = dir_opt
            .as_ref()
            .and_then(|b| core::str::from_utf8(b).ok());
        state.module_loader.set_dll_directory(s);
    });
    1
}

pub(super) extern "win64" fn k32_get_logical_drives() -> u32 {
    with_active_runtime(|state| state.module_loader.filesystem().drive_map().logical_drives_bitmask())
        .unwrap_or(1u32 << 2)
}

pub(super) extern "win64" fn k32_get_logical_drive_strings_w(len: u32, buf: *mut u16) -> u32 {
    let mask = k32_get_logical_drives();
    let mut units = SmallVec::<[u16; 64]>::new();
    for bit in 0..25u32 {
        if (mask & (1u32 << bit)) != 0 {
            let letter = u16::from(b'A') + u16::try_from(bit).unwrap_or(0);
            units.extend_from_slice(&[letter, u16::from(b':'), u16::from(b'\\'), 0]);
        }
    }
    units.push(0);
    let total = u32::try_from(units.len()).unwrap_or(0);
    if !buf.is_null() && len >= total {
        for (i, &u) in units.iter().enumerate() {
            // SAFETY: `i < total <= len`.
            unsafe { buf.add(i).write_unaligned(u) };
        }
    }
    total.saturating_sub(1)
}

pub(super) extern "win64" fn k32_get_logical_drive_strings_a(len: u32, buf: *mut u8) -> u32 {
    let mask = k32_get_logical_drives();
    let mut bytes = SmallVec::<[u8; 64]>::new();
    for bit in 0..25u32 {
        if (mask & (1u32 << bit)) != 0 {
            let letter = b'A' + u8::try_from(bit).unwrap_or(0);
            bytes.extend_from_slice(&[letter, b':', b'\\', 0]);
        }
    }
    bytes.push(0);
    let total = u32::try_from(bytes.len()).unwrap_or(0);
    if !buf.is_null() && len >= total {
        // SAFETY: `total <= len`.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
    }
    total.saturating_sub(1)
}

pub(super) extern "win64" fn k32_get_drive_type_w(_root: *const u16) -> u32 {
    3 // DRIVE_FIXED
}

pub(super) extern "win64" fn k32_get_volume_info_w(
    _root: *const u16,
    vol_name: *mut u16,
    vol_size: u32,
    serial: *mut u32,
    max_comp: *mut u32,
    fs_flags: *mut u32,
    fs_name: *mut u16,
    fs_size: u32,
) -> i32 {
    if !vol_name.is_null() {
        let _ = write_wide_cstr(vol_name, vol_size, "LocalDisk");
    }
    if !serial.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { serial.write(0x1234_5678) };
    }
    if !max_comp.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { max_comp.write(255) };
    }
    if !fs_flags.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { fs_flags.write(0x0000_0006) };
    }
    if !fs_name.is_null() {
        let _ = write_wide_cstr(fs_name, fs_size, "NTFS");
    }
    1
}

pub(super) extern "win64" fn k32_get_volume_path_name_w(
    src: *const u16,
    dst: *mut u16,
    len: u32,
) -> i32 {
    let Some(bytes) = read_wide_string(src) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or(r"C:\");
    let root = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s.get(..3).unwrap_or(r"C:\")
    } else {
        r"C:\"
    };
    let _ = write_wide_cstr(dst, len, root);
    1
}

pub(super) extern "win64" fn k32_get_disk_free_space_ex_w(
    _dir: *const u16,
    avail: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    let big = 100u64 * 1024 * 1024 * 1024;
    if !avail.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { avail.write(big) };
    }
    if !total.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { total.write(big) };
    }
    if !free.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { free.write(big) };
    }
    1
}

pub(super) extern "win64" fn k32_get_disk_free_space_ex_a(
    _dir: *const u8,
    avail: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    k32_get_disk_free_space_ex_w(core::ptr::null(), avail, total, free)
}

pub(super) fn fill_find_data_w(dst: *mut Win32FindDataWLayout, entry: &crate::platform::filesystem::DirectoryEntryInfo) {
    let ft = unix_sec_to_filetime(entry.mtime_sec);
    let mut data = Win32FindDataWLayout {
        dw_file_attributes: match entry.kind {
            DirectoryEntryKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            DirectoryEntryKind::File => FILE_ATTRIBUTE_NORMAL,
        },
        ft_creation_time: ft,
        ft_last_access_time: ft,
        ft_last_write_time: ft,
        n_file_size_low: u32::try_from(entry.size & 0xFFFF_FFFF).unwrap_or(0),
        n_file_size_high: u32::try_from(entry.size >> 32).unwrap_or(0),
        ..Win32FindDataWLayout::default()
    };
    let name_str = core::str::from_utf8(&entry.name).unwrap_or("");
    let wide = utf8_to_utf16le(name_str);
    let copy_len = wide.len().min(259);
    data.c_file_name[..copy_len].copy_from_slice(&wide[..copy_len]);
    // SAFETY: Pemanggil Win64 menjamin `dst` writable 592 byte.
    unsafe { dst.write(data) };
}

pub(super) fn fill_find_data_a(dst: *mut Win32FindDataALayout, entry: &crate::platform::filesystem::DirectoryEntryInfo) {
    let ft = unix_sec_to_filetime(entry.mtime_sec);
    let mut data = Win32FindDataALayout {
        dw_file_attributes: match entry.kind {
            DirectoryEntryKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            DirectoryEntryKind::File => FILE_ATTRIBUTE_NORMAL,
        },
        ft_creation_time: ft,
        ft_last_access_time: ft,
        ft_last_write_time: ft,
        n_file_size_low: u32::try_from(entry.size & 0xFFFF_FFFF).unwrap_or(0),
        n_file_size_high: u32::try_from(entry.size >> 32).unwrap_or(0),
        ..Win32FindDataALayout::default()
    };
    let copy_len = entry.name.len().min(259);
    data.c_file_name[..copy_len].copy_from_slice(&entry.name[..copy_len]);
    // SAFETY: Pemanggil Win64 menjamin `dst` writable 320 byte.
    unsafe { dst.write(data) };
}

pub(super) fn begin_find_session(win_path: &str) -> Option<(u64, crate::platform::filesystem::DirectoryEntryInfo)> {
    let (dir, pat) = split_dir_and_pattern(win_path);
    let fs = with_active_runtime(|state| state.module_loader.filesystem().clone())?;
    let pat_bytes = pat.as_bytes();
    let has_wildcard = pat_bytes.contains(&b'*') || pat_bytes.contains(&b'?');
    let entries = if !has_wildcard && !pat_bytes.is_empty() {
        // Jalur cepat O(1) tanpa scan direktori: `File.Exists`/`FindFirstFile` nama berkas tunggal.
        let single = fs.stat_entry(win_path).ok()?;
        let mut one = SmallVec::<[crate::platform::filesystem::DirectoryEntryInfo; 32]>::new();
        one.push(single);
        one
    } else {
        fs.list_directory_entries_filtered(dir, |name| wildcard_match_ci(pat_bytes, name))
            .ok()?
    };
    let first_entry = entries.first()?.clone();
    let id = NEXT_FIND_ID.fetch_add(1, Ordering::Relaxed).max(1);
    let mut pattern_lower = SmallVec::<[u8; 64]>::new();
    pattern_lower.extend_from_slice(pat_bytes);
    FIND_SESSIONS.lock().push(FindSession {
        id,
        entries,
        pattern_lower,
        cursor: 1,
    });
    let handle = with_active_runtime(|state| {
        state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::FindSearch(
                windows_runtime::core::nt_types::FindSearchId(id),
            ))
            .map(|h| h.0)
    })
    .flatten()?;
    Some((handle, first_entry))
}

pub(super) fn next_find_entry(handle: u64) -> Option<crate::platform::filesystem::DirectoryEntryInfo> {
    let id = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid)) => Some(fid.0),
        _ => None,
    })
    .flatten()?;
    let mut guard = FIND_SESSIONS.lock();
    let session = guard.iter_mut().find(|s| s.id == id)?;
    while session.cursor < session.entries.len() {
        let entry = &session.entries[session.cursor];
        session.cursor += 1;
        if wildcard_match_ci(&session.pattern_lower, &entry.name) {
            return Some(entry.clone());
        }
    }
    None
}

pub(super) extern "win64" fn k32_find_first_file_w(path: *const u16, data: *mut Win32FindDataWLayout) -> u64 {
    if data.is_null() {
        return INVALID_HANDLE_VALUE;
    }
    let Some(bytes) = read_wide_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match begin_find_session(s) {
        Some((h, first)) => {
            fill_find_data_w(data, &first);
            trace_named_call("kernel32.dll", "FindFirstFileW", h);
            h
        }
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_HANDLE_VALUE
        }
    }
}

pub(super) extern "win64" fn k32_find_first_file_ex_w(
    path: *const u16,
    _info_level: u32,
    data: *mut Win32FindDataWLayout,
    _search_op: u32,
    _filter: u64,
    _flags: u32,
) -> u64 {
    k32_find_first_file_w(path, data)
}

pub(super) extern "win64" fn k32_find_first_file_a(path: *const u8, data: *mut Win32FindDataALayout) -> u64 {
    if data.is_null() {
        return INVALID_HANDLE_VALUE;
    }
    let Some(bytes) = read_ansi_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match begin_find_session(s) {
        Some((h, first)) => {
            fill_find_data_a(data, &first);
            h
        }
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_HANDLE_VALUE
        }
    }
}

pub(super) extern "win64" fn k32_find_first_file_ex_a(
    path: *const u8,
    _info_level: u32,
    data: *mut Win32FindDataALayout,
    _search_op: u32,
    _filter: u64,
    _flags: u32,
) -> u64 {
    k32_find_first_file_a(path, data)
}

pub(super) extern "win64" fn k32_find_next_file_w(handle: u64, data: *mut Win32FindDataWLayout) -> i32 {
    if data.is_null() {
        return 0;
    }
    match next_find_entry(handle) {
        Some(entry) => {
            fill_find_data_w(data, &entry);
            1
        }
        None => {
            set_current_last_error(ERROR_NO_MORE_FILES);
            0
        }
    }
}

pub(super) extern "win64" fn k32_find_next_file_a(handle: u64, data: *mut Win32FindDataALayout) -> i32 {
    if data.is_null() {
        return 0;
    }
    match next_find_entry(handle) {
        Some(entry) => {
            fill_find_data_a(data, &entry);
            1
        }
        None => {
            set_current_last_error(ERROR_NO_MORE_FILES);
            0
        }
    }
}

pub(super) extern "win64" fn k32_find_close(handle: u64) -> i32 {
    let removed = with_active_runtime(|state| {
        if matches!(
            state.handles.get(Handle(handle)),
            Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid))
                if (fid.0 & SNAP_HANDLE_TAG) == 0
        ) && let Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid)) =
            state.handles.remove(Handle(handle))
        {
            Some(fid.0)
        } else {
            None
        }
    })
    .flatten();
    if let Some(id) = removed {
        FIND_SESSIONS.lock().retain(|s| s.id != id);
        return 1;
    }
    set_current_last_error(ERROR_INVALID_HANDLE);
    0
}

pub(super) fn stat_windows_path_lockfree(win_path: &str) -> Option<(u32, u64)> {
    let fs = with_active_runtime(|state| state.module_loader.filesystem().clone())?;
    let nul = fs.resolve_existing_path(win_path).ok()?;
    let st = sys_lstat(&nul).ok()?;
    let attrs = if (st.st_mode & S_IFMT) == S_IFDIR {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let size = u64::try_from(st.st_size.max(0)).unwrap_or(0);
    Some((attrs, size))
}

pub(super) extern "win64" fn k32_get_file_attributes_w(path: *const u16) -> u32 {
    let Some(bytes) = read_wide_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match stat_windows_path_lockfree(s) {
        Some((attrs, _)) => attrs,
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_FILE_ATTRIBUTES
        }
    }
}

pub(super) extern "win64" fn k32_get_file_attributes_a(path: *const u8) -> u32 {
    let Some(bytes) = read_ansi_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match stat_windows_path_lockfree(s) {
        Some((attrs, _)) => attrs,
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_FILE_ATTRIBUTES
        }
    }
}

pub(super) extern "win64" fn k32_get_file_attributes_ex_w(path: *const u16, _level: u32, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Some(bytes) = read_wide_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    let Some((attrs, size)) = stat_windows_path_lockfree(s) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    // SAFETY: `WIN32_FILE_ATTRIBUTE_DATA` berukuran 36 byte (offset 28 = High, offset 32 = Low).
    unsafe {
        core::ptr::write_bytes(out, 0, 36);
        out.cast::<u32>().write_unaligned(attrs);
        out.add(28)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size >> 32).unwrap_or(0));
        out.add(32)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0));
    }
    1
}

pub(super) extern "win64" fn k32_get_file_attributes_ex_a(path: *const u8, _level: u32, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Some(bytes) = read_ansi_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    let Some((attrs, size)) = stat_windows_path_lockfree(s) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    // SAFETY: `WIN32_FILE_ATTRIBUTE_DATA` berukuran 36 byte.
    unsafe {
        core::ptr::write_bytes(out, 0, 36);
        out.cast::<u32>().write_unaligned(attrs);
        out.add(28)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size >> 32).unwrap_or(0));
        out.add(32)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0));
    }
    1
}

pub(super) extern "win64" fn k32_get_file_size(handle: u64, high_out: *mut u32) -> u32 {
    let fd_opt = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => Some(FileDescriptor::from_raw(fd.0)),
        _ => None,
    })
    .flatten();
    let Some(fd) = fd_opt else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return u32::MAX;
    };
    match sys_fstat_size(fd) {
        Ok(size) => {
            if !high_out.is_null() {
                // SAFETY: `high_out` writable 4 byte.
                unsafe { high_out.write(u32::try_from(size >> 32).unwrap_or(0)) };
            }
            u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0)
        }
        Err(_) => u32::MAX,
    }
}

pub(super) extern "win64" fn k32_set_file_pointer(
    handle: u64,
    dist_low: i32,
    dist_high: *mut i32,
    move_method: u32,
) -> u32 {
    let fd_opt = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => Some(FileDescriptor::from_raw(fd.0)),
        _ => None,
    })
    .flatten();
    let Some(fd) = fd_opt else {
        return u32::MAX;
    };
    let offset = if dist_high.is_null() {
        i64::from(dist_low)
    } else {
        // SAFETY: `dist_high` readable 4 byte.
        let hi = i64::from(unsafe { dist_high.read() });
        let lo = i64::from(u32::from_ne_bytes(dist_low.to_ne_bytes()));
        (hi << 32) | lo
    };
    let whence = match move_method {
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => SEEK_SET,
    };
    match sys_lseek(fd, offset, whence) {
        Ok(pos) => {
            if !dist_high.is_null() {
                let pos_hi = i32::from_ne_bytes(u32::try_from(pos >> 32).unwrap_or(0).to_ne_bytes());
                // SAFETY: `dist_high` writable 4 byte.
                unsafe { dist_high.write(pos_hi) };
            }
            u32::try_from(pos & 0xFFFF_FFFF).unwrap_or(0)
        }
        Err(_) => u32::MAX,
    }
}

pub(super) extern "win64" fn k32_set_end_of_file(handle: u64) -> i32 {
    let fd_opt = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => Some(FileDescriptor::from_raw(fd.0)),
        _ => None,
    })
    .flatten();
    let Some(fd) = fd_opt else {
        return 0;
    };
    let Ok(cur) = sys_lseek(fd, 0, SEEK_CUR) else {
        return 0;
    };
    let Ok(len) = i64::try_from(cur) else {
        return 0;
    };
    i32::from(sys_ftruncate(fd, len).is_ok())
}

pub(crate) extern "win64" fn k32_remove_directory_w(path: *const u16) -> i32 {
    let Some(bytes) = read_wide_string(path) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    let Some(Ok(nul)) = with_active_runtime(|state| state.module_loader.filesystem().resolve_existing_path(s)) else {
        return 0;
    };
    i32::from(sys_unlinkat(FileDescriptor::AT_FDCWD, &nul, AT_REMOVEDIR).is_ok())
}

pub(super) extern "win64" fn k32_create_directory_a(path: *const u8, _sec: u64) -> i32 {
    let Some(bytes) = read_ansi_string(path) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    i32::from(
        with_active_runtime(|state| state.module_loader.filesystem().create_directory(s))
            .is_some_and(|r| r.is_ok()),
    )
}


