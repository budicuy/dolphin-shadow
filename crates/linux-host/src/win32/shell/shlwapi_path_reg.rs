// Copyright (c) budicuy by dolphin developer 2026
//! Grup API path, registry, dan URL `shlwapi.dll` selaras Wine `dlls/shlwapi/`.

use portable_executable::VirtualAddress;

use crate::win32::advapi32::registry_api::{
    advapi32_reg_close_key_store, advapi32_reg_open_key_ex_a, advapi32_reg_query_value_ex_a,
};
use crate::win32::advapi32::registry_store::advapi32_reg_set_value_ex_a;

const MAX_PATH_CHARS: usize = 260;

pub const SHLWAPI_PATH_REG_EXPORTS: &[&str] = &[
    "PathAddBackslashA",
    "PathAddExtensionA",
    "PathAppendA",
    "PathAppendW",
    "PathCanonicalizeW",
    "PathCombineA",
    "PathCombineW",
    "PathFileExistsA",
    "PathFileExistsW",
    "PathFindFileNameA",
    "PathFindFileNameW",
    "PathIsDirectoryW",
    "PathIsRelativeW",
    "PathIsRootA",
    "PathIsSameRootA",
    "PathIsUNCW",
    "PathRemoveBackslashA",
    "PathRemoveFileSpecA",
    "PathRemoveFileSpecW",
    "PathStripPathW",
    "PathStripToRootW",
    "SHCreateStreamOnFileA",
    "SHDeleteKeyA",
    "SHDeleteKeyW",
    "SHEnumKeyExA",
    "SHEnumKeyExW",
    "SHGetValueA",
    "SHGetValueW",
    "SHSetValueA",
    "StrFormatKBSizeW",
    "StrRStrIW",
    "StrStrIA",
    "StrStrIW",
    "UrlEscapeA",
    "UrlUnescapeW",
];

fn cstr_len(ptr: *const u8, limit: usize) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < limit {
        // SAFETY: Pemanggil menjamin buffer C-string readable hingga NUL atau `limit`.
        if unsafe { ptr.add(n).read() } == 0 {
            break;
        }
        n += 1;
    }
    n
}

fn wstr_len(ptr: *const u16, limit: usize) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < limit {
        // SAFETY: Pemanggil menjamin buffer UTF-16LE readable hingga NUL atau `limit`.
        if unsafe { ptr.add(n).read_unaligned() } == 0 {
            break;
        }
        n += 1;
    }
    n
}

extern "win64" fn shlw_path_add_backslash_a(path: *mut u8) -> *mut u8 {
    if path.is_null() {
        return core::ptr::null_mut();
    }
    let len = cstr_len(path, MAX_PATH_CHARS);
    if len == 0 {
        return path;
    }
    // SAFETY: `len > 0` berada dalam buffer path yang valid.
    let last = unsafe { path.add(len - 1).read() };
    if last == b'\\' {
        // SAFETY: Menunjuk ke terminator NUL sesuai spesifikasi Win32 `PathAddBackslashA`.
        return unsafe { path.add(len) };
    }
    if len + 1 >= MAX_PATH_CHARS {
        return core::ptr::null_mut();
    }
    // SAFETY: `len + 1 < MAX_PATH_CHARS`, aman menulis `\\` dan NUL.
    unsafe {
        path.add(len).write(b'\\');
        path.add(len + 1).write(0);
        path.add(len + 1)
    }
}

extern "win64" fn shlw_path_remove_backslash_a(path: *mut u8) -> *mut u8 {
    if path.is_null() {
        return core::ptr::null_mut();
    }
    let len = cstr_len(path, MAX_PATH_CHARS);
    if len == 0 {
        return path;
    }
    // SAFETY: `len >= 1` valid dalam buffer C-string.
    let last = unsafe { path.add(len - 1).read() };
    if last == b'\\' {
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let is_drive_root = len == 3 && unsafe { path.add(1).read() } == b':';
        if len > 1 && !is_drive_root {
            // SAFETY: Menghapus trailing backslash di dalam buffer `path`.
            unsafe {
                path.add(len - 1).write(0);
                return path.add(len - 1);
            }
        }
        // SAFETY: Mengembalikan pointer ke backslash root yang dipertahankan.
        return unsafe { path.add(len - 1) };
    }
    // SAFETY: Mengembalikan pointer ke karakter terakhir sebelum NUL.
    unsafe { path.add(len - 1) }
}

extern "win64" fn shlw_path_remove_file_spec_a(path: *mut u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let len = cstr_len(path, MAX_PATH_CHARS);
    if len == 0 {
        return 0;
    }
    let mut i = len;
    while i > 0 {
        i -= 1;
        // SAFETY: `i < len` valid.
        let ch = unsafe { path.add(i).read() };
        if ch == b'\\' || ch == b'/' {
            // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
            let cut = if i == 2 && unsafe { path.add(1).read() } == b':' {
                3
            } else if i == 0 {
                1
            } else {
                i
            };
            if cut < len {
                // SAFETY: `cut < len` berada di dalam buffer `path`.
                unsafe { path.add(cut).write(0) };
                return 1;
            }
            return 0;
        }
    }
    // SAFETY: Tidak ada pemisah; kosongkan string sesuai `PathRemoveFileSpecA`.
    unsafe { path.write(0) };
    1
}

extern "win64" fn shlw_path_add_extension_a(path: *mut u8, ext: *const u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let len = cstr_len(path, MAX_PATH_CHARS);
    let mut scan = len;
    while scan > 0 {
        scan -= 1;
        // SAFETY: `scan < len` valid.
        let ch = unsafe { path.add(scan).read() };
        if ch == b'.' {
            return 0; // Sudah memiliki ekstensi.
        }
        if ch == b'\\' || ch == b'/' || ch == b':' {
            break;
        }
    }
    let ext_bytes: &[u8] = if ext.is_null() {
        b".exe"
    } else {
        let elen = cstr_len(ext, MAX_PATH_CHARS);
        // SAFETY: `ext` non-null dan readable sepanjang `elen`.
        unsafe { core::slice::from_raw_parts(ext, elen) }
    };
    if len + ext_bytes.len() >= MAX_PATH_CHARS {
        return 0;
    }
    // SAFETY: Panjang gabungan < `MAX_PATH_CHARS`.
    unsafe {
        core::ptr::copy_nonoverlapping(ext_bytes.as_ptr(), path.add(len), ext_bytes.len());
        path.add(len + ext_bytes.len()).write(0);
    }
    1
}

extern "win64" fn shlw_path_is_root_a(path: *const u8) -> i32 {
    if path.is_null() {
        return 0;
    }
    let len = cstr_len(path, MAX_PATH_CHARS);
    if len == 0 {
        return 0;
    }
    // SAFETY: `len` sudah dibatasi ke panjang string valid.
    let s = unsafe { core::slice::from_raw_parts(path, len) };
    let is_root = s == b"\\"
        || (len == 3 && s[0].is_ascii_alphabetic() && s[1] == b':' && s[2] == b'\\')
        || (len >= 2 && s[0] == b'\\' && s[1] == b'\\' && !s[2..].contains(&b'\\'));
    i32::from(is_root)
}

extern "win64" fn shlw_path_is_unc_w(path: *const u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let len = wstr_len(path, 4);
    if len < 2 {
        return 0;
    }
    // SAFETY: `len >= 2`.
    let (c0, c1) = unsafe { (path.read_unaligned(), path.add(1).read_unaligned()) };
    i32::from(c0 == u16::from(b'\\') && c1 == u16::from(b'\\'))
}

extern "win64" fn shlw_path_is_relative_w(path: *const u16) -> i32 {
    if path.is_null() {
        return 1;
    }
    let len = wstr_len(path, 4);
    if len == 0 {
        return 1;
    }
    // SAFETY: `len >= 1`.
    let c0 = unsafe { path.read_unaligned() };
    if c0 == u16::from(b'\\') {
        return 0;
    }
    if len >= 2 {
        // SAFETY: `len >= 2`.
        let c1 = unsafe { path.add(1).read_unaligned() };
        if c1 == u16::from(b':') {
            return 0;
        }
    }
    1
}

extern "win64" fn shlw_path_strip_to_root_w(path: *mut u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    let len = wstr_len(path, MAX_PATH_CHARS);
    if len >= 3 {
        // SAFETY: `len >= 3`.
        let (c1, c2) = unsafe { (path.add(1).read_unaligned(), path.add(2).read_unaligned()) };
        if c1 == u16::from(b':') && (c2 == u16::from(b'\\') || c2 == u16::from(b'/')) {
            // SAFETY: Menulis terminator pada indeks 3 dalam batas `len`.
            unsafe { path.add(3).write_unaligned(0) };
            return 1;
        }
    }
    if len >= 1 {
        // SAFETY: `len >= 1`.
        let c0 = unsafe { path.read_unaligned() };
        if c0 == u16::from(b'\\') {
            // SAFETY: Mempertahankan root `\`.
            unsafe { path.add(1).write_unaligned(0) };
            return 1;
        }
    }
    0
}

extern "win64" fn shlw_sh_get_value_a(
    hkey: u64,
    sub_key: *const u8,
    value: *const u8,
    reg_type: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    let mut opened = hkey;
    let mut must_close = false;
    if !sub_key.is_null() {
        // SAFETY: `sub_key` non-null.
        if unsafe { sub_key.read() } != 0 {
            let rc = advapi32_reg_open_key_ex_a(hkey, sub_key, 0, 0x20019, &mut opened);
            if rc != 0 {
                return rc;
            }
            must_close = true;
        }
    }
    let rc = advapi32_reg_query_value_ex_a(
        opened,
        value,
        0,
        reg_type,
        data,
        cb_data,
    );
    if must_close {
        let _ = advapi32_reg_close_key_store(opened);
    }
    rc
}

extern "win64" fn shlw_sh_set_value_a(
    hkey: u64,
    sub_key: *const u8,
    value: *const u8,
    reg_type: u32,
    data: *const u8,
    cb_data: u32,
) -> u32 {
    let mut opened = hkey;
    let mut must_close = false;
    if !sub_key.is_null() {
        // SAFETY: `sub_key` non-null.
        if unsafe { sub_key.read() } != 0 {
            let rc = advapi32_reg_open_key_ex_a(hkey, sub_key, 0, 0x20006, &mut opened);
            if rc != 0 {
                return rc;
            }
            must_close = true;
        }
    }
    let rc = advapi32_reg_set_value_ex_a(opened, value, 0, reg_type, data, cb_data);
    if must_close {
        let _ = advapi32_reg_close_key_store(opened);
    }
    rc
}

extern "win64" fn shlw_sh_delete_key_a(_hkey: u64, _sub_key: *const u8) -> i32 {
    2 // ERROR_FILE_NOT_FOUND
}

extern "win64" fn shlw_sh_enum_key_ex_a(
    _hkey: u64,
    _index: u32,
    _name: *mut u8,
    _cch_name: *mut u32,
) -> i32 {
    259 // ERROR_NO_MORE_ITEMS
}

extern "win64" fn shlw_url_escape_a(
    url: *const u8,
    escaped: *mut u8,
    pcch_escaped: *mut u32,
    _flags: u32,
) -> u32 {
    if url.is_null() || escaped.is_null() || pcch_escaped.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    let src_len = cstr_len(url, 4096);
    // SAFETY: `pcch_escaped` non-null.
    let cap = usize::try_from(unsafe { pcch_escaped.read_unaligned() }).unwrap_or(0);
    if cap <= src_len {
        // SAFETY: `pcch_escaped` non-null.
        unsafe { pcch_escaped.write_unaligned(u32::try_from(src_len + 1).unwrap_or(u32::MAX)) };
        return 0x8000_4005; // E_POINTER / insufficient buffer
    }
    // SAFETY: `cap > src_len`, aman menyalin string dan NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(url, escaped, src_len);
        escaped.add(src_len).write(0);
        pcch_escaped.write_unaligned(u32::try_from(src_len).unwrap_or(0));
    }
    0 // S_OK
}

extern "win64" fn shlw_url_unescape_w(
    url: *mut u16,
    unescaped: *mut u16,
    pcch_unescaped: *mut u32,
    _flags: u32,
) -> u32 {
    if url.is_null() {
        return 0x8007_0057;
    }
    if unescaped.is_null() || pcch_unescaped.is_null() {
        return 0;
    }
    let src_len = wstr_len(url, 4096);
    // SAFETY: `pcch_unescaped` non-null.
    let cap = usize::try_from(unsafe { pcch_unescaped.read_unaligned() }).unwrap_or(0);
    if cap <= src_len {
        // SAFETY: `pcch_unescaped` non-null.
        unsafe { pcch_unescaped.write_unaligned(u32::try_from(src_len + 1).unwrap_or(u32::MAX)) };
        return 0x8000_4005;
    }
    // SAFETY: `cap > src_len`.
    unsafe {
        core::ptr::copy_nonoverlapping(url, unescaped, src_len);
        unescaped.add(src_len).write_unaligned(0);
        pcch_unescaped.write_unaligned(u32::try_from(src_len).unwrap_or(0));
    }
    0
}

extern "win64" fn shlw_str_format_kb_size_w(qdw: i64, buf: *mut u16, cch_buf: u32) -> *mut u16 {
    use core::fmt::Write as _;
    if buf.is_null() || cch_buf == 0 {
        return buf;
    }
    let kb = qdw.max(0).saturating_add(1023) / 1024;
    let mut w = crate::win32::kernel32::StackWriter::new();
    let _ = write!(w, "{kb} KB");
    let max_chars = usize::try_from(cch_buf).unwrap_or(1).saturating_sub(1);
    let mut n = 0usize;
    for &b in w.as_bytes().iter().take(max_chars) {
        // SAFETY: `n < max_chars < cch_buf`.
        unsafe { buf.add(n).write_unaligned(u16::from(b)) };
        n += 1;
    }
    // SAFETY: `n < cch_buf`.
    unsafe { buf.add(n).write_unaligned(0) };
    buf
}

extern "win64" fn shlw_sh_create_stream_on_file_a(
    _file: *const u8,
    _mode: u32,
    out: *mut *mut u8,
) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write_unaligned(core::ptr::null_mut()) };
    }
    0x8000_4001 // E_NOTIMPL
}

pub(crate) fn resolve_shlwapi_path_reg_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "PathAddBackslashA" => (shlw_path_add_backslash_a as *const ()).addr(),
        "PathAddExtensionA" => (shlw_path_add_extension_a as *const ()).addr(),
        "PathIsRelativeW" => (shlw_path_is_relative_w as *const ()).addr(),
        "PathIsRootA" => (shlw_path_is_root_a as *const ()).addr(),
        "PathIsUNCW" => (shlw_path_is_unc_w as *const ()).addr(),
        "PathRemoveBackslashA" => (shlw_path_remove_backslash_a as *const ()).addr(),
        "PathRemoveFileSpecA" => (shlw_path_remove_file_spec_a as *const ()).addr(),
        "PathStripToRootW" => (shlw_path_strip_to_root_w as *const ()).addr(),
        "SHCreateStreamOnFileA" => (shlw_sh_create_stream_on_file_a as *const ()).addr(),
        "SHDeleteKeyA" => (shlw_sh_delete_key_a as *const ()).addr(),
        "SHEnumKeyExA" => (shlw_sh_enum_key_ex_a as *const ()).addr(),
        "SHGetValueA" => (shlw_sh_get_value_a as *const ()).addr(),
        "SHSetValueA" => (shlw_sh_set_value_a as *const ()).addr(),
        "StrFormatKBSizeW" => (shlw_str_format_kb_size_w as *const ()).addr(),
        "UrlEscapeA" => (shlw_url_escape_a as *const ()).addr(),
        "UrlUnescapeW" => (shlw_url_unescape_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
