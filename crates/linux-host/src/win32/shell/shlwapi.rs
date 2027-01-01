// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `shlwapi.dll` (`Path*`, `Str*`, dll.).

use crate::win32::advapi32::registry_store::*;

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

pub(crate) extern "win64" fn shlwapi_path_combine_w(dst: *mut u16, dir: *const u16, file: *const u16) -> *mut u16 {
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

pub(crate) extern "win64" fn shlwapi_str_str_iw(haystack: *const u16, needle: *const u16) -> *const u16 {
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

extern "win64" fn shlwapi_path_file_exists_w(path: *const u16) -> i32 {
    let Some(bytes) = read_wide_bytes(path) else {
        return 0;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let exists = crate::runtime::state::with_active_runtime(|state| {
        state.module_loader.filesystem().stat_entry(text).is_ok()
    })
    .unwrap_or(false);
    i32::from(exists)
}

extern "win64" fn shlwapi_path_file_exists_a(path: *const u8) -> i32 {
    let Some(bytes) = read_ansi_bytes(path) else {
        return 0;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let exists = crate::runtime::state::with_active_runtime(|state| {
        state.module_loader.filesystem().stat_entry(text).is_ok()
    })
    .unwrap_or(false);
    i32::from(exists)
}

extern crate alloc;

extern "win64" fn shlwapi_path_canonicalize_w(dst: *mut u16, src: *const u16) -> i32 {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    let Some(bytes) = read_wide_bytes(src) else {
        return 0;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let mut prefix = alloc::string::String::new();
    let rest = if text.len() >= 2 && text.as_bytes()[1] == b':' {
        prefix.push_str(&text[..2]);
        prefix.push('\\');
        text[2..].trim_start_matches(['\\', '/'])
    } else if text.starts_with(['\\', '/']) {
        prefix.push('\\');
        text.trim_start_matches(['\\', '/'])
    } else {
        text
    };
    let mut segs: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for part in rest.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => {
                let _ = segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = prefix;
    for (i, seg) in segs.iter().enumerate() {
        if i > 0 {
            out.push('\\');
        }
        out.push_str(seg);
    }
    if out.is_empty() {
        out.push('.');
    }
    let wide = utf8_to_utf16le(&out);
    let max_chars = 259usize.min(wide.len());
    for (i, &u) in wide.iter().take(max_chars).enumerate() {
        // SAFETY: Kontrak `PathCanonicalizeW` menjamin `dst` berkapasitas `MAX_PATH` (260) UTF-16.
        unsafe { dst.add(i).write_unaligned(u) };
    }
    // SAFETY: Null terminator di dalam batas `MAX_PATH`.
    unsafe { dst.add(max_chars).write_unaligned(0) };
    1
}
extern "win64" fn shlwapi_path_is_directory_w(path: *const u16) -> i32 {
    let Some(bytes) = read_wide_bytes(path) else {
        return 0;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let is_dir = crate::runtime::state::with_active_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .stat_entry(text)
            .is_ok_and(|info| matches!(info.kind, crate::platform::filesystem::DirectoryEntryKind::Directory))
    })
    .unwrap_or(false);
    if is_dir { 0x10 } else { 0 }
}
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
        SymbolLookup::Ordinal(_) => return resolve_shlwapi_ext_symbol(lookup),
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
        "PathCanonicalizeW" => (shlwapi_path_canonicalize_w as *const ()).addr(),
        "PathFileExistsA" => (shlwapi_path_file_exists_a as *const ()).addr(),
        "PathFileExistsW" => (shlwapi_path_file_exists_w as *const ()).addr(),
        "PathIsDirectoryW" => (shlwapi_path_is_directory_w as *const ()).addr(),
        "PathIsSameRootA" => (shlw_stub_same_root as *const ()).addr(),
        "PathStripPathW" => (shlw_stub_strip as *const ()).addr(),
        "SHDeleteKeyW" => (shlw_stub_del_key as *const ()).addr(),
        "SHEnumKeyExW" => (shlw_stub_enum_key as *const ()).addr(),
        "SHGetValueW" => (shlw_stub_get_val as *const ()).addr(),
        "StrRStrIW" => (shlw_stub_rstriw as *const ()).addr(),
        _ => {
            return crate::win32::kernel32::ext_a::resolve_shlwapi_compat_symbol(name)
                .or_else(|| super::shlwapi_path_reg::resolve_shlwapi_path_reg_symbol(name))
                .or_else(|| resolve_shlwapi_ext_symbol(lookup));
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}



// --- Implementasi hot-path `shlwapi.dll`, `shell32.dll`, `ws2_32.dll` ---

pub(crate) extern "win64" fn shlwapi_path_find_extension_w(path: *const u16) -> *const u16 {
    if path.is_null() {
        return core::ptr::null();
    }
    let mut last_dot: Option<usize> = None;
    let mut end = 4096usize;
    for i in 0..4096usize {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let ch = unsafe { path.add(i).read_unaligned() };
        if ch == 0 {
            end = i;
            break;
        }
        if ch == u16::from(b'.') {
            last_dot = Some(i);
        } else if ch == u16::from(b'\\') || ch == u16::from(b'/') || ch == u16::from(b':') {
            last_dot = None;
        }
    }
    let off = last_dot.unwrap_or(end);
    // SAFETY: `off <= end` berada di dalam batas pencarian `path`.
    unsafe { path.add(off) }
}

pub(crate) extern "win64" fn shlwapi_path_remove_extension_w(path: *mut u16) {
    if path.is_null() {
        return;
    }
    let ext = shlwapi_path_find_extension_w(path);
    if !ext.is_null() {
        let off = ext.addr().saturating_sub(path.addr()) / 2;
        if off < 4096 {
            // SAFETY: `off` menunjuk titik ekstensi di dalam `path` yang writable.
            unsafe { path.add(off).write_unaligned(0) };
        }
    }
}

// --- `shlwapi.dll` (+3 bernama, +2 ordinal) ---
define_traced_stub!(shlwapi_ext_136, "shlwapi.dll", "AssocQueryStringW", StubReturnKind::Hresult(0x8000_4001u32));
define_traced_stub!(shlwapi_ext_ord_12, "shlwapi.dll", "#12", StubReturnKind::Zero);
define_traced_stub!(shlwapi_ext_ord_437, "shlwapi.dll", "#437", StubReturnKind::Zero);

/// resolve_shlwapi_ext_symbol - Resolver perluasan `shlwapi.dll` tambahan (nama & ordinal).
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `shlwapi.dll`.
pub fn resolve_shlwapi_ext_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("AssocQueryStringW") => (shlwapi_ext_136 as *const ()).addr(),
        SymbolLookup::Name("PathFindExtensionW") => (shlwapi_path_find_extension_w as *const ()).addr(),
        SymbolLookup::Name("PathRemoveExtensionW") => (shlwapi_path_remove_extension_w as *const ()).addr(),
        SymbolLookup::Ordinal(12) => (shlwapi_ext_ord_12 as *const ()).addr(),
        SymbolLookup::Ordinal(437) => (shlwapi_ext_ord_437 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

