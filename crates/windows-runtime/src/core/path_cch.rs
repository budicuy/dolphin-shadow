// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `#![no_std]` murni `PathCchCombineEx` dan `PathCchRemoveFileSpec` (ramah Miri).

use smallvec::SmallVec;

/// `HRESULT` sukses (`S_OK`).
pub const S_OK: u32 = 0x0000_0000;
/// `HRESULT` sukses tanpa perubahan (`S_FALSE`).
pub const S_FALSE: u32 = 0x0000_0001;
/// `HRESULT` argumen tidak valid (`E_INVALIDARG`).
pub const E_INVALIDARG: u32 = 0x8007_0057;
/// `HRESULT` kapasitas buffer tidak mencukupi (`STRSAFE_E_INSUFFICIENT_BUFFER`).
pub const STRSAFE_E_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;

const fn is_sep(ch: u16) -> bool {
    ch == b'\\' as u16 || ch == b'/' as u16
}

const fn is_ascii_alpha_u16(ch: u16) -> bool {
    (ch >= b'A' as u16 && ch <= b'Z' as u16) || (ch >= b'a' as u16 && ch <= b'z' as u16)
}

fn has_drive_prefix(path: &[u16]) -> bool {
    path.len() >= 2 && is_ascii_alpha_u16(path[0]) && path[1] == b':' as u16
}

fn is_unc_prefix(path: &[u16]) -> bool {
    path.len() >= 2 && is_sep(path[0]) && is_sep(path[1])
}

fn is_fully_qualified(path: &[u16]) -> bool {
    is_unc_prefix(path) || (has_drive_prefix(path) && path.get(2).is_some_and(|&c| is_sep(c)))
}

fn is_rooted_single_sep(path: &[u16]) -> bool {
    !path.is_empty() && is_sep(path[0]) && !is_unc_prefix(path)
}

fn root_prefix_len(path: &[u16]) -> usize {
    if is_unc_prefix(path) {
        let mut idx = 2usize;
        let mut seps = 0usize;
        while idx < path.len() {
            if is_sep(path[idx]) {
                seps += 1;
                if seps == 2 {
                    return idx + 1;
                }
            }
            idx += 1;
        }
        return path.len();
    }
    if has_drive_prefix(path) {
        if path.get(2).is_some_and(|&c| is_sep(c)) {
            3
        } else {
            2
        }
    } else if !path.is_empty() && is_sep(path[0]) {
        1
    } else {
        0
    }
}

fn canonicalize_path(raw: &[u16]) -> SmallVec<[u16; 256]> {
    let prefix_len = root_prefix_len(raw);
    let mut out = SmallVec::<[u16; 256]>::new();
    for &ch in &raw[..prefix_len] {
        out.push(if ch == b'/' as u16 { b'\\' as u16 } else { ch });
    }
    let root_end = out.len();
    let mut seg_starts = SmallVec::<[usize; 16]>::new();
    let tail = &raw[prefix_len..];
    let mut i = 0usize;
    while i < tail.len() {
        while i < tail.len() && is_sep(tail[i]) {
            i += 1;
        }
        if i >= tail.len() {
            break;
        }
        let start = i;
        while i < tail.len() && !is_sep(tail[i]) {
            i += 1;
        }
        let seg = &tail[start..i];
        if seg == [b'.' as u16] {
            continue;
        }
        if seg == [b'.' as u16, b'.' as u16] {
            if let Some(prev) = seg_starts.pop() {
                out.truncate(prev);
            } else if root_end == 0 {
                if !out.is_empty() {
                    out.push(b'\\' as u16);
                }
                out.push(b'.' as u16);
                out.push(b'.' as u16);
            }
            continue;
        }
        let seg_start = out.len();
        if out.len() > root_end {
            out.push(b'\\' as u16);
        }
        seg_starts.push(seg_start);
        out.extend_from_slice(seg);
    }
    out
}

/// path_cch_combine_ex - Menggabungkan dan menormalisasi dua path UTF-16 tanpa alokasi heap tambahan.
///
/// # Parameters
/// - `out`: Buffer tujuan UTF-16 termasuk slot null-terminator.
/// - `base`: Path dasar opsional.
/// - `more`: Path relatif atau rooted yang digabungkan ke `base`.
/// - `_flags`: Flag `PATHCCH_*` opsional Win32.
///
/// # Returns
/// `S_OK`, `E_INVALIDARG`, atau `STRSAFE_E_INSUFFICIENT_BUFFER` tanpa menulis melampaui `out`.
///
/// # Context
/// Fungsi `no_std` murni dan lulus uji Miri.
pub fn path_cch_combine_ex(
    out: &mut [u16],
    base: Option<&[u16]>,
    more: Option<&[u16]>,
    _flags: u32,
) -> u32 {
    if out.is_empty() {
        return E_INVALIDARG;
    }
    let base_s = base.unwrap_or(&[]);
    let more_s = more.unwrap_or(&[]);
    if base.is_none() && more.is_none() {
        out[0] = 0;
        return E_INVALIDARG;
    }
    let mut joined = SmallVec::<[u16; 256]>::new();
    if more_s.is_empty() {
        joined.extend_from_slice(base_s);
    } else if base_s.is_empty() || is_fully_qualified(more_s) {
        joined.extend_from_slice(more_s);
    } else if is_rooted_single_sep(more_s) {
        let rlen = root_prefix_len(base_s);
        if rlen > 1 {
            let root = &base_s[..rlen];
            let trimmed_root = if is_sep(root[root.len() - 1]) {
                &root[..root.len() - 1]
            } else {
                root
            };
            joined.extend_from_slice(trimmed_root);
        }
        joined.extend_from_slice(more_s);
    } else {
        joined.extend_from_slice(base_s);
        if !joined.last().is_some_and(|&c| is_sep(c)) {
            joined.push(b'\\' as u16);
        }
        joined.extend_from_slice(more_s);
    }
    let norm = canonicalize_path(&joined);
    if norm.len().saturating_add(1) > out.len() {
        return STRSAFE_E_INSUFFICIENT_BUFFER;
    }
    out[..norm.len()].copy_from_slice(&norm);
    out[norm.len()] = 0;
    S_OK
}

/// path_cch_remove_file_spec - Menghapus komponen nama file terakhir pada path UTF-16 in-place.
///
/// # Parameters
/// - `buf`: Buffer UTF-16 null-terminated yang dimodifikasi di tempat.
///
/// # Returns
/// `S_OK` bila komponen berhasil dihapus, `S_FALSE` bila sudah di root, atau `E_INVALIDARG`.
///
/// # Context
/// Fungsi `no_std` murni dan lulus uji Miri.
pub fn path_cch_remove_file_spec(buf: &mut [u16]) -> u32 {
    if buf.is_empty() {
        return E_INVALIDARG;
    }
    let Some(nul_pos) = buf.iter().position(|&c| c == 0) else {
        return E_INVALIDARG;
    };
    let path = &buf[..nul_pos];
    let root_len = root_prefix_len(path);
    if path.len() <= root_len {
        return S_FALSE;
    }
    let mut end = path.len();
    while end > root_len && is_sep(path[end - 1]) {
        end -= 1;
    }
    while end > root_len && !is_sep(path[end - 1]) {
        end -= 1;
    }
    let new_len = if end > root_len && is_sep(path[end - 1]) {
        end - 1
    } else {
        end
    };
    if new_len == nul_pos {
        return S_FALSE;
    }
    buf[new_len] = 0;
    S_OK
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use crate::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

    fn to_u16_vec(s: &str) -> alloc::vec::Vec<u16> {
        utf8_to_utf16le(s).into_vec()
    }

    fn from_nul_u16(buf: &[u16]) -> alloc::vec::Vec<u8> {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        utf16le_to_utf8(&buf[..len]).into_vec()
    }

    #[test]
    fn path_cch_combine_and_remove_file_spec_handle_normal_root_dotdot_and_insufficient_buffer() {
        let mut out = [0u16; 64];
        let base = to_u16_vec(r"C:\dir");
        let more = to_u16_vec(r"sub\file.dll");
        assert_eq!(path_cch_combine_ex(&mut out, Some(&base), Some(&more), 0), S_OK);
        assert_eq!(from_nul_u16(&out), br"C:\dir\sub\file.dll");

        // Rooted `more` overrides `base`.
        let rooted = to_u16_vec(r"D:\other\x.exe");
        assert_eq!(path_cch_combine_ex(&mut out, Some(&base), Some(&rooted), 0), S_OK);
        assert_eq!(from_nul_u16(&out), br"D:\other\x.exe");

        // `..` and `.` normalization.
        let dotdot = to_u16_vec(r".\a\..\sub\.\file.dll");
        assert_eq!(path_cch_combine_ex(&mut out, Some(&base), Some(&dotdot), 0), S_OK);
        assert_eq!(from_nul_u16(&out), br"C:\dir\sub\file.dll");

        // Leading backslash keeps drive root.
        let rel_root = to_u16_vec(r"\rootfile.dll");
        assert_eq!(path_cch_combine_ex(&mut out, Some(&base), Some(&rel_root), 0), S_OK);
        assert_eq!(from_nul_u16(&out), br"C:\rootfile.dll");

        // Both None returns E_INVALIDARG.
        assert_eq!(path_cch_combine_ex(&mut out, None, None, 0), E_INVALIDARG);

        // Insufficient buffer never writes out of bounds and returns STRSAFE_E_INSUFFICIENT_BUFFER.
        let mut tiny = [0x5Au16; 8];
        assert_eq!(
            path_cch_combine_ex(&mut tiny, Some(&base), Some(&more), 0),
            STRSAFE_E_INSUFFICIENT_BUFFER
        );
        assert_eq!(tiny, [0x5Au16; 8]);

        // RemoveFileSpec on normal file path returns S_OK.
        let mut p1 = to_u16_vec(r"C:\dir\a.dll");
        p1.push(0);
        assert_eq!(path_cch_remove_file_spec(&mut p1), S_OK);
        assert_eq!(from_nul_u16(&p1), br"C:\dir");

        // RemoveFileSpec on directory directly under root preserves trailing backslash.
        assert_eq!(path_cch_remove_file_spec(&mut p1), S_OK);
        assert_eq!(from_nul_u16(&p1), br"C:\");

        // RemoveFileSpec on root returns S_FALSE unchanged.
        assert_eq!(path_cch_remove_file_spec(&mut p1), S_FALSE);
        assert_eq!(from_nul_u16(&p1), br"C:\");

        // Review fix #7: rooted `base` = "\dir" + rooted `more` = "\other" must NOT become UNC "\\other".
        let root_base = to_u16_vec(r"\dir");
        let root_more = to_u16_vec(r"\other");
        assert_eq!(
            path_cch_combine_ex(&mut out, Some(&root_base), Some(&root_more), 0),
            S_OK
        );
        assert_eq!(from_nul_u16(&out), br"\other");

        // Review fix #7: relative path preserves unmatched leading `..` segments.
        let rel_base = to_u16_vec(r"a\b");
        let rel_more = to_u16_vec(r"..\..\..\c");
        assert_eq!(
            path_cch_combine_ex(&mut out, Some(&rel_base), Some(&rel_more), 0),
            S_OK
        );
        assert_eq!(from_nul_u16(&out), br"..\c");
    }
}
