// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `path_cch.rs`.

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
