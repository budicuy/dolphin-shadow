// Copyright (c) budicuy by dolphin developer 2026
//! Handler UCRT string, pencarian substring, ctype ASCII/wide, dan konversi huruf C-locale.

use portable_executable::VirtualAddress;
use windows_runtime::net_crypto::crt_helpers::{
    WCTYPE_CONTROL, WCTYPE_DIGIT, WCTYPE_HEX, WCTYPE_LOWER, WCTYPE_PUNCT, WCTYPE_SPACE,
    WCTYPE_UPPER, ascii_to_lower_u16, ascii_to_upper_u16, is_wctype_match,
};

use super::*;

pub(crate) extern "win64" fn ucrt_strrchr(s: *const u8, ch: i32) -> *const u8 {
    let Some(bytes) = c_str_bytes(s) else {
        return core::ptr::null();
    };
    let target = u8::try_from(ch & 0xFF).unwrap_or(0);
    if target == 0 {
        // SAFETY: `s + bytes.len()` menunjuk byte null-terminator string sumber.
        return unsafe { s.add(bytes.len()) };
    }
    match bytes.iter().rposition(|&b| b == target) {
        // SAFETY: `pos < bytes.len()`.
        Some(pos) => unsafe { s.add(pos) },
        None => core::ptr::null(),
    }
}

pub(crate) extern "win64" fn ucrt_strstr(haystack: *const u8, needle: *const u8) -> *const u8 {
    let (Some(h), Some(n)) = (c_str_bytes(haystack), c_str_bytes(needle)) else {
        return core::ptr::null();
    };
    if n.is_empty() {
        return haystack;
    }
    match h.windows(n.len()).position(|w| w == n) {
        // SAFETY: `pos < h.len()`.
        Some(pos) => unsafe { haystack.add(pos) },
        None => core::ptr::null(),
    }
}

unsafe fn wcs_len_raw(s: *const u16) -> usize {
    let mut len = 0usize;
    while len < 1_048_576 {
        // SAFETY: Pemanggil menjamin `s` null-terminated UTF-16LE.
        if unsafe { s.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    len
}

pub(crate) extern "win64" fn ucrt_wcsrchr(s: *const u16, ch: u16) -> *const u16 {
    if s.is_null() {
        return core::ptr::null();
    }
    // SAFETY: `s` telah diverifikasi non-null dan null-terminated.
    let len = unsafe { wcs_len_raw(s) };
    if ch == 0 {
        // SAFETY: `s + len` menunjuk null-terminator UTF-16LE.
        return unsafe { s.add(len) };
    }
    // SAFETY: `len` elemen `u16` valid dibaca.
    let slice = unsafe { core::slice::from_raw_parts(s, len) };
    match slice.iter().rposition(|&c| c == ch) {
        // SAFETY: `pos < len`.
        Some(pos) => unsafe { s.add(pos) },
        None => core::ptr::null(),
    }
}

pub(crate) extern "win64" fn ucrt_wcsstr(haystack: *const u16, needle: *const u16) -> *const u16 {
    if haystack.is_null() || needle.is_null() {
        return core::ptr::null();
    }
    // SAFETY: Kedua pointer non-null dan null-terminated.
    let (h_len, n_len) = unsafe { (wcs_len_raw(haystack), wcs_len_raw(needle)) };
    if n_len == 0 {
        return haystack;
    }
    // SAFETY: Panjang diukur dari null-terminator masing-masing.
    let (h, n) = unsafe {
        (
            core::slice::from_raw_parts(haystack, h_len),
            core::slice::from_raw_parts(needle, n_len),
        )
    };
    match h.windows(n.len()).position(|w| w == n) {
        // SAFETY: `pos < h_len`.
        Some(pos) => unsafe { haystack.add(pos) },
        None => core::ptr::null(),
    }
}

pub(crate) extern "win64" fn ucrt_strcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let Some(bytes) = c_str_bytes(src) else {
        return dst;
    };
    // SAFETY: Pemanggil Win32 menjamin `dst` cukup menampung `src` + terminator `\0`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        dst.add(bytes.len()).write(0);
    }
    dst
}

pub(crate) extern "win64" fn ucrt_strdup(src: *const u8) -> *mut u8 {
    let Some(bytes) = c_str_bytes(src) else {
        return core::ptr::null_mut();
    };
    let total = bytes.len().saturating_add(1);
    let out = alloc_crt_bytes(total, 16, false);
    if out.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `out` baru dialokasikan sepanjang `bytes.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        out.add(bytes.len()).write(0);
    }
    out
}

pub(crate) extern "win64" fn ucrt_strncat(dst: *mut u8, src: *const u8, count: u64) -> *mut u8 {
    if dst.is_null() || src.is_null() || count == 0 {
        return dst;
    }
    let Some(existing) = c_str_bytes(dst) else {
        return dst;
    };
    let existing_len = existing.len();
    let max_copy = usize::try_from(count).unwrap_or(0);
    let mut copied = 0usize;
    while copied < max_copy {
        // SAFETY: Pembacaan dibatasi oleh `count` dan null-terminator.
        let b = unsafe { src.add(copied).read() };
        if b == 0 {
            break;
        }
        // SAFETY: Pemanggil Win32 menjamin kapasitas `dst` memadai.
        unsafe { dst.add(existing_len + copied).write(b) };
        copied += 1;
    }
    // SAFETY: Null-terminator wajib ditulis pada akhir hasil `strncat`.
    unsafe { dst.add(existing_len + copied).write(0) };
    dst
}

pub(crate) extern "win64" fn ucrt_strnlen(s: *const u8, max_count: u64) -> u64 {
    if s.is_null() {
        return 0;
    }
    let limit = usize::try_from(max_count).unwrap_or(usize::MAX);
    let mut len = 0usize;
    while len < limit {
        // SAFETY: Pembacaan berhenti pada `max_count` atau byte `\0`.
        if unsafe { s.add(len).read() } == 0 {
            break;
        }
        len += 1;
    }
    u64::try_from(len).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_wcsnlen(s: *const u16, max_count: u64) -> u64 {
    if s.is_null() {
        return 0;
    }
    let limit = usize::try_from(max_count).unwrap_or(usize::MAX);
    let mut len = 0usize;
    while len < limit {
        // SAFETY: Pembacaan berhenti pada `max_count` atau code unit `0`.
        if unsafe { s.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    u64::try_from(len).unwrap_or(0)
}

fn ctype_ascii_byte(ch: i32) -> Option<u8> {
    if (0..=127).contains(&ch) {
        u8::try_from(ch).ok()
    } else {
        None
    }
}

pub(crate) extern "win64" fn ucrt_isalnum(ch: i32) -> i32 {
    i32::from(ctype_ascii_byte(ch).is_some_and(|b| b.is_ascii_alphanumeric()))
}
pub(crate) extern "win64" fn ucrt_isalpha(ch: i32) -> i32 {
    i32::from(ctype_ascii_byte(ch).is_some_and(|b| b.is_ascii_alphabetic()))
}
pub(crate) extern "win64" fn ucrt_isdigit(ch: i32) -> i32 {
    i32::from(ctype_ascii_byte(ch).is_some_and(|b| b.is_ascii_digit()))
}
pub(crate) extern "win64" fn ucrt_isprint(ch: i32) -> i32 {
    i32::from(ctype_ascii_byte(ch).is_some_and(|b| (0x20..=0x7E).contains(&b)))
}
pub(crate) extern "win64" fn ucrt_isspace(ch: i32) -> i32 {
    i32::from(ctype_ascii_byte(ch).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)))
}
pub(crate) extern "win64" fn ucrt_isxdigit(ch: i32) -> i32 {
    i32::from(ctype_ascii_byte(ch).is_some_and(|b| b.is_ascii_hexdigit()))
}

pub(crate) extern "win64" fn ucrt_iswalpha_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, 0x0100))
}
pub(crate) extern "win64" fn ucrt_iswcntrl_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_CONTROL))
}
pub(crate) extern "win64" fn ucrt_iswdigit_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_DIGIT))
}
pub(crate) extern "win64" fn ucrt_iswlower_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_LOWER))
}
pub(crate) extern "win64" fn ucrt_iswprint_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from((0x20..=0x7E).contains(&ch))
}
pub(crate) extern "win64" fn ucrt_iswpunct_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_PUNCT))
}
pub(crate) extern "win64" fn ucrt_iswspace_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_SPACE))
}
pub(crate) extern "win64" fn ucrt_iswupper_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_UPPER))
}
pub(crate) extern "win64" fn ucrt_iswxdigit_l(ch: u16, _loc: *const u8) -> i32 {
    i32::from(is_wctype_match(ch, WCTYPE_HEX))
}

pub(crate) extern "win64" fn ucrt_tolower(ch: i32) -> i32 {
    match ctype_ascii_byte(ch) {
        Some(b) => i32::from(b.to_ascii_lowercase()),
        None => ch,
    }
}
pub(crate) extern "win64" fn ucrt_tolower_l(ch: i32, _loc: *const u8) -> i32 {
    ucrt_tolower(ch)
}
pub(crate) extern "win64" fn ucrt_toupper(ch: i32) -> i32 {
    match ctype_ascii_byte(ch) {
        Some(b) => i32::from(b.to_ascii_uppercase()),
        None => ch,
    }
}
pub(crate) extern "win64" fn ucrt_toupper_l(ch: i32, _loc: *const u8) -> i32 {
    ucrt_toupper(ch)
}
pub(crate) extern "win64" fn ucrt_towlower_l(ch: u16, _loc: *const u8) -> u16 {
    ascii_to_lower_u16(ch)
}
pub(crate) extern "win64" fn ucrt_towupper_l(ch: u16, _loc: *const u8) -> u16 {
    ascii_to_upper_u16(ch)
}

pub(crate) extern "win64" fn ucrt_mbrlen(s: *const u8, n: u64, ps: *mut u64) -> u64 {
    super::convert_locale::ucrt_mbrtowc(core::ptr::null_mut(), s, n, ps)
}
pub(crate) extern "win64" fn ucrt_strcoll_l(a: *const u8, b: *const u8, _loc: *const u8) -> i32 {
    msvcrt_strcoll(a, b)
}
pub(crate) extern "win64" fn ucrt_strxfrm_l(
    dst: *mut u8,
    src: *const u8,
    n: u64,
    _loc: *const u8,
) -> u64 {
    msvcrt_strxfrm(dst, src, n)
}
pub(crate) extern "win64" fn ucrt_wcscoll_l(a: *const u16, b: *const u16, _loc: *const u8) -> i32 {
    msvcrt_wcscoll(a, b)
}
pub(crate) extern "win64" fn ucrt_wcsxfrm_l(
    dst: *mut u16,
    src: *const u16,
    n: u64,
    _loc: *const u8,
) -> u64 {
    msvcrt_wcsxfrm(dst, src, n)
}

/// resolve_ctype_mb_symbol - Resolver 35 simbol string dan ctype UCRT.
pub(super) fn resolve_ctype_mb_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "strrchr" => (ucrt_strrchr as *const ()).addr(),
        "strstr" => (ucrt_strstr as *const ()).addr(),
        "wcsrchr" => (ucrt_wcsrchr as *const ()).addr(),
        "wcsstr" => (ucrt_wcsstr as *const ()).addr(),
        "isalnum" => (ucrt_isalnum as *const ()).addr(),
        "isalpha" => (ucrt_isalpha as *const ()).addr(),
        "isdigit" => (ucrt_isdigit as *const ()).addr(),
        "isprint" => (ucrt_isprint as *const ()).addr(),
        "isspace" => (ucrt_isspace as *const ()).addr(),
        "isxdigit" => (ucrt_isxdigit as *const ()).addr(),
        "_iswalpha_l" => (ucrt_iswalpha_l as *const ()).addr(),
        "_iswcntrl_l" => (ucrt_iswcntrl_l as *const ()).addr(),
        "_iswdigit_l" => (ucrt_iswdigit_l as *const ()).addr(),
        "_iswlower_l" => (ucrt_iswlower_l as *const ()).addr(),
        "_iswprint_l" => (ucrt_iswprint_l as *const ()).addr(),
        "_iswpunct_l" => (ucrt_iswpunct_l as *const ()).addr(),
        "_iswspace_l" => (ucrt_iswspace_l as *const ()).addr(),
        "_iswupper_l" => (ucrt_iswupper_l as *const ()).addr(),
        "_iswxdigit_l" => (ucrt_iswxdigit_l as *const ()).addr(),
        "mbrlen" => (ucrt_mbrlen as *const ()).addr(),
        "_strcoll_l" => (ucrt_strcoll_l as *const ()).addr(),
        "strcpy" => (ucrt_strcpy as *const ()).addr(),
        "_strdup" => (ucrt_strdup as *const ()).addr(),
        "strncat" => (ucrt_strncat as *const ()).addr(),
        "strnlen" => (ucrt_strnlen as *const ()).addr(),
        "_strxfrm_l" => (ucrt_strxfrm_l as *const ()).addr(),
        "tolower" => (ucrt_tolower as *const ()).addr(),
        "_tolower_l" => (ucrt_tolower_l as *const ()).addr(),
        "toupper" => (ucrt_toupper as *const ()).addr(),
        "_toupper_l" => (ucrt_toupper_l as *const ()).addr(),
        "_towlower_l" => (ucrt_towlower_l as *const ()).addr(),
        "_towupper_l" => (ucrt_towupper_l as *const ()).addr(),
        "_wcscoll_l" => (ucrt_wcscoll_l as *const ()).addr(),
        "wcsnlen" => (ucrt_wcsnlen as *const ()).addr(),
        "_wcsxfrm_l" => (ucrt_wcsxfrm_l as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
