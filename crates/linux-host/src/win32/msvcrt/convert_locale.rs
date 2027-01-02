// Copyright (c) budicuy by dolphin developer 2026
//! Handler UCRT konversi numerik, multibyte UTF-8, locale/pctype, `lroundf`, dan `qsort`.

use portable_executable::VirtualAddress;
use smallvec::SmallVec;
use windows_runtime::net_crypto::crt_ext::{
    Utf8Step, decode_utf8_step, encode_utf8_scalar, heapsort_by_index, parse_f64_ext,
    parse_i64_base, parse_u64_base_clamped,
};
use windows_runtime::net_crypto::crt_helpers::{
    WCTYPE_CONTROL, WCTYPE_DIGIT, WCTYPE_HEX, WCTYPE_LOWER, WCTYPE_PUNCT, WCTYPE_SPACE,
    WCTYPE_UPPER,
};

use super::ucrt::trunc_f64;
use super::*;
use crate::win32::guest_mem;

const CRT_ERANGE: i32 = 34;
const CRT_EILSEQ: i32 = 42;
const CRT_EINVAL_LOCAL: i32 = 22;

const fn build_ascii_pctype_table() -> [u16; 257] {
    let mut table = [0u16; 257];
    // Slot 0 digunakan untuk EOF (-1), indeks 1..=256 untuk byte 0..=255.
    let mut i = 0usize;
    while i < 128 {
        let b = i as u8;
        let mut flags = 0u16;
        if b >= b'A' && b <= b'Z' {
            flags |= WCTYPE_UPPER | 0x0100;
        }
        if b >= b'a' && b <= b'z' {
            flags |= WCTYPE_LOWER | 0x0100;
        }
        if b >= b'0' && b <= b'9' {
            flags |= WCTYPE_DIGIT | WCTYPE_HEX;
        }
        if (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F') {
            flags |= WCTYPE_HEX;
        }
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0B || b == 0x0C {
            flags |= WCTYPE_SPACE;
        }
        if (b >= 0x21 && b <= 0x2F)
            || (b >= 0x3A && b <= 0x40)
            || (b >= 0x5B && b <= 0x60)
            || (b >= 0x7B && b <= 0x7E)
        {
            flags |= WCTYPE_PUNCT;
        }
        if b < 0x20 || b == 0x7F {
            flags |= WCTYPE_CONTROL;
        }
        if b == b' ' || b == b'\t' {
            flags |= 0x0040;
        }
        table[i + 1] = flags;
        i += 1;
    }
    table
}

static ASCII_PCTYPE_TABLE: [u16; 257] = build_ascii_pctype_table();

/// pctype_table_ptr - Mengembalikan pointer tabel `_pctype` untuk indeks `0..=255`.
pub(super) fn pctype_table_ptr() -> *const u16 {
    // SAFETY: `ASCII_PCTYPE_TABLE` berukuran 257 elemen sehingga `.add(1)` berada dalam alokasi statis.
    unsafe { ASCII_PCTYPE_TABLE.as_ptr().add(1) }
}

fn read_wide_ascii_prefix(ptr: *const u16) -> Option<(SmallVec<[u8; 128]>, usize)> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u8; 128]>::new();
    let mut i = 0usize;
    while i < 1024 {
        // SAFETY: Pemanggil Win64 menjamin `ptr` null-terminated UTF-16LE.
        let ch = unsafe { guest_mem::read_opt(ptr.add(i)) }.unwrap_or(0);
        if ch == 0 {
            break;
        }
        out.push(if ch < 0x80 {
            u8::try_from(ch).unwrap_or(b'?')
        } else {
            b'?'
        });
        i += 1;
    }
    Some((out, i))
}

unsafe fn write_endptr_u8(endptr: *mut *const u8, start: *const u8, consumed: usize) {
    if !endptr.is_null() {
        // SAFETY: Pemanggil menjamin `endptr` writable 8 byte dan `consumed <= len(start)`.
        unsafe { guest_mem::write_opt(endptr, start.add(consumed)) };
    }
}

unsafe fn write_endptr_u16(endptr: *mut *const u16, start: *const u16, consumed: usize) {
    if !endptr.is_null() {
        // SAFETY: Pemanggil menjamin `endptr` writable 8 byte dan `consumed <= len(start)`.
        unsafe { guest_mem::write_opt(endptr, start.add(consumed)) };
    }
}

fn parse_valid_base(base: i32) -> Option<u32> {
    if base == 0 || (2..=36).contains(&base) {
        u32::try_from(base).ok()
    } else {
        None
    }
}

pub(crate) extern "win64" fn ucrt_strtol(s: *const u8, endptr: *mut *const u8, base: i32) -> i32 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0;
    };
    let Some(bytes) = c_str_bytes(s) else {
        // SAFETY: `s` null, `endptr` ditulis null bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) = parse_i64_base(bytes, radix, i64::from(i32::MIN), i64::from(i32::MAX));
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u8(endptr, s, consumed) };
    i32::try_from(val).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_strtoll(s: *const u8, endptr: *mut *const u8, base: i32) -> i64 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0;
    };
    let Some(bytes) = c_str_bytes(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) = parse_i64_base(bytes, radix, i64::MIN, i64::MAX);
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u8(endptr, s, consumed) };
    val
}

pub(crate) extern "win64" fn ucrt_strtoull(s: *const u8, endptr: *mut *const u8, base: i32) -> u64 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0;
    };
    let Some(bytes) = c_str_bytes(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) = parse_u64_base_clamped(bytes, radix, u64::MAX);
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u8(endptr, s, consumed) };
    val
}

pub(crate) extern "win64" fn ucrt_strtod_l(
    s: *const u8,
    endptr: *mut *const u8,
    _locale: *const u8,
) -> f64 {
    let Some(bytes) = c_str_bytes(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u8(endptr, s, 0) };
        return 0.0;
    };
    let (val, consumed, ov) = parse_f64_ext(bytes);
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u8(endptr, s, consumed) };
    val
}

pub(crate) extern "win64" fn ucrt_wcstol(s: *const u16, endptr: *mut *const u16, base: i32) -> i32 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let Some((bytes, _)) = read_wide_ascii_prefix(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) =
        parse_i64_base(&bytes, radix, i64::from(i32::MIN), i64::from(i32::MAX));
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u16(endptr, s, consumed) };
    i32::try_from(val).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_wcstoll(s: *const u16, endptr: *mut *const u16, base: i32) -> i64 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let Some((bytes, _)) = read_wide_ascii_prefix(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) = parse_i64_base(&bytes, radix, i64::MIN, i64::MAX);
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u16(endptr, s, consumed) };
    val
}

pub(crate) extern "win64" fn ucrt_wcstoul(s: *const u16, endptr: *mut *const u16, base: i32) -> u32 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let Some((bytes, _)) = read_wide_ascii_prefix(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) = parse_u64_base_clamped(&bytes, radix, u64::from(u32::MAX));
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u16(endptr, s, consumed) };
    u32::try_from(val).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_wcstoull(s: *const u16, endptr: *mut *const u16, base: i32) -> u64 {
    let Some(radix) = parse_valid_base(base) else {
        set_crt_errno(CRT_EINVAL_LOCAL);
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let Some((bytes, _)) = read_wide_ascii_prefix(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0;
    };
    let (val, consumed, ov) = parse_u64_base_clamped(&bytes, radix, u64::MAX);
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u16(endptr, s, consumed) };
    val
}

pub(crate) extern "win64" fn ucrt_wcstod(s: *const u16, endptr: *mut *const u16) -> f64 {
    let Some((bytes, _)) = read_wide_ascii_prefix(s) else {
        // SAFETY: `endptr` aman ditulis bila non-null.
        unsafe { write_endptr_u16(endptr, s, 0) };
        return 0.0;
    };
    let (val, consumed, ov) = parse_f64_ext(&bytes);
    if ov {
        set_crt_errno(CRT_ERANGE);
    }
    // SAFETY: `consumed <= bytes.len()`.
    unsafe { write_endptr_u16(endptr, s, consumed) };
    val
}

pub(crate) extern "win64" fn ucrt_wcstof(s: *const u16, endptr: *mut *const u16) -> f32 {
    let d = ucrt_wcstod(s, endptr);
    let f = d as f32;
    if (d.is_finite() && f.is_infinite()) || (d != 0.0 && f == 0.0) {
        set_crt_errno(CRT_ERANGE);
    }
    f
}

pub(crate) extern "win64" fn ucrt_mbrtowc(
    pwc: *mut u16,
    s: *const u8,
    n: u64,
    _ps: *mut u64,
) -> u64 {
    if s.is_null() {
        return 0;
    }
    if n == 0 {
        return u64::MAX.wrapping_sub(1);
    }
    // SAFETY: `s` non-null dan `n >= 1`, baca byte pertama dahulu tanpa membentuk slice 4-byte.
    let b0 = unsafe { guest_mem::read_opt(s) }.unwrap_or(0);
    let expected_len: usize = if b0 < 0x80 {
        1
    } else if (0xC2..=0xDF).contains(&b0) {
        2
    } else if (0xE0..=0xEF).contains(&b0) {
        3
    } else if (0xF0..=0xF4).contains(&b0) {
        4
    } else {
        set_crt_errno(CRT_EILSEQ);
        return u64::MAX;
    };
    let max_read = usize::try_from(n.min(4)).unwrap_or(4);
    let mut local = [0u8; 4];
    local[0] = b0;
    let mut got = 1usize;
    while got < expected_len && got < max_read {
        // SAFETY: `got < max_read <= n` dan byte sebelumnya valid (bukan terminator `\0`).
        local[got] = unsafe { guest_mem::read_opt(s.add(got)) }.unwrap_or(0);
        got += 1;
    }
    match decode_utf8_step(&local[..got]) {
        Utf8Step::Char(cp, used) => {
            let unit = u16::try_from(cp).unwrap_or(0xFFFD);
            // SAFETY: `pwc` dicek null oleh `guest_mem::write_opt` dan writable 2 byte.
            unsafe { guest_mem::write_opt(pwc, unit) };
            if cp == 0 {
                0
            } else {
                u64::try_from(used).unwrap_or(0)
            }
        }
        Utf8Step::Incomplete => u64::MAX.wrapping_sub(1),
        Utf8Step::Invalid => {
            set_crt_errno(CRT_EILSEQ);
            u64::MAX
        }
    }
}

pub(crate) extern "win64" fn ucrt_mbtowc_l(
    pwc: *mut u16,
    s: *const u8,
    n: u64,
    _locale: *const u8,
) -> i32 {
    if s.is_null() {
        return 0;
    }
    let rc = ucrt_mbrtowc(pwc, s, n, core::ptr::null_mut());
    if rc == u64::MAX || rc == u64::MAX.wrapping_sub(1) {
        return -1;
    }
    i32::try_from(rc).unwrap_or(-1)
}

pub(crate) extern "win64" fn ucrt_mbsrtowcs(
    dst: *mut u16,
    src_ptr: *mut *const u8,
    len: u64,
    _ps: *mut u64,
) -> u64 {
    if src_ptr.is_null() {
        set_crt_errno(CRT_EINVAL_LOCAL);
        return u64::MAX;
    }
    // SAFETY: `src_ptr` non-null dan readable 8 byte.
    let mut cur = unsafe { guest_mem::read_opt(src_ptr) }.unwrap_or(core::ptr::null());
    if cur.is_null() {
        return 0;
    }
    let limit = if dst.is_null() { usize::MAX } else { usize::try_from(len).unwrap_or(0) };
    let mut count = 0usize;
    while count < limit {
        // SAFETY: `cur` menunjuk string multibyte null-terminated.
        let b0 = unsafe { guest_mem::read_opt(cur) }.unwrap_or(0);
        if b0 == 0 {
            if !dst.is_null() {
                // SAFETY: `count < limit` menjamin slot null-terminator valid.
                unsafe {
                    guest_mem::write_opt(dst.add(count), 0u16);
                    guest_mem::write_opt(src_ptr, core::ptr::null());
                }
            }
            return u64::try_from(count).unwrap_or(0);
        }
        let mut unit = 0u16;
        let used = ucrt_mbrtowc(&mut unit, cur, 4, core::ptr::null_mut());
        if used == u64::MAX || used == u64::MAX.wrapping_sub(1) {
            if !dst.is_null() {
                // SAFETY: Memperbarui `*src_ptr` ke byte rusak sesuai kontrak `mbsrtowcs`.
                unsafe { guest_mem::write_opt(src_ptr, cur) };
            }
            set_crt_errno(CRT_EILSEQ);
            return u64::MAX;
        }
        if !dst.is_null() {
            // SAFETY: `count < limit`.
            unsafe { guest_mem::write_opt(dst.add(count), unit) };
        }
        // SAFETY: `used` berada dalam `1..=4`.
        cur = unsafe { cur.add(usize::try_from(used).unwrap_or(1)) };
        count += 1;
    }
    if !dst.is_null() {
        // SAFETY: Memperbarui `*src_ptr` ke posisi berhenti.
        unsafe { guest_mem::write_opt(src_ptr, cur) };
    }
    u64::try_from(count).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_wcrtomb(s: *mut u8, wc: u16, _ps: *mut u64) -> u64 {
    if s.is_null() {
        return 1;
    }
    let Some((buf, len)) = encode_utf8_scalar(u32::from(wc)) else {
        set_crt_errno(CRT_EILSEQ);
        return u64::MAX;
    };
    // SAFETY: Pemanggil menjamin `s` writable minimal `MB_CUR_MAX` (4) byte.
    unsafe { guest_mem::copy_to_guest(s, len, &buf[..len]) };
    u64::try_from(len).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_wcrtomb_s(
    retval: *mut u64,
    dst: *mut u8,
    size_in_bytes: u64,
    wc: u16,
    ps: *mut u64,
) -> i32 {
    if dst.is_null() {
        // SAFETY: `retval` dicek null oleh `guest_mem::write_opt`.
        unsafe { guest_mem::write_opt(retval, 1u64) };
        return 0;
    }
    let Some((buf, len)) = encode_utf8_scalar(u32::from(wc)) else {
        // SAFETY: `retval` dicek null oleh `guest_mem::write_opt`.
        unsafe { guest_mem::write_opt(retval, u64::MAX) };
        set_crt_errno(CRT_EILSEQ);
        return CRT_EILSEQ;
    };
    if size_in_bytes < u64::try_from(len).unwrap_or(u64::MAX) {
        set_crt_errno(CRT_ERANGE);
        return CRT_ERANGE;
    }
    let _ = ps;
    // SAFETY: `size_in_bytes >= len`.
    unsafe { guest_mem::copy_to_guest(dst, len, &buf[..len]) };
    // SAFETY: `retval` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(retval, u64::try_from(len).unwrap_or(0)) };
    0
}

pub(crate) extern "win64" fn ucrt_configthreadlocale(_flag: i32) -> i32 {
    2 // _DISABLE_PER_THREAD_LOCALE
}

pub(crate) extern "win64" fn ucrt_create_locale(_category: i32, _locale: *const u8) -> *mut u8 {
    core::ptr::null_mut()
}

pub(crate) extern "win64" fn ucrt_free_locale(_locale: *mut u8) {}

pub(crate) extern "win64" fn ucrt_pctype_func() -> *const u16 {
    pctype_table_ptr()
}

pub(crate) extern "win64" fn ucrt_strftime_l(
    buf: *mut u8,
    maxsize: u64,
    fmt: *const u8,
    tm_ptr: *const u8,
    _locale: *const u8,
) -> u64 {
    msvcrt_strftime(buf, maxsize, fmt, tm_ptr)
}

pub(crate) extern "win64" fn ucrt_lroundf(x: f32) -> i32 {
    if !x.is_finite() {
        return 0;
    }
    let rounded = if x >= 0.0 {
        let base = trunc_f64(f64::from(x));
        if f64::from(x) - base >= 0.5 { base + 1.0 } else { base }
    } else {
        let base = trunc_f64(f64::from(x));
        if base - f64::from(x) >= 0.5 { base - 1.0 } else { base }
    };
    rounded.clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
}

struct QsortCtx {
    base: *mut u8,
    width: usize,
    cmp: extern "win64" fn(*const u8, *const u8) -> i32,
}

pub(crate) extern "win64" fn ucrt_qsort(
    base: *mut u8,
    num: u64,
    width: u64,
    cmp: extern "win64" fn(*const u8, *const u8) -> i32,
) {
    let Ok(count) = usize::try_from(num) else {
        return;
    };
    let Ok(elem_size) = usize::try_from(width) else {
        return;
    };
    if base.is_null() || count < 2 || elem_size == 0 {
        return;
    }
    let mut ctx = QsortCtx {
        base,
        width: elem_size,
        cmp,
    };
    heapsort_by_index(
        &mut ctx,
        count,
        |c, a, b| {
            // SAFETY: `a, b < count` sehingga pointer elemen berada dalam alokasi `base`.
            let (pa, pb) = unsafe { (c.base.add(a * c.width), c.base.add(b * c.width)) };
            (c.cmp)(pa, pb).cmp(&0)
        },
        |c, a, b| {
            if a == b {
                return;
            }
            // SAFETY: `a != b` dan keduanya `< count`, swap byte-per-byte aman tanpa overlap.
            unsafe {
                let pa = c.base.add(a * c.width);
                let pb = c.base.add(b * c.width);
                for off in 0..c.width {
                    core::ptr::swap(pa.add(off), pb.add(off));
                }
            }
        },
    );
}

/// resolve_convert_locale_symbol - Resolver 22 simbol konversi/locale/utility UCRT.
pub(super) fn resolve_convert_locale_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "mbrtowc" => (ucrt_mbrtowc as *const ()).addr(),
        "mbsrtowcs" => (ucrt_mbsrtowcs as *const ()).addr(),
        "_strtod_l" => (ucrt_strtod_l as *const ()).addr(),
        "strtol" => (ucrt_strtol as *const ()).addr(),
        "strtoll" => (ucrt_strtoll as *const ()).addr(),
        "strtoull" => (ucrt_strtoull as *const ()).addr(),
        "wcrtomb" => (ucrt_wcrtomb as *const ()).addr(),
        "wcrtomb_s" => (ucrt_wcrtomb_s as *const ()).addr(),
        "wcstod" => (ucrt_wcstod as *const ()).addr(),
        "wcstof" => (ucrt_wcstof as *const ()).addr(),
        "wcstol" => (ucrt_wcstol as *const ()).addr(),
        "wcstoll" => (ucrt_wcstoll as *const ()).addr(),
        "wcstoul" => (ucrt_wcstoul as *const ()).addr(),
        "wcstoull" => (ucrt_wcstoull as *const ()).addr(),
        "_configthreadlocale" => (ucrt_configthreadlocale as *const ()).addr(),
        "_create_locale" => (ucrt_create_locale as *const ()).addr(),
        "_free_locale" => (ucrt_free_locale as *const ()).addr(),
        "__pctype_func" => (ucrt_pctype_func as *const ()).addr(),
        "_strftime_l" => (ucrt_strftime_l as *const ()).addr(),
        "lroundf" => (ucrt_lroundf as *const ()).addr(),
        "qsort" => (ucrt_qsort as *const ()).addr(),
        "_mbtowc_l" => (ucrt_mbtowc_l as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
