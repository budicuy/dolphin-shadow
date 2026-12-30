// Copyright (c) budicuy by dolphin developer 2026
//! Helper konversi numerik, UTF-8 multibyte, dan pengurutan in-place `#![no_std]` untuk UCRT.

use core::cmp::Ordering;

fn skip_ascii_ws(bytes: &[u8]) -> usize {
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    i
}

fn parse_radix_prefix(bytes: &[u8], mut idx: usize, base: u32) -> Option<(u32, usize, Option<usize>)> {
    let mut radix = base;
    let mut zero_fallback: Option<usize> = None;
    if radix == 0 {
        if bytes.get(idx) == Some(&b'0') {
            if matches!(bytes.get(idx + 1), Some(b'x' | b'X')) {
                radix = 16;
                zero_fallback = Some(idx + 1);
                idx += 2;
            } else {
                radix = 8;
            }
        } else {
            radix = 10;
        }
    } else if radix == 16
        && bytes.get(idx) == Some(&b'0')
        && matches!(bytes.get(idx + 1), Some(b'x' | b'X'))
    {
        zero_fallback = Some(idx + 1);
        idx += 2;
    }
    if !(2..=36).contains(&radix) {
        return None;
    }
    Some((radix, idx, zero_fallback))
}

fn ascii_digit_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 10),
        b'A'..=b'Z' => Some(u32::from(b - b'A') + 10),
        _ => None,
    }
}

/// parse_i64_base - Mengurai integer bertanda 64-bit bergaya `strtol`/`strtoll`.
///
/// # Parameters
/// - `bytes`: Irisan ASCII sumber.
/// - `base`: Basis bilangan (`0` untuk deteksi otomatis atau `2..=36`).
/// - `min`: Batas bawah representasi target (mis. `i32::MIN as i64` atau `i64::MIN`).
/// - `max`: Batas atas representasi target (mis. `i32::MAX as i64` atau `i64::MAX`).
///
/// # Returns
/// Tuple `(value, consumed_len, overflow)`.
///
/// # Context
/// Fungsi `no_std` murni dan aman diuji di bawah Miri.
pub fn parse_i64_base(bytes: &[u8], base: u32, min: i64, max: i64) -> (i64, usize, bool) {
    let mut idx = skip_ascii_ws(bytes);
    let mut negative = false;
    if let Some(&sign) = bytes.get(idx) {
        if sign == b'-' {
            negative = true;
            idx += 1;
        } else if sign == b'+' {
            idx += 1;
        }
    }
    let Some((radix, start_digits, zero_fallback)) = parse_radix_prefix(bytes, idx, base) else {
        return (0, 0, false);
    };
    idx = start_digits;
    let radix_u64 = u64::from(radix);
    let abs_limit = if negative {
        min.unsigned_abs()
    } else {
        u64::try_from(max.max(0)).unwrap_or(0)
    };
    let mut acc = 0u64;
    let mut overflow = false;
    let mut any_digit = false;
    while let Some(&b) = bytes.get(idx) {
        let Some(digit) = ascii_digit_val(b) else {
            break;
        };
        if digit >= radix {
            break;
        }
        any_digit = true;
        if !overflow {
            match acc
                .checked_mul(radix_u64)
                .and_then(|v| v.checked_add(u64::from(digit)))
            {
                Some(next) if next <= abs_limit => acc = next,
                _ => {
                    acc = abs_limit;
                    overflow = true;
                }
            }
        }
        idx += 1;
    }
    if !any_digit {
        if let Some(end_zero) = zero_fallback {
            return (0, end_zero, false);
        }
        return (0, 0, false);
    }
    if overflow {
        return (if negative { min } else { max }, idx, true);
    }
    let signed = if negative {
        if acc == i64::MIN.unsigned_abs() {
            i64::MIN
        } else {
            -i64::try_from(acc).unwrap_or(0)
        }
    } else {
        i64::try_from(acc).unwrap_or(max)
    };
    (signed.clamp(min, max), idx, false)
}

/// parse_u64_base_clamped - Mengurai integer tak bertanda dengan clamp batas atas target.
///
/// # Parameters
/// - `bytes`: Irisan ASCII sumber.
/// - `base`: Basis bilangan (`0` untuk deteksi otomatis atau `2..=36`).
/// - `max`: Batas atas target (mis. `u32::MAX as u64` atau `u64::MAX`).
///
/// # Returns
/// Tuple `(value, consumed_len, overflow)`.
///
/// # Context
/// Fungsi `no_std` murni dan aman diuji di bawah Miri.
pub fn parse_u64_base_clamped(bytes: &[u8], base: u32, max: u64) -> (u64, usize, bool) {
    let mut idx = skip_ascii_ws(bytes);
    let mut negative = false;
    if let Some(&sign) = bytes.get(idx) {
        if sign == b'-' {
            negative = true;
            idx += 1;
        } else if sign == b'+' {
            idx += 1;
        }
    }
    let Some((radix, start_digits, zero_fallback)) = parse_radix_prefix(bytes, idx, base) else {
        return (0, 0, false);
    };
    idx = start_digits;
    let radix_u64 = u64::from(radix);
    let mut acc = 0u64;
    let mut overflow = false;
    let mut any_digit = false;
    while let Some(&b) = bytes.get(idx) {
        let Some(digit) = ascii_digit_val(b) else {
            break;
        };
        if digit >= radix {
            break;
        }
        any_digit = true;
        if !overflow {
            match acc
                .checked_mul(radix_u64)
                .and_then(|v| v.checked_add(u64::from(digit)))
            {
                Some(next) if next <= max => acc = next,
                _ => {
                    acc = max;
                    overflow = true;
                }
            }
        }
        idx += 1;
    }
    if !any_digit {
        if let Some(end_zero) = zero_fallback {
            return (0, end_zero, false);
        }
        return (0, 0, false);
    }
    if overflow {
        return (max, idx, true);
    }
    let value = if negative {
        acc.wrapping_neg() & max
    } else {
        acc
    };
    (value, idx, false)
}

fn eq_ignore_ascii_prefix(bytes: &[u8], kw: &[u8]) -> bool {
    bytes.len() >= kw.len()
        && bytes[..kw.len()]
            .iter()
            .zip(kw.iter())
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
}

/// parse_f64_ext - Mengurai floating-point bergaya `strtod`/`wcstod`.
///
/// # Parameters
/// - `bytes`: Irisan ASCII sumber.
///
/// # Returns
/// Tuple `(value, consumed_len, overflow)`.
///
/// # Context
/// Fungsi `no_std` murni dan aman diuji di bawah Miri.
pub fn parse_f64_ext(bytes: &[u8]) -> (f64, usize, bool) {
    let mut idx = skip_ascii_ws(bytes);
    let mut negative = false;
    if let Some(&sign) = bytes.get(idx) {
        if sign == b'-' {
            negative = true;
            idx += 1;
        } else if sign == b'+' {
            idx += 1;
        }
    }
    let rest = &bytes[idx..];
    if eq_ignore_ascii_prefix(rest, b"infinity") {
        let v = if negative { f64::NEG_INFINITY } else { f64::INFINITY };
        return (v, idx + 8, false);
    }
    if eq_ignore_ascii_prefix(rest, b"inf") {
        let v = if negative { f64::NEG_INFINITY } else { f64::INFINITY };
        return (v, idx + 3, false);
    }
    if eq_ignore_ascii_prefix(rest, b"nan") {
        let v = if negative { -f64::NAN } else { f64::NAN };
        return (v, idx + 3, false);
    }

    let mut value = 0.0f64;
    let mut any_digit = false;
    while let Some(&b) = bytes.get(idx) {
        if !b.is_ascii_digit() {
            break;
        }
        any_digit = true;
        value = value * 10.0 + f64::from(b - b'0');
        idx += 1;
    }
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let mut scale = 0.1f64;
        while let Some(&b) = bytes.get(idx) {
            if !b.is_ascii_digit() {
                break;
            }
            any_digit = true;
            value += f64::from(b - b'0') * scale;
            scale *= 0.1;
            idx += 1;
        }
    }
    if !any_digit {
        return (0.0, 0, false);
    }
    let mut overflow = false;
    if matches!(bytes.get(idx), Some(b'e' | b'E')) {
        let exp_start = idx;
        idx += 1;
        let mut exp_neg = false;
        if let Some(&s) = bytes.get(idx) {
            if s == b'-' {
                exp_neg = true;
                idx += 1;
            } else if s == b'+' {
                idx += 1;
            }
        }
        let mut exp_digits = false;
        let mut exp: i32 = 0;
        while let Some(&b) = bytes.get(idx) {
            if !b.is_ascii_digit() {
                break;
            }
            exp_digits = true;
            exp = exp.saturating_mul(10).saturating_add(i32::from(b - b'0')).min(400);
            idx += 1;
        }
        if !exp_digits {
            idx = exp_start;
        } else if value != 0.0 {
            if exp > 308 {
                if exp_neg {
                    value = 0.0;
                } else {
                    value = f64::INFINITY;
                    overflow = true;
                }
            } else {
                let mut pow10 = 1.0f64;
                let mut rem = exp;
                let mut base10 = 10.0f64;
                while rem > 0 {
                    if (rem & 1) != 0 {
                        pow10 *= base10;
                    }
                    base10 *= base10;
                    rem >>= 1;
                }
                if exp_neg {
                    value /= pow10;
                } else {
                    value *= pow10;
                    if !value.is_finite() {
                        overflow = true;
                    }
                }
            }
        }
    }
    if negative {
        value = -value;
    }
    (value, idx, overflow)
}

/// Utf8Step - Hasil satu langkah dekode UTF-8 bergaya `mbrtowc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Utf8Step {
    /// Berhasil mendekode `(scalar_value, bytes_consumed)`.
    Char(u32, usize),
    /// Byte valid tetapi sekuens belum lengkap (`(size_t)-2`).
    Incomplete,
    /// Sekuens byte tidak valid (`EILSEQ` / `(size_t)-1`).
    Invalid,
}

/// decode_utf8_step - Mendekode satu code point UTF-8 dari awal irisan byte.
///
/// # Parameters
/// - `src`: Irisan byte sumber.
///
/// # Returns
/// `Utf8Step` yang membedakan karakter valid, tidak lengkap, dan rusak.
///
/// # Context
/// Fungsi `no_std` murni dan aman diuji di bawah Miri.
pub fn decode_utf8_step(src: &[u8]) -> Utf8Step {
    let Some(&b0) = src.first() else {
        return Utf8Step::Incomplete;
    };
    if b0 < 0x80 {
        return Utf8Step::Char(u32::from(b0), 1);
    }
    let (needed, min_val, mut acc) = if (0xC2..=0xDF).contains(&b0) {
        (2usize, 0x80u32, u32::from(b0 & 0x1F))
    } else if (0xE0..=0xEF).contains(&b0) {
        (3usize, 0x800u32, u32::from(b0 & 0x0F))
    } else if (0xF0..=0xF4).contains(&b0) {
        (4usize, 0x1_0000u32, u32::from(b0 & 0x07))
    } else {
        return Utf8Step::Invalid;
    };
    for idx in 1..needed {
        let Some(&b) = src.get(idx) else {
            return Utf8Step::Incomplete;
        };
        if (b & 0xC0) != 0x80 {
            return Utf8Step::Invalid;
        }
        acc = (acc << 6) | u32::from(b & 0x3F);
    }
    if acc < min_val || acc > 0x10_FFFF || (0xD800..=0xDFFF).contains(&acc) {
        return Utf8Step::Invalid;
    }
    Utf8Step::Char(acc, needed)
}

/// encode_utf8_scalar - Mengodekan satu scalar Unicode ke urutan byte UTF-8.
///
/// # Parameters
/// - `scalar`: Code point Unicode.
///
/// # Returns
/// `Some((buf, len))` bila valid, atau `None` untuk surrogate/di luar rentang Unicode.
///
/// # Context
/// Fungsi `no_std` murni dan aman diuji di bawah Miri.
pub fn encode_utf8_scalar(scalar: u32) -> Option<([u8; 4], usize)> {
    let ch = char::from_u32(scalar)?;
    let mut buf = [0u8; 4];
    let len = ch.encode_utf8(&mut buf).len();
    Some((buf, len))
}

fn sift_down<S>(
    state: &mut S,
    mut root: usize,
    end: usize,
    cmp: &mut impl FnMut(&mut S, usize, usize) -> Ordering,
    swap: &mut impl FnMut(&mut S, usize, usize),
) {
    loop {
        let left = root.saturating_mul(2).saturating_add(1);
        if left >= end {
            return;
        }
        let mut largest = root;
        if cmp(state, left, largest) == Ordering::Greater {
            largest = left;
        }
        let right = left + 1;
        if right < end && cmp(state, right, largest) == Ordering::Greater {
            largest = right;
        }
        if largest == root {
            return;
        }
        swap(state, root, largest);
        root = largest;
    }
}

/// heapsort_by_index - Mengurutkan indeks `0..len` secara in-place menggunakan heapsort O(n log n).
///
/// # Parameters
/// - `state`: Konteks array yang diurutkan.
/// - `len`: Jumlah elemen array.
/// - `cmp`: Pembanding antara dua indeks elemen.
/// - `swap`: Operasi tukar dua indeks elemen.
///
/// # Context
/// Fungsi `no_std` murni bebas `unsafe` dan bebas alokasi heap (aman di bawah Miri).
pub fn heapsort_by_index<S>(
    state: &mut S,
    len: usize,
    mut cmp: impl FnMut(&mut S, usize, usize) -> Ordering,
    mut swap: impl FnMut(&mut S, usize, usize),
) {
    if len < 2 {
        return;
    }
    let mut start = len / 2;
    while start > 0 {
        start -= 1;
        sift_down(state, start, len, &mut cmp, &mut swap);
    }
    let mut end = len;
    while end > 1 {
        end -= 1;
        swap(state, 0, end);
        sift_down(state, 0, end, &mut cmp, &mut swap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crt_ext_parse_i64_and_u64_handle_bases_signs_and_erange() {
        assert_eq!(parse_i64_base(b"  -42xyz", 10, i64::MIN, i64::MAX), (-42, 5, false));
        assert_eq!(parse_i64_base(b"0x7f", 0, i64::MIN, i64::MAX), (0x7F, 4, false));
        assert_eq!(parse_i64_base(b"077", 0, i64::MIN, i64::MAX), (0o77, 3, false));
        assert_eq!(parse_i64_base(b"abc", 10, i64::MIN, i64::MAX), (0, 0, false));
        assert_eq!(
            parse_i64_base(b"99999999999999999999", 10, i64::MIN, i64::MAX),
            (i64::MAX, 20, true)
        );
        assert_eq!(
            parse_i64_base(b"-99999999999999999999", 10, i64::MIN, i64::MAX),
            (i64::MIN, 21, true)
        );
        assert_eq!(
            parse_i64_base(b"5000000000", 10, i64::from(i32::MIN), i64::from(i32::MAX)),
            (i64::from(i32::MAX), 10, true)
        );
        assert_eq!(
            parse_u64_base_clamped(b"99999999999999999999999", 10, u64::MAX),
            (u64::MAX, 23, true)
        );
        assert_eq!(
            parse_u64_base_clamped(b"0xFFFFFFFFFFFFFFFF", 16, u64::from(u32::MAX)),
            (u64::from(u32::MAX), 18, true)
        );
        // Review fix #4: "0x" / "0xZZ" with base 0 or 16 parses leading '0' (consumed = 1).
        assert_eq!(parse_i64_base(b"0xZZ", 0, i64::MIN, i64::MAX), (0, 1, false));
        assert_eq!(parse_i64_base(b"0x", 16, i64::MIN, i64::MAX), (0, 1, false));
        assert_eq!(parse_u64_base_clamped(b"0xZZ", 0, u64::MAX), (0, 1, false));
        assert_eq!(parse_u64_base_clamped(b"0x", 16, u64::MAX), (0, 1, false));
    }

    #[test]
    fn crt_ext_parse_f64_handles_exp_inf_nan_and_overflow() {
        let (v, n, ov) = parse_f64_ext(b"  -1.25e2!");
        assert!((v - (-125.0)).abs() < 1e-12);
        assert_eq!(n, 9);
        assert!(!ov);

        let (inf_v, inf_n, inf_ov) = parse_f64_ext(b"infinity");
        assert!(inf_v.is_infinite() && inf_v.is_sign_positive());
        assert_eq!(inf_n, 8);
        assert!(!inf_ov);

        let (nan_v, nan_n, _) = parse_f64_ext(b"NaN");
        assert!(nan_v.is_nan());
        assert_eq!(nan_n, 3);

        let (ov_v, _, ov_flag) = parse_f64_ext(b"1e400");
        assert!(ov_v.is_infinite());
        assert!(ov_flag);
    }

    #[test]
    fn crt_ext_utf8_decode_encode_handles_ascii_multibyte_incomplete_and_invalid() {
        assert_eq!(decode_utf8_step(b"\0"), Utf8Step::Char(0, 1));
        assert_eq!(decode_utf8_step(b"A"), Utf8Step::Char(u32::from(b'A'), 1));
        assert_eq!(decode_utf8_step(&[0xC3, 0xA9]), Utf8Step::Char(0xE9, 2));
        assert_eq!(decode_utf8_step(&[0xE2, 0x82, 0xAC]), Utf8Step::Char(0x20AC, 3));
        assert_eq!(decode_utf8_step(&[0xE2, 0x82]), Utf8Step::Incomplete);
        assert_eq!(decode_utf8_step(&[0xFF]), Utf8Step::Invalid);
        assert_eq!(decode_utf8_step(&[0xC0, 0xAF]), Utf8Step::Invalid);

        assert_eq!(encode_utf8_scalar(0xE9), Some(([0xC3, 0xA9, 0, 0], 2)));
        assert_eq!(encode_utf8_scalar(0xD800), None);
    }

    #[test]
    fn crt_ext_heapsort_handles_empty_single_duplicates_and_reversed() {
        let mut empty: [i32; 0] = [];
        heapsort_by_index(&mut empty, 0, |s, a, b| s[a].cmp(&s[b]), |s, a, b| s.swap(a, b));

        let mut single = [7];
        heapsort_by_index(&mut single, 1, |s, a, b| s[a].cmp(&s[b]), |s, a, b| s.swap(a, b));
        assert_eq!(single, [7]);

        let mut dup = [5, 1, 5, 3, 2, 1, 4, 0, 3];
        let dup_len = dup.len();
        heapsort_by_index(&mut dup, dup_len, |s, a, b| s[a].cmp(&s[b]), |s, a, b| s.swap(a, b));
        assert_eq!(dup, [0, 1, 1, 2, 3, 3, 4, 5, 5]);

        let mut rev = [9, 8, 7, 6, 5, 4, 3, 2, 1];
        let rev_len = rev.len();
        heapsort_by_index(&mut rev, rev_len, |s, a, b| s[a].cmp(&s[b]), |s, a, b| s.swap(a, b));
        assert_eq!(rev, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}
