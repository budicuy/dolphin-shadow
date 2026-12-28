// Copyright (c) budicuy by dolphin developer 2026
//! Helper logika CRT murni `no_std` (ramah Miri) untuk subset `msvcrt.dll` DXVK Wave 2A.

/// Flag kategori karakter `_iswctype` Windows (subset standar C locale).
pub const WCTYPE_UPPER: u16 = 0x0001;
/// Flag kategori huruf kecil (`_LOWER`).
pub const WCTYPE_LOWER: u16 = 0x0002;
/// Flag kategori digit desimal (`_DIGIT`).
pub const WCTYPE_DIGIT: u16 = 0x0004;
/// Flag kategori spasi putih (`_SPACE`).
pub const WCTYPE_SPACE: u16 = 0x0008;
/// Flag kategori tanda baca (`_PUNCT`).
pub const WCTYPE_PUNCT: u16 = 0x0010;
/// Flag kategori karakter kontrol (`_CONTROL`).
pub const WCTYPE_CONTROL: u16 = 0x0020;
/// Flag kategori spasi horizontal (`_BLANK`).
pub const WCTYPE_BLANK: u16 = 0x0040;
/// Flag kategori digit heksadesimal (`_HEX`).
pub const WCTYPE_HEX: u16 = 0x0080;
/// Flag kategori alfabet (`_ALPHA`).
pub const WCTYPE_ALPHA: u16 = 0x0103;

/// parse_u64_base - Mengurai integer tak bertanda 64-bit bergaya `strtoul`/`_strtoui64`.
///
/// # Parameters
/// - `bytes`: Slice byte ASCII sumber (tanpa kebutuhan null-terminator).
/// - `base`: Basis bilangan (`0` untuk deteksi otomatis `0x`/`0`, atau `2..=36`).
///
/// # Returns
/// Tuple `(value, consumed_len, overflow)`. Saat overflow, `value` bernilai `u64::MAX`.
///
/// # Context
/// Fungsi `no_std` murni bebas panic dan aman diuji di bawah Miri.
pub fn parse_u64_base(bytes: &[u8], base: u32) -> (u64, usize, bool) {
    let mut idx = 0usize;
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        idx += 1;
    }
    let mut negative = false;
    if idx < bytes.len() {
        if bytes[idx] == b'-' {
            negative = true;
            idx += 1;
        } else if bytes[idx] == b'+' {
            idx += 1;
        }
    }
    let mut radix = base;
    if radix == 0 {
        if bytes.get(idx) == Some(&b'0') {
            if matches!(bytes.get(idx + 1), Some(b'x' | b'X')) {
                radix = 16;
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
        idx += 2;
    }
    if !(2..=36).contains(&radix) {
        return (0, 0, false);
    }

    let radix_u64 = u64::from(radix);
    let mut acc = 0u64;
    let mut overflow = false;
    let mut any_digit = false;
    while let Some(&b) = bytes.get(idx) {
        let digit = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'z' => u32::from(b - b'a') + 10,
            b'A'..=b'Z' => u32::from(b - b'A') + 10,
            _ => break,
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
                Some(next) => acc = next,
                None => {
                    acc = u64::MAX;
                    overflow = true;
                }
            }
        }
        idx += 1;
    }
    if !any_digit {
        return (0, 0, false);
    }
    let value = if overflow {
        u64::MAX
    } else if negative {
        acc.wrapping_neg()
    } else {
        acc
    };
    (value, idx, overflow)
}

/// ldexp_f64 - Menghitung `value * 2^exp` murni `no_std` tanpa `libm`/`libc`.
///
/// # Parameters
/// - `value`: Nilai floating-point 64-bit input.
/// - `exp`: Eksponen pangkat dua bertanda.
///
/// # Returns
/// Hasil penskalaan `value * 2^exp` (menangani `0`, `NaN`, `Inf`, dan overflow/underflow).
///
/// # Context
/// Fungsi `no_std` murni bebas panic dan aman diuji di bawah Miri.
pub fn ldexp_f64(mut value: f64, mut exp: i32) -> f64 {
    if value == 0.0 || !value.is_finite() || exp == 0 {
        return value;
    }
    const TWO_POW_512: f64 = f64::from_bits((1023u64 + 512u64) << 52);
    const TWO_POW_NEG_512: f64 = f64::from_bits((1023u64 - 512u64) << 52);
    while exp > 512 {
        value *= TWO_POW_512;
        exp -= 512;
        if !value.is_finite() {
            return value;
        }
    }
    while exp < -512 {
        value *= TWO_POW_NEG_512;
        exp += 512;
        if value == 0.0 {
            return value;
        }
    }
    let scale = if exp >= 0 {
        f64::from_bits((1023u64.saturating_add(u64::try_from(exp).unwrap_or(0))) << 52)
    } else {
        let neg = u64::from(exp.unsigned_abs());
        f64::from_bits((1023u64.saturating_sub(neg)) << 52)
    };
    value * scale
}

/// ascii_to_lower_u16 - Mengonversi code unit UTF-16 huruf besar ASCII menjadi huruf kecil.
///
/// # Parameters
/// - `ch`: Code unit UTF-16 input.
///
/// # Returns
/// Code unit lowercase bila `'A'..='Z'`, selain itu nilai asli.
///
/// # Context
/// Fungsi `const` murni tanpa alokasi heap.
pub const fn ascii_to_lower_u16(ch: u16) -> u16 {
    if ch >= b'A' as u16 && ch <= b'Z' as u16 {
        ch + 32
    } else {
        ch
    }
}

/// ascii_to_upper_u16 - Mengonversi code unit UTF-16 huruf kecil ASCII menjadi huruf besar.
///
/// # Parameters
/// - `ch`: Code unit UTF-16 input.
///
/// # Returns
/// Code unit uppercase bila `'a'..='z'`, selain itu nilai asli.
///
/// # Context
/// Fungsi `const` murni tanpa alokasi heap.
pub const fn ascii_to_upper_u16(ch: u16) -> u16 {
    if ch >= b'a' as u16 && ch <= b'z' as u16 {
        ch - 32
    } else {
        ch
    }
}

/// is_wctype_match - Mengevaluasi apakah `ch` memenuhi bitmask kategori `_iswctype` Windows.
///
/// # Parameters
/// - `ch`: Code unit UTF-16 input.
/// - `mask`: Bitmask kategori (`WCTYPE_*`).
///
/// # Returns
/// `true` jika karakter cocok dengan salah satu bit kategori pada `mask`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap untuk locale `"C"`.
pub fn is_wctype_match(ch: u16, mask: u16) -> bool {
    if ch > 0x7F {
        return false;
    }
    let b = u8::try_from(ch).unwrap_or(0);
    let mut flags = 0u16;
    if b.is_ascii_uppercase() {
        flags |= WCTYPE_UPPER | 0x0100;
    }
    if b.is_ascii_lowercase() {
        flags |= WCTYPE_LOWER | 0x0100;
    }
    if b.is_ascii_digit() {
        flags |= WCTYPE_DIGIT | WCTYPE_HEX;
    }
    if b.is_ascii_hexdigit() {
        flags |= WCTYPE_HEX;
    }
    if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        flags |= WCTYPE_SPACE;
    }
    if matches!(b, b' ' | b'\t') {
        flags |= WCTYPE_BLANK;
    }
    if b.is_ascii_punctuation() {
        flags |= WCTYPE_PUNCT;
    }
    if b.is_ascii_control() {
        flags |= WCTYPE_CONTROL;
    }
    (flags & mask) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crt_helpers_parse_u64_base_handles_decimal_hex_auto_and_overflow() {
        assert_eq!(parse_u64_base(b"  12345abc", 10), (12345, 7, false));
        assert_eq!(parse_u64_base(b"0x1aF", 0), (0x1AF, 5, false));
        assert_eq!(parse_u64_base(b"077", 0), (0o77, 3, false));
        assert_eq!(parse_u64_base(b"-1", 10), (u64::MAX, 2, false));
        assert_eq!(parse_u64_base(b"abc", 10), (0, 0, false));
        assert_eq!(
            parse_u64_base(b"999999999999999999999999", 10),
            (u64::MAX, 24, true)
        );
    }

    #[test]
    fn crt_helpers_ldexp_f64_scales_normal_zero_and_extremes() {
        assert_eq!(ldexp_f64(1.5, 3), 12.0);
        assert_eq!(ldexp_f64(8.0, -3), 1.0);
        assert_eq!(ldexp_f64(0.0, 100), 0.0);
        assert!(ldexp_f64(1.0, 2000).is_infinite());
        assert_eq!(ldexp_f64(1.0, -2000), 0.0);
        assert!(ldexp_f64(f64::NAN, 4).is_nan());
    }

    #[test]
    fn crt_helpers_wctype_and_case_conversion_match_c_locale() {
        assert_eq!(ascii_to_lower_u16(b'Z' as u16), b'z' as u16);
        assert_eq!(ascii_to_upper_u16(b'a' as u16), b'A' as u16);
        assert!(is_wctype_match(b'7' as u16, WCTYPE_DIGIT));
        assert!(is_wctype_match(b'f' as u16, WCTYPE_HEX));
        assert!(is_wctype_match(b'A' as u16, WCTYPE_UPPER));
        assert!(is_wctype_match(b' ' as u16, WCTYPE_SPACE));
        assert!(!is_wctype_match(b'!' as u16, WCTYPE_ALPHA));
    }
}
