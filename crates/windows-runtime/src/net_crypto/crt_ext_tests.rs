// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `crt_ext.rs`.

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
