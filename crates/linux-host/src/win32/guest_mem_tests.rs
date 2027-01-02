// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `guest_mem.rs`.

use portable_executable::VirtualAddress;

use super::*;

#[test]
fn guest_mem_wide_and_ansi_handle_valid_empty_null_max_len_and_unpaired_surrogate() {
    // SAFETY: Pointer uji berasal dari array lokal valid & null eksplisit.
    unsafe {
        assert!(read_ansi_bytes(core::ptr::null(), 64).is_none());
        assert!(read_ansi_str(core::ptr::null(), 64).is_none());
        assert_eq!(read_ansi_str(c"".as_ptr().cast::<u8>(), 64), Some(""));
        assert_eq!(read_ansi_str(c"abc".as_ptr().cast::<u8>(), 64), Some("abc"));
        assert_eq!(read_ansi_bytes(b"abcdef".as_ptr(), 4), Some(&b"abcd"[..]));

        assert!(read_wide_units(core::ptr::null(), 64).is_none());
        let ok_w = [b'A' as u16, b'B' as u16, 0u16];
        assert_eq!(
            read_wide_units(ok_w.as_ptr(), 64).as_deref(),
            Some(&[b'A' as u16, b'B' as u16][..])
        );
        assert_eq!(read_wide_utf8(ok_w.as_ptr(), 64).as_deref(), Some(&b"AB"[..]));
        // Unpaired high surrogate (0xD800) harus ditangani tanpa panic (replacement char U+FFFD).
        let bad_sur = [0xD800u16, b'x' as u16, 0u16];
        let decoded =
            read_wide_utf8(bad_sur.as_ptr(), 64).unwrap_or_else(|| panic!("expected decoded"));
        assert!(decoded.ends_with(b"x"));
        assert_eq!(
            ansi_to_wide_nul(c"hi".as_ptr().cast::<u8>()).as_deref(),
            Some(&[b'h' as u16, b'i' as u16, 0][..])
        );
        assert_eq!(
            encode_utf16_nul(b"ok").as_slice(),
            &[b'o' as u16, b'k' as u16, 0]
        );
    }
}

#[test]
fn guest_mem_read_wide_handles_odd_aligned_buffer_and_missing_nul_at_max_units() {
    let mut raw = [0u8; 11];
    raw[1..3].copy_from_slice(&(b'X' as u16).to_le_bytes());
    raw[3..5].copy_from_slice(&(b'Y' as u16).to_le_bytes());
    raw[5..7].copy_from_slice(&(b'Z' as u16).to_le_bytes());
    raw[7..9].copy_from_slice(&(b'!' as u16).to_le_bytes());
    // SAFETY: `raw[1..9]` valid 4 unit UTF-16LE pada alamat tidak ter-align 2 byte.
    unsafe {
        let ptr = raw.as_ptr().add(1).cast::<u16>();
        let units = read_wide_units(ptr, 3).unwrap_or_else(|| panic!("expected 3 units"));
        assert_eq!(units.as_slice(), &[b'X' as u16, b'Y' as u16, b'Z' as u16]);
        let utf8 = read_wide_slice_utf8(ptr, 4).unwrap_or_else(|| panic!("expected 4 units"));
        assert_eq!(utf8.as_slice(), b"XYZ!");
    }
}

#[test]
fn guest_mem_write_wide_handles_zero_cap_exact_fit_and_truncation_with_nul() {
    let mut out = [0xFFFFu16; 6];
    // SAFETY: `out` valid writable 6 unit.
    unsafe {
        assert_eq!(write_wide_from_utf8(out.as_mut_ptr(), 0, b"hello"), 6);
        assert_eq!(out[0], 0xFFFF);
        assert_eq!(write_wide_from_utf8(out.as_mut_ptr(), 6, b"hello"), 5);
        assert_eq!(
            &out,
            &[
                b'h' as u16,
                b'e' as u16,
                b'l' as u16,
                b'l' as u16,
                b'o' as u16,
                0
            ]
        );
        let mut small = [0xFFFFu16; 3];
        assert_eq!(write_wide_from_utf8(small.as_mut_ptr(), 3, b"hello"), 2);
        assert_eq!(&small, &[b'h' as u16, b'e' as u16, 0]);
        let mut u32_out = 0u32;
        let mut u64_out = 0u64;
        write_out_u32(core::ptr::null_mut(), 7);
        write_out_u64(core::ptr::null_mut(), 9);
        write_out_u32(&mut u32_out, 7);
        write_out_u64(&mut u64_out, 9);
        assert_eq!((u32_out, u64_out), (7, 9));
    }
    assert_eq!(fn_addr_to_va(0), None);
    assert_eq!(
        fn_addr_to_va(0x1000).map(VirtualAddress::as_u64),
        Some(0x1000)
    );
}

#[test]
fn guest_mem_nul_helpers_reject_unterminated_buffers_at_limit() {
    let ansi_unterm = [b'a'; 8];
    let ansi_ok = b"abc\0def";
    let wide_unterm = [b'Z' as u16; 6];
    let wide_ok = [b'O' as u16, b'K' as u16, 0u16];
    // SAFETY: Seluruh array lokal valid dan readable sepanjang batas uji.
    unsafe {
        assert!(read_ansi_bytes_nul(core::ptr::null(), 8).is_none());
        assert_eq!(read_ansi_bytes_nul(ansi_unterm.as_ptr(), 4), None);
        assert_eq!(read_ansi_bytes_nul(ansi_ok.as_ptr(), 3), None);
        assert_eq!(read_ansi_bytes_nul(ansi_ok.as_ptr(), 4), Some(&b"abc"[..]));

        assert!(read_wide_units_nul(core::ptr::null(), 6).is_none());
        assert_eq!(read_wide_units_nul(wide_unterm.as_ptr(), 4), None);
        assert_eq!(read_wide_units_nul(wide_ok.as_ptr(), 2), None);
        assert_eq!(
            read_wide_units_nul(wide_ok.as_ptr(), 3).as_deref(),
            Some(&[b'O' as u16, b'K' as u16][..])
        );
        assert_eq!(read_wide_utf8_nul(wide_unterm.as_ptr(), 4), None);
        assert_eq!(read_wide_utf8_nul(wide_ok.as_ptr(), 3).as_deref(), Some(&b"OK"[..]));
    }
}

#[test]
fn guest_mem_typed_ops_reject_null_overflow_and_preserve_unaligned_values() {
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Pair {
        a: u32,
        b: u64,
    }

    // SAFETY: Seluruh pointer berasal dari buffer lokal valid atau null eksplisit.
    unsafe {
        assert_eq!(guest_bytes(core::ptr::null(), 0), Some(&[][..]));
        assert_eq!(guest_bytes(core::ptr::null(), 1), None);
        assert_eq!(
            guest_bytes_mut(core::ptr::null_mut(), 0).as_deref(),
            Some(&[][..])
        );
        assert!(guest_bytes_mut(core::ptr::null_mut(), 1).is_none());
        let mut raw = [0u8; 40];
        assert_eq!(guest_bytes(raw.as_ptr(), (isize::MAX as usize) + 1), None);
        assert!(guest_bytes_mut(raw.as_mut_ptr(), (isize::MAX as usize) + 1).is_none());
        assert_eq!(guest_bytes(raw.as_ptr(), 4).map(<[u8]>::len), Some(4));

        assert_eq!(read_opt::<u64>(core::ptr::null()), None);
        assert!(!write_opt::<u64>(core::ptr::null_mut(), 1));
        assert!(!zero_opt::<Pair>(core::ptr::null_mut()));
        let odd_pair_ptr = raw.as_mut_ptr().add(1).cast::<Pair>();
        let sample = Pair {
            a: 0x1122_3344,
            b: 0x5566_7788_99AA_BBCC,
        };
        assert!(write_opt(odd_pair_ptr, sample));
        assert_eq!(read_opt(odd_pair_ptr), Some(sample));
        assert!(zero_opt(odd_pair_ptr));
        assert_eq!(read_opt(odd_pair_ptr), Some(Pair { a: 0, b: 0 }));

        let src_vals = [0x0102_0304u32, 0x0506_0708u32, 0x090A_0B0Cu32];
        let odd_u32_ptr = raw.as_mut_ptr().add(3).cast::<u32>();
        assert_eq!(copy_to_guest(core::ptr::null_mut(), 3, &src_vals), 0);
        assert_eq!(copy_to_guest(odd_u32_ptr, 2, &src_vals), 2);
        let mut back = [0u32; 2];
        assert!(!copy_from_guest(core::ptr::null(), &mut back));
        assert!(copy_from_guest(core::ptr::null::<u32>(), &mut []));
        assert!(copy_from_guest(odd_u32_ptr, &mut back));
        assert_eq!(back, [0x0102_0304, 0x0506_0708]);
        let huge_cap = (isize::MAX as usize / core::mem::size_of::<u32>()) + 1;
        assert_eq!(copy_to_guest(odd_u32_ptr, huge_cap, &src_vals), 0);

        // Uji penolakan wraparound ruang alamat (`addr + byte_len > usize::MAX`).
        let wrap_ptr = core::ptr::without_provenance::<u8>(usize::MAX - 4);
        let wrap_mut = core::ptr::without_provenance_mut::<u8>(usize::MAX - 4);
        assert_eq!(guest_bytes(wrap_ptr, 16), None);
        assert!(guest_bytes_mut(wrap_mut, 16).is_none());
        let src_bytes = [1u8; 16];
        let mut dst_bytes = [0u8; 16];
        assert_eq!(copy_to_guest(wrap_mut, 16, &src_bytes), 0);
        assert!(!copy_from_guest(wrap_ptr, &mut dst_bytes));
    }
}
