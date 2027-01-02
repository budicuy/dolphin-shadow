// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `cursor_bitmap.rs`.

use super::*;

#[test]
fn cursor_bitmap_abi_sizes_match_win64_sdk() {
    assert_eq!(core::mem::size_of::<BitmapInfoHeaderLayout>(), 40);
    assert_eq!(core::mem::size_of::<IconInfoLayout>(), 32);
    assert_eq!(core::mem::size_of::<BitmapObjectLayout>(), 32);
    assert_eq!(core::mem::offset_of!(IconInfoLayout, hbm_mask), 16);
    assert_eq!(core::mem::offset_of!(IconInfoLayout, hbm_color), 24);
    assert_eq!(core::mem::offset_of!(BitmapObjectLayout, bm_bits), 24);
}

#[test]
fn cursor_bitmap_premultiply_and_32bpp_top_down_bottom_up() {
    assert_eq!(premultiply_bgra_to_argb8888(128, 255, 64, 128), [64, 128, 32, 128]);
    assert_eq!(premultiply_bgra_to_argb8888(255, 255, 255, 0), [0, 0, 0, 0]);
    assert_eq!(premultiply_bgra_to_argb8888(10, 20, 30, 255), [10, 20, 30, 255]);

    // Baris 0 visual = merah, baris 1 visual = biru (bottom-up: baris biru disimpan pertama).
    let bottom_up = [
        255u8, 0, 0, 255, 255, 0, 0, 255, // baris bawah (biru)
        0, 0, 255, 255, 0, 0, 255, 255, // baris atas (merah)
    ];
    let Some(c_bu) = convert_icon_to_argb8888(
        0,
        0,
        Some(RawBitmapView {
            width: 2,
            height: 2,
            bit_count: 32,
            stride_bytes: 8,
            pixels: &bottom_up,
        }),
        None,
    ) else {
        panic!("32bpp bottom-up conversion failed");
    };
    assert_eq!(&c_bu.pixels_argb8888[0..4], &[0, 0, 255, 255]);
    assert_eq!(&c_bu.pixels_argb8888[8..12], &[255, 0, 0, 255]);

    // Top-down: baris atas (merah) disimpan pertama.
    let top_down = [
        0u8, 0, 255, 255, 0, 0, 255, 255, // baris atas (merah)
        255, 0, 0, 255, 255, 0, 0, 255, // baris bawah (biru)
    ];
    let Some(c_td) = convert_icon_to_argb8888(
        0,
        0,
        Some(RawBitmapView {
            width: 2,
            height: -2,
            bit_count: 32,
            stride_bytes: 8,
            pixels: &top_down,
        }),
        None,
    ) else {
        panic!("32bpp top-down conversion failed");
    };
    assert_eq!(c_bu.pixels_argb8888, c_td.pixels_argb8888);
    assert_eq!(c_bu.hash_fnv1a, c_td.hash_fnv1a);

    let hash_diff_hs = fnv1a_cursor_hash(2, 2, 1, 0, &c_bu.pixels_argb8888);
    assert_ne!(hash_diff_hs, c_bu.hash_fnv1a);
}

#[test]
fn cursor_bitmap_32bpp_all_zero_alpha_falls_back_to_and_mask() {
    let color = [0u8, 0, 255, 0, 255, 0, 0, 0];
    let mask = [0b0100_0000u8, 0, 0, 0];
    let Some(cur) = convert_icon_to_argb8888(
        0,
        0,
        Some(RawBitmapView {
            width: 2,
            height: -1,
            bit_count: 32,
            stride_bytes: 8,
            pixels: &color,
        }),
        Some(RawBitmapView {
            width: 2,
            height: -1,
            bit_count: 1,
            stride_bytes: 4,
            pixels: &mask,
        }),
    ) else {
        panic!("all-zero-alpha fallback conversion failed");
    };
    assert_eq!(&cur.pixels_argb8888[0..4], &[0, 0, 255, 255]);
    assert_eq!(&cur.pixels_argb8888[4..8], &[0, 0, 0, 0]);
}

#[test]
fn cursor_bitmap_24bpp_and_monochrome_and_hotspot_clamp() {
    let color_24 = [0u8, 255, 0, 255, 0, 0, 0, 0];
    let mask_24 = [0b0100_0000u8, 0, 0, 0];
    let Some(c24) = convert_icon_to_argb8888(
        999,
        999,
        Some(RawBitmapView {
            width: 2,
            height: -1,
            bit_count: 24,
            stride_bytes: 8,
            pixels: &color_24,
        }),
        Some(RawBitmapView {
            width: 2,
            height: -1,
            bit_count: 1,
            stride_bytes: 4,
            pixels: &mask_24,
        }),
    ) else {
        panic!("24bpp conversion failed");
    };
    assert_eq!(c24.hotspot_x, 1);
    assert_eq!(c24.hotspot_y, 0);
    assert_eq!(&c24.pixels_argb8888[0..4], &[0, 255, 0, 255]);
    assert_eq!(&c24.pixels_argb8888[4..8], &[0, 0, 0, 0]);

    // Monokrom 2×2 top-down (tinggi 4 = 2 baris AND + 2 baris XOR).
    // Baris 0: (AND=0, XOR=0)=hitam opak, (AND=0, XOR=1)=putih opak
    // Baris 1: (AND=1, XOR=0)=transparan, (AND=1, XOR=1)=hitam opak (inversi)
    let mono = [
        0b0000_0000u8, 0, 0, 0, // AND row 0
        0b1100_0000u8, 0, 0, 0, // AND row 1
        0b0100_0000u8, 0, 0, 0, // XOR row 0
        0b0100_0000u8, 0, 0, 0, // XOR row 1
    ];
    let Some(cm) = convert_icon_to_argb8888(
        999,
        999,
        None,
        Some(RawBitmapView {
            width: 2,
            height: -4,
            bit_count: 1,
            stride_bytes: 4,
            pixels: &mono,
        }),
    ) else {
        panic!("monochrome conversion failed");
    };
    assert_eq!(cm.width, 2);
    assert_eq!(cm.height, 2);
    assert_eq!(cm.hotspot_x, 1);
    assert_eq!(cm.hotspot_y, 1);
    assert_eq!(&cm.pixels_argb8888[0..4], &[0, 0, 0, 255]);
    assert_eq!(&cm.pixels_argb8888[4..8], &[255, 255, 255, 255]);
    assert_eq!(&cm.pixels_argb8888[8..12], &[0, 0, 0, 0]);
    assert_eq!(&cm.pixels_argb8888[12..16], &[0, 0, 0, 255]);
}

#[test]
fn cursor_bitmap_rejects_zero_oversized_and_truncated_buffers() {
    assert!(convert_icon_to_argb8888(0, 0, None, None).is_none());
    let ok_buf = [0u8; 16];
    for (w, h, bpp) in [
        (0u32, 1i32, 32u16),
        (1, 0, 32),
        (257, 1, 32),
        (1, -257, 32),
        (1, i32::MIN, 32),
        (2, 2, 16),
    ] {
        assert!(
            convert_icon_to_argb8888(
                0,
                0,
                Some(RawBitmapView {
                    width: w,
                    height: h,
                    bit_count: bpp,
                    stride_bytes: 8,
                    pixels: &ok_buf,
                }),
                None,
            )
            .is_none()
        );
    }
    let short = [0u8; 4];
    assert!(
        convert_icon_to_argb8888(
            0,
            0,
            Some(RawBitmapView {
                width: 2,
                height: 2,
                bit_count: 32,
                stride_bytes: 8,
                pixels: &short,
            }),
            None,
        )
        .is_none()
    );
}

#[test]
fn cursor_bitmap_logical_size_handles_fractional_hidpi_and_zero_scale() {
    assert_eq!(compute_cursor_logical_size(32, 32, 4, 8, 150), (26, 26, 3, 6));
    assert_eq!(compute_cursor_logical_size(32, 32, 0, 0, 180), (21, 21, 0, 0));
    assert_eq!(compute_cursor_logical_size(1, 1, 0, 0, 240), (1, 1, 0, 0));
    assert_eq!(compute_cursor_logical_size(32, 32, 10, 12, 0), (32, 32, 10, 12));
}

#[test]
fn cursor_bitmap_rejects_truncated_and_mask_with_zero_alpha_color() {
    let color = [0u8, 0, 255, 0, 255, 0, 0, 0, 0, 255, 0, 0, 255, 255, 0, 0];
    let truncated_mask = [0u8; 4]; // hanya cukup 1 baris padahal height = 2 (stride = 4 -> butuh 8 byte)
    let Some(cur) = convert_icon_to_argb8888(
        0,
        0,
        Some(RawBitmapView {
            width: 2,
            height: -2,
            bit_count: 32,
            stride_bytes: 8,
            pixels: &color,
        }),
        Some(RawBitmapView {
            width: 2,
            height: -2,
            bit_count: 1,
            stride_bytes: 4,
            pixels: &truncated_mask,
        }),
    ) else {
        panic!("32bpp conversion with ignored truncated mask should still succeed");
    };
    assert_eq!(
        &cur.pixels_argb8888[0..4],
        &[0, 0, 0, 0],
        "mask terpotong tidak boleh mengubah piksel alpha-0 menjadi opak 0xFF"
    );
}
