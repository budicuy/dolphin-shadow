// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `mod.rs`.

use super::*;

#[test]
fn gdiplus_image_graphics_clear_draw_and_color_matrix() {
    let src_px = [0xFFu8; 4 * 4 * 4]; // opaque white 4x4
    let mut src = 0u64;
    assert_eq!(
        gdip_create_bitmap_from_scan0(4, 4, 16, 0, src_px.as_ptr(), &mut src),
        GP_OK
    );
    let mut dst = 0u64;
    assert_eq!(
        gdip_create_bitmap_from_scan0(4, 4, 0, 0, core::ptr::null(), &mut dst),
        GP_OK
    );
    let mut gr = 0u64;
    assert_eq!(gdip_get_image_graphics_context(dst, &mut gr), GP_OK);
    assert_eq!(draw::gdip_graphics_clear(gr, 0x0000_0000), GP_OK);

    let mut attrs = 0u64;
    assert_eq!(gdip_create_image_attributes(&mut attrs), GP_OK);
    let cm: [f32; 25] = [
        1.0, 0.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 0.0, 0.5, 0.0,
        0.0, 0.0, 0.0, 0.0, 1.0,
    ];
    assert_eq!(
        gdip_set_image_attributes_color_matrix(
            attrs,
            0,
            1,
            cm.as_ptr(),
            core::ptr::null(),
            0
        ),
        GP_OK
    );
    assert_eq!(
        draw::gdip_draw_image_rect_rect_i(gr, src, 0, 0, 4, 4, 0, 0, 4, 4, 2, attrs, 0, 0),
        GP_OK
    );
    let alpha = {
        let Ok(guard) = store().lock() else {
            panic!("gdiplus store poisoned");
        };
        let Some(img) = guard.images.get(&dst) else {
            panic!("dst image missing");
        };
        img.pixels_bgra[3]
    };
    assert_eq!(alpha, 128);

    assert_eq!(gdip_rotate_world_transform(gr, 90.0, 0), GP_OK);
    assert_eq!(gdip_reset_world_transform(gr), GP_OK);
    assert_eq!(draw::gdip_draw_image_rect(gr, src, 1.0, 1.0, 2.0, 2.0), GP_OK);
    let center_alpha = {
        let Ok(guard) = store().lock() else {
            panic!("gdiplus store poisoned");
        };
        let Some(img) = guard.images.get(&dst) else {
            panic!("dst image missing");
        };
        img.pixels_bgra[23]
    };
    assert_eq!(center_alpha, 255);

    let _ = gdip_dispose_image_attributes(attrs);
    let _ = gdip_delete_graphics(gr);
    let _ = gdip_dispose_image(dst);
    let _ = gdip_dispose_image(src);
}

#[test]
fn gdiplus_fill_ellipse_and_draw_arc_write_pixels() {
    let mut dst = 0u64;
    assert_eq!(
        gdip_create_bitmap_from_scan0(16, 16, 0, 0, core::ptr::null(), &mut dst),
        GP_OK
    );
    let mut gr = 0u64;
    assert_eq!(gdip_get_image_graphics_context(dst, &mut gr), GP_OK);
    let mut brush = 0u64;
    assert_eq!(gdip_create_solid_fill(0xFFFF_0000, &mut brush), GP_OK);
    assert_eq!(draw::gdip_fill_ellipse(gr, brush, 2.0, 2.0, 12.0, 12.0), GP_OK);
    let nz_ellipse = {
        let Ok(guard) = store().lock() else {
            panic!("gdiplus store poisoned");
        };
        let Some(img) = guard.images.get(&dst) else {
            panic!("dst image missing");
        };
        img.pixels_bgra
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[3] > 0)
            .count()
    };
    assert!(nz_ellipse > 50, "expected filled ellipse pixels, got {nz_ellipse}");

    assert_eq!(draw::gdip_graphics_clear(gr, 0), GP_OK);
    let mut pen = 0u64;
    assert_eq!(gdip_create_pen1(0xFF00_FF00, 2.0, 2, &mut pen), GP_OK);
    assert_eq!(
        draw::gdip_draw_arc(gr, pen, 2.0, 2.0, 12.0, 12.0, 0.0, 180.0),
        GP_OK
    );
    let nz_arc = {
        let Ok(guard) = store().lock() else {
            panic!("gdiplus store poisoned");
        };
        let Some(img) = guard.images.get(&dst) else {
            panic!("dst image missing");
        };
        img.pixels_bgra
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[3] > 0)
            .count()
    };
    assert!(nz_arc > 10, "expected arc pixels, got {nz_arc}");

    let _ = gdip_delete_pen(pen);
    let _ = gdip_delete_brush(brush);
    let _ = gdip_delete_graphics(gr);
    let _ = gdip_dispose_image(dst);
}
