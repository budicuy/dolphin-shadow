// Copyright (c) budicuy by dolphin developer 2026
//! Unit test parser TrueType dan rasterizer scanline.

use super::*;
use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read,
};

fn read_test_ttf() -> Vec<u8> {
    let candidates: &[&[u8]] = &[
        b"/usr/share/fonts/TTF/DejaVuSans.ttf\0",
        b"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf\0",
        b"/usr/share/fonts/liberation/LiberationSans-Regular.ttf\0",
        b"/usr/share/fonts/noto/NotoSans-Regular.ttf\0",
    ];
    for path in candidates {
        let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0) else {
            continue;
        };
        let Ok(sz) = sys_fstat_size(fd) else {
            let _ = sys_close(fd);
            continue;
        };
        let Ok(len) = usize::try_from(sz) else {
            let _ = sys_close(fd);
            continue;
        };
        let mut buf = alloc::vec![0u8; len];
        let mut off = 0usize;
        while off < len {
            match sys_read(fd, &mut buf[off..]) {
                Ok(0) => break,
                Ok(n) => off = off.saturating_add(n),
                Err(_) => {
                    off = 0;
                    break;
                }
            }
        }
        let _ = sys_close(fd);
        if off > 0 {
            buf.truncate(off);
            return buf;
        }
    }
    panic!("sistem host harus memiliki minimal satu file font TTF untuk pengujian");
}

#[test]
fn truetype_parse_rejects_empty_and_truncated_sfnt_headers() {
    assert!(SfntFont::parse(&[]).is_none());
    assert!(SfntFont::parse(&[0u8; 11]).is_none());
    // Valid magic, numTables = 4, but truncated directory (< 12 + 4*16 = 76 bytes).
    let bad = [0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(SfntFont::parse(&bad).is_none());
    // Invalid SFNT magic.
    let bad_magic = [b'X', b'Y', b'Z', b'!', 0x00, 0x00, 0, 0, 0, 0, 0, 0];
    assert!(SfntFont::parse(&bad_magic).is_none());
}

#[test]
fn truetype_tables_and_metrics_parse_real_system_ttf() {
    let bytes = read_test_ttf();
    let Some(font) = SfntFont::parse(&bytes) else {
        panic!("font TTF sistem valid harus berhasil diparsing");
    };
    let Some(head) = font.table_slice(*b"head") else {
        panic!("tabel `head` harus ditemukan");
    };
    assert!(head.len() >= 54);
    assert_eq!(&head[0..4], &[0x00, 0x01, 0x00, 0x00]);
    assert!(font.table_slice(*b"cmap").is_some());
    assert!(font.table_slice(*b"glyf").is_some());
    assert!(font.table_slice(*b"loca").is_some());
    assert!(font.table_slice(*b"ZZZZ").is_none());

    let m = font.font_metrics();
    assert!(m.units_per_em >= 512 && m.units_per_em <= 4096);
    assert!(m.ascent > 0);
    assert!(m.descent > 0);
    assert!(m.num_glyphs > 256);
    assert!(m.num_h_metrics > 0);
}

#[test]
fn truetype_cmap_and_glyph_metrics_resolve_ascii_and_space() {
    let bytes = read_test_ttf();
    let Some(font) = SfntFont::parse(&bytes) else {
        panic!("parse gagal");
    };
    let gid_a = font.glyph_index(u32::from(b'A'));
    let gid_h = font.glyph_index(u32::from(b'H'));
    let gid_space = font.glyph_index(u32::from(b' '));
    assert_ne!(gid_a, 0);
    assert_ne!(gid_h, 0);
    assert_ne!(gid_a, gid_h);
    assert_ne!(gid_space, 0);
    // Unmapped private/high codepoint returns 0 (.notdef).
    assert_eq!(font.glyph_index(0x0010_FFFF), 0);

    let ma = font.glyph_metrics(gid_a);
    assert!(ma.advance_width > 0);
    assert!(ma.advance_height > 0);
    let ms = font.glyph_metrics(gid_space);
    assert!(ms.advance_width > 0);
    // Out-of-range glyph ID must not panic and must clamp safely.
    let mout = font.glyph_metrics(u16::MAX);
    assert!(mout.advance_height > 0);
}

#[test]
fn truetype_contours_and_rasterizer_produce_nonempty_antialiased_glyph() {
    let bytes = read_test_ttf();
    let Some(font) = SfntFont::parse(&bytes) else {
        panic!("parse gagal");
    };
    let gid_h = font.glyph_index(u32::from(b'H'));
    let gid_o = font.glyph_index(u32::from(b'O'));
    let gid_space = font.glyph_index(u32::from(b' '));

    let contours_h = font.glyph_contours(gid_h);
    assert!(!contours_h.is_empty(), "glyph 'H' harus memiliki kontur");
    let contours_o = font.glyph_contours(gid_o);
    assert!(contours_o.len() >= 2, "glyph 'O' harus memiliki kontur luar dan dalam");
    assert!(font.glyph_contours(gid_space).is_empty(), "spasi kosong tanpa kontur");

    let run = rasterize_glyph_run(
        &font,
        32.0,
        1.0,
        None,
        0.0,
        0.0,
        &[GlyphRunItem { glyph_id: gid_h, origin_x: 0.0, origin_y: 0.0 }],
    );
    assert!(run.width() >= 10 && run.width() <= 64);
    assert!(run.height() >= 14 && run.height() <= 64);
    assert_eq!(run.alpha.len(), run.width().saturating_mul(run.height()));
    let solid = run.alpha.iter().filter(|&&a| a >= 200).count();
    let empty = run.alpha.iter().filter(|&&a| a == 0).count();
    assert!(solid > 20, "glyph 'H' harus memiliki piksel solid");
    assert!(empty > 10, "glyph 'H' harus memiliki piksel kosong (bukan kotak penuh)");

    // Verify counter/hole inside 'O' is hollow (non-zero winding rule).
    let run_o = rasterize_glyph_run(
        &font,
        40.0,
        1.0,
        None,
        0.0,
        0.0,
        &[GlyphRunItem { glyph_id: gid_o, origin_x: 0.0, origin_y: 0.0 }],
    );
    let ow = run_o.width();
    let oh = run_o.height();
    assert!(ow >= 12 && oh >= 16);
    let center_alpha = run_o.alpha[(oh / 2) * ow + (ow / 2)];
    assert_eq!(center_alpha, 0, "pusat glyph 'O' harus berlubang (alpha == 0)");
    assert!(run_o.alpha[(oh / 2) * ow + 2] >= 128, "tepi kiri 'O' harus terisi");

    // Composite glyph test (e.g. 'É' U+00C9 if present as composite in DejaVuSans).
    let gid_ea = font.glyph_index(0x00C9);
    if gid_ea != 0 {
        let run_ea = rasterize_glyph_run(
            &font,
            32.0,
            1.0,
            None,
            0.0,
            0.0,
            &[GlyphRunItem { glyph_id: gid_ea, origin_x: 0.0, origin_y: 0.0 }],
        );
        assert!(run_ea.alpha.iter().any(|&a| a >= 200));
    }

    // Empty run / space produces empty bounds safely.
    let run_space = rasterize_glyph_run(
        &font,
        32.0,
        1.0,
        None,
        0.0,
        0.0,
        &[GlyphRunItem { glyph_id: gid_space, origin_x: 0.0, origin_y: 0.0 }],
    );
    assert_eq!(run_space.width(), 0);
    assert_eq!(run_space.height(), 0);
}
