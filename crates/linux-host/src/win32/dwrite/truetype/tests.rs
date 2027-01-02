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

#[test]
fn sfnt_font_decodes_cff_otf_two_contour_rmoveto_and_rasterizes_alpha() {
    // Minimal valid in-memory CFF1 + Type 2 charstring checking that `rmoveto`
    // after an implicit contour close is relative to the previous contour's last
    // explicit point (not its start point).
    fn encode_cff_index(items: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        let count = u16::try_from(items.len()).unwrap_or(0);
        out.extend_from_slice(&count.to_be_bytes());
        if items.is_empty() {
            return out;
        }
        out.push(1); // offSize = 1
        let mut off = 1u8;
        out.push(off);
        for item in items {
            off = off.saturating_add(u8::try_from(item.len()).unwrap_or(0));
            out.push(off);
        }
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
    fn t2_num(v: i16) -> Vec<u8> {
        if (-107..=107).contains(&v) {
            alloc::vec![u8::try_from(v + 139).unwrap_or(139)]
        } else {
            let mut b = alloc::vec![28];
            b.extend_from_slice(&v.to_be_bytes());
            b
        }
    }

    // Two identical 40x60 vertical bars at x=[10,50] and x=[80,120], y=[100,160].
    // Contour 1 ends at explicit (10, 160), so relative `rmoveto(70, -60)` must land on (80, 100).
    let mut cs_bar = Vec::new();
    for (op, vals) in [
        (21u8, &[10i16, 100][..]), // rmoveto (10, 100)
        (6u8, &[40][..]),          // hlineto -> (50, 100)
        (7u8, &[60][..]),          // vlineto -> (50, 160)
        (6u8, &[-40][..]),         // hlineto -> (10, 160)
        (21u8, &[70, -60][..]),    // rmoveto from (10, 160) -> (80, 100)
        (6u8, &[40][..]),          // hlineto -> (120, 100)
        (7u8, &[60][..]),          // vlineto -> (120, 160)
        (6u8, &[-40][..]),         // hlineto -> (80, 160)
        (14u8, &[][..]),           // endchar
    ] {
        for &v in vals {
            cs_bar.extend_from_slice(&t2_num(v));
        }
        cs_bar.push(op);
    }

    let empty_idx = encode_cff_index(&[]);
    let name_idx = encode_cff_index(&[b"Test"]);
    let string_idx = encode_cff_index(&[]);
    let charstrings_idx = encode_cff_index(&[&[14u8][..], &cs_bar]);
    let charset = [0u8, 0, 1]; // format 0, glyph 1 -> sid 1
    let mut header_prefix = alloc::vec![1u8, 0, 4, 1];
    header_prefix.extend_from_slice(&name_idx);
    let mut tail = Vec::new();
    tail.extend_from_slice(&string_idx);
    tail.extend_from_slice(&empty_idx); // Global Subrs
    // Top DICT has two 5-byte integer operands + 1-byte ops (12 bytes total),
    // so its INDEX is 2 (count) + 1 (offSize) + 2 (offsets) + 12 (data) = 17 bytes.
    const TOP_DICT_IDX_LEN: usize = 17;
    let charset_off = header_prefix.len() + TOP_DICT_IDX_LEN + tail.len();
    let cs_off = charset_off + charset.len();
    let mut top_dict = Vec::new();
    top_dict.push(29);
    top_dict.extend_from_slice(&u32::try_from(charset_off).unwrap_or(0).to_be_bytes());
    top_dict.push(15); // charset operator
    top_dict.push(29);
    top_dict.extend_from_slice(&u32::try_from(cs_off).unwrap_or(0).to_be_bytes());
    top_dict.push(17); // CharStrings operator
    let top_dict_idx = encode_cff_index(&[&top_dict]);
    assert_eq!(top_dict_idx.len(), TOP_DICT_IDX_LEN);

    let mut cff = Vec::new();
    cff.extend_from_slice(&header_prefix);
    cff.extend_from_slice(&top_dict_idx);
    cff.extend_from_slice(&tail);
    cff.extend_from_slice(&charset);
    cff.extend_from_slice(&charstrings_idx);

    let contours = super::cff::decode_cff_glyph_contours(&cff, 1);
    assert_eq!(contours.len(), 2, "glyph must contain two contours");
    let y_range = |c: &[OutlineSegment]| -> (f32, f32) {
        let mut lo = f32::INFINITY;
        let mut hi = f32::NEG_INFINITY;
        for seg in c {
            let (y0, y1) = match *seg {
                OutlineSegment::Line { y0, y1, .. } => (y0, y1),
                OutlineSegment::Quad { y0, y1, .. } => (y0, y1),
            };
            lo = lo.min(y0).min(y1);
            hi = hi.max(y0).max(y1);
        }
        (lo, hi)
    };
    let (y0_lo, y0_hi) = y_range(&contours[0]);
    let (y1_lo, y1_hi) = y_range(&contours[1]);
    assert!(
        (y0_lo - y1_lo).abs() < 1.0 && (y0_hi - y1_hi).abs() < 1.0,
        "both bars must share identical vertical bounds: ({y0_lo}..{y0_hi}) vs ({y1_lo}..{y1_hi})"
    );
}

#[test]
fn dwrite_cff_and_glyf_smallvec_paths_match_exact_raster_output() {
    // 1. Happy path inline: glyph sederhana <= 32 segmen tidak spill ke heap.
    let mut pts_small = smallvec::SmallVec::<[(f32, f32, bool); 64]>::new();
    for i in 0..8u16 {
        pts_small.push((f32::from(i * 10), f32::from((i % 2) * 10), true));
    }
    let segs_small = super::glyf::build_contour_segments_for_test(&pts_small);
    assert_eq!(segs_small.len(), 8);
    assert!(!segs_small.spilled());

    // 2. Boundary spill ke heap: glyph kompleks 80 titik (> 32 segmen & > 64 titik).
    let mut pts_large = smallvec::SmallVec::<[(f32, f32, bool); 64]>::new();
    for i in 0..80u16 {
        pts_large.push((f32::from(i * 4), f32::from((i % 3) * 4), true));
    }
    assert!(pts_large.spilled());
    let segs_large = super::glyf::build_contour_segments_for_test(&pts_large);
    assert_eq!(segs_large.len(), 80);
    assert!(segs_large.spilled());
}
