// Copyright (c) budicuy by dolphin developer 2026
//! Parser tabel SFNT TrueType dan rasterizer scanline anti-aliased murni `#![no_std]`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

const MAX_COMPOSITE_DEPTH: u8 = 8;
const MAX_RASTER_DIM: usize = 1024;
const QUAD_SUBDIVISIONS: usize = 8;

/// TtfFontMetrics - Metrik desain font yang diparsing dari tabel `head`, `hhea`, `maxp`, `OS/2`, dan `post`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtfFontMetrics {
    pub units_per_em: u16,
    pub ascent: u16,
    pub descent: u16,
    pub line_gap: i16,
    pub cap_height: u16,
    pub x_height: u16,
    pub underline_position: i16,
    pub underline_thickness: u16,
    pub strikethrough_position: i16,
    pub strikethrough_thickness: u16,
    pub num_glyphs: u16,
    pub index_to_loc_format: i16,
    pub num_h_metrics: u16,
}

/// TtfGlyphMetrics - Metrik per-glyph dalam unit desain font untuk `DWRITE_GLYPH_METRICS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtfGlyphMetrics {
    pub left_side_bearing: i32,
    pub advance_width: u32,
    pub right_side_bearing: i32,
    pub top_side_bearing: i32,
    pub advance_height: u32,
    pub bottom_side_bearing: i32,
    pub vertical_origin_y: i32,
}

/// OutlineSegment - Segmen garis atau kurva Bezier kuadratik hasil dekode kontur `glyf`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OutlineSegment {
    Line { x0: f32, y0: f32, x1: f32, y1: f32 },
    Quad { x0: f32, y0: f32, cx: f32, cy: f32, x1: f32, y1: f32 },
}

/// AffineTransform2D - Matriks transformasi 2D sesuai `DWRITE_MATRIX`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AffineTransform2D {
    pub m11: f32,
    pub m12: f32,
    pub m21: f32,
    pub m22: f32,
    pub dx: f32,
    pub dy: f32,
}

/// GlyphRunItem - Satu glyph beserta offset posisi baseline dalam satuan DIP.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlyphRunItem {
    pub glyph_id: u16,
    pub origin_x: f32,
    pub origin_y: f32,
}

/// RasterizedGlyphRun - Bitmap cakupan alpha 8-bit hasil rasterisasi run glyph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RasterizedGlyphRun {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub alpha: Vec<u8>,
}

impl RasterizedGlyphRun {
    /// width - Lebar bitmap dalam piksel.
    pub fn width(&self) -> usize {
        usize::try_from(self.right.saturating_sub(self.left).max(0)).unwrap_or(0)
    }

    /// height - Tinggi bitmap dalam piksel.
    pub fn height(&self) -> usize {
        usize::try_from(self.bottom.saturating_sub(self.top).max(0)).unwrap_or(0)
    }
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = buf.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_i16_be(buf: &[u8], off: usize) -> Option<i16> {
    let end = off.checked_add(2)?;
    let s = buf.get(off..end)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = buf.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// floor_i32 - Pembulatan ke bawah `f32 -> i32` murni `#![no_std]` tanpa `std::f32::floor`.
fn floor_i32(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(-1_000_000.0, 1_000_000.0);
    let trunc = clamped as i32;
    if (trunc as f32) > clamped { trunc.saturating_sub(1) } else { trunc }
}

/// ceil_i32 - Pembulatan ke atas `f32 -> i32` murni `#![no_std]` tanpa `std::f32::ceil`.
fn ceil_i32(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(-1_000_000.0, 1_000_000.0);
    let trunc = clamped as i32;
    if (trunc as f32) < clamped { trunc.saturating_add(1) } else { trunc }
}

/// SfntFont - Tampilan read-only atas biner SFNT TrueType/OpenType tanpa salinan.
#[derive(Clone, Copy, Debug)]
pub struct SfntFont<'a> {
    data: &'a [u8],
    dir_offset: usize,
    num_tables: u16,
}

impl<'a> SfntFont<'a> {
    /// parse - Memvalidasi header direktori tabel SFNT (atau TTC font #0) pada slice `data`.
    ///
    /// # Parameters
    /// - `data`: Buffer biner file TTF/OTF/TTC.
    ///
    /// # Returns
    /// `Some(SfntFont)` bila header SFNT dan daftar record tabel valid dan tidak terpotong.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let magic = data.get(0..4)?;
        let dir_offset = if magic == b"ttcf" {
            let num_fonts = read_u32_be(data, 8)?;
            if num_fonts == 0 {
                return None;
            }
            usize::try_from(read_u32_be(data, 12)?).ok()?
        } else {
            0
        };
        let sfnt_magic = data.get(dir_offset..dir_offset.checked_add(4)?)?;
        let valid_magic =
            sfnt_magic == [0x00, 0x01, 0x00, 0x00] || sfnt_magic == b"true" || sfnt_magic == b"OTTO";
        if !valid_magic {
            return None;
        }
        let num_tables = read_u16_be(data, dir_offset.checked_add(4)?)?;
        let records_bytes = usize::from(num_tables).checked_mul(16)?;
        let header_end = dir_offset.checked_add(12)?.checked_add(records_bytes)?;
        if header_end > data.len() {
            return None;
        }
        Some(Self { data, dir_offset, num_tables })
    }

    /// data - Mengembalikan slice mentah font.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// find_table - Mencari `(offset, length)` tabel SFNT dengan tag 4-byte ASCII.
    ///
    /// # Parameters
    /// - `tag`: Tag 4-byte big-endian ASCII (mis. `*b"head"`, `*b"cmap"`).
    ///
    /// # Returns
    /// `Some((offset, length))` yang dijamin berada di dalam batas buffer font.
    pub fn find_table(&self, tag: [u8; 4]) -> Option<(usize, usize)> {
        let base = self.dir_offset.checked_add(12)?;
        for i in 0..usize::from(self.num_tables) {
            let rec = base.checked_add(i.checked_mul(16)?)?;
            let rec_tag = self.data.get(rec..rec.checked_add(4)?)?;
            if rec_tag == tag {
                let off = usize::try_from(read_u32_be(self.data, rec.checked_add(8)?)?).ok()?;
                let len = usize::try_from(read_u32_be(self.data, rec.checked_add(12)?)?).ok()?;
                let end = off.checked_add(len)?;
                if end <= self.data.len() {
                    return Some((off, len));
                }
                return None;
            }
        }
        None
    }

    /// table_slice - Mengembalikan slice byte tabel SFNT sesuai `tag`.
    ///
    /// # Parameters
    /// - `tag`: Tag 4-byte ASCII tabel SFNT.
    ///
    /// # Returns
    /// `Some(&[u8])` bila tabel ditemukan dan valid.
    pub fn table_slice(&self, tag: [u8; 4]) -> Option<&'a [u8]> {
        let (off, len) = self.find_table(tag)?;
        let end = off.checked_add(len)?;
        self.data.get(off..end)
    }

    /// font_metrics - Membaca metrik desain font dari tabel SFNT.
    ///
    /// # Returns
    /// Struct `TtfFontMetrics` dengan fallback aman bila tabel opsional tidak ada.
    pub fn font_metrics(&self) -> TtfFontMetrics {
        let mut units_per_em = 2048u16;
        let mut index_to_loc_format = 0i16;
        if let Some(head) = self.table_slice(*b"head") {
            if let Some(upem) = read_u16_be(head, 18)
                && upem > 0
            {
                units_per_em = upem;
            }
            if let Some(fmt) = read_i16_be(head, 50) {
                index_to_loc_format = fmt;
            }
        }

        let mut ascent = 1901u16;
        let mut descent = 483u16;
        let mut line_gap = 0i16;
        let mut num_h_metrics = 0u16;
        if let Some(hhea) = self.table_slice(*b"hhea") {
            if let Some(a) = read_i16_be(hhea, 4)
                && a > 0
            {
                ascent = a.unsigned_abs();
            }
            if let Some(d) = read_i16_be(hhea, 6) {
                descent = d.unsigned_abs();
            }
            if let Some(g) = read_i16_be(hhea, 8) {
                line_gap = g;
            }
            if let Some(nh) = read_u16_be(hhea, 34) {
                num_h_metrics = nh;
            }
        }

        let num_glyphs = self
            .table_slice(*b"maxp")
            .and_then(|maxp| read_u16_be(maxp, 4))
            .unwrap_or(0);

        let mut cap_height = ascent.saturating_mul(7) / 10;
        let mut x_height = ascent.saturating_mul(5) / 10;
        let mut strikethrough_thickness = (units_per_em / 20).max(1);
        let mut strikethrough_position = i16::try_from(x_height / 2).unwrap_or(500);
        if let Some(os2) = self.table_slice(*b"OS/2") {
            if let Some(st_sz) = read_i16_be(os2, 26)
                && st_sz > 0
            {
                strikethrough_thickness = st_sz.unsigned_abs();
            }
            if let Some(st_pos) = read_i16_be(os2, 28) {
                strikethrough_position = st_pos;
            }
            if let Some(win_asc) = read_u16_be(os2, 74)
                && win_asc > 0
            {
                ascent = win_asc;
            }
            if let Some(win_desc) = read_u16_be(os2, 76)
                && win_desc > 0
            {
                descent = win_desc;
            }
            let version = read_u16_be(os2, 0).unwrap_or(0);
            if version >= 2 {
                if let Some(xh) = read_i16_be(os2, 86)
                    && xh > 0
                {
                    x_height = xh.unsigned_abs();
                }
                if let Some(ch) = read_i16_be(os2, 88)
                    && ch > 0
                {
                    cap_height = ch.unsigned_abs();
                }
            }
        }

        let mut underline_position = -i16::try_from(units_per_em / 10).unwrap_or(180);
        let mut underline_thickness = (units_per_em / 20).max(1);
        if let Some(post) = self.table_slice(*b"post") {
            if let Some(upos) = read_i16_be(post, 8) {
                underline_position = upos;
            }
            if let Some(uthick) = read_i16_be(post, 10)
                && uthick > 0
            {
                underline_thickness = uthick.unsigned_abs();
            }
        }

        TtfFontMetrics {
            units_per_em,
            ascent,
            descent,
            line_gap,
            cap_height,
            x_height,
            underline_position,
            underline_thickness,
            strikethrough_position,
            strikethrough_thickness,
            num_glyphs,
            index_to_loc_format,
            num_h_metrics,
        }
    }

    /// glyph_index - Memetakan codepoint Unicode ke indeks glyph TTF via tabel `cmap`.
    ///
    /// # Parameters
    /// - `codepoint`: Nilai skalar Unicode (BMP maupun non-BMP).
    ///
    /// # Returns
    /// Indeks glyph (`0` = `.notdef` bila tidak ditemukan).
    pub fn glyph_index(&self, codepoint: u32) -> u16 {
        let Some(cmap) = self.table_slice(*b"cmap") else {
            return 0;
        };
        let Some(num_subtables) = read_u16_be(cmap, 2) else {
            return 0;
        };
        let mut fmt12_off: Option<usize> = None;
        let mut fmt4_off: Option<usize> = None;
        let mut fmt0_off: Option<usize> = None;

        for i in 0..usize::from(num_subtables) {
            let Some(rec) = 4usize.checked_add(i.saturating_mul(8)) else {
                break;
            };
            let (Some(plat), Some(enc), Some(sub_off_u32)) =
                (read_u16_be(cmap, rec), read_u16_be(cmap, rec + 2), read_u32_be(cmap, rec + 4))
            else {
                break;
            };
            let Ok(sub_off) = usize::try_from(sub_off_u32) else {
                continue;
            };
            let Some(format) = read_u16_be(cmap, sub_off) else {
                continue;
            };
            match format {
                12 if (plat == 3 && enc == 10) || (plat == 0 && (enc == 4 || enc == 6)) => {
                    fmt12_off = Some(sub_off);
                }
                4 if (plat == 3 && enc == 1) || (plat == 0 && enc == 3) => {
                    if fmt4_off.is_none() {
                        fmt4_off = Some(sub_off);
                    }
                }
                0 if fmt0_off.is_none() => {
                    fmt0_off = Some(sub_off);
                }
                _ => {}
            }
        }

        if let Some(off) = fmt12_off
            && let Some(sub) = cmap.get(off..)
            && let Some(gid) = lookup_cmap_format12(sub, codepoint)
        {
            return gid;
        }
        if let Some(off) = fmt4_off
            && let Some(sub) = cmap.get(off..)
            && let Some(gid) = lookup_cmap_format4(sub, codepoint)
        {
            return gid;
        }
        if let Some(off) = fmt0_off
            && codepoint < 256
            && let Some(&b) = cmap.get(off.saturating_add(6).saturating_add(codepoint as usize))
        {
            return u16::from(b);
        }
        0
    }

    fn glyph_byte_range(&self, glyph_id: u16) -> Option<(usize, usize)> {
        let metrics = self.font_metrics();
        if glyph_id >= metrics.num_glyphs {
            return None;
        }
        let loca = self.table_slice(*b"loca")?;
        let glyf = self.table_slice(*b"glyf")?;
        let gid = usize::from(glyph_id);
        let (start, end) = if metrics.index_to_loc_format == 0 {
            let s = usize::from(read_u16_be(loca, gid.checked_mul(2)?)?).checked_mul(2)?;
            let e = usize::from(read_u16_be(loca, gid.checked_add(1)?.checked_mul(2)?)?)
                .checked_mul(2)?;
            (s, e)
        } else {
            let s = usize::try_from(read_u32_be(loca, gid.checked_mul(4)?)?).ok()?;
            let e = usize::try_from(read_u32_be(loca, gid.checked_add(1)?.checked_mul(4)?)?).ok()?;
            (s, e)
        };
        if start > end || end > glyf.len() {
            return None;
        }
        Some((start, end))
    }

    /// glyph_metrics - Membaca metrik desain per-glyph dari `hmtx`, `loca`, dan `glyf`.
    ///
    /// # Parameters
    /// - `glyph_id`: Indeks glyph 16-bit.
    ///
    /// # Returns
    /// `TtfGlyphMetrics` dalam unit desain font.
    pub fn glyph_metrics(&self, glyph_id: u16) -> TtfGlyphMetrics {
        let fm = self.font_metrics();
        let advance_height = u32::from(fm.ascent).saturating_add(u32::from(fm.descent)).max(1);
        let vertical_origin_y = i32::from(fm.ascent);
        let mut advance_width = u32::from(fm.units_per_em / 2).max(1);
        let mut lsb = 0i32;

        if let Some(hmtx) = self.table_slice(*b"hmtx")
            && fm.num_h_metrics > 0
        {
            let nh = usize::from(fm.num_h_metrics);
            let gid = usize::from(glyph_id);
            if gid < nh {
                if let Some(aw) = read_u16_be(hmtx, gid.saturating_mul(4)) {
                    advance_width = u32::from(aw);
                }
                if let Some(l) = read_i16_be(hmtx, gid.saturating_mul(4).saturating_add(2)) {
                    lsb = i32::from(l);
                }
            } else {
                if let Some(aw) = read_u16_be(hmtx, nh.saturating_sub(1).saturating_mul(4)) {
                    advance_width = u32::from(aw);
                }
                let lsb_off =
                    nh.saturating_mul(4).saturating_add(gid.saturating_sub(nh).saturating_mul(2));
                if let Some(l) = read_i16_be(hmtx, lsb_off) {
                    lsb = i32::from(l);
                }
            }
        }

        let mut x_min = lsb;
        let mut x_max = lsb;
        let mut y_min = 0i32;
        let mut y_max = 0i32;
        let mut has_box = false;

        if let Some((s, e)) = self.glyph_byte_range(glyph_id)
            && e.saturating_sub(s) >= 10
            && let Some(glyf) = self.table_slice(*b"glyf")
            && let Some(g) = glyf.get(s..e)
            && let (Some(x0), Some(y0), Some(x1), Some(y1)) = (
                read_i16_be(g, 2),
                read_i16_be(g, 4),
                read_i16_be(g, 6),
                read_i16_be(g, 8),
            )
        {
            x_min = i32::from(x0);
            y_min = i32::from(y0);
            x_max = i32::from(x1);
            y_max = i32::from(y1);
            has_box = true;
        }

        let aw_i32 = i32::try_from(advance_width).unwrap_or(i32::MAX);
        let rsb = if has_box {
            aw_i32.saturating_sub(lsb).saturating_sub(x_max.saturating_sub(x_min))
        } else {
            0
        };
        let tsb = if has_box { vertical_origin_y.saturating_sub(y_max) } else { 0 };
        let bsb = if has_box { y_min.saturating_add(i32::from(fm.descent)) } else { 0 };

        TtfGlyphMetrics {
            left_side_bearing: lsb,
            advance_width,
            right_side_bearing: rsb,
            top_side_bearing: tsb,
            advance_height,
            bottom_side_bearing: bsb,
            vertical_origin_y,
        }
    }

    /// glyph_contours - Mendekode kontur vektor `glyf` (simple maupun composite) dalam unit desain.
    ///
    /// # Parameters
    /// - `glyph_id`: Indeks glyph 16-bit.
    ///
    /// # Returns
    /// Daftar kontur tertutup berisi segmen garis dan kurva Bezier kuadratik.
    pub fn glyph_contours(&self, glyph_id: u16) -> Vec<Vec<OutlineSegment>> {
        let mut out = Vec::new();
        self.decode_glyph_into(glyph_id, 0, [1.0, 0.0, 0.0, 1.0, 0.0, 0.0], &mut out);
        out
    }

    fn decode_glyph_into(
        &self,
        glyph_id: u16,
        depth: u8,
        xform: [f32; 6],
        out: &mut Vec<Vec<OutlineSegment>>,
    ) {
        if depth >= MAX_COMPOSITE_DEPTH {
            return;
        }
        let Some((s, e)) = self.glyph_byte_range(glyph_id) else {
            return;
        };
        if e.saturating_sub(s) < 10 {
            return;
        }
        let Some(glyf) = self.table_slice(*b"glyf") else {
            return;
        };
        let Some(g) = glyf.get(s..e) else {
            return;
        };
        let Some(n_contours) = read_i16_be(g, 0) else {
            return;
        };
        if n_contours > 0 {
            decode_simple_glyph(g, usize::from(n_contours.unsigned_abs()), xform, out);
        } else if n_contours < 0 {
            self.decode_compound_glyph(g, depth, xform, out);
        }
    }

    fn decode_compound_glyph(
        &self,
        g: &[u8],
        depth: u8,
        parent_xform: [f32; 6],
        out: &mut Vec<Vec<OutlineSegment>>,
    ) {
        let mut pos = 10usize;
        loop {
            let (Some(flags), Some(comp_gid)) =
                (read_u16_be(g, pos), read_u16_be(g, pos.saturating_add(2)))
            else {
                break;
            };
            pos = pos.saturating_add(4);

            let args_are_words = (flags & 0x0001) != 0;
            let args_are_xy = (flags & 0x0002) != 0;
            let (dx, dy) = if args_are_words {
                let (Some(a1), Some(a2)) =
                    (read_i16_be(g, pos), read_i16_be(g, pos.saturating_add(2)))
                else {
                    break;
                };
                pos = pos.saturating_add(4);
                if args_are_xy { (f32::from(a1), f32::from(a2)) } else { (0.0, 0.0) }
            } else {
                let (Some(&b1), Some(&b2)) = (g.get(pos), g.get(pos.saturating_add(1))) else {
                    break;
                };
                pos = pos.saturating_add(2);
                if args_are_xy {
                    (f32::from(i8::from_ne_bytes([b1])), f32::from(i8::from_ne_bytes([b2])))
                } else {
                    (0.0, 0.0)
                }
            };

            let (mut a, mut b, mut c, mut d) = (1.0f32, 0.0f32, 0.0f32, 1.0f32);
            if (flags & 0x0008) != 0 {
                // WE_HAVE_A_SCALE
                let Some(raw) = read_i16_be(g, pos) else {
                    break;
                };
                pos = pos.saturating_add(2);
                let sc = f32::from(raw) / 16384.0;
                a = sc;
                d = sc;
            } else if (flags & 0x0040) != 0 {
                // WE_HAVE_AN_X_AND_Y_SCALE
                let (Some(rx), Some(ry)) =
                    (read_i16_be(g, pos), read_i16_be(g, pos.saturating_add(2)))
                else {
                    break;
                };
                pos = pos.saturating_add(4);
                a = f32::from(rx) / 16384.0;
                d = f32::from(ry) / 16384.0;
            } else if (flags & 0x0080) != 0 {
                // WE_HAVE_A_TWO_BY_TWO
                let (Some(r0), Some(r1), Some(r2), Some(r3)) = (
                    read_i16_be(g, pos),
                    read_i16_be(g, pos.saturating_add(2)),
                    read_i16_be(g, pos.saturating_add(4)),
                    read_i16_be(g, pos.saturating_add(6)),
                ) else {
                    break;
                };
                pos = pos.saturating_add(8);
                a = f32::from(r0) / 16384.0;
                b = f32::from(r1) / 16384.0;
                c = f32::from(r2) / 16384.0;
                d = f32::from(r3) / 16384.0;
            }

            // Compose child transform into parent transform:
            // child: x' = a*x + c*y + dx, y' = b*x + d*y + dy
            let [pa, pb, pc, pd, pdx, pdy] = parent_xform;
            let combined = [
                pa * a + pc * b,
                pb * a + pd * b,
                pa * c + pc * d,
                pb * c + pd * d,
                pa * dx + pc * dy + pdx,
                pb * dx + pd * dy + pdy,
            ];
            self.decode_glyph_into(comp_gid, depth.saturating_add(1), combined, out);

            if (flags & 0x0020) == 0 {
                break;
            }
        }
    }
}

fn lookup_cmap_format12(sub: &[u8], codepoint: u32) -> Option<u16> {
    let num_groups = usize::try_from(read_u32_be(sub, 12)?).ok()?;
    let mut lo = 0usize;
    let mut hi = num_groups;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = 16usize.checked_add(mid.checked_mul(12)?)?;
        let start = read_u32_be(sub, off)?;
        let end = read_u32_be(sub, off.checked_add(4)?)?;
        if codepoint < start {
            hi = mid;
        } else if codepoint > end {
            lo = mid.saturating_add(1);
        } else {
            let start_gid = read_u32_be(sub, off.checked_add(8)?)?;
            let gid = start_gid.checked_add(codepoint.saturating_sub(start))?;
            return u16::try_from(gid).ok();
        }
    }
    None
}

fn lookup_cmap_format4(sub: &[u8], codepoint: u32) -> Option<u16> {
    let cp = u16::try_from(codepoint).ok()?;
    let seg_count_x2 = usize::from(read_u16_be(sub, 6)?);
    if seg_count_x2 < 2 || (seg_count_x2 & 1) != 0 {
        return None;
    }
    let seg_count = seg_count_x2 / 2;
    let end_base = 14usize;
    let start_base = end_base.checked_add(seg_count_x2)?.checked_add(2)?;
    let delta_base = start_base.checked_add(seg_count_x2)?;
    let range_base = delta_base.checked_add(seg_count_x2)?;

    let mut lo = 0usize;
    let mut hi = seg_count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let end_code = read_u16_be(sub, end_base.checked_add(mid.checked_mul(2)?)?)?;
        if cp > end_code {
            lo = mid.saturating_add(1);
        } else {
            hi = mid;
        }
    }
    if lo >= seg_count {
        return None;
    }
    let idx_off = lo.checked_mul(2)?;
    let start_code = read_u16_be(sub, start_base.checked_add(idx_off)?)?;
    if cp < start_code {
        return None;
    }
    let id_delta = read_i16_be(sub, delta_base.checked_add(idx_off)?)?;
    let range_pos = range_base.checked_add(idx_off)?;
    let id_range_off = usize::from(read_u16_be(sub, range_pos)?);
    if id_range_off == 0 {
        return Some(cp.wrapping_add(u16::from_ne_bytes(id_delta.to_ne_bytes())));
    }
    let glyph_off = range_pos
        .checked_add(id_range_off)?
        .checked_add(usize::from(cp.saturating_sub(start_code)).checked_mul(2)?)?;
    let raw_gid = read_u16_be(sub, glyph_off)?;
    if raw_gid == 0 {
        return Some(0);
    }
    Some(raw_gid.wrapping_add(u16::from_ne_bytes(id_delta.to_ne_bytes())))
}

fn apply_design_xform(x: f32, y: f32, xf: [f32; 6]) -> (f32, f32) {
    (xf[0] * x + xf[2] * y + xf[4], xf[1] * x + xf[3] * y + xf[5])
}

fn decode_simple_glyph(
    g: &[u8],
    n_contours: usize,
    xform: [f32; 6],
    out: &mut Vec<Vec<OutlineSegment>>,
) {
    let mut end_pts = Vec::with_capacity(n_contours);
    let mut pos = 10usize;
    for _ in 0..n_contours {
        let Some(ep) = read_u16_be(g, pos) else {
            return;
        };
        end_pts.push(usize::from(ep));
        pos = pos.saturating_add(2);
    }
    let Some(&last_pt) = end_pts.last() else {
        return;
    };
    let num_pts = last_pt.saturating_add(1);
    if num_pts > 16_384 {
        return;
    }

    let Some(instr_len) = read_u16_be(g, pos) else {
        return;
    };
    pos = pos.saturating_add(2).saturating_add(usize::from(instr_len));

    let mut flags = Vec::with_capacity(num_pts);
    while flags.len() < num_pts {
        let Some(&flag) = g.get(pos) else {
            return;
        };
        pos = pos.saturating_add(1);
        flags.push(flag);
        if (flag & 0x08) != 0 {
            let Some(&rep) = g.get(pos) else {
                return;
            };
            pos = pos.saturating_add(1);
            let count = usize::from(rep).min(num_pts.saturating_sub(flags.len()));
            for _ in 0..count {
                flags.push(flag);
            }
        }
    }

    let mut xs = Vec::with_capacity(num_pts);
    let mut cur_x = 0i32;
    for &flag in &flags {
        let dx = if (flag & 0x02) != 0 {
            let Some(&b) = g.get(pos) else {
                return;
            };
            pos = pos.saturating_add(1);
            if (flag & 0x10) != 0 { i32::from(b) } else { -i32::from(b) }
        } else if (flag & 0x10) != 0 {
            0
        } else {
            let Some(d) = read_i16_be(g, pos) else {
                return;
            };
            pos = pos.saturating_add(2);
            i32::from(d)
        };
        cur_x = cur_x.saturating_add(dx);
        xs.push(cur_x);
    }

    let mut ys = Vec::with_capacity(num_pts);
    let mut cur_y = 0i32;
    for &flag in &flags {
        let dy = if (flag & 0x04) != 0 {
            let Some(&b) = g.get(pos) else {
                return;
            };
            pos = pos.saturating_add(1);
            if (flag & 0x20) != 0 { i32::from(b) } else { -i32::from(b) }
        } else if (flag & 0x20) != 0 {
            0
        } else {
            let Some(d) = read_i16_be(g, pos) else {
                return;
            };
            pos = pos.saturating_add(2);
            i32::from(d)
        };
        cur_y = cur_y.saturating_add(dy);
        ys.push(cur_y);
    }

    let mut start_idx = 0usize;
    for &end_idx in &end_pts {
        if end_idx < start_idx || end_idx >= num_pts {
            break;
        }
        let contour_len = end_idx - start_idx + 1;
        if contour_len >= 2 {
            let mut pts = Vec::with_capacity(contour_len);
            for i in start_idx..=end_idx {
                let (tx, ty) = apply_design_xform(xs[i] as f32, ys[i] as f32, xform);
                pts.push((tx, ty, (flags[i] & 0x01) != 0));
            }
            let segs = build_contour_segments(&pts);
            if !segs.is_empty() {
                out.push(segs);
            }
        }
        start_idx = end_idx.saturating_add(1);
    }
}

fn build_contour_segments(pts: &[(f32, f32, bool)]) -> Vec<OutlineSegment> {
    let n = pts.len();
    if n < 2 {
        return Vec::new();
    }
    let first_on = pts.iter().position(|p| p.2);
    let (start_x, start_y, start_i) = match first_on {
        Some(idx) => (pts[idx].0, pts[idx].1, idx),
        None => {
            let last = pts[n - 1];
            let first = pts[0];
            ((last.0 + first.0) * 0.5, (last.1 + first.1) * 0.5, 0)
        }
    };

    let mut segs = Vec::with_capacity(n);
    let mut cur_x = start_x;
    let mut cur_y = start_y;
    let mut pending_ctrl: Option<(f32, f32)> = None;

    let step_count = if first_on.is_some() { n } else { n + 1 };
    for step in 1..=step_count {
        let idx = if first_on.is_some() {
            (start_i + step) % n
        } else if step <= n {
            step - 1
        } else {
            // Close back to implied midpoint start_x, start_y.
            if let Some((cx, cy)) = pending_ctrl.take() {
                segs.push(OutlineSegment::Quad {
                    x0: cur_x,
                    y0: cur_y,
                    cx,
                    cy,
                    x1: start_x,
                    y1: start_y,
                });
            }
            break;
        };
        let (px, py, on_curve) = pts[idx];
        if on_curve {
            if let Some((cx, cy)) = pending_ctrl.take() {
                segs.push(OutlineSegment::Quad { x0: cur_x, y0: cur_y, cx, cy, x1: px, y1: py });
            } else {
                segs.push(OutlineSegment::Line { x0: cur_x, y0: cur_y, x1: px, y1: py });
            }
            cur_x = px;
            cur_y = py;
        } else if let Some((cx, cy)) = pending_ctrl {
            let mx = (cx + px) * 0.5;
            let my = (cy + py) * 0.5;
            segs.push(OutlineSegment::Quad { x0: cur_x, y0: cur_y, cx, cy, x1: mx, y1: my });
            cur_x = mx;
            cur_y = my;
            pending_ctrl = Some((px, py));
        } else {
            pending_ctrl = Some((px, py));
        }
    }
    segs
}

struct Edge {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
}

fn map_point_to_pixel(
    fx: f32,
    fy: f32,
    design_to_dip: f32,
    item: GlyphRunItem,
    ppdip: f32,
    transform: Option<AffineTransform2D>,
    baseline_x: f32,
    baseline_y: f32,
) -> (f32, f32) {
    let gx = fx * design_to_dip + item.origin_x;
    let gy = -fy * design_to_dip - item.origin_y;
    let (tx, ty) = match transform {
        Some(m) => (m.m11 * gx + m.m21 * gy + m.dx, m.m12 * gx + m.m22 * gy + m.dy),
        None => (gx, gy),
    };
    ((tx + baseline_x) * ppdip, (ty + baseline_y) * ppdip)
}

/// rasterize_glyph_run - Merasterisasi satu atau lebih glyph ke bitmap cakupan alpha 8-bit.
///
/// # Parameters
/// - `font`: Font SFNT sumber kontur `glyf`.
/// - `em_size`: Ukuran font dalam satuan DIP.
/// - `ppdip`: Skala pixel per DIP.
/// - `transform`: Transformasi afine opsional dari DirectWrite.
/// - `baseline_x`: Koordinat X baseline awal dalam DIP.
/// - `baseline_y`: Koordinat Y baseline awal dalam DIP.
/// - `items`: Daftar glyph beserta posisi relatifnya.
///
/// # Returns
/// `RasterizedGlyphRun` dengan bounding box piksel ketat dan cakupan alpha `0..=255`.
pub fn rasterize_glyph_run(
    font: &SfntFont<'_>,
    em_size: f32,
    ppdip: f32,
    transform: Option<AffineTransform2D>,
    baseline_x: f32,
    baseline_y: f32,
    items: &[GlyphRunItem],
) -> RasterizedGlyphRun {
    let empty = RasterizedGlyphRun { left: 0, top: 0, right: 0, bottom: 0, alpha: Vec::new() };
    if items.is_empty() || !em_size.is_finite() || em_size <= 0.0 || !ppdip.is_finite() || ppdip <= 0.0
    {
        return empty;
    }
    let fm = font.font_metrics();
    if fm.units_per_em == 0 {
        return empty;
    }
    let design_to_dip = em_size / f32::from(fm.units_per_em);

    let mut edges: Vec<Edge> = Vec::new();
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;

    let mut push_edge = |x0: f32, y0: f32, x1: f32, y1: f32| {
        if !x0.is_finite() || !y0.is_finite() || !x1.is_finite() || !y1.is_finite() {
            return;
        }
        if x0 < min_x {
            min_x = x0;
        }
        if x1 < min_x {
            min_x = x1;
        }
        if x0 > max_x {
            max_x = x0;
        }
        if x1 > max_x {
            max_x = x1;
        }
        if y0 < min_y {
            min_y = y0;
        }
        if y1 < min_y {
            min_y = y1;
        }
        if y0 > max_y {
            max_y = y0;
        }
        if y1 > max_y {
            max_y = y1;
        }
        if y0 != y1 {
            edges.push(Edge { x0, y0, x1, y1 });
        }
    };

    for &item in items {
        let contours = font.glyph_contours(item.glyph_id);
        for contour in contours {
            for seg in contour {
                match seg {
                    OutlineSegment::Line { x0, y0, x1, y1 } => {
                        let (px0, py0) = map_point_to_pixel(
                            x0,
                            y0,
                            design_to_dip,
                            item,
                            ppdip,
                            transform,
                            baseline_x,
                            baseline_y,
                        );
                        let (px1, py1) = map_point_to_pixel(
                            x1,
                            y1,
                            design_to_dip,
                            item,
                            ppdip,
                            transform,
                            baseline_x,
                            baseline_y,
                        );
                        push_edge(px0, py0, px1, py1);
                    }
                    OutlineSegment::Quad { x0, y0, cx, cy, x1, y1 } => {
                        let (px0, py0) = map_point_to_pixel(
                            x0,
                            y0,
                            design_to_dip,
                            item,
                            ppdip,
                            transform,
                            baseline_x,
                            baseline_y,
                        );
                        let (pcx, pcy) = map_point_to_pixel(
                            cx,
                            cy,
                            design_to_dip,
                            item,
                            ppdip,
                            transform,
                            baseline_x,
                            baseline_y,
                        );
                        let (px1, py1) = map_point_to_pixel(
                            x1,
                            y1,
                            design_to_dip,
                            item,
                            ppdip,
                            transform,
                            baseline_x,
                            baseline_y,
                        );
                        let mut prev_x = px0;
                        let mut prev_y = py0;
                        for step in 1..=QUAD_SUBDIVISIONS {
                            let t = (step as f32) / (QUAD_SUBDIVISIONS as f32);
                            let omt = 1.0 - t;
                            let nx = omt * omt * px0 + 2.0 * omt * t * pcx + t * t * px1;
                            let ny = omt * omt * py0 + 2.0 * omt * t * pcy + t * t * py1;
                            push_edge(prev_x, prev_y, nx, ny);
                            prev_x = nx;
                            prev_y = ny;
                        }
                    }
                }
            }
        }
    }

    if edges.is_empty() || !min_x.is_finite() || !min_y.is_finite() {
        return empty;
    }

    let left = floor_i32(min_x);
    let top = floor_i32(min_y);
    let right = ceil_i32(max_x);
    let bottom = ceil_i32(max_y);
    let width = usize::try_from(right.saturating_sub(left).max(0)).unwrap_or(0);
    let height = usize::try_from(bottom.saturating_sub(top).max(0)).unwrap_or(0);
    if width == 0 || height == 0 || width > MAX_RASTER_DIM || height > MAX_RASTER_DIM {
        return empty;
    }

    let mut alpha = vec![0u8; width.saturating_mul(height)];
    let mut row_hits = vec![0u8; width];
    let mut crossings: Vec<(f32, i32)> = Vec::new();

    for py in 0..height {
        row_hits.fill(0);
        let row_y_base = (top.saturating_add(i32::try_from(py).unwrap_or(0))) as f32;
        for sy in 0..4usize {
            let y = row_y_base + (sy as f32 + 0.5) * 0.25;
            crossings.clear();
            for e in &edges {
                if e.y0 < e.y1 {
                    if y >= e.y0 && y < e.y1 {
                        let t = (y - e.y0) / (e.y1 - e.y0);
                        crossings.push((e.x0 + t * (e.x1 - e.x0), 1));
                    }
                } else if y >= e.y1 && y < e.y0 {
                    let t = (y - e.y1) / (e.y0 - e.y1);
                    crossings.push((e.x1 + t * (e.x0 - e.x1), -1));
                }
            }
            if crossings.len() < 2 {
                continue;
            }
            crossings.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));

            let mut winding = 0i32;
            let mut prev_x = crossings[0].0;
            for &(x, dir) in &crossings {
                if winding != 0 && x > prev_x {
                    // Subpixel centers in pixel coordinates: (left + px) + (k + 0.5) * 0.25.
                    // In 4x subpixel units relative to `left`: index `s` has center `(s + 0.5) / 4`.
                    let s_start = ceil_i32((prev_x - left as f32) * 4.0 - 0.5).max(0);
                    let s_end = floor_i32((x - left as f32) * 4.0 - 0.5);
                    let max_s = i32::try_from(width.saturating_mul(4)).unwrap_or(0).saturating_sub(1);
                    let clamped_end = s_end.min(max_s);
                    if s_start <= clamped_end {
                        let mut s = s_start;
                        while s <= clamped_end {
                            if let Ok(su) = usize::try_from(s) {
                                let px = su / 4;
                                if let Some(slot) = row_hits.get_mut(px) {
                                    *slot = slot.saturating_add(1);
                                }
                            }
                            s = s.saturating_add(1);
                        }
                    }
                }
                winding = winding.saturating_add(dir);
                prev_x = x;
            }
        }
        let row_off = py.saturating_mul(width);
        for px in 0..width {
            let hits = u16::from(row_hits[px]);
            let cov = u8::try_from((hits.saturating_mul(255).saturating_add(8)) / 16).unwrap_or(255);
            alpha[row_off.saturating_add(px)] = cov;
        }
    }

    RasterizedGlyphRun { left, top, right, bottom, alpha }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{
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
}
