// Copyright (c) budicuy by dolphin developer 2026
//! Parser tabel TrueType/SFNT (`head`, `hhea`, `hmtx`, `maxp`, `OS/2`, `cmap`, `loca`, `glyf`) dan rasterizer scanline `#![no_std]`.

mod cff;
mod cmap;
mod glyf;
mod rasterizer;
#[cfg(test)]
mod tests;

pub use rasterizer::rasterize_glyph_run;


extern crate alloc;

use alloc::vec::Vec;

pub(super) const MAX_COMPOSITE_DEPTH: u8 = 8;
pub(super) const MAX_RASTER_DIM: usize = 1024;
pub(super) const QUAD_SUBDIVISIONS: usize = 8;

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

/// ContourSegments - Segmen satu kontur glyph inline-first (`<= 32` tanpa heap allocation).
pub type ContourSegments = smallvec::SmallVec<[OutlineSegment; 32]>;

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

pub(super) fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = buf.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

pub(super) fn read_i16_be(buf: &[u8], off: usize) -> Option<i16> {
    let end = off.checked_add(2)?;
    let s = buf.get(off..end)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

pub(super) fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = buf.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// floor_i32 - Pembulatan ke bawah `f32 -> i32` murni `#![no_std]` tanpa `std::f32::floor`.
pub(super) fn floor_i32(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(-1_000_000.0, 1_000_000.0);
    let trunc = clamped as i32;
    if (trunc as f32) > clamped { trunc.saturating_sub(1) } else { trunc }
}

/// ceil_i32 - Pembulatan ke atas `f32 -> i32` murni `#![no_std]` tanpa `std::f32::ceil`.
pub(super) fn ceil_i32(v: f32) -> i32 {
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
    pub(super) data: &'a [u8],
    pub(super) dir_offset: usize,
    pub(super) num_tables: u16,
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
        } else if self.table_slice(*b"CFF ").is_some() {
            let contours = self.glyph_contours(glyph_id);
            let mut min_x = f32::INFINITY;
            let mut min_y = f32::INFINITY;
            let mut max_x = f32::NEG_INFINITY;
            let mut max_y = f32::NEG_INFINITY;
            for c in &contours {
                for seg in c {
                    let (x0, y0, x1, y1) = match *seg {
                        OutlineSegment::Line { x0, y0, x1, y1 } => (x0, y0, x1, y1),
                        OutlineSegment::Quad { x0, y0, x1, y1, .. } => (x0, y0, x1, y1),
                    };
                    if x0 < min_x { min_x = x0; }
                    if x1 < min_x { min_x = x1; }
                    if x0 > max_x { max_x = x0; }
                    if x1 > max_x { max_x = x1; }
                    if y0 < min_y { min_y = y0; }
                    if y1 < min_y { min_y = y1; }
                    if y0 > max_y { max_y = y0; }
                    if y1 > max_y { max_y = y1; }
                }
            }
            if min_x.is_finite() && min_y.is_finite() && max_x.is_finite() && max_y.is_finite() {
                x_min = floor_i32(min_x);
                y_min = floor_i32(min_y);
                x_max = ceil_i32(max_x);
                y_max = ceil_i32(max_y);
                has_box = true;
            }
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

}
