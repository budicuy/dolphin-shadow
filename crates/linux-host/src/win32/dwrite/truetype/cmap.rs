// Copyright (c) budicuy by dolphin developer 2026
//! Pemetaan codepoint Unicode ke glyph ID melalui tabel `cmap` format 4 dan 12.

use super::{SfntFont, read_i16_be, read_u16_be, read_u32_be};

impl<'a> SfntFont<'a> {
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

