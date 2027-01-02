// Copyright (c) budicuy by dolphin developer 2026
//! Dekode kontur glyph sederhana dan komposit dari tabel `loca`/`glyf`.

extern crate alloc;

use alloc::vec::Vec;

use smallvec::SmallVec;

use super::{
    ContourSegments, MAX_COMPOSITE_DEPTH, OutlineSegment, SfntFont, read_i16_be, read_u16_be,
    read_u32_be,
};

impl<'a> SfntFont<'a> {
    pub(super) fn glyph_byte_range(&self, glyph_id: u16) -> Option<(usize, usize)> {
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


    /// glyph_contours - Mendekode kontur vektor `glyf` (simple maupun composite) dalam unit desain.
    ///
    /// # Parameters
    /// - `glyph_id`: Indeks glyph 16-bit.
    ///
    /// # Returns
    /// Daftar kontur tertutup berisi segmen garis dan kurva Bezier kuadratik.
    pub fn glyph_contours(&self, glyph_id: u16) -> Vec<ContourSegments> {
        if self.table_slice(*b"glyf").is_none()
            && let Some(cff) = self.table_slice(*b"CFF ")
        {
            return super::cff::decode_cff_glyph_contours(cff, glyph_id);
        }
        let mut out = Vec::new();
        self.decode_glyph_into(glyph_id, 0, [1.0, 0.0, 0.0, 1.0, 0.0, 0.0], &mut out);
        out
    }

    fn decode_glyph_into(
        &self,
        glyph_id: u16,
        depth: u8,
        xform: [f32; 6],
        out: &mut Vec<ContourSegments>,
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
        out: &mut Vec<ContourSegments>,
    ) {
        let mut pos = 10usize;
        while let (Some(flags), Some(comp_gid)) =
            (read_u16_be(g, pos), read_u16_be(g, pos.saturating_add(2)))
        {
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

fn apply_design_xform(x: f32, y: f32, xf: [f32; 6]) -> (f32, f32) {
    (xf[0] * x + xf[2] * y + xf[4], xf[1] * x + xf[3] * y + xf[5])
}

fn decode_simple_glyph(
    g: &[u8],
    n_contours: usize,
    xform: [f32; 6],
    out: &mut Vec<ContourSegments>,
) {
    let mut end_pts: SmallVec<[usize; 16]> = SmallVec::new();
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

    let mut flags: SmallVec<[u8; 64]> = SmallVec::new();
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

    let mut xs: SmallVec<[i32; 64]> = SmallVec::new();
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

    let mut ys: SmallVec<[i32; 64]> = SmallVec::new();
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
            let mut pts: SmallVec<[(f32, f32, bool); 64]> = SmallVec::new();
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

fn build_contour_segments(pts: &[(f32, f32, bool)]) -> ContourSegments {
    let n = pts.len();
    if n < 2 {
        return ContourSegments::new();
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

    let mut segs = ContourSegments::new();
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

#[cfg(test)]
pub(super) fn build_contour_segments_for_test(pts: &[(f32, f32, bool)]) -> ContourSegments {
    build_contour_segments(pts)
}

