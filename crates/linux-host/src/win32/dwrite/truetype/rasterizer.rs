// Copyright (c) budicuy by dolphin developer 2026
//! Rasterizer scanline anti-aliased 4×4 supersampled untuk glyph run DirectWrite.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use super::{
    AffineTransform2D, GlyphRunItem, MAX_RASTER_DIM, OutlineSegment, QUAD_SUBDIVISIONS,
    RasterizedGlyphRun, SfntFont, ceil_i32, floor_i32,
};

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

