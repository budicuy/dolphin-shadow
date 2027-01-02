// Copyright (c) budicuy by dolphin developer 2026
//! Canvas 2D software GDI (`BGRA8888`), state DC/object, dan permukaan jendela software.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

pub use super::canvas_font::{
    FontSpec, decode_png_bytes_bgra, decode_png_file_bgra, register_game_font_w, unregister_game_font_w,
};
use super::canvas_font::ft_state;
pub use super::canvas_ops::{
    gdi_bit_blt_impl, gdi_draw_text_w_impl, gdi_ext_text_out_w_impl, gdi_fill_rect_impl,
    gdi_get_text_extent_w_impl, gdi_round_rect_impl, gdi_stretch_blt_impl,
    update_layered_window_from_dc, with_window_surface_premul,
};

// --- State GDI Object, DC, dan Window Framebuffer ---

#[derive(Clone, Debug)]
pub enum GdiObjectData {
    Brush { color: u32, is_null: bool },
    Pen { color: u32, width: i32, is_null: bool },
    Font(FontSpec),
}

#[derive(Clone, Debug)]
pub struct DcAttributes {
    pub selected_bitmap: u64,
    pub selected_brush: u64,
    pub selected_pen: u64,
    pub selected_font: u64,
    pub origin_x: i32,
    pub origin_y: i32,
    pub vp_x: i32,
    pub vp_y: i32,
    pub cur_x: i32,
    pub cur_y: i32,
    pub text_color: u32,
    pub bk_color: u32,
    pub bk_mode: i32,
    pub dc_brush_color: u32,
}

impl Default for DcAttributes {
    fn default() -> Self {
        Self {
            selected_bitmap: 0,
            selected_brush: 0,
            selected_pen: 0,
            selected_font: 0,
            origin_x: 0,
            origin_y: 0,
            vp_x: 0,
            vp_y: 0,
            cur_x: 0,
            cur_y: 0,
            text_color: 0x0000_0000,
            bk_color: 0x00FF_FFFF,
            bk_mode: 2, // OPAQUE
            dc_brush_color: 0x00FF_FFFF,
        }
    }
}

pub struct WindowSurface {
    pub width: i32,
    pub height: i32,
    pub pixels: Vec<u8>,
}

pub(super) struct CanvasState {
    objects: HashMap<u64, GdiObjectData>,
    dcs: HashMap<u64, DcAttributes>,
    pub(super) surfaces: HashMap<u64, WindowSurface>,
}

pub(super) fn canvas_state() -> &'static Mutex<CanvasState> {
    static STATE: OnceLock<Mutex<CanvasState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(CanvasState {
            objects: HashMap::new(),
            dcs: HashMap::new(),
            surfaces: HashMap::new(),
        })
    })
}

pub fn register_brush(handle: u64, color: u32, is_null: bool) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.objects.insert(handle, GdiObjectData::Brush { color, is_null });
}

pub fn register_pen(handle: u64, color: u32, width: i32, is_null: bool) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.objects.insert(
        handle,
        GdiObjectData::Pen {
            color,
            width: width.max(1),
            is_null,
        },
    );
}

pub fn register_font_full(handle: u64, lf_height: i32, lf_weight: i32, face_name: String) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.objects.insert(
        handle,
        GdiObjectData::Font(FontSpec {
            lf_height,
            lf_weight,
            face_name,
        }),
    );
}

pub fn register_font(handle: u64, lf_height: i32) {
    register_font_full(handle, lf_height, 400, String::new());
}

pub fn dc_font_metrics(hdc: u64) -> (i32, i32, i32, i32, i32) {
    let (_, _, _, spec) = dc_snapshot(hdc);
    let (ppem, asc, desc, h) = ft_state()
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|rt| rt.metrics_for_spec(&spec)))
        .unwrap_or((14, 12, 4, 16));
    let ave = ((i32::try_from(ppem).unwrap_or(14) * 5) / 10).max(5);
    (h, asc, desc, ave, spec.lf_weight.max(400))
}

pub fn register_stock_object(index: i32, handle: u64) {
    match index {
        0 => register_brush(handle, 0x00FF_FFFF, false), // WHITE_BRUSH
        1 => register_brush(handle, 0x00C0_C0C0, false), // LTGRAY_BRUSH
        2 => register_brush(handle, 0x0080_8080, false), // GRAY_BRUSH
        3 => register_brush(handle, 0x0040_4040, false), // DKGRAY_BRUSH
        4 => register_brush(handle, 0x0000_0000, false), // BLACK_BRUSH
        5 => register_brush(handle, 0, true),            // NULL_BRUSH
        6 => register_pen(handle, 0x00FF_FFFF, 1, false), // WHITE_PEN
        7 => register_pen(handle, 0x0000_0000, 1, false), // BLACK_PEN
        8 => register_pen(handle, 0, 1, true),           // NULL_PEN
        18 => register_brush(handle, 0x00FF_FFFF, false), // DC_BRUSH
        19 => register_pen(handle, 0x0000_0000, 1, false), // DC_PEN
        10..=17 => register_font(handle, 15),
        _ => {}
    }
}

pub fn delete_gdi_object(handle: u64) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.objects.remove(&handle);
}

pub fn delete_dc_state(hdc: u64) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.remove(&hdc);
}

#[cfg(test)]
pub fn dc_state_contains_for_test(hdc: u64) -> bool {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.contains_key(&hdc)
}

pub fn drop_window_surface(hwnd: u64) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.surfaces.remove(&hwnd);
}

pub fn select_object(hdc: u64, obj: u64) -> u64 {
    if hdc == 0 || obj == 0 {
        return obj;
    }
    let is_bitmap = super::bitmap_dib::is_bitmap_handle(obj);
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    if is_bitmap {
        let dc = g.dcs.entry(hdc).or_default();
        let prev = dc.selected_bitmap;
        dc.selected_bitmap = obj;
        return if prev != 0 { prev } else { obj };
    }
    let kind = g.objects.get(&obj).cloned();
    let dc = g.dcs.entry(hdc).or_default();
    match kind {
        Some(GdiObjectData::Brush { .. }) => {
            let prev = dc.selected_brush;
            dc.selected_brush = obj;
            if prev != 0 { prev } else { obj }
        }
        Some(GdiObjectData::Pen { .. }) => {
            let prev = dc.selected_pen;
            dc.selected_pen = obj;
            if prev != 0 { prev } else { obj }
        }
        Some(GdiObjectData::Font { .. }) => {
            let prev = dc.selected_font;
            dc.selected_font = obj;
            if prev != 0 { prev } else { obj }
        }
        None => obj,
    }
}

pub fn set_dc_text_color(hdc: u64, color: u32) -> u32 {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = dc.text_color;
    dc.text_color = color & 0x00FF_FFFF;
    prev
}

pub fn set_dc_bk_color(hdc: u64, color: u32) -> u32 {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = dc.bk_color;
    dc.bk_color = color & 0x00FF_FFFF;
    prev
}

pub fn set_dc_bk_mode(hdc: u64, mode: i32) -> i32 {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = dc.bk_mode;
    dc.bk_mode = mode;
    prev
}

pub fn set_dc_brush_color(hdc: u64, color: u32) -> u32 {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = dc.dc_brush_color;
    dc.dc_brush_color = color & 0x00FF_FFFF;
    prev
}

pub fn set_dc_window_org(hdc: u64, x: i32, y: i32) -> (i32, i32) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = (dc.origin_x, dc.origin_y);
    dc.origin_x = x;
    dc.origin_y = y;
    prev
}

pub fn get_dc_window_org(hdc: u64) -> (i32, i32) {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.get(&hdc).map_or((0, 0), |d| (d.origin_x, d.origin_y))
}

pub fn set_dc_viewport_org(hdc: u64, x: i32, y: i32) -> (i32, i32) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = (dc.vp_x, dc.vp_y);
    dc.vp_x = x;
    dc.vp_y = y;
    prev
}

pub fn offset_dc_viewport_org(hdc: u64, dx: i32, dy: i32) -> (i32, i32) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = (dc.vp_x, dc.vp_y);
    dc.vp_x = dc.vp_x.saturating_add(dx);
    dc.vp_y = dc.vp_y.saturating_add(dy);
    prev
}

pub fn get_dc_viewport_org(hdc: u64) -> (i32, i32) {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.get(&hdc).map_or((0, 0), |d| (d.vp_x, d.vp_y))
}

pub fn get_dc_text_color(hdc: u64) -> u32 {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.get(&hdc).map_or(0, |d| d.text_color)
}

pub fn get_dc_bk_color(hdc: u64) -> u32 {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.get(&hdc).map_or(0x00FF_FFFF, |d| d.bk_color)
}

pub fn get_dc_bk_mode(hdc: u64) -> i32 {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.dcs.get(&hdc).map_or(2, |d| d.bk_mode)
}

pub fn gdi_move_to(hdc: u64, x: i32, y: i32) -> (i32, i32) {
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.entry(hdc).or_default();
    let prev = (dc.cur_x, dc.cur_y);
    dc.cur_x = x;
    dc.cur_y = y;
    prev
}

pub fn gdi_line_to(hdc: u64, x: i32, y: i32) -> i32 {
    let (dc, _, pen, _) = dc_snapshot(hdc);
    let color = match pen {
        Some(GdiObjectData::Pen { color, is_null: false, .. }) => Some(colorref_to_bgra(color, 255)),
        Some(GdiObjectData::Pen { is_null: true, .. }) => None,
        _ => Some([0, 0, 0, 255]),
    };
    if let Some(bgra) = color {
        let _ = with_dc_target(hdc, |target, _| {
            target.draw_line(dc.cur_x, dc.cur_y, x, y, bgra);
        });
    }
    let _ = gdi_move_to(hdc, x, y);
    1
}

#[inline]
pub fn colorref_to_bgra(c: u32, alpha: u8) -> [u8; 4] {
    let r = (c & 0xFF) as u8;
    let g = ((c >> 8) & 0xFF) as u8;
    let b = ((c >> 16) & 0xFF) as u8;
    [b, g, r, alpha]
}

#[inline]
pub fn argb_to_bgra(argb: u32) -> [u8; 4] {
    let b = (argb & 0xFF) as u8;
    let g = ((argb >> 8) & 0xFF) as u8;
    let r = ((argb >> 16) & 0xFF) as u8;
    let a = ((argb >> 24) & 0xFF) as u8;
    [b, g, r, a]
}

#[inline]
pub(super) fn blend_pixel(dst: &mut [u8], src: [u8; 4]) {
    let sa = u32::from(src[3]);
    if sa == 0 {
        return;
    }
    let da = u32::from(dst[3]);
    if sa == 255 || da == 0 {
        dst[0] = src[0];
        dst[1] = src[1];
        dst[2] = src[2];
        dst[3] = src[3];
        return;
    }
    let inv = 255 - sa;
    if da == 255 {
        dst[0] = ((u32::from(src[0]) * sa + u32::from(dst[0]) * inv + 127) / 255) as u8;
        dst[1] = ((u32::from(src[1]) * sa + u32::from(dst[1]) * inv + 127) / 255) as u8;
        dst[2] = ((u32::from(src[2]) * sa + u32::from(dst[2]) * inv + 127) / 255) as u8;
        dst[3] = 255;
        return;
    }
    let out_a = sa + (da * inv + 127) / 255;
    if out_a == 0 {
        dst.copy_from_slice(&[0, 0, 0, 0]);
        return;
    }
    let w_dst = da * inv;
    let w_src = sa * 255;
    let denom = out_a * 255;
    dst[0] = ((u32::from(src[0]) * w_src + u32::from(dst[0]) * w_dst + denom / 2) / denom) as u8;
    dst[1] = ((u32::from(src[1]) * w_src + u32::from(dst[1]) * w_dst + denom / 2) / denom) as u8;
    dst[2] = ((u32::from(src[2]) * w_src + u32::from(dst[2]) * w_dst + denom / 2) / denom) as u8;
    dst[3] = out_a.min(255) as u8;
}

/// Target gambar 2D pada buffer BGRA8888 (bisa berupa jendela top-level atau `HBITMAP`).
/// BlitSource - Deskriptor buffer sumber BGRA untuk `blit_bgra_scaled`.
pub struct BlitSource<'a> {
    pub pixels: &'a [u8],
    pub width: i32,
    pub height: i32,
    pub top_down: bool,
    pub stride: usize,
}

pub struct SurfaceTarget<'a> {
    pub width: i32,
    pub height: i32,
    pub top_down: bool,
    pub stride: usize,
    pub offset_x: i32,
    pub offset_y: i32,
    pub clip: (i32, i32, i32, i32),
    pub pixels: &'a mut [u8],
}

impl SurfaceTarget<'_> {
    #[inline]
    pub fn put_pixel(&mut self, lx: i32, ly: i32, bgra: [u8; 4]) {
        let x = lx + self.offset_x;
        let y = ly + self.offset_y;
        if x < self.clip.0 || x >= self.clip.2 || y < self.clip.1 || y >= self.clip.3 {
            return;
        }
        if x < 0 || x >= self.width || y < 0 || y >= self.height {
            return;
        }
        let row = if self.top_down {
            y
        } else {
            self.height - 1 - y
        };
        let off = usize::try_from(row).unwrap_or(0) * self.stride
            + usize::try_from(x).unwrap_or(0) * 4;
        if off + 4 <= self.pixels.len() {
            blend_pixel(&mut self.pixels[off..off + 4], bgra);
        }
    }

    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, bgra: [u8; 4]) {
        if w <= 0 || h <= 0 || bgra[3] == 0 {
            return;
        }
        let x0 = (x + self.offset_x).max(self.clip.0).max(0);
        let y0 = (y + self.offset_y).max(self.clip.1).max(0);
        let x1 = (x + w + self.offset_x).min(self.clip.2).min(self.width);
        let y1 = (y + h + self.offset_y).min(self.clip.3).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for py in y0..y1 {
            let row = if self.top_down { py } else { self.height - 1 - py };
            let row_off = usize::try_from(row).unwrap_or(0) * self.stride;
            for px in x0..x1 {
                let off = row_off + usize::try_from(px).unwrap_or(0) * 4;
                if off + 4 <= self.pixels.len() {
                    blend_pixel(&mut self.pixels[off..off + 4], bgra);
                }
            }
        }
    }

    pub fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, thickness: i32, bgra: [u8; 4]) {
        let t = thickness.max(1);
        self.fill_rect(x, y, w, t, bgra);
        self.fill_rect(x, y + h - t, w, t, bgra);
        self.fill_rect(x, y, t, h, bgra);
        self.fill_rect(x + w - t, y, t, h, bgra);
    }

    pub fn draw_line(&mut self, mut x0: i32, mut y0: i32, x1: i32, y1: i32, bgra: [u8; 4]) {
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        for _ in 0..8192 {
            self.put_pixel(x0, y0, bgra);
            if x0 == x1 && y0 == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x0 += sx;
            }
            if e2 <= dx {
                err += dx;
                y0 += sy;
            }
        }
    }

    pub fn fill_polygon(&mut self, pts: &[(f32, f32)], bgra: [u8; 4]) {
        if pts.len() < 3 || bgra[3] == 0 {
            return;
        }
        let mut min_y = f32::MAX;
        let mut max_y = f32::MIN;
        for &(_, py) in pts {
            min_y = min_y.min(py);
            max_y = max_y.max(py);
        }
        let iy0 = (min_y.floor() as i32).max(-self.offset_y);
        let iy1 = (max_y.ceil() as i32).min(self.height - self.offset_y);
        let mut nodes: Vec<f32> = Vec::with_capacity(16);
        for y in iy0..=iy1 {
            nodes.clear();
            let fy = y as f32 + 0.5;
            let mut j = pts.len() - 1;
            for i in 0..pts.len() {
                let (xi, yi) = pts[i];
                let (xj, yj) = pts[j];
                if (yi < fy && yj >= fy) || (yj < fy && yi >= fy) {
                    let t = (fy - yi) / (yj - yi);
                    nodes.push(xi + t * (xj - xi));
                }
                j = i;
            }
            nodes.sort_by(|a, b| a.total_cmp(b));
            let mut k = 0usize;
            while k + 1 < nodes.len() {
                let x0 = nodes[k].floor() as i32;
                let x1 = nodes[k + 1].ceil() as i32;
                if x1 > x0 {
                    self.fill_rect(x0, y, x1 - x0, 1, bgra);
                }
                k += 2;
            }
        }
    }

    pub fn blit_bgra_scaled(
        &mut self,
        dst_x: i32,
        dst_y: i32,
        dst_w: i32,
        dst_h: i32,
        src_buf: BlitSource<'_>,
        sx0: i32,
        sy0: i32,
        sw: i32,
        sh: i32,
        force_opaque: bool,
    ) {
        let BlitSource { pixels: src, width: src_w, height: src_h, top_down: src_top_down, stride: src_stride } = src_buf;
        if dst_w <= 0 || dst_h <= 0 || sw <= 0 || sh <= 0 || src_w <= 0 || src_h <= 0 {
            return;
        }
        for dy in 0..dst_h {
            let sy = sy0 + (dy as i64 * sh as i64 / dst_h as i64) as i32;
            if sy < 0 || sy >= src_h {
                continue;
            }
            let srow = if src_top_down { sy } else { src_h - 1 - sy };
            let srow_off = usize::try_from(srow).unwrap_or(0) * src_stride;
            for dx in 0..dst_w {
                let sx = sx0 + (dx as i64 * sw as i64 / dst_w as i64) as i32;
                if sx < 0 || sx >= src_w {
                    continue;
                }
                let soff = srow_off + usize::try_from(sx).unwrap_or(0) * 4;
                if soff + 4 <= src.len() {
                    let a = if force_opaque { 255 } else { src[soff + 3] };
                    self.put_pixel(dst_x + dx, dst_y + dy, [src[soff], src[soff + 1], src[soff + 2], a]);
                }
            }
        }
    }

    pub fn draw_text_line(&mut self, x: i32, y: i32, text: &str, spec: &FontSpec, color_ref: u32) -> i32 {
        let fg = colorref_to_bgra(color_ref, 255);
        let mut pen_x = x;
        let Ok(mut ft_g) = ft_state().lock() else {
            return 0;
        };
        let Some(rt) = ft_g.as_mut() else {
            return 0;
        };
        let (ppem, line_asc, _, _) = rt.metrics_for_spec(spec);
        for ch in text.chars() {
            if ch == '\r' || ch == '\n' {
                continue;
            }
            if let Some((adv, _ascender, bm_left, bm_top, gw, gh, alpha)) = rt.render_glyph(ch, spec) {
                let gx0 = pen_x + bm_left;
                let gy0 = y + line_asc - bm_top;
                let gw_i = i32::try_from(gw).unwrap_or(0);
                let gh_i = i32::try_from(gh).unwrap_or(0);
                let gw_u = usize::try_from(gw).unwrap_or(0);
                for ry in 0..gh_i {
                    for rx in 0..gw_i {
                        let a = alpha[usize::try_from(ry).unwrap_or(0) * gw_u + usize::try_from(rx).unwrap_or(0)];
                        if a != 0 {
                            self.put_pixel(gx0 + rx, gy0 + ry, [fg[0], fg[1], fg[2], a]);
                        }
                    }
                }
                pen_x += adv;
            } else {
                pen_x += i32::try_from(ppem / 2).unwrap_or(7);
            }
        }
        pen_x - x
    }
}

pub fn measure_text_px(text: &str, spec: &FontSpec) -> (i32, i32) {
    let mut width = 0i32;
    let line_h;
    if let Ok(mut ft_g) = ft_state().lock()
        && let Some(rt) = ft_g.as_mut()
    {
        let (ppem, _, _, h) = rt.metrics_for_spec(spec);
        line_h = h.max(10);
        for ch in text.chars() {
            if ch == '\r' || ch == '\n' {
                continue;
            }
            if let Some((adv, _, _, _, _, _, _)) = rt.render_glyph(ch, spec) {
                width += adv;
            } else {
                width += i32::try_from(ppem / 2).unwrap_or(7);
            }
        }
    } else {
        let px = spec.lf_height.unsigned_abs().clamp(10, 96);
        width = i32::try_from(text.chars().count()).unwrap_or(0) * i32::try_from(px / 2).unwrap_or(7);
        line_h = i32::try_from(px.saturating_add(4)).unwrap_or(18);
    }
    (width, line_h)
}

pub fn dc_snapshot(hdc: u64) -> (DcAttributes, Option<GdiObjectData>, Option<GdiObjectData>, FontSpec) {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let dc = g.dcs.get(&hdc).cloned().unwrap_or_default();
    let brush = g.objects.get(&dc.selected_brush).cloned();
    let pen = g.objects.get(&dc.selected_pen).cloned();
    let font_spec = match g.objects.get(&dc.selected_font) {
        Some(GdiObjectData::Font(spec)) => spec.clone(),
        _ => FontSpec::default(),
    };
    (dc, brush, pen, font_spec)
}

pub fn brush_info(hbr: u64, hdc: u64) -> (u32, bool) {
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    if hbr > 0 && hbr <= 32 {
        // SysColor brush `(COLOR_* + 1)`: warna standar dialog Windows modern.
        let color = match hbr - 1 {
            5 => 0x00FF_FFFF,  // COLOR_WINDOW
            15 => 0x00F0_F0F0, // COLOR_BTNFACE
            8 => 0x0000_0000,  // COLOR_WINDOWTEXT
            _ => 0x00F5_F5F5,
        };
        return (color, false);
    }
    if let Some(GdiObjectData::Brush { color, is_null }) = g.objects.get(&hbr) {
        return (*color, *is_null);
    }
    let dc_col = g.dcs.get(&hdc).map_or(0x00FF_FFFF, |d| d.dc_brush_color);
    (dc_col, false)
}

/// with_dc_target - Menjalankan operasi gambar 2D pada DC jendela maupun DC memori (`HBITMAP`).
pub fn with_dc_target<R>(hdc: u64, f: impl FnOnce(&mut SurfaceTarget<'_>, &DcAttributes) -> R) -> Option<R> {
    let (dc, _, _, _) = dc_snapshot(hdc);
    if dc.selected_bitmap != 0 {
        return super::bitmap_dib::with_bitmap_pixels_mut(
            dc.selected_bitmap,
            |w, h, top_down, bpp, stride, slice| {
                if bpp != 32 {
                    return None;
                }
                let wi = i32::try_from(w).unwrap_or(0);
                let hi = i32::try_from(h).unwrap_or(0);
                let mut target = SurfaceTarget {
                    width: wi,
                    height: hi,
                    top_down,
                    stride,
                    offset_x: dc.vp_x - dc.origin_x,
                    offset_y: dc.vp_y - dc.origin_y,
                    clip: (0, 0, wi, hi),
                    pixels: slice,
                };
                Some(f(&mut target, &dc))
            },
        )
        .flatten();
    }
    let hwnd = crate::win32::user32::window_from_dc_internal(hdc)?;
    let (top_hwnd, top_w, top_h, child_x, child_y, clip_w, clip_h) =
        crate::win32::user32::resolve_paint_target_geometry(hwnd)?;
    if top_w <= 0 || top_h <= 0 || top_w > 4096 || top_h > 4096 {
        return None;
    }
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let expected = usize::try_from(top_w).ok()?.checked_mul(usize::try_from(top_h).ok()?)?.checked_mul(4)?;
    let surf = g.surfaces.entry(top_hwnd).or_insert_with(|| {
        let mut px = vec![0xFFu8; expected];
        for chunk in px.as_chunks_mut::<4>().0 {
            chunk[0] = 0xF5;
            chunk[1] = 0xF5;
            chunk[2] = 0xF5;
            chunk[3] = 0xFF;
        }
        WindowSurface {
            width: top_w,
            height: top_h,
            pixels: px,
        }
    });
    if surf.width != top_w || surf.height != top_h || surf.pixels.len() != expected {
        surf.width = top_w;
        surf.height = top_h;
        surf.pixels.resize(expected, 0xFF);
    }
    let mut target = SurfaceTarget {
        width: top_w,
        height: top_h,
        top_down: true,
        stride: usize::try_from(top_w).unwrap_or(0) * 4,
        offset_x: child_x + dc.vp_x - dc.origin_x,
        offset_y: child_y + dc.vp_y - dc.origin_y,
        clip: (child_x, child_y, child_x + clip_w, child_y + clip_h),
        pixels: surf.pixels.as_mut_slice(),
    };
    Some(f(&mut target, &dc))
}

