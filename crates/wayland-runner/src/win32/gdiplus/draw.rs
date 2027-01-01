// Copyright (c) budicuy by dolphin developer 2026
//! Operasi gambar 2D, transformasi affine, dan `ColorMatrix` untuk `gdiplus.dll`.

use crate::win32::gdi32::canvas::{self, SurfaceTarget, argb_to_bgra};

use super::{
    GP_INVALID_PARAMETER, GP_OK, GpImage, graphics_snapshot, store,
};

/// Matriks affine 2D GDI+: `x' = m11*x + m21*y + dx`, `y' = m12*x + m22*y + dy`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Affine2D {
    pub(super) m11: f32,
    pub(super) m12: f32,
    pub(super) m21: f32,
    pub(super) m22: f32,
    pub(super) dx: f32,
    pub(super) dy: f32,
}

impl Default for Affine2D {
    fn default() -> Self {
        Self::identity()
    }
}

impl Affine2D {
    pub(super) const fn identity() -> Self {
        Self {
            m11: 1.0,
            m12: 0.0,
            m21: 0.0,
            m22: 1.0,
            dx: 0.0,
            dy: 0.0,
        }
    }

    /// `self * rhs` (menerapkan `rhs` dulu lalu `self`).
    pub(super) fn mul(self, rhs: Self) -> Self {
        Self {
            m11: self.m11 * rhs.m11 + self.m21 * rhs.m12,
            m12: self.m12 * rhs.m11 + self.m22 * rhs.m12,
            m21: self.m11 * rhs.m21 + self.m21 * rhs.m22,
            m22: self.m12 * rhs.m21 + self.m22 * rhs.m22,
            dx: self.m11 * rhs.dx + self.m21 * rhs.dy + self.dx,
            dy: self.m12 * rhs.dx + self.m22 * rhs.dy + self.dy,
        }
    }

    /// Menerapkan transformasi `op` dengan `MatrixOrder` GDI+ (`0 = Prepend`, `1 = Append`).
    pub(super) fn apply_order(self, op: Self, order: i32) -> Self {
        if order == 1 {
            op.mul(self)
        } else {
            self.mul(op)
        }
    }

    pub(super) fn translate(tx: f32, ty: f32) -> Self {
        Self {
            m11: 1.0,
            m12: 0.0,
            m21: 0.0,
            m22: 1.0,
            dx: tx,
            dy: ty,
        }
    }

    pub(super) fn rotate_deg(deg: f32) -> Self {
        let rad = deg.to_radians();
        let (s, c) = rad.sin_cos();
        Self {
            m11: c,
            m12: s,
            m21: -s,
            m22: c,
            dx: 0.0,
            dy: 0.0,
        }
    }

    #[inline]
    pub(super) fn is_pure_translation(self) -> bool {
        (self.m11 - 1.0).abs() < 1e-4
            && self.m12.abs() < 1e-4
            && self.m21.abs() < 1e-4
            && (self.m22 - 1.0).abs() < 1e-4
    }

    #[inline]
    pub(super) fn transform_point(self, x: f32, y: f32) -> (f32, f32) {
        (
            self.m11 * x + self.m21 * y + self.dx,
            self.m12 * x + self.m22 * y + self.dy,
        )
    }

    /// Invers matriks 2D affine untuk inverse-mapping rasterisasi gambar.
    pub(super) fn inverse(self) -> Option<Self> {
        let det = self.m11 * self.m22 - self.m12 * self.m21;
        if det.abs() < 1e-6 {
            return None;
        }
        let inv_det = 1.0 / det;
        let m11 = self.m22 * inv_det;
        let m12 = -self.m12 * inv_det;
        let m21 = -self.m21 * inv_det;
        let m22 = self.m11 * inv_det;
        let dx = -(m11 * self.dx + m21 * self.dy);
        let dy = -(m12 * self.dx + m22 * self.dy);
        Some(Self {
            m11,
            m12,
            m21,
            m22,
            dx,
            dy,
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GpRectF {
    pub(super) x: f32,
    pub(super) y: f32,
    pub(super) width: f32,
    pub(super) height: f32,
}

#[inline]
fn apply_color_matrix(bgra: [u8; 4], m: &[[f32; 5]; 5]) -> [u8; 4] {
    let b = f32::from(bgra[0]) / 255.0;
    let g = f32::from(bgra[1]) / 255.0;
    let r = f32::from(bgra[2]) / 255.0;
    let a = f32::from(bgra[3]) / 255.0;
    let nr = r * m[0][0] + g * m[1][0] + b * m[2][0] + a * m[3][0] + m[4][0];
    let ng = r * m[0][1] + g * m[1][1] + b * m[2][1] + a * m[3][1] + m[4][1];
    let nb = r * m[0][2] + g * m[1][2] + b * m[2][2] + a * m[3][2] + m[4][2];
    let na = r * m[0][3] + g * m[1][3] + b * m[2][3] + a * m[3][3] + m[4][3];
    [
        (nb.clamp(0.0, 1.0) * 255.0).round() as u8,
        (ng.clamp(0.0, 1.0) * 255.0).round() as u8,
        (nr.clamp(0.0, 1.0) * 255.0).round() as u8,
        (na.clamp(0.0, 1.0) * 255.0).round() as u8,
    ]
}

fn with_graphics_target(
    hdc: u64,
    target_image: u64,
    f: impl FnOnce(&mut SurfaceTarget<'_>),
) -> bool {
    if target_image != 0 {
        let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
        let Some(img) = st.images.get_mut(&target_image) else {
            return false;
        };
        let w = i32::try_from(img.width).unwrap_or(0);
        let h = i32::try_from(img.height).unwrap_or(0);
        if w <= 0 || h <= 0 {
            return false;
        }
        let mut target = SurfaceTarget {
            width: w,
            height: h,
            top_down: true,
            stride: usize::try_from(img.width).unwrap_or(0) * 4,
            offset_x: 0,
            offset_y: 0,
            clip: (0, 0, w, h),
            pixels: img.pixels_bgra.as_mut_slice(),
        };
        f(&mut target);
        return true;
    }
    canvas::with_dc_target(hdc, |target, _| f(target)).is_some()
}

pub(super) extern "win64" fn gdip_graphics_clear(graphics: u64, argb: u32) -> i32 {
    let Some((hdc, target_image, _)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    let bgra = argb_to_bgra(argb);
    let ok = with_graphics_target(hdc, target_image, |target| {
        for py in 0..target.height {
            let row = if target.top_down {
                py
            } else {
                target.height - 1 - py
            };
            let row_off = usize::try_from(row).unwrap_or(0) * target.stride;
            for px in 0..target.width {
                let off = row_off + usize::try_from(px).unwrap_or(0) * 4;
                if off + 4 <= target.pixels.len() {
                    target.pixels[off..off + 4].copy_from_slice(&bgra);
                }
            }
        }
    });
    if ok { GP_OK } else { GP_INVALID_PARAMETER }
}

pub(super) extern "win64" fn gdip_fill_rectangle_i(
    graphics: u64,
    brush: u64,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    let argb = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .brushes
        .get(&brush)
        .map_or(0xFF00_0000, |b| b.argb);
    let bgra = argb_to_bgra(argb);
    let _ = with_graphics_target(hdc, target_image, |target| {
        if mat.is_pure_translation() {
            let ox = mat.dx.round() as i32;
            let oy = mat.dy.round() as i32;
            target.fill_rect(x + ox, y + oy, w, h, bgra);
        } else {
            let fx = x as f32;
            let fy = y as f32;
            let fw = w as f32;
            let fh = h as f32;
            let pts = [
                mat.transform_point(fx, fy),
                mat.transform_point(fx + fw, fy),
                mat.transform_point(fx + fw, fy + fh),
                mat.transform_point(fx, fy + fh),
            ];
            target.fill_polygon(&pts, bgra);
        }
    });
    GP_OK
}

pub(super) extern "win64" fn gdip_draw_rectangle_i(
    graphics: u64,
    pen: u64,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    let (argb, pw) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pens
        .get(&pen)
        .map_or((0xFF00_0000, 1), |p| (p.argb, p.width.round() as i32));
    let bgra = argb_to_bgra(argb);
    let _ = with_graphics_target(hdc, target_image, |target| {
        if mat.is_pure_translation() {
            let ox = mat.dx.round() as i32;
            let oy = mat.dy.round() as i32;
            target.stroke_rect(x + ox, y + oy, w, h, pw, bgra);
        } else {
            let fx = x as f32;
            let fy = y as f32;
            let fw = w as f32;
            let fh = h as f32;
            let pts = [
                mat.transform_point(fx, fy),
                mat.transform_point(fx + fw, fy),
                mat.transform_point(fx + fw, fy + fh),
                mat.transform_point(fx, fy + fh),
            ];
            for i in 0..4 {
                let a = pts[i];
                let b = pts[(i + 1) % 4];
                target.draw_line(
                    a.0.round() as i32,
                    a.1.round() as i32,
                    b.0.round() as i32,
                    b.1.round() as i32,
                    bgra,
                );
            }
        }
    });
    GP_OK
}

pub(super) extern "win64" fn gdip_draw_line_i(
    graphics: u64,
    pen: u64,
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    let argb = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pens
        .get(&pen)
        .map_or(0xFF00_0000, |p| p.argb);
    let p1 = mat.transform_point(x1 as f32, y1 as f32);
    let p2 = mat.transform_point(x2 as f32, y2 as f32);
    let _ = with_graphics_target(hdc, target_image, |target| {
        target.draw_line(
            p1.0.round() as i32,
            p1.1.round() as i32,
            p2.0.round() as i32,
            p2.1.round() as i32,
            argb_to_bgra(argb),
        );
    });
    GP_OK
}

pub(super) extern "win64" fn gdip_fill_ellipse(
    graphics: u64,
    brush: u64,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    if w <= 0.0 || h <= 0.0 {
        return GP_OK;
    }
    let argb = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .brushes
        .get(&brush)
        .map_or(0xFF00_0000, |b| b.argb);
    let cx = x + w * 0.5;
    let cy = y + h * 0.5;
    let rx = w * 0.5;
    let ry = h * 0.5;
    let steps = 48;
    let mut pts = Vec::with_capacity(steps);
    for i in 0..steps {
        let ang = (i as f32 / steps as f32) * core::f32::consts::TAU;
        let (s, c) = ang.sin_cos();
        pts.push(mat.transform_point(cx + rx * c, cy + ry * s));
    }
    let _ = with_graphics_target(hdc, target_image, |target| {
        target.fill_polygon(&pts, argb_to_bgra(argb));
    });
    GP_OK
}

pub(super) extern "win64" fn gdip_draw_arc(
    graphics: u64,
    pen: u64,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    start_angle: f32,
    sweep_angle: f32,
) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    if w <= 0.0 || h <= 0.0 || sweep_angle.abs() < 0.01 {
        return GP_OK;
    }
    let (argb, pw) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pens
        .get(&pen)
        .map_or((0xFF00_0000, 1.0), |p| (p.argb, p.width.max(1.0)));
    let bgra = argb_to_bgra(argb);
    let cx = x + w * 0.5;
    let cy = y + h * 0.5;
    let rx = w * 0.5;
    let ry = h * 0.5;
    let steps = ((sweep_angle.abs() / 4.0).ceil() as usize).clamp(4, 180);
    let half_t = (pw * 0.5).floor() as i32;
    let _ = with_graphics_target(hdc, target_image, |target| {
        let mut prev = {
            let (s, c) = start_angle.to_radians().sin_cos();
            mat.transform_point(cx + rx * c, cy + ry * s)
        };
        for i in 1..=steps {
            let deg = start_angle + sweep_angle * (i as f32 / steps as f32);
            let (s, c) = deg.to_radians().sin_cos();
            let cur = mat.transform_point(cx + rx * c, cy + ry * s);
            if half_t <= 0 {
                target.draw_line(
                    prev.0.round() as i32,
                    prev.1.round() as i32,
                    cur.0.round() as i32,
                    cur.1.round() as i32,
                    bgra,
                );
            } else {
                for oy in -half_t..=half_t {
                    for ox in -half_t..=half_t {
                        target.draw_line(
                            prev.0.round() as i32 + ox,
                            prev.1.round() as i32 + oy,
                            cur.0.round() as i32 + ox,
                            cur.1.round() as i32 + oy,
                            bgra,
                        );
                    }
                }
            }
            prev = cur;
        }
    });
    GP_OK
}

pub(super) extern "win64" fn gdip_fill_path(graphics: u64, brush: u64, path: u64) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    let (argb, pts) = {
        let g = store().lock().unwrap_or_else(|e| e.into_inner());
        let argb = g.brushes.get(&brush).map_or(0xFF00_0000, |b| b.argb);
        let pts: Vec<(f32, f32)> = g
            .paths
            .get(&path)
            .map(|p| {
                p.points
                    .iter()
                    .map(|&(px, py)| mat.transform_point(px, py))
                    .collect()
            })
            .unwrap_or_default();
        (argb, pts)
    };
    if !pts.is_empty() {
        let _ = with_graphics_target(hdc, target_image, |target| {
            target.fill_polygon(&pts, argb_to_bgra(argb));
        });
    }
    GP_OK
}

pub(super) extern "win64" fn gdip_draw_path(graphics: u64, pen: u64, path: u64) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    let (argb, pts) = {
        let g = store().lock().unwrap_or_else(|e| e.into_inner());
        let argb = g.pens.get(&pen).map_or(0xFF00_0000, |p| p.argb);
        let pts: Vec<(f32, f32)> = g
            .paths
            .get(&path)
            .map(|p| {
                p.points
                    .iter()
                    .map(|&(px, py)| mat.transform_point(px, py))
                    .collect()
            })
            .unwrap_or_default();
        (argb, pts)
    };
    if pts.len() >= 2 {
        let bgra = argb_to_bgra(argb);
        let _ = with_graphics_target(hdc, target_image, |target| {
            for i in 0..pts.len() {
                let a = pts[i];
                let b = pts[(i + 1) % pts.len()];
                target.draw_line(
                    a.0.round() as i32,
                    a.1.round() as i32,
                    b.0.round() as i32,
                    b.1.round() as i32,
                    bgra,
                );
            }
        });
    }
    GP_OK
}

pub(super) extern "win64" fn gdip_get_path_world_bounds(
    path: u64,
    bounds_out: *mut GpRectF,
    _matrix: *const u8,
    _pen: u64,
) -> i32 {
    if bounds_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let rect = {
        let g = store().lock().unwrap_or_else(|e| e.into_inner());
        match g.paths.get(&path) {
            Some(p) if !p.points.is_empty() => {
                let mut min_x = f32::MAX;
                let mut max_x = f32::MIN;
                let mut min_y = f32::MAX;
                let mut max_y = f32::MIN;
                for &(px, py) in &p.points {
                    min_x = min_x.min(px);
                    max_x = max_x.max(px);
                    min_y = min_y.min(py);
                    max_y = max_y.max(py);
                }
                GpRectF {
                    x: min_x,
                    y: min_y,
                    width: (max_x - min_x).max(0.0),
                    height: (max_y - min_y).max(0.0),
                }
            }
            _ => GpRectF {
                x: 0.0,
                y: 0.0,
                width: 0.0,
                height: 0.0,
            },
        }
    };
    // SAFETY: `bounds_out` non-null writable 16 byte (`GpRectF`).
    unsafe { bounds_out.write_unaligned(rect) };
    GP_OK
}

fn draw_image_internal(
    graphics: u64,
    image: u64,
    dst_x: f32,
    dst_y: f32,
    dst_w: f32,
    dst_h: f32,
    src_x: f32,
    src_y: f32,
    src_w: f32,
    src_h: f32,
    img_attrs: u64,
) -> i32 {
    let Some((hdc, target_image, mat)) = graphics_snapshot(graphics) else {
        return GP_INVALID_PARAMETER;
    };
    if dst_w <= 0.0 || dst_h <= 0.0 || src_w <= 0.0 || src_h <= 0.0 {
        return GP_OK;
    }
    let (img_opt, cm_opt): (Option<GpImage>, Option<[[f32; 5]; 5]>) = {
        let g = store().lock().unwrap_or_else(|e| e.into_inner());
        let img = g.images.get(&image).cloned();
        let cm = if img_attrs != 0 {
            g.image_attrs.get(&img_attrs).copied().flatten()
        } else {
            None
        };
        (img, cm)
    };
    let Some(mut img) = img_opt else {
        return GP_INVALID_PARAMETER;
    };
    if let Some(ref cm) = cm_opt {
        for px in img.pixels_bgra.as_chunks_mut::<4>().0 {
            let out = apply_color_matrix([px[0], px[1], px[2], px[3]], cm);
            px.copy_from_slice(&out);
        }
    }
    let sw_i = i32::try_from(img.width).unwrap_or(0);
    let sh_i = i32::try_from(img.height).unwrap_or(0);
    let stride = usize::try_from(img.width).unwrap_or(0) * 4;
    let _ = with_graphics_target(hdc, target_image, |target| {
        if mat.is_pure_translation() {
            let ox = mat.dx.round() as i32;
            let oy = mat.dy.round() as i32;
            target.blit_bgra_scaled(
                dst_x.round() as i32 + ox,
                dst_y.round() as i32 + oy,
                dst_w.round() as i32,
                dst_h.round() as i32,
                canvas::BlitSource {
                    pixels: &img.pixels_bgra,
                    width: sw_i,
                    height: sh_i,
                    top_down: true,
                    stride,
                },
                src_x.round() as i32,
                src_y.round() as i32,
                src_w.round() as i32,
                src_h.round() as i32,
                false,
            );
            return;
        }
        let Some(inv) = mat.inverse() else {
            return;
        };
        let corners = [
            mat.transform_point(dst_x, dst_y),
            mat.transform_point(dst_x + dst_w, dst_y),
            mat.transform_point(dst_x + dst_w, dst_y + dst_h),
            mat.transform_point(dst_x, dst_y + dst_h),
        ];
        let mut min_x = f32::MAX;
        let mut max_x = f32::MIN;
        let mut min_y = f32::MAX;
        let mut max_y = f32::MIN;
        for (cx, cy) in corners {
            min_x = min_x.min(cx);
            max_x = max_x.max(cx);
            min_y = min_y.min(cy);
            max_y = max_y.max(cy);
        }
        let x0 = (min_x.floor() as i32).max(-target.offset_x);
        let x1 = (max_x.ceil() as i32).min(target.width - target.offset_x);
        let y0 = (min_y.floor() as i32).max(-target.offset_y);
        let y1 = (max_y.ceil() as i32).min(target.height - target.offset_y);
        for py in y0..y1 {
            for px in x0..x1 {
                let (lx, ly) = inv.transform_point(px as f32 + 0.5, py as f32 + 0.5);
                if lx < dst_x || lx >= dst_x + dst_w || ly < dst_y || ly >= dst_y + dst_h {
                    continue;
                }
                let u = (lx - dst_x) / dst_w;
                let v = (ly - dst_y) / dst_h;
                let sx = (src_x + u * src_w).floor() as i32;
                let sy = (src_y + v * src_h).floor() as i32;
                if sx < 0 || sx >= sw_i || sy < 0 || sy >= sh_i {
                    continue;
                }
                let soff = usize::try_from(sy).unwrap_or(0) * stride
                    + usize::try_from(sx).unwrap_or(0) * 4;
                if soff + 4 <= img.pixels_bgra.len() {
                    target.put_pixel(
                        px,
                        py,
                        [
                            img.pixels_bgra[soff],
                            img.pixels_bgra[soff + 1],
                            img.pixels_bgra[soff + 2],
                            img.pixels_bgra[soff + 3],
                        ],
                    );
                }
            }
        }
    });
    GP_OK
}

pub(super) extern "win64" fn gdip_draw_image_rect(
    graphics: u64,
    image: u64,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) -> i32 {
    let (sw, sh) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .images
        .get(&image)
        .map_or((0.0, 0.0), |img| (img.width as f32, img.height as f32));
    draw_image_internal(graphics, image, x, y, w, h, 0.0, 0.0, sw, sh, 0)
}

pub(super) extern "win64" fn gdip_draw_image_rect_i(
    graphics: u64,
    image: u64,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> i32 {
    gdip_draw_image_rect(graphics, image, x as f32, y as f32, w as f32, h as f32)
}

pub(super) extern "win64" fn gdip_draw_image_rect_rect(
    graphics: u64,
    image: u64,
    dst_x: f32,
    dst_y: f32,
    dst_w: f32,
    dst_h: f32,
    src_x: f32,
    src_y: f32,
    src_w: f32,
    src_h: f32,
    _src_unit: i32,
    img_attrs: u64,
    _cb: u64,
    _cb_data: u64,
) -> i32 {
    draw_image_internal(
        graphics, image, dst_x, dst_y, dst_w, dst_h, src_x, src_y, src_w, src_h, img_attrs,
    )
}

pub(super) extern "win64" fn gdip_draw_image_rect_rect_i(
    graphics: u64,
    image: u64,
    dst_x: i32,
    dst_y: i32,
    dst_w: i32,
    dst_h: i32,
    src_x: i32,
    src_y: i32,
    src_w: i32,
    src_h: i32,
    _src_unit: i32,
    img_attrs: u64,
    _cb: u64,
    _cb_data: u64,
) -> i32 {
    draw_image_internal(
        graphics,
        image,
        dst_x as f32,
        dst_y as f32,
        dst_w as f32,
        dst_h as f32,
        src_x as f32,
        src_y as f32,
        src_w as f32,
        src_h as f32,
        img_attrs,
    )
}
