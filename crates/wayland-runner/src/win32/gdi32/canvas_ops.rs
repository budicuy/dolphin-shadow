// Copyright (c) budicuy by dolphin developer 2026
//! Operasi gambar tingkat tinggi GDI (`BitBlt`, `StretchBlt`, `FillRect`, `RoundRect`, `DrawTextW`, `UpdateLayeredWindow`).

use super::canvas::{
    FontSpec, GdiObjectData, WindowSurface, brush_info, canvas_state, colorref_to_bgra,
    dc_snapshot, measure_text_px, with_dc_target,
};

#[inline]
fn copy_ulw_rows(
    dst_buf: &mut [u8],
    dst_w: i32,
    dst_h: i32,
    sw: i32,
    sh: i32,
    top_down: bool,
    stride: usize,
    src_x0: i32,
    src_y0: i32,
    pixels: &[u8],
    force_opaque: bool,
) {
    let dst_w_u = usize::try_from(dst_w).unwrap_or(0);
    let dst_stride = dst_w_u * 4;
    if src_x0 >= 0 && src_x0 + dst_w <= sw {
        let sx_off = usize::try_from(src_x0).unwrap_or(0) * 4;
        for dy in 0..dst_h {
            let src_y = src_y0 + dy;
            if src_y < 0 || src_y >= sh {
                let drow_off = usize::try_from(dy).unwrap_or(0) * dst_stride;
                dst_buf[drow_off..drow_off + dst_stride].fill(0);
                continue;
            }
            let srow = if top_down { src_y } else { sh - 1 - src_y };
            let soff = usize::try_from(srow).unwrap_or(0) * stride + sx_off;
            let doff = usize::try_from(dy).unwrap_or(0) * dst_stride;
            if soff + dst_stride <= pixels.len() && doff + dst_stride <= dst_buf.len() {
                let drow = &mut dst_buf[doff..doff + dst_stride];
                drow.copy_from_slice(&pixels[soff..soff + dst_stride]);
                if force_opaque {
                    for px in drow.as_chunks_mut::<4>().0 {
                        px[3] = 255;
                    }
                }
            }
        }
        return;
    }
    dst_buf.fill(0);
    for dy in 0..dst_h {
        let src_y = src_y0 + dy;
        if src_y < 0 || src_y >= sh {
            continue;
        }
        let srow = if top_down { src_y } else { sh - 1 - src_y };
        let srow_off = usize::try_from(srow).unwrap_or(0) * stride;
        let drow_off = usize::try_from(dy).unwrap_or(0) * dst_stride;
        let x_start = (-src_x0).max(0);
        let x_end = (sw - src_x0).min(dst_w);
        if x_end <= x_start {
            continue;
        }
        let span = usize::try_from(x_end - x_start).unwrap_or(0) * 4;
        let soff = srow_off + usize::try_from(src_x0 + x_start).unwrap_or(0) * 4;
        let doff = drow_off + usize::try_from(x_start).unwrap_or(0) * 4;
        if soff + span <= pixels.len() && doff + span <= dst_buf.len() {
            let drow = &mut dst_buf[doff..doff + span];
            drow.copy_from_slice(&pixels[soff..soff + span]);
            if force_opaque {
                for px in drow.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
            }
        }
    }
}

/// update_layered_window_from_dc - Menyalin piksel 32bpp dari `src_dc` ke framebuffer `top_hwnd` untuk `UpdateLayeredWindow`.
pub fn update_layered_window_from_dc(
    top_hwnd: u64,
    dst_w: i32,
    dst_h: i32,
    src_dc: u64,
    sx: i32,
    sy: i32,
    force_opaque: bool,
) -> bool {
    if dst_w <= 0 || dst_h <= 0 || dst_w > 4096 || dst_h > 4096 {
        return false;
    }
    let Some(expected) = usize::try_from(dst_w)
        .ok()
        .and_then(|w| usize::try_from(dst_h).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|n| n.checked_mul(4))
    else {
        return false;
    };
    let mut dst_buf = {
        let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
        g.surfaces
            .remove(&top_hwnd)
            .map(|s| s.pixels)
            .unwrap_or_default()
    };
    dst_buf.resize(expected, 0);

    let (dc, _, _, _) = dc_snapshot(src_dc);
    let copied = if dc.selected_bitmap != 0 {
        super::bitmap_dib::with_bitmap_pixels_ref(
            dc.selected_bitmap,
            |w, h, top_down, bpp, stride, pixels| {
                if bpp != 32 {
                    return false;
                }
                copy_ulw_rows(
                    &mut dst_buf,
                    dst_w,
                    dst_h,
                    i32::try_from(w).unwrap_or(0),
                    i32::try_from(h).unwrap_or(0),
                    top_down,
                    stride,
                    sx - dc.origin_x,
                    sy - dc.origin_y,
                    pixels,
                    force_opaque,
                );
                true
            },
        )
        .unwrap_or(false)
    } else if let Some((sw, sh, top_down, stride, sox, soy, pixels)) = read_dc_snapshot_bgra(src_dc)
    {
        copy_ulw_rows(
            &mut dst_buf,
            dst_w,
            dst_h,
            sw,
            sh,
            top_down,
            stride,
            sx + sox,
            sy + soy,
            &pixels,
            force_opaque,
        );
        true
    } else {
        false
    };
    if !copied {
        return false;
    }
    let mut g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    g.surfaces.insert(
        top_hwnd,
        WindowSurface {
            width: dst_w,
            height: dst_h,
            pixels: dst_buf,
        },
    );
    true
}

#[inline]
fn premul_bgra_into(dst: &mut Vec<u8>, src: &[u8]) {
    dst.resize(src.len(), 0);
    for (dpx, spx) in dst.as_chunks_mut::<4>().0.iter_mut().zip(src.as_chunks::<4>().0) {
        let a = spx[3];
        if a == 255 {
            dpx.copy_from_slice(spx);
        } else if a == 0 {
            dpx.copy_from_slice(&[0, 0, 0, 0]);
        } else {
            let a_u = u32::from(a);
            dpx[0] = (((u32::from(spx[0]) * a_u + 128) * 257) >> 16) as u8;
            dpx[1] = (((u32::from(spx[1]) * a_u + 128) * 257) >> 16) as u8;
            dpx[2] = (((u32::from(spx[2]) * a_u + 128) * 257) >> 16) as u8;
            dpx[3] = a;
        }
    }
}

const PREMUL_SCRATCH_CAP_BYTES: usize = 4 * 1024 * 1024;
const PREMUL_SCRATCH_HARD_CAP_BYTES: usize = 16 * 1024 * 1024;
const PREMUL_SCRATCH_TARGET_BYTES: usize = 1024 * 1024;

/// shrink_scratch_if_oversized - Menyusutkan buffer scratch premul setelah frame raksasa selesai.
pub(super) fn shrink_scratch_if_oversized(buf: &mut Vec<u8>) {
    if buf.capacity() > PREMUL_SCRATCH_HARD_CAP_BYTES {
        buf.clear();
        buf.shrink_to(PREMUL_SCRATCH_CAP_BYTES);
    } else if buf.capacity() > PREMUL_SCRATCH_CAP_BYTES
        && (buf.len() < PREMUL_SCRATCH_TARGET_BYTES || buf.len().saturating_mul(4) < buf.capacity())
    {
        buf.shrink_to(buf.len().max(PREMUL_SCRATCH_TARGET_BYTES));
    }
}

/// with_window_surface_premul - Mengakses permukaan premultiplied `ARGB8888` memakai buffer thread-local tanpa alokasi per-frame.
pub fn with_window_surface_premul<R>(
    top_hwnd: u64,
    f: impl FnOnce(i32, i32, &[u8]) -> R,
) -> Option<R> {
    std::thread_local! {
        static PREMUL_SCRATCH: core::cell::RefCell<Vec<u8>> = const { core::cell::RefCell::new(Vec::new()) };
    }
    PREMUL_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        let (w, h) = {
            let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
            let surf = g.surfaces.get(&top_hwnd)?;
            if surf.width <= 0 || surf.height <= 0 || surf.pixels.is_empty() {
                return None;
            }
            premul_bgra_into(&mut scratch, &surf.pixels);
            (surf.width, surf.height)
        };
        let out = f(w, h, &scratch);
        shrink_scratch_if_oversized(&mut scratch);
        Some(out)
    })
}

type DcSnapshotBgra = (i32, i32, bool, usize, i32, i32, Vec<u8>);

fn read_dc_snapshot_bgra(hdc: u64) -> Option<DcSnapshotBgra> {
    let (dc, _, _, _) = dc_snapshot(hdc);
    if dc.selected_bitmap != 0 {
        let snap = super::bitmap_dib::snapshot_bitmap(dc.selected_bitmap)?;
        if snap.bit_count != 32 {
            return None;
        }
        return Some((
            i32::try_from(snap.width).unwrap_or(0),
            i32::try_from(snap.height.unsigned_abs()).unwrap_or(0),
            snap.height < 0,
            snap.stride_bytes,
            -dc.origin_x,
            -dc.origin_y,
            snap.pixels,
        ));
    }
    let hwnd = crate::win32::user32::window_from_dc_internal(hdc)?;
    let (top_hwnd, _, _, child_x, child_y, _, _) =
        crate::win32::user32::resolve_paint_target_geometry(hwnd)?;
    let g = canvas_state().lock().unwrap_or_else(|e| e.into_inner());
    let surf = g.surfaces.get(&top_hwnd)?;
    Some((
        surf.width,
        surf.height,
        true,
        usize::try_from(surf.width).unwrap_or(0) * 4,
        child_x - dc.origin_x,
        child_y - dc.origin_y,
        surf.pixels.clone(),
    ))
}

pub fn gdi_bit_blt_impl(
    dst_dc: u64,
    dx: i32,
    dy: i32,
    w: i32,
    h: i32,
    src_dc: u64,
    sx: i32,
    sy: i32,
    rop: u32,
) -> i32 {
    const BLACKNESS: u32 = 0x0000_0042;
    const WHITENESS: u32 = 0x00FF_0062;
    const PATCOPY: u32 = 0x00F0_0021;
    if w <= 0 || h <= 0 {
        return 1;
    }
    if rop == BLACKNESS || rop == WHITENESS || rop == PATCOPY || src_dc == 0 {
        let color = if rop == BLACKNESS {
            [0, 0, 0, 255]
        } else if rop == WHITENESS {
            [255, 255, 255, 255]
        } else {
            let (dc, brush, _, _) = dc_snapshot(dst_dc);
            let col = match brush {
                Some(GdiObjectData::Brush { color, is_null: false }) => color,
                _ => dc.dc_brush_color,
            };
            colorref_to_bgra(col, 255)
        };
        let _ = with_dc_target(dst_dc, |target, _| target.fill_rect(dx, dy, w, h, color));
        maybe_present_dc(dst_dc);
        return 1;
    }
    let (src_attr, _, _, _) = dc_snapshot(src_dc);
    let (dst_attr, _, _, _) = dc_snapshot(dst_dc);
    if src_attr.selected_bitmap != 0 && dst_attr.selected_bitmap == 0 {
        // Jalur zero-copy bitmap -> permukaan jendela (urutan lock: `bitmap_table` -> `canvas_state`).
        let blitted = super::bitmap_dib::with_bitmap_pixels_ref(
            src_attr.selected_bitmap,
            |sw, sh, top_down, bpp, stride, pixels| {
                if bpp != 32 {
                    return false;
                }
                let sw_i = i32::try_from(sw).unwrap_or(0);
                let sh_i = i32::try_from(sh).unwrap_or(0);
                let _ = with_dc_target(dst_dc, |target, _| {
                    target.blit_bgra_scaled(
                        dx,
                        dy,
                        w,
                        h,
                        super::canvas::BlitSource {
                            pixels,
                            width: sw_i,
                            height: sh_i,
                            top_down,
                            stride,
                        },
                        sx - src_attr.origin_x,
                        sy - src_attr.origin_y,
                        w,
                        h,
                        true,
                    );
                });
                true
            },
        )
        .unwrap_or(false);
        if blitted {
            maybe_present_dc(dst_dc);
            return 1;
        }
    }
    if let Some((sw, sh, top_down, stride, sox, soy, pixels)) = read_dc_snapshot_bgra(src_dc) {
        let _ = with_dc_target(dst_dc, |target, _| {
            target.blit_bgra_scaled(
                dx,
                dy,
                w,
                h,
                super::canvas::BlitSource { pixels: &pixels, width: sw, height: sh, top_down, stride },
                sx + sox,
                sy + soy,
                w,
                h,
                true,
            );
        });
        maybe_present_dc(dst_dc);
    }
    1
}

pub fn gdi_stretch_blt_impl(
    dst_dc: u64,
    dx: i32,
    dy: i32,
    dw: i32,
    dh: i32,
    src_dc: u64,
    sx: i32,
    sy: i32,
    sw: i32,
    sh: i32,
    alpha_blend: bool,
) -> i32 {
    if dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 {
        return 1;
    }
    let (src_attr, _, _, _) = dc_snapshot(src_dc);
    let (dst_attr, _, _, _) = dc_snapshot(dst_dc);
    if src_attr.selected_bitmap != 0 && dst_attr.selected_bitmap == 0 {
        let blitted = super::bitmap_dib::with_bitmap_pixels_ref(
            src_attr.selected_bitmap,
            |img_w, img_h, top_down, bpp, stride, pixels| {
                if bpp != 32 {
                    return false;
                }
                let iw = i32::try_from(img_w).unwrap_or(0);
                let ih = i32::try_from(img_h).unwrap_or(0);
                let _ = with_dc_target(dst_dc, |target, _| {
                    target.blit_bgra_scaled(
                        dx,
                        dy,
                        dw,
                        dh,
                        super::canvas::BlitSource {
                            pixels,
                            width: iw,
                            height: ih,
                            top_down,
                            stride,
                        },
                        sx - src_attr.origin_x,
                        sy - src_attr.origin_y,
                        sw,
                        sh,
                        !alpha_blend,
                    );
                });
                true
            },
        )
        .unwrap_or(false);
        if blitted {
            maybe_present_dc(dst_dc);
            return 1;
        }
    }
    if let Some((img_w, img_h, top_down, stride, sox, soy, pixels)) = read_dc_snapshot_bgra(src_dc) {
        let _ = with_dc_target(dst_dc, |target, _| {
            target.blit_bgra_scaled(
                dx,
                dy,
                dw,
                dh,
                super::canvas::BlitSource { pixels: &pixels, width: img_w, height: img_h, top_down, stride },
                sx + sox,
                sy + soy,
                sw,
                sh,
                !alpha_blend,
            );
        });
        maybe_present_dc(dst_dc);
    }
    1
}

pub fn gdi_fill_rect_impl(hdc: u64, left: i32, top: i32, right: i32, bottom: i32, hbr: u64) -> i32 {
    let (color, is_null) = brush_info(hbr, hdc);
    if !is_null {
        let bgra = colorref_to_bgra(color, 255);
        let _ = with_dc_target(hdc, |target, _| {
            target.fill_rect(left, top, right - left, bottom - top, bgra);
        });
    }
    1
}

pub fn gdi_round_rect_impl(
    hdc: u64,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    _rw: i32,
    _rh: i32,
) -> i32 {
    let (dc, brush, pen, _) = dc_snapshot(hdc);
    let fill = match brush {
        Some(GdiObjectData::Brush { color, is_null: false }) => Some(colorref_to_bgra(color, 255)),
        Some(GdiObjectData::Brush { is_null: true, .. }) => None,
        _ => Some(colorref_to_bgra(dc.dc_brush_color, 255)),
    };
    let stroke = match pen {
        Some(GdiObjectData::Pen {
            color,
            width,
            is_null: false,
        }) => Some((colorref_to_bgra(color, 255), width)),
        _ => None,
    };
    let _ = with_dc_target(hdc, |target, _| {
        if let Some(bgra) = fill {
            target.fill_rect(left, top, right - left, bottom - top, bgra);
        }
        if let Some((bgra, w)) = stroke {
            target.stroke_rect(left, top, right - left, bottom - top, w, bgra);
        }
    });
    1
}

fn wrap_text_lines(text: &str, spec: &FontSpec, max_w: i32, word_break: bool) -> Vec<(String, i32)> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if !word_break || max_w <= 0 || line.is_empty() {
            let (w, _) = measure_text_px(line, spec);
            out.push((line.to_string(), w));
            continue;
        }
        let mut cur = String::new();
        let mut cur_w = 0i32;
        for word in line.split(' ') {
            let candidate = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            let (cw, _) = measure_text_px(&candidate, spec);
            if cw <= max_w || cur.is_empty() {
                cur = candidate;
                cur_w = cw;
            } else {
                out.push((cur, cur_w));
                cur = word.to_string();
                cur_w = measure_text_px(&cur, spec).0;
            }
        }
        out.push((cur, cur_w));
    }
    if out.is_empty() {
        out.push((String::new(), 0));
    }
    out
}

pub fn gdi_draw_text_w_impl(
    hdc: u64,
    text: &str,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    format: u32,
) -> (i32, i32, i32) {
    const DT_CENTER: u32 = 0x0001;
    const DT_RIGHT: u32 = 0x0002;
    const DT_VCENTER: u32 = 0x0004;
    const DT_WORDBREAK: u32 = 0x0010;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_CALCRECT: u32 = 0x0400;
    let (dc, _, _, font_spec) = dc_snapshot(hdc);
    let single = (format & DT_SINGLELINE) != 0;
    let word_break = !single && (format & DT_WORDBREAK) != 0;
    let box_w = (right - left).max(0);
    let box_h = (bottom - top).max(0);
    let (_, line_h) = measure_text_px("Ag", &font_spec);
    let line_step = (line_h + 2).max(12);
    let lines = if single {
        let (tw, _) = measure_text_px(text, &font_spec);
        vec![(text.to_string(), tw)]
    } else {
        wrap_text_lines(text, &font_spec, box_w, word_break)
    };
    let max_w = lines.iter().map(|(_, w)| *w).max().unwrap_or(0);
    let total_h = if lines.len() <= 1 {
        line_h
    } else {
        i32::try_from(lines.len()).unwrap_or(1) * line_step
    };
    if (format & DT_CALCRECT) != 0 {
        return (total_h, left + max_w, top + total_h);
    }
    let start_y = if single && (format & DT_VCENTER) != 0 {
        top + (box_h - line_h) / 2
    } else if !single && (format & DT_VCENTER) != 0 && box_h > total_h {
        top + (box_h - total_h) / 2
    } else {
        top
    };
    let text_color = dc.text_color;
    let bk_opaque = dc.bk_mode == 2;
    let bk_color = dc.bk_color;
    let _ = with_dc_target(hdc, |target, _| {
        for (idx, (line, tw)) in lines.iter().enumerate() {
            let draw_y = start_y + i32::try_from(idx).unwrap_or(0) * line_step;
            let draw_x = if (format & DT_CENTER) != 0 {
                left + (box_w - *tw) / 2
            } else if (format & DT_RIGHT) != 0 {
                right - *tw
            } else {
                left
            };
            if bk_opaque {
                target.fill_rect(draw_x, draw_y, *tw, line_h, colorref_to_bgra(bk_color, 255));
            }
            let _ = target.draw_text_line(draw_x, draw_y, line, &font_spec, text_color);
        }
    });
    (total_h, right, bottom)
}

pub fn gdi_ext_text_out_w_impl(
    hdc: u64,
    x: i32,
    y: i32,
    options: u32,
    rect_opt: Option<(i32, i32, i32, i32)>,
    text: &str,
) -> i32 {
    const ETO_OPAQUE: u32 = 0x0002;
    let (dc, _, _, font_spec) = dc_snapshot(hdc);
    let text_color = dc.text_color;
    let bk_color = dc.bk_color;
    let _ = with_dc_target(hdc, |target, _| {
        if (options & ETO_OPAQUE) != 0
            && let Some((l, t, r, b)) = rect_opt
        {
            target.fill_rect(l, t, r - l, b - t, colorref_to_bgra(bk_color, 255));
        }
        if !text.is_empty() {
            let _ = target.draw_text_line(x, y, text, &font_spec, text_color);
        }
    });
    1
}

pub fn gdi_get_text_extent_w_impl(hdc: u64, text: &str) -> (i32, i32) {
    let (_, _, _, font_spec) = dc_snapshot(hdc);
    measure_text_px(text, &font_spec)
}

pub fn maybe_present_dc(hdc: u64) {
    if let Some(hwnd) = crate::win32::user32::window_from_dc_internal(hdc) {
        crate::win32::user32::present_software_window(hwnd);
    }
}
