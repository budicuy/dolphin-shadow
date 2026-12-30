// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `IDWriteRenderingParams`, `IDWriteGlyphRunAnalysis`, dan `IDWriteLocalizedStrings`.

use super::*;

fn rendering_params_data(this: u64) -> RenderingParamsData {
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::RenderingParams(d) = obj.payload
    {
        return d;
    }
    RenderingParamsData {
        gamma: 1.8,
        enhanced_contrast: 0.5,
        cleartype_level: 0.0,
        pixel_geometry: DWRITE_PIXEL_GEOMETRY_FLAT,
        rendering_mode: DWRITE_RENDERING_MODE_NATURAL,
    }
}

pub(super) extern "win64" fn dw_rp_get_gamma(this: u64) -> f32 {
    rendering_params_data(this).gamma
}

pub(super) extern "win64" fn dw_rp_get_enhanced_contrast(this: u64) -> f32 {
    rendering_params_data(this).enhanced_contrast
}

pub(super) extern "win64" fn dw_rp_get_cleartype_level(this: u64) -> f32 {
    rendering_params_data(this).cleartype_level
}

pub(super) extern "win64" fn dw_rp_get_pixel_geometry(this: u64) -> u32 {
    rendering_params_data(this).pixel_geometry
}

pub(super) extern "win64" fn dw_rp_get_rendering_mode(this: u64) -> u32 {
    rendering_params_data(this).rendering_mode
}

// --- IDWriteGlyphRunAnalysis ---

pub(super) extern "win64" fn dw_gra_get_alpha_texture_bounds(
    this: u64,
    texture_type: u32,
    bounds_out: *mut DWriteRect,
) -> u32 {
    if bounds_out.is_null() {
        return E_POINTER;
    }
    if texture_type != DWRITE_TEXTURE_ALIASED_1X1 && texture_type != DWRITE_TEXTURE_CLEARTYPE_3X1 {
        return E_INVALIDARG;
    }
    let rect = if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::GlyphRunAnalysis(run) = &obj.payload
    {
        DWriteRect { left: run.left, top: run.top, right: run.right, bottom: run.bottom }
    } else {
        DWriteRect { left: 0, top: 0, right: 0, bottom: 0 }
    };
    // SAFETY: `bounds_out` non-null writable 16 byte.
    unsafe { core::ptr::write_unaligned(bounds_out, rect) };
    S_OK
}

pub(super) extern "win64" fn dw_gra_create_alpha_texture(
    this: u64,
    texture_type: u32,
    bounds_ptr: *const DWriteRect,
    alpha_values: *mut u8,
    buffer_size: u32,
) -> u32 {
    if bounds_ptr.is_null() || alpha_values.is_null() {
        return E_POINTER;
    }
    let bpp: usize = match texture_type {
        DWRITE_TEXTURE_ALIASED_1X1 => 1,
        DWRITE_TEXTURE_CLEARTYPE_3X1 => 3,
        _ => return E_INVALIDARG,
    };
    // SAFETY: `bounds_ptr` non-null readable 16 byte.
    let rect = unsafe { core::ptr::read_unaligned(bounds_ptr) };
    if rect.right <= rect.left || rect.bottom <= rect.top {
        return S_OK;
    }
    let Ok(w) = usize::try_from(rect.right.saturating_sub(rect.left)) else {
        return E_INVALIDARG;
    };
    let Ok(h) = usize::try_from(rect.bottom.saturating_sub(rect.top)) else {
        return E_INVALIDARG;
    };
    let Some(required) = w.checked_mul(h).and_then(|px| px.checked_mul(bpp)) else {
        return E_INVALIDARG;
    };
    if usize::try_from(buffer_size).unwrap_or(0) < required {
        return E_INVALIDARG;
    }
    // SAFETY: Caller menjamin `alpha_values` writable sebesar `buffer_size >= required` byte.
    let dst = unsafe { core::slice::from_raw_parts_mut(alpha_values, required) };
    dst.fill(0);

    let Some(obj) = com_obj_from_addr(this) else {
        return S_OK;
    };
    let ComPayload::GlyphRunAnalysis(run) = &obj.payload else {
        return S_OK;
    };
    let src_w = run.width();
    let src_h = run.height();
    if src_w == 0 || src_h == 0 {
        return S_OK;
    }

    for dy in 0..h {
        let py = rect.top.saturating_add(i32::try_from(dy).unwrap_or(0));
        let sy_i = py.saturating_sub(run.top);
        if sy_i < 0 {
            continue;
        }
        let Ok(sy) = usize::try_from(sy_i) else {
            continue;
        };
        if sy >= src_h {
            continue;
        }
        let src_row = sy.saturating_mul(src_w);
        let dst_row = dy.saturating_mul(w).saturating_mul(bpp);
        for dx in 0..w {
            let px = rect.left.saturating_add(i32::try_from(dx).unwrap_or(0));
            let sx_i = px.saturating_sub(run.left);
            if sx_i < 0 {
                continue;
            }
            let Ok(sx) = usize::try_from(sx_i) else {
                continue;
            };
            if sx >= src_w {
                continue;
            }
            let cov = run.alpha[src_row.saturating_add(sx)];
            let di = dst_row.saturating_add(dx.saturating_mul(bpp));
            if bpp == 1 {
                dst[di] = cov;
            } else {
                dst[di] = cov;
                dst[di + 1] = cov;
                dst[di + 2] = cov;
            }
        }
    }
    S_OK
}

pub(super) extern "win64" fn dw_gra_get_alpha_blend_params(
    _this: u64,
    _params: u64,
    gamma: *mut f32,
    enhanced_contrast: *mut f32,
    cleartype_level: *mut f32,
) -> u32 {
    if !gamma.is_null() {
        // SAFETY: `gamma` non-null writable 4 byte.
        unsafe { gamma.write(1.8) };
    }
    if !enhanced_contrast.is_null() {
        // SAFETY: `enhanced_contrast` non-null writable 4 byte.
        unsafe { enhanced_contrast.write(0.5) };
    }
    if !cleartype_level.is_null() {
        // SAFETY: `cleartype_level` non-null writable 4 byte.
        unsafe { cleartype_level.write(0.0) };
    }
    S_OK
}

// --- IDWriteLocalizedStrings ---

fn strings_slice_for(this: u64) -> &'static [u16] {
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::Strings(tag) = obj.payload
        && tag == 1
    {
        return FACE_NAME_UTF16;
    }
    FAMILY_NAME_UTF16
}

pub(super) fn copy_utf16_out(src: &[u16], dst: *mut u16, cap: u32) -> u32 {
    let need = src.len().saturating_add(1);
    if dst.is_null() || usize::try_from(cap).unwrap_or(0) < need {
        return E_INSUFFICIENT_BUFFER;
    }
    // SAFETY: `dst` non-null dan `cap >= src.len() + 1` elemen `u16`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        dst.add(src.len()).write(0);
    }
    S_OK
}

pub(super) extern "win64" fn dw_strings_get_count(_this: u64) -> u32 {
    1
}

pub(super) extern "win64" fn dw_strings_find_locale(
    _this: u64,
    _locale: *const u16,
    index_out: *mut u32,
    exists_out: *mut i32,
) -> u32 {
    if !index_out.is_null() {
        // SAFETY: `index_out` non-null writable 4 byte.
        unsafe { index_out.write(0) };
    }
    if !exists_out.is_null() {
        // SAFETY: `exists_out` non-null writable 4 byte.
        unsafe { exists_out.write(1) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_strings_get_locale_len(_this: u64, index: u32, len_out: *mut u32) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    if !len_out.is_null() {
        // SAFETY: `len_out` non-null writable 4 byte.
        unsafe { len_out.write(u32::try_from(LOCALE_UTF16.len()).unwrap_or(0)) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_strings_get_locale(
    _this: u64,
    index: u32,
    buf: *mut u16,
    size: u32,
) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    copy_utf16_out(LOCALE_UTF16, buf, size)
}

pub(super) extern "win64" fn dw_strings_get_string_len(this: u64, index: u32, len_out: *mut u32) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    let s = strings_slice_for(this);
    if !len_out.is_null() {
        // SAFETY: `len_out` non-null writable 4 byte.
        unsafe { len_out.write(u32::try_from(s.len()).unwrap_or(0)) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_strings_get_string(
    this: u64,
    index: u32,
    buf: *mut u16,
    size: u32,
) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    copy_utf16_out(strings_slice_for(this), buf, size)
}

