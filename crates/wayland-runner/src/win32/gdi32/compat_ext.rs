// Copyright (c) budicuy by dolphin developer 2026
//! Grup simbol tambahan `gdi32.dll` (`ScriptString*`, DC layout/org, metrik teks, region/pixel)
//! untuk `comctl32.dll` dan `riched20.dll` selaras Wine `dlls/gdi32/` & `dlls/usp10/`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use portable_executable::VirtualAddress;

use super::gdi32_get_text_extent_point32_w;
use super::stubs::{gdi_ext_text_out_w, gdi_get_object_w};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SizeLayout {
    pub cx: i32,
    pub cy: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TextMetricWLayout {
    tm_height: i32,
    tm_ascent: i32,
    tm_descent: i32,
    tm_internal_leading: i32,
    tm_external_leading: i32,
    tm_ave_char_width: i32,
    tm_max_char_width: i32,
    tm_weight: i32,
    tm_overhang: i32,
    tm_digitized_aspect_x: i32,
    tm_digitized_aspect_y: i32,
    tm_first_char: u16,
    tm_last_char: u16,
    tm_default_char: u16,
    tm_break_char: u16,
    tm_italic: u8,
    tm_underlined: u8,
    tm_struck_out: u8,
    tm_pitch_and_family: u8,
    tm_charset: u8,
    _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PointLayout {
    x: i32,
    y: i32,
}

struct ScriptStringAnalysis {
    hdc: u64,
    chars: Vec<u16>,
    size: SizeLayout,
    out_chars: i32,
}

fn ssa_table() -> &'static Mutex<HashMap<usize, Box<ScriptStringAnalysis>>> {
    static TABLE: OnceLock<Mutex<HashMap<usize, Box<ScriptStringAnalysis>>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

extern "win64" fn gdi_script_string_analyse(
    hdc: u64,
    p_string: *const u16,
    c_string: i32,
    _c_glyphs: i32,
    _i_charset: i32,
    _dw_flags: u32,
    _i_req_width: i32,
    _ps_control: *const u8,
    _ps_state: *const u8,
    _pi_dx: *const i32,
    _p_tabdef: *const u8,
    _pb_in_class: *const u8,
    pssa: *mut usize,
) -> u32 {
    if pssa.is_null() {
        return 0x8007_0057;
    }
    let len = usize::try_from(c_string.max(0)).unwrap_or(0).min(4096);
    let chars = if p_string.is_null() || len == 0 {
        Vec::new()
    } else {
        let mut out = Vec::with_capacity(len);
        for idx in 0..len {
            // SAFETY: `p_string` readable sepanjang `len` unit UTF-16LE (bisa unaligned).
            out.push(unsafe { p_string.add(idx).read_unaligned() });
        }
        out
    };
    let mut sz = SizeLayout {
        cx: i32::try_from(len.saturating_mul(8)).unwrap_or(0),
        cy: 16,
    };
    if !chars.is_empty() {
        let mut raw_sz = [0i32; 2];
        let _ = gdi32_get_text_extent_point32_w(
            hdc,
            chars.as_ptr(),
            i32::try_from(chars.len()).unwrap_or(0),
            raw_sz.as_mut_ptr(),
        );
        sz.cx = raw_sz[0].max(1);
        sz.cy = raw_sz[1].max(12);
    }
    let analysis = Box::new(ScriptStringAnalysis {
        hdc,
        out_chars: i32::try_from(chars.len()).unwrap_or(0),
        chars,
        size: sz,
    });
    let key = core::ptr::from_ref(analysis.as_ref()).addr();
    ssa_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, analysis);
    // SAFETY: `pssa` non-null.
    unsafe { pssa.write_unaligned(key) };
    0 // S_OK
}

extern "win64" fn gdi_script_string_free(pssa: *mut usize) -> u32 {
    if pssa.is_null() {
        return 0x8007_0057;
    }
    // SAFETY: `pssa` non-null.
    let key = unsafe { pssa.read_unaligned() };
    if key != 0 {
        ssa_table()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        // SAFETY: `pssa` non-null.
        unsafe { pssa.write_unaligned(0) };
    }
    0
}

extern "win64" fn gdi_script_string_p_size(ssa: usize) -> *const SizeLayout {
    static FALLBACK: SizeLayout = SizeLayout { cx: 0, cy: 16 };
    let guard = ssa_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(item) = guard.get(&ssa) {
        core::ptr::from_ref(&item.size)
    } else {
        core::ptr::from_ref(&FALLBACK)
    }
}

extern "win64" fn gdi_script_string_pc_out_chars(ssa: usize) -> *const i32 {
    static FALLBACK: i32 = 0;
    let guard = ssa_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(item) = guard.get(&ssa) {
        core::ptr::from_ref(&item.out_chars)
    } else {
        core::ptr::from_ref(&FALLBACK)
    }
}

extern "win64" fn gdi_script_string_cpto_x(
    ssa: usize,
    icp: i32,
    f_trailing: i32,
    px: *mut i32,
) -> u32 {
    if px.is_null() {
        return 0x8007_0057;
    }
    let guard = ssa_table().lock().unwrap_or_else(|e| e.into_inner());
    let char_w = guard.get(&ssa).map_or(8, |a| {
        if a.out_chars > 0 {
            (a.size.cx / a.out_chars).max(1)
        } else {
            8
        }
    });
    let idx = icp.max(0) + i32::from(f_trailing != 0);
    // SAFETY: `px` non-null.
    unsafe { px.write_unaligned(idx.saturating_mul(char_w)) };
    0
}

extern "win64" fn gdi_script_string_xto_cp(
    ssa: usize,
    ix: i32,
    pi_ch: *mut i32,
    pi_trailing: *mut i32,
) -> u32 {
    let guard = ssa_table().lock().unwrap_or_else(|e| e.into_inner());
    let (char_w, max_c) = guard.get(&ssa).map_or((8, 0), |a| {
        let w = if a.out_chars > 0 {
            (a.size.cx / a.out_chars).max(1)
        } else {
            8
        };
        (w, a.out_chars)
    });
    let ch = (ix.max(0) / char_w).min(max_c);
    if !pi_ch.is_null() {
        // SAFETY: `pi_ch` non-null.
        unsafe { pi_ch.write_unaligned(ch) };
    }
    if !pi_trailing.is_null() {
        // SAFETY: `pi_trailing` non-null.
        unsafe { pi_trailing.write_unaligned(0) };
    }
    0
}

extern "win64" fn gdi_script_string_get_logical_widths(ssa: usize, pi_dx: *mut i32) -> u32 {
    if pi_dx.is_null() {
        return 0x8007_0057;
    }
    let guard = ssa_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(a) = guard.get(&ssa) {
        let n = usize::try_from(a.out_chars.max(0)).unwrap_or(0);
        let w = if a.out_chars > 0 {
            (a.size.cx / a.out_chars).max(1)
        } else {
            8
        };
        for i in 0..n {
            // SAFETY: Pemanggil menyediakan array `pi_dx` berkapasitas `out_chars`.
            unsafe { pi_dx.add(i).write_unaligned(w) };
        }
    }
    0
}

extern "win64" fn gdi_script_string_out(
    ssa: usize,
    ix: i32,
    iy: i32,
    u_options: u32,
    prc: *const u8,
    _i_min_sel: i32,
    _i_max_sel: i32,
    _f_disabled: i32,
) -> u32 {
    let (hdc, chars) = {
        let guard = ssa_table().lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&ssa)
            .map(|a| (a.hdc, a.chars.clone()))
            .unwrap_or((0, Vec::new()))
    };
    if hdc != 0 && !chars.is_empty() {
        let _ = gdi_ext_text_out_w(
            hdc,
            ix,
            iy,
            u_options,
            prc.cast::<i32>(),
            chars.as_ptr(),
            u32::try_from(chars.len()).unwrap_or(0),
            core::ptr::null(),
        );
    }
    0
}

extern "win64" fn gdi_dp_to_lp(_hdc: u64, _pts: *mut PointLayout, _count: i32) -> i32 {
    1 // MM_TEXT: device == logical 1:1
}

extern "win64" fn gdi_get_layout(_hdc: u64) -> u32 {
    0 // LAYOUT_LTR
}

extern "win64" fn gdi_offset_window_org_ex(
    _hdc: u64,
    _x: i32,
    _y: i32,
    pt: *mut PointLayout,
) -> i32 {
    if !pt.is_null() {
        // SAFETY: `pt` non-null.
        unsafe { pt.write_unaligned(PointLayout { x: 0, y: 0 }) };
    }
    1
}

extern "win64" fn gdi_get_char_dimensions(
    _hdc: u64,
    lptm: *mut TextMetricWLayout,
    height: *mut i32,
) -> i32 {
    if !lptm.is_null() {
        // SAFETY: `lptm` non-null.
        unsafe {
            lptm.write_unaligned(TextMetricWLayout {
                tm_height: 16,
                tm_ascent: 13,
                tm_descent: 3,
                tm_ave_char_width: 7,
                tm_max_char_width: 14,
                tm_weight: 400,
                tm_first_char: 32,
                tm_last_char: 255,
                tm_default_char: 63,
                tm_break_char: 32,
                ..Default::default()
            });
        }
    }
    if !height.is_null() {
        // SAFETY: `height` non-null.
        unsafe { height.write_unaligned(16) };
    }
    7
}

extern "win64" fn gdi_get_code_page(_hdc: u64) -> u32 {
    1252
}

extern "win64" fn gdi_get_char_width_info(_hdc: u64, info: *mut [i32; 3]) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: `CHWIDTHINFO` = 3 x i32 (`lMaxNegA`, `lMaxNegC`, `lMinWidthD`).
    unsafe { info.write_unaligned([0, 0, 7]) };
    1
}

extern "win64" fn gdi_get_text_charset_info(
    _hdc: u64,
    sig: *mut u8,
    _flags: u32,
) -> i32 {
    if !sig.is_null() {
        // SAFETY: `FONTSIGNATURE` berukuran 24 byte.
        unsafe { core::ptr::write_bytes(sig, 0, 24) };
    }
    0 // ANSI_CHARSET
}

extern "win64" fn gdi_get_text_extent_ex_point_w(
    hdc: u64,
    text: *const u16,
    cch: i32,
    max_extent: i32,
    fit_out: *mut i32,
    alp_dx: *mut i32,
    size_out: *mut SizeLayout,
) -> i32 {
    let n = usize::try_from(cch.max(0)).unwrap_or(0);
    let mut raw_sz = [0i32; 2];
    let _ = gdi32_get_text_extent_point32_w(hdc, text, cch, raw_sz.as_mut_ptr());
    let total_w = raw_sz[0].max(i32::try_from(n.saturating_mul(7)).unwrap_or(0));
    let total_h = raw_sz[1].max(16);
    let step = if n > 0 {
        (total_w / i32::try_from(n).unwrap_or(1)).max(1)
    } else {
        7
    };
    let mut fit = 0i32;
    for i in 0..n {
        let cum = i32::try_from(i + 1).unwrap_or(1).saturating_mul(step);
        if !alp_dx.is_null() {
            // SAFETY: `alp_dx` berkapasitas `n` elemen `i32`.
            unsafe { alp_dx.add(i).write_unaligned(cum) };
        }
        if max_extent <= 0 || cum <= max_extent {
            fit = i32::try_from(i + 1).unwrap_or(fit);
        }
    }
    if !fit_out.is_null() {
        // SAFETY: `fit_out` non-null.
        unsafe { fit_out.write_unaligned(fit) };
    }
    if !size_out.is_null() {
        // SAFETY: `size_out` non-null.
        unsafe {
            size_out.write_unaligned(SizeLayout {
                cx: total_w,
                cy: total_h,
            });
        }
    }
    1
}

extern "win64" fn gdi_translate_charset_info(
    src: usize,
    ci: *mut u32,
    flags: u32,
) -> i32 {
    if ci.is_null() {
        return 0;
    }
    // `CHARSETINFO`: `ciCharset: u32, ciACP: u32, fs: [u32; 6]` (32 byte).
    let (charset, acp) = match flags {
        1 => (u32::try_from(src & 0xFF).unwrap_or(0), 1252u32), // TCI_SRCCHARSET
        2 => (0u32, u32::try_from(src & 0xFFFF).unwrap_or(1252)), // TCI_SRCCODEPAGE
        _ => (0u32, 1252u32),
    };
    // SAFETY: `ci` writable 32 byte (`CHARSETINFO`).
    unsafe {
        core::ptr::write_bytes(ci.cast::<u8>(), 0, 32);
        ci.write_unaligned(charset);
        ci.add(1).write_unaligned(acp);
    }
    1
}

extern "win64" fn gdi_get_object_a(obj: u64, c_bytes: i32, out: *mut u8) -> i32 {
    gdi_get_object_w(obj, c_bytes, out)
}

extern "win64" fn gdi_get_nearest_color(_hdc: u64, color: u32) -> u32 {
    color & 0x00FF_FFFF
}

extern "win64" fn gdi_ret_zero() -> u64 {
    0
}

extern "win64" fn gdi_ret_one() -> i32 {
    1
}

pub(super) fn resolve_gdi32_compat_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ScriptStringAnalyse" => (gdi_script_string_analyse as *const ()).addr(),
        "ScriptStringFree" => (gdi_script_string_free as *const ()).addr(),
        "ScriptString_pSize" => (gdi_script_string_p_size as *const ()).addr(),
        "ScriptString_pcOutChars" => (gdi_script_string_pc_out_chars as *const ()).addr(),
        "ScriptStringCPtoX" => (gdi_script_string_cpto_x as *const ()).addr(),
        "ScriptStringXtoCP" => (gdi_script_string_xto_cp as *const ()).addr(),
        "ScriptStringGetLogicalWidths" => {
            (gdi_script_string_get_logical_widths as *const ()).addr()
        }
        "ScriptStringOut" => (gdi_script_string_out as *const ()).addr(),
        "DPtoLP" => (gdi_dp_to_lp as *const ()).addr(),
        "GetLayout" => (gdi_get_layout as *const ()).addr(),
        "OffsetWindowOrgEx" => (gdi_offset_window_org_ex as *const ()).addr(),
        "GdiGetCharDimensions" => (gdi_get_char_dimensions as *const ()).addr(),
        "GdiGetCodePage" => (gdi_get_code_page as *const ()).addr(),
        "GetCharWidthInfo" => (gdi_get_char_width_info as *const ()).addr(),
        "GetTextCharsetInfo" => (gdi_get_text_charset_info as *const ()).addr(),
        "GetTextExtentExPointW" => (gdi_get_text_extent_ex_point_w as *const ()).addr(),
        "TranslateCharsetInfo" => (gdi_translate_charset_info as *const ()).addr(),
        "GetObjectA" => (gdi_get_object_a as *const ()).addr(),
        "GetNearestColor" => (gdi_get_nearest_color as *const ()).addr(),
        "FillRgn" | "FrameRgn" | "Polygon" | "PolyPolyline" | "SetPixel" | "SetDIBColorTable"
        | "SetDeviceGammaRamp" | "GetDeviceGammaRamp" => (gdi_ret_one as *const ()).addr(),
        "CreateDIBitmap"
        | "D3DKMTQueryAdapterInfo"
        | "Escape"
        | "ExtCreateRegion"
        | "GetDIBColorTable"
        | "GetPixel"
        | "SelectPalette"
        | "SetWinMetaFileBits" => (gdi_ret_zero as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
