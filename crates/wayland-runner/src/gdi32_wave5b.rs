// Copyright (c) budicuy by dolphin developer 2026
//! 94 simbol tambahan `gdi32.dll` Wave 5B kelompok Chromium/CEF.

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use linux_host::define_traced_stub;
use linux_host::traced_stub::StubReturnKind;

const LOGFONTW_SIZE: usize = 92;
const TEXTMETRICW_SIZE: usize = 60;

#[repr(C)]
#[derive(Clone, Copy)]
struct LogFontWLayout {
    lf_height: i32,
    lf_width: i32,
    lf_escapement: i32,
    lf_orientation: i32,
    lf_weight: i32,
    lf_italic: u8,
    lf_underline: u8,
    lf_strike_out: u8,
    lf_char_set: u8,
    lf_out_precision: u8,
    lf_clip_precision: u8,
    lf_quality: u8,
    lf_pitch_and_family: u8,
    lf_face_name: [u16; 32],
}
const _: () = assert!(core::mem::size_of::<LogFontWLayout>() == LOGFONTW_SIZE);

#[repr(C)]
#[derive(Clone, Copy)]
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
    tm_char_set: u8,
    _pad: [u8; 3],
}
const _: () = assert!(core::mem::size_of::<TextMetricWLayout>() == TEXTMETRICW_SIZE);

fn default_logfont_w_bytes() -> [u8; LOGFONTW_SIZE] {
    let mut b = [0u8; LOGFONTW_SIZE];
    b[0..4].copy_from_slice(&(-12i32).to_le_bytes());
    b[16..20].copy_from_slice(&400i32.to_le_bytes());
    for (i, ch) in "Segoe UI\0".encode_utf16().enumerate() {
        let off = 28 + i * 2;
        b[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    b
}

fn font_table() -> &'static Mutex<HashMap<u64, [u8; LOGFONTW_SIZE]>> {
    static TABLE: OnceLock<Mutex<HashMap<u64, [u8; LOGFONTW_SIZE]>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_GDI_OBJ: AtomicU64 = AtomicU64::new(0x0003_0001);

fn alloc_gdi_handle() -> u64 {
    NEXT_GDI_OBJ.fetch_add(1, Ordering::Relaxed)
}

extern "win64" fn gdi_create_solid_brush(_color: u32) -> u64 {
    alloc_gdi_handle()
}

extern "win64" fn gdi_create_pen(_style: i32, _width: i32, _color: u32) -> u64 {
    alloc_gdi_handle()
}

extern "win64" fn gdi_create_rect_rgn(_l: i32, _t: i32, _r: i32, _b: i32) -> u64 {
    alloc_gdi_handle()
}

extern "win64" fn gdi_create_rect_rgn_indirect(_rect: *const u8) -> u64 {
    alloc_gdi_handle()
}

extern "win64" fn gdi_create_font_indirect_w(lf: *const u8) -> u64 {
    let handle = alloc_gdi_handle();
    let mut raw = default_logfont_w_bytes();
    if !lf.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `LOGFONTW` 92 byte terbaca bila `lf` non-null.
        let src = unsafe { core::slice::from_raw_parts(lf, LOGFONTW_SIZE) };
        raw.copy_from_slice(src);
    }
    let mut g = font_table().lock().unwrap_or_else(|e| e.into_inner());
    g.insert(handle, raw);
    handle
}

extern "win64" fn gdi_create_font_indirect_a(lf: *const u8) -> u64 {
    let handle = alloc_gdi_handle();
    let mut raw = default_logfont_w_bytes();
    if !lf.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `LOGFONTA` 60 byte terbaca bila `lf` non-null.
        let src = unsafe { core::slice::from_raw_parts(lf, 60) };
        raw[0..28].copy_from_slice(&src[0..28]);
        raw[28..92].fill(0);
        for (i, &ch) in src[28..60].iter().enumerate() {
            let off = 28 + i * 2;
            raw[off..off + 2].copy_from_slice(&u16::from(ch).to_le_bytes());
            if ch == 0 {
                break;
            }
        }
    }
    let mut g = font_table().lock().unwrap_or_else(|e| e.into_inner());
    g.insert(handle, raw);
    handle
}

extern "win64" fn gdi_get_object_w(hgdiobj: u64, cb_buffer: i32, lpv_object: *mut u8) -> i32 {
    if hgdiobj == 0 {
        return 0;
    }
    if let Some(written) = crate::gdi_bitmap::get_object_w(hgdiobj, cb_buffer, lpv_object) {
        return written;
    }
    let size = i32::try_from(LOGFONTW_SIZE).unwrap_or(92);
    if lpv_object.is_null() {
        return size;
    }
    if cb_buffer <= 0 {
        return 0;
    }
    let raw = {
        let g = font_table().lock().unwrap_or_else(|e| e.into_inner());
        g.get(&hgdiobj).copied().unwrap_or_else(default_logfont_w_bytes)
    };
    let copy_len = usize::try_from(cb_buffer).unwrap_or(0).min(LOGFONTW_SIZE);
    // SAFETY: `lpv_object` non-null dan pemanggil menjamin buffer writable sepanjang `cb_buffer`.
    unsafe { core::ptr::copy_nonoverlapping(raw.as_ptr(), lpv_object, copy_len) };
    i32::try_from(copy_len).unwrap_or(0)
}

extern "win64" fn gdi_get_text_metrics_w(hdc: u64, lptm: *mut u8) -> i32 {
    if hdc == 0 || lptm.is_null() {
        return 0;
    }
    let tm = TextMetricWLayout {
        tm_height: 16,
        tm_ascent: 13,
        tm_descent: 3,
        tm_internal_leading: 2,
        tm_external_leading: 0,
        tm_ave_char_width: 7,
        tm_max_char_width: 14,
        tm_weight: 400,
        tm_overhang: 0,
        tm_digitized_aspect_x: 96,
        tm_digitized_aspect_y: 96,
        tm_first_char: 32,
        tm_last_char: 255,
        tm_default_char: 63,
        tm_break_char: 32,
        tm_italic: 0,
        tm_underlined: 0,
        tm_struck_out: 0,
        tm_pitch_and_family: 0x26,
        tm_char_set: 0,
        _pad: [0; 3],
    };
    // SAFETY: `lptm` non-null dan pemanggil Win64 menjamin buffer `TEXTMETRICW` 60 byte writable.
    unsafe { core::ptr::write_unaligned(lptm.cast::<TextMetricWLayout>(), tm) };
    1
}

extern "win64" fn gdi_create_compatible_bitmap(hdc: u64, cx: i32, cy: i32) -> u64 {
    crate::gdi_bitmap::create_compatible_bitmap(hdc, cx, cy)
}

extern "win64" fn gdi_get_dibits(
    hdc: u64,
    hbm: u64,
    start: u32,
    lines: u32,
    lpv_bits: *mut u8,
    lpbmi: *mut u8,
    usage: u32,
) -> i32 {
    crate::gdi_bitmap::get_dibits(hdc, hbm, start, lines, lpv_bits, lpbmi, usage)
}

extern "win64" fn gdi_set_dibits(
    hdc: u64,
    hbm: u64,
    start: u32,
    lines: u32,
    lpv_bits: *const u8,
    lpbmi: *const u8,
    usage: u32,
) -> i32 {
    crate::gdi_bitmap::set_dibits(hdc, hbm, start, lines, lpv_bits, lpbmi, usage)
}

extern "win64" fn gdi_create_dc_w(_driver: *const u16, _dev: *const u16, _port: *const u16, _dm: *const u8) -> u64 {
    alloc_gdi_handle()
}

extern "win64" fn gdi_get_stock_object(_i: i32) -> u64 {
    alloc_gdi_handle()
}

define_traced_stub!(gdi_5b_stub_000, "gdi32.dll", "AddFontMemResourceEx", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_001, "gdi32.dll", "BeginPath", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_002, "gdi32.dll", "BitBlt", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_003, "gdi32.dll", "CancelDC", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_004, "gdi32.dll", "CloseEnhMetaFile", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_005, "gdi32.dll", "CloseFigure", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_006, "gdi32.dll", "CombineRgn", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_009, "gdi32.dll", "CreateEnhMetaFileW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_012, "gdi32.dll", "CreateFontW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_014, "gdi32.dll", "CreatePolygonRgn", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_018, "gdi32.dll", "DeleteEnhMetaFile", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_019, "gdi32.dll", "EndDoc", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_020, "gdi32.dll", "EndPage", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_021, "gdi32.dll", "EndPath", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_022, "gdi32.dll", "EnumEnhMetaFile", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_023, "gdi32.dll", "EnumFontFamiliesExA", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_024, "gdi32.dll", "EnumFontFamiliesExW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_025, "gdi32.dll", "EqualRgn", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_026, "gdi32.dll", "ExtCreatePen", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_027, "gdi32.dll", "ExtEscape", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_028, "gdi32.dll", "ExtTextOutW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_029, "gdi32.dll", "FillPath", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_030, "gdi32.dll", "GdiAlphaBlend", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_031, "gdi32.dll", "GdiComment", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_032, "gdi32.dll", "GdiFlush", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_033, "gdi32.dll", "GetBkColor", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_034, "gdi32.dll", "GetCharABCWidthsW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_035, "gdi32.dll", "GetCharWidthW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_036, "gdi32.dll", "GetClipBox", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_037, "gdi32.dll", "GetClipRgn", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_038, "gdi32.dll", "GetCurrentObject", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_040, "gdi32.dll", "GetEnhMetaFileBits", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_041, "gdi32.dll", "GetEnhMetaFileHeader", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_042, "gdi32.dll", "GetFontData", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_043, "gdi32.dll", "GetFontUnicodeRanges", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_044, "gdi32.dll", "GetGlyphIndicesW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_045, "gdi32.dll", "GetGlyphOutlineW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_046, "gdi32.dll", "GetICMProfileW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_047, "gdi32.dll", "GetObjectType", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_049, "gdi32.dll", "GetOutlineTextMetricsW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_050, "gdi32.dll", "GetRegionData", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_051, "gdi32.dll", "GetRgnBox", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_053, "gdi32.dll", "GetTextExtentPointI", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_054, "gdi32.dll", "GetTextFaceA", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_055, "gdi32.dll", "GetTextFaceW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_057, "gdi32.dll", "GetWorldTransform", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_058, "gdi32.dll", "IntersectClipRect", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_059, "gdi32.dll", "LineTo", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_060, "gdi32.dll", "ModifyWorldTransform", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_061, "gdi32.dll", "MoveToEx", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_062, "gdi32.dll", "PlayEnhMetaFile", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_063, "gdi32.dll", "PlayEnhMetaFileRecord", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_064, "gdi32.dll", "PolyBezierTo", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_065, "gdi32.dll", "PtInRegion", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_066, "gdi32.dll", "RemoveFontMemResourceEx", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_067, "gdi32.dll", "RestoreDC", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_068, "gdi32.dll", "SaveDC", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_069, "gdi32.dll", "SelectClipPath", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_070, "gdi32.dll", "SelectClipRgn", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_071, "gdi32.dll", "SetAbortProc", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_072, "gdi32.dll", "SetArcDirection", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_073, "gdi32.dll", "SetBkColor", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_074, "gdi32.dll", "SetBkMode", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_075, "gdi32.dll", "SetBrushOrgEx", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_076, "gdi32.dll", "SetDCBrushColor", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_077, "gdi32.dll", "SetDCPenColor", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_079, "gdi32.dll", "SetDIBitsToDevice", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_080, "gdi32.dll", "SetEnhMetaFileBits", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_081, "gdi32.dll", "SetGraphicsMode", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_082, "gdi32.dll", "SetMiterLimit", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_083, "gdi32.dll", "SetPolyFillMode", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_084, "gdi32.dll", "SetROP2", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_085, "gdi32.dll", "SetRectRgn", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_086, "gdi32.dll", "SetStretchBltMode", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_087, "gdi32.dll", "SetWorldTransform", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_088, "gdi32.dll", "StartDocW", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_089, "gdi32.dll", "StartPage", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_090, "gdi32.dll", "StretchBlt", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_091, "gdi32.dll", "StrokeAndFillPath", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_092, "gdi32.dll", "StrokePath", StubReturnKind::Zero);
define_traced_stub!(gdi_5b_stub_093, "gdi32.dll", "WidenPath", StubReturnKind::Zero);

/// resolve_gdi32_wave5b_symbol - Resolver 94 simbol tambahan `gdi32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor `gdi32.dll`.
///
/// # Returns
/// `Some(usize)` alamat handler bila simbol termasuk Wave 5B.
///
/// # Context
/// Dipanggil sebagai fallback dari `gdi32_api::resolve_gdi32_symbol`.
pub fn resolve_gdi32_wave5b_symbol(name: &str) -> Option<usize> {
    let raw = match name {
        "AddFontMemResourceEx" => (gdi_5b_stub_000 as *const ()).addr(),
        "BeginPath" => (gdi_5b_stub_001 as *const ()).addr(),
        "BitBlt" => (gdi_5b_stub_002 as *const ()).addr(),
        "CancelDC" => (gdi_5b_stub_003 as *const ()).addr(),
        "CloseEnhMetaFile" => (gdi_5b_stub_004 as *const ()).addr(),
        "CloseFigure" => (gdi_5b_stub_005 as *const ()).addr(),
        "CombineRgn" => (gdi_5b_stub_006 as *const ()).addr(),
        "CreateCompatibleBitmap" => (gdi_create_compatible_bitmap as *const ()).addr(),
        "CreateDCW" => (gdi_create_dc_w as *const ()).addr(),
        "CreateEnhMetaFileW" => (gdi_5b_stub_009 as *const ()).addr(),
        "CreateFontIndirectA" => (gdi_create_font_indirect_a as *const ()).addr(),
        "CreateFontIndirectW" => (gdi_create_font_indirect_w as *const ()).addr(),
        "CreateFontW" => (gdi_5b_stub_012 as *const ()).addr(),
        "CreatePen" => (gdi_create_pen as *const ()).addr(),
        "CreatePolygonRgn" => (gdi_5b_stub_014 as *const ()).addr(),
        "CreateRectRgn" => (gdi_create_rect_rgn as *const ()).addr(),
        "CreateRectRgnIndirect" => (gdi_create_rect_rgn_indirect as *const ()).addr(),
        "CreateSolidBrush" => (gdi_create_solid_brush as *const ()).addr(),
        "DeleteEnhMetaFile" => (gdi_5b_stub_018 as *const ()).addr(),
        "EndDoc" => (gdi_5b_stub_019 as *const ()).addr(),
        "EndPage" => (gdi_5b_stub_020 as *const ()).addr(),
        "EndPath" => (gdi_5b_stub_021 as *const ()).addr(),
        "EnumEnhMetaFile" => (gdi_5b_stub_022 as *const ()).addr(),
        "EnumFontFamiliesExA" => (gdi_5b_stub_023 as *const ()).addr(),
        "EnumFontFamiliesExW" => (gdi_5b_stub_024 as *const ()).addr(),
        "EqualRgn" => (gdi_5b_stub_025 as *const ()).addr(),
        "ExtCreatePen" => (gdi_5b_stub_026 as *const ()).addr(),
        "ExtEscape" => (gdi_5b_stub_027 as *const ()).addr(),
        "ExtTextOutW" => (gdi_5b_stub_028 as *const ()).addr(),
        "FillPath" => (gdi_5b_stub_029 as *const ()).addr(),
        "GdiAlphaBlend" => (gdi_5b_stub_030 as *const ()).addr(),
        "GdiComment" => (gdi_5b_stub_031 as *const ()).addr(),
        "GdiFlush" => (gdi_5b_stub_032 as *const ()).addr(),
        "GetBkColor" => (gdi_5b_stub_033 as *const ()).addr(),
        "GetCharABCWidthsW" => (gdi_5b_stub_034 as *const ()).addr(),
        "GetCharWidthW" => (gdi_5b_stub_035 as *const ()).addr(),
        "GetClipBox" => (gdi_5b_stub_036 as *const ()).addr(),
        "GetClipRgn" => (gdi_5b_stub_037 as *const ()).addr(),
        "GetCurrentObject" => (gdi_5b_stub_038 as *const ()).addr(),
        "GetDIBits" => (gdi_get_dibits as *const ()).addr(),
        "GetEnhMetaFileBits" => (gdi_5b_stub_040 as *const ()).addr(),
        "GetEnhMetaFileHeader" => (gdi_5b_stub_041 as *const ()).addr(),
        "GetFontData" => (gdi_5b_stub_042 as *const ()).addr(),
        "GetFontUnicodeRanges" => (gdi_5b_stub_043 as *const ()).addr(),
        "GetGlyphIndicesW" => (gdi_5b_stub_044 as *const ()).addr(),
        "GetGlyphOutlineW" => (gdi_5b_stub_045 as *const ()).addr(),
        "GetICMProfileW" => (gdi_5b_stub_046 as *const ()).addr(),
        "GetObjectType" => (gdi_5b_stub_047 as *const ()).addr(),
        "GetObjectW" => (gdi_get_object_w as *const ()).addr(),
        "GetOutlineTextMetricsW" => (gdi_5b_stub_049 as *const ()).addr(),
        "GetRegionData" => (gdi_5b_stub_050 as *const ()).addr(),
        "GetRgnBox" => (gdi_5b_stub_051 as *const ()).addr(),
        "GetStockObject" => (gdi_get_stock_object as *const ()).addr(),
        "GetTextExtentPointI" => (gdi_5b_stub_053 as *const ()).addr(),
        "GetTextFaceA" => (gdi_5b_stub_054 as *const ()).addr(),
        "GetTextFaceW" => (gdi_5b_stub_055 as *const ()).addr(),
        "GetTextMetricsW" => (gdi_get_text_metrics_w as *const ()).addr(),
        "GetWorldTransform" => (gdi_5b_stub_057 as *const ()).addr(),
        "IntersectClipRect" => (gdi_5b_stub_058 as *const ()).addr(),
        "LineTo" => (gdi_5b_stub_059 as *const ()).addr(),
        "ModifyWorldTransform" => (gdi_5b_stub_060 as *const ()).addr(),
        "MoveToEx" => (gdi_5b_stub_061 as *const ()).addr(),
        "PlayEnhMetaFile" => (gdi_5b_stub_062 as *const ()).addr(),
        "PlayEnhMetaFileRecord" => (gdi_5b_stub_063 as *const ()).addr(),
        "PolyBezierTo" => (gdi_5b_stub_064 as *const ()).addr(),
        "PtInRegion" => (gdi_5b_stub_065 as *const ()).addr(),
        "RemoveFontMemResourceEx" => (gdi_5b_stub_066 as *const ()).addr(),
        "RestoreDC" => (gdi_5b_stub_067 as *const ()).addr(),
        "SaveDC" => (gdi_5b_stub_068 as *const ()).addr(),
        "SelectClipPath" => (gdi_5b_stub_069 as *const ()).addr(),
        "SelectClipRgn" => (gdi_5b_stub_070 as *const ()).addr(),
        "SetAbortProc" => (gdi_5b_stub_071 as *const ()).addr(),
        "SetArcDirection" => (gdi_5b_stub_072 as *const ()).addr(),
        "SetBkColor" => (gdi_5b_stub_073 as *const ()).addr(),
        "SetBkMode" => (gdi_5b_stub_074 as *const ()).addr(),
        "SetBrushOrgEx" => (gdi_5b_stub_075 as *const ()).addr(),
        "SetDCBrushColor" => (gdi_5b_stub_076 as *const ()).addr(),
        "SetDCPenColor" => (gdi_5b_stub_077 as *const ()).addr(),
        "SetDIBits" => (gdi_set_dibits as *const ()).addr(),
        "SetDIBitsToDevice" => (gdi_5b_stub_079 as *const ()).addr(),
        "SetEnhMetaFileBits" => (gdi_5b_stub_080 as *const ()).addr(),
        "SetGraphicsMode" => (gdi_5b_stub_081 as *const ()).addr(),
        "SetMiterLimit" => (gdi_5b_stub_082 as *const ()).addr(),
        "SetPolyFillMode" => (gdi_5b_stub_083 as *const ()).addr(),
        "SetROP2" => (gdi_5b_stub_084 as *const ()).addr(),
        "SetRectRgn" => (gdi_5b_stub_085 as *const ()).addr(),
        "SetStretchBltMode" => (gdi_5b_stub_086 as *const ()).addr(),
        "SetWorldTransform" => (gdi_5b_stub_087 as *const ()).addr(),
        "StartDocW" => (gdi_5b_stub_088 as *const ()).addr(),
        "StartPage" => (gdi_5b_stub_089 as *const ()).addr(),
        "StretchBlt" => (gdi_5b_stub_090 as *const ()).addr(),
        "StrokeAndFillPath" => (gdi_5b_stub_091 as *const ()).addr(),
        "StrokePath" => (gdi_5b_stub_092 as *const ()).addr(),
        "WidenPath" => (gdi_5b_stub_093 as *const ()).addr(),
        _ => return None,
    };
    Some(raw)
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;

    use super::*;

    #[test]
    fn gdi32_wave5b_resolves_all_94_symbols_and_allocates_safe_object_handles() {
        assert_ne!(gdi_create_solid_brush(0x00FF_0000), 0);
        assert_ne!(gdi_create_pen(0, 1, 0), 0);
        assert_ne!(gdi_create_rect_rgn(0, 0, 10, 10), 0);
        assert_ne!(gdi_create_font_indirect_w(core::ptr::null()), 0);

        let reg = SymbolRegistry::wave_five_b();
        let mut resolved = 0usize;
        for entry in reg.entries() {
            if entry.library == "gdi32.dll" {
                let va = crate::gdi32_api::resolve_gdi32_symbol(SymbolLookup::Name(entry.name));
                assert!(va.is_some(), "missing gdi32.dll!{}", entry.name);
                if resolve_gdi32_wave5b_symbol(entry.name).is_some() {
                    resolved += 1;
                }
            }
        }
        assert_eq!(resolved, 94);
    }

    #[test]
    fn gdi32_get_object_w_and_get_text_metrics_w_populate_valid_win64_structs() {
        let Some(get_obj_raw) = resolve_gdi32_wave5b_symbol("GetObjectW") else {
            panic!("missing gdi32.dll!GetObjectW");
        };
        let Some(get_tm_raw) = resolve_gdi32_wave5b_symbol("GetTextMetricsW") else {
            panic!("missing gdi32.dll!GetTextMetricsW");
        };
        // SAFETY: Alamat berasal dari `resolve_gdi32_wave5b_symbol`.
        let get_obj: extern "win64" fn(u64, i32, *mut u8) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(get_obj_raw))
        };
        // SAFETY: Alamat berasal dari `resolve_gdi32_wave5b_symbol`.
        let get_tm: extern "win64" fn(u64, *mut u8) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(get_tm_raw))
        };

        let mut lf_in = [0u8; 92];
        lf_in[0..4].copy_from_slice(&(-16i32).to_le_bytes());
        lf_in[16..20].copy_from_slice(&400i32.to_le_bytes());
        for (i, ch) in "Arial\0".encode_utf16().enumerate() {
            let off = 28 + i * 2;
            lf_in[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let hfont = gdi_create_font_indirect_w(lf_in.as_ptr());
        assert_ne!(hfont, 0);
        assert_eq!(get_obj(hfont, 92, core::ptr::null_mut()), 92);

        let mut lf_out = [0xFFu8; 92];
        assert_eq!(get_obj(hfont, 92, lf_out.as_mut_ptr()), 92);
        assert_eq!(lf_out, lf_in);

        let mut tm = [0xFFu8; 60];
        assert_eq!(get_tm(0, tm.as_mut_ptr()), 0);
        assert_eq!(get_tm(1, core::ptr::null_mut()), 0);
        assert_eq!(get_tm(1, tm.as_mut_ptr()), 1);
        let height = i32::from_le_bytes([tm[0], tm[1], tm[2], tm[3]]);
        let ascent = i32::from_le_bytes([tm[4], tm[5], tm[6], tm[7]]);
        let descent = i32::from_le_bytes([tm[8], tm[9], tm[10], tm[11]]);
        assert!(height > 0 && ascent > 0 && descent > 0);
        assert_eq!(height, ascent + descent);
    }
}
