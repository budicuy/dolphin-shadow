// Copyright (c) budicuy by dolphin developer 2026
//! 94 simbol tambahan `gdi32.dll` tambahan kelompok Chromium/CEF.

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use linux_host::define_stub_resolver;
use linux_host::debug::stub_log::StubReturnKind;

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

pub(super) fn delete_font_handle(obj: u64) -> bool {
    font_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&obj)
        .is_some()
}

#[cfg(test)]
pub(super) fn font_table_contains_for_test(obj: u64) -> bool {
    font_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&obj)
}

static NEXT_GDI_OBJ: AtomicU64 = AtomicU64::new(0x0003_0001);

pub(super) fn alloc_gdi_handle() -> u64 {
    NEXT_GDI_OBJ.fetch_add(1, Ordering::Relaxed)
}

extern "win64" fn gdi_create_font_w(
    h: i32, _w: i32, _esc: i32, _ori: i32, wt: i32, _it: u32, _ul: u32, _so: u32,
    _cs: u32, _op: u32, _cp: u32, _q: u32, _pf: u32, face: *const u16,
) -> u64 {
    let handle = alloc_gdi_handle();
    let mut name_u16 = Vec::new();
    if !face.is_null() {
        for i in 0..32 {
            // SAFETY: `face` UTF-16LE null-terminated hingga 32 unit.
            let c = unsafe { face.add(i).read_unaligned() };
            if c == 0 {
                break;
            }
            name_u16.push(c);
        }
    }
    super::canvas::register_font_full(handle, h, wt, String::from_utf16_lossy(&name_u16));
    handle
}

extern "win64" fn gdi_create_obj_handle(_arg: u64) -> u64 {
    alloc_gdi_handle()
}

pub(super) extern "win64" fn gdi_create_solid_brush(color: u32) -> u64 {
    let handle = alloc_gdi_handle();
    super::canvas::register_brush(handle, color, false);
    handle
}

pub(super) extern "win64" fn gdi_create_pen(style: i32, width: i32, color: u32) -> u64 {
    let handle = alloc_gdi_handle();
    super::canvas::register_pen(handle, color, width, style == 5 /* PS_NULL */);
    handle
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RegionRecord {
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
}

impl RegionRecord {
    fn normalized(l: i32, t: i32, r: i32, b: i32) -> Self {
        Self {
            left: l.min(r),
            top: t.min(b),
            right: l.max(r),
            bottom: t.max(b),
        }
    }

    fn is_empty(self) -> bool {
        self.left >= self.right || self.top >= self.bottom
    }

    fn complexity(self) -> i32 {
        if self.is_empty() { 1 /* NULLREGION */ } else { 2 /* SIMPLEREGION */ }
    }
}

fn region_table() -> &'static Mutex<HashMap<u64, RegionRecord>> {
    static TABLE: OnceLock<Mutex<HashMap<u64, RegionRecord>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dc_clip_table() -> &'static Mutex<HashMap<u64, RegionRecord>> {
    static TABLE: OnceLock<Mutex<HashMap<u64, RegionRecord>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn delete_dc_clip(hdc: u64) {
    dc_clip_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&hdc);
}

#[cfg(test)]
pub(super) fn insert_dc_clip_for_test(hdc: u64) {
    dc_clip_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(hdc, RegionRecord::normalized(0, 0, 10, 10));
}

#[cfg(test)]
pub(super) fn dc_clip_contains_for_test(hdc: u64) -> bool {
    dc_clip_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&hdc)
}

extern "win64" fn gdi_select_clip_rgn(hdc: u64, hrgn: u64) -> i32 {
    if hdc == 0 {
        return 0; // ERROR
    }
    if hrgn == 0 {
        delete_dc_clip(hdc);
        return 2; // SIMPLEREGION
    }
    let reg = {
        let g = region_table().lock().unwrap_or_else(|e| e.into_inner());
        g.get(&hrgn).copied()
    };
    let Some(r) = reg else {
        return 0; // ERROR
    };
    dc_clip_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(hdc, r);
    r.complexity()
}

extern "win64" fn gdi_ext_select_clip_rgn(hdc: u64, hrgn: u64, mode: i32) -> i32 {
    const RGN_AND: i32 = 1;
    const RGN_OR: i32 = 2;
    const RGN_COPY: i32 = 5;
    if hdc == 0 {
        return 0;
    }
    if mode == RGN_COPY {
        return gdi_select_clip_rgn(hdc, hrgn);
    }
    let reg = {
        let g = region_table().lock().unwrap_or_else(|e| e.into_inner());
        g.get(&hrgn).copied()
    };
    let Some(r2) = reg else {
        return 0;
    };
    let mut clips = dc_clip_table().lock().unwrap_or_else(|e| e.into_inner());
    let cur = clips
        .get(&hdc)
        .copied()
        .unwrap_or(RegionRecord { left: 0, top: 0, right: 4096, bottom: 4096 });
    let out = match mode {
        RGN_AND => RegionRecord {
            left: cur.left.max(r2.left),
            top: cur.top.max(r2.top),
            right: cur.right.min(r2.right),
            bottom: cur.bottom.min(r2.bottom),
        },
        RGN_OR => RegionRecord {
            left: cur.left.min(r2.left),
            top: cur.top.min(r2.top),
            right: cur.right.max(r2.right),
            bottom: cur.bottom.max(r2.bottom),
        },
        _ => cur,
    };
    clips.insert(hdc, out);
    out.complexity()
}

extern "win64" fn gdi_get_clip_rgn(hdc: u64, hrgn: u64) -> i32 {
    if hdc == 0 || hrgn == 0 {
        return -1;
    }
    let cur = {
        let clips = dc_clip_table().lock().unwrap_or_else(|e| e.into_inner());
        clips.get(&hdc).copied()
    };
    let Some(r) = cur else {
        return 0; // no clip region selected
    };
    let mut rgns = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(dst) = rgns.get_mut(&hrgn) else {
        return -1;
    };
    *dst = r;
    1
}

extern "win64" fn gdi_intersect_clip_rect(hdc: u64, l: i32, t: i32, r: i32, b: i32) -> i32 {
    if hdc == 0 {
        return 0;
    }
    let q = RegionRecord::normalized(l, t, r, b);
    let mut clips = dc_clip_table().lock().unwrap_or_else(|e| e.into_inner());
    let cur = clips
        .get(&hdc)
        .copied()
        .unwrap_or(RegionRecord { left: 0, top: 0, right: 4096, bottom: 4096 });
    let out = RegionRecord {
        left: cur.left.max(q.left),
        top: cur.top.max(q.top),
        right: cur.right.min(q.right),
        bottom: cur.bottom.min(q.bottom),
    };
    clips.insert(hdc, out);
    out.complexity()
}

extern "win64" fn gdi_exclude_clip_rect(hdc: u64, _l: i32, _t: i32, _r: i32, _b: i32) -> i32 {
    if hdc == 0 {
        return 0;
    }
    let clips = dc_clip_table().lock().unwrap_or_else(|e| e.into_inner());
    clips.get(&hdc).map_or(2, |r| r.complexity())
}

pub(super) fn delete_region_handle(obj: u64) -> bool {
    region_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&obj)
        .is_some()
}

pub(super) fn insert_rect_region(l: i32, t: i32, r: i32, b: i32) -> u64 {
    let handle = alloc_gdi_handle();
    let rec = RegionRecord::normalized(l, t, r, b);
    region_table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(handle, rec);
    handle
}

pub(super) extern "win64" fn gdi_create_rect_rgn(l: i32, t: i32, r: i32, b: i32) -> u64 {
    insert_rect_region(l, t, r, b)
}

extern "win64" fn gdi_create_rect_rgn_indirect(rect: *const u8) -> u64 {
    if rect.is_null() {
        return insert_rect_region(0, 0, 0, 0);
    }
    // SAFETY: Pemanggil `CreateRectRgnIndirect` menjamin `RECT` 16 byte terbaca.
    let (l, t, r, b) = unsafe {
        let p = rect.cast::<i32>();
        (
            p.read_unaligned(),
            p.add(1).read_unaligned(),
            p.add(2).read_unaligned(),
            p.add(3).read_unaligned(),
        )
    };
    insert_rect_region(l, t, r, b)
}

extern "win64" fn gdi_set_rect_rgn(hrgn: u64, l: i32, t: i32, r: i32, b: i32) -> i32 {
    let mut g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = g.get_mut(&hrgn) else {
        return 0;
    };
    *entry = RegionRecord::normalized(l, t, r, b);
    1
}

extern "win64" fn gdi_pt_in_region(hrgn: u64, x: i32, y: i32) -> i32 {
    let g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(&r) = g.get(&hrgn) else {
        return 0;
    };
    i32::from(x >= r.left && x < r.right && y >= r.top && y < r.bottom)
}

extern "win64" fn gdi_rect_in_region(hrgn: u64, rect: *const u8) -> i32 {
    if rect.is_null() {
        return 0;
    }
    let g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(&r) = g.get(&hrgn) else {
        return 0;
    };
    if r.is_empty() {
        return 0;
    }
    // SAFETY: Pemanggil `RectInRegion` menjamin `RECT` 16 byte terbaca.
    let (l, t, ri, b) = unsafe {
        let p = rect.cast::<i32>();
        (
            p.read_unaligned(),
            p.add(1).read_unaligned(),
            p.add(2).read_unaligned(),
            p.add(3).read_unaligned(),
        )
    };
    let q = RegionRecord::normalized(l, t, ri, b);
    i32::from(r.left.max(q.left) < r.right.min(q.right) && r.top.max(q.top) < r.bottom.min(q.bottom))
}

extern "win64" fn gdi_get_rgn_box(hrgn: u64, rect_out: *mut u8) -> i32 {
    let g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(&r) = g.get(&hrgn) else {
        return 0; // ERROR
    };
    if !rect_out.is_null() {
        // SAFETY: Pemanggil `GetRgnBox` menjamin `RECT` 16 byte writable.
        unsafe {
            let p = rect_out.cast::<i32>();
            if r.is_empty() {
                p.write_unaligned(0);
                p.add(1).write_unaligned(0);
                p.add(2).write_unaligned(0);
                p.add(3).write_unaligned(0);
            } else {
                p.write_unaligned(r.left);
                p.add(1).write_unaligned(r.top);
                p.add(2).write_unaligned(r.right);
                p.add(3).write_unaligned(r.bottom);
            }
        }
    }
    r.complexity()
}

extern "win64" fn gdi_equal_rgn(h1: u64, h2: u64) -> i32 {
    let g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let (Some(&r1), Some(&r2)) = (g.get(&h1), g.get(&h2)) else {
        return 0;
    };
    i32::from((r1.is_empty() && r2.is_empty()) || r1 == r2)
}

extern "win64" fn gdi_offset_rgn(hrgn: u64, dx: i32, dy: i32) -> i32 {
    let mut g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = g.get_mut(&hrgn) else {
        return 0;
    };
    if !r.is_empty() {
        r.left = r.left.saturating_add(dx);
        r.top = r.top.saturating_add(dy);
        r.right = r.right.saturating_add(dx);
        r.bottom = r.bottom.saturating_add(dy);
    }
    r.complexity()
}

extern "win64" fn gdi_combine_rgn(dst: u64, src1: u64, src2: u64, mode: i32) -> i32 {
    const RGN_AND: i32 = 1;
    const RGN_OR: i32 = 2;
    const RGN_XOR: i32 = 3;
    const RGN_DIFF: i32 = 4;
    const RGN_COPY: i32 = 5;
    let mut g = region_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(&r1) = g.get(&src1) else {
        return 0;
    };
    let next = if mode == RGN_COPY {
        r1
    } else {
        let Some(&r2) = g.get(&src2) else {
            return 0;
        };
        match mode {
            RGN_AND => {
                let l = r1.left.max(r2.left);
                let t = r1.top.max(r2.top);
                let ri = r1.right.min(r2.right);
                let b = r1.bottom.min(r2.bottom);
                if l < ri && t < b {
                    RegionRecord { left: l, top: t, right: ri, bottom: b }
                } else {
                    RegionRecord { left: 0, top: 0, right: 0, bottom: 0 }
                }
            }
            RGN_OR | RGN_XOR => {
                if r1.is_empty() {
                    r2
                } else if r2.is_empty() {
                    r1
                } else {
                    RegionRecord {
                        left: r1.left.min(r2.left),
                        top: r1.top.min(r2.top),
                        right: r1.right.max(r2.right),
                        bottom: r1.bottom.max(r2.bottom),
                    }
                }
            }
            RGN_DIFF => {
                if r2.left <= r1.left && r2.top <= r1.top && r2.right >= r1.right && r2.bottom >= r1.bottom {
                    RegionRecord { left: 0, top: 0, right: 0, bottom: 0 }
                } else {
                    r1
                }
            }
            _ => return 0,
        }
    };
    let Some(dst_entry) = g.get_mut(&dst) else {
        return 0;
    };
    *dst_entry = next;
    next.complexity()
}

pub(super) extern "win64" fn gdi_create_font_indirect_w(lf: *const u8) -> u64 {
    let handle = alloc_gdi_handle();
    let mut raw = default_logfont_w_bytes();
    if !lf.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `LOGFONTW` 92 byte terbaca bila `lf` non-null.
        let src = unsafe { core::slice::from_raw_parts(lf, LOGFONTW_SIZE) };
        raw.copy_from_slice(src);
    }
    let lf_height = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let lf_weight = i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let mut face_u16 = Vec::with_capacity(32);
    for chunk in raw[28..92].as_chunks::<2>().0 {
        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
        if ch == 0 {
            break;
        }
        face_u16.push(ch);
    }
    let face_name = String::from_utf16_lossy(&face_u16);
    super::canvas::register_font_full(handle, lf_height, lf_weight, face_name);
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
    let lf_height = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let lf_weight = i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let mut face_u16 = Vec::with_capacity(32);
    for chunk in raw[28..92].as_chunks::<2>().0 {
        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
        if ch == 0 {
            break;
        }
        face_u16.push(ch);
    }
    super::canvas::register_font_full(handle, lf_height, lf_weight, String::from_utf16_lossy(&face_u16));
    let mut g = font_table().lock().unwrap_or_else(|e| e.into_inner());
    g.insert(handle, raw);
    handle
}

pub(super) extern "win64" fn gdi_get_object_w(hgdiobj: u64, cb_buffer: i32, lpv_object: *mut u8) -> i32 {
    if hgdiobj == 0 {
        return 0;
    }
    if let Some(written) = super::bitmap_dib::get_object_w(hgdiobj, cb_buffer, lpv_object) {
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
    let (tm_height, tm_ascent, tm_descent, tm_ave, tm_weight) = super::canvas::dc_font_metrics(hdc);
    let tm = TextMetricWLayout {
        tm_height,
        tm_ascent,
        tm_descent,
        tm_internal_leading: 2,
        tm_external_leading: 0,
        tm_ave_char_width: tm_ave,
        tm_max_char_width: tm_ave.saturating_mul(2),
        tm_weight,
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
    super::bitmap_dib::create_compatible_bitmap(hdc, cx, cy)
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
    super::bitmap_dib::get_dibits(hdc, hbm, start, lines, lpv_bits, lpbmi, usage)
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
    super::bitmap_dib::set_dibits(hdc, hbm, start, lines, lpv_bits, lpbmi, usage)
}

extern "win64" fn gdi_create_dc_w(_driver: *const u16, _dev: *const u16, _port: *const u16, _dm: *const u8) -> u64 {
    alloc_gdi_handle()
}

extern "win64" fn gdi_get_stock_object(i: i32) -> u64 {
    let idx = u64::from(u32::from_ne_bytes(i.to_ne_bytes()));
    let h = 0x0003_F000u64.wrapping_add(idx & 0xFF);
    super::canvas::register_stock_object(i, h);
    h
}

extern "win64" fn gdi_bit_blt(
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
    super::canvas::gdi_bit_blt_impl(dst_dc, dx, dy, w, h, src_dc, sx, sy, rop)
}

extern "win64" fn gdi_stretch_blt(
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
    _rop: u32,
) -> i32 {
    super::canvas::gdi_stretch_blt_impl(dst_dc, dx, dy, dw, dh, src_dc, sx, sy, sw, sh, false)
}

extern "win64" fn gdi_alpha_blend(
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
    _blend: u32,
) -> i32 {
    super::canvas::gdi_stretch_blt_impl(dst_dc, dx, dy, dw, dh, src_dc, sx, sy, sw, sh, true)
}

pub(super) extern "win64" fn gdi_ext_text_out_w(
    hdc: u64,
    x: i32,
    y: i32,
    options: u32,
    lprect: *const i32,
    lpstring: *const u16,
    c: u32,
    _lp_dx: *const i32,
) -> i32 {
    let rect_opt = if !lprect.is_null() {
        // SAFETY: `lprect` non-null readable 4 x i32 (`RECT`).
        unsafe {
            Some((
                lprect.read_unaligned(),
                lprect.add(1).read_unaligned(),
                lprect.add(2).read_unaligned(),
                lprect.add(3).read_unaligned(),
            ))
        }
    } else {
        None
    };
    let text = if !lpstring.is_null() && c > 0 {
        let len = usize::try_from(c).unwrap_or(0).min(4096);
        // SAFETY: `lpstring` non-null readable `c` unit UTF-16LE (bisa unaligned).
        let utf8 = unsafe { linux_host::win32::guest_mem::read_wide_slice_utf8(lpstring, len) }
            .unwrap_or_default();
        String::from_utf8_lossy(&utf8).into_owned()
    } else {
        String::new()
    };
    super::canvas::gdi_ext_text_out_w_impl(hdc, x, y, options, rect_opt, &text)
}

extern "win64" fn gdi_get_bk_color(hdc: u64) -> u32 {
    super::canvas::get_dc_bk_color(hdc)
}

extern "win64" fn gdi_set_bk_color(hdc: u64, color: u32) -> u32 {
    super::canvas::set_dc_bk_color(hdc, color)
}

extern "win64" fn gdi_set_bk_mode(hdc: u64, mode: i32) -> i32 {
    super::canvas::set_dc_bk_mode(hdc, mode)
}

extern "win64" fn gdi_set_dc_brush_color(hdc: u64, color: u32) -> u32 {
    super::canvas::set_dc_brush_color(hdc, color)
}

extern "win64" fn gdi_move_to_ex(hdc: u64, x: i32, y: i32, prev: *mut i32) -> i32 {
    let (px, py) = super::canvas::gdi_move_to(hdc, x, y);
    if !prev.is_null() {
        // SAFETY: `prev` writable `POINT`.
        unsafe {
            prev.write_unaligned(px);
            prev.add(1).write_unaligned(py);
        }
    }
    1
}

extern "win64" fn gdi_line_to(hdc: u64, x: i32, y: i32) -> i32 {
    super::canvas::gdi_line_to(hdc, x, y)
}

extern "win64" fn gdi_get_clip_box(hdc: u64, lprect: *mut i32) -> i32 {
    if lprect.is_null() {
        return 0;
    }
    let (w, h) = if let Some(hwnd) = crate::win32::user32::window_from_dc_internal(hdc)
        && let Some((_, _, _, _, _, cw, ch)) =
            crate::win32::user32::resolve_paint_target_geometry(hwnd)
    {
        (cw, ch)
    } else {
        (1920, 1080)
    };
    // SAFETY: `lprect` non-null writable `RECT`.
    unsafe {
        lprect.write_unaligned(0);
        lprect.add(1).write_unaligned(0);
        lprect.add(2).write_unaligned(w);
        lprect.add(3).write_unaligned(h);
    }
    2 // SIMPLEREGION
}

define_stub_resolver! {
    /// resolve_gdi32_ext_symbol - Resolver simbol tambahan `gdi32.dll`.
    pub fn resolve_gdi32_ext_symbol(name: &str) -> usize for "gdi32.dll" {
        custom {
            "BitBlt" => gdi_bit_blt,
            "CombineRgn" => gdi_combine_rgn,
            "CreateCompatibleBitmap" => gdi_create_compatible_bitmap,
            "CreateDCW" => gdi_create_dc_w,
            "CreateFontIndirectA" => gdi_create_font_indirect_a,
            "CreateFontIndirectW" => gdi_create_font_indirect_w,
            "CreateFontW" => gdi_create_font_w,
            "CreatePatternBrush" | "CreateBrushIndirect" | "CreatePenIndirect" | "CreateHatchBrush" => gdi_create_obj_handle,
            "CreatePen" => gdi_create_pen,
            "CreateRectRgn" => gdi_create_rect_rgn,
            "CreateRectRgnIndirect" => gdi_create_rect_rgn_indirect,
            "CreateSolidBrush" => gdi_create_solid_brush,
            "EqualRgn" => gdi_equal_rgn,
            "ExtTextOutW" => gdi_ext_text_out_w,
            "GdiAlphaBlend" => gdi_alpha_blend,
            "GetBkColor" => gdi_get_bk_color,
            "GetClipBox" => gdi_get_clip_box,
            "GetClipRgn" => gdi_get_clip_rgn,
            "ExtSelectClipRgn" => gdi_ext_select_clip_rgn,
            "ExcludeClipRect" => gdi_exclude_clip_rect,
            "GetDIBits" => gdi_get_dibits,
            "GetObjectW" => gdi_get_object_w,
            "GetRgnBox" => gdi_get_rgn_box,
            "GetStockObject" => gdi_get_stock_object,
            "GetTextMetricsW" => gdi_get_text_metrics_w,
            "IntersectClipRect" => gdi_intersect_clip_rect,
            "LineTo" => gdi_line_to,
            "MoveToEx" => gdi_move_to_ex,
            "OffsetRgn" => gdi_offset_rgn,
            "PtInRegion" => gdi_pt_in_region,
            "RectInRegion" => gdi_rect_in_region,
            "SelectClipRgn" => gdi_select_clip_rgn,
            "SetBkColor" => gdi_set_bk_color,
            "SetBkMode" => gdi_set_bk_mode,
            "SetDCBrushColor" => gdi_set_dc_brush_color,
            "SetDIBits" => gdi_set_dibits,
            "SetRectRgn" => gdi_set_rect_rgn,
            "StretchBlt" => gdi_stretch_blt,
        }
        traced {
            "AddFontMemResourceEx" => gdi_5b_stub_000 => StubReturnKind::Zero,
            "BeginPath" => gdi_5b_stub_001 => StubReturnKind::Zero,
            "CancelDC" => gdi_5b_stub_003 => StubReturnKind::Zero,
            "CloseEnhMetaFile" => gdi_5b_stub_004 => StubReturnKind::Zero,
            "CloseFigure" => gdi_5b_stub_005 => StubReturnKind::Zero,
            "CreateEnhMetaFileW" => gdi_5b_stub_009 => StubReturnKind::Zero,
            "CreatePolygonRgn" => gdi_5b_stub_014 => StubReturnKind::Zero,
            "DeleteEnhMetaFile" => gdi_5b_stub_018 => StubReturnKind::Zero,
            "EndDoc" => gdi_5b_stub_019 => StubReturnKind::Zero,
            "EndPage" => gdi_5b_stub_020 => StubReturnKind::Zero,
            "EndPath" => gdi_5b_stub_021 => StubReturnKind::Zero,
            "EnumEnhMetaFile" => gdi_5b_stub_022 => StubReturnKind::Zero,
            "EnumFontFamiliesExA" => gdi_5b_stub_023 => StubReturnKind::Zero,
            "EnumFontFamiliesExW" => gdi_5b_stub_024 => StubReturnKind::Zero,
            "ExtCreatePen" => gdi_5b_stub_026 => StubReturnKind::Zero,
            "ExtEscape" => gdi_5b_stub_027 => StubReturnKind::Zero,
            "FillPath" => gdi_5b_stub_029 => StubReturnKind::Zero,
            "GdiComment" => gdi_5b_stub_031 => StubReturnKind::Zero,
            "GdiFlush" => gdi_5b_stub_032 => StubReturnKind::Zero,
            "GetCharABCWidthsW" => gdi_5b_stub_034 => StubReturnKind::Zero,
            "GetCharWidthW" => gdi_5b_stub_035 => StubReturnKind::Zero,
            "GetCurrentObject" => gdi_5b_stub_038 => StubReturnKind::Zero,
            "GetEnhMetaFileBits" => gdi_5b_stub_040 => StubReturnKind::Zero,
            "GetEnhMetaFileHeader" => gdi_5b_stub_041 => StubReturnKind::Zero,
            "GetFontData" => gdi_5b_stub_042 => StubReturnKind::Zero,
            "GetFontUnicodeRanges" => gdi_5b_stub_043 => StubReturnKind::Zero,
            "GetGlyphIndicesW" => gdi_5b_stub_044 => StubReturnKind::Zero,
            "GetGlyphOutlineW" => gdi_5b_stub_045 => StubReturnKind::Zero,
            "GetICMProfileW" => gdi_5b_stub_046 => StubReturnKind::Zero,
            "GetObjectType" => gdi_5b_stub_047 => StubReturnKind::Zero,
            "GetOutlineTextMetricsW" => gdi_5b_stub_049 => StubReturnKind::Zero,
            "GetRegionData" => gdi_5b_stub_050 => StubReturnKind::Zero,
            "GetTextExtentPointI" => gdi_5b_stub_053 => StubReturnKind::Zero,
            "GetTextFaceA" => gdi_5b_stub_054 => StubReturnKind::Zero,
            "GetTextFaceW" => gdi_5b_stub_055 => StubReturnKind::Zero,
            "GetWorldTransform" => gdi_5b_stub_057 => StubReturnKind::Zero,
            "ModifyWorldTransform" => gdi_5b_stub_060 => StubReturnKind::Zero,
            "PlayEnhMetaFile" => gdi_5b_stub_062 => StubReturnKind::Zero,
            "PlayEnhMetaFileRecord" => gdi_5b_stub_063 => StubReturnKind::Zero,
            "PolyBezierTo" => gdi_5b_stub_064 => StubReturnKind::Zero,
            "RemoveFontMemResourceEx" => gdi_5b_stub_066 => StubReturnKind::Zero,
            "RestoreDC" => gdi_5b_stub_067 => StubReturnKind::Zero,
            "SaveDC" => gdi_5b_stub_068 => StubReturnKind::Zero,
            "SelectClipPath" => gdi_5b_stub_069 => StubReturnKind::Zero,
            "SetAbortProc" => gdi_5b_stub_071 => StubReturnKind::Zero,
            "SetArcDirection" => gdi_5b_stub_072 => StubReturnKind::Zero,
            "SetBrushOrgEx" => gdi_5b_stub_075 => StubReturnKind::Zero,
            "SetDCPenColor" => gdi_5b_stub_077 => StubReturnKind::Zero,
            "SetDIBitsToDevice" => gdi_5b_stub_079 => StubReturnKind::Zero,
            "SetEnhMetaFileBits" => gdi_5b_stub_080 => StubReturnKind::Zero,
            "SetGraphicsMode" => gdi_5b_stub_081 => StubReturnKind::Zero,
            "SetMiterLimit" => gdi_5b_stub_082 => StubReturnKind::Zero,
            "SetPolyFillMode" => gdi_5b_stub_083 => StubReturnKind::Zero,
            "SetROP2" => gdi_5b_stub_084 => StubReturnKind::Zero,
            "SetStretchBltMode" => gdi_5b_stub_086 => StubReturnKind::Zero,
            "SetWorldTransform" => gdi_5b_stub_087 => StubReturnKind::Zero,
            "StartDocW" => gdi_5b_stub_088 => StubReturnKind::Zero,
            "StartPage" => gdi_5b_stub_089 => StubReturnKind::Zero,
            "StrokeAndFillPath" => gdi_5b_stub_091 => StubReturnKind::Zero,
            "StrokePath" => gdi_5b_stub_092 => StubReturnKind::Zero,
            "WidenPath" => gdi_5b_stub_093 => StubReturnKind::Zero,
        }
    }
}

