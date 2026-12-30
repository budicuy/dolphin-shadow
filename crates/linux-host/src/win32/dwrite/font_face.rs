// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `IDWriteFontCollection`, `Family`, `Font`, `FontFace`, `FontFile`, `Loader`, dan `Stream`.

use super::glyph_run::copy_utf16_out;
use super::*;

fn collection_fonts(this: u64) -> Option<&'static [Arc<FontRecord>]> {
    let obj = com_obj_from_addr(this)?;
    match &obj.payload {
        ComPayload::Collection(v) => Some(v.as_slice()),
        _ => None,
    }
}

pub(super) extern "win64" fn dw_coll_get_family_count(this: u64) -> u32 {
    if let Some(list) = collection_fonts(this) {
        return u32::from(list.iter().any(|f| !f.bytes.is_empty()));
    }
    u32::from(!state_ref().system_font.bytes.is_empty())
}

pub(super) extern "win64" fn dw_coll_get_family(this: u64, index: u32, pp_family: *mut u64) -> u32 {
    if !write_out_u64(pp_family, 0) {
        return E_POINTER;
    }
    if index != 0 {
        return E_INVALIDARG;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::Collection(list) = &obj.payload
    {
        if list.is_empty() || list.iter().all(|f| f.bytes.is_empty()) {
            return E_INVALIDARG;
        }
        if obj.ref_count.load(Ordering::Relaxed) == 0 {
            write_out_u64(pp_family, addr_of_static_obj(&s.family));
            return S_OK;
        }
        let fam = alloc_com_obj(s.vtbls.family.as_ptr(), ComPayload::Family(list.clone()));
        write_out_u64(pp_family, fam);
        return S_OK;
    }
    if s.system_font.bytes.is_empty() {
        return E_INVALIDARG;
    }
    write_out_u64(pp_family, addr_of_static_obj(&s.family));
    S_OK
}

pub(super) extern "win64" fn dw_coll_find_family(
    this: u64,
    _name: *const u16,
    index_out: *mut u32,
    exists_out: *mut i32,
) -> u32 {
    let has_font = dw_coll_get_family_count(this) > 0;
    if !index_out.is_null() {
        // SAFETY: `index_out` non-null writable 4 byte.
        unsafe { index_out.write(0) };
    }
    if !exists_out.is_null() {
        // SAFETY: `exists_out` non-null writable 4 byte.
        unsafe { exists_out.write(i32::from(has_font)) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_coll_get_font_from_face(
    _this: u64,
    font_face: u64,
    pp_font: *mut u64,
) -> u32 {
    if !write_out_u64(pp_font, 0) {
        return E_POINTER;
    }
    let font = font_record_from_obj(font_face);
    if font.bytes.is_empty() {
        return E_FAIL;
    }
    let s = state_ref();
    let obj = alloc_com_obj(s.vtbls.font.as_ptr(), ComPayload::Font(font));
    write_out_u64(pp_font, obj);
    S_OK
}

// --- IDWriteFontFamily / IDWriteFontList ---

fn family_fonts(this: u64) -> Option<&'static [Arc<FontRecord>]> {
    let obj = com_obj_from_addr(this)?;
    match &obj.payload {
        ComPayload::Family(v) => Some(v.as_slice()),
        _ => None,
    }
}

pub(super) extern "win64" fn dw_family_get_collection(this: u64, pp_collection: *mut u64) -> u32 {
    if !write_out_u64(pp_collection, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && obj.ref_count.load(Ordering::Relaxed) != 0
        && let ComPayload::Family(list) = &obj.payload
    {
        let coll = alloc_com_obj(s.vtbls.collection.as_ptr(), ComPayload::Collection(list.clone()));
        write_out_u64(pp_collection, coll);
        return S_OK;
    }
    write_out_u64(pp_collection, addr_of_static_obj(&s.collection));
    S_OK
}

pub(super) extern "win64" fn dw_family_get_font_count(this: u64) -> u32 {
    if let Some(list) = family_fonts(this) {
        return u32::try_from(list.len()).unwrap_or(1);
    }
    1
}

pub(super) extern "win64" fn dw_family_get_font(this: u64, index: u32, pp_font: *mut u64) -> u32 {
    if !write_out_u64(pp_font, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::Family(list) = &obj.payload
    {
        let Ok(idx) = usize::try_from(index) else {
            return E_INVALIDARG;
        };
        let Some(rec) = list.get(idx) else {
            return E_INVALIDARG;
        };
        if obj.ref_count.load(Ordering::Relaxed) == 0 && idx == 0 {
            write_out_u64(pp_font, addr_of_static_obj(&s.font));
            return S_OK;
        }
        let font = alloc_com_obj(s.vtbls.font.as_ptr(), ComPayload::Font(Arc::clone(rec)));
        write_out_u64(pp_font, font);
        return S_OK;
    }
    if index != 0 {
        return E_INVALIDARG;
    }
    write_out_u64(pp_font, addr_of_static_obj(&s.font));
    S_OK
}

pub(super) extern "win64" fn dw_family_get_family_names(_this: u64, pp_names: *mut u64) -> u32 {
    if !write_out_u64(pp_names, addr_of_static_obj(&state_ref().family_names)) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_family_get_first_matching_font(
    this: u64,
    _weight: u32,
    _stretch: u32,
    _style: u32,
    pp_font: *mut u64,
) -> u32 {
    dw_family_get_font(this, 0, pp_font)
}

pub(super) extern "win64" fn dw_family_get_matching_fonts(
    this: u64,
    _weight: u32,
    _stretch: u32,
    _style: u32,
    pp_list: *mut u64,
) -> u32 {
    if !write_out_u64(pp_list, 0) {
        return E_POINTER;
    }
    let _ = dw_add_ref(this);
    write_out_u64(pp_list, this);
    S_OK
}

// --- IDWriteFont ---

pub(super) extern "win64" fn dw_font_get_family(this: u64, pp_family: *mut u64) -> u32 {
    if !write_out_u64(pp_family, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && obj.ref_count.load(Ordering::Relaxed) != 0
        && let ComPayload::Font(rec) = &obj.payload
    {
        let fam = alloc_com_obj(s.vtbls.family.as_ptr(), ComPayload::Family(vec![Arc::clone(rec)]));
        write_out_u64(pp_family, fam);
        return S_OK;
    }
    write_out_u64(pp_family, addr_of_static_obj(&s.family));
    S_OK
}

pub(super) extern "win64" fn dw_font_get_weight(_this: u64) -> u32 {
    DWRITE_FONT_WEIGHT_NORMAL
}

pub(super) extern "win64" fn dw_font_get_stretch(_this: u64) -> u32 {
    DWRITE_FONT_STRETCH_NORMAL
}

pub(super) extern "win64" fn dw_font_get_style(_this: u64) -> u32 {
    DWRITE_FONT_STYLE_NORMAL
}

pub(super) extern "win64" fn dw_font_ret_zero(_this: u64) -> u32 {
    0
}

pub(super) extern "win64" fn dw_font_get_face_names(_this: u64, pp_names: *mut u64) -> u32 {
    if !write_out_u64(pp_names, addr_of_static_obj(&state_ref().face_names)) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_font_get_info_strings(
    _this: u64,
    _id: u32,
    pp_strings: *mut u64,
    exists: *mut i32,
) -> u32 {
    write_out_u64(pp_strings, 0);
    if !exists.is_null() {
        // SAFETY: `exists` non-null writable 4 byte.
        unsafe { exists.write(0) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_font_get_metrics(this: u64, metrics_out: *mut DWriteFontMetrics) {
    if metrics_out.is_null() {
        return;
    }
    let m = font_record_from_obj(this).dwrite_metrics();
    // SAFETY: `metrics_out` non-null writable 20 byte.
    unsafe { core::ptr::write_unaligned(metrics_out, m) };
}

pub(super) extern "win64" fn dw_font_has_character(this: u64, cp: u32, exists: *mut i32) -> u32 {
    let found = match font_record_from_obj(this).sfnt() {
        Some(sfnt) => sfnt.glyph_index(cp) != 0,
        None => true,
    };
    if !exists.is_null() {
        // SAFETY: `exists` non-null writable 4 byte.
        unsafe { exists.write(i32::from(found)) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_font_create_font_face(this: u64, pp_face: *mut u64) -> u32 {
    if !write_out_u64(pp_face, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && obj.ref_count.load(Ordering::Relaxed) != 0
        && let ComPayload::Font(rec) = &obj.payload
    {
        let face = alloc_com_obj(s.vtbls.font_face.as_ptr(), ComPayload::FontFace(Arc::clone(rec)));
        write_out_u64(pp_face, face);
        return S_OK;
    }
    write_out_u64(pp_face, addr_of_static_obj(&s.font_face));
    S_OK
}

// --- IDWriteFontFace ---

pub(super) extern "win64" fn dw_face_get_type(_this: u64) -> u32 {
    DWRITE_FONT_FACE_TYPE_TRUETYPE
}

pub(super) extern "win64" fn dw_face_get_files(
    this: u64,
    num_files: *mut u32,
    font_files: *mut u64,
) -> u32 {
    if num_files.is_null() {
        return E_POINTER;
    }
    if font_files.is_null() {
        // SAFETY: `num_files` non-null writable 4 byte.
        unsafe { num_files.write(1) };
        return S_OK;
    }
    // SAFETY: `num_files` non-null readable/writable 4 byte.
    let cap = unsafe { num_files.read() };
    // SAFETY: `num_files` non-null writable 4 byte.
    unsafe { num_files.write(1) };
    if cap == 0 {
        return E_INSUFFICIENT_BUFFER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && obj.ref_count.load(Ordering::Relaxed) != 0
        && let ComPayload::FontFace(rec) = &obj.payload
    {
        let file = alloc_com_obj(
            s.vtbls.font_file.as_ptr(),
            ComPayload::FontFile { font: Arc::clone(rec), custom_key: None, custom_loader: 0 },
        );
        write_out_u64(font_files, file);
        return S_OK;
    }
    write_out_u64(font_files, addr_of_static_obj(&s.font_file));
    S_OK
}

pub(super) extern "win64" fn dw_face_get_glyph_count(this: u64) -> u16 {
    let font = font_record_from_obj(this);
    match font.sfnt() {
        Some(sfnt) => sfnt.font_metrics().num_glyphs.max(1),
        None => 256,
    }
}

pub(super) extern "win64" fn dw_face_get_design_glyph_metrics(
    this: u64,
    glyph_indices: *const u16,
    glyph_count: u32,
    metrics_out: *mut DWriteGlyphMetrics,
    _is_sideways: i32,
) -> u32 {
    if glyph_count == 0 {
        return S_OK;
    }
    if glyph_indices.is_null() || metrics_out.is_null() {
        return E_POINTER;
    }
    let font = font_record_from_obj(this);
    let sfnt = font.sfnt();
    let count = usize::try_from(glyph_count).unwrap_or(0);
    for i in 0..count {
        // SAFETY: Caller menjamin `glyph_indices` readable sepanjang `glyph_count`.
        let gid = unsafe { *glyph_indices.add(i) };
        let gm = match sfnt {
            Some(ref f) => {
                let m = f.glyph_metrics(gid);
                DWriteGlyphMetrics {
                    left_side_bearing: m.left_side_bearing,
                    advance_width: m.advance_width,
                    right_side_bearing: m.right_side_bearing,
                    top_side_bearing: m.top_side_bearing,
                    advance_height: m.advance_height,
                    bottom_side_bearing: m.bottom_side_bearing,
                    vertical_origin_y: m.vertical_origin_y,
                }
            }
            None => DWriteGlyphMetrics {
                left_side_bearing: 0,
                advance_width: 1024,
                right_side_bearing: 0,
                top_side_bearing: 0,
                advance_height: 2384,
                bottom_side_bearing: 0,
                vertical_origin_y: 1901,
            },
        };
        // SAFETY: Caller menjamin `metrics_out` writable sepanjang `glyph_count` elemen.
        unsafe { core::ptr::write_unaligned(metrics_out.add(i), gm) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_face_get_glyph_indices(
    this: u64,
    code_points: *const u32,
    code_point_count: u32,
    glyph_indices_out: *mut u16,
) -> u32 {
    if code_point_count == 0 {
        return S_OK;
    }
    if code_points.is_null() || glyph_indices_out.is_null() {
        return E_POINTER;
    }
    let font = font_record_from_obj(this);
    let sfnt = font.sfnt();
    let count = usize::try_from(code_point_count).unwrap_or(0);
    for i in 0..count {
        // SAFETY: Caller menjamin `code_points` readable sepanjang `code_point_count`.
        let cp = unsafe { *code_points.add(i) };
        let gid = match sfnt {
            Some(ref f) => f.glyph_index(cp),
            None => 0,
        };
        // SAFETY: Caller menjamin `glyph_indices_out` writable sepanjang `code_point_count`.
        unsafe { glyph_indices_out.add(i).write(gid) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_face_try_get_font_table(
    this: u64,
    tag: u32,
    table_data: *mut u64,
    table_size: *mut u32,
    table_ctx: *mut u64,
    exists: *mut i32,
) -> u32 {
    write_out_u64(table_data, 0);
    if !table_size.is_null() {
        // SAFETY: `table_size` non-null writable 4 byte.
        unsafe { table_size.write(0) };
    }
    write_out_u64(table_ctx, 0);
    if !exists.is_null() {
        // SAFETY: `exists` non-null writable 4 byte.
        unsafe { exists.write(0) };
    }
    let font = font_record_from_obj(this);
    let tag_bytes = tag.to_le_bytes();
    if let Some(sfnt) = font.sfnt()
        && let Some((off, len)) = sfnt.find_table(tag_bytes)
    {
        // SAFETY: `off <= font.bytes.len()` dijamin oleh `SfntFont::find_table`.
        let ptr = unsafe { font.bytes.as_ptr().add(off) };
        write_out_u64(table_data, u64::try_from(ptr.addr()).unwrap_or(0));
        if !table_size.is_null() {
            // SAFETY: `table_size` non-null writable 4 byte.
            unsafe { table_size.write(u32::try_from(len).unwrap_or(0)) };
        }
        if !exists.is_null() {
            // SAFETY: `exists` non-null writable 4 byte.
            unsafe { exists.write(1) };
        }
        // Simpan raw `Arc` dalam `table_ctx` agar buffer hidup sampai `ReleaseFontTable`.
        let raw_ctx = Arc::into_raw(font);
        write_out_u64(table_ctx, u64::try_from(raw_ctx.addr()).unwrap_or(0));
    }
    S_OK
}

pub(super) extern "win64" fn dw_face_release_font_table(_this: u64, ctx: u64) {
    if ctx == 0 {
        return;
    }
    let ptr = core::ptr::with_exposed_provenance::<FontRecord>(usize::try_from(ctx).unwrap_or(0));
    // SAFETY: `ctx` dihasilkan oleh `Arc::into_raw` pada `dw_face_try_get_font_table`.
    unsafe { drop(Arc::from_raw(ptr)) };
}

fn pack_point_2f(x: f32, y: f32) -> u64 {
    u64::from(x.to_bits()) | (u64::from(y.to_bits()) << 32)
}

pub(super) extern "win64" fn dw_face_get_glyph_run_outline(
    this: u64,
    em_size: f32,
    glyph_indices: *const u16,
    glyph_advances: *const f32,
    glyph_offsets: *const DWriteGlyphOffset,
    glyph_count: u32,
    _is_sideways: i32,
    _is_right_to_left: i32,
    geometry_sink: u64,
) -> u32 {
    if glyph_count == 0 {
        return S_OK;
    }
    if glyph_indices.is_null() || geometry_sink == 0 {
        return E_INVALIDARG;
    }
    let font = font_record_from_obj(this);
    let Some(sfnt) = font.sfnt() else {
        return S_OK;
    };
    let fm = sfnt.font_metrics();
    if fm.units_per_em == 0 {
        return S_OK;
    }
    let scale = em_size / f32::from(fm.units_per_em);
    let count = usize::try_from(glyph_count).unwrap_or(0).min(4096);

    // SAFETY: `geometry_sink` adalah COM `ID2D1SimplifiedGeometrySink*` valid dari caller Win64.
    let (begin_figure, add_lines, add_beziers, end_figure): (
        extern "win64" fn(u64, u64, u32),
        extern "win64" fn(u64, *const D2dPoint2F, u32),
        extern "win64" fn(u64, *const D2dBezierSegment, u32),
        extern "win64" fn(u64, u32),
    ) = unsafe {
        let vtbl = *(geometry_sink as *const *const usize);
        (
            core::mem::transmute::<usize, extern "win64" fn(u64, u64, u32)>(*vtbl.add(5)),
            core::mem::transmute::<usize, extern "win64" fn(u64, *const D2dPoint2F, u32)>(
                *vtbl.add(6),
            ),
            core::mem::transmute::<usize, extern "win64" fn(u64, *const D2dBezierSegment, u32)>(
                *vtbl.add(7),
            ),
            core::mem::transmute::<usize, extern "win64" fn(u64, u32)>(*vtbl.add(8)),
        )
    };

    let mut pen_x = 0.0f32;
    for i in 0..count {
        // SAFETY: Caller menjamin `glyph_indices` readable sepanjang `glyph_count`.
        let gid = unsafe { *glyph_indices.add(i) };
        let (ox, oy) = if glyph_offsets.is_null() {
            (0.0f32, 0.0f32)
        } else {
            // SAFETY: Caller menjamin `glyph_offsets` readable sepanjang `glyph_count` bila non-null.
            let off = unsafe { core::ptr::read_unaligned(glyph_offsets.add(i)) };
            (off.advance_offset, off.ascender_offset)
        };
        let contours = sfnt.glyph_contours(gid);
        for contour in contours {
            let Some(first) = contour.first() else {
                continue;
            };
            let (sx, sy) = match *first {
                OutlineSegment::Line { x0, y0, .. } | OutlineSegment::Quad { x0, y0, .. } => {
                    (x0 * scale + pen_x + ox, -y0 * scale - oy)
                }
            };
            begin_figure(geometry_sink, pack_point_2f(sx, sy), D2D1_FIGURE_BEGIN_FILLED);
            for seg in contour {
                match seg {
                    OutlineSegment::Line { x1, y1, .. } => {
                        let pt = D2dPoint2F { x: x1 * scale + pen_x + ox, y: -y1 * scale - oy };
                        add_lines(geometry_sink, &pt, 1);
                    }
                    OutlineSegment::Quad { x0, y0, cx, cy, x1, y1 } => {
                        let p0x = x0 * scale + pen_x + ox;
                        let p0y = -y0 * scale - oy;
                        let qx = cx * scale + pen_x + ox;
                        let qy = -cy * scale - oy;
                        let p2x = x1 * scale + pen_x + ox;
                        let p2y = -y1 * scale - oy;
                        let bz = D2dBezierSegment {
                            point1: D2dPoint2F {
                                x: p0x + (2.0 / 3.0) * (qx - p0x),
                                y: p0y + (2.0 / 3.0) * (qy - p0y),
                            },
                            point2: D2dPoint2F {
                                x: p2x + (2.0 / 3.0) * (qx - p2x),
                                y: p2y + (2.0 / 3.0) * (qy - p2y),
                            },
                            point3: D2dPoint2F { x: p2x, y: p2y },
                        };
                        add_beziers(geometry_sink, &bz, 1);
                    }
                }
            }
            end_figure(geometry_sink, D2D1_FIGURE_END_CLOSED);
        }
        let adv = if glyph_advances.is_null() {
            (sfnt.glyph_metrics(gid).advance_width as f32) * scale
        } else {
            // SAFETY: Caller menjamin `glyph_advances` readable sepanjang `glyph_count` bila non-null.
            unsafe { *glyph_advances.add(i) }
        };
        pen_x += adv;
    }
    S_OK
}

pub(super) extern "win64" fn dw_face_get_recommended_rendering_mode(
    _this: u64,
    _em_size: f32,
    _ppdip: f32,
    _measuring_mode: u32,
    _params: u64,
    mode_out: *mut u32,
) -> u32 {
    if mode_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `mode_out` non-null writable 4 byte.
    unsafe { mode_out.write(DWRITE_RENDERING_MODE_NATURAL) };
    S_OK
}

pub(super) extern "win64" fn dw_face_get_gdi_compatible_metrics(
    this: u64,
    _em_size: f32,
    _ppdip: f32,
    _transform: *const DWriteMatrix,
    metrics_out: *mut DWriteFontMetrics,
) -> u32 {
    if metrics_out.is_null() {
        return E_POINTER;
    }
    dw_font_get_metrics(this, metrics_out);
    S_OK
}

pub(super) extern "win64" fn dw_face_get_gdi_compatible_glyph_metrics(
    this: u64,
    _em_size: f32,
    _ppdip: f32,
    _transform: *const DWriteMatrix,
    _use_gdi_natural: i32,
    glyph_indices: *const u16,
    glyph_count: u32,
    metrics_out: *mut DWriteGlyphMetrics,
    is_sideways: i32,
) -> u32 {
    dw_face_get_design_glyph_metrics(this, glyph_indices, glyph_count, metrics_out, is_sideways)
}

// --- IDWriteFontFile / IDWriteLocalFontFileLoader / IDWriteFontFileStream ---

pub(super) extern "win64" fn dw_file_get_ref_key(
    this: u64,
    key_out: *mut u64,
    key_size_out: *mut u32,
) -> u32 {
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::FontFile { font, custom_key, .. } = &obj.payload
    {
        let slice: &[u8] = match custom_key {
            Some(k) => k.as_slice(),
            None => font.ref_key_bytes.as_slice(),
        };
        write_out_u64(key_out, u64::try_from(slice.as_ptr().addr()).unwrap_or(0));
        if !key_size_out.is_null() {
            // SAFETY: `key_size_out` non-null writable 4 byte.
            unsafe { key_size_out.write(u32::try_from(slice.len()).unwrap_or(0)) };
        }
        return S_OK;
    }
    let slice = state_ref().system_font.ref_key_bytes.as_slice();
    write_out_u64(key_out, u64::try_from(slice.as_ptr().addr()).unwrap_or(0));
    if !key_size_out.is_null() {
        // SAFETY: `key_size_out` non-null writable 4 byte.
        unsafe { key_size_out.write(u32::try_from(slice.len()).unwrap_or(0)) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_file_get_loader(this: u64, pp_loader: *mut u64) -> u32 {
    if !write_out_u64(pp_loader, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::FontFile { custom_loader, font, .. } = &obj.payload
    {
        if *custom_loader != 0 {
            com_external_add_ref(*custom_loader);
            write_out_u64(pp_loader, *custom_loader);
            return S_OK;
        }
        if font.is_custom {
            let loader = alloc_com_obj(
                s.vtbls.memory_loader.as_ptr(),
                ComPayload::MemoryLoader(Arc::clone(font)),
            );
            write_out_u64(pp_loader, loader);
            return S_OK;
        }
        if !Arc::ptr_eq(font, &s.system_font) {
            let loader = alloc_com_obj(
                s.vtbls.loader.as_ptr(),
                ComPayload::LocalLoaderFor(Arc::clone(font)),
            );
            write_out_u64(pp_loader, loader);
            return S_OK;
        }
    }
    write_out_u64(pp_loader, addr_of_static_obj(&s.loader));
    S_OK
}

pub(super) extern "win64" fn dw_file_analyze(
    this: u64,
    is_supported: *mut i32,
    file_type: *mut u32,
    face_type: *mut u32,
    num_faces: *mut u32,
) -> u32 {
    let ok = font_record_from_obj(this).sfnt().is_some();
    if !is_supported.is_null() {
        // SAFETY: `is_supported` non-null writable 4 byte.
        unsafe { is_supported.write(i32::from(ok)) };
    }
    if !file_type.is_null() {
        // SAFETY: `file_type` non-null writable 4 byte.
        unsafe { file_type.write(DWRITE_FONT_FILE_TYPE_TRUETYPE) };
    }
    if !face_type.is_null() {
        // SAFETY: `face_type` non-null writable 4 byte.
        unsafe { face_type.write(DWRITE_FONT_FACE_TYPE_TRUETYPE) };
    }
    if !num_faces.is_null() {
        // SAFETY: `num_faces` non-null writable 4 byte.
        unsafe { num_faces.write(u32::from(ok)) };
    }
    S_OK
}

pub(super) extern "win64" fn dw_loader_create_stream(
    this: u64,
    _key: *const u8,
    _key_size: u32,
    pp_stream: *mut u64,
) -> u32 {
    if !write_out_u64(pp_stream, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::MemoryLoader(rec) | ComPayload::LocalLoaderFor(rec) = &obj.payload
    {
        let stream = alloc_com_obj(s.vtbls.stream.as_ptr(), ComPayload::Stream(Arc::clone(rec)));
        write_out_u64(pp_stream, stream);
        return S_OK;
    }
    write_out_u64(pp_stream, addr_of_static_obj(&s.stream));
    S_OK
}

pub(super) extern "win64" fn dw_local_loader_get_path_len(
    this: u64,
    key: *const u8,
    key_size: u32,
    len_out: *mut u32,
) -> u32 {
    if len_out.is_null() {
        return E_POINTER;
    }
    if !key.is_null() && key_size >= 4 && (key_size & 1) == 0 {
        // Key lokal menyimpan UTF-16LE NUL-terminated path jika cocok formatnya.
        let units = usize::try_from(key_size / 2).unwrap_or(0);
        // SAFETY: `key` non-null sepanjang `key_size` byte.
        let bytes = unsafe { core::slice::from_raw_parts(key, usize::try_from(key_size).unwrap_or(0)) };
        if units >= 2 && bytes[bytes.len() - 2] == 0 && bytes[bytes.len() - 1] == 0 {
            let path_len = u32::try_from(units.saturating_sub(1)).unwrap_or(0);
            // SAFETY: `len_out` non-null writable 4 byte.
            unsafe { len_out.write(path_len) };
            return S_OK;
        }
    }
    let path_len = if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::LocalLoaderFor(rec) = &obj.payload
    {
        u32::try_from(rec.win_path_utf16.len()).unwrap_or(0)
    } else {
        u32::try_from(state_ref().system_font.win_path_utf16.len()).unwrap_or(0)
    };
    // SAFETY: `len_out` non-null writable 4 byte.
    unsafe { len_out.write(path_len) };
    S_OK
}

pub(super) extern "win64" fn dw_local_loader_get_path(
    this: u64,
    key: *const u8,
    key_size: u32,
    buf: *mut u16,
    buf_size: u32,
) -> u32 {
    if !key.is_null() && key_size >= 4 && (key_size & 1) == 0 {
        let len_b = usize::try_from(key_size).unwrap_or(0);
        // SAFETY: `key` non-null sepanjang `key_size` byte.
        let bytes = unsafe { core::slice::from_raw_parts(key, len_b) };
        if bytes.len() >= 4 && bytes[bytes.len() - 2] == 0 && bytes[bytes.len() - 1] == 0 {
            let mut u16s = Vec::with_capacity(bytes.len() / 2 - 1);
            for chunk in bytes[..bytes.len() - 2].as_chunks::<2>().0 {
                u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            return copy_utf16_out(&u16s, buf, buf_size);
        }
    }
    if let Some(obj) = com_obj_from_addr(this)
        && let ComPayload::LocalLoaderFor(rec) = &obj.payload
    {
        return copy_utf16_out(&rec.win_path_utf16, buf, buf_size);
    }
    copy_utf16_out(&state_ref().system_font.win_path_utf16, buf, buf_size)
}

pub(super) extern "win64" fn dw_local_loader_get_last_write_time(
    _this: u64,
    _key: *const u8,
    _key_size: u32,
    time_out: *mut u64,
) -> u32 {
    if !write_out_u64(time_out, 0) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_stream_read_fragment(
    this: u64,
    fragment_start: *mut u64,
    file_offset: u64,
    fragment_size: u64,
    fragment_ctx: *mut u64,
) -> u32 {
    write_out_u64(fragment_ctx, 0);
    let font = font_record_from_obj(this);
    let Ok(off) = usize::try_from(file_offset) else {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    };
    let Ok(sz) = usize::try_from(fragment_size) else {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    };
    let Some(end) = off.checked_add(sz) else {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    };
    if end > font.bytes.len() {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    }
    // SAFETY: `off <= font.bytes.len()` telah divalidasi di atas; `Arc` ditahan pada `fragment_ctx`.
    let ptr = unsafe { font.bytes.as_ptr().add(off) };
    write_out_u64(fragment_start, u64::try_from(ptr.addr()).unwrap_or(0));
    let raw_ctx = Arc::into_raw(font);
    write_out_u64(fragment_ctx, u64::try_from(raw_ctx.addr()).unwrap_or(0));
    S_OK
}

pub(super) extern "win64" fn dw_stream_release_fragment(_this: u64, ctx: u64) {
    if ctx == 0 {
        return;
    }
    let ptr = core::ptr::with_exposed_provenance::<FontRecord>(usize::try_from(ctx).unwrap_or(0));
    // SAFETY: `ctx` dihasilkan oleh `Arc::into_raw` pada `dw_stream_read_fragment`.
    unsafe { drop(Arc::from_raw(ptr)) };
}

pub(super) extern "win64" fn dw_stream_get_file_size(this: u64, file_size: *mut u64) -> u32 {
    let len = u64::try_from(font_record_from_obj(this).bytes.len()).unwrap_or(0);
    if !write_out_u64(file_size, len) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_stream_get_last_write_time(_this: u64, last_write_time: *mut u64) -> u32 {
    if !write_out_u64(last_write_time, 0) {
        return E_POINTER;
    }
    S_OK
}

// --- IDWriteRenderingParams ---

