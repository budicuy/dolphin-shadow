// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `IDWriteFactory` (koleksi font, loader kustom, rendering params, glyph run analysis).

use super::*;

pub(super) extern "win64" fn dw_factory_get_sys_collection(
    _this: u64,
    pp_collection: *mut u64,
    _check_for_updates: i32,
) -> u32 {
    if !write_out_u64(pp_collection, addr_of_static_obj(&state_ref().collection)) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_factory_create_custom_collection(
    this: u64,
    collection_loader: u64,
    key: *const u8,
    key_size: u32,
    pp_collection: *mut u64,
) -> u32 {
    if !write_out_u64(pp_collection, 0) {
        return E_POINTER;
    }
    if collection_loader == 0 {
        return E_INVALIDARG;
    }
    let mut enumerator = 0u64;
    // SAFETY: `collection_loader` adalah COM `IDWriteFontCollectionLoader*` dari caller Win64;
    // slot 3 = `CreateEnumeratorFromKey`.
    let hr = unsafe {
        let vtbl = *(collection_loader as *const *const usize);
        let create_enum: extern "win64" fn(u64, u64, *const u8, u32, *mut u64) -> u32 =
            core::mem::transmute(*vtbl.add(3));
        create_enum(collection_loader, this, key, key_size, &mut enumerator)
    };
    if hr != S_OK || enumerator == 0 {
        return if hr != S_OK { hr } else { E_FAIL };
    }

    let mut fonts: Vec<Arc<FontRecord>> = Vec::new();
    for _ in 0..MAX_CUSTOM_COLLECTION_FILES {
        let mut has_current = 0i32;
        // SAFETY: `enumerator` adalah COM `IDWriteFontFileEnumerator*`; slot 3 = `MoveNext`.
        let hr_next = unsafe {
            let vtbl = *(enumerator as *const *const usize);
            let move_next: extern "win64" fn(u64, *mut i32) -> u32 =
                core::mem::transmute(*vtbl.add(3));
            move_next(enumerator, &mut has_current)
        };
        if hr_next != S_OK || has_current == 0 {
            break;
        }
        let mut file_ptr = 0u64;
        // SAFETY: `enumerator` adalah COM `IDWriteFontFileEnumerator*`; slot 4 = `GetCurrentFontFile`.
        let hr_cur = unsafe {
            let vtbl = *(enumerator as *const *const usize);
            let get_cur: extern "win64" fn(u64, *mut u64) -> u32 =
                core::mem::transmute(*vtbl.add(4));
            get_cur(enumerator, &mut file_ptr)
        };
        if hr_cur == S_OK && file_ptr != 0 {
            let rec = font_record_from_obj(file_ptr);
            if !rec.bytes.is_empty() {
                fonts.push(rec);
            }
            com_external_release(file_ptr);
        }
    }
    com_external_release(enumerator);

    let s = state_ref();
    let coll = alloc_com_obj(s.vtbls.collection.as_ptr(), ComPayload::Collection(fonts));
    write_out_u64(pp_collection, coll);
    S_OK
}

fn read_utf16_path(ptr: *const u16) -> alloc::string::String {
    if ptr.is_null() {
        return alloc::string::String::new();
    }
    let mut units = Vec::new();
    for i in 0..1024usize {
        // SAFETY: Membaca string UTF-16 NUL-terminated Win64 dibatasi maksimal 1024 unit.
        let u = unsafe { *ptr.add(i) };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    alloc::string::String::from_utf16_lossy(&units)
}

pub(super) extern "win64" fn dw_factory_create_font_file_reference(
    _this: u64,
    file_path: *const u16,
    _last_write_time: *const u64,
    pp_font_file: *mut u64,
) -> u32 {
    if !write_out_u64(pp_font_file, 0) {
        return E_POINTER;
    }
    if file_path.is_null() {
        return E_INVALIDARG;
    }
    let win_path = read_utf16_path(file_path);
    let s = state_ref();
    let loaded = crate::win32::kernel32::with_resolved_guest_path(&win_path, read_host_file).flatten();
    let font = match loaded {
        Some(bytes) if SfntFont::parse(&bytes).is_some() => {
            Arc::new(FontRecord::new(bytes, &win_path))
        }
        _ => Arc::clone(&s.system_font),
    };
    let obj = alloc_com_obj(
        s.vtbls.font_file.as_ptr(),
        ComPayload::FontFile { font, custom_key: None, custom_loader: 0 },
    );
    write_out_u64(pp_font_file, obj);
    S_OK
}

fn read_stream_from_loader(loader: u64, key: *const u8, key_size: u32) -> Option<Vec<u8>> {
    if loader == 0 {
        return None;
    }
    let mut stream = 0u64;
    // SAFETY: `loader` adalah COM `IDWriteFontFileLoader*` valid; slot 3 = `CreateStreamFromKey`.
    let hr = unsafe {
        let vtbl = *(loader as *const *const usize);
        let create_stream: extern "win64" fn(u64, *const u8, u32, *mut u64) -> u32 =
            core::mem::transmute(*vtbl.add(3));
        create_stream(loader, key, key_size, &mut stream)
    };
    if hr != S_OK || stream == 0 {
        return None;
    }

    let mut file_size = 0u64;
    // SAFETY: `stream` adalah COM `IDWriteFontFileStream*` valid; slot 5 = `GetFileSize`.
    let hr_sz = unsafe {
        let vtbl = *(stream as *const *const usize);
        let get_sz: extern "win64" fn(u64, *mut u64) -> u32 = core::mem::transmute(*vtbl.add(5));
        get_sz(stream, &mut file_size)
    };
    if hr_sz != S_OK || file_size == 0 || file_size > MAX_FONT_BYTES {
        com_external_release(stream);
        return None;
    }
    let Ok(len) = usize::try_from(file_size) else {
        com_external_release(stream);
        return None;
    };

    let mut frag_start = 0u64;
    let mut frag_ctx = 0u64;
    // SAFETY: `stream` adalah COM `IDWriteFontFileStream*` valid; slot 3 = `ReadFileFragment`.
    let hr_rd = unsafe {
        let vtbl = *(stream as *const *const usize);
        let read_frag: extern "win64" fn(u64, *mut u64, u64, u64, *mut u64) -> u32 =
            core::mem::transmute(*vtbl.add(3));
        read_frag(stream, &mut frag_start, 0, file_size, &mut frag_ctx)
    };
    let out = if hr_rd == S_OK && frag_start != 0 {
        let ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(frag_start).unwrap_or(0));
        // SAFETY: `ReadFileFragment` mengembalikan `S_OK` dan menjamin `len` byte terbaca sampai `ReleaseFileFragment`.
        let copied = unsafe { core::slice::from_raw_parts(ptr, len) }.to_vec();
        // SAFETY: `stream` adalah COM `IDWriteFontFileStream*` valid; slot 4 = `ReleaseFileFragment`.
        unsafe {
            let vtbl = *(stream as *const *const usize);
            let rel_frag: extern "win64" fn(u64, u64) = core::mem::transmute(*vtbl.add(4));
            rel_frag(stream, frag_ctx);
        }
        Some(copied)
    } else {
        None
    };
    com_external_release(stream);
    out
}

pub(super) extern "win64" fn dw_factory_create_custom_font_file_reference(
    _this: u64,
    key: *const u8,
    key_size: u32,
    font_file_loader: u64,
    pp_font_file: *mut u64,
) -> u32 {
    if !write_out_u64(pp_font_file, 0) {
        return E_POINTER;
    }
    if font_file_loader == 0 {
        return E_INVALIDARG;
    }
    let key_vec = if !key.is_null() && key_size > 0 && key_size <= 4096 {
        let n = usize::try_from(key_size).unwrap_or(0);
        // SAFETY: Caller Win64 menjamin `key` readable sebesar `key_size` byte.
        Some(unsafe { core::slice::from_raw_parts(key, n) }.to_vec())
    } else {
        None
    };
    let s = state_ref();
    let font = match read_stream_from_loader(font_file_loader, key, key_size) {
        Some(bytes) if SfntFont::parse(&bytes).is_some() => Arc::new(FontRecord::new_custom(bytes)),
        _ => Arc::clone(&s.system_font),
    };
    com_external_add_ref(font_file_loader);
    let obj = alloc_com_obj(
        s.vtbls.font_file.as_ptr(),
        ComPayload::FontFile { font, custom_key: key_vec, custom_loader: font_file_loader },
    );
    write_out_u64(pp_font_file, obj);
    S_OK
}

pub(super) extern "win64" fn dw_factory_create_font_face(
    _this: u64,
    _face_type: u32,
    num_files: u32,
    font_files: *const u64,
    _face_index: u32,
    _simulations: u32,
    pp_face: *mut u64,
) -> u32 {
    if !write_out_u64(pp_face, 0) {
        return E_POINTER;
    }
    if num_files == 0 || font_files.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `font_files` non-null dan memiliki minimal `num_files >= 1` elemen `IDWriteFontFile*`.
    let first_file = unsafe { *font_files };
    let font = font_record_from_obj(first_file);
    let s = state_ref();
    let face = alloc_com_obj(s.vtbls.font_face.as_ptr(), ComPayload::FontFace(font));
    write_out_u64(pp_face, face);
    S_OK
}

pub(super) extern "win64" fn dw_factory_create_rendering_params(_this: u64, pp_params: *mut u64) -> u32 {
    if !write_out_u64(pp_params, addr_of_static_obj(&state_ref().default_params)) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_factory_create_monitor_rendering_params(
    _this: u64,
    _monitor: u64,
    pp_params: *mut u64,
) -> u32 {
    if !write_out_u64(pp_params, addr_of_static_obj(&state_ref().default_params)) {
        return E_POINTER;
    }
    S_OK
}

pub(super) extern "win64" fn dw_factory_create_custom_rendering_params(
    _this: u64,
    gamma: f32,
    enhanced_contrast: f32,
    cleartype_level: f32,
    pixel_geometry: u32,
    rendering_mode: u32,
    pp_params: *mut u64,
) -> u32 {
    if !write_out_u64(pp_params, 0) {
        return E_POINTER;
    }
    let s = state_ref();
    let obj = alloc_com_obj(
        s.vtbls.rendering_params.as_ptr(),
        ComPayload::RenderingParams(RenderingParamsData {
            gamma,
            enhanced_contrast,
            cleartype_level,
            pixel_geometry,
            rendering_mode,
        }),
    );
    write_out_u64(pp_params, obj);
    S_OK
}

pub(super) extern "win64" fn dw_factory_create_glyph_run_analysis(
    _this: u64,
    glyph_run_ptr: *const DWriteGlyphRun,
    pixels_per_dip: f32,
    transform_ptr: *const DWriteMatrix,
    _rendering_mode: u32,
    _measuring_mode: u32,
    baseline_origin_x: f32,
    baseline_origin_y: f32,
    pp_analysis: *mut u64,
) -> u32 {
    if !write_out_u64(pp_analysis, 0) {
        return E_POINTER;
    }
    if glyph_run_ptr.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `glyph_run_ptr` non-null menunjuk struct `DWRITE_GLYPH_RUN` 48 byte dari caller Win64.
    let run = unsafe { core::ptr::read_unaligned(glyph_run_ptr) };
    let font = font_record_from_obj(run.font_face);
    let transform = if transform_ptr.is_null() {
        None
    } else {
        // SAFETY: `transform_ptr` non-null menunjuk `DWRITE_MATRIX` 24 byte dari caller Win64.
        let m = unsafe { core::ptr::read_unaligned(transform_ptr) };
        Some(AffineTransform2D {
            m11: m.m11,
            m12: m.m12,
            m21: m.m21,
            m22: m.m22,
            dx: m.dx,
            dy: m.dy,
        })
    };

    let raster = if let Some(sfnt) = font.sfnt()
        && run.glyph_count > 0
        && !run.glyph_indices.is_null()
    {
        let count = usize::try_from(run.glyph_count).unwrap_or(0).min(4096);
        let fm = sfnt.font_metrics();
        let design_to_dip =
            if fm.units_per_em > 0 { run.font_em_size / f32::from(fm.units_per_em) } else { 0.0 };
        let mut items = Vec::with_capacity(count);
        let mut pen_x = 0.0f32;
        for i in 0..count {
            // SAFETY: Caller menjamin `glyph_indices` readable sepanjang `glyph_count`.
            let gid = unsafe { *run.glyph_indices.add(i) };
            let (ox, oy) = if run.glyph_offsets.is_null() {
                (0.0f32, 0.0f32)
            } else {
                // SAFETY: Caller menjamin `glyph_offsets` readable sepanjang `glyph_count` bila non-null.
                let off = unsafe { core::ptr::read_unaligned(run.glyph_offsets.add(i)) };
                (off.advance_offset, off.ascender_offset)
            };
            items.push(GlyphRunItem { glyph_id: gid, origin_x: pen_x + ox, origin_y: oy });
            let adv = if run.glyph_advances.is_null() {
                (sfnt.glyph_metrics(gid).advance_width as f32) * design_to_dip
            } else {
                // SAFETY: Caller menjamin `glyph_advances` readable sepanjang `glyph_count` bila non-null.
                unsafe { *run.glyph_advances.add(i) }
            };
            pen_x += adv;
        }
        rasterize_glyph_run(
            &sfnt,
            run.font_em_size,
            pixels_per_dip,
            transform,
            baseline_origin_x,
            baseline_origin_y,
            &items,
        )
    } else {
        RasterizedGlyphRun { left: 0, top: 0, right: 0, bottom: 0, alpha: Vec::new() }
    };

    let s = state_ref();
    let obj = alloc_com_obj(s.vtbls.glyph_run_analysis.as_ptr(), ComPayload::GlyphRunAnalysis(raster));
    write_out_u64(pp_analysis, obj);
    S_OK
}

// --- IDWriteFontCollection ---

