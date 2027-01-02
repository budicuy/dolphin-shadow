// Copyright (c) budicuy by dolphin developer 2026
//! Unit test COM DirectWrite, custom MemoryLoader, dan validitas PE64 stub `dwrite_module_handle`.

use super::*;

#[test]
fn dwrite_system_collection_exposes_real_ttf_font_stream() {
    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);
    assert_ne!(factory, 0);

    let mut coll = 0u64;
    assert_eq!(dw_factory_get_sys_collection(factory, &mut coll, 0), S_OK);
    assert_ne!(coll, 0);
    let count = dw_coll_get_family_count(coll);
    assert_eq!(count, 1, "expected at least one Linux system TTF font");

    let mut idx = 99u32;
    let mut exists = 0i32;
    assert_eq!(dw_coll_find_family(coll, core::ptr::null(), &mut idx, &mut exists), S_OK);
    assert_eq!(idx, 0);
    assert_eq!(exists, 1);

    let mut fam = 0u64;
    assert_eq!(dw_coll_get_family(coll, 0, &mut fam), S_OK);
    let mut font = 0u64;
    assert_eq!(dw_family_get_first_matching_font(fam, 400, 5, 0, &mut font), S_OK);
    let mut face = 0u64;
    assert_eq!(dw_font_create_font_face(font, &mut face), S_OK);
    let mut nfiles = 0u32;
    assert_eq!(dw_face_get_files(face, &mut nfiles, core::ptr::null_mut()), S_OK);
    assert_eq!(nfiles, 1);
    let mut file = 0u64;
    assert_eq!(dw_face_get_files(face, &mut nfiles, &mut file), S_OK);
    let mut loader = 0u64;
    assert_eq!(dw_file_get_loader(file, &mut loader), S_OK);
    let mut stream = 0u64;
    assert_eq!(dw_loader_create_stream(loader, core::ptr::null(), 0, &mut stream), S_OK);
    let mut file_size = 0u64;
    assert_eq!(dw_stream_get_file_size(stream, &mut file_size), S_OK);
    assert!(file_size > 1024);

    let mut frag = 0u64;
    let mut ctx = 0u64;
    assert_eq!(dw_stream_read_fragment(stream, &mut frag, 0, 4, &mut ctx), S_OK);
    assert_ne!(frag, 0);
    dw_stream_release_fragment(stream, ctx);
    let mut names = 0u64;
    assert_eq!(dw_family_get_family_names(fam, &mut names), S_OK);
    let mut slen = 0u32;
    assert_eq!(dw_strings_get_string_len(names, 0, &mut slen), S_OK);
    assert_eq!(slen, u32::try_from(FAMILY_NAME_UTF16.len()).unwrap_or(0));
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TestRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TestGlyphMetrics {
    left_side_bearing: i32,
    advance_width: u32,
    right_side_bearing: i32,
    top_side_bearing: i32,
    advance_height: u32,
    bottom_side_bearing: i32,
    vertical_origin_y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TestGlyphRun {
    font_face: u64,
    font_em_size: f32,
    glyph_count: u32,
    glyph_indices: *const u16,
    glyph_advances: *const f32,
    glyph_offsets: *const u8,
    is_sideways: i32,
    bidi_level: u32,
}

fn vtbl_slot(obj: u64, idx: usize) -> usize {
    // SAFETY: `obj` adalah pointer COM valid dengan vtable di offset 0.
    unsafe {
        let vtbl = *(obj as *const *const usize);
        *vtbl.add(idx)
    }
}

#[test]
fn dwrite_local_font_file_loader_exposes_windows_fonts_path() {
    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);
    let mut coll = 0u64;
    assert_eq!(dw_factory_get_sys_collection(factory, &mut coll, 0), S_OK);
    let mut fam = 0u64;
    assert_eq!(dw_coll_get_family(coll, 0, &mut fam), S_OK);
    let mut font = 0u64;
    assert_eq!(dw_family_get_font(fam, 0, &mut font), S_OK);
    let mut face = 0u64;
    assert_eq!(dw_font_create_font_face(font, &mut face), S_OK);
    let mut nfiles = 1u32;
    let mut file = 0u64;
    assert_eq!(dw_face_get_files(face, &mut nfiles, &mut file), S_OK);
    let mut loader = 0u64;
    assert_eq!(dw_file_get_loader(file, &mut loader), S_OK);

    let iid_local: [u8; 16] = [
        0xEC, 0xF3, 0xD9, 0xB2, 0xFE, 0xC9, 0x11, 0x4A, 0xA2, 0xEC, 0xD8, 0x62, 0x08, 0xF7,
        0xC0, 0xA2,
    ];
    // SAFETY: Memanggil vtable slot 0 (QueryInterface) pada COM loader valid.
    let qi: extern "win64" fn(u64, *const u8, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(loader, 0)) };
    let mut local_loader = 0u64;
    assert_eq!(qi(loader, iid_local.as_ptr(), &mut local_loader), S_OK);
    assert_ne!(local_loader, 0);

    let mut key = 0u64;
    let mut key_sz = 0u32;
    assert_eq!(dw_file_get_ref_key(file, &mut key, &mut key_sz), S_OK);

    // SAFETY: Slot 4 = GetFilePathLengthFromKey, slot 5 = GetFilePathFromKey.
    let get_len: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(local_loader, 4)) };
    // SAFETY: Slot 5 = GetFilePathFromKey.
    let get_path: extern "win64" fn(u64, *const u8, u32, *mut u16, u32) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(local_loader, 5)) };

    let mut path_len = 0u32;
    assert_eq!(get_len(local_loader, key as *const u8, key_sz, &mut path_len), S_OK);
    assert!(path_len >= 18);
    let mut buf = alloc::vec![0u16; usize::try_from(path_len).unwrap_or(0) + 1];
    assert_eq!(
        get_path(
            local_loader,
            key as *const u8,
            key_sz,
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).unwrap_or(0),
        ),
        S_OK
    );
    let ascii: alloc::string::String = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| char::from_u32(u32::from(c)).unwrap_or('?'))
        .collect();
    assert!(ascii.starts_with(r"C:\windows\Fonts\"), "path tidak valid: {ascii}");
    assert!(ascii.ends_with(".ttf"), "path harus berakhiran .ttf: {ascii}");
}

#[test]
fn dwrite_font_face_exposes_sfnt_tables_cmap_and_glyph_metrics() {
    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);
    let mut coll = 0u64;
    assert_eq!(dw_factory_get_sys_collection(factory, &mut coll, 0), S_OK);
    let mut fam = 0u64;
    assert_eq!(dw_coll_get_family(coll, 0, &mut fam), S_OK);
    let mut font = 0u64;
    assert_eq!(dw_family_get_font(fam, 0, &mut font), S_OK);
    let mut face = 0u64;
    assert_eq!(dw_font_create_font_face(font, &mut face), S_OK);

    let mut tbl_ptr = 0u64;
    let mut tbl_sz = 0u32;
    let mut tbl_ctx = 0u64;
    let mut exists = 0i32;
    let head_tag = u32::from_le_bytes(*b"head");
    assert_eq!(
        dw_face_try_get_font_table(
            face,
            head_tag,
            &mut tbl_ptr,
            &mut tbl_sz,
            &mut tbl_ctx,
            &mut exists,
        ),
        S_OK
    );
    assert_eq!(exists, 1);
    assert!(tbl_sz >= 54);
    assert_ne!(tbl_ptr, 0);
    dw_face_release_font_table(face, tbl_ctx);

    // SAFETY: Slot 9 adalah GetGlyphCount pada IDWriteFontFace valid.
    let get_glyph_count: extern "win64" fn(u64) -> u16 =
        unsafe { core::mem::transmute(vtbl_slot(face, 9)) };
    assert!(get_glyph_count(face) > 256);

    // SAFETY: Slot 11 adalah GetGlyphIndices pada IDWriteFontFace valid.
    let get_indices: extern "win64" fn(u64, *const u32, u32, *mut u16) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(face, 11)) };
    let cps = [u32::from(b'H'), u32::from(b'i')];
    let mut gids = [0u16; 2];
    assert_eq!(get_indices(face, cps.as_ptr(), 2, gids.as_mut_ptr()), S_OK);
    assert_ne!(gids[0], 0);
    assert_ne!(gids[1], 0);
    assert_ne!(gids[0], gids[1]);

    // SAFETY: Slot 10 adalah GetDesignGlyphMetrics pada IDWriteFontFace valid.
    let get_gmetrics: extern "win64" fn(u64, *const u16, u32, *mut TestGlyphMetrics, i32) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(face, 10)) };
    let mut gmetrics = [TestGlyphMetrics::default(); 2];
    assert_eq!(get_gmetrics(face, gids.as_ptr(), 2, gmetrics.as_mut_ptr(), 0), S_OK);
    assert!(gmetrics[0].advance_width > 0);
    assert!(gmetrics[0].advance_height > 0);
}

#[test]
fn dwrite_factory_register_loaders_and_glyph_run_analysis_rasterize_text() {
    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);

    // SAFETY: Memanggil vtable IDWriteFactory valid.
    let reg_coll: extern "win64" fn(u64, u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(factory, 5)) };
    // SAFETY: Slot 13 adalah RegisterFontFileLoader pada IDWriteFactory valid.
    let reg_file: extern "win64" fn(u64, u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(factory, 13)) };
    assert_eq!(reg_coll(factory, 0x1000), S_OK);
    assert_eq!(reg_file(factory, 0x1000), S_OK);

    // SAFETY: Slot 10 adalah CreateRenderingParams pada IDWriteFactory valid.
    let create_rp: extern "win64" fn(u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(factory, 10)) };
    let mut rp = 0u64;
    assert_eq!(create_rp(factory, &mut rp), S_OK);
    assert_ne!(rp, 0);

    let mut coll = 0u64;
    assert_eq!(dw_factory_get_sys_collection(factory, &mut coll, 0), S_OK);
    let mut fam = 0u64;
    assert_eq!(dw_coll_get_family(coll, 0, &mut fam), S_OK);
    let mut font = 0u64;
    assert_eq!(dw_family_get_font(fam, 0, &mut font), S_OK);
    let mut face = 0u64;
    assert_eq!(dw_font_create_font_face(font, &mut face), S_OK);
    // SAFETY: Slot 11 adalah GetGlyphIndices pada IDWriteFontFace valid.
    let get_indices: extern "win64" fn(u64, *const u32, u32, *mut u16) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(face, 11)) };
    let cp_h = u32::from(b'H');
    let mut gid_h = 0u16;
    assert_eq!(get_indices(face, &cp_h, 1, &mut gid_h), S_OK);

    let run = TestGlyphRun {
        font_face: face,
        font_em_size: 32.0,
        glyph_count: 1,
        glyph_indices: &gid_h,
        glyph_advances: core::ptr::null(),
        glyph_offsets: core::ptr::null(),
        is_sideways: 0,
        bidi_level: 0,
    };
    // SAFETY: Slot 23 adalah CreateGlyphRunAnalysis pada IDWriteFactory valid.
    let create_gra: extern "win64" fn(
        u64,
        *const TestGlyphRun,
        f32,
        *const u8,
        u32,
        u32,
        f32,
        f32,
        *mut u64,
    ) -> u32 = unsafe { core::mem::transmute(vtbl_slot(factory, 23)) };
    let mut analysis = 0u64;
    assert_eq!(
        create_gra(factory, &run, 1.0, core::ptr::null(), 4, 0, 0.0, 0.0, &mut analysis),
        S_OK
    );
    assert_ne!(analysis, 0);

    // SAFETY: `analysis` adalah COM IDWriteGlyphRunAnalysis valid.
    let get_bounds: extern "win64" fn(u64, u32, *mut TestRect) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(analysis, 3)) };
    // SAFETY: Slot 4 adalah CreateAlphaTexture.
    let create_tex: extern "win64" fn(u64, u32, *const TestRect, *mut u8, u32) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(analysis, 4)) };
    // SAFETY: Slot 2 adalah Release.
    let release: extern "win64" fn(u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(analysis, 2)) };

    let mut rect = TestRect::default();
    assert_eq!(get_bounds(analysis, 0, &mut rect), S_OK);
    let w = usize::try_from(rect.right - rect.left).unwrap_or(0);
    let h = usize::try_from(rect.bottom - rect.top).unwrap_or(0);
    assert!(w >= 10 && h >= 14, "bounds terlalu kecil: {w}x{h}");

    let mut a1 = alloc::vec![0u8; w * h];
    assert_eq!(
        create_tex(analysis, 0, &rect, a1.as_mut_ptr(), u32::try_from(a1.len()).unwrap_or(0)),
        S_OK
    );
    assert!(a1.iter().any(|&v| v >= 200), "harus ada piksel solid");
    assert!(a1.contains(&0), "harus ada piksel transparan");

    let mut a3 = alloc::vec![0u8; w * h * 3];
    assert_eq!(
        create_tex(analysis, 1, &rect, a3.as_mut_ptr(), u32::try_from(a3.len()).unwrap_or(0)),
        S_OK
    );
    assert_eq!(a3[0], a1[0]);
    assert_eq!(a3[1], a1[0]);
    assert_eq!(a3[2], a1[0]);

    let mut tiny = [0u8; 1];
    assert_ne!(create_tex(analysis, 0, &rect, tiny.as_mut_ptr(), 1), S_OK);

    assert_eq!(release(analysis), 0);
}

#[repr(C)]
struct MockSink {
    vtbl: *const usize,
    begins: u32,
    lines: u32,
    beziers: u32,
    ends: u32,
}

extern "win64" fn mock_sink_qi(_this: u64, _iid: *const u8, ppv: *mut u64) -> u32 {
    write_out_u64(ppv, 0);
    E_NOINTERFACE
}
extern "win64" fn mock_sink_add_rel(_this: u64) -> u32 {
    1
}
extern "win64" fn mock_sink_set_u32(_this: u64, _val: u32) {}
extern "win64" fn mock_sink_begin_figure(this: u64, _pt: u64, _begin: u32) {
    // SAFETY: `this` menunjuk `MockSink` lokal pada stack test.
    unsafe { (*(this as *mut MockSink)).begins += 1 };
}
extern "win64" fn mock_sink_add_lines(this: u64, _pts: *const u8, count: u32) {
    // SAFETY: `this` menunjuk `MockSink` lokal pada stack test.
    unsafe { (*(this as *mut MockSink)).lines += count };
}
extern "win64" fn mock_sink_add_beziers(this: u64, _b: *const u8, count: u32) {
    // SAFETY: `this` menunjuk `MockSink` lokal pada stack test.
    unsafe { (*(this as *mut MockSink)).beziers += count };
}
extern "win64" fn mock_sink_end_figure(this: u64, _end: u32) {
    // SAFETY: `this` menunjuk `MockSink` lokal pada stack test.
    unsafe { (*(this as *mut MockSink)).ends += 1 };
}
extern "win64" fn mock_sink_close(_this: u64) -> u32 {
    S_OK
}

#[test]
fn dwrite_font_face_get_glyph_run_outline_emits_sink_figures() {
    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);
    let mut coll = 0u64;
    assert_eq!(dw_factory_get_sys_collection(factory, &mut coll, 0), S_OK);
    let mut fam = 0u64;
    assert_eq!(dw_coll_get_family(coll, 0, &mut fam), S_OK);
    let mut font = 0u64;
    assert_eq!(dw_family_get_font(fam, 0, &mut font), S_OK);
    let mut face = 0u64;
    assert_eq!(dw_font_create_font_face(font, &mut face), S_OK);

    // SAFETY: Slot 11 = GetGlyphIndices.
    let get_indices: extern "win64" fn(u64, *const u32, u32, *mut u16) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(face, 11)) };
    // SAFETY: Slot 14 = GetGlyphRunOutline.
    let get_outline: extern "win64" fn(
        u64,
        f32,
        *const u16,
        *const f32,
        *const u8,
        u32,
        i32,
        i32,
        u64,
    ) -> u32 = unsafe { core::mem::transmute(vtbl_slot(face, 14)) };

    let cp_o = u32::from(b'O');
    let mut gid_o = 0u16;
    assert_eq!(get_indices(face, &cp_o, 1, &mut gid_o), S_OK);

    let sink_vtbl: [usize; 10] = [
        (mock_sink_qi as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_sink_set_u32 as *const ()).addr(),
        (mock_sink_set_u32 as *const ()).addr(),
        (mock_sink_begin_figure as *const ()).addr(),
        (mock_sink_add_lines as *const ()).addr(),
        (mock_sink_add_beziers as *const ()).addr(),
        (mock_sink_end_figure as *const ()).addr(),
        (mock_sink_close as *const ()).addr(),
    ];
    let mut sink =
        MockSink { vtbl: sink_vtbl.as_ptr(), begins: 0, lines: 0, beziers: 0, ends: 0 };
    let sink_ptr = u64::try_from(core::ptr::from_mut(&mut sink).addr()).unwrap_or(0);
    assert_eq!(
        get_outline(
            face,
            48.0,
            &gid_o,
            core::ptr::null(),
            core::ptr::null(),
            1,
            0,
            0,
            sink_ptr,
        ),
        S_OK
    );
    assert!(sink.begins >= 2, "'O' harus memiliki >= 2 figur");
    assert_eq!(sink.begins, sink.ends);
    assert!(sink.lines + sink.beziers > 4);
}

#[repr(C)]
struct MockEnum {
    vtbl: *const usize,
    factory: u64,
    loader: u64,
    step: u32,
}

extern "win64" fn mock_enum_move_next(this: u64, has_current: *mut i32) -> u32 {
    // SAFETY: `this` adalah `MockEnum` lokal test.
    let m = unsafe { &mut *(this as *mut MockEnum) };
    let has = i32::from(m.step == 0);
    m.step += 1;
    // SAFETY: `has_current` non-null dari caller.
    unsafe { has_current.write(has) };
    S_OK
}

extern "win64" fn mock_enum_get_current(this: u64, pp_file: *mut u64) -> u32 {
    // SAFETY: `this` adalah `MockEnum` lokal test.
    let m = unsafe { &*(this as *const MockEnum) };
    // SAFETY: Slot 8 = CreateCustomFontFileReference pada IDWriteFactory valid.
    let create_custom_file: extern "win64" fn(u64, *const u8, u32, u64, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(m.factory, 8)) };
    let key = b"custom-key";
    create_custom_file(m.factory, key.as_ptr(), 10, m.loader, pp_file)
}

#[repr(C)]
struct MockCollLoader {
    vtbl: *const usize,
    enum_ptr: u64,
}

extern "win64" fn mock_coll_create_enum(
    this: u64,
    _factory: u64,
    _key: *const u8,
    _key_sz: u32,
    pp_enum: *mut u64,
) -> u32 {
    // SAFETY: `this` adalah `MockCollLoader` lokal test.
    let m = unsafe { &*(this as *const MockCollLoader) };
    write_out_u64(pp_enum, m.enum_ptr);
    S_OK
}

#[test]
fn dwrite_custom_collection_and_custom_font_file_load_real_ttf() {
    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);
    let mut sys_coll = 0u64;
    assert_eq!(dw_factory_get_sys_collection(factory, &mut sys_coll, 0), S_OK);
    let mut sys_fam = 0u64;
    assert_eq!(dw_coll_get_family(sys_coll, 0, &mut sys_fam), S_OK);
    let mut sys_font = 0u64;
    assert_eq!(dw_family_get_font(sys_fam, 0, &mut sys_font), S_OK);
    let mut sys_face = 0u64;
    assert_eq!(dw_font_create_font_face(sys_font, &mut sys_face), S_OK);
    let mut nf = 1u32;
    let mut sys_file = 0u64;
    assert_eq!(dw_face_get_files(sys_face, &mut nf, &mut sys_file), S_OK);
    let mut sys_loader = 0u64;
    assert_eq!(dw_file_get_loader(sys_file, &mut sys_loader), S_OK);

    let enum_vtbl: [usize; 5] = [
        (mock_sink_qi as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_enum_move_next as *const ()).addr(),
        (mock_enum_get_current as *const ()).addr(),
    ];
    let mut enumerator =
        MockEnum { vtbl: enum_vtbl.as_ptr(), factory, loader: sys_loader, step: 0 };
    let enum_ptr = u64::try_from(core::ptr::from_mut(&mut enumerator).addr()).unwrap_or(0);

    let cl_vtbl: [usize; 4] = [
        (mock_sink_qi as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_coll_create_enum as *const ()).addr(),
    ];
    let coll_loader = MockCollLoader { vtbl: cl_vtbl.as_ptr(), enum_ptr };
    let cl_ptr = u64::try_from(core::ptr::from_ref(&coll_loader).addr()).unwrap_or(0);

    // SAFETY: Slot 4 = CreateCustomFontCollection pada IDWriteFactory valid.
    let create_custom_coll: extern "win64" fn(u64, u64, *const u8, u32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(factory, 4)) };
    let mut custom_coll = 0u64;
    let k = 0u32;
    assert_eq!(
        create_custom_coll(factory, cl_ptr, core::ptr::from_ref(&k).cast(), 4, &mut custom_coll),
        S_OK
    );
    assert_ne!(custom_coll, 0);
    assert_eq!(dw_coll_get_family_count(custom_coll), 1);

    let mut custom_fam = 0u64;
    assert_eq!(dw_coll_get_family(custom_coll, 0, &mut custom_fam), S_OK);
    let iid_family: [u8; 16] = [
        0xEF, 0xD8, 0x20, 0xDA, 0x2A, 0x81, 0x43, 0x4C, 0x98, 0x02, 0x62, 0xEC, 0x4A, 0xBD,
        0x7A, 0xDD,
    ];
    // SAFETY: Slot 0 = QueryInterface pada IDWriteFontFamily valid.
    let fam_qi: extern "win64" fn(u64, *const u8, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(custom_fam, 0)) };
    let mut fam_out = 0u64;
    assert_eq!(fam_qi(custom_fam, iid_family.as_ptr(), &mut fam_out), S_OK);
    assert_ne!(fam_out, 0);

    // SAFETY: Slot 2 = Release pada COM valid.
    let rel_fam: extern "win64" fn(u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(custom_fam, 2)) };
    // SAFETY: Slot 2 = Release pada COM valid.
    let rel_coll: extern "win64" fn(u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(custom_coll, 2)) };
    let _ = rel_fam(fam_out);
    let _ = rel_fam(custom_fam);
    let _ = rel_coll(custom_coll);
}

#[repr(C)]
struct MockMemStream {
    vtbl: *const usize,
    bytes: Vec<u8>,
}

extern "win64" fn mock_mem_stream_read(
    this: u64,
    frag_start: *mut u64,
    off: u64,
    sz: u64,
    frag_ctx: *mut u64,
) -> u32 {
    // SAFETY: `this` adalah `MockMemStream` lokal test.
    let m = unsafe { &*(this as *const MockMemStream) };
    let Ok(o) = usize::try_from(off) else { return E_INVALIDARG };
    let Ok(s) = usize::try_from(sz) else { return E_INVALIDARG };
    let Some(end) = o.checked_add(s) else { return E_INVALIDARG };
    if end > m.bytes.len() {
        return E_INVALIDARG;
    }
    // SAFETY: `o <= m.bytes.len()` sudah divalidasi di atas.
    let ptr = unsafe { m.bytes.as_ptr().add(o) };
    write_out_u64(frag_start, u64::try_from(ptr.addr()).unwrap_or(0));
    write_out_u64(frag_ctx, 1);
    S_OK
}

extern "win64" fn mock_mem_stream_rel(_this: u64, _ctx: u64) {}

extern "win64" fn mock_mem_stream_size(this: u64, out_sz: *mut u64) -> u32 {
    // SAFETY: `this` adalah `MockMemStream` lokal test.
    let m = unsafe { &*(this as *const MockMemStream) };
    write_out_u64(out_sz, u64::try_from(m.bytes.len()).unwrap_or(0));
    S_OK
}

extern "win64" fn mock_mem_stream_time(_this: u64, out_t: *mut u64) -> u32 {
    write_out_u64(out_t, 0);
    S_OK
}

#[repr(C)]
struct MockMemLoader {
    vtbl: *const usize,
    stream_ptr: u64,
}

extern "win64" fn mock_mem_loader_create_stream(
    this: u64,
    _key: *const u8,
    _key_sz: u32,
    pp_stream: *mut u64,
) -> u32 {
    // SAFETY: `this` adalah `MockMemLoader` lokal test.
    let m = unsafe { &*(this as *const MockMemLoader) };
    write_out_u64(pp_stream, m.stream_ptr);
    S_OK
}

#[test]
fn dwrite_custom_font_face_get_files_stream_matches_custom_font_bytes() {
    let mut custom_bytes = state_ref().system_font.bytes.clone();
    assert!(!custom_bytes.is_empty(), "system font must be loaded");
    // Tambahkan 64 byte padding unik agar ukuran berbeda dari system font.
    custom_bytes.extend_from_slice(&[0x5Au8; 64]);
    let expected_len = custom_bytes.len();
    assert_ne!(expected_len, state_ref().system_font.bytes.len());

    let stream_vtbl: [usize; 7] = [
        (mock_sink_qi as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_mem_stream_read as *const ()).addr(),
        (mock_mem_stream_rel as *const ()).addr(),
        (mock_mem_stream_size as *const ()).addr(),
        (mock_mem_stream_time as *const ()).addr(),
    ];
    let stream_obj = MockMemStream { vtbl: stream_vtbl.as_ptr(), bytes: custom_bytes };
    let stream_ptr = u64::try_from(core::ptr::from_ref(&stream_obj).addr()).unwrap_or(0);

    let loader_vtbl: [usize; 4] = [
        (mock_sink_qi as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_sink_add_rel as *const ()).addr(),
        (mock_mem_loader_create_stream as *const ()).addr(),
    ];
    let loader_obj = MockMemLoader { vtbl: loader_vtbl.as_ptr(), stream_ptr };
    let loader_ptr = u64::try_from(core::ptr::from_ref(&loader_obj).addr()).unwrap_or(0);

    let mut factory = 0u64;
    assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);

    let mut custom_file = 0u64;
    let key = b"web-font-1";
    assert_eq!(
        dw_factory_create_custom_font_file_reference(
            factory,
            key.as_ptr(),
            u32::try_from(key.len()).unwrap_or(0),
            loader_ptr,
            &mut custom_file,
        ),
        S_OK
    );
    let mut custom_face = 0u64;
    assert_eq!(dw_factory_create_font_face(factory, 1, 1, &custom_file, 0, 0, &mut custom_face), S_OK);

    // Jalur yang dipakai HarfBuzz/Skia: face->GetFiles -> file->GetLoader -> loader->CreateStreamFromKey.
    let mut nfiles = 1u32;
    let mut face_file = 0u64;
    assert_eq!(dw_face_get_files(custom_face, &mut nfiles, &mut face_file), S_OK);

    let mut ref_key = 0u64;
    let mut ref_key_sz = 0u32;
    assert_eq!(dw_file_get_ref_key(face_file, &mut ref_key, &mut ref_key_sz), S_OK);

    let mut face_loader = 0u64;
    assert_eq!(dw_file_get_loader(face_file, &mut face_loader), S_OK);

    // Custom font dalam memori tidak boleh mengaku sebagai local disk loader.
    // SAFETY: Slot 0 = QueryInterface pada IDWriteFontFileLoader valid.
    let loader_qi: extern "win64" fn(u64, *const u8, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(face_loader, 0)) };
    let mut local_out = 0u64;
    assert_eq!(
        loader_qi(face_loader, IID_IDWRITE_LOCAL_FONT_FILE_LOADER.as_ptr(), &mut local_out),
        E_NOINTERFACE
    );

    // CreateStreamFromKey harus mengembalikan byte font kustom, bukan system_font.
    // SAFETY: Slot 3 = CreateStreamFromKey pada IDWriteFontFileLoader valid.
    let create_stream: extern "win64" fn(u64, *const u8, u32, *mut u64) -> u32 =
        unsafe { core::mem::transmute(vtbl_slot(face_loader, 3)) };
    let mut out_stream = 0u64;
    let ref_key_ptr =
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(ref_key).unwrap_or(0));
    assert_eq!(create_stream(face_loader, ref_key_ptr, ref_key_sz, &mut out_stream), S_OK);
    let mut out_size = 0u64;
    assert_eq!(dw_stream_get_file_size(out_stream, &mut out_size), S_OK);
    assert_eq!(
        out_size,
        u64::try_from(expected_len).unwrap_or(0),
        "CreateStreamFromKey from face->GetFiles MUST serve custom font bytes, not system_font"
    );

    let _ = dw_release(out_stream);
    let _ = dw_release(face_loader);
    let _ = dw_release(face_file);
    let _ = dw_release(custom_face);
    let _ = dw_release(custom_file);
}

#[test]
fn dwrite_module_handle_points_to_valid_minimal_pe64_header() {
    let h = dwrite_module_handle();
    let base = h.0 as *const u8;
    assert!(!base.is_null());
    // SAFETY: `dwrite_module_handle()` harus mengarah ke halaman header PE64 statis 4 KiB terbaca.
    let hdr = unsafe { core::slice::from_raw_parts(base, 0x150) };
    assert_eq!(&hdr[0..2], b"MZ");
    let e_lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
    assert_eq!(e_lfanew, 0x40);
    assert_eq!(&hdr[e_lfanew..e_lfanew + 4], b"PE\0\0");
    assert_eq!(u16::from_le_bytes([hdr[e_lfanew + 0x14], hdr[e_lfanew + 0x15]]), 0xF0);
    assert_eq!(u16::from_le_bytes([hdr[e_lfanew + 0x18], hdr[e_lfanew + 0x19]]), 0x020B);
    // Import directory (RVA + Size) wajib 0 agar IATPatchFunction keluar bersih.
    assert_eq!(&hdr[e_lfanew + 0x90..e_lfanew + 0x98], &[0u8; 8]);
}

#[test]
fn dwrite_static_singleton_uses_nonzero_sentinel_and_release_never_double_frees() {
    let s = state_ref();
    assert_ne!(
        s.factory.ref_count.load(Ordering::Acquire),
        0,
        "static COM singletons must not share sentinel 0 with freed refcount"
    );
    let f_addr = addr_of_static_obj(&s.factory);
    assert_eq!(dw_add_ref(f_addr), 1);
    assert_eq!(dw_release(f_addr), 1);

    // Uji lomba 8 thread pada `com_ref_dec(AtomicU32::new(1))`: tepat 1 thread boleh mendapat `should_free == true`.
    extern crate std;
    let shared_rc = std::sync::Arc::new(AtomicU32::new(1));
    let frees = std::sync::Arc::new(AtomicU32::new(0));
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = std::vec::Vec::new();
    for _ in 0..8 {
        let rc = std::sync::Arc::clone(&shared_rc);
        let fr = std::sync::Arc::clone(&frees);
        let br = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            br.wait();
            let (_rem, should_free) = com_ref_dec(&rc);
            if should_free {
                fr.fetch_add(1, Ordering::AcqRel);
            }
        }));
    }
    for h in handles {
        assert!(h.join().is_ok());
    }
    assert_eq!(frees.load(Ordering::Acquire), 1, "concurrent release must free exactly once");
    assert_eq!(shared_rc.load(Ordering::Acquire), 0);
}
