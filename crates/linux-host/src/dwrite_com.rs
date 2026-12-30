// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi COM DirectWrite `#![no_std]` berbasis parser TrueType dan rasterizer scanline.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read,
};
use crate::truetype::{
    AffineTransform2D, GlyphRunItem, OutlineSegment, RasterizedGlyphRun, SfntFont, TtfFontMetrics,
    rasterize_glyph_run,
};

const S_OK: u32 = 0;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_FAIL: u32 = 0x8000_4005;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;

const DWRITE_FONT_WEIGHT_NORMAL: u32 = 400;
const DWRITE_FONT_STRETCH_NORMAL: u32 = 5;
const DWRITE_FONT_STYLE_NORMAL: u32 = 0;
const DWRITE_FONT_FACE_TYPE_TRUETYPE: u32 = 1;
const DWRITE_FONT_FILE_TYPE_TRUETYPE: u32 = 2;
const DWRITE_PIXEL_GEOMETRY_FLAT: u32 = 0;
const DWRITE_RENDERING_MODE_NATURAL: u32 = 4;
const DWRITE_TEXTURE_ALIASED_1X1: u32 = 0;
const DWRITE_TEXTURE_CLEARTYPE_3X1: u32 = 1;
const D2D1_FIGURE_BEGIN_FILLED: u32 = 0;
const D2D1_FIGURE_END_CLOSED: u32 = 1;

const MAX_FONT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CUSTOM_COLLECTION_FILES: usize = 64;

const FONT_CANDIDATES: &[(&[u8], &str)] = &[
    (b"/usr/share/fonts/TTF/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    (b"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    (b"/usr/share/fonts/liberation/LiberationSans-Regular.ttf\0", "LiberationSans-Regular.ttf"),
    (
        b"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf\0",
        "LiberationSans-Regular.ttf",
    ),
    (b"/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf\0", "AdwaitaSans-Regular.ttf"),
    (b"/usr/share/fonts/noto/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
    (b"/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
    (b"/usr/share/fonts/gnu-free/FreeSans.ttf\0", "FreeSans.ttf"),
    (b"/usr/share/fonts/truetype/freefont/FreeSans.ttf\0", "FreeSans.ttf"),
];

const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_IDWRITE_FACTORY: [u8; 16] = [
    0x5A, 0xEE, 0x59, 0xB8, 0x38, 0xD8, 0x5B, 0x4B, 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48,
];
const IID_IDWRITE_FONT_COLLECTION: [u8; 16] = [
    0x02, 0xEE, 0x4C, 0xA8, 0xEA, 0x3E, 0xEE, 0x4E, 0xA8, 0x27, 0x87, 0xC1, 0xA0, 0x2A, 0x0F, 0xCC,
];
const IID_IDWRITE_FONT_FAMILY: [u8; 16] = [
    0xEF, 0xD8, 0x20, 0xDA, 0x2A, 0x81, 0x43, 0x4C, 0x98, 0x02, 0x62, 0xEC, 0x4A, 0xBD, 0x7A, 0xDD,
];
const IID_IDWRITE_FONT: [u8; 16] = [
    0x96, 0x66, 0xD1, 0xAC, 0x14, 0x8C, 0x5D, 0x4F, 0x87, 0x7E, 0xFE, 0x3F, 0xC1, 0xD3, 0x27, 0x37,
];
const IID_IDWRITE_FONT_FACE: [u8; 16] = [
    0x4D, 0x80, 0x49, 0x5F, 0x24, 0x70, 0x43, 0x4D, 0xBF, 0xA9, 0xD2, 0x59, 0x84, 0xF5, 0x38, 0x49,
];
const IID_IDWRITE_FONT_FILE: [u8; 16] = [
    0x6A, 0x88, 0x9D, 0x73, 0xF5, 0xCE, 0xDC, 0x47, 0x87, 0x69, 0x1A, 0x8B, 0x41, 0xBE, 0xBB, 0xB0,
];
const IID_IDWRITE_FONT_FILE_LOADER: [u8; 16] = [
    0x49, 0x50, 0x75, 0x72, 0xF7, 0x5F, 0x5D, 0x43, 0x83, 0x48, 0x4B, 0xE9, 0x7C, 0xFA, 0x6C, 0x7C,
];
const IID_IDWRITE_LOCAL_FONT_FILE_LOADER: [u8; 16] = [
    0xEC, 0xF3, 0xD9, 0xB2, 0xFE, 0xC9, 0x11, 0x4A, 0xA2, 0xEC, 0xD8, 0x62, 0x08, 0xF7, 0xC0, 0xA2,
];
const IID_IDWRITE_RENDERING_PARAMS: [u8; 16] = [
    0x3A, 0xA5, 0x0D, 0x2F, 0xDD, 0x2A, 0xCD, 0x47, 0x82, 0xEE, 0xD9, 0xEC, 0x34, 0x68, 0x8E, 0x75,
];
const IID_IDWRITE_GLYPH_RUN_ANALYSIS: [u8; 16] = [
    0xF7, 0xDB, 0x97, 0x7D, 0x85, 0xE0, 0xD4, 0x42, 0x81, 0xE3, 0x6A, 0x88, 0x3B, 0xDE, 0xD1, 0x18,
];

const FAMILY_NAME_UTF16: &[u16] = &[
    b'D' as u16,
    b'e' as u16,
    b'j' as u16,
    b'a' as u16,
    b'V' as u16,
    b'u' as u16,
    b' ' as u16,
    b'S' as u16,
    b'a' as u16,
    b'n' as u16,
    b's' as u16,
];
const FACE_NAME_UTF16: &[u16] =
    &[b'R' as u16, b'e' as u16, b'g' as u16, b'u' as u16, b'l' as u16, b'a' as u16, b'r' as u16];
const LOCALE_UTF16: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16];

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteFontMetrics {
    design_units_per_em: u16,
    ascent: u16,
    descent: u16,
    line_gap: i16,
    cap_height: u16,
    x_height: u16,
    underline_position: i16,
    underline_thickness: u16,
    strikethrough_position: i16,
    strikethrough_thickness: u16,
}
const _: () = assert!(core::mem::size_of::<DWriteFontMetrics>() == 20);

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteGlyphMetrics {
    left_side_bearing: i32,
    advance_width: u32,
    right_side_bearing: i32,
    top_side_bearing: i32,
    advance_height: u32,
    bottom_side_bearing: i32,
    vertical_origin_y: i32,
}
const _: () = assert!(core::mem::size_of::<DWriteGlyphMetrics>() == 28);

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteMatrix {
    m11: f32,
    m12: f32,
    m21: f32,
    m22: f32,
    dx: f32,
    dy: f32,
}
const _: () = assert!(core::mem::size_of::<DWriteMatrix>() == 24);

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteGlyphOffset {
    advance_offset: f32,
    ascender_offset: f32,
}
const _: () = assert!(core::mem::size_of::<DWriteGlyphOffset>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteGlyphRun {
    font_face: u64,
    font_em_size: f32,
    glyph_count: u32,
    glyph_indices: *const u16,
    glyph_advances: *const f32,
    glyph_offsets: *const DWriteGlyphOffset,
    is_sideways: i32,
    bidi_level: u32,
}
const _: () = assert!(core::mem::size_of::<DWriteGlyphRun>() == 48);

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}
const _: () = assert!(core::mem::size_of::<DWriteRect>() == 16);

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dPoint2F {
    x: f32,
    y: f32,
}
const _: () = assert!(core::mem::size_of::<D2dPoint2F>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
struct D2dBezierSegment {
    point1: D2dPoint2F,
    point2: D2dPoint2F,
    point3: D2dPoint2F,
}
const _: () = assert!(core::mem::size_of::<D2dBezierSegment>() == 24);

const DEFAULT_METRICS: DWriteFontMetrics = DWriteFontMetrics {
    design_units_per_em: 2048,
    ascent: 1901,
    descent: 483,
    line_gap: 0,
    cap_height: 1493,
    x_height: 1118,
    underline_position: -180,
    underline_thickness: 90,
    strikethrough_position: 530,
    strikethrough_thickness: 90,
};

struct FontRecord {
    bytes: Vec<u8>,
    win_path_utf16: Vec<u16>,
    ref_key_bytes: Vec<u8>,
    is_custom: bool,
}

impl FontRecord {
    fn new(bytes: Vec<u8>, win_path: &str) -> Self {
        Self::new_inner(bytes, win_path, false)
    }

    fn new_custom(bytes: Vec<u8>) -> Self {
        let id = NEXT_CUSTOM_FONT_ID.fetch_add(1, Ordering::Relaxed);
        let mut path = alloc::string::String::from(r"C:\windows\Fonts\__custom_");
        let _ = core::fmt::write(&mut path, format_args!("{id}.ttf"));
        Self::new_inner(bytes, &path, true)
    }

    fn new_inner(bytes: Vec<u8>, win_path: &str, is_custom: bool) -> Self {
        let win_path_utf16: Vec<u16> = win_path.encode_utf16().collect();
        let mut ref_key_bytes = Vec::with_capacity(win_path_utf16.len().saturating_add(1) * 2);
        for &u in &win_path_utf16 {
            ref_key_bytes.extend_from_slice(&u.to_le_bytes());
        }
        ref_key_bytes.extend_from_slice(&0u16.to_le_bytes());
        Self { bytes, win_path_utf16, ref_key_bytes, is_custom }
    }

    fn sfnt(&self) -> Option<SfntFont<'_>> {
        SfntFont::parse(&self.bytes)
    }

    fn dwrite_metrics(&self) -> DWriteFontMetrics {
        match self.sfnt() {
            Some(sfnt) => ttf_to_dwrite_metrics(sfnt.font_metrics()),
            None => DEFAULT_METRICS,
        }
    }
}

fn ttf_to_dwrite_metrics(m: TtfFontMetrics) -> DWriteFontMetrics {
    DWriteFontMetrics {
        design_units_per_em: m.units_per_em,
        ascent: m.ascent,
        descent: m.descent,
        line_gap: m.line_gap,
        cap_height: m.cap_height,
        x_height: m.x_height,
        underline_position: m.underline_position,
        underline_thickness: m.underline_thickness,
        strikethrough_position: m.strikethrough_position,
        strikethrough_thickness: m.strikethrough_thickness,
    }
}

#[derive(Clone, Copy)]
struct RenderingParamsData {
    gamma: f32,
    enhanced_contrast: f32,
    cleartype_level: f32,
    pixel_geometry: u32,
    rendering_mode: u32,
}

enum ComPayload {
    Factory,
    Collection(Vec<Arc<FontRecord>>),
    Family(Vec<Arc<FontRecord>>),
    Font(Arc<FontRecord>),
    FontFace(Arc<FontRecord>),
    FontFile {
        font: Arc<FontRecord>,
        custom_key: Option<Vec<u8>>,
        custom_loader: u64,
    },
    LocalLoader,
    LocalLoaderFor(Arc<FontRecord>),
    MemoryLoader(Arc<FontRecord>),
    Stream(Arc<FontRecord>),
    Strings(u8),
    RenderingParams(RenderingParamsData),
    GlyphRunAnalysis(RasterizedGlyphRun),
}

impl Drop for ComPayload {
    fn drop(&mut self) {
        if let Self::FontFile { custom_loader, .. } = self
            && *custom_loader != 0
        {
            com_external_release(*custom_loader);
            *custom_loader = 0;
        }
    }
}

#[repr(C)]
struct ComObj {
    vtbl: *const usize,
    /// `0` menandakan singleton statis imortal; `>= 1` menandakan objek heap milik `Box<ComObj>`.
    ref_count: AtomicU32,
    payload: ComPayload,
}
// SAFETY: Objek COM hanya memegang `Arc` read-only, data imutabel, dan `AtomicU32` refcount.
unsafe impl Sync for ComObj {}
// SAFETY: Objek COM dapat dialihkan antar-thread Chromium sesuai aturan COM MTA.
unsafe impl Send for ComObj {}

struct DWriteVtbls {
    factory: [usize; 24],
    collection: [usize; 7],
    family: [usize; 9],
    font: [usize; 14],
    font_face: [usize; 18],
    font_file: [usize; 6],
    loader: [usize; 7],
    memory_loader: [usize; 4],
    stream: [usize; 7],
    strings: [usize; 9],
    rendering_params: [usize; 8],
    glyph_run_analysis: [usize; 6],
}

struct DWriteState {
    vtbls: &'static DWriteVtbls,
    system_font: Arc<FontRecord>,
    factory: ComObj,
    collection: ComObj,
    family: ComObj,
    font: ComObj,
    font_face: ComObj,
    font_file: ComObj,
    loader: ComObj,
    stream: ComObj,
    family_names: ComObj,
    face_names: ComObj,
    default_params: ComObj,
}

static INIT_DONE: AtomicBool = AtomicBool::new(false);
static INIT_LOCK: AtomicBool = AtomicBool::new(false);
static STATE_PTR: AtomicU64 = AtomicU64::new(0);
static NEXT_CUSTOM_FONT_ID: AtomicU64 = AtomicU64::new(1);

fn read_host_file(path_nul: &[u8]) -> Option<Vec<u8>> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let sz = match sys_fstat_size(fd) {
        Ok(s) if s > 0 && s <= MAX_FONT_BYTES => s,
        _ => {
            let _ = sys_close(fd);
            return None;
        }
    };
    let Ok(len) = usize::try_from(sz) else {
        let _ = sys_close(fd);
        return None;
    };
    let mut buf = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        match sys_read(fd, &mut buf[off..]) {
            Ok(0) => break,
            Ok(n) => off = off.saturating_add(n),
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        }
    }
    let _ = sys_close(fd);
    if off == 0 {
        return None;
    }
    buf.truncate(off);
    Some(buf)
}

fn load_system_ttf() -> (Vec<u8>, &'static str) {
    for &(path, basename) in FONT_CANDIDATES {
        if let Some(bytes) = read_host_file(path) {
            return (bytes, basename);
        }
    }
    (Vec::new(), "DejaVuSans.ttf")
}

fn state_ref() -> &'static DWriteState {
    if !INIT_DONE.load(Ordering::Acquire) {
        let _ = init_dwrite_state();
    }
    let ptr = core::ptr::with_exposed_provenance::<DWriteState>(
        usize::try_from(STATE_PTR.load(Ordering::Acquire)).unwrap_or(0),
    );
    // SAFETY: `STATE_PTR` diinisialisasi sekali via `Box::leak` sebelum `INIT_DONE = true`.
    unsafe { &*ptr }
}

fn com_obj_from_addr(addr: u64) -> Option<&'static ComObj> {
    let raw = usize::try_from(addr).ok()?;
    if raw == 0 {
        return None;
    }
    let ptr = core::ptr::with_exposed_provenance::<ComObj>(raw);
    // SAFETY: Pemanggil COM Win64 meneruskan pointer `this` valid milik `ComObj` yang hidup.
    Some(unsafe { &*ptr })
}

fn alloc_com_obj(vtbl: *const usize, payload: ComPayload) -> u64 {
    let boxed = Box::new(ComObj { vtbl, ref_count: AtomicU32::new(1), payload });
    let ptr = Box::into_raw(boxed);
    u64::try_from(ptr.addr()).unwrap_or(0)
}

fn addr_of_static_obj(obj: &ComObj) -> u64 {
    u64::try_from(core::ptr::from_ref(obj).addr()).unwrap_or(0)
}

fn matches_iid(iid_ptr: *const u8, expected: &[u8; 16]) -> bool {
    if iid_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win64 menjamin `iid_ptr` readable 16 byte bila non-null.
    unsafe { core::slice::from_raw_parts(iid_ptr, 16) == expected }
}

fn write_out_u64(out: *mut u64, val: u64) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: `out` sudah dipastikan non-null dan writable 8 byte oleh kontrak Win64.
    unsafe { out.write(val) };
    true
}

fn com_external_add_ref(obj: u64) {
    if obj == 0 {
        return;
    }
    // SAFETY: `obj` adalah pointer COM eksternal valid dengan slot 1 = `IUnknown::AddRef`.
    unsafe {
        let vtbl = *(obj as *const *const usize);
        let add_ref: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(1));
        let _ = add_ref(obj);
    }
}

fn com_external_release(obj: u64) {
    if obj == 0 {
        return;
    }
    // SAFETY: `obj` adalah pointer COM eksternal valid dengan slot 2 = `IUnknown::Release`.
    unsafe {
        let vtbl = *(obj as *const *const usize);
        let release: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(2));
        let _ = release(obj);
    }
}

fn font_record_from_obj(this: u64) -> Arc<FontRecord> {
    if let Some(obj) = com_obj_from_addr(this) {
        match &obj.payload {
            ComPayload::Font(f) | ComPayload::FontFace(f) | ComPayload::Stream(f) => {
                return Arc::clone(f);
            }
            ComPayload::FontFile { font, .. } => return Arc::clone(font),
            ComPayload::Family(list) | ComPayload::Collection(list) => {
                if let Some(first) = list.first() {
                    return Arc::clone(first);
                }
            }
            _ => {}
        }
    }
    Arc::clone(&state_ref().system_font)
}

extern "win64" fn dw_add_ref(this: u64) -> u32 {
    let Some(obj) = com_obj_from_addr(this) else {
        return 1;
    };
    let cur = obj.ref_count.load(Ordering::Relaxed);
    if cur == 0 {
        return 1;
    }
    obj.ref_count.fetch_add(1, Ordering::Relaxed).saturating_add(1)
}

extern "win64" fn dw_release(this: u64) -> u32 {
    let Some(obj) = com_obj_from_addr(this) else {
        return 1;
    };
    let cur = obj.ref_count.load(Ordering::Relaxed);
    if cur == 0 {
        return 1;
    }
    let prev = obj.ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev <= 1 {
        let ptr =
            core::ptr::with_exposed_provenance_mut::<ComObj>(usize::try_from(this).unwrap_or(0));
        // SAFETY: `ref_count` turun dari 1 ke 0 pada objek yang dialokasi via `Box::into_raw`.
        unsafe { drop(Box::from_raw(ptr)) };
        return 0;
    }
    prev.saturating_sub(1)
}

extern "win64" fn dw_not_impl() -> u32 {
    E_NOTIMPL
}

extern "win64" fn dw_ret_s_ok_1(_this: u64, _arg1: u64) -> u32 {
    S_OK
}

fn qi_helper(this: u64, iid: *const u8, ppv: *mut u64, allowed: &[&[u8; 16]]) -> u32 {
    if !write_out_u64(ppv, 0) {
        return E_POINTER;
    }
    if matches_iid(iid, &IID_IUNKNOWN) || allowed.iter().any(|&a| matches_iid(iid, a)) {
        let _ = dw_add_ref(this);
        write_out_u64(ppv, this);
        return S_OK;
    }
    E_NOINTERFACE
}

extern "win64" fn dw_generic_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[])
}

extern "win64" fn dw_factory_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FACTORY])
}

extern "win64" fn dw_coll_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT_COLLECTION])
}

extern "win64" fn dw_family_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT_FAMILY])
}

extern "win64" fn dw_font_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT])
}

extern "win64" fn dw_face_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT_FACE])
}

extern "win64" fn dw_file_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT_FILE])
}

extern "win64" fn dw_loader_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT_FILE_LOADER, &IID_IDWRITE_LOCAL_FONT_FILE_LOADER])
}

extern "win64" fn dw_memory_loader_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FONT_FILE_LOADER])
}

extern "win64" fn dw_rp_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_RENDERING_PARAMS])
}

extern "win64" fn dw_gra_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_GLYPH_RUN_ANALYSIS])
}

// --- IDWriteFactory ---

extern "win64" fn dw_factory_get_sys_collection(
    _this: u64,
    pp_collection: *mut u64,
    _check_for_updates: i32,
) -> u32 {
    if !write_out_u64(pp_collection, addr_of_static_obj(&state_ref().collection)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_factory_create_custom_collection(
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

extern "win64" fn dw_factory_create_font_file_reference(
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
    let loaded = crate::win64_api::with_resolved_guest_path(&win_path, read_host_file).flatten();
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

extern "win64" fn dw_factory_create_custom_font_file_reference(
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

extern "win64" fn dw_factory_create_font_face(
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

extern "win64" fn dw_factory_create_rendering_params(_this: u64, pp_params: *mut u64) -> u32 {
    if !write_out_u64(pp_params, addr_of_static_obj(&state_ref().default_params)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_factory_create_monitor_rendering_params(
    _this: u64,
    _monitor: u64,
    pp_params: *mut u64,
) -> u32 {
    if !write_out_u64(pp_params, addr_of_static_obj(&state_ref().default_params)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_factory_create_custom_rendering_params(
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

extern "win64" fn dw_factory_create_glyph_run_analysis(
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

fn collection_fonts(this: u64) -> Option<&'static [Arc<FontRecord>]> {
    let obj = com_obj_from_addr(this)?;
    match &obj.payload {
        ComPayload::Collection(v) => Some(v.as_slice()),
        _ => None,
    }
}

extern "win64" fn dw_coll_get_family_count(this: u64) -> u32 {
    if let Some(list) = collection_fonts(this) {
        return u32::from(list.iter().any(|f| !f.bytes.is_empty()));
    }
    u32::from(!state_ref().system_font.bytes.is_empty())
}

extern "win64" fn dw_coll_get_family(this: u64, index: u32, pp_family: *mut u64) -> u32 {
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

extern "win64" fn dw_coll_find_family(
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

extern "win64" fn dw_coll_get_font_from_face(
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

extern "win64" fn dw_family_get_collection(this: u64, pp_collection: *mut u64) -> u32 {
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

extern "win64" fn dw_family_get_font_count(this: u64) -> u32 {
    if let Some(list) = family_fonts(this) {
        return u32::try_from(list.len()).unwrap_or(1);
    }
    1
}

extern "win64" fn dw_family_get_font(this: u64, index: u32, pp_font: *mut u64) -> u32 {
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

extern "win64" fn dw_family_get_family_names(_this: u64, pp_names: *mut u64) -> u32 {
    if !write_out_u64(pp_names, addr_of_static_obj(&state_ref().family_names)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_family_get_first_matching_font(
    this: u64,
    _weight: u32,
    _stretch: u32,
    _style: u32,
    pp_font: *mut u64,
) -> u32 {
    dw_family_get_font(this, 0, pp_font)
}

extern "win64" fn dw_family_get_matching_fonts(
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

extern "win64" fn dw_font_get_family(this: u64, pp_family: *mut u64) -> u32 {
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

extern "win64" fn dw_font_get_weight(_this: u64) -> u32 {
    DWRITE_FONT_WEIGHT_NORMAL
}

extern "win64" fn dw_font_get_stretch(_this: u64) -> u32 {
    DWRITE_FONT_STRETCH_NORMAL
}

extern "win64" fn dw_font_get_style(_this: u64) -> u32 {
    DWRITE_FONT_STYLE_NORMAL
}

extern "win64" fn dw_font_ret_zero(_this: u64) -> u32 {
    0
}

extern "win64" fn dw_font_get_face_names(_this: u64, pp_names: *mut u64) -> u32 {
    if !write_out_u64(pp_names, addr_of_static_obj(&state_ref().face_names)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_font_get_info_strings(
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

extern "win64" fn dw_font_get_metrics(this: u64, metrics_out: *mut DWriteFontMetrics) {
    if metrics_out.is_null() {
        return;
    }
    let m = font_record_from_obj(this).dwrite_metrics();
    // SAFETY: `metrics_out` non-null writable 20 byte.
    unsafe { core::ptr::write_unaligned(metrics_out, m) };
}

extern "win64" fn dw_font_has_character(this: u64, cp: u32, exists: *mut i32) -> u32 {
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

extern "win64" fn dw_font_create_font_face(this: u64, pp_face: *mut u64) -> u32 {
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

extern "win64" fn dw_face_get_type(_this: u64) -> u32 {
    DWRITE_FONT_FACE_TYPE_TRUETYPE
}

extern "win64" fn dw_face_get_files(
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

extern "win64" fn dw_face_get_glyph_count(this: u64) -> u16 {
    let font = font_record_from_obj(this);
    match font.sfnt() {
        Some(sfnt) => sfnt.font_metrics().num_glyphs.max(1),
        None => 256,
    }
}

extern "win64" fn dw_face_get_design_glyph_metrics(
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

extern "win64" fn dw_face_get_glyph_indices(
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

extern "win64" fn dw_face_try_get_font_table(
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

extern "win64" fn dw_face_release_font_table(_this: u64, ctx: u64) {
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

extern "win64" fn dw_face_get_glyph_run_outline(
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

extern "win64" fn dw_face_get_recommended_rendering_mode(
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

extern "win64" fn dw_face_get_gdi_compatible_metrics(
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

extern "win64" fn dw_face_get_gdi_compatible_glyph_metrics(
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

extern "win64" fn dw_file_get_ref_key(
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

extern "win64" fn dw_file_get_loader(this: u64, pp_loader: *mut u64) -> u32 {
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

extern "win64" fn dw_file_analyze(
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

extern "win64" fn dw_loader_create_stream(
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

extern "win64" fn dw_local_loader_get_path_len(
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

extern "win64" fn dw_local_loader_get_path(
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

extern "win64" fn dw_local_loader_get_last_write_time(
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

extern "win64" fn dw_stream_read_fragment(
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

extern "win64" fn dw_stream_release_fragment(_this: u64, ctx: u64) {
    if ctx == 0 {
        return;
    }
    let ptr = core::ptr::with_exposed_provenance::<FontRecord>(usize::try_from(ctx).unwrap_or(0));
    // SAFETY: `ctx` dihasilkan oleh `Arc::into_raw` pada `dw_stream_read_fragment`.
    unsafe { drop(Arc::from_raw(ptr)) };
}

extern "win64" fn dw_stream_get_file_size(this: u64, file_size: *mut u64) -> u32 {
    let len = u64::try_from(font_record_from_obj(this).bytes.len()).unwrap_or(0);
    if !write_out_u64(file_size, len) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_stream_get_last_write_time(_this: u64, last_write_time: *mut u64) -> u32 {
    if !write_out_u64(last_write_time, 0) {
        return E_POINTER;
    }
    S_OK
}

// --- IDWriteRenderingParams ---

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

extern "win64" fn dw_rp_get_gamma(this: u64) -> f32 {
    rendering_params_data(this).gamma
}

extern "win64" fn dw_rp_get_enhanced_contrast(this: u64) -> f32 {
    rendering_params_data(this).enhanced_contrast
}

extern "win64" fn dw_rp_get_cleartype_level(this: u64) -> f32 {
    rendering_params_data(this).cleartype_level
}

extern "win64" fn dw_rp_get_pixel_geometry(this: u64) -> u32 {
    rendering_params_data(this).pixel_geometry
}

extern "win64" fn dw_rp_get_rendering_mode(this: u64) -> u32 {
    rendering_params_data(this).rendering_mode
}

// --- IDWriteGlyphRunAnalysis ---

extern "win64" fn dw_gra_get_alpha_texture_bounds(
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

extern "win64" fn dw_gra_create_alpha_texture(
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

extern "win64" fn dw_gra_get_alpha_blend_params(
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

fn copy_utf16_out(src: &[u16], dst: *mut u16, cap: u32) -> u32 {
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

extern "win64" fn dw_strings_get_count(_this: u64) -> u32 {
    1
}

extern "win64" fn dw_strings_find_locale(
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

extern "win64" fn dw_strings_get_locale_len(_this: u64, index: u32, len_out: *mut u32) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    if !len_out.is_null() {
        // SAFETY: `len_out` non-null writable 4 byte.
        unsafe { len_out.write(u32::try_from(LOCALE_UTF16.len()).unwrap_or(0)) };
    }
    S_OK
}

extern "win64" fn dw_strings_get_locale(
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

extern "win64" fn dw_strings_get_string_len(this: u64, index: u32, len_out: *mut u32) -> u32 {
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

extern "win64" fn dw_strings_get_string(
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

fn init_dwrite_state() -> (u64, u64) {
    if INIT_DONE.load(Ordering::Acquire) {
        let s = state_ref();
        return (addr_of_static_obj(&s.factory), addr_of_static_obj(&s.collection));
    }
    while INIT_LOCK
        .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        core::hint::spin_loop();
    }
    if !INIT_DONE.load(Ordering::Acquire) {
        let stub = (dw_not_impl as *const ()).addr();
        let add = (dw_add_ref as *const ()).addr();
        let rel = (dw_release as *const ()).addr();
        let qi = (dw_generic_qi as *const ()).addr();
        let ok1 = (dw_ret_s_ok_1 as *const ()).addr();
        let vtbls: &'static DWriteVtbls = Box::leak(Box::new(DWriteVtbls {
            factory: [
                (dw_factory_qi as *const ()).addr(),
                add,
                rel,
                (dw_factory_get_sys_collection as *const ()).addr(),
                (dw_factory_create_custom_collection as *const ()).addr(),
                ok1,
                ok1,
                (dw_factory_create_font_file_reference as *const ()).addr(),
                (dw_factory_create_custom_font_file_reference as *const ()).addr(),
                (dw_factory_create_font_face as *const ()).addr(),
                (dw_factory_create_rendering_params as *const ()).addr(),
                (dw_factory_create_monitor_rendering_params as *const ()).addr(),
                (dw_factory_create_custom_rendering_params as *const ()).addr(),
                ok1,
                ok1,
                stub,
                stub,
                stub,
                stub,
                stub,
                stub,
                stub,
                stub,
                (dw_factory_create_glyph_run_analysis as *const ()).addr(),
            ],
            collection: [
                (dw_coll_qi as *const ()).addr(),
                add,
                rel,
                (dw_coll_get_family_count as *const ()).addr(),
                (dw_coll_get_family as *const ()).addr(),
                (dw_coll_find_family as *const ()).addr(),
                (dw_coll_get_font_from_face as *const ()).addr(),
            ],
            family: [
                (dw_family_qi as *const ()).addr(),
                add,
                rel,
                (dw_family_get_collection as *const ()).addr(),
                (dw_family_get_font_count as *const ()).addr(),
                (dw_family_get_font as *const ()).addr(),
                (dw_family_get_family_names as *const ()).addr(),
                (dw_family_get_first_matching_font as *const ()).addr(),
                (dw_family_get_matching_fonts as *const ()).addr(),
            ],
            font: [
                (dw_font_qi as *const ()).addr(),
                add,
                rel,
                (dw_font_get_family as *const ()).addr(),
                (dw_font_get_weight as *const ()).addr(),
                (dw_font_get_stretch as *const ()).addr(),
                (dw_font_get_style as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_get_face_names as *const ()).addr(),
                (dw_font_get_info_strings as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_get_metrics as *const ()).addr(),
                (dw_font_has_character as *const ()).addr(),
                (dw_font_create_font_face as *const ()).addr(),
            ],
            font_face: [
                (dw_face_qi as *const ()).addr(),
                add,
                rel,
                (dw_face_get_type as *const ()).addr(),
                (dw_face_get_files as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_get_metrics as *const ()).addr(),
                (dw_face_get_glyph_count as *const ()).addr(),
                (dw_face_get_design_glyph_metrics as *const ()).addr(),
                (dw_face_get_glyph_indices as *const ()).addr(),
                (dw_face_try_get_font_table as *const ()).addr(),
                (dw_face_release_font_table as *const ()).addr(),
                (dw_face_get_glyph_run_outline as *const ()).addr(),
                (dw_face_get_recommended_rendering_mode as *const ()).addr(),
                (dw_face_get_gdi_compatible_metrics as *const ()).addr(),
                (dw_face_get_gdi_compatible_glyph_metrics as *const ()).addr(),
            ],
            font_file: [
                (dw_file_qi as *const ()).addr(),
                add,
                rel,
                (dw_file_get_ref_key as *const ()).addr(),
                (dw_file_get_loader as *const ()).addr(),
                (dw_file_analyze as *const ()).addr(),
            ],
            loader: [
                (dw_loader_qi as *const ()).addr(),
                add,
                rel,
                (dw_loader_create_stream as *const ()).addr(),
                (dw_local_loader_get_path_len as *const ()).addr(),
                (dw_local_loader_get_path as *const ()).addr(),
                (dw_local_loader_get_last_write_time as *const ()).addr(),
            ],
            memory_loader: [
                (dw_memory_loader_qi as *const ()).addr(),
                add,
                rel,
                (dw_loader_create_stream as *const ()).addr(),
            ],
            stream: [
                qi,
                add,
                rel,
                (dw_stream_read_fragment as *const ()).addr(),
                (dw_stream_release_fragment as *const ()).addr(),
                (dw_stream_get_file_size as *const ()).addr(),
                (dw_stream_get_last_write_time as *const ()).addr(),
            ],
            strings: [
                qi,
                add,
                rel,
                (dw_strings_get_count as *const ()).addr(),
                (dw_strings_find_locale as *const ()).addr(),
                (dw_strings_get_locale_len as *const ()).addr(),
                (dw_strings_get_locale as *const ()).addr(),
                (dw_strings_get_string_len as *const ()).addr(),
                (dw_strings_get_string as *const ()).addr(),
            ],
            rendering_params: [
                (dw_rp_qi as *const ()).addr(),
                add,
                rel,
                (dw_rp_get_gamma as *const ()).addr(),
                (dw_rp_get_enhanced_contrast as *const ()).addr(),
                (dw_rp_get_cleartype_level as *const ()).addr(),
                (dw_rp_get_pixel_geometry as *const ()).addr(),
                (dw_rp_get_rendering_mode as *const ()).addr(),
            ],
            glyph_run_analysis: [
                (dw_gra_qi as *const ()).addr(),
                add,
                rel,
                (dw_gra_get_alpha_texture_bounds as *const ()).addr(),
                (dw_gra_create_alpha_texture as *const ()).addr(),
                (dw_gra_get_alpha_blend_params as *const ()).addr(),
            ],
        }));

        let (sys_bytes, basename) = load_system_ttf();
        let mut win_path = alloc::string::String::from(r"C:\windows\Fonts\");
        win_path.push_str(basename);
        let sys_font = Arc::new(FontRecord::new(sys_bytes, &win_path));

        let state = Box::leak(Box::new(DWriteState {
            vtbls,
            system_font: Arc::clone(&sys_font),
            factory: ComObj {
                vtbl: vtbls.factory.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Factory,
            },
            collection: ComObj {
                vtbl: vtbls.collection.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Collection(vec![Arc::clone(&sys_font)]),
            },
            family: ComObj {
                vtbl: vtbls.family.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Family(vec![Arc::clone(&sys_font)]),
            },
            font: ComObj {
                vtbl: vtbls.font.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Font(Arc::clone(&sys_font)),
            },
            font_face: ComObj {
                vtbl: vtbls.font_face.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::FontFace(Arc::clone(&sys_font)),
            },
            font_file: ComObj {
                vtbl: vtbls.font_file.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::FontFile {
                    font: Arc::clone(&sys_font),
                    custom_key: None,
                    custom_loader: 0,
                },
            },
            loader: ComObj {
                vtbl: vtbls.loader.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::LocalLoader,
            },
            stream: ComObj {
                vtbl: vtbls.stream.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Stream(Arc::clone(&sys_font)),
            },
            family_names: ComObj {
                vtbl: vtbls.strings.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Strings(0),
            },
            face_names: ComObj {
                vtbl: vtbls.strings.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::Strings(1),
            },
            default_params: ComObj {
                vtbl: vtbls.rendering_params.as_ptr(),
                ref_count: AtomicU32::new(0),
                payload: ComPayload::RenderingParams(RenderingParamsData {
                    gamma: 1.8,
                    enhanced_contrast: 0.5,
                    cleartype_level: 0.0,
                    pixel_geometry: DWRITE_PIXEL_GEOMETRY_FLAT,
                    rendering_mode: DWRITE_RENDERING_MODE_NATURAL,
                }),
            },
        }));
        STATE_PTR.store(
            u64::try_from(core::ptr::from_ref(state).addr()).unwrap_or(0),
            Ordering::Release,
        );
        INIT_DONE.store(true, Ordering::Release);
    }
    INIT_LOCK.store(false, Ordering::Release);
    let s = state_ref();
    (addr_of_static_obj(&s.factory), addr_of_static_obj(&s.collection))
}

/// dwrite_create_factory_impl - Implementasi `dwrite.dll!DWriteCreateFactory`.
///
/// # Parameters
/// - `_factory_type`: Jenis factory DirectWrite (`DWRITE_FACTORY_TYPE`).
/// - `iid`: Pointer GUID `IID_IDWriteFactory` atau `IID_IUnknown` (16 byte).
/// - `factory_out`: Keluaran pointer COM `IDWriteFactory*`.
///
/// # Returns
/// `S_OK (0)` bila didukung, `E_POINTER` bila `factory_out` null, atau `E_NOTIMPL`.
pub fn dwrite_create_factory_impl(
    _factory_type: u32,
    iid: *const u8,
    factory_out: *mut u64,
) -> u32 {
    if !write_out_u64(factory_out, 0) {
        return E_POINTER;
    }
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FACTORY) {
        let (factory_addr, _coll_addr) = init_dwrite_state();
        write_out_u64(factory_out, factory_addr);
        S_OK
    } else {
        E_NOTIMPL
    }
}

#[cfg(test)]
mod tests {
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
}
