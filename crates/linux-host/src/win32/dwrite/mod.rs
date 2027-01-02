// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi COM DirectWrite `#![no_std]`, stub PE64 valid 4 KiB (`dwrite_module_handle`), dan resolver `dwrite.dll`.

mod factory;
mod font_face;
mod glyph_run;
#[cfg(test)]
mod tests;
pub mod truetype;

pub use crate::win32::handles::BUILTIN_DWRITE_HANDLE;
use windows_runtime::core::nt_types::ModuleHandle;

use factory::*;
use font_face::*;
use glyph_run::*;

#[repr(C, align(4096))]
struct AlignedPeStub([u8; 4096]);

const fn build_minimal_pe64_stub() -> AlignedPeStub {
    let mut b = [0u8; 4096];
    // DOS header: "MZ" + e_lfanew = 0x40.
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C] = 0x40;
    // PE signature: "PE\0\0".
    b[0x40] = b'P';
    b[0x41] = b'E';
    // IMAGE_FILE_HEADER: AMD64, SizeOfOptionalHeader=0xF0, DLL.
    b[0x44] = 0x64;
    b[0x45] = 0x86;
    b[0x54] = 0xF0;
    b[0x56] = 0x22;
    b[0x57] = 0x20;
    // IMAGE_OPTIONAL_HEADER64: Magic=0x020B, SectionAlignment=0x1000, FileAlignment=0x200,
    // SizeOfImage=0x1000, SizeOfHeaders=0x200, 16 dirs.
    b[0x58] = 0x0B;
    b[0x59] = 0x02;
    b[0x79] = 0x10;
    b[0x7D] = 0x02;
    b[0x91] = 0x10;
    b[0x95] = 0x02;
    b[0xC4] = 16;
    AlignedPeStub(b)
}

static DWRITE_PE_STUB: AlignedPeStub = build_minimal_pe64_stub();

/// dwrite_module_handle - Mengembalikan `HMODULE` `dwrite.dll` ber-header PE64 minimal valid.
///
/// # Returns
/// `ModuleHandle` yang menunjuk halaman header PE64 statis tanpa tabel impor/ekspor agar
/// inspeksi `PEImage::VerifyMagic` dan `IATPatchFunction` berjalan aman tanpa `SIGSEGV`.
pub fn dwrite_module_handle() -> ModuleHandle {
    let addr = core::ptr::addr_of!(DWRITE_PE_STUB.0).addr();
    ModuleHandle(u64::try_from(addr).unwrap_or(BUILTIN_DWRITE_HANDLE.0))
}


extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read,
};
use self::truetype::{
    AffineTransform2D, GlyphRunItem, OutlineSegment, RasterizedGlyphRun, SfntFont, TtfFontMetrics,
    rasterize_glyph_run,
};

pub(super) use windows_runtime::core::com_types::{
    E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER, S_OK,
};
pub(super) const E_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;

pub(super) const DWRITE_FONT_WEIGHT_NORMAL: u32 = 400;
pub(super) const DWRITE_FONT_STRETCH_NORMAL: u32 = 5;
pub(super) const DWRITE_FONT_STYLE_NORMAL: u32 = 0;
pub(super) const DWRITE_FONT_FACE_TYPE_TRUETYPE: u32 = 1;
pub(super) const DWRITE_FONT_FILE_TYPE_TRUETYPE: u32 = 2;
pub(super) const DWRITE_PIXEL_GEOMETRY_FLAT: u32 = 0;
pub(super) const DWRITE_RENDERING_MODE_NATURAL: u32 = 4;
pub(super) const DWRITE_TEXTURE_ALIASED_1X1: u32 = 0;
pub(super) const DWRITE_TEXTURE_CLEARTYPE_3X1: u32 = 1;
pub(super) const D2D1_FIGURE_BEGIN_FILLED: u32 = 0;
pub(super) const D2D1_FIGURE_END_CLOSED: u32 = 1;

const MAX_FONT_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_CUSTOM_COLLECTION_FILES: usize = 64;

const FONT_CANDIDATES: &[(&[u8], &str)] = &[
    // Arch / CachyOS / SteamOS
    (b"/usr/share/fonts/TTF/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    (b"/usr/share/fonts/liberation/LiberationSans-Regular.ttf\0", "LiberationSans-Regular.ttf"),
    (b"/usr/share/fonts/noto/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
    (b"/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf\0", "AdwaitaSans-Regular.ttf"),
    (b"/usr/share/fonts/gnu-free/FreeSans.ttf\0", "FreeSans.ttf"),
    // Ubuntu / Debian / Mint / Pop!_OS
    (b"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    (
        b"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf\0",
        "LiberationSans-Regular.ttf",
    ),
    (
        b"/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf\0",
        "LiberationSans-Regular.ttf",
    ),
    (b"/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
    (b"/usr/share/fonts/truetype/freefont/FreeSans.ttf\0", "FreeSans.ttf"),
    // Fedora / Bazzite / Nobara / RHEL
    (b"/usr/share/fonts/google-noto/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
    (b"/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf\0", "NotoSans-Regular.ttf"),
    (b"/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf\0", "LiberationSans-Regular.ttf"),
    (
        b"/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf\0",
        "LiberationSans-Regular.ttf",
    ),
    (b"/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    // openSUSE Tumbleweed (layout datar di `/usr/share/fonts/truetype/`)
    (b"/usr/share/fonts/truetype/LiberationSans-Regular.ttf\0", "LiberationSans-Regular.ttf"),
    (b"/usr/share/fonts/truetype/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    (b"/usr/share/fonts/truetype/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
    // NixOS
    (
        b"/run/current-system/sw/share/X11/fonts/LiberationSans-Regular.ttf\0",
        "LiberationSans-Regular.ttf",
    ),
    (b"/run/current-system/sw/share/X11/fonts/DejaVuSans.ttf\0", "DejaVuSans.ttf"),
    (b"/run/current-system/sw/share/X11/fonts/NotoSans-Regular.ttf\0", "NotoSans-Regular.ttf"),
];

pub(super) const IID_IUNKNOWN: [u8; 16] = windows_runtime::core::com_types::IID_IUNKNOWN.to_bytes();
pub(super) const IID_IDWRITE_FACTORY: [u8; 16] = [
    0x5A, 0xEE, 0x59, 0xB8, 0x38, 0xD8, 0x5B, 0x4B, 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48,
];
pub(super) const IID_IDWRITE_FACTORY3: [u8; 16] = [
    0xC3, 0x41, 0x1B, 0x9A, 0xBB, 0xD3, 0x6A, 0x46, 0x87, 0xFC, 0xFE, 0x67, 0x55, 0x6A, 0x3B, 0x65,
];
pub(super) const IID_IDWRITE_FONT_COLLECTION: [u8; 16] = [
    0x02, 0xEE, 0x4C, 0xA8, 0xEA, 0x3E, 0xEE, 0x4E, 0xA8, 0x27, 0x87, 0xC1, 0xA0, 0x2A, 0x0F, 0xCC,
];
pub(super) const IID_IDWRITE_FONT_FAMILY: [u8; 16] = [
    0xEF, 0xD8, 0x20, 0xDA, 0x2A, 0x81, 0x43, 0x4C, 0x98, 0x02, 0x62, 0xEC, 0x4A, 0xBD, 0x7A, 0xDD,
];
pub(super) const IID_IDWRITE_FONT: [u8; 16] = [
    0x96, 0x66, 0xD1, 0xAC, 0x14, 0x8C, 0x5D, 0x4F, 0x87, 0x7E, 0xFE, 0x3F, 0xC1, 0xD3, 0x27, 0x37,
];
pub(super) const IID_IDWRITE_FONT_FACE: [u8; 16] = [
    0x4D, 0x80, 0x49, 0x5F, 0x24, 0x70, 0x43, 0x4D, 0xBF, 0xA9, 0xD2, 0x59, 0x84, 0xF5, 0x38, 0x49,
];
pub(super) const IID_IDWRITE_FONT_FILE: [u8; 16] = [
    0x6A, 0x88, 0x9D, 0x73, 0xF5, 0xCE, 0xDC, 0x47, 0x87, 0x69, 0x1A, 0x8B, 0x41, 0xBE, 0xBB, 0xB0,
];
pub(super) const IID_IDWRITE_FONT_FILE_LOADER: [u8; 16] = [
    0x49, 0x50, 0x75, 0x72, 0xF7, 0x5F, 0x5D, 0x43, 0x83, 0x48, 0x4B, 0xE9, 0x7C, 0xFA, 0x6C, 0x7C,
];
pub(super) const IID_IDWRITE_LOCAL_FONT_FILE_LOADER: [u8; 16] = [
    0xEC, 0xF3, 0xD9, 0xB2, 0xFE, 0xC9, 0x11, 0x4A, 0xA2, 0xEC, 0xD8, 0x62, 0x08, 0xF7, 0xC0, 0xA2,
];
pub(super) const IID_IDWRITE_RENDERING_PARAMS: [u8; 16] = [
    0x3A, 0xA5, 0x0D, 0x2F, 0xDD, 0x2A, 0xCD, 0x47, 0x82, 0xEE, 0xD9, 0xEC, 0x34, 0x68, 0x8E, 0x75,
];
pub(super) const IID_IDWRITE_GLYPH_RUN_ANALYSIS: [u8; 16] = [
    0xF7, 0xDB, 0x97, 0x7D, 0x85, 0xE0, 0xD4, 0x42, 0x81, 0xE3, 0x6A, 0x88, 0x3B, 0xDE, 0xD1, 0x18,
];

pub(super) const FAMILY_NAME_UTF16: &[u16] = &[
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
pub(super) const FACE_NAME_UTF16: &[u16] =
    &[b'R' as u16, b'e' as u16, b'g' as u16, b'u' as u16, b'l' as u16, b'a' as u16, b'r' as u16];
pub(super) const LOCALE_UTF16: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16];

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DWriteFontMetrics {
    pub(super) design_units_per_em: u16,
    pub(super) ascent: u16,
    pub(super) descent: u16,
    pub(super) line_gap: i16,
    pub(super) cap_height: u16,
    pub(super) x_height: u16,
    pub(super) underline_position: i16,
    pub(super) underline_thickness: u16,
    pub(super) strikethrough_position: i16,
    pub(super) strikethrough_thickness: u16,
}
const _: () = assert!(core::mem::size_of::<DWriteFontMetrics>() == 20);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DWriteGlyphMetrics {
    pub(super) left_side_bearing: i32,
    pub(super) advance_width: u32,
    pub(super) right_side_bearing: i32,
    pub(super) top_side_bearing: i32,
    pub(super) advance_height: u32,
    pub(super) bottom_side_bearing: i32,
    pub(super) vertical_origin_y: i32,
}
const _: () = assert!(core::mem::size_of::<DWriteGlyphMetrics>() == 28);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DWriteMatrix {
    pub(super) m11: f32,
    pub(super) m12: f32,
    pub(super) m21: f32,
    pub(super) m22: f32,
    pub(super) dx: f32,
    pub(super) dy: f32,
}
const _: () = assert!(core::mem::size_of::<DWriteMatrix>() == 24);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DWriteGlyphOffset {
    pub(super) advance_offset: f32,
    pub(super) ascender_offset: f32,
}
const _: () = assert!(core::mem::size_of::<DWriteGlyphOffset>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DWriteGlyphRun {
    pub(super) font_face: u64,
    pub(super) font_em_size: f32,
    pub(super) glyph_count: u32,
    pub(super) glyph_indices: *const u16,
    pub(super) glyph_advances: *const f32,
    pub(super) glyph_offsets: *const DWriteGlyphOffset,
    pub(super) is_sideways: i32,
    pub(super) bidi_level: u32,
}
const _: () = assert!(core::mem::size_of::<DWriteGlyphRun>() == 48);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DWriteRect {
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
}
const _: () = assert!(core::mem::size_of::<DWriteRect>() == 16);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct D2dPoint2F {
    pub(super) x: f32,
    pub(super) y: f32,
}
const _: () = assert!(core::mem::size_of::<D2dPoint2F>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct D2dBezierSegment {
    pub(super) point1: D2dPoint2F,
    pub(super) point2: D2dPoint2F,
    pub(super) point3: D2dPoint2F,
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

pub(super) struct FontRecord {
    pub(super) bytes: Vec<u8>,
    pub(super) win_path_utf16: Vec<u16>,
    pub(super) ref_key_bytes: Vec<u8>,
    pub(super) is_custom: bool,
}

impl FontRecord {
    pub(super) fn new(bytes: Vec<u8>, win_path: &str) -> Self {
        Self::new_inner(bytes, win_path, false)
    }

    pub(super) fn new_custom(bytes: Vec<u8>) -> Self {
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

pub(super) fn ttf_to_dwrite_metrics(m: TtfFontMetrics) -> DWriteFontMetrics {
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
pub(super) struct RenderingParamsData {
    pub(super) gamma: f32,
    pub(super) enhanced_contrast: f32,
    pub(super) cleartype_level: f32,
    pub(super) pixel_geometry: u32,
    pub(super) rendering_mode: u32,
}

pub(super) enum ComPayload {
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
pub(super) struct ComObj {
    pub(super) vtbl: *const usize,
    /// `0` menandakan singleton statis imortal; `>= 1` menandakan objek heap milik `Box<ComObj>`.
    pub(super) ref_count: AtomicU32,
    pub(super) payload: ComPayload,
}
// SAFETY: Objek COM hanya memegang `Arc` read-only, data imutabel, dan `AtomicU32` refcount.
unsafe impl Sync for ComObj {}
// SAFETY: Objek COM dapat dialihkan antar-thread Chromium sesuai aturan COM MTA.
unsafe impl Send for ComObj {}

struct DWriteVtbls {
    factory: [usize; 47],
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

pub(super) struct DWriteState {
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
    if let Some(home) = crate::win32::kernel32::lookup_env_value(b"HOME") {
        for &(rel, basename) in &[
            (b"/.local/share/fonts/LiberationSans-Regular.ttf\0".as_slice(), "LiberationSans-Regular.ttf"),
            (b"/.local/share/fonts/DejaVuSans.ttf\0".as_slice(), "DejaVuSans.ttf"),
            (b"/.local/share/fonts/NotoSans-Regular.ttf\0".as_slice(), "NotoSans-Regular.ttf"),
        ] {
            let mut full = Vec::with_capacity(home.len().saturating_add(rel.len()));
            full.extend_from_slice(&home);
            full.extend_from_slice(rel);
            if let Some(bytes) = read_host_file(&full) {
                return (bytes, basename);
            }
        }
    }
    (Vec::new(), "DejaVuSans.ttf")
}

pub(super) fn state_ref() -> &'static DWriteState {
    if !INIT_DONE.load(Ordering::Acquire) {
        let _ = init_dwrite_state();
    }
    let ptr = core::ptr::with_exposed_provenance::<DWriteState>(
        usize::try_from(STATE_PTR.load(Ordering::Acquire)).unwrap_or(0),
    );
    // SAFETY: `STATE_PTR` diinisialisasi sekali via `Box::leak` sebelum `INIT_DONE = true`.
    unsafe { &*ptr }
}

pub(super) const STATIC_REF_COUNT: u32 = u32::MAX;

impl ComObj {
    pub(super) fn is_static(&self) -> bool {
        self.ref_count.load(Ordering::Relaxed) == STATIC_REF_COUNT
    }
}

pub(super) fn com_obj_from_addr(addr: u64) -> Option<&'static ComObj> {
    let raw = usize::try_from(addr).ok()?;
    if raw == 0 {
        return None;
    }
    let ptr = core::ptr::with_exposed_provenance::<ComObj>(raw);
    // SAFETY: Pemanggil COM Win64 meneruskan pointer `this` valid milik `ComObj` yang hidup.
    Some(unsafe { &*ptr })
}

pub(super) fn alloc_com_obj(vtbl: *const usize, payload: ComPayload) -> u64 {
    let boxed = Box::new(ComObj { vtbl, ref_count: AtomicU32::new(1), payload });
    let ptr = Box::into_raw(boxed);
    u64::try_from(ptr.expose_provenance()).unwrap_or(0)
}

pub(super) fn addr_of_static_obj(obj: &ComObj) -> u64 {
    u64::try_from(core::ptr::from_ref(obj).expose_provenance()).unwrap_or(0)
}

pub(super) fn matches_iid(iid_ptr: *const u8, expected: &[u8; 16]) -> bool {
    if iid_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win64 menjamin `iid_ptr` readable 16 byte bila non-null.
    unsafe { core::slice::from_raw_parts(iid_ptr, 16) == expected }
}

pub(super) fn write_out_u64(out: *mut u64, val: u64) -> bool {
    // SAFETY: `out` diverifikasi non-null dan ditulis `write_unaligned` oleh `guest_mem::write_opt`.
    unsafe { crate::win32::guest_mem::write_opt(out, val) }
}

pub(super) fn com_external_add_ref(obj: u64) {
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

pub(super) fn com_external_release(obj: u64) {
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

pub(super) fn font_record_from_obj(this: u64) -> Arc<FontRecord> {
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

pub(super) fn com_ref_dec(ref_count: &AtomicU32) -> (u32, bool) {
    loop {
        let cur = ref_count.load(Ordering::Acquire);
        if cur == STATIC_REF_COUNT {
            return (1, false);
        }
        if cur == 0 {
            return (0, false);
        }
        if ref_count
            .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return (cur - 1, cur == 1);
        }
    }
}

extern "win64" fn dw_add_ref(this: u64) -> u32 {
    let Some(obj) = com_obj_from_addr(this) else {
        return 1;
    };
    loop {
        let cur = obj.ref_count.load(Ordering::Relaxed);
        if cur == STATIC_REF_COUNT {
            return 1;
        }
        if cur == 0 {
            return 0;
        }
        let next = cur.saturating_add(1).min(STATIC_REF_COUNT - 1);
        if obj
            .ref_count
            .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return next;
        }
    }
}

extern "win64" fn dw_release(this: u64) -> u32 {
    let Some(obj) = com_obj_from_addr(this) else {
        return 1;
    };
    let (remaining, should_free) = com_ref_dec(&obj.ref_count);
    if should_free {
        core::sync::atomic::fence(Ordering::Acquire);
        let ptr =
            core::ptr::with_exposed_provenance_mut::<ComObj>(usize::try_from(this).unwrap_or(0));
        // SAFETY: Tepat satu thread menurunkan `ref_count` dari `1` ke `0` lewat CAS;
        // provenance telah di-expose di `alloc_com_obj`.
        unsafe { drop(Box::from_raw(ptr)) };
    }
    remaining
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
    qi_helper(this, iid, ppv, &[&IID_IDWRITE_FACTORY, &IID_IDWRITE_FACTORY3])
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
                // Slot 24..46 (`IDWriteFactory1`..`IDWriteFactory3`) default ke `E_NOTIMPL`.
                stub, stub, stub, stub, stub, stub, stub, stub,
                stub, stub, stub, stub, stub, stub, stub, stub,
                stub, stub, stub, stub, stub, stub, stub,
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
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Factory,
            },
            collection: ComObj {
                vtbl: vtbls.collection.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Collection(vec![Arc::clone(&sys_font)]),
            },
            family: ComObj {
                vtbl: vtbls.family.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Family(vec![Arc::clone(&sys_font)]),
            },
            font: ComObj {
                vtbl: vtbls.font.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Font(Arc::clone(&sys_font)),
            },
            font_face: ComObj {
                vtbl: vtbls.font_face.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::FontFace(Arc::clone(&sys_font)),
            },
            font_file: ComObj {
                vtbl: vtbls.font_file.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::FontFile {
                    font: Arc::clone(&sys_font),
                    custom_key: None,
                    custom_loader: 0,
                },
            },
            loader: ComObj {
                vtbl: vtbls.loader.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::LocalLoader,
            },
            stream: ComObj {
                vtbl: vtbls.stream.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Stream(Arc::clone(&sys_font)),
            },
            family_names: ComObj {
                vtbl: vtbls.strings.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Strings(0),
            },
            face_names: ComObj {
                vtbl: vtbls.strings.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
                payload: ComPayload::Strings(1),
            },
            default_params: ComObj {
                vtbl: vtbls.rendering_params.as_ptr(),
                ref_count: AtomicU32::new(STATIC_REF_COUNT),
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
            u64::try_from(core::ptr::from_ref(state).expose_provenance()).unwrap_or(0),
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
    if matches_iid(iid, &IID_IUNKNOWN)
        || matches_iid(iid, &IID_IDWRITE_FACTORY)
        || matches_iid(iid, &IID_IDWRITE_FACTORY3)
    {
        let (factory_addr, _coll_addr) = init_dwrite_state();
        write_out_u64(factory_out, factory_addr);
        S_OK
    } else {
        E_NOTIMPL
    }
}


extern "win64" fn dwrite_create_factory(
    factory_type: u32,
    iid: *const u8,
    factory_out: *mut u64,
) -> u32 {
    dwrite_create_factory_impl(factory_type, iid, factory_out)
}

/// resolve_dwrite_symbol - Resolver tunggal modul builtin `dwrite.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol didukung oleh `dwrite.dll`.
///
/// # Context
/// Dipanggil oleh `ModuleLoader` untuk impor statis maupun `GetProcAddress`.
pub fn resolve_dwrite_symbol(lookup: portable_executable::SymbolLookup<'_>) -> Option<portable_executable::VirtualAddress> {
    let addr = match lookup {
        portable_executable::SymbolLookup::Name("DWriteCreateFactory") => {
            (dwrite_create_factory as *const ()).addr()
        }
        _ => return None,
    };
    Some(portable_executable::VirtualAddress::new(u64::try_from(addr).ok()?))
}
