// Copyright (c) budicuy by dolphin developer 2026
//! Decoder PNG (`libpng16.so.16`) dan rasterizer teks (`libfreetype.so.6`) untuk canvas GDI.

use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::sync::{Mutex, OnceLock};

use crate::backend::process::ffi::DynamicLibrary;


// --- ABI libpng16 simplified API (terverifikasi dari `/usr/include/libpng16/png.h`) ---

type RenderedGlyph = (i32, i32, i32, i32, u32, u32, Vec<u8>);

const PNG_IMAGE_VERSION: u32 = 1;
const PNG_FORMAT_BGRA: u32 = 19;

#[repr(C)]
struct PngImage {
    opaque: *mut c_void,
    version: u32,
    width: u32,
    height: u32,
    format: u32,
    flags: u32,
    colormap_entries: u32,
    warning_or_error: u32,
    message: [u8; 64],
    _pad: [u8; 4],
}

const _: () = assert!(core::mem::size_of::<PngImage>() == 104);
const _: () = assert!(core::mem::offset_of!(PngImage, version) == 8);
const _: () = assert!(core::mem::offset_of!(PngImage, width) == 12);
const _: () = assert!(core::mem::offset_of!(PngImage, height) == 16);
const _: () = assert!(core::mem::offset_of!(PngImage, format) == 20);

type PngBeginReadFileFn = unsafe extern "C" fn(*mut PngImage, *const c_char) -> c_int;
type PngBeginReadMemFn = unsafe extern "C" fn(*mut PngImage, *const c_void, usize) -> c_int;
type PngFinishReadFn =
    unsafe extern "C" fn(*mut PngImage, *const c_void, *mut c_void, i32, *mut c_void) -> c_int;
type PngImageFreeFn = unsafe extern "C" fn(*mut PngImage);

struct LibPngApi {
    _lib: DynamicLibrary,
    begin_read_file: PngBeginReadFileFn,
    begin_read_mem: Option<PngBeginReadMemFn>,
    finish_read: PngFinishReadFn,
    image_free: PngImageFreeFn,
}

// SAFETY: Fungsi `libpng16.so.16` bersifat thread-safe pada `png_image` terpisah dan hidup `'static`.
unsafe impl Send for LibPngApi {}
// SAFETY: Sama seperti di atas.
unsafe impl Sync for LibPngApi {}

fn png_api() -> Option<&'static LibPngApi> {
    static API: OnceLock<Option<LibPngApi>> = OnceLock::new();
    API.get_or_init(|| {
        let lib = DynamicLibrary::open("libpng16.so.16")
            .or_else(|_| DynamicLibrary::open("libpng16.so"))
            .ok()?;
        // SAFETY: Signature cocok dengan ABI publik `libpng16` simplified API.
        unsafe {
            let begin_read_file: PngBeginReadFileFn =
                lib.symbol_as("png_image_begin_read_from_file").ok()?;
            let begin_read_mem: Option<PngBeginReadMemFn> =
                lib.symbol_as("png_image_begin_read_from_memory").ok();
            let finish_read: PngFinishReadFn = lib.symbol_as("png_image_finish_read").ok()?;
            let image_free: PngImageFreeFn = lib.symbol_as("png_image_free").ok()?;
            Some(LibPngApi {
                _lib: lib,
                begin_read_file,
                begin_read_mem,
                finish_read,
                image_free,
            })
        }
    })
    .as_ref()
}

/// decode_png_file_bgra - Mendekode file PNG Linux ke piksel `BGRA8888` straight alpha.
pub fn decode_png_file_bgra(path_nul: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if path_nul.is_empty() || path_nul.last().copied() != Some(0) {
        return None;
    }
    let api = png_api()?;
    let mut img = PngImage {
        opaque: core::ptr::null_mut(),
        version: PNG_IMAGE_VERSION,
        width: 0,
        height: 0,
        format: 0,
        flags: 0,
        colormap_entries: 0,
        warning_or_error: 0,
        message: [0u8; 64],
        _pad: [0u8; 4],
    };
    // SAFETY: `path_nul` null-terminated dan `img` terinisialisasi dengan `PNG_IMAGE_VERSION = 1`.
    let ok = unsafe { (api.begin_read_file)(&mut img, path_nul.as_ptr().cast::<c_char>()) };
    if ok == 0 || img.width == 0 || img.height == 0 || img.width > 8192 || img.height > 8192 {
        // SAFETY: Bebaskan state opaque `png_image`.
        unsafe { (api.image_free)(&mut img) };
        return None;
    }
    img.format = PNG_FORMAT_BGRA;
    let total = usize::try_from(img.width)
        .ok()?
        .checked_mul(usize::try_from(img.height).ok()?)?
        .checked_mul(4)?;
    let mut pixels = vec![0u8; total];
    // SAFETY: `pixels` berukuran tepat `width * height * 4` sesuai `PNG_FORMAT_BGRA`.
    let ok2 = unsafe {
        (api.finish_read)(
            &mut img,
            core::ptr::null(),
            pixels.as_mut_ptr().cast::<c_void>(),
            0,
            core::ptr::null_mut(),
        )
    };
    // SAFETY: Selalu bebaskan `png_image` setelah selesai.
    unsafe { (api.image_free)(&mut img) };
    if ok2 == 0 {
        return None;
    }
    Some((img.width, img.height, pixels))
}

/// decode_png_bytes_bgra - Mendekode buffer PNG di memori ke piksel `BGRA8888` straight alpha.
pub fn decode_png_bytes_bgra(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if bytes.is_empty() {
        return None;
    }
    let api = png_api()?;
    let begin_read_mem = api.begin_read_mem?;
    let mut img = PngImage {
        opaque: core::ptr::null_mut(),
        version: PNG_IMAGE_VERSION,
        width: 0,
        height: 0,
        format: 0,
        flags: 0,
        colormap_entries: 0,
        warning_or_error: 0,
        message: [0u8; 64],
        _pad: [0u8; 4],
    };
    // SAFETY: `bytes` valid sepanjang panggilan `png_image_begin_read_from_memory`.
    let ok = unsafe { begin_read_mem(&mut img, bytes.as_ptr().cast::<c_void>(), bytes.len()) };
    if ok == 0 || img.width == 0 || img.height == 0 || img.width > 8192 || img.height > 8192 {
        // SAFETY: Bebaskan state opaque `png_image`.
        unsafe { (api.image_free)(&mut img) };
        return None;
    }
    img.format = PNG_FORMAT_BGRA;
    let total = usize::try_from(img.width)
        .ok()?
        .checked_mul(usize::try_from(img.height).ok()?)?
        .checked_mul(4)?;
    let mut pixels = vec![0u8; total];
    // SAFETY: `pixels` berukuran tepat `width * height * 4` sesuai `PNG_FORMAT_BGRA`.
    let ok2 = unsafe {
        (api.finish_read)(
            &mut img,
            core::ptr::null(),
            pixels.as_mut_ptr().cast::<c_void>(),
            0,
            core::ptr::null_mut(),
        )
    };
    // SAFETY: Selalu bebaskan `png_image` setelah selesai.
    unsafe { (api.image_free)(&mut img) };
    if ok2 == 0 {
        return None;
    }
    Some((img.width, img.height, pixels))
}

// --- ABI libfreetype.so.6 (offset terverifikasi dari `/usr/include/freetype2/freetype/freetype.h`) ---

const FT_LOAD_RENDER: i32 = 4;
const FT_FACE_GLYPH_OFFSET: usize = 152;
const FT_FACE_SIZE_OFFSET: usize = 160;
const FT_SIZE_METRICS_OFFSET: usize = 24;
const FT_METRICS_ASCENDER_OFFSET: usize = 24;
const FT_METRICS_DESCENDER_OFFSET: usize = 32;
const FT_GLYPH_ADVANCE_X_OFFSET: usize = 128;
const FT_GLYPH_BITMAP_OFFSET: usize = 152;
const FT_GLYPH_BITMAP_LEFT_OFFSET: usize = 192;
const FT_GLYPH_BITMAP_TOP_OFFSET: usize = 196;
const FT_BITMAP_ROWS_OFFSET: usize = 0;
const FT_BITMAP_WIDTH_OFFSET: usize = 4;
const FT_BITMAP_PITCH_OFFSET: usize = 8;
const FT_BITMAP_BUFFER_OFFSET: usize = 16;

type FtInitFn = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
type FtNewFaceFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_long, *mut *mut c_void) -> c_int;
type FtSetPixelSizesFn = unsafe extern "C" fn(*mut c_void, c_uint, c_uint) -> c_int;
type FtGetCharIndexFn = unsafe extern "C" fn(*mut c_void, c_ulong) -> c_uint;
type FtLoadGlyphFn = unsafe extern "C" fn(*mut c_void, c_uint, i32) -> c_int;

type FtDoneFaceFn = unsafe extern "C" fn(*mut c_void) -> c_int;

#[derive(Clone, Debug)]
struct SfntFontMeta {
    units_per_em: i32,
    hhea_ascent: i32,
    hhea_descent: i32,
    win_ascent: i32,
    win_descent: i32,
    is_bold: bool,
    aliases: Vec<String>,
}

fn parse_sfnt_meta(path: &str) -> SfntFontMeta {
    let mut meta = SfntFontMeta {
        units_per_em: 1000,
        hhea_ascent: 800,
        hhea_descent: -200,
        win_ascent: 1000,
        win_descent: 250,
        is_bold: path.to_ascii_lowercase().contains("bold")
            || path.to_ascii_lowercase().contains("heavy"),
        aliases: Vec::new(),
    };
    let Ok(data) = std::fs::read(path) else {
        return meta;
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let s = data.get(off..off + 2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    };
    let read_i16 = |off: usize| -> Option<i16> {
        let s = data.get(off..off + 2)?;
        Some(i16::from_be_bytes([s[0], s[1]]))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s = data.get(off..off + 4)?;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    };
    let dir_off = if data.get(0..4) == Some(b"ttcf") {
        usize::try_from(read_u32(12).unwrap_or(0)).unwrap_or(0)
    } else {
        0
    };
    let Some(ntables) = read_u16(dir_off + 4) else {
        return meta;
    };
    let mut head_off = None;
    let mut hhea_off = None;
    let mut os2_off = None;
    let mut name_off = None;
    for i in 0..usize::from(ntables) {
        let rec = dir_off + 12 + i * 16;
        let Some(tag) = data.get(rec..rec + 4) else {
            break;
        };
        let Some(toff) = read_u32(rec + 8).and_then(|v| usize::try_from(v).ok()) else {
            continue;
        };
        match tag {
            b"head" => head_off = Some(toff),
            b"hhea" => hhea_off = Some(toff),
            b"OS/2" => os2_off = Some(toff),
            b"name" => name_off = Some(toff),
            _ => {}
        }
    }
    if let Some(off) = head_off
        && let Some(upem) = read_u16(off + 18)
        && upem > 0
    {
        meta.units_per_em = i32::from(upem);
    }
    if let Some(off) = hhea_off {
        if let Some(a) = read_i16(off + 4) {
            meta.hhea_ascent = i32::from(a);
        }
        if let Some(d) = read_i16(off + 6) {
            meta.hhea_descent = i32::from(d);
        }
    }
    if let Some(off) = os2_off {
        if let Some(wt) = read_u16(off + 4)
            && wt >= 600
        {
            meta.is_bold = true;
        }
        if let Some(wa) = read_u16(off + 74)
            && let Some(wd) = read_u16(off + 76)
            && (wa > 0 || wd > 0)
        {
            meta.win_ascent = i32::from(wa);
            meta.win_descent = i32::from(wd);
        }
    }
    if let Some(off) = name_off
        && let Some(count) = read_u16(off + 2)
        && let Some(str_off) = read_u16(off + 4)
    {
        let base = off + usize::from(str_off);
        for i in 0..usize::from(count).min(256) {
            let rec = off + 6 + i * 12;
            let Some(plat) = read_u16(rec) else { break };
            let Some(name_id) = read_u16(rec + 6) else { break };
            let Some(len) = read_u16(rec + 8) else { break };
            let Some(soff) = read_u16(rec + 10) else { break };
            if !matches!(name_id, 1 | 4 | 16) {
                continue;
            }
            let start = base + usize::from(soff);
            let end = start + usize::from(len);
            let Some(bytes) = data.get(start..end) else {
                continue;
            };
            let decoded = if plat == 3 || plat == 0 {
                let mut u16s = Vec::with_capacity(bytes.len() / 2);
                for pair in bytes.as_chunks::<2>().0 {
                    u16s.push(u16::from_be_bytes([pair[0], pair[1]]));
                }
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            };
            let norm = decoded.trim().to_lowercase();
            if !norm.is_empty() && !meta.aliases.iter().any(|a| a == &norm) {
                meta.aliases.push(norm);
            }
        }
    }
    meta
}

fn calc_ppem_for_height(meta: &SfntFontMeta, lf_height: i32) -> u32 {
    let h = if lf_height == 0 { 16 } else { lf_height };
    if h > 0 {
        let win_sum = meta.win_ascent.saturating_add(meta.win_descent);
        let units = if win_sum > 0 {
            win_sum
        } else {
            meta.hhea_ascent.saturating_sub(meta.hhea_descent).max(1)
        };
        let upem = meta.units_per_em.max(1);
        let mut ppem = (i64::from(upem) * i64::from(h)) / i64::from(units);
        if ppem > 1 && (i64::from(units) * ppem) / i64::from(upem) > i64::from(h) {
            ppem -= 1;
        }
        u32::try_from(ppem.clamp(8, 128)).unwrap_or(14)
    } else {
        h.unsigned_abs().clamp(8, 128)
    }
}

struct LoadedFace {
    face: *mut c_void,
    path: String,
    is_game_font: bool,
    meta: SfntFontMeta,
}

pub(super) struct FtRuntime {
    _lib: DynamicLibrary,
    library: *mut c_void,
    new_face: FtNewFaceFn,
    done_face: Option<FtDoneFaceFn>,
    set_pixel_sizes: FtSetPixelSizesFn,
    get_char_index: FtGetCharIndexFn,
    load_glyph: FtLoadGlyphFn,
    faces: Vec<LoadedFace>,
}

// SAFETY: Seluruh akses `FtRuntime` diserialisasi melalui `Mutex`.
unsafe impl Send for FtRuntime {}

pub(super) fn ft_state() -> &'static Mutex<Option<FtRuntime>> {
    static FT: OnceLock<Mutex<Option<FtRuntime>>> = OnceLock::new();
    FT.get_or_init(|| {
        let rt = (|| -> Option<FtRuntime> {
            let lib = DynamicLibrary::open("libfreetype.so.6")
                .or_else(|_| DynamicLibrary::open("libfreetype.so"))
                .ok()?;
            // SAFETY: Simbol resmi ABI `libfreetype.so.6`.
            unsafe {
                let init: FtInitFn = lib.symbol_as("FT_Init_FreeType").ok()?;
                let new_face: FtNewFaceFn = lib.symbol_as("FT_New_Face").ok()?;
                let done_face: Option<FtDoneFaceFn> = lib.symbol_as("FT_Done_Face").ok();
                let set_pixel_sizes: FtSetPixelSizesFn =
                    lib.symbol_as("FT_Set_Pixel_Sizes").ok()?;
                let get_char_index: FtGetCharIndexFn = lib.symbol_as("FT_Get_Char_Index").ok()?;
                let load_glyph: FtLoadGlyphFn = lib.symbol_as("FT_Load_Glyph").ok()?;
                let mut ft_lib: *mut c_void = core::ptr::null_mut();
                if init(&mut ft_lib) != 0 || ft_lib.is_null() {
                    return None;
                }
                let mut rt = FtRuntime {
                    _lib: lib,
                    library: ft_lib,
                    new_face,
                    done_face,
                    set_pixel_sizes,
                    get_char_index,
                    load_glyph,
                    faces: Vec::new(),
                };
                for fallback in [
                    // Arch / CachyOS / SteamOS
                    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/noto/NotoSans-Bold.ttf",
                    "/usr/share/fonts/TTF/DejaVuSans.ttf",
                    "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
                    "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
                    "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Bold.ttc",
                    // Ubuntu / Debian / Linux Mint / Pop!_OS
                    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
                    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
                    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
                    "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
                    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
                    // Fedora / Bazzite / Nobara / openSUSE / RHEL
                    "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/google-noto/NotoSans-Bold.ttf",
                    "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf",
                    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
                    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
                    "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf",
                    "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
                    "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Bold.ttf",
                    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Bold.ttc",
                    // openSUSE Tumbleweed (layout datar di `/usr/share/fonts/truetype/`)
                    "/usr/share/fonts/truetype/LiberationSans-Regular.ttf",
                    "/usr/share/fonts/truetype/LiberationSans-Bold.ttf",
                    "/usr/share/fonts/truetype/DejaVuSans.ttf",
                    "/usr/share/fonts/truetype/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/truetype/NotoSans-Regular.ttf",
                    "/usr/share/fonts/truetype/NotoSans-Bold.ttf",
                    // NixOS
                    "/run/current-system/sw/share/X11/fonts/NotoSans-Regular.ttf",
                    "/run/current-system/sw/share/X11/fonts/NotoSans-Bold.ttf",
                    "/run/current-system/sw/share/X11/fonts/DejaVuSans.ttf",
                    "/run/current-system/sw/share/X11/fonts/DejaVuSans-Bold.ttf",
                    "/run/current-system/sw/share/X11/fonts/LiberationSans-Regular.ttf",
                    "/run/current-system/sw/share/X11/fonts/LiberationSans-Bold.ttf",
                ] {
                    rt.try_load_font_path(fallback, false);
                }
                if rt.faces.is_empty()
                    && let Ok(home) = std::env::var("HOME")
                    && let Ok(entries) = std::fs::read_dir(std::path::Path::new(&home).join(".local/share/fonts"))
                {
                    for entry in entries.flatten().take(32) {
                        let p = entry.path();
                        if let Some(ext) = p.extension().and_then(|e| e.to_str())
                            && matches!(ext.to_ascii_lowercase().as_str(), "ttf" | "otf" | "ttc")
                            && let Some(s) = p.to_str()
                        {
                            rt.try_load_font_path(s, false);
                        }
                    }
                }
                Some(rt)
            }
        })();
        Mutex::new(rt)
    })
}

#[derive(Clone, Debug)]
pub struct FontSpec {
    pub lf_height: i32,
    pub lf_weight: i32,
    pub face_name: String,
}

impl Default for FontSpec {
    fn default() -> Self {
        Self {
            lf_height: -15,
            lf_weight: 400,
            face_name: String::new(),
        }
    }
}

impl FtRuntime {
    fn try_load_font_path(&mut self, host_path: &str, is_game_font: bool) {
        if self.faces.iter().any(|f| f.path == host_path) {
            return;
        }
        let Ok(cpath) = std::ffi::CString::new(host_path) else {
            return;
        };
        let mut face: *mut c_void = core::ptr::null_mut();
        // SAFETY: `self.library` dan `cpath` valid.
        let rc = unsafe { (self.new_face)(self.library, cpath.as_ptr(), 0, &mut face) };
        if rc == 0 && !face.is_null() {
            let meta = parse_sfnt_meta(host_path);
            let entry = LoadedFace {
                face,
                path: host_path.to_string(),
                is_game_font,
                meta,
            };
            if is_game_font {
                self.faces.insert(0, entry);
            } else {
                self.faces.push(entry);
            }
        }
    }

    fn remove_font_path(&mut self, host_path: &str) {
        if let Some(pos) = self.faces.iter().position(|f| f.path == host_path) {
            let removed = self.faces.remove(pos);
            if let Some(done) = self.done_face {
                // SAFETY: `removed.face` valid dan sudah dikeluarkan dari `self.faces`.
                unsafe {
                    let _ = done(removed.face);
                }
            }
        }
    }

    fn face_priority_order(&self, spec: &FontSpec) -> Vec<usize> {
        let req = spec.face_name.trim().to_lowercase();
        let want_bold = spec.lf_weight >= 600;
        let mut order = Vec::with_capacity(self.faces.len());
        // 1) Cocokkan nama font eksplisit (prioritas font game terdaftar jika cocok).
        if !req.is_empty() {
            for (i, f) in self.faces.iter().enumerate() {
                if f.meta.aliases.iter().any(|a| a == &req || a.contains(&req) || req.contains(a.as_str())) {
                    order.push(i);
                }
            }
        }
        // 2) Font sistem sesuai bold/regular (mencegah font game berat menimpa Arial/MS Shell Dlg).
        for (i, f) in self.faces.iter().enumerate() {
            if !f.is_game_font && f.meta.is_bold == want_bold && !order.contains(&i) {
                order.push(i);
            }
        }
        for (i, f) in self.faces.iter().enumerate() {
            if !f.is_game_font && !order.contains(&i) {
                order.push(i);
            }
        }
        // 3) Sisa font (termasuk font game untuk fallback glyph CJK/simbol).
        for i in 0..self.faces.len() {
            if !order.contains(&i) {
                order.push(i);
            }
        }
        order
    }

    pub(super) fn metrics_for_spec(&self, spec: &FontSpec) -> (u32, i32, i32, i32) {
        let order = self.face_priority_order(spec);
        let Some(&idx) = order.first() else {
            let px = spec.lf_height.unsigned_abs().clamp(10, 96);
            let asc = i32::try_from(px).unwrap_or(14);
            let desc = (asc / 4).max(3);
            return (px, asc, desc, asc + desc);
        };
        let meta = &self.faces[idx].meta;
        let ppem = calc_ppem_for_height(meta, spec.lf_height);
        let upem = i64::from(meta.units_per_em.max(1));
        let h_asc = i64::from(meta.hhea_ascent.max(1));
        let h_desc = i64::from((-meta.hhea_descent).max(0));
        let asc = i32::try_from(((h_asc * i64::from(ppem) + upem / 2) / upem).max(1)).unwrap_or(12);
        let desc = i32::try_from(((h_desc * i64::from(ppem) + upem / 2) / upem).max(2)).unwrap_or(4);
        (ppem, asc, desc, asc + desc)
    }

    pub(super) fn render_glyph(&mut self, ch: char, spec: &FontSpec) -> Option<RenderedGlyph> {
        let code = ch as c_ulong;
        let order = self.face_priority_order(spec);
        for idx in order {
            let face = self.faces[idx].face;
            let ppem = calc_ppem_for_height(&self.faces[idx].meta, spec.lf_height);
            // SAFETY: `face` adalah `FT_Face` valid yang hidup di `self.faces`.
            let gid = unsafe { (self.get_char_index)(face, code) };
            if gid == 0 {
                continue;
            }
            // SAFETY: `face` valid.
            unsafe {
                let _ = (self.set_pixel_sizes)(face, 0, ppem.clamp(8, 128));
                if (self.load_glyph)(face, gid, FT_LOAD_RENDER) != 0 {
                    continue;
                }
                let fptr = face.cast::<u8>();
                let glyph = fptr.add(FT_FACE_GLYPH_OFFSET).cast::<*const u8>().read_unaligned();
                let size_ptr = fptr.add(FT_FACE_SIZE_OFFSET).cast::<*const u8>().read_unaligned();
                if glyph.is_null() || size_ptr.is_null() {
                    continue;
                }
                let asc_26_6 = size_ptr
                    .add(FT_SIZE_METRICS_OFFSET + FT_METRICS_ASCENDER_OFFSET)
                    .cast::<i64>()
                    .read_unaligned();
                let _desc_26_6 = size_ptr
                    .add(FT_SIZE_METRICS_OFFSET + FT_METRICS_DESCENDER_OFFSET)
                    .cast::<i64>()
                    .read_unaligned();
                let ascender = i32::try_from((asc_26_6 + 32) >> 6)
                    .unwrap_or(i32::try_from(ppem).unwrap_or(14));
                let adv_26_6 = glyph
                    .add(FT_GLYPH_ADVANCE_X_OFFSET)
                    .cast::<i64>()
                    .read_unaligned();
                let advance = i32::try_from((adv_26_6 + 32) >> 6).unwrap_or(8);
                let bm = glyph.add(FT_GLYPH_BITMAP_OFFSET);
                let rows = bm.add(FT_BITMAP_ROWS_OFFSET).cast::<u32>().read_unaligned();
                let width = bm.add(FT_BITMAP_WIDTH_OFFSET).cast::<u32>().read_unaligned();
                let pitch = bm.add(FT_BITMAP_PITCH_OFFSET).cast::<i32>().read_unaligned();
                let buf_ptr = bm
                    .add(FT_BITMAP_BUFFER_OFFSET)
                    .cast::<*const u8>()
                    .read_unaligned();
                let bm_left = glyph
                    .add(FT_GLYPH_BITMAP_LEFT_OFFSET)
                    .cast::<i32>()
                    .read_unaligned();
                let bm_top = glyph
                    .add(FT_GLYPH_BITMAP_TOP_OFFSET)
                    .cast::<i32>()
                    .read_unaligned();
                let mut alpha = Vec::new();
                if rows > 0 && width > 0 && !buf_ptr.is_null() {
                    let w_us = usize::try_from(width).unwrap_or(0);
                    let r_us = usize::try_from(rows).unwrap_or(0);
                    let p_abs = usize::try_from(pitch.unsigned_abs()).unwrap_or(w_us);
                    alpha.resize(w_us.saturating_mul(r_us), 0);
                    for row in 0..r_us {
                        let src_row = if pitch >= 0 {
                            buf_ptr.add(row * p_abs)
                        } else {
                            buf_ptr.add((r_us - 1 - row) * p_abs)
                        };
                        core::ptr::copy_nonoverlapping(
                            src_row,
                            alpha.as_mut_ptr().add(row * w_us),
                            w_us.min(p_abs),
                        );
                    }
                }
                return Some((advance, ascender, bm_left, bm_top, width, rows, alpha));
            }
        }
        None
    }
}

/// register_game_font_w - Mendaftarkan file font Windows (dari `AddFontResourceExW`) ke FreeType.
pub fn register_game_font_w(path_w: *const u16) {
    if path_w.is_null() {
        return;
    }
    let mut u16s = Vec::new();
    for i in 0..512 {
        // SAFETY: `path_w` UTF-16LE null-terminated.
        let c = unsafe { path_w.add(i).read_unaligned() };
        if c == 0 {
            break;
        }
        u16s.push(c);
    }
    let win_path = String::from_utf16_lossy(&u16s);
    if let Some(host_nul) = linux_host::resolve_active_existing_path(&win_path) {
        let trimmed = host_nul.strip_suffix(&[0]).unwrap_or(&host_nul);
        if let Ok(host_str) = core::str::from_utf8(trimmed)
            && let Ok(mut g) = ft_state().lock()
            && let Some(rt) = g.as_mut()
        {
            rt.try_load_font_path(host_str, true);
        }
    }
}

/// unregister_game_font_w - Melepas file font Windows (dari `RemoveFontResourceExW`) dari FreeType.
pub fn unregister_game_font_w(path_w: *const u16) {
    if path_w.is_null() {
        return;
    }
    let mut u16s = Vec::new();
    for i in 0..512 {
        // SAFETY: `path_w` UTF-16LE null-terminated.
        let c = unsafe { path_w.add(i).read_unaligned() };
        if c == 0 {
            break;
        }
        u16s.push(c);
    }
    let win_path = String::from_utf16_lossy(&u16s);
    if let Some(host_nul) = linux_host::resolve_active_existing_path(&win_path) {
        let trimmed = host_nul.strip_suffix(&[0]).unwrap_or(&host_nul);
        if let Ok(host_str) = core::str::from_utf8(trimmed)
            && let Ok(mut g) = ft_state().lock()
            && let Some(rt) = g.as_mut()
        {
            rt.remove_font_path(host_str);
        }
    }
}

