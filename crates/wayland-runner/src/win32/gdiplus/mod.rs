// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi clean-room `gdiplus.dll` (flat API) berbasis `gdi32::canvas` dan `libpng16.so.16`.

mod draw;

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::win32::gdi32::canvas;
use draw::Affine2D;

/// Handle sintetis modul builtin `gdiplus.dll`.
pub use linux_host::win32::handles::BUILTIN_GDIPLUS_HANDLE;

const GP_OK: i32 = 0;
const GP_GENERIC_ERROR: i32 = 1;
const GP_INVALID_PARAMETER: i32 = 2;
const GP_NOT_IMPLEMENTED: i32 = 6;

#[derive(Clone)]
struct GpImage {
    width: u32,
    height: u32,
    pixels_bgra: Vec<u8>,
}

struct GpGraphics {
    hdc: u64,
    owned_hwnd: u64,
    target_image: u64,
    matrix: Affine2D,
}

#[derive(Clone)]
struct GpBrush {
    argb: u32,
}

#[derive(Clone)]
struct GpPen {
    argb: u32,
    width: f32,
}

#[derive(Clone, Default)]
struct GpPath {
    points: Vec<(f32, f32)>,
}

struct GdipStore {
    images: HashMap<u64, GpImage>,
    graphics: HashMap<u64, GpGraphics>,
    brushes: HashMap<u64, GpBrush>,
    pens: HashMap<u64, GpPen>,
    paths: HashMap<u64, GpPath>,
    image_attrs: HashMap<u64, Option<[[f32; 5]; 5]>>,
}

static NEXT_GP_HANDLE: AtomicU64 = AtomicU64::new(0x0080_0001);

fn alloc_handle() -> u64 {
    NEXT_GP_HANDLE.fetch_add(1, Ordering::Relaxed)
}

fn store() -> &'static Mutex<GdipStore> {
    static S: OnceLock<Mutex<GdipStore>> = OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(GdipStore {
            images: HashMap::new(),
            graphics: HashMap::new(),
            brushes: HashMap::new(),
            pens: HashMap::new(),
            paths: HashMap::new(),
            image_attrs: HashMap::new(),
        })
    })
}

fn graphics_snapshot(graphics: u64) -> Option<(u64, u64, Affine2D)> {
    let g = store().lock().unwrap_or_else(|e| e.into_inner());
    let gr = g.graphics.get(&graphics)?;
    Some((gr.hdc, gr.target_image, gr.matrix))
}

fn read_wide_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut out = Vec::new();
    for i in 0..1024 {
        // SAFETY: String UTF-16LE null-terminated dari guest Win64.
        let ch = unsafe { ptr.add(i).read_unaligned() };
        if ch == 0 {
            break;
        }
        out.push(ch);
    }
    String::from_utf16_lossy(&out)
}

extern "win64" fn gdip_startup(token_out: *mut u64, _input: *const u8, _output: *mut u8) -> i32 {
    if !token_out.is_null() {
        // SAFETY: `token_out` pointer valid writable 8 byte.
        unsafe { token_out.write_unaligned(0x4750_0001) };
    }
    GP_OK
}

extern "win64" fn gdip_shutdown(_token: u64) {}

extern "win64" fn gdip_alloc(size: usize) -> *mut u8 {
    linux_host::win64_heap_alloc(
        windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
        0x0000_0008,
        u64::try_from(size.max(1)).unwrap_or(1),
    )
}

extern "win64" fn gdip_free(ptr: *mut u8) {
    if !ptr.is_null() {
        // SAFETY: `ptr` berasal dari `gdip_alloc`.
        let _ = unsafe {
            linux_host::win64_heap_free(windows_runtime::Handle::PROCESS_HEAP_HANDLE.0, 0, ptr)
        };
    }
}

extern "win64" fn gdip_create_bitmap_from_stream(
    stream: *mut core::ffi::c_void,
    image_out: *mut u64,
) -> i32 {
    if image_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    // SAFETY: `image_out` non-null writable 8 byte.
    unsafe { image_out.write_unaligned(0) };
    if stream.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut total = 0usize;
    // SAFETY: `stream` adalah `IStream*` ber-vtbl Win64 minimal 6 slot.
    unsafe {
        let vtbl = stream.cast::<*const usize>().read_unaligned();
        if vtbl.is_null() {
            return GP_INVALID_PARAMETER;
        }
        let seek_fn: extern "win64" fn(*mut core::ffi::c_void, i64, u32, *mut u64) -> i32 =
            core::mem::transmute(vtbl.add(5).read_unaligned());
        let read_fn: extern "win64" fn(*mut core::ffi::c_void, *mut u8, u32, *mut u32) -> i32 =
            core::mem::transmute(vtbl.add(3).read_unaligned());
        let mut pos = 0u64;
        let _ = seek_fn(stream, 0, 0, &mut pos);
        while total < 16 * 1024 * 1024 {
            let mut got = 0u32;
            let hr = read_fn(
                stream,
                chunk.as_mut_ptr(),
                u32::try_from(chunk.len()).unwrap_or(4096),
                &mut got,
            );
            if hr < 0 || got == 0 {
                break;
            }
            let n = usize::try_from(got).unwrap_or(0).min(chunk.len());
            data.extend_from_slice(&chunk[..n]);
            total = total.saturating_add(n);
            if n < chunk.len() {
                break;
            }
        }
    }
    let Some((width, height, pixels_bgra)) = canvas::decode_png_bytes_bgra(&data) else {
        return GP_GENERIC_ERROR;
    };
    let h = alloc_handle();
    store().lock().unwrap_or_else(|e| e.into_inner()).images.insert(
        h,
        GpImage {
            width,
            height,
            pixels_bgra,
        },
    );
    // SAFETY: `image_out` non-null writable 8 byte.
    unsafe { image_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_load_image_from_file(filename: *const u16, image_out: *mut u64) -> i32 {
    if filename.is_null() || image_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let win_path = read_wide_string(filename);
    let Some(host_nul) = linux_host::resolve_active_existing_path(&win_path) else {
        // SAFETY: `image_out` non-null writable 8 byte.
        unsafe { image_out.write_unaligned(0) };
        return GP_GENERIC_ERROR;
    };
    let Some((width, height, pixels_bgra)) = canvas::decode_png_file_bgra(&host_nul) else {
        // SAFETY: `image_out` non-null writable 8 byte.
        unsafe { image_out.write_unaligned(0) };
        return GP_GENERIC_ERROR;
    };
    let h = alloc_handle();
    store().lock().unwrap_or_else(|e| e.into_inner()).images.insert(
        h,
        GpImage {
            width,
            height,
            pixels_bgra,
        },
    );
    // SAFETY: `image_out` non-null writable 8 byte.
    unsafe { image_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_clone_image(image: u64, clone_out: *mut u64) -> i32 {
    if clone_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let mut g = store().lock().unwrap_or_else(|e| e.into_inner());
    let Some(cloned) = g.images.get(&image).cloned() else {
        // SAFETY: `clone_out` writable 8 byte.
        unsafe { clone_out.write_unaligned(0) };
        return GP_INVALID_PARAMETER;
    };
    let h = alloc_handle();
    g.images.insert(h, cloned);
    // SAFETY: `clone_out` writable 8 byte.
    unsafe { clone_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_dispose_image(image: u64) -> i32 {
    store().lock().unwrap_or_else(|e| e.into_inner()).images.remove(&image);
    GP_OK
}

extern "win64" fn gdip_get_image_width(image: u64, width_out: *mut u32) -> i32 {
    if width_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let w = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .images
        .get(&image)
        .map_or(0, |img| img.width);
    // SAFETY: `width_out` writable 4 byte.
    unsafe { width_out.write_unaligned(w) };
    if w > 0 { GP_OK } else { GP_INVALID_PARAMETER }
}

extern "win64" fn gdip_get_image_height(image: u64, height_out: *mut u32) -> i32 {
    if height_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let h = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .images
        .get(&image)
        .map_or(0, |img| img.height);
    // SAFETY: `height_out` writable 4 byte.
    unsafe { height_out.write_unaligned(h) };
    if h > 0 { GP_OK } else { GP_INVALID_PARAMETER }
}

extern "win64" fn gdip_create_hicon_from_bitmap(bitmap: u64, hicon_out: *mut u64) -> i32 {
    if !hicon_out.is_null() {
        // SAFETY: `hicon_out` writable 8 byte.
        unsafe { hicon_out.write_unaligned(if bitmap != 0 { bitmap } else { 0x0001_0001 }) };
    }
    GP_OK
}

extern "win64" fn gdip_create_from_hdc(hdc: u64, graphics_out: *mut u64) -> i32 {
    if graphics_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let h = alloc_handle();
    store().lock().unwrap_or_else(|e| e.into_inner()).graphics.insert(
        h,
        GpGraphics {
            hdc,
            owned_hwnd: 0,
            target_image: 0,
            matrix: Affine2D::identity(),
        },
    );
    // SAFETY: `graphics_out` writable 8 byte.
    unsafe { graphics_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_get_image_graphics_context(image: u64, graphics_out: *mut u64) -> i32 {
    if graphics_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let mut g = store().lock().unwrap_or_else(|e| e.into_inner());
    if !g.images.contains_key(&image) {
        // SAFETY: `graphics_out` writable 8 byte.
        unsafe { graphics_out.write_unaligned(0) };
        return GP_INVALID_PARAMETER;
    }
    let h = alloc_handle();
    g.graphics.insert(
        h,
        GpGraphics {
            hdc: 0,
            owned_hwnd: 0,
            target_image: image,
            matrix: Affine2D::identity(),
        },
    );
    // SAFETY: `graphics_out` writable 8 byte.
    unsafe { graphics_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_create_from_hwnd(hwnd: u64, graphics_out: *mut u64) -> i32 {
    if graphics_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let hdc = crate::win32::user32::user32_get_dc(hwnd);
    let h = alloc_handle();
    store().lock().unwrap_or_else(|e| e.into_inner()).graphics.insert(
        h,
        GpGraphics {
            hdc,
            owned_hwnd: hwnd,
            target_image: 0,
            matrix: Affine2D::identity(),
        },
    );
    // SAFETY: `graphics_out` writable 8 byte.
    unsafe { graphics_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_delete_graphics(graphics: u64) -> i32 {
    let removed = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .graphics
        .remove(&graphics);
    if let Some(gr) = removed
        && gr.owned_hwnd != 0
    {
        crate::win32::user32::present_software_window(gr.owned_hwnd);
        let _ = crate::win32::user32::release_dc_internal(gr.owned_hwnd, gr.hdc);
    }
    GP_OK
}

extern "win64" fn gdip_translate_world_transform(
    graphics: u64,
    dx: f32,
    dy: f32,
    order: i32,
) -> i32 {
    if let Some(gr) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .graphics
        .get_mut(&graphics)
    {
        gr.matrix = gr.matrix.apply_order(Affine2D::translate(dx, dy), order);
    }
    GP_OK
}

extern "win64" fn gdip_rotate_world_transform(graphics: u64, angle: f32, order: i32) -> i32 {
    if let Some(gr) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .graphics
        .get_mut(&graphics)
    {
        gr.matrix = gr.matrix.apply_order(Affine2D::rotate_deg(angle), order);
    }
    GP_OK
}

extern "win64" fn gdip_reset_world_transform(graphics: u64) -> i32 {
    if let Some(gr) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .graphics
        .get_mut(&graphics)
    {
        gr.matrix = Affine2D::identity();
    }
    GP_OK
}

extern "win64" fn gdip_create_image_attributes(attr_out: *mut u64) -> i32 {
    if attr_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let h = alloc_handle();
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .image_attrs
        .insert(h, None);
    // SAFETY: `attr_out` writable 8 byte.
    unsafe { attr_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_dispose_image_attributes(attr: u64) -> i32 {
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .image_attrs
        .remove(&attr);
    GP_OK
}

extern "win64" fn gdip_set_image_attributes_color_matrix(
    attr: u64,
    _adjust_type: i32,
    enable_flag: i32,
    color_matrix: *const f32,
    _gray_matrix: *const f32,
    _flags: i32,
) -> i32 {
    let mut g = store().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = g.image_attrs.get_mut(&attr) else {
        return GP_INVALID_PARAMETER;
    };
    if enable_flag == 0 || color_matrix.is_null() {
        *entry = None;
        return GP_OK;
    }
    let mut m = [[0.0f32; 5]; 5];
    for (r, row) in m.iter_mut().enumerate() {
        for (c, cell) in row.iter_mut().enumerate() {
            // SAFETY: Kontrak `ColorMatrix` menjamin 25 elemen `f32` (100 byte).
            *cell = unsafe { color_matrix.add(r * 5 + c).read_unaligned() };
        }
    }
    *entry = Some(m);
    GP_OK
}

extern "win64" fn gdip_create_solid_fill(argb: u32, brush_out: *mut u64) -> i32 {
    if brush_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let h = alloc_handle();
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .brushes
        .insert(h, GpBrush { argb });
    // SAFETY: `brush_out` writable 8 byte.
    unsafe { brush_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_set_solid_fill_color(brush: u64, argb: u32) -> i32 {
    if let Some(b) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .brushes
        .get_mut(&brush)
    {
        b.argb = argb;
    }
    GP_OK
}

extern "win64" fn gdip_clone_brush(brush: u64, clone_out: *mut u64) -> i32 {
    if clone_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let mut g = store().lock().unwrap_or_else(|e| e.into_inner());
    let cloned = g
        .brushes
        .get(&brush)
        .cloned()
        .unwrap_or(GpBrush { argb: 0xFF00_0000 });
    let h = alloc_handle();
    g.brushes.insert(h, cloned);
    // SAFETY: `clone_out` writable 8 byte.
    unsafe { clone_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_delete_brush(brush: u64) -> i32 {
    store().lock().unwrap_or_else(|e| e.into_inner()).brushes.remove(&brush);
    GP_OK
}

extern "win64" fn gdip_create_pen1(argb: u32, width: f32, _unit: i32, pen_out: *mut u64) -> i32 {
    if pen_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let h = alloc_handle();
    store().lock().unwrap_or_else(|e| e.into_inner()).pens.insert(
        h,
        GpPen {
            argb,
            width: width.max(1.0),
        },
    );
    // SAFETY: `pen_out` writable 8 byte.
    unsafe { pen_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_delete_pen(pen: u64) -> i32 {
    store().lock().unwrap_or_else(|e| e.into_inner()).pens.remove(&pen);
    GP_OK
}

extern "win64" fn gdip_create_path(_fill_mode: i32, path_out: *mut u64) -> i32 {
    if path_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let h = alloc_handle();
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .paths
        .insert(h, GpPath::default());
    // SAFETY: `path_out` writable 8 byte.
    unsafe { path_out.write_unaligned(h) };
    GP_OK
}

extern "win64" fn gdip_delete_path(path: u64) -> i32 {
    store().lock().unwrap_or_else(|e| e.into_inner()).paths.remove(&path);
    GP_OK
}

extern "win64" fn gdip_add_path_arc_i(
    path: u64,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    start_angle: f32,
    sweep_angle: f32,
) -> i32 {
    if let Some(p) = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .paths
        .get_mut(&path)
    {
        let cx = x as f32 + w as f32 * 0.5;
        let cy = y as f32 + h as f32 * 0.5;
        let rx = (w as f32 * 0.5).max(0.5);
        let ry = (h as f32 * 0.5).max(0.5);
        let steps = ((sweep_angle.abs() / 10.0).ceil() as i32).clamp(2, 36);
        for i in 0..=steps {
            let deg = start_angle + sweep_angle * (i as f32 / steps as f32);
            let rad = deg.to_radians();
            p.points.push((cx + rx * rad.cos(), cy + ry * rad.sin()));
        }
    }
    GP_OK
}

extern "win64" fn gdip_close_path_figure(_path: u64) -> i32 {
    GP_OK
}

#[repr(C)]
struct GpRectI {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

#[repr(C)]
struct GpBitmapData {
    width: u32,
    height: u32,
    stride: i32,
    pixel_format: i32,
    scan0: *mut u8,
    reserved: usize,
}

extern "win64" fn gdip_create_bitmap_from_scan0(
    width: i32,
    height: i32,
    stride: i32,
    _format: i32,
    scan0: *const u8,
    bitmap_out: *mut u64,
) -> i32 {
    if bitmap_out.is_null() {
        return GP_INVALID_PARAMETER;
    }
    // SAFETY: `bitmap_out` writable 8 byte.
    unsafe { bitmap_out.write_unaligned(0) };
    if width <= 0 || height <= 0 || width > 4096 || height > 4096 {
        return GP_INVALID_PARAMETER;
    }
    let w = u32::try_from(width).unwrap_or(0);
    let h = u32::try_from(height).unwrap_or(0);
    let dst_stride = usize::try_from(w).unwrap_or(0).saturating_mul(4);
    let total = dst_stride.saturating_mul(usize::try_from(h).unwrap_or(0));
    let mut pixels = vec![0u8; total];
    if !scan0.is_null() && stride != 0 {
        let abs_stride = usize::try_from(stride.unsigned_abs()).unwrap_or(dst_stride);
        let copy_len = abs_stride.min(dst_stride);
        for row in 0..usize::try_from(h).unwrap_or(0) {
            let src_off = row.saturating_mul(abs_stride);
            let dst_off = row.saturating_mul(dst_stride);
            // SAFETY: Kontrak `GdipCreateBitmapFromScan0` menjamin `scan0` readable `h * abs_stride`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    scan0.add(src_off),
                    pixels.as_mut_ptr().add(dst_off),
                    copy_len,
                );
            }
        }
    }
    let id = alloc_handle();
    let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
    st.images.insert(
        id,
        GpImage {
            width: w,
            height: h,
            pixels_bgra: pixels,
        },
    );
    // SAFETY: `bitmap_out` writable 8 byte.
    unsafe { bitmap_out.write_unaligned(id) };
    GP_OK
}

extern "win64" fn gdip_bitmap_lock_bits(
    bitmap: u64,
    rect: *const GpRectI,
    _flags: u32,
    format: i32,
    locked_data: *mut GpBitmapData,
) -> i32 {
    if bitmap == 0 || locked_data.is_null() {
        return GP_INVALID_PARAMETER;
    }
    let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
    let Some(img) = st.images.get_mut(&bitmap) else {
        return GP_INVALID_PARAMETER;
    };
    let (rx, ry, rw, rh) = if rect.is_null() {
        (0u32, 0u32, img.width, img.height)
    } else {
        // SAFETY: `rect` non-null readable 16 byte.
        let r = unsafe { rect.read_unaligned() };
        if r.x < 0 || r.y < 0 || r.width <= 0 || r.height <= 0 {
            return GP_INVALID_PARAMETER;
        }
        (
            u32::try_from(r.x).unwrap_or(0),
            u32::try_from(r.y).unwrap_or(0),
            u32::try_from(r.width).unwrap_or(0),
            u32::try_from(r.height).unwrap_or(0),
        )
    };
    if rx.saturating_add(rw) > img.width || ry.saturating_add(rh) > img.height {
        return GP_INVALID_PARAMETER;
    }
    let stride_usize = usize::try_from(img.width).unwrap_or(0).saturating_mul(4);
    let offset = usize::try_from(ry)
        .unwrap_or(0)
        .saturating_mul(stride_usize)
        .saturating_add(usize::try_from(rx).unwrap_or(0).saturating_mul(4));
    // SAFETY: `offset <= img.pixels_bgra.len()`.
    let scan0 = unsafe { img.pixels_bgra.as_mut_ptr().add(offset) };
    let data = GpBitmapData {
        width: rw,
        height: rh,
        stride: i32::try_from(stride_usize).unwrap_or(0),
        pixel_format: if format == 0 { 0x0026_200A } else { format },
        scan0,
        reserved: 0,
    };
    // SAFETY: `locked_data` writable 32 byte (`BitmapData`).
    unsafe { locked_data.write_unaligned(data) };
    GP_OK
}

extern "win64" fn gdip_bitmap_unlock_bits(_bitmap: u64, _locked_data: *mut GpBitmapData) -> i32 {
    GP_OK
}

extern "win64" fn gdip_ok_noop() -> i32 {
    GP_OK
}

extern "win64" fn gdip_not_impl() -> i32 {
    GP_NOT_IMPLEMENTED
}

/// resolve_gdiplus_symbol - Resolver modul builtin `gdiplus.dll` (flat API).
pub fn resolve_gdiplus_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "GdiplusStartup" => (gdip_startup as *const ()).addr(),
        "GdiplusShutdown" => (gdip_shutdown as *const ()).addr(),
        "GdipAlloc" => (gdip_alloc as *const ()).addr(),
        "GdipFree" => (gdip_free as *const ()).addr(),
        "GdipLoadImageFromFile"
        | "GdipCreateBitmapFromFile"
        | "GdipCreateBitmapFromFileICM" => (gdip_load_image_from_file as *const ()).addr(),
        "GdipCreateBitmapFromStream" => (gdip_create_bitmap_from_stream as *const ()).addr(),
        "GdipCloneImage" => (gdip_clone_image as *const ()).addr(),
        "GdipDisposeImage" => (gdip_dispose_image as *const ()).addr(),
        "GdipGetImageWidth" => (gdip_get_image_width as *const ()).addr(),
        "GdipGetImageHeight" => (gdip_get_image_height as *const ()).addr(),
        "GdipCreateHICONFromBitmap" => (gdip_create_hicon_from_bitmap as *const ()).addr(),
        "GdipCreateFromHDC" => (gdip_create_from_hdc as *const ()).addr(),
        "GdipGetImageGraphicsContext" => (gdip_get_image_graphics_context as *const ()).addr(),
        "GdipCreateFromHWND" => (gdip_create_from_hwnd as *const ()).addr(),
        "GdipDeleteGraphics" => (gdip_delete_graphics as *const ()).addr(),
        "GdipGraphicsClear" => (draw::gdip_graphics_clear as *const ()).addr(),
        "GdipTranslateWorldTransform" => (gdip_translate_world_transform as *const ()).addr(),
        "GdipRotateWorldTransform" => (gdip_rotate_world_transform as *const ()).addr(),
        "GdipResetWorldTransform" => (gdip_reset_world_transform as *const ()).addr(),
        "GdipCreateImageAttributes" => (gdip_create_image_attributes as *const ()).addr(),
        "GdipDisposeImageAttributes" => (gdip_dispose_image_attributes as *const ()).addr(),
        "GdipSetImageAttributesColorMatrix" => {
            (gdip_set_image_attributes_color_matrix as *const ()).addr()
        }
        "GdipCreateSolidFill" => (gdip_create_solid_fill as *const ()).addr(),
        "GdipSetSolidFillColor" => (gdip_set_solid_fill_color as *const ()).addr(),
        "GdipCloneBrush" => (gdip_clone_brush as *const ()).addr(),
        "GdipDeleteBrush" => (gdip_delete_brush as *const ()).addr(),
        "GdipCreatePen1" => (gdip_create_pen1 as *const ()).addr(),
        "GdipDeletePen" => (gdip_delete_pen as *const ()).addr(),
        "GdipCreatePath" => (gdip_create_path as *const ()).addr(),
        "GdipDeletePath" => (gdip_delete_path as *const ()).addr(),
        "GdipAddPathArcI" => (gdip_add_path_arc_i as *const ()).addr(),
        "GdipClosePathFigure" => (gdip_close_path_figure as *const ()).addr(),
        "GdipGetPathWorldBounds" => (draw::gdip_get_path_world_bounds as *const ()).addr(),
        "GdipFillRectangleI" => (draw::gdip_fill_rectangle_i as *const ()).addr(),
        "GdipDrawRectangleI" => (draw::gdip_draw_rectangle_i as *const ()).addr(),
        "GdipDrawLineI" => (draw::gdip_draw_line_i as *const ()).addr(),
        "GdipFillEllipse" => (draw::gdip_fill_ellipse as *const ()).addr(),
        "GdipDrawArc" => (draw::gdip_draw_arc as *const ()).addr(),
        "GdipFillPath" => (draw::gdip_fill_path as *const ()).addr(),
        "GdipDrawPath" => (draw::gdip_draw_path as *const ()).addr(),
        "GdipDrawImageRect" => (draw::gdip_draw_image_rect as *const ()).addr(),
        "GdipDrawImageRectI" => (draw::gdip_draw_image_rect_i as *const ()).addr(),
        "GdipDrawImageRectRect" => (draw::gdip_draw_image_rect_rect as *const ()).addr(),
        "GdipDrawImageRectRectI" => (draw::gdip_draw_image_rect_rect_i as *const ()).addr(),
        "GdipCreateBitmapFromScan0" => (gdip_create_bitmap_from_scan0 as *const ()).addr(),
        "GdipBitmapLockBits" => (gdip_bitmap_lock_bits as *const ()).addr(),
        "GdipBitmapUnlockBits" => (gdip_bitmap_unlock_bits as *const ()).addr(),
        n if n.starts_with("GdipCreate")
            || n.starts_with("GdipNew")
            || n.starts_with("GdipClone")
            || n.starts_with("GdipGet") =>
        {
            (gdip_not_impl as *const ()).addr()
        }
        n if n.starts_with("Gdip") => (gdip_ok_noop as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdiplus_image_graphics_clear_draw_and_color_matrix() {
        let src_px = [0xFFu8; 4 * 4 * 4]; // opaque white 4x4
        let mut src = 0u64;
        assert_eq!(
            gdip_create_bitmap_from_scan0(4, 4, 16, 0, src_px.as_ptr(), &mut src),
            GP_OK
        );
        let mut dst = 0u64;
        assert_eq!(
            gdip_create_bitmap_from_scan0(4, 4, 0, 0, core::ptr::null(), &mut dst),
            GP_OK
        );
        let mut gr = 0u64;
        assert_eq!(gdip_get_image_graphics_context(dst, &mut gr), GP_OK);
        assert_eq!(draw::gdip_graphics_clear(gr, 0x0000_0000), GP_OK);

        let mut attrs = 0u64;
        assert_eq!(gdip_create_image_attributes(&mut attrs), GP_OK);
        let cm: [f32; 25] = [
            1.0, 0.0, 0.0, 0.0, 0.0,
            0.0, 1.0, 0.0, 0.0, 0.0,
            0.0, 0.0, 1.0, 0.0, 0.0,
            0.0, 0.0, 0.0, 0.5, 0.0,
            0.0, 0.0, 0.0, 0.0, 1.0,
        ];
        assert_eq!(
            gdip_set_image_attributes_color_matrix(
                attrs,
                0,
                1,
                cm.as_ptr(),
                core::ptr::null(),
                0
            ),
            GP_OK
        );
        assert_eq!(
            draw::gdip_draw_image_rect_rect_i(gr, src, 0, 0, 4, 4, 0, 0, 4, 4, 2, attrs, 0, 0),
            GP_OK
        );
        let alpha = {
            let Ok(guard) = store().lock() else {
                panic!("gdiplus store poisoned");
            };
            let Some(img) = guard.images.get(&dst) else {
                panic!("dst image missing");
            };
            img.pixels_bgra[3]
        };
        assert_eq!(alpha, 128);

        assert_eq!(gdip_rotate_world_transform(gr, 90.0, 0), GP_OK);
        assert_eq!(gdip_reset_world_transform(gr), GP_OK);
        assert_eq!(draw::gdip_draw_image_rect(gr, src, 1.0, 1.0, 2.0, 2.0), GP_OK);
        let center_alpha = {
            let Ok(guard) = store().lock() else {
                panic!("gdiplus store poisoned");
            };
            let Some(img) = guard.images.get(&dst) else {
                panic!("dst image missing");
            };
            img.pixels_bgra[23]
        };
        assert_eq!(center_alpha, 255);

        let _ = gdip_dispose_image_attributes(attrs);
        let _ = gdip_delete_graphics(gr);
        let _ = gdip_dispose_image(dst);
        let _ = gdip_dispose_image(src);
    }

    #[test]
    fn gdiplus_fill_ellipse_and_draw_arc_write_pixels() {
        let mut dst = 0u64;
        assert_eq!(
            gdip_create_bitmap_from_scan0(16, 16, 0, 0, core::ptr::null(), &mut dst),
            GP_OK
        );
        let mut gr = 0u64;
        assert_eq!(gdip_get_image_graphics_context(dst, &mut gr), GP_OK);
        let mut brush = 0u64;
        assert_eq!(gdip_create_solid_fill(0xFFFF_0000, &mut brush), GP_OK);
        assert_eq!(draw::gdip_fill_ellipse(gr, brush, 2.0, 2.0, 12.0, 12.0), GP_OK);
        let nz_ellipse = {
            let Ok(guard) = store().lock() else {
                panic!("gdiplus store poisoned");
            };
            let Some(img) = guard.images.get(&dst) else {
                panic!("dst image missing");
            };
            img.pixels_bgra
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| px[3] > 0)
                .count()
        };
        assert!(nz_ellipse > 50, "expected filled ellipse pixels, got {nz_ellipse}");

        assert_eq!(draw::gdip_graphics_clear(gr, 0), GP_OK);
        let mut pen = 0u64;
        assert_eq!(gdip_create_pen1(0xFF00_FF00, 2.0, 2, &mut pen), GP_OK);
        assert_eq!(
            draw::gdip_draw_arc(gr, pen, 2.0, 2.0, 12.0, 12.0, 0.0, 180.0),
            GP_OK
        );
        let nz_arc = {
            let Ok(guard) = store().lock() else {
                panic!("gdiplus store poisoned");
            };
            let Some(img) = guard.images.get(&dst) else {
                panic!("dst image missing");
            };
            img.pixels_bgra
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| px[3] > 0)
                .count()
        };
        assert!(nz_arc > 10, "expected arc pixels, got {nz_arc}");

        let _ = gdip_delete_pen(pen);
        let _ = gdip_delete_brush(brush);
        let _ = gdip_delete_graphics(gr);
        let _ = gdip_dispose_image(dst);
    }
}
