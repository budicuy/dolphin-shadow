// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host `GDI32.dll` (21 simbol DXVK termasuk 19 `D3DKMT*`).

pub mod bitmap_dib;
mod compat_ext;
pub mod canvas;
mod canvas_font;
mod canvas_ops;
mod stubs;
#[cfg(test)]
mod tests;
mod uniscribe;


use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use linux_host::define_traced_stub;
use linux_host::debug::stub_log::StubReturnKind;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::symbols::{SymbolId, SymbolRegistry};

/// Handle sintetis modul builtin `gdi32.dll`.
pub use linux_host::win32::handles::BUILTIN_GDI32_HANDLE;

/// `STATUS_SUCCESS` (`NTSTATUS`).
pub const STATUS_SUCCESS: i32 = 0;
/// `STATUS_NOT_SUPPORTED` (`NTSTATUS` `0xC000_00BB`).
pub const STATUS_NOT_SUPPORTED: i32 = i32::from_ne_bytes(0xC000_00BBu32.to_ne_bytes());

static NEXT_DC: AtomicU64 = AtomicU64::new(0x0040_0001);
static LIVE_DCS: OnceLock<Mutex<Vec<u64>>> = OnceLock::new();

fn dc_table() -> &'static Mutex<Vec<u64>> {
    LIVE_DCS.get_or_init(|| Mutex::new(Vec::new()))
}

extern "win64" fn gdi32_create_compatible_dc(_hdc: u64) -> u64 {
    let dc = NEXT_DC.fetch_add(1, Ordering::Relaxed);
    let mut guard = dc_table().lock().unwrap_or_else(|e| e.into_inner());
    guard.push(dc);
    linux_host::trace_named_call("gdi32.dll", "CreateCompatibleDC", dc);
    dc
}

extern "win64" fn gdi32_delete_dc(hdc: u64) -> i32 {
    canvas::delete_dc_state(hdc);
    stubs::delete_dc_clip(hdc);
    let mut guard = dc_table().lock().unwrap_or_else(|e| e.into_inner());
    let removed = if let Some(pos) = guard.iter().position(|&id| id == hdc) {
        let _ = guard.swap_remove(pos);
        1
    } else {
        0
    };
    linux_host::trace_named_call("gdi32.dll", "DeleteDC", u64::from(removed != 0));
    removed
}

extern "win64" fn gdi32_d3dkmt_close_adapter(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTCloseAdapter", 0);
    STATUS_SUCCESS
}

extern "win64" fn gdi32_d3dkmt_create_dc_from_memory(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTCreateDCFromMemory", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_create_device(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTCreateDevice", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_create_keyed_mutex2(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTCreateKeyedMutex2", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_destroy_allocation(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTDestroyAllocation", 0);
    STATUS_SUCCESS
}

extern "win64" fn gdi32_d3dkmt_destroy_dc_from_memory(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTDestroyDCFromMemory", 0);
    STATUS_SUCCESS
}

extern "win64" fn gdi32_d3dkmt_destroy_device(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTDestroyDevice", 0);
    STATUS_SUCCESS
}

extern "win64" fn gdi32_d3dkmt_destroy_keyed_mutex(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTDestroyKeyedMutex", 0);
    STATUS_SUCCESS
}

extern "win64" fn gdi32_d3dkmt_destroy_sync_object(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTDestroySynchronizationObject", 0);
    STATUS_SUCCESS
}

extern "win64" fn gdi32_d3dkmt_escape(_arg: *const u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTEscape", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_open_adapter_from_luid(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTOpenAdapterFromLuid", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_open_keyed_mutex(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTOpenKeyedMutex", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_open_resource2(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTOpenResource2", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_open_resource_from_nt_handle(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTOpenResourceFromNtHandle", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_open_sync_object_from_nt_handle(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call(
        "gdi32.dll",
        "D3DKMTOpenSyncObjectFromNtHandle",
        0xC000_00BB,
    );
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_open_sync_object(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTOpenSynchronizationObject", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_query_resource_info(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTQueryResourceInfo", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_query_resource_info_from_nt_handle(_arg: *mut u8) -> i32 {
    linux_host::trace_named_call(
        "gdi32.dll",
        "D3DKMTQueryResourceInfoFromNtHandle",
        0xC000_00BB,
    );
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_d3dkmt_share_objects(
    _count: u32,
    _handles: *const u64,
    _attrs: *const u8,
    _access: u32,
    _out_handle: *mut u64,
) -> i32 {
    linux_host::trace_named_call("gdi32.dll", "D3DKMTShareObjects", 0xC000_00BB);
    STATUS_NOT_SUPPORTED
}

extern "win64" fn gdi32_add_font_resource_ex_w(
    name: *const u16,
    _fl: u32,
    _res: *const u8,
) -> i32 {
    canvas::register_game_font_w(name);
    1
}
extern "win64" fn gdi32_choose_pixel_format(_hdc: u64, _pfd: *const u8) -> i32 {
    1
}
extern "win64" fn gdi32_set_pixel_format(_hdc: u64, _fmt: i32, _pfd: *const u8) -> i32 {
    1
}
extern "win64" fn gdi32_swap_buffers(_hdc: u64) -> i32 {
    1
}
extern "win64" fn gdi32_delete_object(obj: u64) -> i32 {
    canvas::delete_gdi_object(obj);
    let _ = stubs::delete_font_handle(obj);
    let _ = stubs::delete_region_handle(obj);
    bitmap_dib::delete_object(obj).unwrap_or(1)
}

/// delete_dc_clip - Menghapus state clipping dan atribut canvas DC saat `ReleaseDC`, eviksi DC, atau `DestroyWindow`.
pub(crate) fn delete_dc_clip(hdc: u64) {
    canvas::delete_dc_state(hdc);
    stubs::delete_dc_clip(hdc);
}

#[cfg(test)]
pub(crate) fn insert_dc_clip_for_test(hdc: u64) {
    stubs::insert_dc_clip_for_test(hdc);
}

#[cfg(test)]
pub(crate) fn dc_clip_contains_for_test(hdc: u64) -> bool {
    stubs::dc_clip_contains_for_test(hdc)
}
extern "win64" fn gdi32_create_bitmap(
    width: i32,
    height: i32,
    planes: u32,
    bpp: u32,
    bits: *const u8,
) -> u64 {
    bitmap_dib::create_bitmap(width, height, planes, bpp, bits)
}
pub(crate) extern "win64" fn gdi32_create_dib_section(
    hdc: u64,
    pbmi: *const u8,
    usage: u32,
    ppv_bits: *mut *mut u8,
    hsection: u64,
    offset: u32,
) -> u64 {
    bitmap_dib::create_dib_section(hdc, pbmi, usage, ppv_bits, hsection, offset)
}
extern "win64" fn gdi32_select_object(hdc: u64, obj: u64) -> u64 {
    canvas::select_object(hdc, obj)
}
extern "win64" fn gdi32_get_device_caps(_hdc: u64, index: i32) -> i32 {
    let (w, h) = crate::win32::user32::primary_output_dimensions();
    match index {
        8 | 118 => w,  // HORZRES / DESKTOPHORZRES
        10 | 117 => h, // VERTRES / DESKTOPVERTRES
        12 => 32,      // BITSPIXEL
        14 => 1,       // PLANES
        88 => 96,      // LOGPIXELSX
        90 => 96,      // LOGPIXELSY
        116 => 60,     // VREFRESH
        _ => 0,
    }
}
extern "win64" fn gdi32_set_text_align(_hdc: u64, _align: u32) -> u32 {
    0
}
extern "win64" fn gdi32_set_text_color(hdc: u64, color: u32) -> u32 {
    canvas::set_dc_text_color(hdc, color)
}
extern "win64" fn gdi32_get_text_color(hdc: u64) -> u32 {
    canvas::get_dc_text_color(hdc)
}
extern "win64" fn gdi32_get_bk_mode(hdc: u64) -> i32 {
    canvas::get_dc_bk_mode(hdc)
}
extern "win64" fn gdi32_pt_visible(_hdc: u64, _x: i32, _y: i32) -> i32 {
    1
}
extern "win64" fn gdi32_rect_visible(_hdc: u64, _rect: *const u8) -> i32 {
    1
}
extern "win64" fn gdi32_round_rect(
    hdc: u64,
    l: i32,
    t: i32,
    r: i32,
    b: i32,
    rw: i32,
    rh: i32,
) -> i32 {
    canvas::gdi_round_rect_impl(hdc, l, t, r, b, rw, rh)
}
extern "win64" fn gdi32_rectangle(hdc: u64, l: i32, t: i32, r: i32, b: i32) -> i32 {
    canvas::gdi_round_rect_impl(hdc, l, t, r, b, 0, 0)
}
extern "win64" fn gdi32_pat_blt(hdc: u64, x: i32, y: i32, w: i32, h: i32, rop: u32) -> i32 {
    canvas::gdi_bit_blt_impl(hdc, x, y, w, h, 0, 0, 0, rop)
}
extern "win64" fn gdi32_text_out_w(hdc: u64, x: i32, y: i32, s: *const u16, c: i32) -> i32 {
    if s.is_null() || c <= 0 {
        return 1;
    }
    let len = usize::try_from(c).unwrap_or(0).min(4096);
    // SAFETY: Pemanggil menjamin `s` readable sebanyak `c` unit UTF-16LE (bisa unaligned).
    let utf8 = unsafe { linux_host::win32::guest_mem::read_wide_slice_utf8(s, len) }
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&utf8);
    canvas::gdi_ext_text_out_w_impl(hdc, x, y, 0, None, &text)
}
extern "win64" fn gdi32_get_text_extent_point32_a(
    hdc: u64,
    s: *const u8,
    c: i32,
    sz_out: *mut i32,
) -> i32 {
    if sz_out.is_null() {
        return 0;
    }
    let text = if s.is_null() || c <= 0 {
        String::new()
    } else {
        let len = usize::try_from(c).unwrap_or(0).min(4096);
        // SAFETY: Pemanggil menjamin `s` readable sebanyak `c` byte ANSI.
        let slice = unsafe { linux_host::win32::guest_mem::guest_bytes(s, len) }.unwrap_or(&[]);
        String::from_utf8_lossy(slice).into_owned()
    };
    let (w, h) = canvas::gdi_get_text_extent_w_impl(hdc, &text);
    // SAFETY: `sz_out` non-null writable 8 byte (`SIZE`).
    unsafe {
        sz_out.write_unaligned(w);
        sz_out.add(1).write_unaligned(h);
    }
    1
}

pub(super) extern "win64" fn gdi32_get_text_extent_point32_w(
    hdc: u64,
    s: *const u16,
    c: i32,
    sz_out: *mut i32,
) -> i32 {
    if sz_out.is_null() {
        return 0;
    }
    let text = if s.is_null() || c <= 0 {
        String::new()
    } else {
        let len = usize::try_from(c).unwrap_or(0).min(4096);
        // SAFETY: Pemanggil menjamin `s` readable sebanyak `c` unit UTF-16LE (bisa unaligned).
        let utf8 = unsafe { linux_host::win32::guest_mem::read_wide_slice_utf8(s, len) }
            .unwrap_or_default();
        String::from_utf8_lossy(&utf8).into_owned()
    };
    let (w, h) = canvas::gdi_get_text_extent_w_impl(hdc, &text);
    // SAFETY: `sz_out` non-null writable `SIZE` (2 x i32).
    unsafe {
        sz_out.write_unaligned(w);
        sz_out.add(1).write_unaligned(h);
    }
    1
}
extern "win64" fn gdi32_set_window_org_ex(hdc: u64, x: i32, y: i32, prev: *mut i32) -> i32 {
    let (px, py) = canvas::set_dc_window_org(hdc, x, y);
    if !prev.is_null() {
        // SAFETY: `prev` writable `POINT` (2 x i32).
        unsafe {
            prev.write_unaligned(px);
            prev.add(1).write_unaligned(py);
        }
    }
    1
}
extern "win64" fn gdi32_get_window_org_ex(hdc: u64, out: *mut i32) -> i32 {
    if out.is_null() {
        return 0;
    }
    let (px, py) = canvas::get_dc_window_org(hdc);
    // SAFETY: `out` writable `POINT`.
    unsafe {
        out.write_unaligned(px);
        out.add(1).write_unaligned(py);
    }
    1
}
extern "win64" fn gdi32_set_viewport_org_ex(hdc: u64, x: i32, y: i32, prev: *mut i32) -> i32 {
    let (px, py) = canvas::set_dc_viewport_org(hdc, x, y);
    if !prev.is_null() {
        // SAFETY: `prev` writable `POINT`.
        unsafe {
            prev.write_unaligned(px);
            prev.add(1).write_unaligned(py);
        }
    }
    1
}
extern "win64" fn gdi32_offset_viewport_org_ex(hdc: u64, dx: i32, dy: i32, prev: *mut i32) -> i32 {
    let (px, py) = canvas::offset_dc_viewport_org(hdc, dx, dy);
    if !prev.is_null() {
        // SAFETY: `prev` writable `POINT`.
        unsafe {
            prev.write_unaligned(px);
            prev.add(1).write_unaligned(py);
        }
    }
    1
}
extern "win64" fn gdi32_get_viewport_org_ex(hdc: u64, out: *mut i32) -> i32 {
    if out.is_null() {
        return 0;
    }
    let (px, py) = canvas::get_dc_viewport_org(hdc);
    // SAFETY: `out` writable `POINT`.
    unsafe {
        out.write_unaligned(px);
        out.add(1).write_unaligned(py);
    }
    1
}
extern "win64" fn gdi32_create_round_rect_rgn(
    l: i32,
    t: i32,
    r: i32,
    b: i32,
    _w: i32,
    _h: i32,
) -> u64 {
    let left = l.min(r);
    let top = t.min(b);
    let right = l.max(r).saturating_sub(1);
    let bottom = t.max(b).saturating_sub(1);
    stubs::insert_rect_region(left, top, right, bottom)
}
extern "win64" fn gdi32_get_pixel_format(_hdc: u64) -> i32 {
    1
}
extern "win64" fn gdi32_describe_pixel_format(
    _hdc: u64,
    _fmt: i32,
    _n_bytes: u32,
    _pfd: *mut u8,
) -> i32 {
    0
}
extern "win64" fn gdi32_remove_font_resource_ex_w(path_w: *const u16, _fl: u32, _res: u64) -> i32 {
    canvas::unregister_game_font_w(path_w);
    1
}
define_traced_stub!(gdi_stub_stretch_dibits, "gdi32.dll", "StretchDIBits", StubReturnKind::Zero);
define_traced_stub!(gdi_stub_create_font_a, "gdi32.dll", "CreateFontA", StubReturnKind::Zero);
define_traced_stub!(gdi_stub_text_out_a, "gdi32.dll", "TextOutA", StubReturnKind::Zero);

/// resolve_gdi32_symbol - Resolver modul builtin `gdi32.dll` (33 simbol: 21 grafis dasar + 12 perluasan).
///
/// # Parameters
/// - `lookup`: Lookup nama atau ordinal simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika simbol termasuk `gdi32.dll`.
pub fn resolve_gdi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let ext = match name {
        "AddFontResourceExW" | "AddFontResourceW" | "AddFontResourceA" | "AddFontResourceExA" => {
            Some((gdi32_add_font_resource_ex_w as *const ()).addr())
        }
        "RemoveFontResourceExW" | "RemoveFontResourceW" => {
            Some((gdi32_remove_font_resource_ex_w as *const ()).addr())
        }
        "ChoosePixelFormat" => Some((gdi32_choose_pixel_format as *const ()).addr()),
        "CreateBitmap" => Some((gdi32_create_bitmap as *const ()).addr()),
        "CreateDIBSection" => Some((gdi32_create_dib_section as *const ()).addr()),
        "CreateFontA" => Some((gdi_stub_create_font_a as *const ()).addr()),
        "CreateRoundRectRgn" => Some((gdi32_create_round_rect_rgn as *const ()).addr()),
        "DeleteObject" => Some((gdi32_delete_object as *const ()).addr()),
        "DescribePixelFormat" => Some((gdi32_describe_pixel_format as *const ()).addr()),
        "GetBkMode" => Some((gdi32_get_bk_mode as *const ()).addr()),
        "GetDeviceCaps" => Some((gdi32_get_device_caps as *const ()).addr()),
        "GetPixelFormat" => Some((gdi32_get_pixel_format as *const ()).addr()),
        "GetTextColor" => Some((gdi32_get_text_color as *const ()).addr()),
        "GetTextExtentPoint32A" | "GetTextExtentPointA" => {
            Some((gdi32_get_text_extent_point32_a as *const ()).addr())
        }
        "GetTextExtentPoint32W" | "GetTextExtentPointW" => {
            Some((gdi32_get_text_extent_point32_w as *const ()).addr())
        }
        "GetViewportOrgEx" => Some((gdi32_get_viewport_org_ex as *const ()).addr()),
        "GetWindowOrgEx" => Some((gdi32_get_window_org_ex as *const ()).addr()),
        "OffsetViewportOrgEx" => Some((gdi32_offset_viewport_org_ex as *const ()).addr()),
        "PatBlt" => Some((gdi32_pat_blt as *const ()).addr()),
        "PtVisible" => Some((gdi32_pt_visible as *const ()).addr()),
        "RectVisible" => Some((gdi32_rect_visible as *const ()).addr()),
        "Rectangle" => Some((gdi32_rectangle as *const ()).addr()),
        "RoundRect" => Some((gdi32_round_rect as *const ()).addr()),
        "SelectObject" => Some((gdi32_select_object as *const ()).addr()),
        "SetPixelFormat" => Some((gdi32_set_pixel_format as *const ()).addr()),
        "SetTextAlign" => Some((gdi32_set_text_align as *const ()).addr()),
        "SetTextColor" => Some((gdi32_set_text_color as *const ()).addr()),
        "SetViewportOrgEx" => Some((gdi32_set_viewport_org_ex as *const ()).addr()),
        "SetWindowOrgEx" => Some((gdi32_set_window_org_ex as *const ()).addr()),
        "StretchDIBits" => Some((gdi_stub_stretch_dibits as *const ()).addr()),
        "SwapBuffers" => Some((gdi32_swap_buffers as *const ()).addr()),
        "TextOutA" => Some((gdi_stub_text_out_a as *const ()).addr()),
        "TextOutW" => Some((gdi32_text_out_w as *const ()).addr()),
        _ => stubs::resolve_gdi32_ext_symbol(name)
            .or_else(|| uniscribe::resolve_uniscribe_symbol(name)),
    };
    if let Some(raw) = ext {
        return Some(VirtualAddress::new(u64::try_from(raw).ok()?));
    }
    if let Some(id) = SymbolRegistry::graphics_base().resolve("gdi32.dll", name) {
        let raw = match id {
            SymbolId::CreateCompatibleDC => (gdi32_create_compatible_dc as *const ()).addr(),
            SymbolId::D3DKMTCloseAdapter => (gdi32_d3dkmt_close_adapter as *const ()).addr(),
            SymbolId::D3DKMTCreateDCFromMemory => {
                (gdi32_d3dkmt_create_dc_from_memory as *const ()).addr()
            }
            SymbolId::D3DKMTCreateDevice => (gdi32_d3dkmt_create_device as *const ()).addr(),
            SymbolId::D3DKMTCreateKeyedMutex2 => {
                (gdi32_d3dkmt_create_keyed_mutex2 as *const ()).addr()
            }
            SymbolId::D3DKMTDestroyAllocation => {
                (gdi32_d3dkmt_destroy_allocation as *const ()).addr()
            }
            SymbolId::D3DKMTDestroyDCFromMemory => {
                (gdi32_d3dkmt_destroy_dc_from_memory as *const ()).addr()
            }
            SymbolId::D3DKMTDestroyDevice => (gdi32_d3dkmt_destroy_device as *const ()).addr(),
            SymbolId::D3DKMTDestroyKeyedMutex => {
                (gdi32_d3dkmt_destroy_keyed_mutex as *const ()).addr()
            }
            SymbolId::D3DKMTDestroySynchronizationObject => {
                (gdi32_d3dkmt_destroy_sync_object as *const ()).addr()
            }
            SymbolId::D3DKMTEscape => (gdi32_d3dkmt_escape as *const ()).addr(),
            SymbolId::D3DKMTOpenAdapterFromLuid => {
                (gdi32_d3dkmt_open_adapter_from_luid as *const ()).addr()
            }
            SymbolId::D3DKMTOpenKeyedMutex => (gdi32_d3dkmt_open_keyed_mutex as *const ()).addr(),
            SymbolId::D3DKMTOpenResource2 => (gdi32_d3dkmt_open_resource2 as *const ()).addr(),
            SymbolId::D3DKMTOpenResourceFromNtHandle => {
                (gdi32_d3dkmt_open_resource_from_nt_handle as *const ()).addr()
            }
            SymbolId::D3DKMTOpenSyncObjectFromNtHandle => {
                (gdi32_d3dkmt_open_sync_object_from_nt_handle as *const ()).addr()
            }
            SymbolId::D3DKMTOpenSynchronizationObject => {
                (gdi32_d3dkmt_open_sync_object as *const ()).addr()
            }
            SymbolId::D3DKMTQueryResourceInfo => {
                (gdi32_d3dkmt_query_resource_info as *const ()).addr()
            }
            SymbolId::D3DKMTQueryResourceInfoFromNtHandle => {
                (gdi32_d3dkmt_query_resource_info_from_nt_handle as *const ()).addr()
            }
            SymbolId::D3DKMTShareObjects => (gdi32_d3dkmt_share_objects as *const ()).addr(),
            SymbolId::DeleteDC => (gdi32_delete_dc as *const ()).addr(),
            _ => return None,
        };
        return Some(VirtualAddress::new(u64::try_from(raw).ok()?));
    }
    compat_ext::resolve_gdi32_compat_ext_symbol(name)
}

