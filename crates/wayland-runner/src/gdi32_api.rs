// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host `GDI32.dll` (21 simbol DXVK termasuk 19 `D3DKMT*`).

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use linux_host::define_traced_stub;
use linux_host::runtime::traced_stub::StubReturnKind;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::symbols::{SymbolId, SymbolRegistry};

/// Handle sintetis modul builtin `gdi32.dll`.
pub const BUILTIN_GDI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0007);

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
    crate::gdi_bitmap::delete_object(obj).unwrap_or(1)
}
extern "win64" fn gdi32_create_bitmap(
    width: i32,
    height: i32,
    planes: u32,
    bpp: u32,
    bits: *const u8,
) -> u64 {
    crate::gdi_bitmap::create_bitmap(width, height, planes, bpp, bits)
}
pub(crate) extern "win64" fn gdi32_create_dib_section(
    hdc: u64,
    pbmi: *const u8,
    usage: u32,
    ppv_bits: *mut *mut u8,
    hsection: u64,
    offset: u32,
) -> u64 {
    crate::gdi_bitmap::create_dib_section(hdc, pbmi, usage, ppv_bits, hsection, offset)
}
extern "win64" fn gdi32_select_object(_hdc: u64, obj: u64) -> u64 {
    obj
}
extern "win64" fn gdi32_get_device_caps(_hdc: u64, index: i32) -> i32 {
    let (w, h) = crate::user32_api::primary_output_dimensions();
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
extern "win64" fn gdi32_set_text_color(_hdc: u64, _color: u32) -> u32 {
    0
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
define_traced_stub!(gdi_stub_stretch_dibits, "gdi32.dll", "StretchDIBits", StubReturnKind::Zero);
define_traced_stub!(gdi_stub_create_font_a, "gdi32.dll", "CreateFontA", StubReturnKind::Zero);
define_traced_stub!(gdi_stub_text_out_a, "gdi32.dll", "TextOutA", StubReturnKind::Zero);

/// resolve_gdi32_symbol - Resolver modul builtin `gdi32.dll` (33 simbol: 21 Wave 2B + 12 Wave 3B).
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
    let wave3b = match name {
        "ChoosePixelFormat" => Some((gdi32_choose_pixel_format as *const ()).addr()),
        "CreateBitmap" => Some((gdi32_create_bitmap as *const ()).addr()),
        "CreateDIBSection" => Some((gdi32_create_dib_section as *const ()).addr()),
        "CreateFontA" => Some((gdi_stub_create_font_a as *const ()).addr()),
        "DeleteObject" => Some((gdi32_delete_object as *const ()).addr()),
        "DescribePixelFormat" => Some((gdi32_describe_pixel_format as *const ()).addr()),
        "GetDeviceCaps" => Some((gdi32_get_device_caps as *const ()).addr()),
        "GetPixelFormat" => Some((gdi32_get_pixel_format as *const ()).addr()),
        "SelectObject" => Some((gdi32_select_object as *const ()).addr()),
        "SetPixelFormat" => Some((gdi32_set_pixel_format as *const ()).addr()),
        "SetTextAlign" => Some((gdi32_set_text_align as *const ()).addr()),
        "SetTextColor" => Some((gdi32_set_text_color as *const ()).addr()),
        "StretchDIBits" => Some((gdi_stub_stretch_dibits as *const ()).addr()),
        "SwapBuffers" => Some((gdi32_swap_buffers as *const ()).addr()),
        "TextOutA" => Some((gdi_stub_text_out_a as *const ()).addr()),
        _ => crate::gdi32_wave5b::resolve_gdi32_wave5b_symbol(name),
    };
    if let Some(raw) = wave3b {
        return Some(VirtualAddress::new(u64::try_from(raw).ok()?));
    }
    let id = SymbolRegistry::graphics_base().resolve("gdi32.dll", name)?;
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
    Some(VirtualAddress::new(u64::try_from(raw).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_runtime::symbols::GRAPHICS_BASE_SYMBOLS;

    #[test]
    fn gdi32_resolves_all_twenty_one_wave_two_b_symbols() {
        let mut count = 0usize;
        for entry in &GRAPHICS_BASE_SYMBOLS {
            if entry.library == "gdi32.dll" {
                let resolved = resolve_gdi32_symbol(SymbolLookup::Name(entry.name));
                assert!(resolved.is_some(), "missing gdi32 symbol: {}", entry.name);
                count += 1;
            }
        }
        assert_eq!(count, 21);
    }

    #[test]
    fn gdi32_dc_lifecycle_and_d3dkmt_return_safe_status() {
        let dc = gdi32_create_compatible_dc(0);
        assert_ne!(dc, 0);
        assert_eq!(gdi32_delete_dc(dc), 1);
        assert_eq!(gdi32_delete_dc(dc), 0);
        assert_eq!(
            gdi32_d3dkmt_open_adapter_from_luid(core::ptr::null_mut()),
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(gdi32_d3dkmt_close_adapter(core::ptr::null()), STATUS_SUCCESS);
    }

    #[test]
    fn gdi32_wave5a_pixel_format_and_stretch_dibits_resolve() {
        for sym in ["DescribePixelFormat", "GetPixelFormat", "StretchDIBits"] {
            assert!(
                resolve_gdi32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing gdi32 wave5a symbol: {sym}"
            );
        }
        assert_eq!(gdi32_get_pixel_format(0), 1);
        assert_eq!(gdi32_describe_pixel_format(0, 1, 0, core::ptr::null_mut()), 0);
        assert_eq!(gdi_stub_stretch_dibits(), 0);
    }
}
