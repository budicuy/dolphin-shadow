// Copyright (c) budicuy by dolphin developer 2026
//! Resolver DLL pendukung ringan: `bcryptprimitives`, `x3daudio1_7`, `xapofx1_5`, `shcore`,
//! `msimg32`, `gdiplus`, `dcomp`, `rasapi32`, `tbs`, dan `avicap32`.

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::platform::syscall::sys_getrandom;

extern "win64" fn bp_process_prng(buf: *mut u8, len: usize) -> i32 {
    if buf.is_null() {
        return 0;
    }
    if len == 0 {
        return 1;
    }
    // SAFETY: `buf` writable sepanjang `len`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let mut off = 0usize;
    while off < len {
        match sys_getrandom(&mut slice[off..], 0) {
            Ok(n) if n > 0 => off += n,
            _ => return 0,
        }
    }
    1
}

extern "win64" fn x3d_init(_channel_mask: u32, _speed_of_sound: f32, instance: *mut u8) -> i32 {
    if !instance.is_null() {
        // SAFETY: `X3DAUDIO_HANDLE` berukuran 20 byte.
        unsafe { core::ptr::write_bytes(instance, 0, 20) };
    }
    0
}

extern "win64" fn x3d_calc(
    _instance: *const u8,
    _listener: *const u8,
    _emitter: *const u8,
    _flags: u32,
    _dsp: *mut u8,
) {
}

extern "win64" fn xapofx_create_fx(_clsid: *const u8, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    0x8000_4001 // E_NOTIMPL
}

extern "win64" fn shcore_get_dpi_for_monitor(
    _hmon: u64,
    _dpi_type: u32,
    dpi_x: *mut u32,
    dpi_y: *mut u32,
) -> i32 {
    if !dpi_x.is_null() {
        // SAFETY: `dpi_x` non-null.
        unsafe { dpi_x.write_unaligned(96) };
    }
    if !dpi_y.is_null() {
        // SAFETY: `dpi_y` non-null.
        unsafe { dpi_y.write_unaligned(96) };
    }
    0
}

extern "win64" fn shcore_set_process_dpi_awareness(_val: u32) -> i32 {
    0
}

extern "win64" fn shcore_get_process_dpi_awareness(_hproc: u64, out: *mut u32) -> i32 {
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write_unaligned(2) };
    }
    0
}

extern "win64" fn shcore_get_scale_factor(_hmon: u64, out: *mut u32) -> i32 {
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write_unaligned(100) };
    }
    0
}

extern "win64" fn msimg32_ret_one() -> i32 {
    1
}

extern "win64" fn gdip_startup(token_out: *mut usize, _input: *const u8, _output: *mut u8) -> u32 {
    if !token_out.is_null() {
        // SAFETY: `token_out` non-null.
        unsafe { token_out.write_unaligned(0x4744_4950) };
    }
    0
}

extern "win64" fn gdip_shutdown(_token: usize) {}

extern "win64" fn gdip_alloc(size: usize) -> *mut u8 {
    crate::win32::msvcrt::msvcrt_malloc(u64::try_from(size).unwrap_or(0))
}

extern "win64" fn gdip_free(ptr: *mut u8) {
    crate::win32::msvcrt::msvcrt_free(ptr);
}

extern "win64" fn gdip_ok() -> u32 {
    0
}

extern "win64" fn dcomp_create_device(_dxgi: *mut u8, _iid: *const u8, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    0x8000_4001
}

extern "win64" fn ras_enum_connections(_buf: *mut u8, lpcb: *mut u32, lpc_conns: *mut u32) -> u32 {
    if !lpcb.is_null() {
        // SAFETY: `lpcb` non-null.
        unsafe { lpcb.write_unaligned(0) };
    }
    if !lpc_conns.is_null() {
        // SAFETY: `lpc_conns` non-null.
        unsafe { lpc_conns.write_unaligned(0) };
    }
    0
}

extern "win64" fn tbs_not_found() -> u32 {
    0x8028_400F // TBS_E_TPM_NOT_FOUND
}

extern "win64" fn tbs_ok() -> u32 {
    0
}

extern "win64" fn avicap_zero() -> u64 {
    0
}

pub fn resolve_bcryptprimitives_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "ProcessPrng" => Some(VirtualAddress::new(
            u64::try_from((bp_process_prng as *const ()).addr()).ok()?,
        )),
        _ => None,
    }
}

pub fn resolve_x3daudio1_7_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "X3DAudioInitialize" => (x3d_init as *const ()).addr(),
        "X3DAudioCalculate" => (x3d_calc as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

pub fn resolve_xapofx1_5_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "CreateFX" => Some(VirtualAddress::new(
            u64::try_from((xapofx_create_fx as *const ()).addr()).ok()?,
        )),
        _ => None,
    }
}

pub fn resolve_shcore_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "GetDpiForMonitor" => (shcore_get_dpi_for_monitor as *const ()).addr(),
        "SetProcessDpiAwareness" => (shcore_set_process_dpi_awareness as *const ()).addr(),
        "GetProcessDpiAwareness" => (shcore_get_process_dpi_awareness as *const ()).addr(),
        "GetScaleFactorForMonitor" => (shcore_get_scale_factor as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

pub fn resolve_msimg32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "AlphaBlend" | "GradientFill" | "TransparentBlt" => Some(VirtualAddress::new(
            u64::try_from((msimg32_ret_one as *const ()).addr()).ok()?,
        )),
        _ => None,
    }
}

pub fn resolve_gdiplus_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "GdiplusStartup" => (gdip_startup as *const ()).addr(),
        "GdiplusShutdown" => (gdip_shutdown as *const ()).addr(),
        "GdipAlloc" => (gdip_alloc as *const ()).addr(),
        "GdipFree" => (gdip_free as *const ()).addr(),
        n if n.starts_with("Gdip") => (gdip_ok as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

pub fn resolve_dcomp_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "DCompositionCreateDevice" | "DCompositionCreateDevice2" | "DCompositionCreateDevice3" => {
            Some(VirtualAddress::new(
                u64::try_from((dcomp_create_device as *const ()).addr()).ok()?,
            ))
        }
        _ => None,
    }
}

pub fn resolve_rasapi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "RasEnumConnectionsA" | "RasEnumConnectionsW" => Some(VirtualAddress::new(
            u64::try_from((ras_enum_connections as *const ()).addr()).ok()?,
        )),
        _ => None,
    }
}

pub fn resolve_tbs_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "Tbsi_Context_Create" | "Tbsip_Submit_Command" => (tbs_not_found as *const ()).addr(),
        "Tbsip_Context_Close" => (tbs_ok as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

pub fn resolve_avicap32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "capCreateCaptureWindowA"
        | "capCreateCaptureWindowW"
        | "capGetDriverDescriptionA"
        | "capGetDriverDescriptionW" => Some(VirtualAddress::new(
            u64::try_from((avicap_zero as *const ()).addr()).ok()?,
        )),
        _ => None,
    }
}

extern "win64" fn tdh_error_not_found() -> u32 {
    1168 // ERROR_NOT_FOUND
}

pub fn resolve_tdh_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "TdhGetEventInformation" | "TdhGetPropertySize" | "TdhGetProperty" => {
            Some(VirtualAddress::new(
                u64::try_from((tdh_error_not_found as *const ()).addr()).ok()?,
            ))
        }
        _ => None,
    }
}

pub fn resolve_empty_stub_symbol(_lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    None
}
