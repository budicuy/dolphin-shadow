// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `winmm.dll` (23), `hid.dll` (14), `imm32.dll` (8), dan `opengl32.dll` (6).

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::ModuleHandle;

use crate::define_traced_stub;
use crate::platform::syscall::sys_clock_gettime_monotonic_ns;
use crate::runtime::traced_stub::StubReturnKind;

/// Handle sintetis modul builtin `winmm.dll`.
pub const BUILTIN_WINMM_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0010);
/// Handle sintetis modul builtin `hid.dll`.
pub const BUILTIN_HID_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0017);
/// Handle sintetis modul builtin `imm32.dll`.
pub const BUILTIN_IMM32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0018);
/// Handle sintetis modul builtin `opengl32.dll`.
pub const BUILTIN_OPENGL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0019);

extern "win64" fn winmm_time_get_time() -> u32 {
    let ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    u32::try_from((ns / 1_000_000) & 0xFFFF_FFFF).unwrap_or(0)
}

extern "win64" fn winmm_time_period(_ms: u32) -> u32 {
    0 // TIMERR_NOERROR
}

define_traced_stub!(mm_in_add, "winmm.dll", "waveInAddBuffer", StubReturnKind::Zero);
define_traced_stub!(mm_in_close, "winmm.dll", "waveInClose", StubReturnKind::Zero);
define_traced_stub!(mm_in_caps_a, "winmm.dll", "waveInGetDevCapsA", StubReturnKind::Win32Error(2));
define_traced_stub!(mm_in_caps_w, "winmm.dll", "waveInGetDevCapsW", StubReturnKind::Win32Error(2));
define_traced_stub!(mm_in_num, "winmm.dll", "waveInGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(mm_in_open, "winmm.dll", "waveInOpen", StubReturnKind::Win32Error(2));
define_traced_stub!(mm_in_prep, "winmm.dll", "waveInPrepareHeader", StubReturnKind::Zero);
define_traced_stub!(mm_in_reset, "winmm.dll", "waveInReset", StubReturnKind::Zero);
define_traced_stub!(mm_in_start, "winmm.dll", "waveInStart", StubReturnKind::Zero);
define_traced_stub!(mm_in_unprep, "winmm.dll", "waveInUnprepareHeader", StubReturnKind::Zero);
define_traced_stub!(mm_out_close, "winmm.dll", "waveOutClose", StubReturnKind::Zero);
define_traced_stub!(mm_out_caps_a, "winmm.dll", "waveOutGetDevCapsA", StubReturnKind::Win32Error(2));
define_traced_stub!(mm_out_caps_w, "winmm.dll", "waveOutGetDevCapsW", StubReturnKind::Win32Error(2));
define_traced_stub!(mm_out_num, "winmm.dll", "waveOutGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(mm_out_pos, "winmm.dll", "waveOutGetPosition", StubReturnKind::Zero);
define_traced_stub!(mm_out_open, "winmm.dll", "waveOutOpen", StubReturnKind::Win32Error(2));
define_traced_stub!(mm_out_prep, "winmm.dll", "waveOutPrepareHeader", StubReturnKind::Zero);
define_traced_stub!(mm_out_reset, "winmm.dll", "waveOutReset", StubReturnKind::Zero);
define_traced_stub!(mm_out_unprep, "winmm.dll", "waveOutUnprepareHeader", StubReturnKind::Zero);
define_traced_stub!(mm_out_write, "winmm.dll", "waveOutWrite", StubReturnKind::Zero);

/// resolve_winmm_symbol - Resolver modul builtin `winmm.dll` (23 simbol).
pub fn resolve_winmm_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "timeGetTime" => (winmm_time_get_time as *const ()).addr(),
        "timeBeginPeriod" | "timeEndPeriod" => (winmm_time_period as *const ()).addr(),
        "waveInAddBuffer" => (mm_in_add as *const ()).addr(),
        "waveInClose" => (mm_in_close as *const ()).addr(),
        "waveInGetDevCapsA" => (mm_in_caps_a as *const ()).addr(),
        "waveInGetDevCapsW" => (mm_in_caps_w as *const ()).addr(),
        "waveInGetNumDevs" => (mm_in_num as *const ()).addr(),
        "waveInOpen" => (mm_in_open as *const ()).addr(),
        "waveInPrepareHeader" => (mm_in_prep as *const ()).addr(),
        "waveInReset" => (mm_in_reset as *const ()).addr(),
        "waveInStart" => (mm_in_start as *const ()).addr(),
        "waveInUnprepareHeader" => (mm_in_unprep as *const ()).addr(),
        "waveOutClose" => (mm_out_close as *const ()).addr(),
        "waveOutGetDevCapsA" => (mm_out_caps_a as *const ()).addr(),
        "waveOutGetDevCapsW" => (mm_out_caps_w as *const ()).addr(),
        "waveOutGetNumDevs" => (mm_out_num as *const ()).addr(),
        "waveOutGetPosition" => (mm_out_pos as *const ()).addr(),
        "waveOutOpen" => (mm_out_open as *const ()).addr(),
        "waveOutPrepareHeader" => (mm_out_prep as *const ()).addr(),
        "waveOutReset" => (mm_out_reset as *const ()).addr(),
        "waveOutUnprepareHeader" => (mm_out_unprep as *const ()).addr(),
        "waveOutWrite" => (mm_out_write as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_winmm_wave5b_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(hid_free_pd, "hid.dll", "HidD_FreePreparsedData", StubReturnKind::One);
define_traced_stub!(hid_get_attr, "hid.dll", "HidD_GetAttributes", StubReturnKind::Zero);
define_traced_stub!(hid_get_guid, "hid.dll", "HidD_GetHidGuid", StubReturnKind::Zero);
define_traced_stub!(hid_get_mfg, "hid.dll", "HidD_GetManufacturerString", StubReturnKind::Zero);
define_traced_stub!(hid_get_pd, "hid.dll", "HidD_GetPreparsedData", StubReturnKind::Zero);
define_traced_stub!(hid_get_prod, "hid.dll", "HidD_GetProductString", StubReturnKind::Zero);
define_traced_stub!(hid_get_ser, "hid.dll", "HidD_GetSerialNumberString", StubReturnKind::Zero);
define_traced_stub!(hid_btn_caps, "hid.dll", "HidP_GetButtonCaps", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_caps, "hid.dll", "HidP_GetCaps", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_data, "hid.dll", "HidP_GetData", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_val_caps, "hid.dll", "HidP_GetValueCaps", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_max_data, "hid.dll", "HidP_MaxDataListLength", StubReturnKind::Zero);
define_traced_stub!(hid_set_val, "hid.dll", "HidP_SetUsageValue", StubReturnKind::NtStatus(0xC011_0001));
define_traced_stub!(hid_set_usg, "hid.dll", "HidP_SetUsages", StubReturnKind::NtStatus(0xC011_0001));

/// resolve_hid_symbol - Resolver modul builtin `hid.dll` (14 simbol).
pub fn resolve_hid_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "HidD_FreePreparsedData" => (hid_free_pd as *const ()).addr(),
        "HidD_GetAttributes" => (hid_get_attr as *const ()).addr(),
        "HidD_GetHidGuid" => (hid_get_guid as *const ()).addr(),
        "HidD_GetManufacturerString" => (hid_get_mfg as *const ()).addr(),
        "HidD_GetPreparsedData" => (hid_get_pd as *const ()).addr(),
        "HidD_GetProductString" => (hid_get_prod as *const ()).addr(),
        "HidD_GetSerialNumberString" => (hid_get_ser as *const ()).addr(),
        "HidP_GetButtonCaps" => (hid_btn_caps as *const ()).addr(),
        "HidP_GetCaps" => (hid_caps as *const ()).addr(),
        "HidP_GetData" => (hid_data as *const ()).addr(),
        "HidP_GetValueCaps" => (hid_val_caps as *const ()).addr(),
        "HidP_MaxDataListLength" => (hid_max_data as *const ()).addr(),
        "HidP_SetUsageValue" => (hid_set_val as *const ()).addr(),
        "HidP_SetUsages" => (hid_set_usg as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_hid_wave5b_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(imm_assoc, "imm32.dll", "ImmAssociateContext", StubReturnKind::Zero);
define_traced_stub!(imm_assoc_ex, "imm32.dll", "ImmAssociateContextEx", StubReturnKind::Zero);
define_traced_stub!(imm_get_comp, "imm32.dll", "ImmGetCompositionStringW", StubReturnKind::Zero);
define_traced_stub!(imm_get_ctx, "imm32.dll", "ImmGetContext", StubReturnKind::Zero);
define_traced_stub!(imm_get_conv, "imm32.dll", "ImmGetConversionStatus", StubReturnKind::Zero);
define_traced_stub!(imm_notify, "imm32.dll", "ImmNotifyIME", StubReturnKind::Zero);
define_traced_stub!(imm_release, "imm32.dll", "ImmReleaseContext", StubReturnKind::One);
define_traced_stub!(imm_set_comp, "imm32.dll", "ImmSetCompositionStringW", StubReturnKind::Zero);

/// resolve_imm32_symbol - Resolver modul builtin `imm32.dll` (8 simbol).
pub fn resolve_imm32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "ImmAssociateContext" => (imm_assoc as *const ()).addr(),
        "ImmAssociateContextEx" => (imm_assoc_ex as *const ()).addr(),
        "ImmGetCompositionStringW" => (imm_get_comp as *const ()).addr(),
        "ImmGetContext" => (imm_get_ctx as *const ()).addr(),
        "ImmGetConversionStatus" => (imm_get_conv as *const ()).addr(),
        "ImmNotifyIME" => (imm_notify as *const ()).addr(),
        "ImmReleaseContext" => (imm_release as *const ()).addr(),
        "ImmSetCompositionStringW" => (imm_set_comp as *const ()).addr(),
        _ => return crate::cef_os_wave5b::resolve_imm32_wave5b_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(wgl_create, "opengl32.dll", "wglCreateContext", StubReturnKind::Zero);
define_traced_stub!(wgl_delete, "opengl32.dll", "wglDeleteContext", StubReturnKind::Zero);
define_traced_stub!(wgl_cur_ctx, "opengl32.dll", "wglGetCurrentContext", StubReturnKind::Zero);
define_traced_stub!(wgl_cur_dc, "opengl32.dll", "wglGetCurrentDC", StubReturnKind::Zero);
define_traced_stub!(wgl_proc, "opengl32.dll", "wglGetProcAddress", StubReturnKind::Zero);
define_traced_stub!(wgl_make_cur, "opengl32.dll", "wglMakeCurrent", StubReturnKind::Zero);
define_traced_stub!(gl_bind_tex, "opengl32.dll", "glBindTexture", StubReturnKind::Zero);
define_traced_stub!(gl_get_int, "opengl32.dll", "glGetIntegerv", StubReturnKind::Zero);
define_traced_stub!(gl_tex_sub_2d, "opengl32.dll", "glTexSubImage2D", StubReturnKind::Zero);

/// resolve_opengl32_symbol - Resolver modul builtin `opengl32.dll` (9 simbol).
pub fn resolve_opengl32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "wglCreateContext" => (wgl_create as *const ()).addr(),
        "wglDeleteContext" => (wgl_delete as *const ()).addr(),
        "wglGetCurrentContext" => (wgl_cur_ctx as *const ()).addr(),
        "wglGetCurrentDC" => (wgl_cur_dc as *const ()).addr(),
        "wglGetProcAddress" => (wgl_proc as *const ()).addr(),
        "wglMakeCurrent" => (wgl_make_cur as *const ()).addr(),
        "glBindTexture" => (gl_bind_tex as *const ()).addr(),
        "glGetIntegerv" => (gl_get_int as *const ()).addr(),
        "glTexSubImage2D" => (gl_tex_sub_2d as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    #[test]
    fn media_stubs_wave3b_resolve_all_winmm_hid_imm32_opengl32_and_time_get_time_monotonic() {
        let registry = SymbolRegistry::net_media();
        let mut count = 0usize;
        for entry in registry.entries() {
            let found = match entry.library {
                "winmm.dll" => resolve_winmm_symbol(SymbolLookup::Name(entry.name)),
                "hid.dll" => resolve_hid_symbol(SymbolLookup::Name(entry.name)),
                "imm32.dll" => resolve_imm32_symbol(SymbolLookup::Name(entry.name)),
                "opengl32.dll" => resolve_opengl32_symbol(SymbolLookup::Name(entry.name)),
                _ => continue,
            };
            assert!(found.is_some(), "missing {}!{}", entry.library, entry.name);
            count += 1;
        }
        assert_eq!(count, 51);
        let t1 = winmm_time_get_time();
        let t2 = winmm_time_get_time();
        assert!(t2 >= t1);
    }
}
