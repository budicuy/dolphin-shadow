// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `winmm.dll` (`timeGetTime`, `timeBeginPeriod`/`EndPeriod`, dan stub `waveIn*`/`waveOut*`).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::platform::syscall::sys_clock_gettime_monotonic_ns;
use crate::runtime::traced_stub::StubReturnKind;

pub use crate::win32::handles::BUILTIN_WINMM_HANDLE;

pub(super) extern "win64" fn winmm_time_get_time() -> u32 {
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
