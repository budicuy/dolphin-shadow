// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `winmm.dll` (`timeGetTime`, `timeBeginPeriod`/`EndPeriod`, dan stub `waveIn*`/`waveOut*`).

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};

use crate::define_traced_stub;
use crate::platform::syscall::sys_clock_gettime_monotonic_ns;
use crate::runtime::traced_stub::StubReturnKind;

pub use crate::win32::handles::BUILTIN_WINMM_HANDLE;

#[repr(C)]
#[derive(Clone, Copy)]
struct TimeCapsLayout {
    period_min: u32,
    period_max: u32,
}

const _: () = assert!(core::mem::size_of::<TimeCapsLayout>() == 8);

const TIME_PERIODIC: u32 = 0x0001;
const TIME_CALLBACK_EVENT_SET: u32 = 0x0010;
const TIME_CALLBACK_EVENT_PULSE: u32 = 0x0020;

static NEXT_TIMER_ID: AtomicU32 = AtomicU32::new(1);
static TIMER_CANCEL_FLAGS: [AtomicBool; 64] = [const { AtomicBool::new(false) }; 64];

extern "win64" fn winmm_time_get_dev_caps(ptc: *mut TimeCapsLayout, cbtc: u32) -> u32 {
    if ptc.is_null() || usize::try_from(cbtc).unwrap_or(0) < core::mem::size_of::<TimeCapsLayout>() {
        return 97; // TIMERR_STRUCT
    }
    // SAFETY: `ptc` non-null dan `cbtc >= 8`.
    unsafe {
        ptc.write_unaligned(TimeCapsLayout {
            period_min: 1,
            period_max: 1_000_000,
        });
    }
    0 // TIMERR_NOERROR
}

struct MmTimerStartArgs {
    timer_id: u32,
    slot: usize,
    delay_ms: u32,
    periodic: bool,
    fu_event: u32,
    callback: u64,
    dw_user: u64,
}

extern "win64" fn mm_timer_thread_entry(param: *mut u8) -> u32 {
    if param.is_null() {
        return 0;
    }
    extern crate alloc;
    // SAFETY: `param` dibuat lewat `Box::into_raw` pada `winmm_time_set_event`.
    let args = unsafe { alloc::boxed::Box::from_raw(param.cast::<MmTimerStartArgs>()) };
    let delay_ns = u64::from(args.delay_ms.max(1)).saturating_mul(1_000_000);
    let neg_100ns = -i64::try_from(delay_ns / 100).unwrap_or(10_000);
    loop {
        let _ = crate::win32::ntdll::ntdll_nt_delay_execution(0, &neg_100ns);
        if TIMER_CANCEL_FLAGS[args.slot].load(Ordering::Acquire) {
            break;
        }
        let cb_type = args.fu_event & 0x30;
        if cb_type == TIME_CALLBACK_EVENT_SET || cb_type == TIME_CALLBACK_EVENT_PULSE {
            let _ = crate::win32::kernel32::signal_win32_event(args.callback);
        } else if args.callback != 0 {
            let cb_fn: extern "win64" fn(u32, u32, u64, u64, u64) =
                // SAFETY: `fptc` adalah `LPTIMECALLBACK` dari pemanggil Win64.
                unsafe { core::mem::transmute(args.callback) };
            cb_fn(args.timer_id, 0, args.dw_user, 0, 0);
        }
        if !args.periodic {
            break;
        }
    }
    0
}

extern "win64" fn winmm_time_set_event(
    delay_ms: u32,
    _resolution: u32,
    fptc: u64,
    dw_user: u64,
    fu_event: u32,
) -> u32 {
    if fptc == 0 {
        return 0;
    }
    let timer_id = NEXT_TIMER_ID.fetch_add(1, Ordering::Relaxed);
    let slot = usize::try_from(timer_id % 64).unwrap_or(0);
    TIMER_CANCEL_FLAGS[slot].store(false, Ordering::Release);
    extern crate alloc;
    let payload = alloc::boxed::Box::new(MmTimerStartArgs {
        timer_id,
        slot,
        delay_ms,
        periodic: (fu_event & TIME_PERIODIC) != 0,
        fu_event,
        callback: fptc,
        dw_user,
    });
    let raw = alloc::boxed::Box::into_raw(payload).cast::<u8>();
    let h = crate::win32::kernel32::win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(mm_timer_thread_entry),
        raw,
        0,
        core::ptr::null_mut(),
    );
    if h == 0 {
        // SAFETY: Thread gagal dibuat, kembalikan kepemilikan `Box` untuk mencegah kebocoran.
        unsafe { drop(alloc::boxed::Box::from_raw(raw.cast::<MmTimerStartArgs>())) };
        return 0;
    }
    crate::win32::kernel32::close_win32_event_handle(h);
    timer_id
}

extern "win64" fn winmm_time_kill_event(timer_id: u32) -> u32 {
    if timer_id == 0 {
        return 96; // TIMERR_NOCANDO
    }
    let slot = usize::try_from(timer_id % 64).unwrap_or(0);
    TIMER_CANCEL_FLAGS[slot].store(true, Ordering::Release);
    0 // TIMERR_NOERROR
}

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
define_traced_stub!(mm_play_sound_w, "winmm.dll", "PlaySoundW", StubReturnKind::One);

/// resolve_winmm_symbol - Resolver modul builtin `winmm.dll` (24 simbol).
pub fn resolve_winmm_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "PlaySoundW" => (mm_play_sound_w as *const ()).addr(),
        "timeGetTime" => (winmm_time_get_time as *const ()).addr(),
        "timeGetDevCaps" => (winmm_time_get_dev_caps as *const ()).addr(),
        "timeSetEvent" => (winmm_time_set_event as *const ()).addr(),
        "timeKillEvent" => (winmm_time_kill_event as *const ()).addr(),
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
        _ => return resolve_winmm_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `winmm.dll` (+20 bernama, +0 ordinal) ---
define_traced_stub!(winmm_ext_050, "winmm.dll", "midiInAddBuffer", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_051, "winmm.dll", "midiInClose", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_052, "winmm.dll", "midiInGetDevCapsW", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_053, "winmm.dll", "midiInGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(winmm_ext_054, "winmm.dll", "midiInOpen", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_055, "winmm.dll", "midiInPrepareHeader", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_056, "winmm.dll", "midiInReset", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_057, "winmm.dll", "midiInStart", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_058, "winmm.dll", "midiInUnprepareHeader", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_059, "winmm.dll", "midiOutClose", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_060, "winmm.dll", "midiOutGetDevCapsW", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_061, "winmm.dll", "midiOutGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(winmm_ext_062, "winmm.dll", "midiOutLongMsg", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_063, "winmm.dll", "midiOutOpen", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_064, "winmm.dll", "midiOutPrepareHeader", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_065, "winmm.dll", "midiOutReset", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_066, "winmm.dll", "midiOutShortMsg", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_067, "winmm.dll", "midiOutUnprepareHeader", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_068, "winmm.dll", "waveOutPause", StubReturnKind::Raw(8u64));
define_traced_stub!(winmm_ext_069, "winmm.dll", "waveOutRestart", StubReturnKind::Raw(8u64));

/// resolve_winmm_ext_symbol - Resolver perluasan `winmm.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `winmm.dll`.
pub fn resolve_winmm_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "midiInAddBuffer" => (winmm_ext_050 as *const ()).addr(),
        "midiInClose" => (winmm_ext_051 as *const ()).addr(),
        "midiInGetDevCapsW" => (winmm_ext_052 as *const ()).addr(),
        "midiInGetNumDevs" => (winmm_ext_053 as *const ()).addr(),
        "midiInOpen" => (winmm_ext_054 as *const ()).addr(),
        "midiInPrepareHeader" => (winmm_ext_055 as *const ()).addr(),
        "midiInReset" => (winmm_ext_056 as *const ()).addr(),
        "midiInStart" => (winmm_ext_057 as *const ()).addr(),
        "midiInUnprepareHeader" => (winmm_ext_058 as *const ()).addr(),
        "midiOutClose" => (winmm_ext_059 as *const ()).addr(),
        "midiOutGetDevCapsW" => (winmm_ext_060 as *const ()).addr(),
        "midiOutGetNumDevs" => (winmm_ext_061 as *const ()).addr(),
        "midiOutLongMsg" => (winmm_ext_062 as *const ()).addr(),
        "midiOutOpen" => (winmm_ext_063 as *const ()).addr(),
        "midiOutPrepareHeader" => (winmm_ext_064 as *const ()).addr(),
        "midiOutReset" => (winmm_ext_065 as *const ()).addr(),
        "midiOutShortMsg" => (winmm_ext_066 as *const ()).addr(),
        "midiOutUnprepareHeader" => (winmm_ext_067 as *const ()).addr(),
        "waveOutPause" => (winmm_ext_068 as *const ()).addr(),
        "waveOutRestart" => (winmm_ext_069 as *const ()).addr(),
        "midiInGetDevCapsA"
        | "midiInGetErrorTextA"
        | "midiInStop"
        | "midiOutGetDevCapsA"
        | "midiOutGetErrorTextA"
        | "midiStreamClose"
        | "midiStreamOpen"
        | "midiStreamOut"
        | "midiStreamPosition"
        | "midiStreamProperty"
        | "midiStreamRestart"
        | "midiStreamStop" => (winmm_ext_051 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

