// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi grup layanan COM WASAPI (`IAudioClock`/`IAudioClock2`, `IAudioSessionControl`/`2`,
//! `ISimpleAudioVolume`, `IAudioStreamVolume`/`IChannelAudioVolume`, dan `IAudioSessionManager`/`2`).

use super::*;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

pub(super) const IID_IAUDIO_CLOCK: GuidLayout = GuidLayout {
    data1: 0xCD63_314F,
    data2: 0x3FBA,
    data3: 0x4A1B,
    data4: [0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7],
};
pub(super) const IID_IAUDIO_CLOCK2: GuidLayout = GuidLayout {
    data1: 0x6F49_FF73,
    data2: 0x6727,
    data3: 0x49AC,
    data4: [0xA0, 0x08, 0xD9, 0x8C, 0xF5, 0xE7, 0x00, 0x48],
};
pub(super) const IID_ISIMPLE_AUDIO_VOLUME: GuidLayout = GuidLayout {
    data1: 0x87CE_5498,
    data2: 0x68D6,
    data3: 0x44E5,
    data4: [0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8],
};
pub(super) const IID_IAUDIO_STREAM_VOLUME: GuidLayout = GuidLayout {
    data1: 0x9301_4887,
    data2: 0x242D,
    data3: 0x4068,
    data4: [0x8A, 0x15, 0xCF, 0x5E, 0x93, 0xB9, 0x0F, 0xE3],
};
pub(super) const IID_ICHANNEL_AUDIO_VOLUME: GuidLayout = GuidLayout {
    data1: 0x1C15_8861,
    data2: 0xB533,
    data3: 0x4B30,
    data4: [0xB1, 0xCF, 0xE8, 0x53, 0xE5, 0x1C, 0x59, 0xB8],
};
pub(super) const IID_IAUDIO_SESSION_CONTROL: GuidLayout = GuidLayout {
    data1: 0xF4B1_A599,
    data2: 0x7266,
    data3: 0x4319,
    data4: [0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD],
};
pub(super) const IID_IAUDIO_SESSION_CONTROL2: GuidLayout = GuidLayout {
    data1: 0xBFB7_FF88,
    data2: 0x7239,
    data3: 0x4FC9,
    data4: [0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D],
};
pub(super) const IID_IAUDIO_SESSION_MANAGER: GuidLayout = GuidLayout {
    data1: 0xBFA9_71F1,
    data2: 0x4D5E,
    data3: 0x40BB,
    data4: [0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4],
};
pub(super) const IID_IAUDIO_SESSION_MANAGER2: GuidLayout = GuidLayout {
    data1: 0x77AA_99A0,
    data2: 0x1BD6,
    data3: 0x484F,
    data4: [0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F],
};

// --- IAudioClock / IAudioClock2 ---

#[repr(C)]
struct AudioClockVtbl {
    query_interface: extern "win64" fn(*mut AudioClockObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioClockObj) -> u32,
    release: extern "win64" fn(*mut AudioClockObj) -> u32,
    get_frequency: extern "win64" fn(*mut AudioClockObj, *mut u64) -> u32,
    get_position: extern "win64" fn(*mut AudioClockObj, *mut u64, *mut u64) -> u32,
    get_characteristics: extern "win64" fn(*mut AudioClockObj, *mut u32) -> u32,
}

#[repr(C)]
struct AudioClock2Vtbl {
    query_interface: extern "win64" fn(*mut AudioClock2SubObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioClock2SubObj) -> u32,
    release: extern "win64" fn(*mut AudioClock2SubObj) -> u32,
    get_device_position: extern "win64" fn(*mut AudioClock2SubObj, *mut u64, *mut u64) -> u32,
}

#[repr(C)]
struct AudioClock2SubObj {
    vtbl: *const AudioClock2Vtbl,
}

#[repr(C)]
struct AudioClockObj {
    vtbl: *const AudioClockVtbl,
    clock2_vtbl: *const AudioClock2Vtbl,
    refs: AtomicU32,
    parent: *mut AudioClientObj,
}

const _: () = assert!(core::mem::offset_of!(AudioClockObj, clock2_vtbl) == 8);

extern "win64" fn clock_qi(this: *mut AudioClockObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req == IID_IUNKNOWN || req == IID_IAUDIO_CLOCK {
        let _ = clock_add_ref(this);
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(this.cast::<u8>()) };
        return S_OK;
    }
    if req == IID_IAUDIO_CLOCK2 {
        let _ = clock_add_ref(this);
        // SAFETY: `clock2_vtbl` berada pada offset 8 dari `AudioClockObj`.
        let sub = unsafe { core::ptr::addr_of_mut!((*this).clock2_vtbl).cast::<u8>() };
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(sub) };
        return S_OK;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(core::ptr::null_mut()) };
    E_NOINTERFACE
}

extern "win64" fn clock_add_ref(this: *mut AudioClockObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn clock_release(this: *mut AudioClockObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Refcount mencapai 0; lepaskan referensi induk `AudioClientObj`.
        let parent = unsafe { (*this).parent };
        let _ = ac_release(parent);
        // SAFETY: `this` dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

extern "win64" fn clock_get_frequency(_this: *mut AudioClockObj, freq_out: *mut u64) -> u32 {
    if freq_out.is_null() {
        return E_POINTER;
    }
    let freq = u64::from(SAMPLE_RATE).saturating_mul(u64::from(BLOCK_ALIGN));
    // SAFETY: `freq_out` writable 8 byte.
    unsafe { freq_out.write_unaligned(freq) };
    S_OK
}

extern "win64" fn clock_get_position(
    this: *mut AudioClockObj,
    pos_out: *mut u64,
    qpc_out: *mut u64,
) -> u32 {
    if this.is_null() || pos_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `parent` dijaga tetap hidup selama `AudioClockObj` hidup.
    let frames = unsafe { (*(*this).parent).frames_written.load(Ordering::Acquire) };
    let byte_pos = frames.saturating_mul(u64::from(BLOCK_ALIGN));
    // SAFETY: `pos_out` writable 8 byte.
    unsafe { pos_out.write_unaligned(byte_pos) };
    if !qpc_out.is_null() {
        let qpc_100ns = linux_host::platform::syscall::sys_clock_gettime_monotonic_ns()
            .unwrap_or(0)
            / 100;
        // SAFETY: `qpc_out` writable 8 byte.
        unsafe { qpc_out.write_unaligned(qpc_100ns) };
    }
    S_OK
}

extern "win64" fn clock_get_characteristics(_this: *mut AudioClockObj, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ = 0x0000_0001.
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write_unaligned(1) };
    S_OK
}

unsafe fn clock2_to_clock(sub: *mut AudioClock2SubObj) -> *mut AudioClockObj {
    // SAFETY: `sub` selalu menunjuk field `AudioClockObj.clock2_vtbl` pada offset 8 byte.
    unsafe {
        sub.cast::<u8>()
            .byte_sub(core::mem::offset_of!(AudioClockObj, clock2_vtbl))
            .cast::<AudioClockObj>()
    }
}

extern "win64" fn clock2_qi(sub: *mut AudioClock2SubObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if sub.is_null() {
        return E_POINTER;
    }
    // SAFETY: `sub` valid sub-interface `AudioClockObj`.
    clock_qi(unsafe { clock2_to_clock(sub) }, iid, out)
}

extern "win64" fn clock2_add_ref(sub: *mut AudioClock2SubObj) -> u32 {
    if sub.is_null() {
        return 0;
    }
    // SAFETY: `sub` valid sub-interface `AudioClockObj`.
    clock_add_ref(unsafe { clock2_to_clock(sub) })
}

extern "win64" fn clock2_release(sub: *mut AudioClock2SubObj) -> u32 {
    if sub.is_null() {
        return 0;
    }
    // SAFETY: `sub` valid sub-interface `AudioClockObj`.
    clock_release(unsafe { clock2_to_clock(sub) })
}

extern "win64" fn clock2_get_device_position(
    sub: *mut AudioClock2SubObj,
    pos_out: *mut u64,
    qpc_out: *mut u64,
) -> u32 {
    if sub.is_null() || pos_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `sub` valid sub-interface `AudioClockObj`.
    let obj = unsafe { clock2_to_clock(sub) };
    // SAFETY: `parent` hidup selama `obj` hidup.
    let frames = unsafe { (*(*obj).parent).frames_written.load(Ordering::Acquire) };
    // SAFETY: `pos_out` writable 8 byte.
    unsafe { pos_out.write_unaligned(frames) };
    if !qpc_out.is_null() {
        let qpc_100ns = linux_host::platform::syscall::sys_clock_gettime_monotonic_ns()
            .unwrap_or(0)
            / 100;
        // SAFETY: `qpc_out` writable 8 byte.
        unsafe { qpc_out.write_unaligned(qpc_100ns) };
    }
    S_OK
}

static AUDIO_CLOCK_VTBL: AudioClockVtbl = AudioClockVtbl {
    query_interface: clock_qi,
    add_ref: clock_add_ref,
    release: clock_release,
    get_frequency: clock_get_frequency,
    get_position: clock_get_position,
    get_characteristics: clock_get_characteristics,
};

static AUDIO_CLOCK2_VTBL: AudioClock2Vtbl = AudioClock2Vtbl {
    query_interface: clock2_qi,
    add_ref: clock2_add_ref,
    release: clock2_release,
    get_device_position: clock2_get_device_position,
};

pub(super) fn create_audio_clock(parent: *mut AudioClientObj) -> *mut u8 {
    let _ = ac_add_ref(parent);
    Box::into_raw(Box::new(AudioClockObj {
        vtbl: &AUDIO_CLOCK_VTBL,
        clock2_vtbl: &AUDIO_CLOCK2_VTBL,
        refs: AtomicU32::new(1),
        parent,
    }))
    .cast::<u8>()
}

// --- IAudioSessionControl / IAudioSessionControl2 ---

#[repr(C)]
struct AudioSessionControlVtbl {
    query_interface: extern "win64" fn(*mut AudioSessionControlObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioSessionControlObj) -> u32,
    release: extern "win64" fn(*mut AudioSessionControlObj) -> u32,
    get_state: extern "win64" fn(*mut AudioSessionControlObj, *mut u32) -> u32,
    get_display_name: extern "win64" fn(*mut AudioSessionControlObj, *mut *mut u16) -> u32,
    set_display_name: extern "win64" fn(*mut AudioSessionControlObj, *const u16, *const GuidLayout) -> u32,
    get_icon_path: extern "win64" fn(*mut AudioSessionControlObj, *mut *mut u16) -> u32,
    set_icon_path: extern "win64" fn(*mut AudioSessionControlObj, *const u16, *const GuidLayout) -> u32,
    get_grouping_param: extern "win64" fn(*mut AudioSessionControlObj, *mut GuidLayout) -> u32,
    set_grouping_param: extern "win64" fn(*mut AudioSessionControlObj, *const GuidLayout, *const GuidLayout) -> u32,
    register_notification: extern "win64" fn(*mut AudioSessionControlObj, *mut u8) -> u32,
    unregister_notification: extern "win64" fn(*mut AudioSessionControlObj, *mut u8) -> u32,
    // IAudioSessionControl2
    get_session_identifier: extern "win64" fn(*mut AudioSessionControlObj, *mut *mut u16) -> u32,
    get_session_instance_identifier: extern "win64" fn(*mut AudioSessionControlObj, *mut *mut u16) -> u32,
    get_process_id: extern "win64" fn(*mut AudioSessionControlObj, *mut u32) -> u32,
    is_system_sounds_session: extern "win64" fn(*mut AudioSessionControlObj) -> u32,
    set_ducking_preferences: extern "win64" fn(*mut AudioSessionControlObj, i32) -> u32,
}

#[repr(C)]
struct AudioSessionControlObj {
    vtbl: *const AudioSessionControlVtbl,
    refs: AtomicU32,
    grouping: Mutex<GuidLayout>,
}

fn alloc_co_wide_str(s: &str) -> *mut u16 {
    let wide: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let ptr = co_alloc(wide.len().saturating_mul(2)).cast::<u16>();
    if !ptr.is_null() {
        // SAFETY: `ptr` baru dialokasikan sepanjang `wide.len() * 2` byte.
        unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len()) };
    }
    ptr
}

extern "win64" fn asc_qi(this: *mut AudioSessionControlObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IAUDIO_SESSION_CONTROL && req != IID_IAUDIO_SESSION_CONTROL2 {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = asc_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}

extern "win64" fn asc_add_ref(this: *mut AudioSessionControlObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn asc_release(this: *mut AudioSessionControlObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: `this` dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

extern "win64" fn asc_get_state(_this: *mut AudioSessionControlObj, state_out: *mut u32) -> u32 {
    if state_out.is_null() {
        return E_POINTER;
    }
    // AudioSessionStateActive = 1.
    // SAFETY: `state_out` writable 4 byte.
    unsafe { state_out.write_unaligned(1) };
    S_OK
}

extern "win64" fn asc_get_empty_str(_this: *mut AudioSessionControlObj, out: *mut *mut u16) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(alloc_co_wide_str("")) };
    S_OK
}

extern "win64" fn asc_set_str_noop(
    _this: *mut AudioSessionControlObj,
    _val: *const u16,
    _ctx: *const GuidLayout,
) -> u32 {
    S_OK
}

extern "win64" fn asc_get_grouping(this: *mut AudioSessionControlObj, out: *mut GuidLayout) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    let g = unsafe { *(*this).grouping.lock().unwrap_or_else(|e| e.into_inner()) };
    // SAFETY: `out` writable 16 byte.
    unsafe { out.write_unaligned(g) };
    S_OK
}

extern "win64" fn asc_set_grouping(
    this: *mut AudioSessionControlObj,
    guid: *const GuidLayout,
    _ctx: *const GuidLayout,
) -> u32 {
    if this.is_null() || guid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` dan `guid` valid non-null.
    let mut g = unsafe { (*this).grouping.lock().unwrap_or_else(|e| e.into_inner()) };
    // SAFETY: `guid` valid 16 byte.
    *g = unsafe { *guid };
    S_OK
}

extern "win64" fn asc_notif_noop(_this: *mut AudioSessionControlObj, _cb: *mut u8) -> u32 {
    S_OK
}

extern "win64" fn asc_get_session_id(_this: *mut AudioSessionControlObj, out: *mut *mut u16) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(alloc_co_wide_str("{0.0.0.00000000}.{win64-pipewire}|session")) };
    S_OK
}

extern "win64" fn asc_get_pid(_this: *mut AudioSessionControlObj, pid_out: *mut u32) -> u32 {
    if pid_out.is_null() {
        return E_POINTER;
    }
    let pid = linux_host::platform::syscall::sys_getpid();
    // SAFETY: `pid_out` writable 4 byte.
    unsafe { pid_out.write_unaligned(pid) };
    S_OK
}

extern "win64" fn asc_is_sys_sounds(_this: *mut AudioSessionControlObj) -> u32 {
    S_FALSE
}

extern "win64" fn asc_set_ducking(_this: *mut AudioSessionControlObj, _opt_out: i32) -> u32 {
    S_OK
}

static AUDIO_SESSION_CONTROL_VTBL: AudioSessionControlVtbl = AudioSessionControlVtbl {
    query_interface: asc_qi,
    add_ref: asc_add_ref,
    release: asc_release,
    get_state: asc_get_state,
    get_display_name: asc_get_empty_str,
    set_display_name: asc_set_str_noop,
    get_icon_path: asc_get_empty_str,
    set_icon_path: asc_set_str_noop,
    get_grouping_param: asc_get_grouping,
    set_grouping_param: asc_set_grouping,
    register_notification: asc_notif_noop,
    unregister_notification: asc_notif_noop,
    get_session_identifier: asc_get_session_id,
    get_session_instance_identifier: asc_get_session_id,
    get_process_id: asc_get_pid,
    is_system_sounds_session: asc_is_sys_sounds,
    set_ducking_preferences: asc_set_ducking,
};

pub(super) fn create_audio_session_control() -> *mut u8 {
    Box::into_raw(Box::new(AudioSessionControlObj {
        vtbl: &AUDIO_SESSION_CONTROL_VTBL,
        refs: AtomicU32::new(1),
        grouping: Mutex::new(IID_IUNKNOWN),
    }))
    .cast::<u8>()
}

// --- ISimpleAudioVolume ---

#[repr(C)]
struct SimpleAudioVolumeVtbl {
    query_interface: extern "win64" fn(*mut SimpleAudioVolumeObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut SimpleAudioVolumeObj) -> u32,
    release: extern "win64" fn(*mut SimpleAudioVolumeObj) -> u32,
    set_master_volume: extern "win64" fn(*mut SimpleAudioVolumeObj, f32, *const GuidLayout) -> u32,
    get_master_volume: extern "win64" fn(*mut SimpleAudioVolumeObj, *mut f32) -> u32,
    set_mute: extern "win64" fn(*mut SimpleAudioVolumeObj, i32, *const GuidLayout) -> u32,
    get_mute: extern "win64" fn(*mut SimpleAudioVolumeObj, *mut i32) -> u32,
}

#[repr(C)]
struct SimpleAudioVolumeObj {
    vtbl: *const SimpleAudioVolumeVtbl,
    refs: AtomicU32,
    volume_bits: AtomicU32,
    muted: AtomicBool,
}

extern "win64" fn sav_qi(this: *mut SimpleAudioVolumeObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_ISIMPLE_AUDIO_VOLUME {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = sav_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}

extern "win64" fn sav_add_ref(this: *mut SimpleAudioVolumeObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn sav_release(this: *mut SimpleAudioVolumeObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: `this` dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

extern "win64" fn sav_set_master(this: *mut SimpleAudioVolumeObj, level: f32, _ctx: *const GuidLayout) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    if !(0.0..=1.0).contains(&level) {
        return E_INVALIDARG;
    }
    // SAFETY: `this` valid non-null.
    unsafe { (*this).volume_bits.store(level.to_bits(), Ordering::Release) };
    S_OK
}

extern "win64" fn sav_get_master(this: *mut SimpleAudioVolumeObj, out: *mut f32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    let v = f32::from_bits(unsafe { (*this).volume_bits.load(Ordering::Acquire) });
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write_unaligned(v) };
    S_OK
}

extern "win64" fn sav_set_mute(this: *mut SimpleAudioVolumeObj, mute: i32, _ctx: *const GuidLayout) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    unsafe { (*this).muted.store(mute != 0, Ordering::Release) };
    S_OK
}

extern "win64" fn sav_get_mute(this: *mut SimpleAudioVolumeObj, out: *mut i32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    let m = unsafe { (*this).muted.load(Ordering::Acquire) };
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write_unaligned(i32::from(m)) };
    S_OK
}

static SIMPLE_AUDIO_VOLUME_VTBL: SimpleAudioVolumeVtbl = SimpleAudioVolumeVtbl {
    query_interface: sav_qi,
    add_ref: sav_add_ref,
    release: sav_release,
    set_master_volume: sav_set_master,
    get_master_volume: sav_get_master,
    set_mute: sav_set_mute,
    get_mute: sav_get_mute,
};

pub(super) fn create_simple_audio_volume() -> *mut u8 {
    Box::into_raw(Box::new(SimpleAudioVolumeObj {
        vtbl: &SIMPLE_AUDIO_VOLUME_VTBL,
        refs: AtomicU32::new(1),
        volume_bits: AtomicU32::new(1.0f32.to_bits()),
        muted: AtomicBool::new(false),
    }))
    .cast::<u8>()
}

// --- IAudioStreamVolume ---

#[repr(C)]
struct AudioStreamVolumeVtbl {
    query_interface: extern "win64" fn(*mut AudioStreamVolumeObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioStreamVolumeObj) -> u32,
    release: extern "win64" fn(*mut AudioStreamVolumeObj) -> u32,
    get_channel_count: extern "win64" fn(*mut AudioStreamVolumeObj, *mut u32) -> u32,
    set_channel_volume: extern "win64" fn(*mut AudioStreamVolumeObj, u32, f32) -> u32,
    get_channel_volume: extern "win64" fn(*mut AudioStreamVolumeObj, u32, *mut f32) -> u32,
    set_all_volumes: extern "win64" fn(*mut AudioStreamVolumeObj, u32, *const f32) -> u32,
    get_all_volumes: extern "win64" fn(*mut AudioStreamVolumeObj, u32, *mut f32) -> u32,
}

#[repr(C)]
struct AudioStreamVolumeObj {
    vtbl: *const AudioStreamVolumeVtbl,
    refs: AtomicU32,
    vols: Mutex<[f32; 2]>,
}

extern "win64" fn asv_qi(this: *mut AudioStreamVolumeObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IAUDIO_STREAM_VOLUME && req != IID_ICHANNEL_AUDIO_VOLUME {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = asv_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}

extern "win64" fn asv_add_ref(this: *mut AudioStreamVolumeObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn asv_release(this: *mut AudioStreamVolumeObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: `this` dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

extern "win64" fn asv_get_count(_this: *mut AudioStreamVolumeObj, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write_unaligned(CHANNELS) };
    S_OK
}

extern "win64" fn asv_set_ch(this: *mut AudioStreamVolumeObj, idx: u32, level: f32) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    let Ok(i) = usize::try_from(idx) else {
        return E_INVALIDARG;
    };
    if i >= 2 || !(0.0..=1.0).contains(&level) {
        return E_INVALIDARG;
    }
    // SAFETY: `this` valid non-null.
    unsafe { (*this).vols.lock().unwrap_or_else(|e| e.into_inner())[i] = level };
    S_OK
}

extern "win64" fn asv_get_ch(this: *mut AudioStreamVolumeObj, idx: u32, out: *mut f32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    let Ok(i) = usize::try_from(idx) else {
        return E_INVALIDARG;
    };
    if i >= 2 {
        return E_INVALIDARG;
    }
    // SAFETY: `this` valid non-null.
    let v = unsafe { (*this).vols.lock().unwrap_or_else(|e| e.into_inner())[i] };
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write_unaligned(v) };
    S_OK
}

extern "win64" fn asv_set_all(this: *mut AudioStreamVolumeObj, count: u32, vols: *const f32) -> u32 {
    if this.is_null() || vols.is_null() {
        return E_POINTER;
    }
    if count != CHANNELS {
        return E_INVALIDARG;
    }
    // SAFETY: `this` valid non-null dan `vols` readable 2 x f32.
    let mut g = unsafe { (*this).vols.lock().unwrap_or_else(|e| e.into_inner()) };
    // SAFETY: `count == 2`.
    unsafe {
        g[0] = vols.read_unaligned();
        g[1] = vols.add(1).read_unaligned();
    }
    S_OK
}

extern "win64" fn asv_get_all(this: *mut AudioStreamVolumeObj, count: u32, out: *mut f32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    if count != CHANNELS {
        return E_INVALIDARG;
    }
    // SAFETY: `this` valid non-null.
    let g = unsafe { *(*this).vols.lock().unwrap_or_else(|e| e.into_inner()) };
    // SAFETY: `out` writable 2 x f32.
    unsafe {
        out.write_unaligned(g[0]);
        out.add(1).write_unaligned(g[1]);
    }
    S_OK
}

static AUDIO_STREAM_VOLUME_VTBL: AudioStreamVolumeVtbl = AudioStreamVolumeVtbl {
    query_interface: asv_qi,
    add_ref: asv_add_ref,
    release: asv_release,
    get_channel_count: asv_get_count,
    set_channel_volume: asv_set_ch,
    get_channel_volume: asv_get_ch,
    set_all_volumes: asv_set_all,
    get_all_volumes: asv_get_all,
};

pub(super) fn create_audio_stream_volume() -> *mut u8 {
    Box::into_raw(Box::new(AudioStreamVolumeObj {
        vtbl: &AUDIO_STREAM_VOLUME_VTBL,
        refs: AtomicU32::new(1),
        vols: Mutex::new([1.0, 1.0]),
    }))
    .cast::<u8>()
}

// --- IAudioSessionManager / IAudioSessionManager2 ---

#[repr(C)]
struct AudioSessionManagerVtbl {
    query_interface: extern "win64" fn(*mut AudioSessionManagerObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioSessionManagerObj) -> u32,
    release: extern "win64" fn(*mut AudioSessionManagerObj) -> u32,
    get_audio_session_control: extern "win64" fn(*mut AudioSessionManagerObj, *const GuidLayout, u32, *mut *mut u8) -> u32,
    get_simple_audio_volume: extern "win64" fn(*mut AudioSessionManagerObj, *const GuidLayout, u32, *mut *mut u8) -> u32,
    // IAudioSessionManager2
    get_session_enumerator: extern "win64" fn(*mut AudioSessionManagerObj, *mut *mut u8) -> u32,
    register_session_notification: extern "win64" fn(*mut AudioSessionManagerObj, *mut u8) -> u32,
    unregister_session_notification: extern "win64" fn(*mut AudioSessionManagerObj, *mut u8) -> u32,
    register_duck_notification: extern "win64" fn(*mut AudioSessionManagerObj, *const u16, *mut u8) -> u32,
    unregister_duck_notification: extern "win64" fn(*mut AudioSessionManagerObj, *mut u8) -> u32,
}

#[repr(C)]
struct AudioSessionManagerObj {
    vtbl: *const AudioSessionManagerVtbl,
    refs: AtomicU32,
}

extern "win64" fn asm_qi(this: *mut AudioSessionManagerObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IAUDIO_SESSION_MANAGER && req != IID_IAUDIO_SESSION_MANAGER2 {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = asm_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}

extern "win64" fn asm_add_ref(this: *mut AudioSessionManagerObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn asm_release(this: *mut AudioSessionManagerObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: `this` dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

extern "win64" fn asm_get_ctrl(
    _this: *mut AudioSessionManagerObj,
    _guid: *const GuidLayout,
    _flags: u32,
    out: *mut *mut u8,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(create_audio_session_control()) };
    S_OK
}

extern "win64" fn asm_get_vol(
    _this: *mut AudioSessionManagerObj,
    _guid: *const GuidLayout,
    _flags: u32,
    out: *mut *mut u8,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(create_simple_audio_volume()) };
    S_OK
}

extern "win64" fn asm_get_enum(_this: *mut AudioSessionManagerObj, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    E_NOTIMPL
}

extern "win64" fn asm_notif_noop(_this: *mut AudioSessionManagerObj, _cb: *mut u8) -> u32 {
    S_OK
}

extern "win64" fn asm_duck_reg(_this: *mut AudioSessionManagerObj, _sid: *const u16, _cb: *mut u8) -> u32 {
    S_OK
}

static AUDIO_SESSION_MANAGER_VTBL: AudioSessionManagerVtbl = AudioSessionManagerVtbl {
    query_interface: asm_qi,
    add_ref: asm_add_ref,
    release: asm_release,
    get_audio_session_control: asm_get_ctrl,
    get_simple_audio_volume: asm_get_vol,
    get_session_enumerator: asm_get_enum,
    register_session_notification: asm_notif_noop,
    unregister_session_notification: asm_notif_noop,
    register_duck_notification: asm_duck_reg,
    unregister_duck_notification: asm_notif_noop,
};

pub(super) fn create_audio_session_manager() -> *mut u8 {
    Box::into_raw(Box::new(AudioSessionManagerObj {
        vtbl: &AUDIO_SESSION_MANAGER_VTBL,
        refs: AtomicU32::new(1),
    }))
    .cast::<u8>()
}
