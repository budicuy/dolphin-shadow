// Copyright (c) budicuy by dolphin developer 2026
//! Siklus hidup stream `IAudioClient` dan `IAudioRenderClient` berbasis PipeWire.

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use linux_host::{
    close_win32_event_handle, dup_win32_event_handle, signal_win32_event,
};

fn is_mix_format_compatible(fmt: *const u8) -> bool {
    if fmt.is_null() {
        return true;
    }
    // SAFETY: `fmt` valid `WAVEFORMATEX` minimal 18 byte sesuai kontrak WASAPI.
    let (tag, ch, rate, align, bits, cb) = unsafe {
        (
            fmt.cast::<u16>().read_unaligned(),
            fmt.add(2).cast::<u16>().read_unaligned(),
            fmt.add(4).cast::<u32>().read_unaligned(),
            fmt.add(12).cast::<u16>().read_unaligned(),
            fmt.add(14).cast::<u16>().read_unaligned(),
            fmt.add(16).cast::<u16>().read_unaligned(),
        )
    };
    if u32::from(ch) != CHANNELS
        || rate != SAMPLE_RATE
        || bits != BITS_PER_SAMPLE
        || align != BLOCK_ALIGN
    {
        return false;
    }
    if tag == 0x0003 {
        return true;
    }
    if tag == 0xFFFE && cb >= 22 {
        // SAFETY: `cb >= 22` menjamin `WAVEFORMATEXTENSIBLE` 40 byte penuh (`SubFormat` @24).
        let sub = unsafe { fmt.add(24).cast::<GuidLayout>().read_unaligned() };
        return sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;
    }
    false
}

/// ac_initialize - Memvalidasi kecocokan format mix audio sebelum inisialisasi stream WASAPI.
pub(super) extern "win64" fn ac_initialize(
    _this: *mut AudioClientObj,
    _mode: u32,
    _flags: u32,
    _dur: i64,
    _period: i64,
    fmt: *const u8,
    _session: *const GuidLayout,
) -> u32 {
    if !fmt.is_null() && !is_mix_format_compatible(fmt) {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    }
    S_OK
}

/// ac_is_format_supported - Memeriksa dukungan format mix WASAPI dan mengisi `*closest` pada mode shared.
pub(super) extern "win64" fn ac_is_format_supported(
    this: *mut AudioClientObj,
    mode: u32,
    fmt: *const u8,
    closest: *mut *mut u8,
) -> u32 {
    if !closest.is_null() {
        // SAFETY: `closest` writable 8 byte.
        unsafe { closest.write(core::ptr::null_mut()) };
    }
    if fmt.is_null() || (mode == 0 && closest.is_null()) {
        return E_POINTER;
    }
    if is_mix_format_compatible(fmt) {
        return S_OK;
    }
    if mode == 0 {
        let hr = ac_get_mix_format(this, closest);
        if hr != S_OK {
            return hr;
        }
        return S_FALSE;
    }
    AUDCLNT_E_UNSUPPORTED_FORMAT
}

pub(super) extern "win64" fn ac_start(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    let obj = unsafe { &*this };
    obj.sink.start();
    obj.pacer_running.store(true, Ordering::Release);
    if obj.event_handle.load(Ordering::Acquire) != 0
        && let Ok(mut slot) = obj.pacer_thread.lock()
        && slot.is_none()
    {
        let ev = Arc::clone(&obj.event_handle);
        let running = Arc::clone(&obj.pacer_running);
        let stop = Arc::clone(&obj.pacer_stop);
        if let Ok(handle) = std::thread::Builder::new()
            .name("wasapi-pacer".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    if running.load(Ordering::Acquire) {
                        let h = ev.load(Ordering::Acquire);
                        if h != 0 {
                            let _ = signal_win32_event(h);
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            })
        {
            *slot = Some(handle);
        }
    }
    S_OK
}
pub(super) extern "win64" fn ac_stop(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    let obj = unsafe { &*this };
    obj.pacer_running.store(false, Ordering::Release);
    obj.sink.stop();
    S_OK
}
pub(super) extern "win64" fn ac_reset(_this: *mut AudioClientObj) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ac_set_event_handle(this: *mut AudioClientObj, event: u64) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // Duplikasi handle event Win32 menjadi handle independen agar penutupan handle sumber
    // oleh guest tidak menyebabkan sinyal keliru pada handle lain akibat reuse nomor handle.
    let owned_dup = if event != 0 {
        dup_win32_event_handle(event).unwrap_or(0)
    } else {
        0
    };
    // SAFETY: `this` valid non-null.
    let prev = unsafe { (*this).event_handle.swap(owned_dup, Ordering::AcqRel) };
    close_win32_event_handle(prev);
    S_OK
}
pub(super) extern "win64" fn ac_is_offload_capable(_this: *mut AudioClientObj, _category: u32, capable_out: *mut i32) -> u32 {
    if !capable_out.is_null() {
        // SAFETY: `capable_out` writable 4 byte.
        unsafe { capable_out.write(0) };
    }
    S_OK
}
pub(super) extern "win64" fn ac_set_client_properties(_this: *mut AudioClientObj, _props: *const u8) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ac_get_buffer_size_limits(
    _this: *mut AudioClientObj,
    _fmt: *const u8,
    _event_driven: i32,
    min_dur: *mut i64,
    max_dur: *mut i64,
) -> u32 {
    if !min_dur.is_null() {
        // SAFETY: `min_dur` writable 8 byte (10 ms).
        unsafe { min_dur.write(100_000) };
    }
    if !max_dur.is_null() {
        // SAFETY: `max_dur` writable 8 byte (100 ms).
        unsafe { max_dur.write(1_000_000) };
    }
    S_OK
}
pub(super) extern "win64" fn ac_get_shared_mode_engine_period(
    _this: *mut AudioClientObj,
    _fmt: *const u8,
    default_frames: *mut u32,
    fundamental_frames: *mut u32,
    min_frames: *mut u32,
    max_frames: *mut u32,
) -> u32 {
    let frames_10ms = SAMPLE_RATE / 100;
    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !default_frames.is_null() {
            default_frames.write(frames_10ms);
        }
        if !fundamental_frames.is_null() {
            fundamental_frames.write(frames_10ms);
        }
        if !min_frames.is_null() {
            min_frames.write(frames_10ms);
        }
        if !max_frames.is_null() {
            max_frames.write(frames_10ms.saturating_mul(4));
        }
    }
    S_OK
}
pub(super) extern "win64" fn ac_get_current_shared_mode_engine_period(
    this: *mut AudioClientObj,
    fmt_out: *mut *mut u8,
    period_frames_out: *mut u32,
) -> u32 {
    if !fmt_out.is_null() {
        let _ = ac_get_mix_format(this, fmt_out);
    }
    if !period_frames_out.is_null() {
        // SAFETY: `period_frames_out` writable 4 byte.
        unsafe { period_frames_out.write(SAMPLE_RATE / 100) };
    }
    S_OK
}
pub(super) extern "win64" fn ac_initialize_shared_audio_stream(
    _this: *mut AudioClientObj,
    _flags: u32,
    _period_frames: u32,
    fmt: *const u8,
    _session: *const GuidLayout,
) -> u32 {
    if !fmt.is_null() && !is_mix_format_compatible(fmt) {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    }
    S_OK
}
pub(super) extern "win64" fn ac_get_service(this: *mut AudioClientObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` non-null 16 byte.
    let req = unsafe { *iid };
    if req == IID_IAUDIO_RENDER_CLIENT {
        let _ = ac_add_ref(this);
        let rc = Box::into_raw(Box::new(AudioRenderClientObj {
            vtbl: &AUDIO_RENDER_CLIENT_VTBL,
            refs: AtomicU32::new(1),
            parent: this,
        }));
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(rc.cast::<u8>()) };
        return S_OK;
    }
    if req == IID_IAUDIO_CLOCK {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(create_audio_clock(this)) };
        return S_OK;
    }
    if req == IID_IAUDIO_SESSION_CONTROL || req == IID_IAUDIO_SESSION_CONTROL2 {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(create_audio_session_control()) };
        return S_OK;
    }
    if req == IID_ISIMPLE_AUDIO_VOLUME {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(create_simple_audio_volume()) };
        return S_OK;
    }
    if req == IID_IAUDIO_STREAM_VOLUME || req == IID_ICHANNEL_AUDIO_VOLUME {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(create_audio_stream_volume()) };
        return S_OK;
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(core::ptr::null_mut()) };
    E_NOINTERFACE
}

pub(super) static AUDIO_CLIENT_VTBL: AudioClientVtbl = AudioClientVtbl {
    query_interface: ac_qi,
    add_ref: ac_add_ref,
    release: ac_release,
    initialize: ac_initialize,
    get_buffer_size: ac_get_buffer_size,
    get_stream_latency: ac_get_latency,
    get_current_padding: ac_get_padding,
    is_format_supported: ac_is_format_supported,
    get_mix_format: ac_get_mix_format,
    get_device_period: ac_get_device_period,
    start: ac_start,
    stop: ac_stop,
    reset: ac_reset,
    set_event_handle: ac_set_event_handle,
    get_service: ac_get_service,
    is_offload_capable: ac_is_offload_capable,
    set_client_properties: ac_set_client_properties,
    get_buffer_size_limits: ac_get_buffer_size_limits,
    get_shared_mode_engine_period: ac_get_shared_mode_engine_period,
    get_current_shared_mode_engine_period: ac_get_current_shared_mode_engine_period,
    initialize_shared_audio_stream: ac_initialize_shared_audio_stream,
};

// AudioRenderClient impl
pub(super) extern "win64" fn arc_qi(this: *mut AudioRenderClientObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IAUDIO_RENDER_CLIENT {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = arc_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn arc_add_ref(this: *mut AudioRenderClientObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
pub(super) extern "win64" fn arc_release(this: *mut AudioRenderClientObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Refcount mencapai 0; lepaskan referensi induk `IAudioClient`.
        let parent = unsafe { (*this).parent };
        let _ = ac_release(parent);
        // SAFETY: `this` dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}
pub(super) extern "win64" fn arc_get_buffer(this: *mut AudioRenderClientObj, num_frames: u32, out: *mut *mut u8) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `parent` dijaga tetap hidup oleh refcount `AudioRenderClientObj`.
    let parent = unsafe { &*(*this).parent };
    if num_frames > parent.sink.buffer_capacity_frames() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return AUDCLNT_E_BUFFER_TOO_LARGE;
    }
    if parent
        .in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return AUDCLNT_E_OUTOFORDER;
    }
    let Ok(mut staging) = parent.staging.lock() else {
        parent.in_flight.store(false, Ordering::Release);
        return E_POINTER;
    };
    let need_samples = usize::try_from(num_frames)
        .unwrap_or(0)
        .saturating_mul(usize::try_from(CHANNELS).unwrap_or(2));
    if need_samples > staging.len() {
        parent.in_flight.store(false, Ordering::Release);
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return AUDCLNT_E_BUFFER_TOO_LARGE;
    }
    // Buffer tidak pernah di-resize setelah alokasi awal sehingga pointer stabil hingga `ReleaseBuffer`.
    let ptr = staging.as_mut_ptr().cast::<u8>();
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(ptr) };
    S_OK
}
pub(super) extern "win64" fn arc_release_buffer(this: *mut AudioRenderClientObj, num_frames: u32, flags: u32) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `parent` dijaga tetap hidup oleh refcount `AudioRenderClientObj`.
    let parent = unsafe { &*(*this).parent };
    if !parent.in_flight.swap(false, Ordering::AcqRel) {
        return AUDCLNT_E_OUTOFORDER;
    }
    let need_samples = usize::try_from(num_frames)
        .unwrap_or(0)
        .saturating_mul(usize::try_from(CHANNELS).unwrap_or(2));
    if let Ok(mut staging) = parent.staging.lock() {
        let len = need_samples.min(staging.len());
        if (flags & 0x2) != 0 {
            staging[..len].fill(0.0);
        }
        let _ = parent.sink.write_frames(&staging[..len]);
    }
    parent.frames_written.fetch_add(u64::from(num_frames), Ordering::Release);
    S_OK
}

pub(super) static AUDIO_RENDER_CLIENT_VTBL: AudioRenderClientVtbl = AudioRenderClientVtbl {
    query_interface: arc_qi,
    add_ref: arc_add_ref,
    release: arc_release,
    get_buffer: arc_get_buffer,
    release_buffer: arc_release_buffer,
};

