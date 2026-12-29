// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `ole32.dll` (14 simbol) dan `oleaut32.dll` (9 ordinal) dengan COM WASAPI vtable.

use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::sync::Mutex;

use linux_host::{win64_heap_alloc, win64_heap_free};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::nt_types::{Handle, ModuleHandle};

use crate::pipewire_audio::PipeWireSink;

/// Handle sintetis modul builtin `ole32.dll`.
pub const BUILTIN_OLE32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001A);
/// Handle sintetis modul builtin `oleaut32.dll`.
pub const BUILTIN_OLEAUT32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001B);

const S_OK: u32 = 0;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_INVALIDARG: u32 = 0x8007_0057;
const CLASS_E_CLASSNOTAVAILABLE: u32 = 0x8004_0111;
const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;
const AUDCLNT_E_BUFFER_TOO_LARGE: u32 = 0x8889_0006;
const AUDCLNT_E_OUTOFORDER: u32 = 0x8889_0008;

const IID_IUNKNOWN: GuidLayout = GuidLayout {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IMMDEVICE_ENUMERATOR: GuidLayout = GuidLayout {
    data1: 0xA956_64D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};
const IID_IMMDEVICE: GuidLayout = GuidLayout {
    data1: 0xD666_063F,
    data2: 0x1587,
    data3: 0x4E43,
    data4: [0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F],
};

const SAMPLE_RATE: u32 = 48_000;
const CHANNELS: u32 = 2;
const BITS_PER_SAMPLE: u16 = 32;
const BLOCK_ALIGN: u16 = (CHANNELS as u16) * (BITS_PER_SAMPLE / 8);

/// GuidLayout - Layout ABI `GUID` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuidLayout {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<GuidLayout>() == 16);

const CLSID_MMDEVICE_ENUMERATOR: GuidLayout = GuidLayout {
    data1: 0xBCDE_0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};
const IID_IAUDIO_CLIENT: GuidLayout = GuidLayout {
    data1: 0x1CB9_AD4C,
    data2: 0xDBFA,
    data3: 0x4C32,
    data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
};
const IID_IAUDIO_RENDER_CLIENT: GuidLayout = GuidLayout {
    data1: 0xF294_ACFC,
    data2: 0x3146,
    data3: 0x4483,
    data4: [0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2],
};

/// WaveFormatExtensibleLayout - Layout ABI `WAVEFORMATEX` + ekstensi IEEE Float (40 byte).
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatExtensibleLayout {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
    w_valid_bits_per_sample: u16,
    dw_channel_mask: u32,
    sub_format: GuidLayout,
}

const _: () = assert!(core::mem::size_of::<WaveFormatExtensibleLayout>() == 40);

const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: GuidLayout = GuidLayout {
    data1: 0x0000_0003,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

static FALLBACK_ALLOCS: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
static GUID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn co_alloc(size: usize) -> *mut u8 {
    let alloc_sz = size.max(1);
    let ptr = win64_heap_alloc(
        Handle::PROCESS_HEAP_HANDLE.0,
        0,
        u64::try_from(alloc_sz).unwrap_or(1),
    );
    if !ptr.is_null() {
        return ptr;
    }
    let Ok(layout) = Layout::from_size_align(alloc_sz, 16) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `layout` valid dan non-nol.
    let raw = unsafe { std::alloc::alloc_zeroed(layout) };
    if !raw.is_null()
        && let Ok(mut map) = FALLBACK_ALLOCS.lock()
    {
        map.insert(raw.addr(), alloc_sz);
    }
    raw
}

fn co_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    if let Ok(mut map) = FALLBACK_ALLOCS.lock()
        && let Some(sz) = map.remove(&ptr.addr())
    {
        if let Ok(layout) = Layout::from_size_align(sz, 16) {
            // SAFETY: `ptr` dialokasikan oleh `std::alloc::alloc_zeroed(layout)` pada `co_alloc`.
            unsafe { std::alloc::dealloc(ptr, layout) };
        }
        return;
    }
    // SAFETY: `ptr` berasal dari `CoTaskMemAlloc` (`win64_heap_alloc`).
    let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr) };
}

// --- Vtable COM WASAPI ---

#[repr(C)]
struct MmDeviceEnumeratorVtbl {
    query_interface: extern "win64" fn(*mut MmDeviceEnumeratorObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut MmDeviceEnumeratorObj) -> u32,
    release: extern "win64" fn(*mut MmDeviceEnumeratorObj) -> u32,
    enum_audio_endpoints: extern "win64" fn(*mut MmDeviceEnumeratorObj, u32, u32, *mut *mut u8) -> u32,
    get_default_audio_endpoint: extern "win64" fn(*mut MmDeviceEnumeratorObj, u32, u32, *mut *mut MmDeviceObj) -> u32,
    get_device: extern "win64" fn(*mut MmDeviceEnumeratorObj, *const u16, *mut *mut MmDeviceObj) -> u32,
    register_cb: extern "win64" fn(*mut MmDeviceEnumeratorObj, *mut u8) -> u32,
    unregister_cb: extern "win64" fn(*mut MmDeviceEnumeratorObj, *mut u8) -> u32,
}

#[repr(C)]
struct MmDeviceEnumeratorObj {
    vtbl: *const MmDeviceEnumeratorVtbl,
    refs: AtomicU32,
}

#[repr(C)]
struct MmDeviceVtbl {
    query_interface: extern "win64" fn(*mut MmDeviceObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut MmDeviceObj) -> u32,
    release: extern "win64" fn(*mut MmDeviceObj) -> u32,
    activate: extern "win64" fn(*mut MmDeviceObj, *const GuidLayout, u32, *const u8, *mut *mut u8) -> u32,
    open_property_store: extern "win64" fn(*mut MmDeviceObj, u32, *mut *mut u8) -> u32,
    get_id: extern "win64" fn(*mut MmDeviceObj, *mut *mut u16) -> u32,
    get_state: extern "win64" fn(*mut MmDeviceObj, *mut u32) -> u32,
}

#[repr(C)]
struct MmDeviceObj {
    vtbl: *const MmDeviceVtbl,
    refs: AtomicU32,
}

#[repr(C)]
struct AudioClientVtbl {
    query_interface: extern "win64" fn(*mut AudioClientObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioClientObj) -> u32,
    release: extern "win64" fn(*mut AudioClientObj) -> u32,
    initialize: extern "win64" fn(*mut AudioClientObj, u32, u32, i64, i64, *const u8, *const GuidLayout) -> u32,
    get_buffer_size: extern "win64" fn(*mut AudioClientObj, *mut u32) -> u32,
    get_stream_latency: extern "win64" fn(*mut AudioClientObj, *mut i64) -> u32,
    get_current_padding: extern "win64" fn(*mut AudioClientObj, *mut u32) -> u32,
    is_format_supported: extern "win64" fn(*mut AudioClientObj, u32, *const u8, *mut *mut u8) -> u32,
    get_mix_format: extern "win64" fn(*mut AudioClientObj, *mut *mut u8) -> u32,
    get_device_period: extern "win64" fn(*mut AudioClientObj, *mut i64, *mut i64) -> u32,
    start: extern "win64" fn(*mut AudioClientObj) -> u32,
    stop: extern "win64" fn(*mut AudioClientObj) -> u32,
    reset: extern "win64" fn(*mut AudioClientObj) -> u32,
    set_event_handle: extern "win64" fn(*mut AudioClientObj, u64) -> u32,
    get_service: extern "win64" fn(*mut AudioClientObj, *const GuidLayout, *mut *mut u8) -> u32,
}

#[repr(C)]
struct AudioClientObj {
    vtbl: *const AudioClientVtbl,
    refs: AtomicU32,
    sink: PipeWireSink,
    staging: Mutex<Vec<f32>>,
    in_flight: AtomicBool,
}

#[repr(C)]
struct AudioRenderClientVtbl {
    query_interface: extern "win64" fn(*mut AudioRenderClientObj, *const GuidLayout, *mut *mut u8) -> u32,
    add_ref: extern "win64" fn(*mut AudioRenderClientObj) -> u32,
    release: extern "win64" fn(*mut AudioRenderClientObj) -> u32,
    get_buffer: extern "win64" fn(*mut AudioRenderClientObj, u32, *mut *mut u8) -> u32,
    release_buffer: extern "win64" fn(*mut AudioRenderClientObj, u32, u32) -> u32,
}

#[repr(C)]
struct AudioRenderClientObj {
    vtbl: *const AudioRenderClientVtbl,
    refs: AtomicU32,
    parent: *mut AudioClientObj,
}

// Enumerator impl
extern "win64" fn enum_qi(this: *mut MmDeviceEnumeratorObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IMMDEVICE_ENUMERATOR {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = enum_add_ref(this);
    // SAFETY: `out` valid writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
extern "win64" fn enum_add_ref(this: *mut MmDeviceEnumeratorObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
extern "win64" fn enum_release(this: *mut MmDeviceEnumeratorObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Refcount mencapai 0 sehingga objek dimiliki eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}
extern "win64" fn enum_endpoints(_this: *mut MmDeviceEnumeratorObj, _flow: u32, _mask: u32, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    E_NOINTERFACE
}
extern "win64" fn enum_default_endpoint(_this: *mut MmDeviceEnumeratorObj, _flow: u32, _role: u32, out: *mut *mut MmDeviceObj) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let dev = Box::into_raw(Box::new(MmDeviceObj {
        vtbl: &MM_DEVICE_VTBL,
        refs: AtomicU32::new(1),
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(dev) };
    S_OK
}
extern "win64" fn enum_get_device(this: *mut MmDeviceEnumeratorObj, _id: *const u16, out: *mut *mut MmDeviceObj) -> u32 {
    enum_default_endpoint(this, 0, 0, out)
}
extern "win64" fn enum_reg_cb(_this: *mut MmDeviceEnumeratorObj, _cb: *mut u8) -> u32 {
    S_OK
}
extern "win64" fn enum_unreg_cb(_this: *mut MmDeviceEnumeratorObj, _cb: *mut u8) -> u32 {
    S_OK
}

static MM_DEVICE_ENUM_VTBL: MmDeviceEnumeratorVtbl = MmDeviceEnumeratorVtbl {
    query_interface: enum_qi,
    add_ref: enum_add_ref,
    release: enum_release,
    enum_audio_endpoints: enum_endpoints,
    get_default_audio_endpoint: enum_default_endpoint,
    get_device: enum_get_device,
    register_cb: enum_reg_cb,
    unregister_cb: enum_unreg_cb,
};

// Device impl
extern "win64" fn dev_qi(this: *mut MmDeviceObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IMMDEVICE {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = dev_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
extern "win64" fn dev_add_ref(this: *mut MmDeviceObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
extern "win64" fn dev_release(this: *mut MmDeviceObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Refcount mencapai 0.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}
extern "win64" fn dev_activate(_this: *mut MmDeviceObj, iid: *const GuidLayout, _clsctx: u32, _params: *const u8, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` non-null 16 byte.
    if unsafe { *iid } != IID_IAUDIO_CLIENT {
        return E_NOINTERFACE;
    }
    let sink = PipeWireSink::open(SAMPLE_RATE, CHANNELS);
    let cap_samples = usize::try_from(sink.buffer_capacity_frames())
        .unwrap_or(4096)
        .saturating_mul(usize::try_from(CHANNELS).unwrap_or(2));
    eprintln!("[AUDIO] WASAPI backend={:?}", sink.mode());
    let client = Box::into_raw(Box::new(AudioClientObj {
        vtbl: &AUDIO_CLIENT_VTBL,
        refs: AtomicU32::new(1),
        sink,
        staging: Mutex::new(vec![0.0; cap_samples]),
        in_flight: AtomicBool::new(false),
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(client.cast::<u8>()) };
    S_OK
}
extern "win64" fn dev_open_props(_this: *mut MmDeviceObj, _access: u32, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    E_NOINTERFACE
}
extern "win64" fn dev_get_id(_this: *mut MmDeviceObj, out: *mut *mut u16) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let wide: Vec<u16> = "{0.0.0.00000000}.{win64-pipewire}".encode_utf16().chain(core::iter::once(0)).collect();
    let ptr = co_alloc(wide.len().saturating_mul(2)).cast::<u16>();
    if !ptr.is_null() {
        // SAFETY: `ptr` baru dialokasikan sepanjang `wide.len()` unit `u16`.
        unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len()) };
    }
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(ptr) };
    S_OK
}
extern "win64" fn dev_get_state(_this: *mut MmDeviceObj, state_out: *mut u32) -> u32 {
    if state_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `state_out` writable 4 byte (`DEVICE_STATE_ACTIVE = 1`).
    unsafe { state_out.write(1) };
    S_OK
}

static MM_DEVICE_VTBL: MmDeviceVtbl = MmDeviceVtbl {
    query_interface: dev_qi,
    add_ref: dev_add_ref,
    release: dev_release,
    activate: dev_activate,
    open_property_store: dev_open_props,
    get_id: dev_get_id,
    get_state: dev_get_state,
};

// AudioClient impl
extern "win64" fn ac_qi(this: *mut AudioClientObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IAUDIO_CLIENT {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = ac_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
extern "win64" fn ac_add_ref(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
extern "win64" fn ac_release(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Refcount mencapai 0.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}
extern "win64" fn ac_initialize(_this: *mut AudioClientObj, _mode: u32, _flags: u32, _dur: i64, _period: i64, _fmt: *const u8, _session: *const GuidLayout) -> u32 {
    S_OK
}
extern "win64" fn ac_get_buffer_size(this: *mut AudioClientObj, out: *mut u32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` dan `out` valid non-null.
    let frames = unsafe { (*this).sink.buffer_capacity_frames() };
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write(frames) };
    S_OK
}
extern "win64" fn ac_get_latency(_this: *mut AudioClientObj, out: *mut i64) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte (10 ms dalam unit 100ns).
        unsafe { out.write(100_000) };
    }
    S_OK
}
extern "win64" fn ac_get_padding(this: *mut AudioClientObj, out: *mut u32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` dan `out` valid.
    let pad = unsafe { (*this).sink.padding_frames() };
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write(pad) };
    S_OK
}
extern "win64" fn ac_is_format_supported(_this: *mut AudioClientObj, _mode: u32, _fmt: *const u8, closest: *mut *mut u8) -> u32 {
    if !closest.is_null() {
        // SAFETY: `closest` writable 8 byte.
        unsafe { closest.write(core::ptr::null_mut()) };
    }
    S_OK
}
extern "win64" fn ac_get_mix_format(_this: *mut AudioClientObj, out: *mut *mut u8) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let ptr = co_alloc(core::mem::size_of::<WaveFormatExtensibleLayout>());
    if ptr.is_null() {
        return E_POINTER;
    }
    let fmt = WaveFormatExtensibleLayout {
        w_format_tag: 0xFFFE, // WAVE_FORMAT_EXTENSIBLE
        n_channels: CHANNELS as u16,
        n_samples_per_sec: SAMPLE_RATE,
        n_avg_bytes_per_sec: SAMPLE_RATE.saturating_mul(u32::from(BLOCK_ALIGN)),
        n_block_align: BLOCK_ALIGN,
        w_bits_per_sample: BITS_PER_SAMPLE,
        cb_size: 22,
        w_valid_bits_per_sample: BITS_PER_SAMPLE,
        dw_channel_mask: 0x3,
        sub_format: KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    };
    // SAFETY: `ptr` dialokasikan sepanjang 40 byte dan `out` writable 8 byte.
    unsafe {
        ptr.cast::<WaveFormatExtensibleLayout>().write_unaligned(fmt);
        out.write(ptr);
    }
    S_OK
}
extern "win64" fn ac_get_device_period(_this: *mut AudioClientObj, default_p: *mut i64, min_p: *mut i64) -> u32 {
    if !default_p.is_null() {
        // SAFETY: `default_p` writable 8 byte (10 ms).
        unsafe { default_p.write(100_000) };
    }
    if !min_p.is_null() {
        // SAFETY: `min_p` writable 8 byte (3 ms).
        unsafe { min_p.write(30_000) };
    }
    S_OK
}
extern "win64" fn ac_start(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    unsafe { (*this).sink.start() };
    S_OK
}
extern "win64" fn ac_stop(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    unsafe { (*this).sink.stop() };
    S_OK
}
extern "win64" fn ac_reset(_this: *mut AudioClientObj) -> u32 {
    S_OK
}
extern "win64" fn ac_set_event_handle(_this: *mut AudioClientObj, _event: u64) -> u32 {
    S_OK
}
extern "win64" fn ac_get_service(this: *mut AudioClientObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` non-null 16 byte.
    if unsafe { *iid } != IID_IAUDIO_RENDER_CLIENT {
        return E_NOINTERFACE;
    }
    let _ = ac_add_ref(this);
    let rc = Box::into_raw(Box::new(AudioRenderClientObj {
        vtbl: &AUDIO_RENDER_CLIENT_VTBL,
        refs: AtomicU32::new(1),
        parent: this,
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(rc.cast::<u8>()) };
    S_OK
}

static AUDIO_CLIENT_VTBL: AudioClientVtbl = AudioClientVtbl {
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
};

// AudioRenderClient impl
extern "win64" fn arc_qi(this: *mut AudioRenderClientObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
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
extern "win64" fn arc_add_ref(this: *mut AudioRenderClientObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
extern "win64" fn arc_release(this: *mut AudioRenderClientObj) -> u32 {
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
extern "win64" fn arc_get_buffer(this: *mut AudioRenderClientObj, num_frames: u32, out: *mut *mut u8) -> u32 {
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
extern "win64" fn arc_release_buffer(this: *mut AudioRenderClientObj, num_frames: u32, flags: u32) -> u32 {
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
    S_OK
}

static AUDIO_RENDER_CLIENT_VTBL: AudioRenderClientVtbl = AudioRenderClientVtbl {
    query_interface: arc_qi,
    add_ref: arc_add_ref,
    release: arc_release,
    get_buffer: arc_get_buffer,
    release_buffer: arc_release_buffer,
};

// --- `ole32.dll` (14 simbol) ---

extern "win64" fn ole_co_init(_reserved: u64) -> u32 {
    S_OK
}
extern "win64" fn ole_co_init_ex(_reserved: u64, _coinit: u32) -> u32 {
    S_OK
}
extern "win64" fn ole_co_uninit() {}
extern "win64" fn ole_co_init_security(_a: u64, _b: i32, _c: u64, _d: u64, _e: u32, _f: u32, _g: u64, _h: u32, _i: u64) -> u32 {
    S_OK
}
extern "win64" fn ole_co_set_proxy_blanket(_a: u64, _b: u32, _c: u32, _d: u64, _e: u32, _f: u32, _g: u64, _h: u32) -> u32 {
    S_OK
}
extern "win64" fn ole_co_get_context_token(token_out: *mut u64) -> u32 {
    if !token_out.is_null() {
        // SAFETY: `token_out` writable 8 byte.
        unsafe { token_out.write(0) };
    }
    CO_E_NOTINITIALIZED
}
extern "win64" fn ole_co_create_guid(guid_out: *mut GuidLayout) -> u32 {
    if guid_out.is_null() {
        return E_POINTER;
    }
    let n = GUID_COUNTER.fetch_add(1, Ordering::AcqRel);
    let bytes = n.to_le_bytes();
    // SAFETY: `guid_out` writable 16 byte.
    unsafe {
        guid_out.write(GuidLayout {
            data1: u32::try_from(n & 0xFFFF_FFFF).unwrap_or(1),
            data2: 0x4000,
            data3: 0x8000,
            data4: bytes,
        });
    }
    S_OK
}
extern "win64" fn ole_string_from_guid2(guid: *const GuidLayout, buf: *mut u16, cch_max: i32) -> i32 {
    if guid.is_null() || buf.is_null() || cch_max < 39 {
        return 0;
    }
    // SAFETY: `guid` non-null 16 byte.
    let g = unsafe { *guid };
    let text = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3],
        g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    );
    let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let max_u = usize::try_from(cch_max).unwrap_or(0);
    if wide.len() > max_u {
        return 0;
    }
    // SAFETY: `buf` writable minimal `wide.len()` unit `u16`.
    unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), buf, wide.len()) };
    i32::try_from(wide.len()).unwrap_or(0)
}
extern "win64" fn ole_co_task_mem_alloc(bytes: u64) -> *mut u8 {
    co_alloc(usize::try_from(bytes).unwrap_or(0))
}
extern "win64" fn ole_co_task_mem_free(ptr: *mut u8) {
    co_free(ptr);
}
extern "win64" fn ole_co_create_instance(
    clsid: *const GuidLayout,
    _outer: *mut u8,
    _clsctx: u32,
    iid: *const GuidLayout,
    out: *mut *mut u8,
) -> u32 {
    if clsid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `clsid` non-null 16 byte.
    if unsafe { *clsid } == CLSID_MMDEVICE_ENUMERATOR {
        if !iid.is_null() {
            // SAFETY: `iid` valid 16 byte.
            let req = unsafe { *iid };
            if req != IID_IUNKNOWN && req != IID_IMMDEVICE_ENUMERATOR && req != CLSID_MMDEVICE_ENUMERATOR {
                // SAFETY: `out` writable 8 byte.
                unsafe { out.write(core::ptr::null_mut()) };
                return E_NOINTERFACE;
            }
        }
        let obj = Box::into_raw(Box::new(MmDeviceEnumeratorObj {
            vtbl: &MM_DEVICE_ENUM_VTBL,
            refs: AtomicU32::new(1),
        }));
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(obj.cast::<u8>()) };
        S_OK
    } else {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        CLASS_E_CLASSNOTAVAILABLE
    }
}
extern "win64" fn ole_co_create_ftm(_outer: *mut u8, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    E_NOINTERFACE
}
extern "win64" fn ole_prop_variant_clear(pv: *mut u8) -> u32 {
    if pv.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `PROPVARIANT` Win64 berukuran 24 byte.
    unsafe { core::ptr::write_bytes(pv, 0, 24) };
    S_OK
}
extern "win64" fn ole_prop_variant_copy(dst: *mut u8, src: *const u8) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    if dst.cast_const() != src {
        // SAFETY: `PROPVARIANT` Win64 berukuran 24 byte; gunakan `copy` untuk keamanan overlap.
        unsafe { core::ptr::copy(src, dst, 24) };
    }
    S_OK
}

// --- `oleaut32.dll` (9 ordinal Win64 standar) ---

extern "win64" fn oa_sys_alloc_string(s: *const u16) -> *mut u16 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    while len < 65_536 {
        // SAFETY: `s` null-terminated UTF-16LE.
        if unsafe { s.add(len).read() } == 0 {
            break;
        }
        len += 1;
    }
    oa_sys_alloc_string_len(s, u32::try_from(len).unwrap_or(0))
}
extern "win64" fn oa_sys_alloc_string_len(s: *const u16, len: u32) -> *mut u16 {
    let count = usize::try_from(len).unwrap_or(0);
    let byte_len = count.saturating_mul(2);
    let total = 4usize.saturating_add(byte_len).saturating_add(2);
    let base = co_alloc(total);
    if base.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `base` writable sepanjang `total` byte (`4` header panjang + `byte_len` + `2` null).
    unsafe {
        base.cast::<u32>().write_unaligned(u32::try_from(byte_len).unwrap_or(0));
        let data_ptr = base.add(4).cast::<u16>();
        if !s.is_null() && count > 0 {
            core::ptr::copy_nonoverlapping(s, data_ptr, count);
        }
        data_ptr.add(count).write(0);
        data_ptr
    }
}
extern "win64" fn oa_sys_free_string(bstr: *mut u16) {
    if bstr.is_null() {
        return;
    }
    // SAFETY: BSTR dialokasikan 4 byte setelah pointer dasar oleh `oa_sys_alloc_string_len`.
    let base = unsafe { bstr.cast::<u8>().sub(4) };
    co_free(base);
}
extern "win64" fn oa_sys_string_len(bstr: *const u16) -> u32 {
    if bstr.is_null() {
        return 0;
    }
    // SAFETY: Panjang byte BSTR disimpan di `bstr - 4`.
    let byte_len = unsafe { bstr.cast::<u8>().sub(4).cast::<u32>().read_unaligned() };
    byte_len / 2
}
extern "win64" fn oa_variant_init(var: *mut u8) {
    if !var.is_null() {
        // SAFETY: `VARIANT` Win64 berukuran 24 byte.
        unsafe { core::ptr::write_bytes(var, 0, 24) };
    }
}
extern "win64" fn oa_variant_clear(var: *mut u8) -> u32 {
    ole_prop_variant_clear(var)
}
/// oa_variant_change_type - Handler ordinal `#12` (`VariantChangeType`).
extern "win64" fn oa_variant_change_type(
    dst: *mut u8,
    src: *const u8,
    _flags: u16,
    vt: u16,
) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `vt` disimpan di offset 0 pada `VARIANT` Win64 (24 byte).
    let src_vt = unsafe { src.cast::<u16>().read_unaligned() };
    if src_vt == vt {
        return ole_prop_variant_copy(dst, src);
    }
    E_NOTIMPL
}
extern "win64" fn oa_safearray_access_data(_psa: *mut u8, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    E_INVALIDARG
}
extern "win64" fn oa_safearray_unaccess_data(_psa: *mut u8) -> u32 {
    S_OK
}

extern "win64" fn ole_co_register_init_spy(_spy: *const u8, cookie: *mut u64) -> u32 {
    if !cookie.is_null() {
        // SAFETY: `cookie` non-null dan writable 8 byte.
        unsafe { cookie.write(1) };
    }
    S_OK
}

extern "win64" fn ole_co_revoke_init_spy(_cookie: u64) -> u32 {
    S_OK
}

/// resolve_ole32_symbol - Resolver builtin `ole32.dll` (16 simbol).
pub fn resolve_ole32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CoCreateFreeThreadedMarshaler" => (ole_co_create_ftm as *const ()).addr(),
        "CoCreateGuid" => (ole_co_create_guid as *const ()).addr(),
        "CoCreateInstance" => (ole_co_create_instance as *const ()).addr(),
        "CoGetContextToken" => (ole_co_get_context_token as *const ()).addr(),
        "CoInitialize" => (ole_co_init as *const ()).addr(),
        "CoInitializeEx" => (ole_co_init_ex as *const ()).addr(),
        "CoInitializeSecurity" => (ole_co_init_security as *const ()).addr(),
        "CoRegisterInitializeSpy" => (ole_co_register_init_spy as *const ()).addr(),
        "CoRevokeInitializeSpy" => (ole_co_revoke_init_spy as *const ()).addr(),
        "CoSetProxyBlanket" => (ole_co_set_proxy_blanket as *const ()).addr(),
        "CoTaskMemAlloc" => (ole_co_task_mem_alloc as *const ()).addr(),
        "CoTaskMemFree" => (ole_co_task_mem_free as *const ()).addr(),
        "CoUninitialize" => (ole_co_uninit as *const ()).addr(),
        "PropVariantClear" => (ole_prop_variant_clear as *const ()).addr(),
        "PropVariantCopy" => (ole_prop_variant_copy as *const ()).addr(),
        "StringFromGUID2" => (ole_string_from_guid2 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

linux_host::define_traced_stub!(oa_stub_10, "oleaut32.dll", "#10", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_16, "oleaut32.dll", "#16", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_17, "oleaut32.dll", "#17", linux_host::traced_stub::StubReturnKind::Zero);
linux_host::define_traced_stub!(oa_stub_19, "oleaut32.dll", "#19", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_20, "oleaut32.dll", "#20", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_26, "oleaut32.dll", "#26", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_77, "oleaut32.dll", "#77", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_161, "oleaut32.dll", "#161", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_162, "oleaut32.dll", "#162", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_185, "oleaut32.dll", "#185", linux_host::traced_stub::StubReturnKind::Zero);
linux_host::define_traced_stub!(oa_stub_277, "oleaut32.dll", "#277", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_314, "oleaut32.dll", "#314", linux_host::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_411, "oleaut32.dll", "#411", linux_host::traced_stub::StubReturnKind::Zero);

/// resolve_oleaut32_symbol - Resolver builtin `oleaut32.dll` (22 ordinal standar Win64).
pub fn resolve_oleaut32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Ordinal(ord) = lookup else {
        return None;
    };
    let addr = match ord {
        2 => (oa_sys_alloc_string as *const ()).addr(),
        4 => (oa_sys_alloc_string_len as *const ()).addr(),
        6 => (oa_sys_free_string as *const ()).addr(),
        7 => (oa_sys_string_len as *const ()).addr(),
        8 => (oa_variant_init as *const ()).addr(),
        9 => (oa_variant_clear as *const ()).addr(),
        10 => (oa_stub_10 as *const ()).addr(),
        12 => (oa_variant_change_type as *const ()).addr(),
        16 => (oa_stub_16 as *const ()).addr(),
        17 => (oa_stub_17 as *const ()).addr(),
        19 => (oa_stub_19 as *const ()).addr(),
        20 => (oa_stub_20 as *const ()).addr(),
        23 => (oa_safearray_access_data as *const ()).addr(),
        24 => (oa_safearray_unaccess_data as *const ()).addr(),
        26 => (oa_stub_26 as *const ()).addr(),
        77 => (oa_stub_77 as *const ()).addr(),
        161 => (oa_stub_161 as *const ()).addr(),
        162 => (oa_stub_162 as *const ()).addr(),
        185 => (oa_stub_185 as *const ()).addr(),
        277 => (oa_stub_277 as *const ()).addr(),
        314 => (oa_stub_314 as *const ()).addr(),
        411 => (oa_stub_411 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLE32_NAMES: &[&str] = &[
        "CoCreateFreeThreadedMarshaler",
        "CoCreateGuid",
        "CoCreateInstance",
        "CoGetContextToken",
        "CoInitialize",
        "CoInitializeEx",
        "CoInitializeSecurity",
        "CoSetProxyBlanket",
        "CoTaskMemAlloc",
        "CoTaskMemFree",
        "CoUninitialize",
        "PropVariantClear",
        "PropVariantCopy",
        "StringFromGUID2",
    ];
    const OLEAUT32_ORDINALS: &[u16] = &[2, 4, 6, 7, 8, 9, 12, 23, 24];

    #[test]
    fn ole_com_resolves_all_symbols_ordinals_and_wasapi_vtable_lifecycle() {
        for name in OLE32_NAMES {
            assert!(
                resolve_ole32_symbol(SymbolLookup::Name(name)).is_some(),
                "missing ole32 symbol {name}"
            );
        }
        for ord in OLEAUT32_ORDINALS {
            assert!(
                resolve_oleaut32_symbol(SymbolLookup::Ordinal(*ord)).is_some(),
                "missing oleaut32 ordinal #{ord}"
            );
        }

        // BSTR round-trip
        let src: Vec<u16> = "HSR".encode_utf16().chain(core::iter::once(0)).collect();
        let bstr = oa_sys_alloc_string(src.as_ptr());
        assert!(!bstr.is_null());
        assert_eq!(oa_sys_string_len(bstr), 3);
        oa_sys_free_string(bstr);

        // CoTaskMem round-trip
        let mem = ole_co_task_mem_alloc(64);
        assert!(!mem.is_null());
        ole_co_task_mem_free(mem);

        // WASAPI full COM vtable lifecycle
        assert_eq!(ole_co_init_ex(0, 0), S_OK);
        let mut enum_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &CLSID_MMDEVICE_ENUMERATOR,
                &mut enum_raw
            ),
            S_OK
        );
        let enumerator = enum_raw.cast::<MmDeviceEnumeratorObj>();
        assert!(!enumerator.is_null());
        let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
        // SAFETY: `enumerator` berasal dari `CoCreateInstance` dan `vtbl` statis valid.
        unsafe {
            assert_eq!(((*(*enumerator).vtbl).get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
            let client = client_raw.cast::<AudioClientObj>();
            let mut fmt_ptr: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*client).vtbl).get_mix_format)(client, &mut fmt_ptr), S_OK);
            assert!(!fmt_ptr.is_null());
            ole_co_task_mem_free(fmt_ptr);
            assert_eq!(((*(*client).vtbl).initialize)(client, 0, 0, 100_000, 0, core::ptr::null(), core::ptr::null()), S_OK);
            let mut buf_frames = 0u32;
            assert_eq!(((*(*client).vtbl).get_buffer_size)(client, &mut buf_frames), S_OK);
            assert!(buf_frames >= 2048);
            let mut rc_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*client).vtbl).get_service)(client, &IID_IAUDIO_RENDER_CLIENT, &mut rc_raw), S_OK);
            let rc = rc_raw.cast::<AudioRenderClientObj>();
            let mut pcm_ptr: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, 256, &mut pcm_ptr), S_OK);
            assert!(!pcm_ptr.is_null());
            assert_eq!(((*(*rc).vtbl).release_buffer)(rc, 256, 0), S_OK);
            assert_eq!(((*(*client).vtbl).start)(client), S_OK);
            assert_eq!(((*(*client).vtbl).stop)(client), S_OK);
            assert_eq!(((*(*rc).vtbl).release)(rc), 0);
            assert_eq!(((*(*client).vtbl).release)(client), 0);
            assert_eq!(((*(*dev).vtbl).release)(dev), 0);
            assert_eq!(((*(*enumerator).vtbl).release)(enumerator), 0);
        }
        ole_co_uninit();
    }

    #[test]
    fn ole_com_rejects_oversized_or_overlapping_get_buffer_wrong_iid_and_variant_change_type() {
        let mut enum_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &IID_IAUDIO_RENDER_CLIENT,
                &mut enum_raw,
            ),
            E_NOINTERFACE
        );
        assert!(enum_raw.is_null());

        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &IID_IMMDEVICE_ENUMERATOR,
                &mut enum_raw,
            ),
            S_OK
        );
        let enumerator = enum_raw.cast::<MmDeviceEnumeratorObj>();
        let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
        // SAFETY: Vtable COM valid.
        unsafe {
            assert_eq!(((*(*enumerator).vtbl).get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
            let mut bogus: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).query_interface)(dev, &IID_IAUDIO_RENDER_CLIENT, &mut bogus), E_NOINTERFACE);
            assert!(bogus.is_null());
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
            let client = client_raw.cast::<AudioClientObj>();
            let mut rc_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*client).vtbl).get_service)(client, &IID_IAUDIO_RENDER_CLIENT, &mut rc_raw), S_OK);
            let rc = rc_raw.cast::<AudioRenderClientObj>();
            let mut p1: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, u32::MAX, &mut p1), AUDCLNT_E_BUFFER_TOO_LARGE);
            assert!(p1.is_null());
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, 64, &mut p1), S_OK);
            let mut p2: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, 64, &mut p2), AUDCLNT_E_OUTOFORDER);
            assert_eq!(((*(*rc).vtbl).release_buffer)(rc, 64, 0), S_OK);
            assert_eq!(((*(*rc).vtbl).release)(rc), 0);
            assert_eq!(((*(*client).vtbl).release)(client), 0);
            assert_eq!(((*(*dev).vtbl).release)(dev), 0);
            assert_eq!(((*(*enumerator).vtbl).release)(enumerator), 0);
        }

        // Ordinal #12 adalah VariantChangeType: konversi vt berbeda mengembalikan E_NOTIMPL.
        let mut src = [0u8; 24];
        src[0..2].copy_from_slice(&3u16.to_le_bytes()); // VT_I4
        let mut dst = [0u8; 24];
        assert_eq!(oa_variant_change_type(dst.as_mut_ptr(), src.as_ptr(), 0, 8), E_NOTIMPL);
        assert_eq!(oa_variant_change_type(src.as_mut_ptr(), src.as_ptr(), 0, 3), S_OK);
    }

    #[test]
    fn ole_co_get_context_token_returns_error_instead_of_fake_pointer() {
        let mut token = 0xDEAD_BEEFu64;
        let hr = ole_co_get_context_token(&mut token);
        assert_eq!(hr, 0x8004_01F0, "CoGetContextToken must not fabricate S_OK with fake pointer");
        assert_eq!(token, 0);
    }

    #[test]
    fn ole32_wave5a_initialize_spy_symbols_resolve() {
        for sym in ["CoRegisterInitializeSpy", "CoRevokeInitializeSpy"] {
            assert!(
                resolve_ole32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing ole32 wave5a symbol: {sym}"
            );
        }
        let mut cookie = 0u64;
        assert_eq!(ole_co_register_init_spy(core::ptr::null(), &mut cookie), S_OK);
        assert_eq!(ole_co_revoke_init_spy(cookie), S_OK);
    }

    #[test]
    fn oleaut32_wave5b_resolves_all_22_ordinals_without_collision() {
        let reg = windows_runtime::symbol_registry::SymbolRegistry::wave_five_b();
        let mut seen = Vec::new();
        let mut count = 0usize;
        for entry in reg.ordinal_entries() {
            if entry.library == "oleaut32.dll" {
                let Some(va) = resolve_oleaut32_symbol(SymbolLookup::Ordinal(entry.ordinal)) else {
                    panic!("missing oleaut32.dll!#{}", entry.ordinal);
                };
                assert_ne!(va.as_u64(), 0);
                assert!(!seen.contains(&entry.ordinal));
                seen.push(entry.ordinal);
                count += 1;
            }
        }
        assert_eq!(count, 22);
        // Critical #3: SafeArrayGetDim (#17), VariantTimeToSystemTime (#185), SafeArrayCreateVector (#411) return 0/NULL; VarUI4FromStr (#277) returns E_NOTIMPL.
        assert_eq!(oa_stub_17(), 0);
        assert_eq!(oa_stub_185(), 0);
        assert_eq!(oa_stub_277(), u64::from(E_NOTIMPL));
        assert_eq!(oa_stub_411(), 0);
    }
}
