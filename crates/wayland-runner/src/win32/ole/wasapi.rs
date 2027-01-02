// Copyright (c) budicuy by dolphin developer 2026
//! `IMMDeviceEnumerator`, `IMMDevice`, dan `IAudioClient` WASAPI.

use super::*;
use core::alloc::Layout;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use linux_host::{
    close_win32_event_handle, win64_heap_alloc,
    win64_heap_free,
};
use windows_runtime::core::nt_types::Handle;

use crate::backend::audio::pipewire::PipeWireSink;


/// Handle sintetis modul builtin `ole32.dll`.
pub use linux_host::win32::handles::BUILTIN_OLE32_HANDLE;
/// Handle sintetis modul builtin `oleaut32.dll`.
pub use linux_host::win32::handles::BUILTIN_OLEAUT32_HANDLE;

pub(super) const S_OK: u32 = 0;
pub(super) const S_FALSE: u32 = 1;
pub(super) const E_NOTIMPL: u32 = 0x8000_4001;
pub(super) const E_NOINTERFACE: u32 = 0x8000_4002;
pub(super) const E_POINTER: u32 = 0x8000_4003;
pub(super) const E_INVALIDARG: u32 = 0x8007_0057;
pub(super) const CLASS_E_CLASSNOTAVAILABLE: u32 = 0x8004_0111;
pub(super) const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;
pub(super) const AUDCLNT_E_BUFFER_TOO_LARGE: u32 = 0x8889_0006;
pub(super) const AUDCLNT_E_OUTOFORDER: u32 = 0x8889_0007;
pub(super) const AUDCLNT_E_UNSUPPORTED_FORMAT: u32 = 0x8889_0008;

pub(super) const IID_IUNKNOWN: GuidLayout = GuidLayout {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
pub(super) const IID_IMMDEVICE_ENUMERATOR: GuidLayout = GuidLayout {
    data1: 0xA956_64D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};
pub(super) const IID_IMMDEVICE: GuidLayout = GuidLayout {
    data1: 0xD666_063F,
    data2: 0x1587,
    data3: 0x4E43,
    data4: [0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F],
};
pub(super) const IID_IMMDEVICE_COLLECTION: GuidLayout = GuidLayout {
    data1: 0x0BD7_A1BE,
    data2: 0x7A1A,
    data3: 0x44DB,
    data4: [0x83, 0x97, 0xCC, 0x53, 0x92, 0x38, 0x7B, 0x5E],
};
pub(super) const IID_IPROPERTY_STORE: GuidLayout = GuidLayout {
    data1: 0x886D_8EEB,
    data2: 0x8CF2,
    data3: 0x4446,
    data4: [0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99],
};
pub(super) const IID_IMMENDPOINT: GuidLayout = GuidLayout {
    data1: 0x1BE0_9788,
    data2: 0x6894,
    data3: 0x4089,
    data4: [0x85, 0x86, 0x9A, 0x2A, 0x6C, 0x26, 0x5A, 0xC5],
};
pub(super) const IID_IAUDIO_CLIENT2: GuidLayout = GuidLayout {
    data1: 0x7267_78CD,
    data2: 0xF60A,
    data3: 0x4EDA,
    data4: [0x82, 0xDE, 0xE4, 0x76, 0x10, 0xCD, 0x78, 0xAA],
};
pub(super) const IID_IAUDIO_CLIENT3: GuidLayout = GuidLayout {
    data1: 0x7ED4_EE07,
    data2: 0x8E67,
    data3: 0x4CD4,
    data4: [0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42],
};

/// PropertyKeyLayout - Layout ABI `PROPERTYKEY` Windows (20 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PropertyKeyLayout {
    pub(super) fmtid: GuidLayout,
    pub(super) pid: u32,
}

const _: () = assert!(core::mem::size_of::<PropertyKeyLayout>() == 20);
const _: () = assert!(core::mem::offset_of!(PropertyKeyLayout, pid) == 16);

pub(super) const PKEY_DEVICE_FRIENDLY_NAME: PropertyKeyLayout = PropertyKeyLayout {
    fmtid: GuidLayout {
        data1: 0xA45C_254E,
        data2: 0xDF1C,
        data3: 0x4EFD,
        data4: [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0],
    },
    pid: 14,
};
pub(super) const PKEY_AUDIO_ENGINE_DEVICE_FORMAT: PropertyKeyLayout = PropertyKeyLayout {
    fmtid: GuidLayout {
        data1: 0xF19F_064D,
        data2: 0x082C,
        data3: 0x4E27,
        data4: [0xBC, 0x73, 0x68, 0x82, 0xA1, 0xBB, 0x8E, 0x4C],
    },
    pid: 0,
};

pub(super) const SAMPLE_RATE: u32 = 48_000;
pub(super) const CHANNELS: u32 = 2;
pub(super) const BITS_PER_SAMPLE: u16 = 32;
pub(super) const BLOCK_ALIGN: u16 = (CHANNELS as u16) * (BITS_PER_SAMPLE / 8);

/// GuidLayout - Layout ABI `GUID` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuidLayout {
    pub(super) data1: u32,
    pub(super) data2: u16,
    pub(super) data3: u16,
    pub(super) data4: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<GuidLayout>() == 16);

pub(super) const CLSID_MMDEVICE_ENUMERATOR: GuidLayout = GuidLayout {
    data1: 0xBCDE_0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};
pub(super) const IID_IAUDIO_CLIENT: GuidLayout = GuidLayout {
    data1: 0x1CB9_AD4C,
    data2: 0xDBFA,
    data3: 0x4C32,
    data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
};
pub(super) const IID_IAUDIO_RENDER_CLIENT: GuidLayout = GuidLayout {
    data1: 0xF294_ACFC,
    data2: 0x3146,
    data3: 0x4483,
    data4: [0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2],
};

/// WaveFormatExtensibleLayout - Layout ABI `WAVEFORMATEX` + ekstensi IEEE Float (40 byte).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub(super) struct WaveFormatExtensibleLayout {
    pub(super) w_format_tag: u16,
    pub(super) n_channels: u16,
    pub(super) n_samples_per_sec: u32,
    pub(super) n_avg_bytes_per_sec: u32,
    pub(super) n_block_align: u16,
    pub(super) w_bits_per_sample: u16,
    pub(super) cb_size: u16,
    pub(super) w_valid_bits_per_sample: u16,
    pub(super) dw_channel_mask: u32,
    pub(super) sub_format: GuidLayout,
}

const _: () = assert!(core::mem::size_of::<WaveFormatExtensibleLayout>() == 40);

pub(super) const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: GuidLayout = GuidLayout {
    data1: 0x0000_0003,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

pub(super) static FALLBACK_ALLOCS: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
pub(super) static GUID_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) fn co_alloc(size: usize) -> *mut u8 {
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

pub(super) fn co_realloc(ptr: *mut u8, size: usize) -> *mut u8 {
    if ptr.is_null() {
        return co_alloc(size);
    }
    if size == 0 {
        co_free(ptr);
        return core::ptr::null_mut();
    }
    if let Ok(mut map) = FALLBACK_ALLOCS.lock()
        && let Some(old_sz) = map.get(&ptr.addr()).copied()
    {
        let Ok(old_layout) = Layout::from_size_align(old_sz, 16) else {
            return core::ptr::null_mut();
        };
        let Ok(new_layout) = Layout::from_size_align(size, 16) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `ptr` dialokasikan via `std::alloc::alloc_zeroed(old_layout)` di `co_alloc`.
        let new_raw = unsafe { std::alloc::alloc_zeroed(new_layout) };
        if new_raw.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `ptr` valid sepanjang `old_sz` dan `new_raw` valid sepanjang `size`.
        unsafe { core::ptr::copy_nonoverlapping(ptr, new_raw, old_sz.min(size)) };
        map.remove(&ptr.addr());
        map.insert(new_raw.addr(), size);
        // SAFETY: `ptr` sudah dihapus dari `FALLBACK_ALLOCS` dan valid dibebaskan dengan `old_layout`.
        unsafe { std::alloc::dealloc(ptr, old_layout) };
        return new_raw;
    }
    // SAFETY: `ptr` bukan milik `FALLBACK_ALLOCS`, sehingga berasal dari `win64_heap_alloc`.
    unsafe {
        linux_host::win64_heap_realloc(
            Handle::PROCESS_HEAP_HANDLE.0,
            0,
            ptr,
            u64::try_from(size).unwrap_or(1),
        )
    }
}

pub(super) fn co_free(ptr: *mut u8) {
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
pub(super) struct MmDeviceEnumeratorVtbl {
    pub(super) query_interface: extern "win64" fn(*mut MmDeviceEnumeratorObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut MmDeviceEnumeratorObj) -> u32,
    pub(super) release: extern "win64" fn(*mut MmDeviceEnumeratorObj) -> u32,
    pub(super) enum_audio_endpoints: extern "win64" fn(*mut MmDeviceEnumeratorObj, u32, u32, *mut *mut u8) -> u32,
    pub(super) get_default_audio_endpoint: extern "win64" fn(*mut MmDeviceEnumeratorObj, u32, u32, *mut *mut MmDeviceObj) -> u32,
    pub(super) get_device: extern "win64" fn(*mut MmDeviceEnumeratorObj, *const u16, *mut *mut MmDeviceObj) -> u32,
    pub(super) register_cb: extern "win64" fn(*mut MmDeviceEnumeratorObj, *mut u8) -> u32,
    pub(super) unregister_cb: extern "win64" fn(*mut MmDeviceEnumeratorObj, *mut u8) -> u32,
}

#[repr(C)]
pub(super) struct MmDeviceEnumeratorObj {
    pub(super) vtbl: *const MmDeviceEnumeratorVtbl,
    pub(super) refs: AtomicU32,
}

#[repr(C)]
pub(super) struct MmDeviceVtbl {
    pub(super) query_interface: extern "win64" fn(*mut MmDeviceObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut MmDeviceObj) -> u32,
    pub(super) release: extern "win64" fn(*mut MmDeviceObj) -> u32,
    pub(super) activate: extern "win64" fn(*mut MmDeviceObj, *const GuidLayout, u32, *const u8, *mut *mut u8) -> u32,
    pub(super) open_property_store: extern "win64" fn(*mut MmDeviceObj, u32, *mut *mut u8) -> u32,
    pub(super) get_id: extern "win64" fn(*mut MmDeviceObj, *mut *mut u16) -> u32,
    pub(super) get_state: extern "win64" fn(*mut MmDeviceObj, *mut u32) -> u32,
}

#[repr(C)]
pub(super) struct MmDeviceObj {
    pub(super) vtbl: *const MmDeviceVtbl,
    pub(super) endpoint_vtbl: *const MmEndpointVtbl,
    pub(super) refs: AtomicU32,
}

const _: () = assert!(core::mem::offset_of!(MmDeviceObj, endpoint_vtbl) == 8);

#[repr(C)]
pub(super) struct MmDeviceCollectionVtbl {
    pub(super) query_interface: extern "win64" fn(*mut MmDeviceCollectionObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut MmDeviceCollectionObj) -> u32,
    pub(super) release: extern "win64" fn(*mut MmDeviceCollectionObj) -> u32,
    pub(super) get_count: extern "win64" fn(*mut MmDeviceCollectionObj, *mut u32) -> u32,
    pub(super) item: extern "win64" fn(*mut MmDeviceCollectionObj, u32, *mut *mut MmDeviceObj) -> u32,
}

#[repr(C)]
pub(super) struct MmDeviceCollectionObj {
    pub(super) vtbl: *const MmDeviceCollectionVtbl,
    pub(super) refs: AtomicU32,
    pub(super) count: u32,
}

#[repr(C)]
pub(super) struct PropertyStoreVtbl {
    pub(super) query_interface: extern "win64" fn(*mut PropertyStoreObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut PropertyStoreObj) -> u32,
    pub(super) release: extern "win64" fn(*mut PropertyStoreObj) -> u32,
    pub(super) get_count: extern "win64" fn(*mut PropertyStoreObj, *mut u32) -> u32,
    pub(super) get_at: extern "win64" fn(*mut PropertyStoreObj, u32, *mut PropertyKeyLayout) -> u32,
    pub(super) get_value: extern "win64" fn(*mut PropertyStoreObj, *const PropertyKeyLayout, *mut u8) -> u32,
    pub(super) set_value: extern "win64" fn(*mut PropertyStoreObj, *const PropertyKeyLayout, *const u8) -> u32,
    pub(super) commit: extern "win64" fn(*mut PropertyStoreObj) -> u32,
}

#[repr(C)]
pub(super) struct PropertyStoreObj {
    pub(super) vtbl: *const PropertyStoreVtbl,
    pub(super) refs: AtomicU32,
}

#[repr(C)]
pub(super) struct MmEndpointVtbl {
    pub(super) query_interface: extern "win64" fn(*mut MmEndpointObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut MmEndpointObj) -> u32,
    pub(super) release: extern "win64" fn(*mut MmEndpointObj) -> u32,
    pub(super) get_data_flow: extern "win64" fn(*mut MmEndpointObj, *mut u32) -> u32,
}

#[repr(C)]
pub(super) struct MmEndpointObj {
    pub(super) vtbl: *const MmEndpointVtbl,
}

#[repr(C)]
pub(super) struct AudioClientVtbl {
    pub(super) query_interface: extern "win64" fn(*mut AudioClientObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut AudioClientObj) -> u32,
    pub(super) release: extern "win64" fn(*mut AudioClientObj) -> u32,
    pub(super) initialize: extern "win64" fn(*mut AudioClientObj, u32, u32, i64, i64, *const u8, *const GuidLayout) -> u32,
    pub(super) get_buffer_size: extern "win64" fn(*mut AudioClientObj, *mut u32) -> u32,
    pub(super) get_stream_latency: extern "win64" fn(*mut AudioClientObj, *mut i64) -> u32,
    pub(super) get_current_padding: extern "win64" fn(*mut AudioClientObj, *mut u32) -> u32,
    pub(super) is_format_supported: extern "win64" fn(*mut AudioClientObj, u32, *const u8, *mut *mut u8) -> u32,
    pub(super) get_mix_format: extern "win64" fn(*mut AudioClientObj, *mut *mut u8) -> u32,
    pub(super) get_device_period: extern "win64" fn(*mut AudioClientObj, *mut i64, *mut i64) -> u32,
    pub(super) start: extern "win64" fn(*mut AudioClientObj) -> u32,
    pub(super) stop: extern "win64" fn(*mut AudioClientObj) -> u32,
    pub(super) reset: extern "win64" fn(*mut AudioClientObj) -> u32,
    pub(super) set_event_handle: extern "win64" fn(*mut AudioClientObj, u64) -> u32,
    pub(super) get_service: extern "win64" fn(*mut AudioClientObj, *const GuidLayout, *mut *mut u8) -> u32,
    // Ekstensi IAudioClient2 (offset vtable 15..17)
    pub(super) is_offload_capable: extern "win64" fn(*mut AudioClientObj, u32, *mut i32) -> u32,
    pub(super) set_client_properties: extern "win64" fn(*mut AudioClientObj, *const u8) -> u32,
    pub(super) get_buffer_size_limits: extern "win64" fn(*mut AudioClientObj, *const u8, i32, *mut i64, *mut i64) -> u32,
    // Ekstensi IAudioClient3 (offset vtable 18..20)
    pub(super) get_shared_mode_engine_period: extern "win64" fn(*mut AudioClientObj, *const u8, *mut u32, *mut u32, *mut u32, *mut u32) -> u32,
    pub(super) get_current_shared_mode_engine_period: extern "win64" fn(*mut AudioClientObj, *mut *mut u8, *mut u32) -> u32,
    pub(super) initialize_shared_audio_stream: extern "win64" fn(*mut AudioClientObj, u32, u32, *const u8, *const GuidLayout) -> u32,
}

#[repr(C)]
pub(super) struct AudioClientObj {
    pub(super) vtbl: *const AudioClientVtbl,
    pub(super) refs: AtomicU32,
    pub(super) sink: PipeWireSink,
    pub(super) staging: Mutex<Vec<f32>>,
    pub(super) in_flight: AtomicBool,
    pub(super) frames_written: AtomicU64,
    pub(super) event_handle: Arc<AtomicU64>,
    pub(super) pacer_running: Arc<AtomicBool>,
    pub(super) pacer_stop: Arc<AtomicBool>,
    pub(super) pacer_thread: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for AudioClientObj {
    fn drop(&mut self) {
        self.pacer_running.store(false, Ordering::Release);
        self.pacer_stop.store(true, Ordering::Release);
        if let Ok(mut slot) = self.pacer_thread.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
        let prev = self.event_handle.swap(0, Ordering::AcqRel);
        close_win32_event_handle(prev);
    }
}

#[repr(C)]
pub(super) struct AudioRenderClientVtbl {
    pub(super) query_interface: extern "win64" fn(*mut AudioRenderClientObj, *const GuidLayout, *mut *mut u8) -> u32,
    pub(super) add_ref: extern "win64" fn(*mut AudioRenderClientObj) -> u32,
    pub(super) release: extern "win64" fn(*mut AudioRenderClientObj) -> u32,
    pub(super) get_buffer: extern "win64" fn(*mut AudioRenderClientObj, u32, *mut *mut u8) -> u32,
    pub(super) release_buffer: extern "win64" fn(*mut AudioRenderClientObj, u32, u32) -> u32,
}

#[repr(C)]
pub(super) struct AudioRenderClientObj {
    pub(super) vtbl: *const AudioRenderClientVtbl,
    pub(super) refs: AtomicU32,
    pub(super) parent: *mut AudioClientObj,
}

// Enumerator impl
pub(super) extern "win64" fn enum_qi(this: *mut MmDeviceEnumeratorObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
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
pub(super) extern "win64" fn enum_add_ref(this: *mut MmDeviceEnumeratorObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
pub(super) extern "win64" fn enum_release(this: *mut MmDeviceEnumeratorObj) -> u32 {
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
pub(super) extern "win64" fn enum_endpoints(_this: *mut MmDeviceEnumeratorObj, flow: u32, _mask: u32, out: *mut *mut u8) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // eRender (0) atau eAll (2) mengekspos 1 endpoint PipeWire; eCapture (1) kosong.
    let count = if flow == 1 { 0 } else { 1 };
    let coll = Box::into_raw(Box::new(MmDeviceCollectionObj {
        vtbl: &MM_DEVICE_COLLECTION_VTBL,
        refs: AtomicU32::new(1),
        count,
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(coll.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn enum_default_endpoint(_this: *mut MmDeviceEnumeratorObj, _flow: u32, _role: u32, out: *mut *mut MmDeviceObj) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let dev = Box::into_raw(Box::new(MmDeviceObj {
        vtbl: &MM_DEVICE_VTBL,
        endpoint_vtbl: &MM_ENDPOINT_VTBL,
        refs: AtomicU32::new(1),
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(dev) };
    S_OK
}
pub(super) extern "win64" fn enum_get_device(this: *mut MmDeviceEnumeratorObj, _id: *const u16, out: *mut *mut MmDeviceObj) -> u32 {
    enum_default_endpoint(this, 0, 0, out)
}
pub(super) extern "win64" fn enum_reg_cb(_this: *mut MmDeviceEnumeratorObj, _cb: *mut u8) -> u32 {
    S_OK
}
pub(super) extern "win64" fn enum_unreg_cb(_this: *mut MmDeviceEnumeratorObj, _cb: *mut u8) -> u32 {
    S_OK
}

pub(super) static MM_DEVICE_ENUM_VTBL: MmDeviceEnumeratorVtbl = MmDeviceEnumeratorVtbl {
    query_interface: enum_qi,
    add_ref: enum_add_ref,
    release: enum_release,
    enum_audio_endpoints: enum_endpoints,
    get_default_audio_endpoint: enum_default_endpoint,
    get_device: enum_get_device,
    register_cb: enum_reg_cb,
    unregister_cb: enum_unreg_cb,
};

// DeviceCollection impl
pub(super) extern "win64" fn coll_qi(this: *mut MmDeviceCollectionObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IMMDEVICE_COLLECTION {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = coll_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn coll_add_ref(this: *mut MmDeviceCollectionObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
pub(super) extern "win64" fn coll_release(this: *mut MmDeviceCollectionObj) -> u32 {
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
pub(super) extern "win64" fn coll_get_count(this: *mut MmDeviceCollectionObj, out: *mut u32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` dan `out` valid non-null.
    unsafe { out.write((*this).count) };
    S_OK
}
pub(super) extern "win64" fn coll_item(this: *mut MmDeviceCollectionObj, idx: u32, out: *mut *mut MmDeviceObj) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` valid non-null.
    let count = unsafe { (*this).count };
    if idx >= count {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_INVALIDARG;
    }
    let dev = Box::into_raw(Box::new(MmDeviceObj {
        vtbl: &MM_DEVICE_VTBL,
        endpoint_vtbl: &MM_ENDPOINT_VTBL,
        refs: AtomicU32::new(1),
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(dev) };
    S_OK
}

pub(super) static MM_DEVICE_COLLECTION_VTBL: MmDeviceCollectionVtbl = MmDeviceCollectionVtbl {
    query_interface: coll_qi,
    add_ref: coll_add_ref,
    release: coll_release,
    get_count: coll_get_count,
    item: coll_item,
};

// PropertyStore impl
pub(super) fn default_wave_format() -> WaveFormatExtensibleLayout {
    WaveFormatExtensibleLayout {
        w_format_tag: 0xFFFE, // WAVE_FORMAT_EXTENSIBLE
        n_channels: u16::try_from(CHANNELS).unwrap_or(2),
        n_samples_per_sec: SAMPLE_RATE,
        n_avg_bytes_per_sec: SAMPLE_RATE.saturating_mul(u32::from(BLOCK_ALIGN)),
        n_block_align: BLOCK_ALIGN,
        w_bits_per_sample: BITS_PER_SAMPLE,
        cb_size: 22,
        w_valid_bits_per_sample: BITS_PER_SAMPLE,
        dw_channel_mask: 0x3,
        sub_format: KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    }
}

pub(super) extern "win64" fn ps_qi(this: *mut PropertyStoreObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN && req != IID_IPROPERTY_STORE {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = ps_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn ps_add_ref(this: *mut PropertyStoreObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
pub(super) extern "win64" fn ps_release(this: *mut PropertyStoreObj) -> u32 {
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
pub(super) extern "win64" fn ps_get_count(_this: *mut PropertyStoreObj, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write(2) };
    S_OK
}
pub(super) extern "win64" fn ps_get_at(_this: *mut PropertyStoreObj, idx: u32, key_out: *mut PropertyKeyLayout) -> u32 {
    if key_out.is_null() {
        return E_POINTER;
    }
    let key = match idx {
        0 => PKEY_DEVICE_FRIENDLY_NAME,
        1 => PKEY_AUDIO_ENGINE_DEVICE_FORMAT,
        _ => return E_INVALIDARG,
    };
    // SAFETY: `key_out` writable 20 byte.
    unsafe { key_out.write(key) };
    S_OK
}
pub(super) extern "win64" fn ps_get_value(_this: *mut PropertyStoreObj, key: *const PropertyKeyLayout, pv_out: *mut u8) -> u32 {
    if key.is_null() || pv_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `pv_out` writable 24 byte (`PROPVARIANT` Win64).
    unsafe { core::ptr::write_bytes(pv_out, 0, 24) };
    // SAFETY: `key` valid 20 byte.
    let k = unsafe { *key };
    if k == PKEY_DEVICE_FRIENDLY_NAME {
        let wide: Vec<u16> = "PipeWire Default Audio"
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let ptr = co_alloc(wide.len().saturating_mul(2)).cast::<u16>();
        if ptr.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ptr` baru dialokasikan sepanjang `wide.len() * 2` byte; `pv_out` 24 byte.
        unsafe {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            pv_out.cast::<u16>().write_unaligned(31); // VT_LPWSTR
            pv_out
                .add(8)
                .cast::<u64>()
                .write_unaligned(u64::try_from(ptr.addr()).unwrap_or(0));
        }
    } else if k == PKEY_AUDIO_ENGINE_DEVICE_FORMAT {
        let blob_sz = core::mem::size_of::<WaveFormatExtensibleLayout>();
        let ptr = co_alloc(blob_sz);
        if ptr.is_null() {
            return E_POINTER;
        }
        let fmt = default_wave_format();
        // SAFETY: `ptr` baru dialokasikan 40 byte; `PROPVARIANT` `VT_BLOB (65)`: `cbSize` @8, `pBlobData` @16.
        unsafe {
            ptr.cast::<WaveFormatExtensibleLayout>().write_unaligned(fmt);
            pv_out.cast::<u16>().write_unaligned(65); // VT_BLOB
            pv_out
                .add(8)
                .cast::<u32>()
                .write_unaligned(u32::try_from(blob_sz).unwrap_or(40));
            pv_out
                .add(16)
                .cast::<u64>()
                .write_unaligned(u64::try_from(ptr.addr()).unwrap_or(0));
        }
    }
    S_OK
}
pub(super) extern "win64" fn ps_set_value(_this: *mut PropertyStoreObj, _key: *const PropertyKeyLayout, _pv: *const u8) -> u32 {
    E_NOTIMPL
}
pub(super) extern "win64" fn ps_commit(_this: *mut PropertyStoreObj) -> u32 {
    S_OK
}

pub(super) static PROPERTY_STORE_VTBL: PropertyStoreVtbl = PropertyStoreVtbl {
    query_interface: ps_qi,
    add_ref: ps_add_ref,
    release: ps_release,
    get_count: ps_get_count,
    get_at: ps_get_at,
    get_value: ps_get_value,
    set_value: ps_set_value,
    commit: ps_commit,
};

// Endpoint impl (sub-interface tersemat di `MmDeviceObj` untuk identitas COM sejati)
unsafe fn ep_to_dev(this: *mut MmEndpointObj) -> *mut MmDeviceObj {
    // SAFETY: `this` selalu menunjuk field `MmDeviceObj.endpoint_vtbl` pada offset 8 byte.
    unsafe {
        this.cast::<u8>()
            .byte_sub(core::mem::offset_of!(MmDeviceObj, endpoint_vtbl))
            .cast::<MmDeviceObj>()
    }
}

pub(super) extern "win64" fn ep_qi(this: *mut MmEndpointObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` menunjuk sub-interface `endpoint_vtbl` milik `MmDeviceObj`.
    let dev = unsafe { ep_to_dev(this) };
    dev_qi(dev, iid, out)
}
pub(super) extern "win64" fn ep_add_ref(this: *mut MmEndpointObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` menunjuk sub-interface `endpoint_vtbl` milik `MmDeviceObj`.
    let dev = unsafe { ep_to_dev(this) };
    dev_add_ref(dev)
}
pub(super) extern "win64" fn ep_release(this: *mut MmEndpointObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` menunjuk sub-interface `endpoint_vtbl` milik `MmDeviceObj`.
    let dev = unsafe { ep_to_dev(this) };
    dev_release(dev)
}
pub(super) extern "win64" fn ep_get_data_flow(_this: *mut MmEndpointObj, flow_out: *mut u32) -> u32 {
    if flow_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `flow_out` writable 4 byte (`eRender = 0`).
    unsafe { flow_out.write(0) };
    S_OK
}

pub(super) static MM_ENDPOINT_VTBL: MmEndpointVtbl = MmEndpointVtbl {
    query_interface: ep_qi,
    add_ref: ep_add_ref,
    release: ep_release,
    get_data_flow: ep_get_data_flow,
};

// Device impl
pub(super) extern "win64" fn dev_qi(this: *mut MmDeviceObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if this.is_null() || out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req == IID_IMMENDPOINT {
        let _ = dev_add_ref(this);
        // SAFETY: `this` valid non-null; kembalikan pointer sub-interface `endpoint_vtbl` berbagi `refs`.
        let ep_ptr = unsafe { core::ptr::addr_of_mut!((*this).endpoint_vtbl).cast::<u8>() };
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(ep_ptr) };
        return S_OK;
    }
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
pub(super) extern "win64" fn dev_add_ref(this: *mut MmDeviceObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` berasal dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
pub(super) extern "win64" fn dev_release(this: *mut MmDeviceObj) -> u32 {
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
pub(super) extern "win64" fn dev_activate(_this: *mut MmDeviceObj, iid: *const GuidLayout, _clsctx: u32, _params: *const u8, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` non-null 16 byte.
    let req = unsafe { *iid };
    if req == IID_IAUDIO_SESSION_MANAGER || req == IID_IAUDIO_SESSION_MANAGER2 {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(create_audio_session_manager()) };
        return S_OK;
    }
    if req != IID_IAUDIO_CLIENT && req != IID_IAUDIO_CLIENT2 && req != IID_IAUDIO_CLIENT3 {
        return E_NOINTERFACE;
    }
    let sink = PipeWireSink::open(SAMPLE_RATE, CHANNELS);
    let cap_samples = usize::try_from(sink.buffer_capacity_frames())
        .unwrap_or(4096)
        .saturating_mul(usize::try_from(CHANNELS).unwrap_or(2));
    debug_log!("[AUDIO] WASAPI backend={:?}", sink.mode());
    let client = Box::into_raw(Box::new(AudioClientObj {
        vtbl: &AUDIO_CLIENT_VTBL,
        refs: AtomicU32::new(1),
        sink,
        staging: Mutex::new(vec![0.0; cap_samples]),
        in_flight: AtomicBool::new(false),
        frames_written: AtomicU64::new(0),
        event_handle: Arc::new(AtomicU64::new(0)),
        pacer_running: Arc::new(AtomicBool::new(false)),
        pacer_stop: Arc::new(AtomicBool::new(false)),
        pacer_thread: Mutex::new(None),
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(client.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn dev_open_props(_this: *mut MmDeviceObj, _access: u32, out: *mut *mut u8) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let ps = Box::into_raw(Box::new(PropertyStoreObj {
        vtbl: &PROPERTY_STORE_VTBL,
        refs: AtomicU32::new(1),
    }));
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(ps.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn dev_get_id(_this: *mut MmDeviceObj, out: *mut *mut u16) -> u32 {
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
pub(super) extern "win64" fn dev_get_state(_this: *mut MmDeviceObj, state_out: *mut u32) -> u32 {
    if state_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `state_out` writable 4 byte (`DEVICE_STATE_ACTIVE = 1`).
    unsafe { state_out.write(1) };
    S_OK
}

pub(super) static MM_DEVICE_VTBL: MmDeviceVtbl = MmDeviceVtbl {
    query_interface: dev_qi,
    add_ref: dev_add_ref,
    release: dev_release,
    activate: dev_activate,
    open_property_store: dev_open_props,
    get_id: dev_get_id,
    get_state: dev_get_state,
};

// AudioClient impl
pub(super) extern "win64" fn ac_qi(this: *mut AudioClientObj, iid: *const GuidLayout, out: *mut *mut u8) -> u32 {
    if out.is_null() || iid.is_null() {
        return E_POINTER;
    }
    // SAFETY: `iid` valid 16 byte.
    let req = unsafe { *iid };
    if req != IID_IUNKNOWN
        && req != IID_IAUDIO_CLIENT
        && req != IID_IAUDIO_CLIENT2
        && req != IID_IAUDIO_CLIENT3
    {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    let _ = ac_add_ref(this);
    // SAFETY: `out` writable 8 byte.
    unsafe { out.write(this.cast::<u8>()) };
    S_OK
}
pub(super) extern "win64" fn ac_add_ref(this: *mut AudioClientObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid dari `Box::into_raw`.
    unsafe { (*this).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}
pub(super) extern "win64" fn ac_release(this: *mut AudioClientObj) -> u32 {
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
pub(super) extern "win64" fn ac_get_buffer_size(this: *mut AudioClientObj, out: *mut u32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` dan `out` valid non-null.
    let frames = unsafe { (*this).sink.buffer_capacity_frames() };
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write(frames) };
    S_OK
}
pub(super) extern "win64" fn ac_get_latency(_this: *mut AudioClientObj, out: *mut i64) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte (10 ms dalam unit 100ns).
        unsafe { out.write(100_000) };
    }
    S_OK
}
pub(super) extern "win64" fn ac_get_padding(this: *mut AudioClientObj, out: *mut u32) -> u32 {
    if this.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` dan `out` valid.
    let pad = unsafe { (*this).sink.padding_frames() };
    // SAFETY: `out` writable 4 byte.
    unsafe { out.write(pad) };
    S_OK
}
pub(super) extern "win64" fn ac_get_mix_format(_this: *mut AudioClientObj, out: *mut *mut u8) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let ptr = co_alloc(core::mem::size_of::<WaveFormatExtensibleLayout>());
    if ptr.is_null() {
        return E_POINTER;
    }
    let fmt = default_wave_format();
    // SAFETY: `ptr` dialokasikan sepanjang 40 byte dan `out` writable 8 byte.
    unsafe {
        ptr.cast::<WaveFormatExtensibleLayout>().write_unaligned(fmt);
        out.write(ptr);
    }
    S_OK
}
pub(super) extern "win64" fn ac_get_device_period(_this: *mut AudioClientObj, default_p: *mut i64, min_p: *mut i64) -> u32 {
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
