// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi COM `IStream` berbasis `HGLOBAL` (`CreateStreamOnHGlobal`, `GetHGlobalFromStream`).

use core::ffi::c_void;
use core::sync::atomic::AtomicU32;
use std::sync::Mutex;

use windows_runtime::Handle;
use windows_runtime::core::com_types::GuidLayout;

use super::com_base::{ComHeader, ComObject, com_add_ref, com_query_interface, com_release};

const S_OK: i32 = i32::from_ne_bytes(windows_runtime::core::com_types::S_OK.to_ne_bytes());
const E_INVALIDARG: i32 =
    i32::from_ne_bytes(windows_runtime::core::com_types::E_INVALIDARG.to_ne_bytes());
const E_OUTOFMEMORY: i32 =
    i32::from_ne_bytes(windows_runtime::core::com_types::E_OUTOFMEMORY.to_ne_bytes());
const E_NOTIMPL: i32 =
    i32::from_ne_bytes(windows_runtime::core::com_types::E_NOTIMPL.to_ne_bytes());
const STG_E_INVALIDFUNCTION: i32 = -2_147_287_039; // 0x8003_0001
const STG_E_INVALIDPOINTER: i32 = -2_147_287_031; // 0x8003_0009

const STREAM_SEEK_SET: u32 = 0;
const STREAM_SEEK_CUR: u32 = 1;
const STREAM_SEEK_END: u32 = 2;

const IID_ISEQUENTIAL_STREAM: GuidLayout = GuidLayout::from_bytes([
    0x30, 0x3A, 0x73, 0x0C, 0x1C, 0x2A, 0xCE, 0x11, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D,
]);
const IID_ISTREAM: GuidLayout = GuidLayout::from_bytes([
    0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
]);

#[repr(C)]
pub(super) struct IStreamVtbl {
    pub(super) query_interface: extern "win64" fn(*mut c_void, *const u8, *mut *mut c_void) -> i32,
    pub(super) add_ref: extern "win64" fn(*mut c_void) -> u32,
    pub(super) release: extern "win64" fn(*mut c_void) -> u32,
    pub(super) read: extern "win64" fn(*mut c_void, *mut u8, u32, *mut u32) -> i32,
    pub(super) write: extern "win64" fn(*mut c_void, *const u8, u32, *mut u32) -> i32,
    pub(super) seek: extern "win64" fn(*mut c_void, i64, u32, *mut u64) -> i32,
    pub(super) set_size: extern "win64" fn(*mut c_void, u64) -> i32,
    pub(super) copy_to: extern "win64" fn(*mut c_void, *mut c_void, u64, *mut u64, *mut u64) -> i32,
    pub(super) commit: extern "win64" fn(*mut c_void, u32) -> i32,
    pub(super) revert: extern "win64" fn(*mut c_void) -> i32,
    pub(super) lock_region: extern "win64" fn(*mut c_void, u64, u64, u32) -> i32,
    pub(super) unlock_region: extern "win64" fn(*mut c_void, u64, u64, u32) -> i32,
    pub(super) stat: extern "win64" fn(*mut c_void, *mut u8, u32) -> i32,
    pub(super) clone: extern "win64" fn(*mut c_void, *mut *mut c_void) -> i32,
}

struct StreamState {
    data: Vec<u8>,
    pos: usize,
    hglobal: usize,
    delete_on_release: bool,
}

#[repr(C)]
struct HGlobalStream {
    header: ComHeader<IStreamVtbl>,
    state: Mutex<StreamState>,
}

impl ComObject for HGlobalStream {
    fn refcount(&self) -> &AtomicU32 {
        &self.header.refcount
    }
}

impl Drop for HGlobalStream {
    fn drop(&mut self) {
        let st = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        if st.delete_on_release && st.hglobal != 0 {
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(st.hglobal);
            // SAFETY: `ptr` berasal dari `GlobalAlloc` / `win64_heap_alloc`.
            let _ = unsafe {
                linux_host::win32::kernel32::win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr)
            };
        }
    }
}

static ISTREAM_VTBL: IStreamVtbl = IStreamVtbl {
    query_interface: stream_qi,
    add_ref: stream_add_ref,
    release: stream_release,
    read: stream_read,
    write: stream_write,
    seek: stream_seek,
    set_size: stream_set_size,
    copy_to: stream_copy_to,
    commit: stream_commit,
    revert: stream_revert,
    lock_region: stream_lock_unlock,
    unlock_region: stream_lock_unlock,
    stat: stream_stat,
    clone: stream_clone,
};

extern "win64" fn stream_qi(this: *mut c_void, riid: *const u8, ppv: *mut *mut c_void) -> i32 {
    // SAFETY: `com_query_interface` memvalidasi null untuk `ppv`, `this`, dan `riid`.
    let hr = unsafe {
        com_query_interface(
            this.cast::<HGlobalStream>(),
            riid.cast::<GuidLayout>(),
            ppv,
            &[IID_ISEQUENTIAL_STREAM, IID_ISTREAM],
        )
    };
    if hr == windows_runtime::core::com_types::E_POINTER {
        STG_E_INVALIDPOINTER
    } else {
        i32::from_ne_bytes(hr.to_ne_bytes())
    }
}

extern "win64" fn stream_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` adalah `Box<HGlobalStream>` yang hidup atau null.
    unsafe { com_add_ref(this.cast::<HGlobalStream>()) }
}

extern "win64" fn stream_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` adalah `Box<HGlobalStream>` yang hidup atau null; `Drop` membebaskan `hglobal`.
    unsafe { com_release(this.cast::<HGlobalStream>()) }
}

extern "win64" fn stream_read(
    this: *mut c_void,
    pv: *mut u8,
    cb: u32,
    pcb_read: *mut u32,
) -> i32 {
    if this.is_null() || (cb != 0 && pv.is_null()) {
        return STG_E_INVALIDPOINTER;
    }
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let mut st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
    let avail = st.data.len().saturating_sub(st.pos);
    let want = usize::try_from(cb).unwrap_or(0);
    let n = want.min(avail);
    if n > 0 {
        // SAFETY: `pv` non-null dan writable `n <= cb` byte.
        unsafe { core::ptr::copy_nonoverlapping(st.data.as_ptr().add(st.pos), pv, n) };
        st.pos = st.pos.saturating_add(n);
    }
    if !pcb_read.is_null() {
        // SAFETY: `pcb_read` non-null writable 4 byte.
        unsafe { pcb_read.write_unaligned(u32::try_from(n).unwrap_or(u32::MAX)) };
    }
    S_OK
}

extern "win64" fn stream_write(
    this: *mut c_void,
    pv: *const u8,
    cb: u32,
    pcb_written: *mut u32,
) -> i32 {
    if this.is_null() || (cb != 0 && pv.is_null()) {
        return STG_E_INVALIDPOINTER;
    }
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let mut st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
    let want = usize::try_from(cb).unwrap_or(0);
    if want > 0 {
        let end = st.pos.saturating_add(want);
        if end > st.data.len() {
            st.data.resize(end, 0);
        }
        // SAFETY: `pv` non-null readable `want` byte.
        unsafe { core::ptr::copy_nonoverlapping(pv, st.data.as_mut_ptr().add(st.pos), want) };
        st.pos = end;
    }
    if !pcb_written.is_null() {
        // SAFETY: `pcb_written` non-null writable 4 byte.
        unsafe { pcb_written.write_unaligned(u32::try_from(want).unwrap_or(u32::MAX)) };
    }
    S_OK
}

extern "win64" fn stream_seek(
    this: *mut c_void,
    dlib_move: i64,
    dw_origin: u32,
    plib_new_pos: *mut u64,
) -> i32 {
    if this.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let mut st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
    let base: i128 = match dw_origin {
        STREAM_SEEK_SET => 0,
        STREAM_SEEK_CUR => i128::from(u64::try_from(st.pos).unwrap_or(0)),
        STREAM_SEEK_END => i128::from(u64::try_from(st.data.len()).unwrap_or(0)),
        _ => return STG_E_INVALIDFUNCTION,
    };
    let next = base.saturating_add(i128::from(dlib_move));
    if next < 0 {
        return STG_E_INVALIDFUNCTION;
    }
    let next_u64 = u64::try_from(next).unwrap_or(u64::MAX);
    st.pos = usize::try_from(next_u64).unwrap_or(usize::MAX);
    if !plib_new_pos.is_null() {
        // SAFETY: `plib_new_pos` non-null writable 8 byte.
        unsafe { plib_new_pos.write_unaligned(next_u64) };
    }
    S_OK
}

extern "win64" fn stream_set_size(this: *mut c_void, new_size: u64) -> i32 {
    if this.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    let Ok(sz) = usize::try_from(new_size) else {
        return E_OUTOFMEMORY;
    };
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let mut st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
    st.data.resize(sz, 0);
    S_OK
}

extern "win64" fn stream_copy_to(
    this: *mut c_void,
    pstm: *mut c_void,
    cb: u64,
    pcb_read: *mut u64,
    pcb_written: *mut u64,
) -> i32 {
    if this.is_null() || pstm.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let chunk = {
        let mut st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
        let avail = st.data.len().saturating_sub(st.pos);
        let n = usize::try_from(cb).unwrap_or(avail).min(avail);
        let copy = st.data[st.pos..st.pos + n].to_vec();
        st.pos = st.pos.saturating_add(n);
        copy
    };
    let mut written = 0u32;
    // SAFETY: `pstm` adalah `IStream*` dengan `vtbl` di offset 0.
    let hr = unsafe {
        let vtbl = pstm.cast::<*const IStreamVtbl>().read_unaligned();
        if vtbl.is_null() {
            return STG_E_INVALIDPOINTER;
        }
        ((*vtbl).write)(
            pstm,
            chunk.as_ptr(),
            u32::try_from(chunk.len()).unwrap_or(u32::MAX),
            &mut written,
        )
    };
    if !pcb_read.is_null() {
        // SAFETY: `pcb_read` non-null writable 8 byte.
        unsafe { pcb_read.write_unaligned(u64::try_from(chunk.len()).unwrap_or(0)) };
    }
    if !pcb_written.is_null() {
        // SAFETY: `pcb_written` non-null writable 8 byte.
        unsafe { pcb_written.write_unaligned(u64::from(written)) };
    }
    hr
}

extern "win64" fn stream_commit(_this: *mut c_void, _flags: u32) -> i32 {
    S_OK
}

extern "win64" fn stream_revert(_this: *mut c_void) -> i32 {
    S_OK
}

extern "win64" fn stream_lock_unlock(_this: *mut c_void, _off: u64, _cb: u64, _ty: u32) -> i32 {
    STG_E_INVALIDFUNCTION
}

extern "win64" fn stream_stat(this: *mut c_void, pstat: *mut u8, _flags: u32) -> i32 {
    if this.is_null() || pstat.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let size = {
        let st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
        u64::try_from(st.data.len()).unwrap_or(0)
    };
    // `STATSTG` Win64 berukuran 80 byte: `type = STGTY_STREAM(2) @ 8`, `cbSize @ 16`.
    // SAFETY: `pstat` non-null writable 80 byte.
    unsafe {
        core::ptr::write_bytes(pstat, 0, 80);
        pstat.add(8).cast::<u32>().write_unaligned(2);
        pstat.add(16).cast::<u64>().write_unaligned(size);
    }
    S_OK
}

extern "win64" fn stream_clone(this: *mut c_void, ppstm: *mut *mut c_void) -> i32 {
    if ppstm.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    // SAFETY: `ppstm` non-null writable.
    unsafe { ppstm.write_unaligned(core::ptr::null_mut()) };
    if this.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `this` valid `HGlobalStream`.
    let obj = unsafe { &*this.cast::<HGlobalStream>() };
    let (data, pos) = {
        let st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.data.clone(), st.pos)
    };
    let cloned = Box::new(HGlobalStream {
        header: ComHeader::new(&ISTREAM_VTBL),
        state: Mutex::new(StreamState {
            data,
            pos,
            hglobal: 0,
            delete_on_release: false,
        }),
    });
    // SAFETY: `ppstm` non-null writable.
    unsafe { ppstm.write_unaligned(Box::into_raw(cloned).cast::<c_void>()) };
    S_OK
}

/// ole_create_stream_on_hglobal - Implementasi `ole32!CreateStreamOnHGlobal`.
pub(super) extern "win64" fn ole_create_stream_on_hglobal(
    hglobal: u64,
    delete_on_release: i32,
    ppstm: *mut *mut c_void,
) -> i32 {
    if ppstm.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `ppstm` non-null writable.
    unsafe { ppstm.write_unaligned(core::ptr::null_mut()) };
    let mut initial = Vec::new();
    if hglobal != 0
        && let Ok(addr) = usize::try_from(hglobal)
    {
        let ptr = core::ptr::with_exposed_provenance::<u8>(addr);
        let sz = linux_host::win32::kernel32::win64_heap_size(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr);
        if sz != u64::MAX && sz > 0 && sz <= 64 * 1024 * 1024 {
            let n = usize::try_from(sz).unwrap_or(0);
            initial.resize(n, 0);
            // SAFETY: `ptr` readable sepanjang `n` byte menurut `HeapSize`.
            unsafe { core::ptr::copy_nonoverlapping(ptr, initial.as_mut_ptr(), n) };
        }
    }
    let obj = Box::new(HGlobalStream {
        header: ComHeader::new(&ISTREAM_VTBL),
        state: Mutex::new(StreamState {
            data: initial,
            pos: 0,
            hglobal: usize::try_from(hglobal).unwrap_or(0),
            delete_on_release: delete_on_release != 0,
        }),
    });
    // SAFETY: `ppstm` non-null writable.
    unsafe { ppstm.write_unaligned(Box::into_raw(obj).cast::<c_void>()) };
    S_OK
}

/// ole_get_hglobal_from_stream - Implementasi `ole32!GetHGlobalFromStream`.
pub(super) extern "win64" fn ole_get_hglobal_from_stream(
    pstm: *mut c_void,
    phglobal: *mut u64,
) -> i32 {
    if pstm.is_null() || phglobal.is_null() {
        return E_INVALIDARG;
    }
    let _ = E_NOTIMPL;
    // SAFETY: `pstm` diasumsikan `HGlobalStream` yang dibuat oleh `CreateStreamOnHGlobal`.
    let obj = unsafe { &*pstm.cast::<HGlobalStream>() };
    let st = obj.state.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: `phglobal` non-null writable 8 byte.
    unsafe { phglobal.write_unaligned(u64::try_from(st.hglobal).unwrap_or(0)) };
    S_OK
}
