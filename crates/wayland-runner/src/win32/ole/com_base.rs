// Copyright (c) budicuy by dolphin developer 2026
//! Helper siklus hidup `IUnknown` dan vtable COM bersama.

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use windows_runtime::core::com_types::{
    E_INVALIDARG, E_NOINTERFACE, E_POINTER, GuidLayout, IID_IUNKNOWN, S_OK,
};

/// ComHeader - Header standar objek COM (`vtbl` pada offset 0, `refcount` pada offset 8).
#[repr(C)]
pub(crate) struct ComHeader<V: 'static> {
    /// Pointer vtable statis COM.
    pub(crate) vtbl: &'static V,
    /// Reference count atomik objek COM (dimulai dari `1`).
    pub(crate) refcount: AtomicU32,
}

impl<V: 'static> ComHeader<V> {
    /// new - Membangun header COM dengan reference count awal `1`.
    pub(crate) const fn new(vtbl: &'static V) -> Self {
        Self {
            vtbl,
            refcount: AtomicU32::new(1),
        }
    }
}

/// ComObject - Kontrak objek COM yang dialokasikan lewat `Box::into_raw` dan dikelola via `com_base`.
pub(crate) trait ComObject: Sized {
    /// refcount - Mengakses reference count atomik objek.
    fn refcount(&self) -> &AtomicU32;
}

/// com_add_ref - Menaikkan reference count objek COM secara aman terhadap pointer null.
///
/// # Safety
/// Bila non-null, `this` harus menunjuk instance `T` hidup hasil `Box::into_raw`.
pub(crate) unsafe fn com_add_ref<T: ComObject>(this: *mut T) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil menjamin `this` valid dan hidup.
    unsafe { (*this).refcount().fetch_add(1, Ordering::Relaxed).saturating_add(1) }
}

/// com_release - Menurunkan reference count dan membebaskan objek saat mencapai nol.
///
/// Memasang `fence(Ordering::Acquire)` sebelum `Box::from_raw` agar seluruh akses thread lain
/// tersinkronisasi sebelum `Drop` dijalankan.
///
/// # Safety
/// Bila non-null, `this` harus menunjuk instance `T` hidup hasil `Box::into_raw` (bukan sub-object interior).
pub(crate) unsafe fn com_release<T: ComObject>(this: *mut T) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil menjamin `this` valid dan berasal dari `Box::into_raw`.
    let prev = unsafe { (*this).refcount().fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        fence(Ordering::Acquire);
        // SAFETY: Refcount mencapai 0 dan Acquire fence menjamin kepemilikan eksklusif.
        unsafe { drop(Box::from_raw(this)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

/// com_query_interface - Implementasi generik `IUnknown::QueryInterface` untuk objek single-interface.
///
/// # Safety
/// Bila non-null, `this` harus valid `T`, `riid` readable 16 byte, dan `ppv` writable 8 byte.
pub(crate) unsafe fn com_query_interface<T: ComObject>(
    this: *mut T,
    riid: *const GuidLayout,
    ppv: *mut *mut c_void,
    supported_iids: &[GuidLayout],
) -> u32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    // SAFETY: `ppv` telah diperiksa non-null.
    unsafe { ppv.write_unaligned(core::ptr::null_mut()) };
    if this.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `riid` telah diperiksa non-null dan valid 16 byte (`GuidLayout`).
    let req = unsafe { riid.read_unaligned() };
    if req == IID_IUNKNOWN || supported_iids.contains(&req) {
        // SAFETY: `this` non-null dan hidup sesuai kontrak pemanggil.
        let _ = unsafe { com_add_ref(this) };
        // SAFETY: `ppv` non-null writable 8 byte.
        unsafe { ppv.write_unaligned(this.cast::<c_void>()) };
        S_OK
    } else {
        E_NOINTERFACE
    }
}

/// define_com_iunknown - Membangkitkan fungsi `extern "win64"` `QueryInterface`, `AddRef`, dan `Release`.
macro_rules! define_com_iunknown {
    ($obj:ty, $qi:ident, $add:ident, $rel:ident, [$($iid:expr),+ $(,)?]) => {
        pub(super) extern "win64" fn $qi(
            this: *mut $obj,
            riid: *const windows_runtime::core::com_types::GuidLayout,
            ppv: *mut *mut u8,
        ) -> u32 {
            // SAFETY: Pointer COM diteruskan langsung ke `com_query_interface` yang melakukan null-check.
            unsafe {
                crate::win32::ole::com_base::com_query_interface(
                    this,
                    riid,
                    ppv.cast::<*mut core::ffi::c_void>(),
                    &[$($iid),+],
                )
            }
        }
        pub(super) extern "win64" fn $add(this: *mut $obj) -> u32 {
            // SAFETY: `this` berasal dari `Box::into_raw` dan divalidasi null oleh `com_add_ref`.
            unsafe { crate::win32::ole::com_base::com_add_ref(this) }
        }
        pub(super) extern "win64" fn $rel(this: *mut $obj) -> u32 {
            // SAFETY: `this` berasal dari `Box::into_raw` dan divalidasi null oleh `com_release`.
            unsafe { crate::win32::ole::com_base::com_release(this) }
        }
    };
    (raw_ptr $obj:ty, $qi:ident, $add:ident, $rel:ident, [$($iid:expr),+ $(,)?]) => {
        pub(super) extern "win64" fn $qi(
            this: *mut $obj,
            riid: *const u8,
            ppv: *mut *mut core::ffi::c_void,
        ) -> u32 {
            // SAFETY: Pointer COM diteruskan langsung ke `com_query_interface` yang membaca `GuidLayout` unaligned.
            unsafe {
                crate::win32::ole::com_base::com_query_interface(
                    this,
                    riid.cast::<windows_runtime::core::com_types::GuidLayout>(),
                    ppv,
                    &[$($iid),+],
                )
            }
        }
        pub(super) extern "win64" fn $add(this: *mut $obj) -> u32 {
            // SAFETY: `this` berasal dari `Box::into_raw` dan divalidasi null oleh `com_add_ref`.
            unsafe { crate::win32::ole::com_base::com_add_ref(this) }
        }
        pub(super) extern "win64" fn $rel(this: *mut $obj) -> u32 {
            // SAFETY: `this` berasal dari `Box::into_raw` dan divalidasi null oleh `com_release`.
            unsafe { crate::win32::ole::com_base::com_release(this) }
        }
    };
}

pub(crate) use define_com_iunknown;

#[cfg(test)]
#[path = "com_base_tests.rs"]
mod tests;
