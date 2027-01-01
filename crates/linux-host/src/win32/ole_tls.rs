// Copyright (c) budicuy by dolphin developer 2026
//! State TLS COM/WinRT (`TEB->ReservedForOle` / `gs:[0x1758]`) selaras layout Wine `dlls/combase/combase_private.h`.

extern crate alloc;

use alloc::boxed::Box;

/// `S_OK`.
pub const S_OK: u32 = 0;
/// `S_FALSE`.
pub const S_FALSE: u32 = 1;
/// `RPC_E_CHANGED_MODE`.
pub const RPC_E_CHANGED_MODE: u32 = 0x8001_0106;
/// `CO_E_NOTINITIALIZED`.
pub const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;
/// `E_INVALIDARG`.
pub const E_INVALIDARG: u32 = 0x8007_0057;
/// `COINIT_APARTMENTTHREADED`.
pub const COINIT_APARTMENTTHREADED: u32 = 0x2;

const OLETLS_DISABLE_OLE1DDE: u32 = 0x40;
const OLETLS_APARTMENTTHREADED: u32 = 0x80;
const OLETLS_MULTITHREADED: u32 = 0x100;

/// Layout `struct tlsdata` (`TEB->ReservedForOle` / `gs:[0x1758]`) kompatibel Wine/Windows x86-64.
/// Chromium `base::win::GetComApartmentType()` membaca `flags` langsung pada offset `+0x14`.
#[repr(C)]
struct OleTlsData {
    apt: u64,
    errorinfo: u64,
    thread_seqid: u32,
    flags: u32,
    unknown0: u64,
    inits: u32,
    ole_inits: u32,
    _rest: [u8; 0x160 - 0x28],
}

const _: () = assert!(core::mem::offset_of!(OleTlsData, flags) == 0x14);
const _: () = assert!(core::mem::offset_of!(OleTlsData, inits) == 0x20);

fn current_teb_ctx() -> Option<*mut crate::runtime::thread::ThreadContext> {
    // SAFETY: `current_thread_context` mengembalikan `None` bila `GS` belum terpasang.
    unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
}

/// co_initialize_ex - Menginisialisasi COM apartment pada `TEB->ReservedForOle` thread aktif.
pub fn co_initialize_ex(coinit: u32) -> u32 {
    let want_sta = (coinit & COINIT_APARTMENTTHREADED) != 0;
    let Some(ctx_ptr) = current_teb_ctx() else {
        return S_OK;
    };
    // SAFETY: `ctx_ptr` valid selama thread aktif dan eksklusif untuk thread ini.
    let existing = unsafe { (*ctx_ptr).get_reserved_for_ole() };
    if existing != 0 {
        let tls_ptr = core::ptr::with_exposed_provenance_mut::<OleTlsData>(
            usize::try_from(existing).unwrap_or(0),
        );
        // SAFETY: `tls_ptr` berasal dari `Box::into_raw(Box<OleTlsData>)` milik thread ini.
        unsafe {
            let is_sta = ((*tls_ptr).flags & OLETLS_APARTMENTTHREADED) != 0;
            if is_sta != want_sta {
                return RPC_E_CHANGED_MODE;
            }
            (*tls_ptr).inits = (*tls_ptr).inits.saturating_add(1);
        }
        return S_FALSE;
    }
    let flags = if want_sta {
        OLETLS_APARTMENTTHREADED
    } else {
        OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE
    };
    let tls = Box::new(OleTlsData {
        apt: 0,
        errorinfo: 0,
        thread_seqid: 0,
        flags,
        unknown0: 0,
        inits: 1,
        ole_inits: 0,
        _rest: [0u8; 0x160 - 0x28],
    });
    let raw = u64::try_from(Box::into_raw(tls).expose_provenance()).unwrap_or(0);
    // SAFETY: `ctx_ptr` valid dan eksklusif milik thread ini.
    unsafe { (*ctx_ptr).set_reserved_for_ole(raw) };
    S_OK
}

/// co_uninitialize - Menurunkan refcount COM apartment dan membersihkan `TEB->ReservedForOle` saat mencapai 0.
pub fn co_uninitialize() {
    let Some(ctx_ptr) = current_teb_ctx() else {
        return;
    };
    // SAFETY: `ctx_ptr` valid selama thread aktif.
    let existing = unsafe { (*ctx_ptr).get_reserved_for_ole() };
    if existing == 0 {
        return;
    }
    let tls_ptr = core::ptr::with_exposed_provenance_mut::<OleTlsData>(
        usize::try_from(existing).unwrap_or(0),
    );
    // SAFETY: `tls_ptr` berasal dari `Box::into_raw(Box<OleTlsData>)` milik thread ini.
    unsafe {
        if (*tls_ptr).inits > 1 {
            (*tls_ptr).inits -= 1;
            return;
        }
        (*ctx_ptr).set_reserved_for_ole(0);
        drop(Box::from_raw(tls_ptr));
    }
}

/// ro_initialize - Menginisialisasi WinRT apartment (`RO_INIT_SINGLETHREADED=0`, `RO_INIT_MULTITHREADED=1`).
pub fn ro_initialize(init_type: u32) -> u32 {
    let coinit = match init_type {
        0 => COINIT_APARTMENTTHREADED,
        1 => 0,
        _ => return E_INVALIDARG,
    };
    co_initialize_ex(coinit)
}

/// co_get_apartment_type - Membaca tipe COM apartment aktif dari `TEB->ReservedForOle`.
/// # Safety
/// Bila non-null, `apt_type_out` dan `apt_qualifier_out` wajib writable sepanjang 4 byte.
pub unsafe fn co_get_apartment_type(apt_type_out: *mut i32, apt_qualifier_out: *mut u32) -> u32 {
    let Some(ctx_ptr) = current_teb_ctx() else {
        return CO_E_NOTINITIALIZED;
    };
    // SAFETY: `ctx_ptr` valid selama thread aktif.
    let existing = unsafe { (*ctx_ptr).get_reserved_for_ole() };
    if existing == 0 {
        return CO_E_NOTINITIALIZED;
    }
    let tls_ptr = core::ptr::with_exposed_provenance::<OleTlsData>(
        usize::try_from(existing).unwrap_or(0),
    );
    // SAFETY: `tls_ptr` valid milik thread ini.
    let flags = unsafe { (*tls_ptr).flags };
    if !apt_qualifier_out.is_null() {
        // SAFETY: Pemanggil `CoGetApartmentType` menjamin pointer 4-byte writable.
        unsafe { apt_qualifier_out.write_unaligned(0) };
    }
    if !apt_type_out.is_null() {
        let ty = if (flags & OLETLS_APARTMENTTHREADED) != 0 {
            0 // APTTYPE_STA
        } else if (flags & OLETLS_MULTITHREADED) != 0 {
            1 // APTTYPE_MTA
        } else {
            -1 // APTTYPE_CURRENT
        };
        // SAFETY: Pemanggil `CoGetApartmentType` menjamin pointer 4-byte writable.
        unsafe { apt_type_out.write_unaligned(ty) };
    }
    S_OK
}
