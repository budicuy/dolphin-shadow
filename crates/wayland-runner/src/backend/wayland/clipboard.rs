// Copyright (c) budicuy by dolphin developer 2026
//! Penanganan clipboard `wl_data_offer` dan `wl_data_device` Wayland.

use super::*;
use core::ffi::{CStr, c_char, c_void};

use crate::backend::wayland::protocol::{
    WL_DATA_OFFER_DESTROY, WL_MARSHAL_FLAG_DESTROY,
    WlDataDeviceListener, WlDataOfferListener,
};


pub(super) fn destroy_data_offer(globals: &RegistryGlobals, offer: *mut c_void) {
    if offer.is_null() {
        return;
    }
    // SAFETY: `offer` adalah proxy `wl_data_offer` valid milik klien ini.
    unsafe {
        let ver = (globals.proxy_get_version)(offer);
        let _ = (globals.proxy_marshal_array_flags)(
            offer,
            WL_DATA_OFFER_DESTROY,
            core::ptr::null(),
            ver,
            WL_MARSHAL_FLAG_DESTROY,
            core::ptr::null_mut(),
        );
    }
}

pub(super) unsafe extern "C" fn on_data_offer_mime(
    data: *mut c_void,
    offer: *mut c_void,
    mime_type: *const c_char,
) {
    if data.is_null() || offer.is_null() || mime_type.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` dan `mime_type` C-string dari `libwayland-client`.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    // SAFETY: `mime_type` dijamin null-terminated oleh `libwayland-client`.
    let bytes = unsafe { CStr::from_ptr(mime_type) }.to_bytes();
    let candidate: Option<(u8, &'static CStr)> = match bytes {
        b"text/plain;charset=utf-8" => Some((3, c"text/plain;charset=utf-8")),
        b"UTF8_STRING" => Some((2, c"UTF8_STRING")),
        b"text/plain" => Some((1, c"text/plain")),
        _ => None,
    };
    let Some((rank, chosen)) = candidate else {
        return;
    };
    if let Some(slot) = globals.pending_offers.iter_mut().find(|p| p.offer == offer)
        && rank > slot.mime_rank
    {
        slot.mime_rank = rank;
        slot.mime = Some(chosen);
    }
}

pub(super) unsafe extern "C" fn on_data_offer_source_actions(
    _data: *mut c_void,
    _offer: *mut c_void,
    _actions: u32,
) {
}

pub(super) unsafe extern "C" fn on_data_offer_action(
    _data: *mut c_void,
    _offer: *mut c_void,
    _action: u32,
) {
}

pub(super) static DATA_OFFER_LISTENER: WlDataOfferListener = WlDataOfferListener {
    offer: on_data_offer_mime,
    source_actions: on_data_offer_source_actions,
    action: on_data_offer_action,
};

pub(super) unsafe extern "C" fn on_data_device_offer(
    data: *mut c_void,
    _dev: *mut c_void,
    offer: *mut c_void,
) {
    if data.is_null() || offer.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    // SAFETY: `DATA_OFFER_LISTENER` hidup `'static` dengan ABI v1..=v3.
    let _ = unsafe {
        (globals.proxy_add_listener)(
            offer,
            core::ptr::from_ref(&DATA_OFFER_LISTENER).cast(),
            data,
        )
    };
    globals.pending_offers.push(PendingDataOffer {
        offer,
        mime_rank: 0,
        mime: None,
    });
}

pub(super) unsafe extern "C" fn on_data_device_enter(
    data: *mut c_void,
    _dev: *mut c_void,
    _serial: u32,
    _surface: *mut c_void,
    _x: i32,
    _y: i32,
    offer: *mut c_void,
) {
    if data.is_null() || offer.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    if let Some(pos) = globals.pending_offers.iter().position(|p| p.offer == offer) {
        globals.pending_offers.swap_remove(pos);
    }
    if offer != globals.selection_offer {
        destroy_data_offer(globals, offer);
    }
}

pub(super) unsafe extern "C" fn on_data_device_leave(_data: *mut c_void, _dev: *mut c_void) {}
pub(super) unsafe extern "C" fn on_data_device_motion(
    _data: *mut c_void,
    _dev: *mut c_void,
    _time: u32,
    _x: i32,
    _y: i32,
) {
}
pub(super) unsafe extern "C" fn on_data_device_drop(_data: *mut c_void, _dev: *mut c_void) {}

pub(super) unsafe extern "C" fn on_data_device_selection(
    data: *mut c_void,
    _dev: *mut c_void,
    offer: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    if !globals.selection_offer.is_null() && globals.selection_offer != offer {
        destroy_data_offer(globals, globals.selection_offer);
    }
    if offer.is_null() {
        globals.selection_offer = core::ptr::null_mut();
        globals.selection_mime = None;
        globals.selection_dirty = false;
        return;
    }
    let mime = globals
        .pending_offers
        .iter()
        .position(|p| p.offer == offer)
        .and_then(|pos| globals.pending_offers.swap_remove(pos).mime);
    globals.selection_offer = offer;
    globals.selection_mime = mime;
    globals.selection_dirty = mime.is_some();
    // Bersihkan offer tertinggal yang tak dipakai agar tidak menumpuk.
    while globals.pending_offers.len() > 8 {
        if let Some(old) = globals.pending_offers.first().copied() {
            globals.pending_offers.remove(0);
            if old.offer != globals.selection_offer {
                destroy_data_offer(globals, old.offer);
            }
        }
    }
}

pub(super) static DATA_DEVICE_LISTENER: WlDataDeviceListener = WlDataDeviceListener {
    data_offer: on_data_device_offer,
    enter: on_data_device_enter,
    leave: on_data_device_leave,
    motion: on_data_device_motion,
    drop_ev: on_data_device_drop,
    selection: on_data_device_selection,
};

