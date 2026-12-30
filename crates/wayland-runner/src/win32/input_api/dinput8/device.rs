// Copyright (c) budicuy by dolphin developer 2026
//! `IDirectInputDevice8A/W` vtable, akuisisi, polling, dan `DirectInput8Create`.

use super::*;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::input::hid_gamepad::{
    DiDevCapsLayout, DiJoyState2Layout, DiJoyStateLayout, DiMouseState2Layout,
    DiMouseStateLayout, assign_universal_hid_ids, format_hid_device_path,
    project_dinput_joystate, project_dinput_joystate2, validate_dinput_instance_size,
};

use crate::backend::input::evdev::global_evdev_hub;
use crate::win32::user32::snapshot_dinput_mouse_keyboard;

pub(super) extern "win64" fn dev_query_interface(
    this: *mut DirectInputDevice8Obj,
    riid: *const u8,
    ppv: *mut *mut c_void,
) -> u32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    if this.is_null() || riid.is_null() {
        // SAFETY: `ppv` non-null writable 8 byte.
        unsafe { ppv.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    // SAFETY: `riid` readable 16 byte.
    let iid = unsafe { riid.cast::<[u8; 16]>().read_unaligned() };
    if iid == IID_IUNKNOWN
        || iid == IID_IDIRECTINPUTDEVICE8A
        || iid == IID_IDIRECTINPUTDEVICE8W
    {
        // SAFETY: `this` valid `DirectInputDevice8Obj`.
        unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed) };
        // SAFETY: `ppv` non-null writable 8 byte.
        unsafe { ppv.write(this.cast::<c_void>()) };
        DI_OK
    } else {
        // SAFETY: `ppv` non-null writable 8 byte.
        unsafe { ppv.write(core::ptr::null_mut()) };
        E_NOINTERFACE
    }
}

pub(super) extern "win64" fn dev_add_ref(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed).saturating_add(1) }
}

pub(super) extern "win64" fn dev_release(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` dialokasikan dengan `Box::into_raw`.
    let prev = unsafe { (*this).ref_count.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Referensi terakhir dilepas; lepaskan exclusive mouse jika masih aktif.
        let boxed = unsafe { Box::from_raw(this) };
        boxed.release_exclusive_if_mouse();
        drop(boxed);
        return 0;
    }
    prev.saturating_sub(1)
}

pub(super) extern "win64" fn dev_get_capabilities(
    this: *mut DirectInputDevice8Obj,
    caps_out: *mut DiDevCapsLayout,
) -> u32 {
    if this.is_null() || caps_out.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `caps_out` non-null readable/writable 44 byte.
    let sz = unsafe { (*caps_out).dw_size };
    if sz < 44 {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let kind = unsafe { (*this).kind };
    let (dev_type, axes, buttons, povs) = match kind {
        DeviceKind::Mouse => (DI8DEVTYPE_MOUSE, 3, 8, 0),
        DeviceKind::Keyboard => (DI8DEVTYPE_KEYBOARD, 0, 128, 0),
        DeviceKind::Gamepad(_) => (DI8DEVTYPE_GAMEPAD, 6, 16, 1),
    };
    let caps = DiDevCapsLayout {
        dw_size: 44,
        dw_flags: DIDC_ATTACHED | DIDC_EMULATED,
        dw_dev_type: dev_type,
        dw_axes: axes,
        dw_buttons: buttons,
        dw_povs: povs,
        ..DiDevCapsLayout::default()
    };
    // SAFETY: `caps_out` writable 44 byte.
    unsafe { caps_out.write_unaligned(caps) };
    DI_OK
}

pub(super) extern "win64" fn dev_enum_objects(
    this: *mut DirectInputDevice8Obj,
    cb_ptr: *const c_void,
    pv_ref: *mut c_void,
    flags: u32,
) -> u32 {
    if this.is_null() || cb_ptr.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let (kind, is_wide) = unsafe { ((*this).kind, (*this).is_wide) };
    let objects = snapshot_device_objects(kind);
    // SAFETY: Kontrak `IDirectInputDevice8::EnumObjects` menjamin `cb_ptr` ber-ABI `extern "win64" fn(*const u8, *mut c_void) -> i32`.
    let cb: extern "win64" fn(*const u8, *mut c_void) -> i32 =
        unsafe { core::mem::transmute(cb_ptr) };
    for (guid_type, dw_ofs, dw_type, name) in objects {
        if flags != DIDFT_ALL && (flags & dw_type) == 0 {
            continue;
        }
        let cont = if is_wide {
            let mut tsz_name = [0u16; 260];
            fill_wide_name(&mut tsz_name, name);
            let inst = DiDeviceObjectInstanceWLayout {
                dw_size: 576,
                guid_type,
                dw_ofs,
                dw_type,
                dw_flags: 0,
                tsz_name,
                dw_ff_max_force: 0,
                dw_ff_force_resolution: 0,
                w_collection_number: 0,
                w_designator_index: 0,
                w_usage_page: 0,
                w_usage: 0,
                dw_dimension: 0,
                w_exponent: 0,
                w_report_id: 0,
            };
            cb(core::ptr::from_ref(&inst).cast::<u8>(), pv_ref)
        } else {
            let mut tsz_name = [0u8; 260];
            fill_ansi_name(&mut tsz_name, name);
            let inst = DiDeviceObjectInstanceALayout {
                dw_size: 316,
                guid_type,
                dw_ofs,
                dw_type,
                dw_flags: 0,
                tsz_name,
                dw_ff_max_force: 0,
                dw_ff_force_resolution: 0,
                w_collection_number: 0,
                w_designator_index: 0,
                w_usage_page: 0,
                w_usage: 0,
                dw_dimension: 0,
                w_exponent: 0,
                w_report_id: 0,
            };
            cb(core::ptr::from_ref(&inst).cast::<u8>(), pv_ref)
        };
        if cont == DIENUM_STOP {
            break;
        }
    }
    DI_OK
}

pub(super) extern "win64" fn dev_get_property(
    this: *mut DirectInputDevice8Obj,
    rguid_prop: usize,
    pdiph: *mut DiPropHeaderLayout,
) -> u32 {
    if this.is_null() || pdiph.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    match rguid_prop {
        DIPROP_RANGE => {
            if !validate_prop_header(pdiph, 24) {
                return DIERR_INVALIDPARAM;
            }
            let props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            let out = pdiph.cast::<DiPropRangeLayout>();
            // SAFETY: `validate_prop_header` memverifikasi `dw_size >= 24` dan `dw_header_size == 16`.
            unsafe {
                (*out).l_min = props.range_min;
                (*out).l_max = props.range_max;
            }
            DI_OK
        }
        DIPROP_DEADZONE => {
            if !validate_prop_header(pdiph, 20) {
                return DIERR_INVALIDPARAM;
            }
            let props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            let out = pdiph.cast::<DiPropDwordLayout>();
            // SAFETY: `validate_prop_header` memverifikasi `dw_size >= 20` dan `dw_header_size == 16`.
            unsafe { (*out).dw_data = props.deadzone_10k };
            DI_OK
        }
        DIPROP_VIDPID => {
            if !validate_prop_header(pdiph, 20) {
                return DIERR_INVALIDPARAM;
            }
            let (vid, pid) = match dev.kind {
                DeviceKind::Gamepad(slot) => {
                    let (v, p, _) = assign_universal_hid_ids(slot);
                    (v, p)
                }
                _ => (0, 0),
            };
            let out = pdiph.cast::<DiPropDwordLayout>();
            // SAFETY: `validate_prop_header` memverifikasi `dw_size >= 20` dan `dw_header_size == 16`.
            unsafe { (*out).dw_data = (u32::from(pid) << 16) | u32::from(vid) };
            DI_OK
        }
        DIPROP_GUIDANDPATH => {
            if !validate_prop_header(pdiph, 552) {
                return DIERR_INVALIDPARAM;
            }
            let DeviceKind::Gamepad(slot) = dev.kind else {
                return DIERR_OBJECTNOTFOUND;
            };
            let mut pbuf = [0u8; 128];
            let n = format_hid_device_path(slot, &mut pbuf);
            let path_str = core::str::from_utf8(&pbuf[..n]).unwrap_or("");
            let out = pdiph.cast::<DiPropGuidAndPathLayout>();
            // SAFETY: `validate_prop_header` memverifikasi `dw_size >= 552` dan `dw_header_size == 16`.
            unsafe {
                (*out).guid_class = windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID;
                fill_wide_name(&mut (*out).wsz_path, path_str);
            }
            DI_OK
        }
        _ => DIERR_UNSUPPORTED,
    }
}

pub(super) extern "win64" fn dev_set_property(
    this: *mut DirectInputDevice8Obj,
    rguid_prop: usize,
    pdiph: *const DiPropHeaderLayout,
) -> u32 {
    if this.is_null() || pdiph.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    match rguid_prop {
        DIPROP_RANGE => {
            if !validate_prop_header(pdiph, 24) {
                return DIERR_INVALIDPARAM;
            }
            // SAFETY: `validate_prop_header` memverifikasi `dw_size >= 24` dan `dw_header_size == 16`.
            let r = unsafe { &*pdiph.cast::<DiPropRangeLayout>() };
            if r.l_max < r.l_min {
                return DIERR_INVALIDPARAM;
            }
            let mut props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            props.range_min = r.l_min;
            props.range_max = r.l_max;
            DI_OK
        }
        DIPROP_DEADZONE => {
            if !validate_prop_header(pdiph, 20) {
                return DIERR_INVALIDPARAM;
            }
            // SAFETY: `validate_prop_header` memverifikasi `dw_size >= 20` dan `dw_header_size == 16`.
            let d = unsafe { &*pdiph.cast::<DiPropDwordLayout>() };
            if d.dw_data > 10_000 {
                return DIERR_INVALIDPARAM;
            }
            let mut props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            props.deadzone_10k = d.dw_data;
            DI_OK
        }
        _ => DI_OK,
    }
}

pub(super) extern "win64" fn dev_acquire(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    dev.acquired.store(true, Ordering::Release);
    dev.acquire_exclusive_if_mouse();
    DI_OK
}

pub(super) extern "win64" fn dev_unacquire(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    dev.acquired.store(false, Ordering::Release);
    dev.release_exclusive_if_mouse();
    DI_OK
}

pub(super) extern "win64" fn dev_get_device_state(
    this: *mut DirectInputDevice8Obj,
    cb_data: u32,
    lpv_data: *mut u8,
) -> u32 {
    if this.is_null() || lpv_data.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    if !dev.acquired.load(Ordering::Acquire) {
        return DIERR_NOTACQUIRED;
    }
    match dev.kind {
        DeviceKind::Mouse => {
            let snap = snapshot_dinput_mouse_keyboard();
            if cb_data == 16 {
                let mut btns = [0u8; 4];
                btns.copy_from_slice(&snap.mouse_buttons[..4]);
                let st = DiMouseStateLayout {
                    l_x: snap.mouse_dx,
                    l_y: snap.mouse_dy,
                    l_z: snap.mouse_wheel,
                    rgb_buttons: btns,
                };
                // SAFETY: `lpv_data` writable 16 byte.
                unsafe { lpv_data.cast::<DiMouseStateLayout>().write_unaligned(st) };
                DI_OK
            } else if cb_data == 20 {
                let st = DiMouseState2Layout {
                    l_x: snap.mouse_dx,
                    l_y: snap.mouse_dy,
                    l_z: snap.mouse_wheel,
                    rgb_buttons: snap.mouse_buttons,
                };
                // SAFETY: `lpv_data` writable 20 byte.
                unsafe { lpv_data.cast::<DiMouseState2Layout>().write_unaligned(st) };
                DI_OK
            } else {
                DIERR_INVALIDPARAM
            }
        }
        DeviceKind::Keyboard => {
            if cb_data != 256 {
                return DIERR_INVALIDPARAM;
            }
            let snap = snapshot_dinput_mouse_keyboard();
            // SAFETY: `lpv_data` writable 256 byte.
            unsafe { core::ptr::copy_nonoverlapping(snap.dik_keys.as_ptr(), lpv_data, 256) };
            DI_OK
        }
        DeviceKind::Gamepad(slot) => {
            let props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            let (rmin, rmax, dz) = (props.range_min, props.range_max, props.deadzone_10k);
            drop(props);
            let snap = global_evdev_hub()
                .lock()
                .ok()
                .and_then(|mut h| h.snapshot_slot(slot))
                .unwrap_or_else(|| windows_runtime::input::hid_gamepad::CanonicalGamepadState::neutral(slot));
            if cb_data == 80 {
                let st = project_dinput_joystate(&snap, rmin, rmax, dz);
                // SAFETY: `lpv_data` writable 80 byte.
                unsafe { lpv_data.cast::<DiJoyStateLayout>().write_unaligned(st) };
                DI_OK
            } else if cb_data == 272 {
                let st = project_dinput_joystate2(&snap, rmin, rmax, dz);
                // SAFETY: `lpv_data` writable 272 byte.
                unsafe { lpv_data.cast::<DiJoyState2Layout>().write_unaligned(st) };
                DI_OK
            } else {
                DIERR_INVALIDPARAM
            }
        }
    }
}

pub(super) extern "win64" fn dev_get_device_data(
    this: *mut DirectInputDevice8Obj,
    _cb_object_data: u32,
    _rgdod: *mut u8,
    pdw_in_out: *mut u32,
    _dw_flags: u32,
) -> u32 {
    if this.is_null() || pdw_in_out.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `pdw_in_out` writable 4 byte.
    unsafe { pdw_in_out.write_unaligned(0) };
    DI_OK
}

pub(super) extern "win64" fn dev_set_data_format(_this: *mut DirectInputDevice8Obj, _df: *const u8) -> u32 {
    DI_OK
}

pub(super) extern "win64" fn dev_set_event_notification(_this: *mut DirectInputDevice8Obj, _hevt: u64) -> u32 {
    DI_OK
}

pub(super) extern "win64" fn dev_set_cooperative_level(
    this: *mut DirectInputDevice8Obj,
    _hwnd: u64,
    dw_flags: u32,
) -> u32 {
    if this.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    let is_excl = (dw_flags & DISCL_EXCLUSIVE) != 0;
    dev.exclusive.store(is_excl, Ordering::Release);
    if dev.kind == DeviceKind::Mouse {
        if is_excl && dev.acquired.load(Ordering::Acquire) {
            dev.acquire_exclusive_if_mouse();
        } else {
            dev.release_exclusive_if_mouse();
        }
    }
    DI_OK
}

pub(super) extern "win64" fn dev_get_object_info(
    _this: *mut DirectInputDevice8Obj,
    _obj_info: *mut u8,
    _dw_obj: u32,
    _dw_how: u32,
) -> u32 {
    DIERR_OBJECTNOTFOUND
}

pub(super) extern "win64" fn dev_get_device_info(this: *mut DirectInputDevice8Obj, pdidi: *mut u8) -> u32 {
    if this.is_null() || pdidi.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `pdidi` non-null readable 4 byte (`dwSize`).
    let dw_size = unsafe { pdidi.cast::<u32>().read_unaligned() };
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    if !validate_dinput_instance_size(dw_size, dev.is_wide) {
        return DIERR_INVALIDPARAM;
    }
    let name = device_name_for_kind(dev.kind);
    let copy_len = usize::try_from(dw_size).unwrap_or(0);
    if dev.is_wide {
        let mut inst = build_instance_w(dev.kind, &name);
        inst.dw_size = dw_size;
        // SAFETY: `pdidi` writable sepanjang `dw_size <= size_of::<DiDeviceInstanceWLayout>()`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::from_ref(&inst).cast::<u8>(),
                pdidi,
                copy_len,
            );
        }
    } else {
        let mut inst = build_instance_a(dev.kind, &name);
        inst.dw_size = dw_size;
        // SAFETY: `pdidi` writable sepanjang `dw_size <= size_of::<DiDeviceInstanceALayout>()`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::from_ref(&inst).cast::<u8>(),
                pdidi,
                copy_len,
            );
        }
    }
    DI_OK
}

pub(super) extern "win64" fn dev_run_control_panel(_this: *mut DirectInputDevice8Obj, _hwnd: u64, _flags: u32) -> u32 {
    DI_OK
}

pub(super) extern "win64" fn dev_initialize(
    _this: *mut DirectInputDevice8Obj,
    _hinst: u64,
    _ver: u32,
    _rguid: *const u8,
) -> u32 {
    DI_OK
}

pub(super) extern "win64" fn dev_poll(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    if !dev.acquired.load(Ordering::Acquire) {
        return DIERR_NOTACQUIRED;
    }
    if matches!(dev.kind, DeviceKind::Gamepad(_))
        && let Ok(mut hub) = global_evdev_hub().lock()
    {
        hub.poll_all();
    }
    DI_OK
}

pub(super) extern "win64" fn dev_ret_unsupported(_this: *mut DirectInputDevice8Obj) -> u32 {
    DIERR_UNSUPPORTED
}

pub(super) static DIDEVICE8_VTBL: DirectInputDevice8Vtbl = DirectInputDevice8Vtbl {
    slots: [
        dev_query_interface as *const (),        // 0
        dev_add_ref as *const (),                // 1
        dev_release as *const (),                // 2
        dev_get_capabilities as *const (),       // 3
        dev_enum_objects as *const (),           // 4
        dev_get_property as *const (),           // 5
        dev_set_property as *const (),           // 6
        dev_acquire as *const (),                // 7
        dev_unacquire as *const (),              // 8
        dev_get_device_state as *const (),       // 9
        dev_get_device_data as *const (),        // 10
        dev_set_data_format as *const (),        // 11
        dev_set_event_notification as *const (), // 12
        dev_set_cooperative_level as *const (),  // 13
        dev_get_object_info as *const (),        // 14
        dev_get_device_info as *const (),        // 15
        dev_run_control_panel as *const (),      // 16
        dev_initialize as *const (),             // 17
        dev_ret_unsupported as *const (),        // 18 CreateEffect
        dev_ret_unsupported as *const (),        // 19 EnumEffects
        dev_ret_unsupported as *const (),        // 20 GetEffectInfo
        dev_ret_unsupported as *const (),        // 21 GetForceFeedbackState
        dev_ret_unsupported as *const (),        // 22 SendForceFeedbackCommand
        dev_ret_unsupported as *const (),        // 23 EnumCreatedEffectObjects
        dev_ret_unsupported as *const (),        // 24 Escape
        dev_poll as *const (),                   // 25 Poll
        dev_ret_unsupported as *const (),        // 26 SendDeviceData
        dev_ret_unsupported as *const (),        // 27 EnumEffectsInFile
        dev_ret_unsupported as *const (),        // 28 WriteEffectToFile
        dev_ret_unsupported as *const (),        // 29 BuildActionMap
        dev_ret_unsupported as *const (),        // 30 SetActionMap
        dev_ret_unsupported as *const (),        // 31 GetImageInfo
    ],
};

pub(super) extern "win64" fn direct_input8_create(
    _hinst: u64,
    _dw_version: u32,
    riidltf: *const u8,
    ppv_out: *mut *mut c_void,
    _punk_outer: u64,
) -> u32 {
    if ppv_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `ppv_out` non-null writable 8 byte.
    unsafe { ppv_out.write(core::ptr::null_mut()) };
    if riidltf.is_null() {
        return E_NOINTERFACE;
    }
    // SAFETY: `riidltf` non-null readable 16 byte.
    let iid = unsafe { riidltf.cast::<[u8; 16]>().read_unaligned() };
    let is_wide = if iid == IID_IDIRECTINPUT8W {
        true
    } else if iid == IID_IDIRECTINPUT8A {
        false
    } else {
        return E_NOINTERFACE;
    };
    let obj = Box::into_raw(Box::new(DirectInput8Obj {
        vtbl: &raw const DI8_VTBL,
        ref_count: AtomicU32::new(1),
        is_wide,
    }));
    // SAFETY: `ppv_out` non-null writable 8 byte.
    unsafe { ppv_out.write(obj.cast::<c_void>()) };
    DI_OK
}

/// resolve_dinput8_symbol - Resolver modul builtin `dinput8.dll`.
pub fn resolve_dinput8_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("DirectInput8Create") = lookup else {
        return None;
    };
    let addr = (direct_input8_create as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

