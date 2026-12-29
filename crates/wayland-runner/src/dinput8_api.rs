// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `dinput8.dll`: COM vtable penuh `IDirectInput8{A,W}` (11 slot) & `IDirectInputDevice8{A,W}` (32 slot).

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::hid_gamepad::{
    DIDEVICEINSTANCEA_SIZE, DIDEVICEINSTANCEW_SIZE, DiDevCapsLayout, DiDeviceInstanceALayout,
    DiDeviceInstanceWLayout, DiJoyState2Layout, DiJoyStateLayout, DiMouseState2Layout,
    DiMouseStateLayout, MAX_GAMEPAD_SLOTS, assign_universal_hid_ids, format_hid_device_path,
    project_dinput_joystate, project_dinput_joystate2, validate_dinput_instance_size,
};
use windows_runtime::nt_types::ModuleHandle;

use crate::evdev_hub::global_evdev_hub;
use crate::user32_api::{set_directinput_mouse_exclusive, snapshot_dinput_mouse_keyboard};

/// Handle sintetis modul builtin `dinput8.dll` (dibagikan dengan `linux-host::os_wave5a`).
pub const BUILTIN_DINPUT8_HANDLE: ModuleHandle = linux_host::os_wave5a::BUILTIN_DINPUT8_HANDLE;

const DI_OK: u32 = 0;
const S_FALSE: u32 = 1;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const DIERR_INVALIDPARAM: u32 = 0x8007_0057;
const DIERR_UNSUPPORTED: u32 = 0x8000_4001;
const DIERR_DEVICENOTREG: u32 = 0x8004_0154;
const DIERR_NOTACQUIRED: u32 = 0x8007_000C;
const DIERR_OBJECTNOTFOUND: u32 = 0x8004_0104;

const DISCL_EXCLUSIVE: u32 = 0x0000_0001;
const DIENUM_STOP: i32 = 0;
const DIENUM_CONTINUE: i32 = 1;

const DI8DEVCLASS_ALL: u32 = 0;
const DI8DEVCLASS_POINTER: u32 = 2;
const DI8DEVCLASS_KEYBOARD: u32 = 3;
const DI8DEVCLASS_GAMECTRL: u32 = 4;

const DI8DEVTYPE_MOUSE: u32 = 0x12;
const DI8DEVTYPE_KEYBOARD: u32 = 0x13;
const DI8DEVTYPE_GAMEPAD: u32 = 0x15;
const DIDC_ATTACHED: u32 = 0x0000_0001;
const DIDC_EMULATED: u32 = 0x0000_0002;

const DIPROP_RANGE: usize = 4;
const DIPROP_DEADZONE: usize = 5;
const DIPROP_GUIDANDPATH: usize = 12;
const DIPROP_VIDPID: usize = 24;

const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_IDIRECTINPUT8A: [u8; 16] = [
    0x30, 0x80, 0x79, 0xBF, 0x3A, 0x48, 0xA2, 0x4D, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00,
];
const IID_IDIRECTINPUT8W: [u8; 16] = [
    0x31, 0x80, 0x79, 0xBF, 0x3A, 0x48, 0xA2, 0x4D, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00,
];
const GUID_SYSMOUSE: [u8; 16] = [
    0x60, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
const GUID_SYSKEYBOARD: [u8; 16] = [
    0x61, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];

fn gamepad_instance_guid(slot: usize) -> [u8; 16] {
    let tag = 0x4449_0000u32.saturating_add(u32::try_from(slot).unwrap_or(0)).to_le_bytes();
    [
        tag[0], tag[1], tag[2], tag[3], 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
        0x9B, 0x71,
    ]
}

fn gamepad_slot_from_guid(guid: [u8; 16]) -> Option<usize> {
    let tag = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let slot = tag.checked_sub(0x4449_0000)?;
    let idx = usize::try_from(slot).ok()?;
    (idx < MAX_GAMEPAD_SLOTS).then_some(idx)
}

#[repr(C)]
struct DiPropHeaderLayout {
    dw_size: u32,
    dw_header_size: u32,
    dw_obj: u32,
    dw_how: u32,
}

const _: () = assert!(core::mem::size_of::<DiPropHeaderLayout>() == 16);

#[repr(C)]
struct DiPropRangeLayout {
    diph: DiPropHeaderLayout,
    l_min: i32,
    l_max: i32,
}

const _: () = assert!(core::mem::size_of::<DiPropRangeLayout>() == 24);

#[repr(C)]
struct DiPropDwordLayout {
    diph: DiPropHeaderLayout,
    dw_data: u32,
}

const _: () = assert!(core::mem::size_of::<DiPropDwordLayout>() == 20);

#[repr(C)]
struct DiPropGuidAndPathLayout {
    diph: DiPropHeaderLayout,
    guid_class: [u8; 16],
    wsz_path: [u16; 260],
}

const _: () = assert!(core::mem::size_of::<DiPropGuidAndPathLayout>() == 552);

#[repr(C)]
struct DirectInput8Vtbl {
    slots: [*const (); 11],
}

// SAFETY: Seluruh slot `DirectInput8Vtbl` berisi pointer fungsi statis immutable.
unsafe impl Sync for DirectInput8Vtbl {}

#[repr(C)]
struct DirectInputDevice8Vtbl {
    slots: [*const (); 32],
}

// SAFETY: Seluruh slot `DirectInputDevice8Vtbl` berisi pointer fungsi statis immutable.
unsafe impl Sync for DirectInputDevice8Vtbl {}

#[repr(C)]
struct DirectInput8Obj {
    vtbl: *const DirectInput8Vtbl,
    ref_count: AtomicU32,
    is_wide: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceKind {
    Mouse,
    Keyboard,
    Gamepad(usize),
}

struct DeviceProps {
    range_min: i32,
    range_max: i32,
    deadzone_10k: u32,
}

impl Default for DeviceProps {
    fn default() -> Self {
        Self {
            range_min: 0,
            range_max: 65_535,
            deadzone_10k: 0,
        }
    }
}

#[repr(C)]
struct DirectInputDevice8Obj {
    vtbl: *const DirectInputDevice8Vtbl,
    ref_count: AtomicU32,
    is_wide: bool,
    kind: DeviceKind,
    acquired: AtomicBool,
    exclusive: AtomicBool,
    props: Mutex<DeviceProps>,
}

impl DirectInputDevice8Obj {
    fn release_exclusive_if_mouse(&self) {
        if self.kind == DeviceKind::Mouse && self.exclusive.swap(false, Ordering::AcqRel) {
            set_directinput_mouse_exclusive(false);
        }
    }
}

fn fill_wide_name(dst: &mut [u16; 260], name: &str) {
    let mut u16_buf = windows_runtime::utf8_to_utf16le(name);
    if u16_buf.len() >= dst.len() {
        u16_buf.truncate(dst.len() - 1);
    }
    dst[..u16_buf.len()].copy_from_slice(&u16_buf);
    dst[u16_buf.len()] = 0;
}

fn fill_ansi_name(dst: &mut [u8; 260], name: &str) {
    let bytes = name.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

fn build_instance_w(kind: DeviceKind, name: &str) -> DiDeviceInstanceWLayout {
    let (guid, dev_type, usage_page, usage) = match kind {
        DeviceKind::Mouse => (GUID_SYSMOUSE, DI8DEVTYPE_MOUSE, 0x01u16, 0x02u16),
        DeviceKind::Keyboard => (GUID_SYSKEYBOARD, DI8DEVTYPE_KEYBOARD, 0x01u16, 0x06u16),
        DeviceKind::Gamepad(slot) => (gamepad_instance_guid(slot), DI8DEVTYPE_GAMEPAD, 0x01, 0x05),
    };
    let mut inst = DiDeviceInstanceWLayout {
        dw_size: DIDEVICEINSTANCEW_SIZE,
        guid_instance: guid,
        guid_product: guid,
        dw_dev_type: dev_type,
        w_usage_page: usage_page,
        w_usage: usage,
        ..DiDeviceInstanceWLayout::default()
    };
    fill_wide_name(&mut inst.tsz_instance_name, name);
    fill_wide_name(&mut inst.tsz_product_name, name);
    inst
}

fn build_instance_a(kind: DeviceKind, name: &str) -> DiDeviceInstanceALayout {
    let (guid, dev_type, usage_page, usage) = match kind {
        DeviceKind::Mouse => (GUID_SYSMOUSE, DI8DEVTYPE_MOUSE, 0x01u16, 0x02u16),
        DeviceKind::Keyboard => (GUID_SYSKEYBOARD, DI8DEVTYPE_KEYBOARD, 0x01u16, 0x06u16),
        DeviceKind::Gamepad(slot) => (gamepad_instance_guid(slot), DI8DEVTYPE_GAMEPAD, 0x01, 0x05),
    };
    let mut inst = DiDeviceInstanceALayout {
        dw_size: DIDEVICEINSTANCEA_SIZE,
        guid_instance: guid,
        guid_product: guid,
        dw_dev_type: dev_type,
        w_usage_page: usage_page,
        w_usage: usage,
        ..DiDeviceInstanceALayout::default()
    };
    fill_ansi_name(&mut inst.tsz_instance_name, name);
    fill_ansi_name(&mut inst.tsz_product_name, name);
    inst
}

fn device_name_for_kind(kind: DeviceKind) -> String {
    match kind {
        DeviceKind::Mouse => "Mouse".to_string(),
        DeviceKind::Keyboard => "Keyboard".to_string(),
        DeviceKind::Gamepad(slot) => {
            let opt = global_evdev_hub()
                .lock()
                .ok()
                .and_then(|mut h| h.snapshot_slot(slot));
            if let Some(st) = opt {
                let end = st
                    .name_utf8
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(st.name_utf8.len());
                let s = String::from_utf8_lossy(&st.name_utf8[..end]).into_owned();
                if !s.is_empty() {
                    return s;
                }
            }
            format!("Standard Gamepad {slot}")
        }
    }
}

fn allocate_device(kind: DeviceKind, is_wide: bool) -> *mut DirectInputDevice8Obj {
    Box::into_raw(Box::new(DirectInputDevice8Obj {
        vtbl: &raw const DIDEVICE8_VTBL,
        ref_count: AtomicU32::new(1),
        is_wide,
        kind,
        acquired: AtomicBool::new(false),
        exclusive: AtomicBool::new(false),
        props: Mutex::new(DeviceProps::default()),
    }))
}

// --- IDirectInput8{A,W} COM methods (11 slot) ---

extern "win64" fn di8_query_interface(this: *mut DirectInput8Obj, riid: *const u8, ppv: *mut *mut c_void) -> u32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    if this.is_null() || riid.is_null() {
        // SAFETY: `ppv` non-null dan writable 8 byte.
        unsafe { ppv.write(core::ptr::null_mut()) };
        return E_NOINTERFACE;
    }
    // SAFETY: `riid` non-null dan readable 16 byte.
    let iid = unsafe { riid.cast::<[u8; 16]>().read_unaligned() };
    if iid == IID_IUNKNOWN || iid == IID_IDIRECTINPUT8A || iid == IID_IDIRECTINPUT8W {
        // SAFETY: `this` valid `DirectInput8Obj`.
        unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed) };
        // SAFETY: `ppv` non-null dan writable 8 byte.
        unsafe { ppv.write(this.cast::<c_void>()) };
        DI_OK
    } else {
        // SAFETY: `ppv` non-null dan writable 8 byte.
        unsafe { ppv.write(core::ptr::null_mut()) };
        E_NOINTERFACE
    }
}

extern "win64" fn di8_add_ref(this: *mut DirectInput8Obj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid `DirectInput8Obj`.
    unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed).saturating_add(1) }
}

extern "win64" fn di8_release(this: *mut DirectInput8Obj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` dialokasikan dengan `Box::into_raw` oleh `DirectInput8Create`.
    let prev = unsafe { (*this).ref_count.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        // SAFETY: Referensi terakhir dilepas, aman membebaskan `DirectInput8Obj`.
        unsafe { drop(Box::from_raw(this)) };
        return 0;
    }
    prev.saturating_sub(1)
}

extern "win64" fn di8_create_device(
    this: *mut DirectInput8Obj,
    rguid: *const u8,
    ppv_out: *mut *mut c_void,
    _punk_outer: u64,
) -> u32 {
    if ppv_out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `ppv_out` non-null dan writable 8 byte.
    unsafe { ppv_out.write(core::ptr::null_mut()) };
    if this.is_null() || rguid.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `rguid` non-null readable 16 byte.
    let guid = unsafe { rguid.cast::<[u8; 16]>().read_unaligned() };
    let kind = if guid == GUID_SYSMOUSE {
        DeviceKind::Mouse
    } else if guid == GUID_SYSKEYBOARD {
        DeviceKind::Keyboard
    } else if let Some(slot) = gamepad_slot_from_guid(guid) {
        let present = global_evdev_hub()
            .lock()
            .ok()
            .and_then(|mut h| h.snapshot_slot(slot))
            .is_some();
        if !present {
            return DIERR_DEVICENOTREG;
        }
        DeviceKind::Gamepad(slot)
    } else {
        return DIERR_DEVICENOTREG;
    };
    // SAFETY: `this` valid `DirectInput8Obj`.
    let is_wide = unsafe { (*this).is_wide };
    let dev = allocate_device(kind, is_wide);
    // SAFETY: `ppv_out` non-null writable 8 byte.
    unsafe { ppv_out.write(dev.cast::<c_void>()) };
    DI_OK
}

extern "win64" fn di8_enum_devices(
    this: *mut DirectInput8Obj,
    dev_type: u32,
    callback: *const c_void,
    pv_ref: *mut c_void,
    _flags: u32,
) -> u32 {
    if this.is_null() || callback.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInput8Obj`.
    let is_wide = unsafe { (*this).is_wide };
    // Kumpulkan snapshot perangkat ke Vec lokal lalu lepas semua lock sebelum callback guest (§5.1).
    let mut items: Vec<(DeviceKind, String)> = Vec::new();
    if dev_type == DI8DEVCLASS_ALL || dev_type == DI8DEVCLASS_POINTER {
        items.push((DeviceKind::Mouse, "Mouse".to_string()));
    }
    if dev_type == DI8DEVCLASS_ALL || dev_type == DI8DEVCLASS_KEYBOARD {
        items.push((DeviceKind::Keyboard, "Keyboard".to_string()));
    }
    if dev_type == DI8DEVCLASS_ALL || dev_type == DI8DEVCLASS_GAMECTRL {
        let pads = global_evdev_hub()
            .lock()
            .map(|mut h| h.active_slots())
            .unwrap_or_default();
        for (slot, st) in pads {
            let end = st
                .name_utf8
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(st.name_utf8.len());
            let name = String::from_utf8_lossy(&st.name_utf8[..end]).into_owned();
            items.push((
                DeviceKind::Gamepad(slot),
                if name.is_empty() {
                    format!("Standard Gamepad {slot}")
                } else {
                    name
                },
            ));
        }
    }
    // SAFETY: Kontrak `IDirectInput8::EnumDevices` menjamin `callback` ber-ABI `win64 fn(*const DIDEVICEINSTANCE, *mut c_void) -> BOOL`.
    let cb: extern "win64" fn(*const u8, *mut c_void) -> i32 =
        unsafe { core::mem::transmute(callback) };
    for (kind, name) in items {
        let cont = if is_wide {
            let inst = build_instance_w(kind, &name);
            cb(core::ptr::from_ref(&inst).cast::<u8>(), pv_ref)
        } else {
            let inst = build_instance_a(kind, &name);
            cb(core::ptr::from_ref(&inst).cast::<u8>(), pv_ref)
        };
        if cont == DIENUM_STOP {
            break;
        }
    }
    DI_OK
}

extern "win64" fn di8_get_device_status(_this: *mut DirectInput8Obj, rguid: *const u8) -> u32 {
    if rguid.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `rguid` non-null readable 16 byte.
    let guid = unsafe { rguid.cast::<[u8; 16]>().read_unaligned() };
    if guid == GUID_SYSMOUSE || guid == GUID_SYSKEYBOARD {
        return DI_OK;
    }
    if let Some(slot) = gamepad_slot_from_guid(guid) {
        let present = global_evdev_hub()
            .lock()
            .ok()
            .and_then(|mut h| h.snapshot_slot(slot))
            .is_some();
        return if present { DI_OK } else { S_FALSE };
    }
    DIERR_DEVICENOTREG
}

extern "win64" fn di8_run_control_panel(_this: *mut DirectInput8Obj, _hwnd: u64, _flags: u32) -> u32 {
    DI_OK
}

extern "win64" fn di8_initialize(_this: *mut DirectInput8Obj, _hinst: u64, _ver: u32) -> u32 {
    DI_OK
}

extern "win64" fn di8_find_device(
    _this: *mut DirectInput8Obj,
    _rguid_class: *const u8,
    _ptsz_name: *const u8,
    _pguid_instance: *mut u8,
) -> u32 {
    DIERR_DEVICENOTREG
}

extern "win64" fn di8_enum_by_semantics(
    _this: *mut DirectInput8Obj,
    _name: *const u8,
    _fmt: *const u8,
    _cb: *const c_void,
    _pv_ref: *mut c_void,
    _flags: u32,
) -> u32 {
    DIERR_UNSUPPORTED
}

extern "win64" fn di8_configure_devices(
    _this: *mut DirectInput8Obj,
    _cb: *const c_void,
    _params: *mut c_void,
    _flags: u32,
    _pv_ref: *mut c_void,
) -> u32 {
    DIERR_UNSUPPORTED
}

static DI8_VTBL: DirectInput8Vtbl = DirectInput8Vtbl {
    slots: [
        di8_query_interface as *const (),
        di8_add_ref as *const (),
        di8_release as *const (),
        di8_create_device as *const (),
        di8_enum_devices as *const (),
        di8_get_device_status as *const (),
        di8_run_control_panel as *const (),
        di8_initialize as *const (),
        di8_find_device as *const (),
        di8_enum_by_semantics as *const (),
        di8_configure_devices as *const (),
    ],
};

// --- IDirectInputDevice8{A,W} COM methods (32 slot) ---

extern "win64" fn dev_query_interface(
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
    if iid == IID_IUNKNOWN {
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

extern "win64" fn dev_add_ref(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed).saturating_add(1) }
}

extern "win64" fn dev_release(this: *mut DirectInputDevice8Obj) -> u32 {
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

extern "win64" fn dev_get_capabilities(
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

extern "win64" fn dev_enum_objects(
    this: *mut DirectInputDevice8Obj,
    cb: *const c_void,
    _pv_ref: *mut c_void,
    _flags: u32,
) -> u32 {
    if this.is_null() || cb.is_null() {
        return DIERR_INVALIDPARAM;
    }
    let _ = DIENUM_CONTINUE;
    DI_OK
}

extern "win64" fn dev_get_property(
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
            let props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            let out = pdiph.cast::<DiPropRangeLayout>();
            // SAFETY: Kontrak `DIPROP_RANGE` menjamin struct 24 byte valid.
            unsafe {
                (*out).l_min = props.range_min;
                (*out).l_max = props.range_max;
            }
            DI_OK
        }
        DIPROP_DEADZONE => {
            let props = dev.props.lock().unwrap_or_else(|e| e.into_inner());
            let out = pdiph.cast::<DiPropDwordLayout>();
            // SAFETY: Kontrak `DIPROP_DEADZONE` menjamin struct 20 byte valid.
            unsafe { (*out).dw_data = props.deadzone_10k };
            DI_OK
        }
        DIPROP_VIDPID => {
            let (vid, pid) = match dev.kind {
                DeviceKind::Gamepad(slot) => {
                    let (v, p, _) = assign_universal_hid_ids(slot);
                    (v, p)
                }
                _ => (0, 0),
            };
            let out = pdiph.cast::<DiPropDwordLayout>();
            // SAFETY: Kontrak `DIPROP_VIDPID` menjamin struct 20 byte valid.
            unsafe { (*out).dw_data = (u32::from(pid) << 16) | u32::from(vid) };
            DI_OK
        }
        DIPROP_GUIDANDPATH => {
            let DeviceKind::Gamepad(slot) = dev.kind else {
                return DIERR_OBJECTNOTFOUND;
            };
            let mut pbuf = [0u8; 128];
            let n = format_hid_device_path(slot, &mut pbuf);
            let path_str = core::str::from_utf8(&pbuf[..n]).unwrap_or("");
            let out = pdiph.cast::<DiPropGuidAndPathLayout>();
            // SAFETY: Kontrak `DIPROP_GUIDANDPATH` menjamin struct 552 byte valid.
            unsafe {
                (*out).guid_class = windows_runtime::hid_gamepad::GUID_DEVINTERFACE_HID;
                fill_wide_name(&mut (*out).wsz_path, path_str);
            }
            DI_OK
        }
        _ => DIERR_UNSUPPORTED,
    }
}

extern "win64" fn dev_set_property(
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
            // SAFETY: Kontrak `DIPROP_RANGE` menjamin struct 24 byte readable.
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
            // SAFETY: Kontrak `DIPROP_DEADZONE` menjamin struct 20 byte readable.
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

extern "win64" fn dev_acquire(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    dev.acquired.store(true, Ordering::Release);
    if dev.kind == DeviceKind::Mouse && dev.exclusive.load(Ordering::Acquire) {
        set_directinput_mouse_exclusive(true);
    }
    DI_OK
}

extern "win64" fn dev_unacquire(this: *mut DirectInputDevice8Obj) -> u32 {
    if this.is_null() {
        return DIERR_INVALIDPARAM;
    }
    // SAFETY: `this` valid `DirectInputDevice8Obj`.
    let dev = unsafe { &*this };
    dev.acquired.store(false, Ordering::Release);
    dev.release_exclusive_if_mouse();
    DI_OK
}

extern "win64" fn dev_get_device_state(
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
                .unwrap_or_else(|| windows_runtime::hid_gamepad::CanonicalGamepadState::neutral(slot));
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

extern "win64" fn dev_get_device_data(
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

extern "win64" fn dev_set_data_format(_this: *mut DirectInputDevice8Obj, _df: *const u8) -> u32 {
    DI_OK
}

extern "win64" fn dev_set_event_notification(_this: *mut DirectInputDevice8Obj, _hevt: u64) -> u32 {
    DI_OK
}

extern "win64" fn dev_set_cooperative_level(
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
        set_directinput_mouse_exclusive(is_excl && dev.acquired.load(Ordering::Acquire));
    }
    DI_OK
}

extern "win64" fn dev_get_object_info(
    _this: *mut DirectInputDevice8Obj,
    _obj_info: *mut u8,
    _dw_obj: u32,
    _dw_how: u32,
) -> u32 {
    DIERR_OBJECTNOTFOUND
}

extern "win64" fn dev_get_device_info(this: *mut DirectInputDevice8Obj, pdidi: *mut u8) -> u32 {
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

extern "win64" fn dev_run_control_panel(_this: *mut DirectInputDevice8Obj, _hwnd: u64, _flags: u32) -> u32 {
    DI_OK
}

extern "win64" fn dev_initialize(
    _this: *mut DirectInputDevice8Obj,
    _hinst: u64,
    _ver: u32,
    _rguid: *const u8,
) -> u32 {
    DI_OK
}

extern "win64" fn dev_poll(this: *mut DirectInputDevice8Obj) -> u32 {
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

extern "win64" fn dev_ret_unsupported(_this: *mut DirectInputDevice8Obj) -> u32 {
    DIERR_UNSUPPORTED
}

static DIDEVICE8_VTBL: DirectInputDevice8Vtbl = DirectInputDevice8Vtbl {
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

extern "win64" fn direct_input8_create(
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    static CB_REENTRANT_OK: AtomicBool = AtomicBool::new(false);
    static CB_COUNT: AtomicUsize = AtomicUsize::new(0);

    extern "win64" fn enum_cb(inst: *const u8, pv_ref: *mut c_void) -> i32 {
        CB_COUNT.fetch_add(1, Ordering::Relaxed);
        let di = pv_ref.cast::<DirectInput8Obj>();
        let status = di8_get_device_status(di, unsafe { inst.add(4) });
        if status == DI_OK {
            let mut dev: *mut c_void = core::ptr::null_mut();
            if di8_create_device(di, unsafe { inst.add(4) }, &mut dev, 0) == DI_OK && !dev.is_null()
            {
                CB_REENTRANT_OK.store(true, Ordering::Release);
                let _ = dev_release(dev.cast::<DirectInputDevice8Obj>());
            }
        }
        DIENUM_CONTINUE
    }

    #[test]
    fn dinput8_create_validates_iid_and_refcount() {
        assert!(resolve_dinput8_symbol(SymbolLookup::Name("DirectInput8Create")).is_some());
        let mut out: *mut c_void = core::ptr::null_mut();
        let bad_iid = [0xAAu8; 16];
        assert_eq!(
            direct_input8_create(0, 0x0800, bad_iid.as_ptr(), &mut out, 0),
            E_NOINTERFACE
        );
        assert!(out.is_null());

        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8W.as_ptr(), &mut out, 0),
            DI_OK
        );
        assert!(!out.is_null());
        let obj = out.cast::<DirectInput8Obj>();
        assert_eq!(di8_add_ref(obj), 2);
        assert_eq!(di8_release(obj), 1);
        assert_eq!(di8_release(obj), 0);

        let mut out_a: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8A.as_ptr(), &mut out_a, 0),
            DI_OK
        );
        assert_eq!(di8_release(out_a.cast::<DirectInput8Obj>()), 0);
    }

    #[test]
    fn dinput8_sysmouse_exclusive_and_syskeyboard_state() {
        let mut di_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8W.as_ptr(), &mut di_ptr, 0),
            DI_OK
        );
        let di = di_ptr.cast::<DirectInput8Obj>();

        let mut mouse_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSMOUSE.as_ptr(), &mut mouse_ptr, 0),
            DI_OK
        );
        let mouse = mouse_ptr.cast::<DirectInputDevice8Obj>();
        assert_eq!(dev_set_cooperative_level(mouse, 0, DISCL_EXCLUSIVE), DI_OK);
        assert_eq!(dev_acquire(mouse), DI_OK);
        let mut m1 = DiMouseStateLayout::default();
        assert_eq!(
            dev_get_device_state(mouse, 16, core::ptr::from_mut(&mut m1).cast::<u8>()),
            DI_OK
        );
        let mut m2 = DiMouseState2Layout::default();
        assert_eq!(
            dev_get_device_state(mouse, 20, core::ptr::from_mut(&mut m2).cast::<u8>()),
            DI_OK
        );
        assert_eq!(dev_unacquire(mouse), DI_OK);
        assert_eq!(dev_release(mouse), 0);

        let mut kbd_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSKEYBOARD.as_ptr(), &mut kbd_ptr, 0),
            DI_OK
        );
        let kbd = kbd_ptr.cast::<DirectInputDevice8Obj>();
        assert_eq!(dev_acquire(kbd), DI_OK);
        let mut keys = [0u8; 256];
        assert_eq!(dev_get_device_state(kbd, 256, keys.as_mut_ptr()), DI_OK);
        assert_eq!(dev_release(kbd), 0);
        assert_eq!(di8_release(di), 0);
    }

    #[test]
    fn dinput8_enum_devices_releases_lock_before_callback() {
        CB_REENTRANT_OK.store(false, Ordering::Release);
        CB_COUNT.store(0, Ordering::Relaxed);
        let mut di_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8W.as_ptr(), &mut di_ptr, 0),
            DI_OK
        );
        let di = di_ptr.cast::<DirectInput8Obj>();
        assert_eq!(
            di8_enum_devices(di, DI8DEVCLASS_ALL, enum_cb as *const c_void, di_ptr, 0),
            DI_OK
        );
        assert!(CB_COUNT.load(Ordering::Relaxed) >= 2);
        assert!(CB_REENTRANT_OK.load(Ordering::Acquire));

        let mut mouse_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSMOUSE.as_ptr(), &mut mouse_ptr, 0),
            DI_OK
        );
        let mouse = mouse_ptr.cast::<DirectInputDevice8Obj>();
        let mut inst_bad = [0u8; 32];
        inst_bad[0..4].copy_from_slice(&32u32.to_le_bytes());
        assert_eq!(
            dev_get_device_info(mouse, inst_bad.as_mut_ptr()),
            DIERR_INVALIDPARAM
        );
        let mut inst_ok = DiDeviceInstanceWLayout::default();
        assert_eq!(
            dev_get_device_info(mouse, core::ptr::from_mut(&mut inst_ok).cast::<u8>()),
            DI_OK
        );
        let mut inst_dx3 = DiDeviceInstanceWLayout::default();
        inst_dx3.dw_size = 1080;
        assert_eq!(
            dev_get_device_info(mouse, core::ptr::from_mut(&mut inst_dx3).cast::<u8>()),
            DI_OK
        );
        assert_eq!(dev_release(mouse), 0);
        assert_eq!(di8_release(di), 0);
    }

    #[test]
    fn dinput8_gamepad_diprop_range_deadzone_and_guidandpath() {
        let dev = allocate_device(DeviceKind::Gamepad(0), true);
        let range = DiPropRangeLayout {
            diph: DiPropHeaderLayout {
                dw_size: 24,
                dw_header_size: 16,
                dw_obj: 0,
                dw_how: 0,
            },
            l_min: -32768,
            l_max: 32767,
        };
        assert_eq!(
            dev_set_property(dev, DIPROP_RANGE, core::ptr::from_ref(&range).cast()),
            DI_OK
        );
        let mut range_out = DiPropRangeLayout {
            diph: range.diph,
            l_min: 0,
            l_max: 0,
        };
        assert_eq!(
            dev_get_property(dev, DIPROP_RANGE, core::ptr::from_mut(&mut range_out).cast()),
            DI_OK
        );
        assert_eq!(range_out.l_min, -32768);
        assert_eq!(range_out.l_max, 32767);

        let dz = DiPropDwordLayout {
            diph: DiPropHeaderLayout {
                dw_size: 20,
                dw_header_size: 16,
                dw_obj: 0,
                dw_how: 0,
            },
            dw_data: 1500,
        };
        assert_eq!(
            dev_set_property(dev, DIPROP_DEADZONE, core::ptr::from_ref(&dz).cast()),
            DI_OK
        );

        let mut gp = DiPropGuidAndPathLayout {
            diph: DiPropHeaderLayout {
                dw_size: 552,
                dw_header_size: 16,
                dw_obj: 0,
                dw_how: 0,
            },
            guid_class: [0; 16],
            wsz_path: [0; 260],
        };
        assert_eq!(
            dev_get_property(dev, DIPROP_GUIDANDPATH, core::ptr::from_mut(&mut gp).cast()),
            DI_OK
        );
        let end = gp.wsz_path.iter().position(|&c| c == 0).unwrap_or(260);
        let path_s = String::from_utf16_lossy(&gp.wsz_path[..end]);
        assert!(path_s.contains("&ig_00"), "expected &ig_00 in {path_s}");

        assert_eq!(dev_acquire(dev), DI_OK);
        let mut j1 = DiJoyStateLayout::default();
        assert_eq!(
            dev_get_device_state(dev, 80, core::ptr::from_mut(&mut j1).cast::<u8>()),
            DI_OK
        );
        let mut j2 = DiJoyState2Layout::default();
        assert_eq!(
            dev_get_device_state(dev, 272, core::ptr::from_mut(&mut j2).cast::<u8>()),
            DI_OK
        );
        assert_eq!(dev_release(dev), 0);
    }
}
