// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `dinput8.dll`: COM vtable penuh `IDirectInput8{A,W}` (11 slot) & `IDirectInputDevice8{A,W}` (32 slot).

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use windows_runtime::input::hid_gamepad::{
    DIDEVICEINSTANCEA_SIZE, DIDEVICEINSTANCEW_SIZE, DiDeviceInstanceALayout,
    DiDeviceInstanceWLayout, MAX_GAMEPAD_SLOTS,
};
use windows_runtime::core::nt_types::ModuleHandle;

use crate::backend::input::evdev::global_evdev_hub;
use crate::win32::user32::set_directinput_mouse_exclusive;

mod device;
pub use device::resolve_dinput8_symbol;
use device::*;
#[cfg(test)]
mod tests;

/// Handle sintetis modul builtin `dinput8.dll` (dibagikan dengan `linux_host::win32::handles`).
pub const BUILTIN_DINPUT8_HANDLE: ModuleHandle = linux_host::win32::handles::BUILTIN_DINPUT8_HANDLE;

pub(super) const DI_OK: u32 = 0;
pub(super) const S_FALSE: u32 = 1;
pub(super) const E_NOINTERFACE: u32 = 0x8000_4002;
pub(super) const E_POINTER: u32 = 0x8000_4003;
pub(super) const DIERR_INVALIDPARAM: u32 = 0x8007_0057;
pub(super) const DIERR_UNSUPPORTED: u32 = 0x8000_4001;
pub(super) const DIERR_DEVICENOTREG: u32 = 0x8004_0154;
pub(super) const DIERR_NOTACQUIRED: u32 = 0x8007_000C;
pub(super) const DIERR_OBJECTNOTFOUND: u32 = 0x8007_0002;

pub(super) const DISCL_EXCLUSIVE: u32 = 0x0000_0001;
pub(super) const DIENUM_STOP: i32 = 0;

pub(super) const DI8DEVCLASS_ALL: u32 = 0;
pub(super) const DI8DEVCLASS_POINTER: u32 = 2;
pub(super) const DI8DEVCLASS_KEYBOARD: u32 = 3;
pub(super) const DI8DEVCLASS_GAMECTRL: u32 = 4;

pub(super) const DI8DEVTYPE_MOUSE: u32 = 0x12;
pub(super) const DI8DEVTYPE_KEYBOARD: u32 = 0x13;
pub(super) const DI8DEVTYPE_GAMEPAD: u32 = 0x15;
pub(super) const DIDC_ATTACHED: u32 = 0x0000_0001;
pub(super) const DIDC_EMULATED: u32 = 0x0000_0002;

pub(super) const DIPROP_RANGE: usize = 4;
pub(super) const DIPROP_DEADZONE: usize = 5;
pub(super) const DIPROP_GUIDANDPATH: usize = 12;
pub(super) const DIPROP_VIDPID: usize = 24;

pub(super) const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
pub(super) const IID_IDIRECTINPUT8A: [u8; 16] = [
    0x30, 0x80, 0x79, 0xBF, 0x3A, 0x48, 0xA2, 0x4D, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00,
];
pub(super) const IID_IDIRECTINPUT8W: [u8; 16] = [
    0x31, 0x80, 0x79, 0xBF, 0x3A, 0x48, 0xA2, 0x4D, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00,
];
pub(super) const IID_IDIRECTINPUTDEVICE8A: [u8; 16] = [
    0x80, 0x10, 0xD4, 0x54, 0x15, 0xDC, 0x33, 0x48, 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79,
];
pub(super) const IID_IDIRECTINPUTDEVICE8W: [u8; 16] = [
    0x81, 0x10, 0xD4, 0x54, 0x15, 0xDC, 0x33, 0x48, 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79,
];
pub(super) const DIDFT_RELAXIS: u32 = 0x0000_0001;
pub(super) const DIDFT_ABSAXIS: u32 = 0x0000_0002;
pub(super) const DIDFT_PSHBUTTON: u32 = 0x0000_0004;
pub(super) const DIDFT_POV: u32 = 0x0000_0010;
pub(super) const DIDFT_ALL: u32 = 0x0000_0000;
pub(super) const GUID_XAXIS: [u8; 16] = [
    0x20, 0x36, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_YAXIS: [u8; 16] = [
    0x21, 0x36, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_ZAXIS: [u8; 16] = [
    0x22, 0x36, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_RXAXIS: [u8; 16] = [
    0x23, 0x36, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_RYAXIS: [u8; 16] = [
    0x24, 0x36, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_RZAXIS: [u8; 16] = [
    0x25, 0x36, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_POV: [u8; 16] = [
    0x20, 0x37, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_BUTTON: [u8; 16] = [
    0x20, 0x38, 0x6D, 0xA3, 0xEB, 0xC9, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];

/// DiDeviceObjectInstanceWLayout - Representasi ABI `DIDEVICEOBJECTINSTANCEW` Windows SDK (572 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DiDeviceObjectInstanceWLayout {
    pub(super) dw_size: u32,
    pub(super) guid_type: [u8; 16],
    pub(super) dw_ofs: u32,
    pub(super) dw_type: u32,
    pub(super) dw_flags: u32,
    pub(super) tsz_name: [u16; 260],
    pub(super) dw_ff_max_force: u32,
    pub(super) dw_ff_force_resolution: u32,
    pub(super) w_collection_number: u16,
    pub(super) w_designator_index: u16,
    pub(super) w_usage_page: u16,
    pub(super) w_usage: u16,
    pub(super) dw_dimension: u32,
    pub(super) w_exponent: u16,
    pub(super) w_report_id: u16,
}

const _: () = assert!(core::mem::size_of::<DiDeviceObjectInstanceWLayout>() == 576);

/// DiDeviceObjectInstanceALayout - Representasi ABI `DIDEVICEOBJECTINSTANCEA` Windows SDK (316 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DiDeviceObjectInstanceALayout {
    pub(super) dw_size: u32,
    pub(super) guid_type: [u8; 16],
    pub(super) dw_ofs: u32,
    pub(super) dw_type: u32,
    pub(super) dw_flags: u32,
    pub(super) tsz_name: [u8; 260],
    pub(super) dw_ff_max_force: u32,
    pub(super) dw_ff_force_resolution: u32,
    pub(super) w_collection_number: u16,
    pub(super) w_designator_index: u16,
    pub(super) w_usage_page: u16,
    pub(super) w_usage: u16,
    pub(super) dw_dimension: u32,
    pub(super) w_exponent: u16,
    pub(super) w_report_id: u16,
}

const _: () = assert!(core::mem::size_of::<DiDeviceObjectInstanceALayout>() == 316);

pub(super) static MOUSE_EXCLUSIVE_COUNT: AtomicU32 = AtomicU32::new(0);
pub(super) const GUID_SYSMOUSE: [u8; 16] = [
    0x60, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];
pub(super) const GUID_SYSKEYBOARD: [u8; 16] = [
    0x61, 0x2B, 0x1D, 0x6F, 0xA0, 0xD5, 0xCF, 0x11, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00,
];

pub(super) fn gamepad_instance_guid(slot: usize) -> [u8; 16] {
    let tag = 0x4449_0000u32.saturating_add(u32::try_from(slot).unwrap_or(0)).to_le_bytes();
    [
        tag[0], tag[1], tag[2], tag[3], 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
        0x9B, 0x71,
    ]
}

pub(super) fn gamepad_slot_from_guid(guid: [u8; 16]) -> Option<usize> {
    let tag = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let slot = tag.checked_sub(0x4449_0000)?;
    let idx = usize::try_from(slot).ok()?;
    (idx < MAX_GAMEPAD_SLOTS).then_some(idx)
}

#[repr(C)]
pub(super) struct DiPropHeaderLayout {
    pub(super) dw_size: u32,
    pub(super) dw_header_size: u32,
    pub(super) dw_obj: u32,
    pub(super) dw_how: u32,
}

const _: () = assert!(core::mem::size_of::<DiPropHeaderLayout>() == 16);

#[repr(C)]
pub(super) struct DiPropRangeLayout {
    pub(super) diph: DiPropHeaderLayout,
    pub(super) l_min: i32,
    pub(super) l_max: i32,
}

const _: () = assert!(core::mem::size_of::<DiPropRangeLayout>() == 24);

#[repr(C)]
pub(super) struct DiPropDwordLayout {
    pub(super) diph: DiPropHeaderLayout,
    pub(super) dw_data: u32,
}

const _: () = assert!(core::mem::size_of::<DiPropDwordLayout>() == 20);

#[repr(C)]
pub(super) struct DiPropGuidAndPathLayout {
    pub(super) diph: DiPropHeaderLayout,
    pub(super) guid_class: [u8; 16],
    pub(super) wsz_path: [u16; 260],
}

const _: () = assert!(core::mem::size_of::<DiPropGuidAndPathLayout>() == 552);

#[repr(C)]
pub(super) struct DirectInput8Vtbl {
    pub(super) slots: [*const (); 11],
}

// SAFETY: Seluruh slot `DirectInput8Vtbl` berisi pointer fungsi statis immutable.
unsafe impl Sync for DirectInput8Vtbl {}

#[repr(C)]
pub(super) struct DirectInputDevice8Vtbl {
    pub(super) slots: [*const (); 32],
}

// SAFETY: Seluruh slot `DirectInputDevice8Vtbl` berisi pointer fungsi statis immutable.
unsafe impl Sync for DirectInputDevice8Vtbl {}

#[repr(C)]
pub(super) struct DirectInput8Obj {
    pub(super) vtbl: *const DirectInput8Vtbl,
    pub(super) ref_count: AtomicU32,
    pub(super) is_wide: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeviceKind {
    Mouse,
    Keyboard,
    Gamepad(usize),
}

pub(super) struct DeviceProps {
    pub(super) range_min: i32,
    pub(super) range_max: i32,
    pub(super) deadzone_10k: u32,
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
pub(super) struct DirectInputDevice8Obj {
    pub(super) vtbl: *const DirectInputDevice8Vtbl,
    pub(super) ref_count: AtomicU32,
    pub(super) is_wide: bool,
    pub(super) kind: DeviceKind,
    pub(super) acquired: AtomicBool,
    pub(super) exclusive: AtomicBool,
    pub(super) exclusive_held: AtomicBool,
    pub(super) props: Mutex<DeviceProps>,
}

impl DirectInputDevice8Obj {
    pub(super) fn acquire_exclusive_if_mouse(&self) {
        if self.kind == DeviceKind::Mouse
            && self.exclusive.load(Ordering::Acquire)
            && !self.exclusive_held.swap(true, Ordering::AcqRel)
            && MOUSE_EXCLUSIVE_COUNT.fetch_add(1, Ordering::AcqRel) == 0
        {
            set_directinput_mouse_exclusive(true);
        }
    }

    pub(super) fn release_exclusive_if_mouse(&self) {
        if self.kind == DeviceKind::Mouse && self.exclusive_held.swap(false, Ordering::AcqRel) {
            let prev = MOUSE_EXCLUSIVE_COUNT.fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                set_directinput_mouse_exclusive(false);
            }
        }
    }
}

pub(super) fn validate_prop_header(pdiph: *const DiPropHeaderLayout, expected_size: u32) -> bool {
    if pdiph.is_null() {
        return false;
    }
    // SAFETY: `pdiph` non-null readable 16 byte (`DiPropHeaderLayout`).
    let hdr = unsafe { pdiph.read_unaligned() };
    hdr.dw_header_size == 16 && hdr.dw_size >= expected_size
}

pub(super) fn snapshot_device_objects(kind: DeviceKind) -> Vec<([u8; 16], u32, u32, &'static str)> {
    match kind {
        DeviceKind::Mouse => vec![
            (GUID_XAXIS, 0, DIDFT_RELAXIS, "X Axis"),
            (GUID_YAXIS, 4, DIDFT_RELAXIS, "Y Axis"),
            (GUID_ZAXIS, 8, DIDFT_RELAXIS, "Wheel"),
            (GUID_BUTTON, 12, DIDFT_PSHBUTTON, "Button 0"),
            (GUID_BUTTON, 13, DIDFT_PSHBUTTON, "Button 1"),
            (GUID_BUTTON, 14, DIDFT_PSHBUTTON, "Button 2"),
        ],
        DeviceKind::Keyboard => vec![
            (GUID_BUTTON, 0x11, DIDFT_PSHBUTTON, "W"),
            (GUID_BUTTON, 0x1E, DIDFT_PSHBUTTON, "A"),
            (GUID_BUTTON, 0x1F, DIDFT_PSHBUTTON, "S"),
            (GUID_BUTTON, 0x20, DIDFT_PSHBUTTON, "D"),
        ],
        DeviceKind::Gamepad(_) => vec![
            (GUID_XAXIS, 0, DIDFT_ABSAXIS, "X Axis"),
            (GUID_YAXIS, 4, DIDFT_ABSAXIS, "Y Axis"),
            (GUID_ZAXIS, 8, DIDFT_ABSAXIS, "Z Axis"),
            (GUID_RXAXIS, 12, DIDFT_ABSAXIS, "Rx Axis"),
            (GUID_RYAXIS, 16, DIDFT_ABSAXIS, "Ry Axis"),
            (GUID_RZAXIS, 20, DIDFT_ABSAXIS, "Rz Axis"),
            (GUID_POV, 32, DIDFT_POV, "Hat Switch"),
            (GUID_BUTTON, 48, DIDFT_PSHBUTTON, "Button 0"),
        ],
    }
}

pub(super) fn fill_wide_name(dst: &mut [u16; 260], name: &str) {
    let mut u16_buf = windows_runtime::utf8_to_utf16le(name);
    if u16_buf.len() >= dst.len() {
        u16_buf.truncate(dst.len() - 1);
    }
    dst[..u16_buf.len()].copy_from_slice(&u16_buf);
    dst[u16_buf.len()] = 0;
}

pub(super) fn fill_ansi_name(dst: &mut [u8; 260], name: &str) {
    let bytes = name.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

pub(super) fn build_instance_w(kind: DeviceKind, name: &str) -> DiDeviceInstanceWLayout {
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

pub(super) fn build_instance_a(kind: DeviceKind, name: &str) -> DiDeviceInstanceALayout {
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

pub(super) fn device_name_for_kind(kind: DeviceKind) -> String {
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

pub(super) fn allocate_device(kind: DeviceKind, is_wide: bool) -> *mut DirectInputDevice8Obj {
    Box::into_raw(Box::new(DirectInputDevice8Obj {
        vtbl: &raw const DIDEVICE8_VTBL,
        ref_count: AtomicU32::new(1),
        is_wide,
        kind,
        acquired: AtomicBool::new(false),
        exclusive: AtomicBool::new(false),
        exclusive_held: AtomicBool::new(false),
        props: Mutex::new(DeviceProps::default()),
    }))
}

// --- IDirectInput8{A,W} COM methods (11 slot) ---

pub(super) extern "win64" fn di8_query_interface(this: *mut DirectInput8Obj, riid: *const u8, ppv: *mut *mut c_void) -> u32 {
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

pub(super) extern "win64" fn di8_add_ref(this: *mut DirectInput8Obj) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: `this` valid `DirectInput8Obj`.
    unsafe { (*this).ref_count.fetch_add(1, Ordering::Relaxed).saturating_add(1) }
}

pub(super) extern "win64" fn di8_release(this: *mut DirectInput8Obj) -> u32 {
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

pub(super) extern "win64" fn di8_create_device(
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

pub(super) extern "win64" fn di8_enum_devices(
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

pub(super) extern "win64" fn di8_get_device_status(_this: *mut DirectInput8Obj, rguid: *const u8) -> u32 {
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

pub(super) extern "win64" fn di8_run_control_panel(_this: *mut DirectInput8Obj, _hwnd: u64, _flags: u32) -> u32 {
    DI_OK
}

pub(super) extern "win64" fn di8_initialize(_this: *mut DirectInput8Obj, _hinst: u64, _ver: u32) -> u32 {
    DI_OK
}

pub(super) extern "win64" fn di8_find_device(
    _this: *mut DirectInput8Obj,
    _rguid_class: *const u8,
    _ptsz_name: *const u8,
    _pguid_instance: *mut u8,
) -> u32 {
    DIERR_DEVICENOTREG
}

pub(super) extern "win64" fn di8_enum_by_semantics(
    _this: *mut DirectInput8Obj,
    _name: *const u8,
    _fmt: *const u8,
    _cb: *const c_void,
    _pv_ref: *mut c_void,
    _flags: u32,
) -> u32 {
    DIERR_UNSUPPORTED
}

pub(super) extern "win64" fn di8_configure_devices(
    _this: *mut DirectInput8Obj,
    _cb: *const c_void,
    _params: *mut c_void,
    _flags: u32,
    _pv_ref: *mut c_void,
) -> u32 {
    DIERR_UNSUPPORTED
}

pub(super) static DI8_VTBL: DirectInput8Vtbl = DirectInput8Vtbl {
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

