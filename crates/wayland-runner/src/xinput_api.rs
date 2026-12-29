// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `xinput1_4.dll` (plus alias `xinput1_3.dll` dan `xinput9_1_0.dll`) terproyeksi dari `EvdevHub`.

use core::sync::atomic::{AtomicBool, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::input::hid_gamepad::project_xinput_state;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::input::xinput_types::{
    BATTERY_LEVEL_FULL, BATTERY_TYPE_WIRED, ERROR_DEVICE_NOT_CONNECTED, ERROR_EMPTY, ERROR_SUCCESS,
    GuideButtonMask, XINPUT_DEVSUBTYPE_GAMEPAD, XINPUT_DEVTYPE_GAMEPAD, XINPUT_MAX_USERS,
    XInputBatteryInfoLayout, XInputCapabilitiesLayout, XInputGamepadLayout, XInputStateLayout,
    XInputVibrationLayout,
};

use crate::evdev_hub::global_evdev_hub;

/// Handle sintetis modul builtin `xinput1_4.dll` (dibagikan oleh alias `1_3` & `9_1_0`).
pub const BUILTIN_XINPUT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001D);

const ERROR_BAD_ARGUMENTS: u32 = 160;
static XINPUT_ENABLED: AtomicBool = AtomicBool::new(true);

fn get_state_inner(
    user_index: u32,
    out_state: *mut XInputStateLayout,
    guide_mask: GuideButtonMask,
) -> u32 {
    if out_state.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut hub) = global_evdev_hub().lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    let Some(snap) = hub.snapshot_slot(idx) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    let state = if !XINPUT_ENABLED.load(Ordering::Acquire) {
        XInputStateLayout {
            dw_packet_number: snap.generation,
            gamepad: XInputGamepadLayout::default(),
        }
    } else {
        project_xinput_state(&snap, guide_mask)
    };
    // SAFETY: Pemanggil Win64 menjamin `out_state` writable 16 byte.
    unsafe { out_state.write_unaligned(state) };
    ERROR_SUCCESS
}

extern "win64" fn xinput_get_state(user_index: u32, out_state: *mut XInputStateLayout) -> u32 {
    get_state_inner(user_index, out_state, GuideButtonMask::Standard)
}

extern "win64" fn xinput_get_state_ex(user_index: u32, out_state: *mut XInputStateLayout) -> u32 {
    get_state_inner(user_index, out_state, GuideButtonMask::IncludeGuide)
}

extern "win64" fn xinput_set_state(user_index: u32, vib_ptr: *const XInputVibrationLayout) -> u32 {
    if vib_ptr.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    // SAFETY: Pemanggil Win64 menjamin `vib_ptr` readable 4 byte.
    let vib = unsafe { vib_ptr.read_unaligned() };
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut hub) = global_evdev_hub().lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    match hub.set_rumble(idx, vib.w_left_motor_speed, vib.w_right_motor_speed) {
        Ok(()) => ERROR_SUCCESS,
        Err(code) => code,
    }
}

extern "win64" fn xinput_get_capabilities(
    user_index: u32,
    _flags: u32,
    out_caps: *mut XInputCapabilitiesLayout,
) -> u32 {
    if out_caps.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut hub) = global_evdev_hub().lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if hub.snapshot_slot(idx).is_none() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let caps = XInputCapabilitiesLayout {
        device_type: XINPUT_DEVTYPE_GAMEPAD,
        sub_type: XINPUT_DEVSUBTYPE_GAMEPAD,
        flags: 0,
        gamepad: XInputGamepadLayout {
            w_buttons: 0xF3FF,
            b_left_trigger: 255,
            b_right_trigger: 255,
            s_thumb_lx: -64,
            s_thumb_ly: -64,
            s_thumb_rx: -64,
            s_thumb_ry: -64,
        },
        vibration: XInputVibrationLayout {
            w_left_motor_speed: 0xFF00,
            w_right_motor_speed: 0xFF00,
        },
    };
    // SAFETY: Pemanggil Win64 menjamin `out_caps` writable 20 byte.
    unsafe { out_caps.write_unaligned(caps) };
    ERROR_SUCCESS
}

extern "win64" fn xinput_enable(enable: i32) {
    XINPUT_ENABLED.store(enable != 0, Ordering::Release);
}

extern "win64" fn xinput_get_battery_information(
    user_index: u32,
    _dev_type: u8,
    out_info: *mut XInputBatteryInfoLayout,
) -> u32 {
    if out_info.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut hub) = global_evdev_hub().lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if hub.snapshot_slot(idx).is_none() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let info = XInputBatteryInfoLayout {
        battery_type: BATTERY_TYPE_WIRED,
        battery_level: BATTERY_LEVEL_FULL,
    };
    // SAFETY: Pemanggil Win64 menjamin `out_info` writable 2 byte.
    unsafe { out_info.write_unaligned(info) };
    ERROR_SUCCESS
}

extern "win64" fn xinput_get_dsound_audio_device_guids(
    user_index: u32,
    render_guid: *mut [u8; 16],
    capture_guid: *mut [u8; 16],
) -> u32 {
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut hub) = global_evdev_hub().lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if hub.snapshot_slot(idx).is_none() {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    if !render_guid.is_null() {
        // SAFETY: `GUID_NULL` 16 byte sesuai kontrak Win32.
        unsafe { render_guid.write_unaligned([0u8; 16]) };
    }
    if !capture_guid.is_null() {
        // SAFETY: `GUID_NULL` 16 byte sesuai kontrak Win32.
        unsafe { capture_guid.write_unaligned([0u8; 16]) };
    }
    ERROR_SUCCESS
}

extern "win64" fn xinput_get_keystroke(
    user_index: u32,
    _reserved: u32,
    out_keystroke: *mut u8,
) -> u32 {
    if out_keystroke.is_null() {
        return ERROR_BAD_ARGUMENTS;
    }
    let Ok(idx) = usize::try_from(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    if idx >= XINPUT_MAX_USERS && user_index != 0xFF {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let Ok(mut hub) = global_evdev_hub().lock() else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    let connected = if user_index == 0xFF {
        (0..XINPUT_MAX_USERS).any(|i| hub.snapshot_slot(i).is_some())
    } else {
        hub.snapshot_slot(idx).is_some()
    };
    if connected {
        ERROR_EMPTY
    } else {
        ERROR_DEVICE_NOT_CONNECTED
    }
}

/// resolve_xinput_symbol - Meresolusi simbol nama dan ordinal `xinput1_4`/`1_3`/`9_1_0`.
///
/// # Parameters
/// - `lookup`: Nama ekspor atau ordinal 16-bit (termasuk `#100` `XInputGetStateEx`).
///
/// # Returns
/// `Some(VirtualAddress)` jika didukung, selain itu `None`.
pub fn resolve_xinput_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("XInputGetState") | SymbolLookup::Ordinal(2) => {
            (xinput_get_state as *const ()).addr()
        }
        SymbolLookup::Name("XInputSetState") | SymbolLookup::Ordinal(3) => {
            (xinput_set_state as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetCapabilities") | SymbolLookup::Ordinal(4) => {
            (xinput_get_capabilities as *const ()).addr()
        }
        SymbolLookup::Name("XInputEnable") | SymbolLookup::Ordinal(5) => {
            (xinput_enable as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetBatteryInformation") | SymbolLookup::Ordinal(7) => {
            (xinput_get_battery_information as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetDSoundAudioDeviceGuids") => {
            (xinput_get_dsound_audio_device_guids as *const ()).addr()
        }
        SymbolLookup::Name("XInputGetKeystroke") => (xinput_get_keystroke as *const ()).addr(),
        SymbolLookup::Ordinal(100) => (xinput_get_state_ex as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evdev_hub::{EvdevHub, FfEffectLayout, InputAbsInfoLayout, InputEventLayout};
    use std::path::Path;

    #[test]
    fn xinput_resolves_named_symbols_and_ordinal_100_guide_button() {
        for name in [
            "XInputGetState",
            "XInputSetState",
            "XInputGetCapabilities",
            "XInputEnable",
            "XInputGetBatteryInformation",
            "XInputGetDSoundAudioDeviceGuids",
            "XInputGetKeystroke",
        ] {
            let Some(va) = resolve_xinput_symbol(SymbolLookup::Name(name)) else {
                panic!("missing xinput symbol {name}");
            };
            assert_ne!(va.as_u64(), 0);
        }

        let Some(get_state) = resolve_xinput_symbol(SymbolLookup::Name("XInputGetState")) else {
            panic!("missing XInputGetState");
        };
        let Some(get_state_ex) = resolve_xinput_symbol(SymbolLookup::Ordinal(100)) else {
            panic!("missing ordinal #100 XInputGetStateEx");
        };
        assert_ne!(get_state.as_u64(), get_state_ex.as_u64());

        for ord in [2u16, 3, 4, 5, 7] {
            assert!(
                resolve_xinput_symbol(SymbolLookup::Ordinal(ord)).is_some(),
                "missing xinput ordinal #{ord}"
            );
        }
        assert!(resolve_xinput_symbol(SymbolLookup::Ordinal(999)).is_none());
        assert_eq!(BUILTIN_XINPUT_HANDLE.0, 0xFFFF_0000_0000_001D);
    }

    #[test]
    fn xinput_returns_not_connected_safely_for_invalid_user_and_missing_devices() {
        let mut state = XInputStateLayout::default();
        assert_eq!(xinput_get_state(4, &mut state), ERROR_DEVICE_NOT_CONNECTED);
        assert_eq!(
            xinput_get_state_ex(99, &mut state),
            ERROR_DEVICE_NOT_CONNECTED
        );
        assert_eq!(
            xinput_get_state(0, core::ptr::null_mut()),
            ERROR_BAD_ARGUMENTS
        );
        assert_eq!(
            xinput_get_state_ex(0, core::ptr::null_mut()),
            ERROR_BAD_ARGUMENTS
        );

        let mut hub = EvdevHub::new_for_dir(Path::new("/nonexistent/dev/input/dir"));
        assert!(hub.snapshot_slot(0).is_none());
        let vib = XInputVibrationLayout {
            w_left_motor_speed: 30000,
            w_right_motor_speed: 15000,
        };
        assert_eq!(xinput_set_state(4, &vib), ERROR_DEVICE_NOT_CONNECTED);
        assert_eq!(xinput_set_state(0, core::ptr::null()), ERROR_BAD_ARGUMENTS);
    }

    #[test]
    fn xinput_enforces_evdev_abi_sizes() {
        assert_eq!(core::mem::size_of::<InputEventLayout>(), 24);
        assert_eq!(core::mem::offset_of!(InputEventLayout, event_type), 16);
        assert_eq!(core::mem::offset_of!(InputEventLayout, code), 18);
        assert_eq!(core::mem::offset_of!(InputEventLayout, value), 20);
        assert_eq!(core::mem::size_of::<InputAbsInfoLayout>(), 24);
        assert_eq!(core::mem::size_of::<FfEffectLayout>(), 48);
        assert_eq!(core::mem::offset_of!(FfEffectLayout, u_rumble), 16);
    }
}
