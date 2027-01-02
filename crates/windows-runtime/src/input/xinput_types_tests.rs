// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `xinput_types.rs`.

use super::*;

#[test]
fn xinput_abi_layouts_and_evdev_axis_normalization_cover_extremes() {
    assert_eq!(core::mem::size_of::<XInputGamepadLayout>(), 12);
    assert_eq!(core::mem::size_of::<XInputStateLayout>(), 16);
    assert_eq!(core::mem::size_of::<XInputVibrationLayout>(), 4);
    assert_eq!(core::mem::size_of::<XInputCapabilitiesLayout>(), 20);
    assert_eq!(core::mem::size_of::<XInputBatteryInfoLayout>(), 2);
    assert_eq!(core::mem::offset_of!(XInputStateLayout, gamepad), 4);
    assert_eq!(
        core::mem::offset_of!(XInputCapabilitiesLayout, vibration),
        16
    );

    let std_range = EvdevAxisRange {
        min: -32768,
        max: 32767,
    };
    assert_eq!(
        normalize_axis_i16(-32768, std_range, AxisPolarity::Normal),
        -32768
    );
    assert_eq!(normalize_axis_i16(0, std_range, AxisPolarity::Normal), 0);
    assert_eq!(
        normalize_axis_i16(32767, std_range, AxisPolarity::Normal),
        32767
    );
    // Inversi sumbu Y: min evdev (atas) -> +32767 XInput, max evdev (bawah) -> -32768 XInput.
    assert_eq!(
        normalize_axis_i16(-32768, std_range, AxisPolarity::Inverted),
        32767
    );
    assert_eq!(
        normalize_axis_i16(32767, std_range, AxisPolarity::Inverted),
        -32768
    );
    // Rentang ekstrem / i32::MIN tidak boleh overflow.
    let full_i32 = EvdevAxisRange {
        min: i32::MIN,
        max: i32::MAX,
    };
    assert_eq!(
        normalize_axis_i16(i32::MIN, full_i32, AxisPolarity::Normal),
        -32768
    );
    assert_eq!(
        normalize_axis_i16(i32::MIN, full_i32, AxisPolarity::Inverted),
        32767
    );
    // Rentang degenerate min >= max kembali netral 0.
    let degen = EvdevAxisRange { min: 5, max: 5 };
    assert_eq!(normalize_axis_i16(5, degen, AxisPolarity::Normal), 0);
    assert_eq!(normalize_trigger_u8(5, degen), 0);

    // Normalisasi trigger pada rentang non-standar.
    let signed_trig = EvdevAxisRange {
        min: -32768,
        max: 32767,
    };
    assert_eq!(normalize_trigger_u8(-32768, signed_trig), 0);
    assert_eq!(normalize_trigger_u8(32767, signed_trig), 255);
    let ten_bit = EvdevAxisRange { min: 0, max: 1023 };
    assert_eq!(normalize_trigger_u8(0, ten_bit), 0);
    assert_eq!(normalize_trigger_u8(512, ten_bit), 127);
    assert_eq!(normalize_trigger_u8(1023, ten_bit), 255);
}

#[test]
fn xinput_evdev_button_hat_and_guide_mask_map_accurately() {
    let mut pad = GamepadButtonState::new();
    pad.apply_evdev_key(0x130, true); // BTN_SOUTH / BTN_A -> A
    pad.apply_evdev_key(0x131, true); // BTN_EAST / BTN_B -> B
    pad.apply_evdev_key(0x133, true); // BTN_NORTH / BTN_X -> X
    assert_eq!(
        pad.to_xinput_state(1, GuideButtonMask::Standard).gamepad.w_buttons,
        XINPUT_GAMEPAD_A | XINPUT_GAMEPAD_B | XINPUT_GAMEPAD_X
    );
    pad.apply_evdev_key(0x133, false);
    pad.apply_evdev_key(0x134, true); // BTN_WEST / BTN_Y -> Y
    assert_eq!(
        pad.to_xinput_state(2, GuideButtonMask::Standard).gamepad.w_buttons,
        XINPUT_GAMEPAD_A | XINPUT_GAMEPAD_B | XINPUT_GAMEPAD_Y
    );
    pad.apply_evdev_key(0x134, false);
    pad.apply_evdev_key(0x13b, true); // BTN_START -> START
    pad.apply_evdev_key(0x13c, true); // BTN_MODE -> GUIDE
    pad.apply_evdev_hat(-1, 1); // Left + Down

    let std_state = pad.to_xinput_state(7, GuideButtonMask::Standard);
    assert_eq!(std_state.dw_packet_number, 7);
    let expected_base = XINPUT_GAMEPAD_A
        | XINPUT_GAMEPAD_B
        | XINPUT_GAMEPAD_START
        | XINPUT_GAMEPAD_DPAD_LEFT
        | XINPUT_GAMEPAD_DPAD_DOWN;
    assert_eq!(std_state.gamepad.w_buttons, expected_base);

    let ex_state = pad.to_xinput_state(8, GuideButtonMask::IncludeGuide);
    assert_eq!(ex_state.dw_packet_number, 8);
    assert_eq!(
        ex_state.gamepad.w_buttons,
        expected_base | XINPUT_GAMEPAD_GUIDE
    );

    pad.apply_evdev_key(0x130, false);
    pad.apply_evdev_hat(0, 0);
    let cleared = pad.to_xinput_state(9, GuideButtonMask::IncludeGuide);
    assert_eq!(
        cleared.gamepad.w_buttons,
        XINPUT_GAMEPAD_B | XINPUT_GAMEPAD_START | XINPUT_GAMEPAD_GUIDE
    );
}
