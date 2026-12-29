// Copyright (c) budicuy by dolphin developer 2026
//! Unit test model gamepad kanonik, layout ABI DirectInput/HID, dan codec laporan HID.

use super::*;

#[test]
fn hid_gamepad_abi_layouts_match_windows_sdk() {
    assert_eq!(core::mem::size_of::<DiMouseStateLayout>(), 16);
    assert_eq!(core::mem::size_of::<DiMouseState2Layout>(), 20);
    assert_eq!(core::mem::size_of::<DiJoyStateLayout>(), 80);
    assert_eq!(core::mem::size_of::<DiJoyState2Layout>(), 272);
    assert_eq!(core::mem::size_of::<DiDeviceObjectDataLayout>(), 24);
    assert_eq!(core::mem::size_of::<DiDeviceInstanceWLayout>(), 1100);
    assert_eq!(core::mem::size_of::<DiDeviceInstanceALayout>(), 580);
    assert_eq!(core::mem::size_of::<DiDevCapsLayout>(), 44);
    assert_eq!(core::mem::size_of::<HidAttributesLayout>(), 12);
    assert_eq!(core::mem::size_of::<HidCapsLayout>(), 64);
    assert_eq!(core::mem::size_of::<HidButtonCapsLayout>(), 72);
    assert_eq!(core::mem::size_of::<HidValueCapsLayout>(), 72);
    assert_eq!(core::mem::size_of::<HidDataLayout>(), 8);
    assert_eq!(core::mem::size_of::<HidUsageAndPageLayout>(), 4);
}

#[test]
fn hid_gamepad_universal_ids_and_ig_tagging() {
    assert_eq!(assign_universal_hid_ids(0), (0x045E, 0x02FF, Some(0)));
    assert_eq!(assign_universal_hid_ids(3), (0x045E, 0x02FF, Some(3)));
    assert_eq!(assign_universal_hid_ids(4), (0x1209, 0x0001, None));
    assert_eq!(assign_universal_hid_ids(7), (0x1209, 0x0001, None));

    let mut buf = [0u8; 128];
    let n0 = format_hid_device_path(0, &mut buf);
    let p0 = core::str::from_utf8(&buf[..n0]).unwrap_or("");
    assert!(p0.starts_with(r"\\?\hid#vid_045e&pid_02ff&ig_00#slot_0#"));
    assert!(p0.ends_with("{4d1e55b2-f16f-11cf-88cb-001111000030}"));

    let n4 = format_hid_device_path(4, &mut buf);
    let p4 = core::str::from_utf8(&buf[..n4]).unwrap_or("");
    assert!(p4.starts_with(r"\\?\hid#vid_1209&pid_0001#slot_4#"));
    assert!(!p4.contains("&ig_"));
}

#[test]
fn hid_gamepad_report_roundtrip_and_hidp_decoders() {
    let mut st = CanonicalGamepadState::neutral(0);
    st.connected = true;
    st.buttons_mask = 0x0005;
    st.lx = -16384;
    st.ly = 32767;
    st.rx = 16384;
    st.ry = -32768;
    st.lt = 200;
    st.rt = 50;
    st.pov_hundredths_deg = 9000;

    let report = encode_hid_input_report(&st);
    assert_eq!(report[0], HID_REPORT_ID);
    assert_eq!(report.len(), HID_INPUT_REPORT_LEN);

    let caps = canonical_hid_caps();
    assert_eq!(caps.usage_page, 0x01);
    assert_eq!(caps.usage, 0x05);
    assert_eq!(caps.input_report_byte_length, 16);
    assert_eq!(caps.output_report_byte_length, 8);
    assert_eq!(caps.number_input_button_caps, 1);
    assert_eq!(caps.number_input_value_caps, 7);
    assert_eq!(caps.number_input_data_indices, 23);

    let mut tiny = [HidDataLayout::default(); 2];
    assert_eq!(
        decode_hid_data(&report, &mut tiny),
        Err(HIDP_STATUS_BUFFER_TOO_SMALL)
    );
    let mut full = [HidDataLayout::default(); 24];
    let count = match decode_hid_data(&report, &mut full) {
        Ok(c) => c,
        Err(e) => panic!("expected Ok, got {e:#x}"),
    };
    assert_eq!(count, 9);

    assert_eq!(decode_hid_usage_value(&report, 0x01, 0x30), Ok(16384));
    assert_eq!(decode_hid_scaled_usage_value(&report, 0x01, 0x30), Ok(-16384));
    assert_eq!(decode_hid_usage_value(&report, 0x01, 0x31), Ok(65535));
    assert_eq!(decode_hid_usage_value(&report, 0x01, 0x32), Ok(200));
    assert_eq!(decode_hid_usage_value(&report, 0x01, 0x35), Ok(50));
    assert_eq!(decode_hid_usage_value(&report, 0x01, 0x39), Ok(2));
    assert_eq!(
        decode_hid_usage_value(&report, 0x01, 0x99),
        Err(HIDP_STATUS_USAGE_NOT_FOUND)
    );

    let mut usages = [HidUsageAndPageLayout::default(); 16];
    let uc = match decode_hid_usages_ex(&report, &mut usages) {
        Ok(c) => c,
        Err(e) => panic!("expected Ok, got {e:#x}"),
    };
    assert_eq!(uc, 2);
    assert_eq!(
        usages[0],
        HidUsageAndPageLayout {
            usage_page: 0x09,
            usage: 1
        }
    );
    assert_eq!(
        usages[1],
        HidUsageAndPageLayout {
            usage_page: 0x09,
            usage: 3
        }
    );

    let rumble_pkt = [HID_REPORT_ID, 0x34, 0x12, 0x78, 0x56, 10, 0, 0];
    assert_eq!(decode_hid_output_rumble(&rumble_pkt), Some((0x1234, 0x5678)));
    assert_eq!(decode_hid_output_rumble(&[1, 2, 3]), None);
}

#[test]
fn hid_gamepad_dinput_range_deadzone_and_dwsize() {
    let mut st = CanonicalGamepadState::neutral(0);
    st.lx = 1000;
    st.ly = 32767;
    st.pov_hundredths_deg = 18000;
    st.buttons_mask = 0x0003;

    let j_std = project_dinput_joystate(&st, 0, 65535, 1000);
    assert_eq!(j_std.l_x, 32768);
    assert_eq!(j_std.l_y, 65535);
    assert_eq!(j_std.rgdw_pov[0], 18000);
    assert_eq!(j_std.rgb_buttons[0], 0x80);
    assert_eq!(j_std.rgb_buttons[1], 0x80);
    assert_eq!(j_std.rgb_buttons[2], 0);

    let j_signed = project_dinput_joystate(&st, -32768, 32767, 0);
    assert!(j_signed.l_x > 0 && j_signed.l_x < 2000);
    assert_eq!(j_signed.l_y, 32767);

    let j2 = project_dinput_joystate2(&st, -32768, 32767, 0);
    assert_eq!(j2.l_y, 32767);
    assert_eq!(j2.rgb_buttons[0], 0x80);

    assert!(validate_dinput_instance_size(1100, true));
    assert!(validate_dinput_instance_size(1080, true));
    assert!(!validate_dinput_instance_size(580, true));
    assert!(validate_dinput_instance_size(580, false));
    assert!(validate_dinput_instance_size(560, false));
    assert!(!validate_dinput_instance_size(100, false));
    assert!(!validate_dinput_instance_size(0, true));
}

#[test]
fn hid_gamepad_xinput_projection_respects_guide_mask() {
    let mut st = CanonicalGamepadState::neutral(0);
    st.connected = true;
    st.generation = 42;
    st.xinput_buttons = 0x1000 | XINPUT_GAMEPAD_GUIDE;
    st.guide_pressed = true;
    st.lx = -1234;
    st.lt = 99;

    let std_state = project_xinput_state(&st, GuideButtonMask::Standard);
    assert_eq!(std_state.dw_packet_number, 42);
    assert_eq!(std_state.gamepad.w_buttons, 0x1000);
    assert_eq!(std_state.gamepad.s_thumb_lx, -1234);
    assert_eq!(std_state.gamepad.b_left_trigger, 99);

    let ex_state = project_xinput_state(&st, GuideButtonMask::IncludeGuide);
    assert_eq!(ex_state.gamepad.w_buttons, 0x1000 | XINPUT_GAMEPAD_GUIDE);
}
