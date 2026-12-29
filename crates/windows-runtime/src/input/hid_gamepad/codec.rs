// Copyright (c) budicuy by dolphin developer 2026
//! Encoder/decoder laporan HID input 16-byte dan output rumble 8-byte.

use super::{
    CanonicalGamepadState, HID_INPUT_REPORT_LEN, HID_OUTPUT_REPORT_LEN, HID_REPORT_ID,
    HID_USAGE_GAMEPAD, HID_USAGE_PAGE_BUTTON, HID_USAGE_PAGE_GENERIC, HIDP_STATUS_BUFFER_TOO_SMALL,
    HIDP_STATUS_INVALID_PREPARSED_DATA, HIDP_STATUS_USAGE_NOT_FOUND, HidButtonCapsLayout,
    HidCapsLayout, HidDataLayout, HidUsageAndPageLayout, HidValueCapsLayout, POV_CENTERED,
};

fn i16_to_u16_axis(val: i16) -> u16 {
    let shifted = i32::from(val) + 32_768;
    u16::try_from(shifted.clamp(0, 65_535)).unwrap_or(32_768)
}

fn pov_to_hat_nibble(pov_hundredths_deg: u32) -> u8 {
    if pov_hundredths_deg == POV_CENTERED || pov_hundredths_deg >= 36_000 {
        return 8;
    }
    u8::try_from((pov_hundredths_deg / 4_500) % 8).unwrap_or(8)
}

/// encode_hid_input_report - Mengodekan `CanonicalGamepadState` ke laporan input HID kanonik 16 byte.
pub fn encode_hid_input_report(state: &CanonicalGamepadState) -> [u8; HID_INPUT_REPORT_LEN] {
    let mut r = [0u8; HID_INPUT_REPORT_LEN];
    let btn_lo = (state.buttons_mask & 0xFFFF) as u16;
    let btn_hi = ((state.buttons_mask >> 16) & 0xFFFF) as u16;
    r[0] = HID_REPORT_ID;
    r[1..3].copy_from_slice(&btn_lo.to_le_bytes());
    r[3..5].copy_from_slice(&i16_to_u16_axis(state.lx).to_le_bytes());
    r[5..7].copy_from_slice(&i16_to_u16_axis(state.ly).to_le_bytes());
    r[7..9].copy_from_slice(&i16_to_u16_axis(state.rx).to_le_bytes());
    r[9..11].copy_from_slice(&i16_to_u16_axis(state.ry).to_le_bytes());
    r[11] = state.lt;
    r[12] = state.rt;
    r[13] = pov_to_hat_nibble(state.pov_hundredths_deg);
    r[14..16].copy_from_slice(&btn_hi.to_le_bytes());
    r
}

/// decode_hid_output_rumble - Mem-parse output report rumble HID 8 byte `(left_motor, right_motor)`.
pub fn decode_hid_output_rumble(report: &[u8]) -> Option<(u16, u16)> {
    if report.len() < HID_OUTPUT_REPORT_LEN || report[0] != HID_REPORT_ID {
        return None;
    }
    let left = u16::from_le_bytes([report[1], report[2]]);
    let right = u16::from_le_bytes([report[3], report[4]]);
    Some((left, right))
}

/// canonical_hid_caps - Mengembalikan deskriptor `HIDP_CAPS` untuk laporan kanonik 16B/8B.
pub fn canonical_hid_caps() -> HidCapsLayout {
    HidCapsLayout {
        usage: HID_USAGE_GAMEPAD,
        usage_page: HID_USAGE_PAGE_GENERIC,
        input_report_byte_length: 16,
        output_report_byte_length: 8,
        feature_report_byte_length: 0,
        reserved: [0; 17],
        number_link_collection_nodes: 1,
        number_input_button_caps: 1,
        number_input_value_caps: 7,
        number_input_data_indices: 23,
        number_output_button_caps: 0,
        number_output_value_caps: 0,
        number_output_data_indices: 0,
        number_feature_button_caps: 0,
        number_feature_value_caps: 0,
        number_feature_data_indices: 0,
    }
}

/// canonical_hid_button_caps - Mengembalikan satu grup `HIDP_BUTTON_CAPS` (tombol 1..=16).
pub fn canonical_hid_button_caps() -> HidButtonCapsLayout {
    HidButtonCapsLayout {
        usage_page: HID_USAGE_PAGE_BUTTON,
        report_id: HID_REPORT_ID,
        is_range: 1,
        is_absolute: 1,
        report_count: 16,
        usage_min: 1,
        usage_max: 16,
        data_index_min: 0,
        data_index_max: 15,
        ..HidButtonCapsLayout::default()
    }
}

/// canonical_hid_value_caps - Mengembalikan 7 `HIDP_VALUE_CAPS` (X, Y, Z/LT, Rx, Ry, Rz/RT, Hat).
pub fn canonical_hid_value_caps() -> [HidValueCapsLayout; 7] {
    let mk = |usage: u16, data_index: u16, bit_size: u16, lmax: i32, pmin: i32, pmax: i32| {
        HidValueCapsLayout {
            usage_page: HID_USAGE_PAGE_GENERIC,
            report_id: HID_REPORT_ID,
            is_absolute: 1,
            has_null: u8::from(usage == 0x39),
            bit_size,
            report_count: 1,
            logical_min: 0,
            logical_max: lmax,
            physical_min: pmin,
            physical_max: pmax,
            usage,
            data_index,
            ..HidValueCapsLayout::default()
        }
    };
    [
        mk(0x30, 16, 16, 65_535, -32_768, 32_767),
        mk(0x31, 17, 16, 65_535, -32_768, 32_767),
        mk(0x32, 18, 8, 255, 0, 255),
        mk(0x33, 19, 16, 65_535, -32_768, 32_767),
        mk(0x34, 20, 16, 65_535, -32_768, 32_767),
        mk(0x35, 21, 8, 255, 0, 255),
        mk(0x39, 22, 4, 7, 0, 315),
    ]
}

fn read_value_by_index(report: &[u8; HID_INPUT_REPORT_LEN], idx: u16) -> u32 {
    match idx {
        16 => u32::from(u16::from_le_bytes([report[3], report[4]])),
        17 => u32::from(u16::from_le_bytes([report[5], report[6]])),
        18 => u32::from(report[11]),
        19 => u32::from(u16::from_le_bytes([report[7], report[8]])),
        20 => u32::from(u16::from_le_bytes([report[9], report[10]])),
        21 => u32::from(report[12]),
        22 => u32::from(report[13]),
        _ => 0,
    }
}

fn validate_report_slice(report: &[u8]) -> Result<&[u8; HID_INPUT_REPORT_LEN], u32> {
    if report.len() < HID_INPUT_REPORT_LEN || report[0] != HID_REPORT_ID {
        return Err(HIDP_STATUS_INVALID_PREPARSED_DATA);
    }
    report[..HID_INPUT_REPORT_LEN]
        .try_into()
        .map_err(|_| HIDP_STATUS_INVALID_PREPARSED_DATA)
}

/// decode_hid_data - Menguraikan laporan input HID 16B menjadi daftar `HidDataLayout` (tombol aktif + 7 sumbu).
pub fn decode_hid_data(report: &[u8], out: &mut [HidDataLayout]) -> Result<usize, u32> {
    let r = validate_report_slice(report)?;
    let buttons = u16::from_le_bytes([r[1], r[2]]);
    let needed = usize::try_from(buttons.count_ones()).unwrap_or(0) + 7;
    if out.len() < needed {
        return Err(HIDP_STATUS_BUFFER_TOO_SMALL);
    }
    let mut pos = 0usize;
    for bit in 0u16..16 {
        if ((buttons >> bit) & 1) != 0 {
            out[pos] = HidDataLayout {
                data_index: bit,
                reserved: 0,
                raw_value: 1,
            };
            pos += 1;
        }
    }
    for idx in 16u16..23 {
        out[pos] = HidDataLayout {
            data_index: idx,
            reserved: 0,
            raw_value: read_value_by_index(r, idx),
        };
        pos += 1;
    }
    Ok(pos)
}

/// decode_hid_usage_value - Membaca nilai unsigned satu sumbu/hat dari laporan HID 16B (`HidP_GetUsageValue`).
pub fn decode_hid_usage_value(report: &[u8], usage_page: u16, usage: u16) -> Result<u32, u32> {
    let r = validate_report_slice(report)?;
    if usage_page != HID_USAGE_PAGE_GENERIC {
        return Err(HIDP_STATUS_USAGE_NOT_FOUND);
    }
    let idx = match usage {
        0x30 => 16,
        0x31 => 17,
        0x32 => 18,
        0x33 => 19,
        0x34 => 20,
        0x35 => 21,
        0x39 => 22,
        _ => return Err(HIDP_STATUS_USAGE_NOT_FOUND),
    };
    Ok(read_value_by_index(r, idx))
}

/// decode_hid_scaled_usage_value - Membaca nilai signed/scaled satu sumbu dari laporan HID 16B (`HidP_GetScaledUsageValue`).
pub fn decode_hid_scaled_usage_value(
    report: &[u8],
    usage_page: u16,
    usage: u16,
) -> Result<i32, u32> {
    let raw = decode_hid_usage_value(report, usage_page, usage)?;
    match usage {
        0x30 | 0x31 | 0x33 | 0x34 => Ok(i32::try_from(raw).unwrap_or(0) - 32_768),
        0x32 | 0x35 => Ok(i32::try_from(raw).unwrap_or(0)),
        0x39 => {
            if raw < 8 {
                Ok(i32::try_from(raw * 45).unwrap_or(0))
            } else {
                Ok(-1)
            }
        }
        _ => Err(HIDP_STATUS_USAGE_NOT_FOUND),
    }
}

/// decode_hid_usages_ex - Menguraikan seluruh tombol aktif (`HidP_GetUsagesEx`).
pub fn decode_hid_usages_ex(
    report: &[u8],
    out: &mut [HidUsageAndPageLayout],
) -> Result<usize, u32> {
    let r = validate_report_slice(report)?;
    let buttons = u16::from_le_bytes([r[1], r[2]]);
    let needed = usize::try_from(buttons.count_ones()).unwrap_or(0);
    if out.len() < needed {
        return Err(HIDP_STATUS_BUFFER_TOO_SMALL);
    }
    let mut pos = 0usize;
    for bit in 0u16..16 {
        if ((buttons >> bit) & 1) != 0 {
            out[pos] = HidUsageAndPageLayout {
                usage: bit + 1,
                usage_page: HID_USAGE_PAGE_BUTTON,
            };
            pos += 1;
        }
    }
    Ok(pos)
}

