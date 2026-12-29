// Copyright (c) budicuy by dolphin developer 2026
//! Model gamepad kanonik 8-slot, layout ABI DirectInput 8, dan codec laporan HID `#![no_std]` (Miri-verified).

mod abi;
mod codec;
#[cfg(test)]
mod tests;

pub use abi::{
    DiDevCapsLayout, DiDeviceInstanceALayout, DiDeviceInstanceWLayout, DiDeviceObjectDataLayout,
    DiJoyState2Layout, DiJoyStateLayout, DiMouseState2Layout, DiMouseStateLayout,
    HidAttributesLayout, HidButtonCapsLayout, HidCapsLayout, HidDataLayout,
    HidPreparsedDescriptorLayout, HidUsageAndPageLayout, HidValueCapsLayout,
};
pub use codec::{
    canonical_hid_button_caps, canonical_hid_caps, canonical_hid_value_caps, decode_hid_data,
    decode_hid_output_rumble, decode_hid_scaled_usage_value, decode_hid_usage_value,
    decode_hid_usages_ex, encode_hid_input_report,
};

use crate::input::xinput_types::{
    GuideButtonMask, XINPUT_GAMEPAD_GUIDE, XInputGamepadLayout, XInputStateLayout,
};

/// Jumlah maksimum slot gamepad kanonik (slot `0..4` juga diekspos ke XInput).
pub const MAX_GAMEPAD_SLOTS: usize = 8;
/// VID Universal Standard HID Gamepad untuk slot XInput `0..4`.
pub const UNIVERSAL_XINPUT_VID: u16 = 0x045E;
/// PID Universal Standard HID Gamepad untuk slot XInput `0..4`.
pub const UNIVERSAL_XINPUT_PID: u16 = 0x02FF;
/// VID Universal Standard HID Gamepad untuk slot generik `4..8`.
pub const UNIVERSAL_GENERIC_VID: u16 = 0x1209;
/// PID Universal Standard HID Gamepad untuk slot generik `4..8`.
pub const UNIVERSAL_GENERIC_PID: u16 = 0x0001;
/// Panjang laporan input HID kanonik (termasuk byte `ReportId = 1`).
pub const HID_INPUT_REPORT_LEN: usize = 16;
/// Panjang laporan output rumble HID kanonik (termasuk byte `ReportId = 1`).
pub const HID_OUTPUT_REPORT_LEN: usize = 8;
/// Identifikasi laporan HID kanonik.
pub const HID_REPORT_ID: u8 = 1;
/// Nilai POV hat netral pada DirectInput (dalam seperseratus derajat).
pub const POV_CENTERED: u32 = 0xFFFF_FFFF;

/// Kode status sukses `HidP_*` (`HIDP_STATUS_SUCCESS`).
pub const HIDP_STATUS_SUCCESS: u32 = 0x0011_0000;
/// Kode error `HidP_*` ketika preparsed data tidak valid.
pub const HIDP_STATUS_INVALID_PREPARSED_DATA: u32 = 0xC011_0001;
/// Kode error `HidP_*` ketika buffer output terlalu kecil.
pub const HIDP_STATUS_BUFFER_TOO_SMALL: u32 = 0xC011_0004;
/// Kode error `HidP_*` ketika usage tidak ditemukan.
pub const HIDP_STATUS_USAGE_NOT_FOUND: u32 = 0xC011_0006;
/// Kode error `HidP_*` ketika data index tidak ditemukan.
pub const HIDP_STATUS_DATA_INDEX_NOT_FOUND: u32 = 0xC011_0007;
/// Kode error `HidP_*` ketika panjang buffer laporan tidak mencukupi.
pub const HIDP_STATUS_INVALID_REPORT_LENGTH: u32 = 0xC011_000A;
/// Kode error `HidP_*` ketika nilai usage berada di luar rentang valid.
pub const HIDP_STATUS_VALUE_OUT_OF_RANGE: u32 = 0xC011_000B;

/// Magic identifier untuk `HidPreparsedDescriptorLayout` yang dipakai bersama `RawInput` & `hid.dll`.
pub const HID_PREPARSED_MAGIC: u64 = 0x4450_4948_3130_5652;

/// Ukuran penuh `DIDEVICEINSTANCEW` Windows SDK (byte).
pub const DIDEVICEINSTANCEW_SIZE: u32 = 1100;
/// Ukuran subset DX3 `DIDEVICEINSTANCEW` (byte).
pub const DIDEVICEINSTANCEW_DX3_SIZE: u32 = 1080;
/// Ukuran penuh `DIDEVICEINSTANCEA` Windows SDK (byte).
pub const DIDEVICEINSTANCEA_SIZE: u32 = 580;
/// Ukuran subset DX3 `DIDEVICEINSTANCEA` (byte).
pub const DIDEVICEINSTANCEA_DX3_SIZE: u32 = 560;

/// GUID standar Windows `GUID_DEVINTERFACE_HID` (`{4D1E55B2-F16F-11CF-88CB-001111000030}`).
pub const GUID_DEVINTERFACE_HID: [u8; 16] = [
    0xB2, 0x55, 0x1E, 0x4D, 0x6F, 0xF1, 0xCF, 0x11, 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30,
];

/// Usage page HID Generic Desktop Controls (`0x01`).
pub const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
/// Usage page HID Button (`0x09`).
pub const HID_USAGE_PAGE_BUTTON: u16 = 0x09;
/// Usage HID Gamepad (`0x05`).
pub const HID_USAGE_GAMEPAD: u16 = 0x05;

const HID_PATH_SUFFIX: &[u8] = b"{4d1e55b2-f16f-11cf-88cb-001111000030}";


/// CanonicalGamepadState - Status kanonik satu slot gamepad untuk proyeksi lintas-API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalGamepadState {
    /// `true` bila perangkat fisik aktif pada slot ini.
    pub connected: bool,
    /// Vendor ID perangkat keras asli (internal `EvdevHub`).
    pub hw_vendor_id: u16,
    /// Product ID perangkat keras asli (internal `EvdevHub`).
    pub hw_product_id: u16,
    /// Vendor ID Universal Standard HID yang diekspos ke guest.
    pub hid_vendor_id: u16,
    /// Product ID Universal Standard HID yang diekspos ke guest.
    pub hid_product_id: u16,
    /// Nomor versi rilis perangkat.
    pub version: u16,
    /// Nama perangkat UTF-8 dari `EVIOCGNAME`.
    pub name_utf8: [u8; 128],
    /// Nomor serial UTF-8 bila tersedia.
    pub serial_utf8: [u8; 64],
    /// Generasi snapshot (naik tiap ada perubahan input).
    pub generation: u32,
    /// Bitmask hingga 32 tombol generik.
    pub buttons_mask: u32,
    /// Bitmask tombol XInput (termasuk `XINPUT_GAMEPAD_GUIDE` sebelum disaring).
    pub xinput_buttons: u16,
    /// Status tombol Guide/Home.
    pub guide_pressed: bool,
    /// Stick kiri X (`-32768..=32767`).
    pub lx: i16,
    /// Stick kiri Y (`-32768..=32767`, atas positif).
    pub ly: i16,
    /// Stick kanan X (`-32768..=32767`).
    pub rx: i16,
    /// Stick kanan Y (`-32768..=32767`, atas positif).
    pub ry: i16,
    /// Trigger kiri (`0..=255`).
    pub lt: u8,
    /// Trigger kanan (`0..=255`).
    pub rt: u8,
    /// Arah POV hat (seperseratus derajat, `POV_CENTERED` = netral).
    pub pov_hundredths_deg: u32,
    /// Motor getar kuat terakhir (`0..=65535`).
    pub rumble_left: u16,
    /// Motor getar lemah terakhir (`0..=65535`).
    pub rumble_right: u16,
}

impl CanonicalGamepadState {
    /// neutral - Membuat status kanonik netral untuk indeks `slot` tertentu.
    pub fn neutral(slot: usize) -> Self {
        let (hid_vendor_id, hid_product_id, _) = assign_universal_hid_ids(slot);
        Self {
            connected: false,
            hw_vendor_id: 0,
            hw_product_id: 0,
            hid_vendor_id,
            hid_product_id,
            version: 0x0100,
            name_utf8: [0; 128],
            serial_utf8: [0; 64],
            generation: 1,
            buttons_mask: 0,
            xinput_buttons: 0,
            guide_pressed: false,
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 0,
            pov_hundredths_deg: POV_CENTERED,
            rumble_left: 0,
            rumble_right: 0,
        }
    }
}

/// assign_universal_hid_ids - Menetapkan VID:PID Universal Standard HID dan tag `&IG_0N` per slot.
pub const fn assign_universal_hid_ids(slot: usize) -> (u16, u16, Option<u8>) {
    if slot < 4 {
        (UNIVERSAL_XINPUT_VID, UNIVERSAL_XINPUT_PID, Some(slot as u8))
    } else {
        (UNIVERSAL_GENERIC_VID, UNIVERSAL_GENERIC_PID, None)
    }
}

fn push_ascii_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) {
    for &b in src {
        if *pos >= dst.len() {
            break;
        }
        dst[*pos] = b;
        *pos += 1;
    }
}

fn push_hex_u16_lower(dst: &mut [u8], pos: &mut usize, val: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in [12u32, 8, 4, 0] {
        let nibble = usize::from((val >> shift) & 0x0F);
        push_ascii_bytes(dst, pos, &[HEX[nibble]]);
    }
}

fn push_dec_u8_two_digits(dst: &mut [u8], pos: &mut usize, val: u8) {
    let hi = b'0' + (val / 10) % 10;
    let lo = b'0' + (val % 10);
    push_ascii_bytes(dst, pos, &[hi, lo]);
}

/// format_hid_device_path - Memformat path interface perangkat HID lengkap dengan tag `&ig_0N` untuk slot `0..4`.
///
/// # Parameters
/// - `slot`: Indeks slot kanonik (`0..8`).
/// - `out`: Buffer tujuan 128 byte UTF-8/ASCII.
///
/// # Returns
/// Panjang byte valid yang ditulis ke `out`.
pub fn format_hid_device_path(slot: usize, out: &mut [u8; 128]) -> usize {
    let (vid, pid, ig_opt) = assign_universal_hid_ids(slot);
    let mut pos = 0usize;
    push_ascii_bytes(out, &mut pos, br"\\?\hid#vid_");
    push_hex_u16_lower(out, &mut pos, vid);
    push_ascii_bytes(out, &mut pos, b"&pid_");
    push_hex_u16_lower(out, &mut pos, pid);
    if let Some(ig) = ig_opt {
        push_ascii_bytes(out, &mut pos, b"&ig_");
        push_dec_u8_two_digits(out, &mut pos, ig);
    }
    push_ascii_bytes(out, &mut pos, b"#slot_");
    let slot_digit = b'0' + u8::try_from(slot % 10).unwrap_or(0);
    push_ascii_bytes(out, &mut pos, &[slot_digit, b'#']);
    push_ascii_bytes(out, &mut pos, HID_PATH_SUFFIX);
    pos
}

/// project_xinput_state - Memproyeksikan `CanonicalGamepadState` ke `XInputStateLayout`.
pub fn project_xinput_state(
    state: &CanonicalGamepadState,
    guide_mask: GuideButtonMask,
) -> XInputStateLayout {
    let w_buttons = match guide_mask {
        GuideButtonMask::Standard => state.xinput_buttons & !XINPUT_GAMEPAD_GUIDE,
        GuideButtonMask::IncludeGuide => state.xinput_buttons,
    };
    XInputStateLayout {
        dw_packet_number: state.generation,
        gamepad: XInputGamepadLayout {
            w_buttons,
            b_left_trigger: state.lt,
            b_right_trigger: state.rt,
            s_thumb_lx: state.lx,
            s_thumb_ly: state.ly,
            s_thumb_rx: state.rx,
            s_thumb_ry: state.ry,
        },
    }
}

fn scale_dinput_axis(value: i16, range_min: i32, range_max: i32, deadzone_10k: u32) -> i32 {
    if range_max <= range_min {
        return range_min;
    }
    let dz = deadzone_10k.min(10_000);
    let mag = i64::from(value).abs();
    let dz_thresh = (32_767i64 * i64::from(dz)) / 10_000i64;
    let clamped = if mag <= dz_thresh {
        0i64
    } else {
        i64::from(value)
    };
    let span = i64::from(range_max) - i64::from(range_min);
    let offset = clamped + 32_768i64;
    let scaled = i64::from(range_min) + (offset * span) / 65_535i64;
    i32::try_from(scaled.clamp(i64::from(range_min), i64::from(range_max))).unwrap_or(range_min)
}

fn scale_dinput_trigger(value: u8, range_min: i32, range_max: i32) -> i32 {
    if range_max <= range_min {
        return range_min;
    }
    let span = i64::from(range_max) - i64::from(range_min);
    let scaled = i64::from(range_min) + (i64::from(value) * span) / 255i64;
    i32::try_from(scaled.clamp(i64::from(range_min), i64::from(range_max))).unwrap_or(range_min)
}

/// project_dinput_joystate - Memproyeksikan status kanonik ke `DIJOYSTATE` (`80 byte`).
pub fn project_dinput_joystate(
    state: &CanonicalGamepadState,
    range_min: i32,
    range_max: i32,
    deadzone_10k: u32,
) -> DiJoyStateLayout {
    let mut out = DiJoyStateLayout {
        l_x: scale_dinput_axis(state.lx, range_min, range_max, deadzone_10k),
        l_y: scale_dinput_axis(state.ly, range_min, range_max, deadzone_10k),
        l_z: scale_dinput_trigger(state.lt, range_min, range_max),
        l_rx: scale_dinput_axis(state.rx, range_min, range_max, deadzone_10k),
        l_ry: scale_dinput_axis(state.ry, range_min, range_max, deadzone_10k),
        l_rz: scale_dinput_trigger(state.rt, range_min, range_max),
        rgl_slider: [0; 2],
        rgdw_pov: [state.pov_hundredths_deg, POV_CENTERED, POV_CENTERED, POV_CENTERED],
        rgb_buttons: [0; 32],
    };
    for (idx, dst) in out.rgb_buttons.iter_mut().enumerate() {
        if ((state.buttons_mask >> idx) & 1) != 0 {
            *dst = 0x80;
        }
    }
    out
}

/// project_dinput_joystate2 - Memproyeksikan status kanonik ke `DIJOYSTATE2` (`272 byte`).
pub fn project_dinput_joystate2(
    state: &CanonicalGamepadState,
    range_min: i32,
    range_max: i32,
    deadzone_10k: u32,
) -> DiJoyState2Layout {
    let base = project_dinput_joystate(state, range_min, range_max, deadzone_10k);
    let mut out = DiJoyState2Layout {
        l_x: base.l_x,
        l_y: base.l_y,
        l_z: base.l_z,
        l_rx: base.l_rx,
        l_ry: base.l_ry,
        l_rz: base.l_rz,
        rgl_slider: base.rgl_slider,
        rgdw_pov: base.rgdw_pov,
        ..DiJoyState2Layout::default()
    };
    out.rgb_buttons[..32].copy_from_slice(&base.rgb_buttons);
    out
}

/// validate_dinput_instance_size - Memvalidasi `dwSize` struct `DIDEVICEINSTANCEW`/`A` (penuh & subset DX3).
pub const fn validate_dinput_instance_size(dw_size: u32, is_wide: bool) -> bool {
    if is_wide {
        dw_size == DIDEVICEINSTANCEW_SIZE || dw_size == DIDEVICEINSTANCEW_DX3_SIZE
    } else {
        dw_size == DIDEVICEINSTANCEA_SIZE || dw_size == DIDEVICEINSTANCEA_DX3_SIZE
    }
}

