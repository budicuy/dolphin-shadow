// Copyright (c) budicuy by dolphin developer 2026
//! Tipe ABI XInput dan pemetaan input Linux `evdev` murni `#![no_std]` (Miri-verified).

/// Kode sukses Win32 (`ERROR_SUCCESS`).
pub const ERROR_SUCCESS: u32 = 0;
/// Kode error XInput ketika controller tidak terhubung (`ERROR_DEVICE_NOT_CONNECTED`).
pub const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;
/// Kode error XInput ketika antrean keystroke kosong (`ERROR_EMPTY`).
pub const ERROR_EMPTY: u32 = 4306;
/// Jumlah maksimum slot user XInput (`0..4`).
pub const XINPUT_MAX_USERS: usize = 4;

/// Bit tombol D-pad atas (`XINPUT_GAMEPAD_DPAD_UP`).
pub const XINPUT_GAMEPAD_DPAD_UP: u16 = 0x0001;
/// Bit tombol D-pad bawah (`XINPUT_GAMEPAD_DPAD_DOWN`).
pub const XINPUT_GAMEPAD_DPAD_DOWN: u16 = 0x0002;
/// Bit tombol D-pad kiri (`XINPUT_GAMEPAD_DPAD_LEFT`).
pub const XINPUT_GAMEPAD_DPAD_LEFT: u16 = 0x0004;
/// Bit tombol D-pad kanan (`XINPUT_GAMEPAD_DPAD_RIGHT`).
pub const XINPUT_GAMEPAD_DPAD_RIGHT: u16 = 0x0008;
/// Bit tombol Start (`XINPUT_GAMEPAD_START`).
pub const XINPUT_GAMEPAD_START: u16 = 0x0010;
/// Bit tombol Back/Select (`XINPUT_GAMEPAD_BACK`).
pub const XINPUT_GAMEPAD_BACK: u16 = 0x0020;
/// Bit tombol klik stick kiri (`XINPUT_GAMEPAD_LEFT_THUMB`).
pub const XINPUT_GAMEPAD_LEFT_THUMB: u16 = 0x0040;
/// Bit tombol klik stick kanan (`XINPUT_GAMEPAD_RIGHT_THUMB`).
pub const XINPUT_GAMEPAD_RIGHT_THUMB: u16 = 0x0080;
/// Bit tombol bahu kiri (`XINPUT_GAMEPAD_LEFT_SHOULDER`).
pub const XINPUT_GAMEPAD_LEFT_SHOULDER: u16 = 0x0100;
/// Bit tombol bahu kanan (`XINPUT_GAMEPAD_RIGHT_SHOULDER`).
pub const XINPUT_GAMEPAD_RIGHT_SHOULDER: u16 = 0x0200;
/// Bit tombol Guide rahasia untuk ordinal `#100` `XInputGetStateEx` (`XINPUT_GAMEPAD_GUIDE`).
pub const XINPUT_GAMEPAD_GUIDE: u16 = 0x0400;
/// Bit tombol A (`XINPUT_GAMEPAD_A`).
pub const XINPUT_GAMEPAD_A: u16 = 0x1000;
/// Bit tombol B (`XINPUT_GAMEPAD_B`).
pub const XINPUT_GAMEPAD_B: u16 = 0x2000;
/// Bit tombol X (`XINPUT_GAMEPAD_X`).
pub const XINPUT_GAMEPAD_X: u16 = 0x4000;
/// Bit tombol Y (`XINPUT_GAMEPAD_Y`).
pub const XINPUT_GAMEPAD_Y: u16 = 0x8000;

/// Tipe perangkat controller XInput (`XINPUT_DEVTYPE_GAMEPAD`).
pub const XINPUT_DEVTYPE_GAMEPAD: u8 = 0x01;
/// Sub-tipe perangkat gamepad standar (`XINPUT_DEVSUBTYPE_GAMEPAD`).
pub const XINPUT_DEVSUBTYPE_GAMEPAD: u8 = 0x01;
/// Tipe baterai kabel/USB (`BATTERY_TYPE_WIRED`).
pub const BATTERY_TYPE_WIRED: u8 = 0x01;
/// Level baterai penuh (`BATTERY_LEVEL_FULL`).
pub const BATTERY_LEVEL_FULL: u8 = 0x03;

/// AxisPolarity - Menentukan apakah arah sumbu analog Linux `evdev` perlu dibalik ke XInput.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxisPolarity {
    /// Nilai kecil di evdev dipetakan ke nilai negatif XInput (sumbu X).
    Normal,
    /// Nilai kecil di evdev dipetakan ke nilai positif XInput (sumbu Y).
    Inverted,
}

/// GuideButtonMask - Menentukan apakah bit `XINPUT_GAMEPAD_GUIDE` (`0x0400`) diekspos ke guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuideButtonMask {
    /// API standar (`XInputGetState`): sembunyikan bit `0x0400`.
    Standard,
    /// API ordinal `#100` (`XInputGetStateEx`): sertakan bit `0x0400`.
    IncludeGuide,
}

/// EvdevAxisRange - Rentang `(min, max)` sumbu `ABS_*` dari `EVIOCGABS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvdevAxisRange {
    /// Batas bawah nilai mentah sumbu.
    pub min: i32,
    /// Batas atas nilai mentah sumbu.
    pub max: i32,
}

const _: () = assert!(core::mem::size_of::<EvdevAxisRange>() == 8);

/// XInputGamepadLayout - Representasi ABI `XINPUT_GAMEPAD` Windows (12 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XInputGamepadLayout {
    /// Bitmask tombol digital aktif.
    pub w_buttons: u16,
    /// Nilai trigger kiri (`0..=255`).
    pub b_left_trigger: u8,
    /// Nilai trigger kanan (`0..=255`).
    pub b_right_trigger: u8,
    /// Sumbu horizontal stick kiri (`-32768..=32767`).
    pub s_thumb_lx: i16,
    /// Sumbu vertikal stick kiri (`-32768..=32767`).
    pub s_thumb_ly: i16,
    /// Sumbu horizontal stick kanan (`-32768..=32767`).
    pub s_thumb_rx: i16,
    /// Sumbu vertikal stick kanan (`-32768..=32767`).
    pub s_thumb_ry: i16,
}

const _: () = assert!(core::mem::size_of::<XInputGamepadLayout>() == 12);
const _: () = assert!(core::mem::offset_of!(XInputGamepadLayout, b_left_trigger) == 2);
const _: () = assert!(core::mem::offset_of!(XInputGamepadLayout, s_thumb_lx) == 4);

/// XInputStateLayout - Representasi ABI `XINPUT_STATE` Windows (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XInputStateLayout {
    /// Nomor paket yang naik setiap kali status berubah.
    pub dw_packet_number: u32,
    /// Status tombol, trigger, dan sumbu analog.
    pub gamepad: XInputGamepadLayout,
}

const _: () = assert!(core::mem::size_of::<XInputStateLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(XInputStateLayout, gamepad) == 4);

/// XInputVibrationLayout - Representasi ABI `XINPUT_VIBRATION` Windows (4 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XInputVibrationLayout {
    /// Kecepatan motor frekuensi rendah (kuat).
    pub w_left_motor_speed: u16,
    /// Kecepatan motor frekuensi tinggi (lemah).
    pub w_right_motor_speed: u16,
}

const _: () = assert!(core::mem::size_of::<XInputVibrationLayout>() == 4);

/// XInputCapabilitiesLayout - Representasi ABI `XINPUT_CAPABILITIES` Windows (20 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XInputCapabilitiesLayout {
    /// Jenis perangkat (`XINPUT_DEVTYPE_GAMEPAD`).
    pub device_type: u8,
    /// Sub-jenis perangkat (`XINPUT_DEVSUBTYPE_GAMEPAD`).
    pub sub_type: u8,
    /// Bitmask kapabilitas tambahan.
    pub flags: u16,
    /// Resolusi tombol dan sumbu yang didukung.
    pub gamepad: XInputGamepadLayout,
    /// Resolusi motor getar yang didukung.
    pub vibration: XInputVibrationLayout,
}

const _: () = assert!(core::mem::size_of::<XInputCapabilitiesLayout>() == 20);
const _: () = assert!(core::mem::offset_of!(XInputCapabilitiesLayout, gamepad) == 4);
const _: () = assert!(core::mem::offset_of!(XInputCapabilitiesLayout, vibration) == 16);

/// XInputBatteryInfoLayout - Representasi ABI `XINPUT_BATTERY_INFORMATION` (2 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XInputBatteryInfoLayout {
    /// Jenis sumber daya (`BATTERY_TYPE_*`).
    pub battery_type: u8,
    /// Perkiraan kapasitas baterai (`BATTERY_LEVEL_*`).
    pub battery_level: u8,
}

const _: () = assert!(core::mem::size_of::<XInputBatteryInfoLayout>() == 2);

/// normalize_axis_i16 - Memetakan nilai mentah sumbu `evdev` ke rentang signed 16-bit XInput.
///
/// # Parameters
/// - `value`: Nilai sumbu mentah dari `EV_ABS`.
/// - `range`: Batas `(min, max)` perangkat dari `EVIOCGABS`.
/// - `polarity`: `AxisPolarity::Inverted` untuk sumbu Y (atas `+32767`).
///
/// # Returns
/// Nilai ternormalisasi dalam `-32768..=32767` (atau `0` jika `range.max <= range.min`).
///
/// # Context
/// Perhitungan memakai `i64` sehingga nilai ekstrem `i32::MIN`/`i32::MAX` bebas overflow.
pub fn normalize_axis_i16(value: i32, range: EvdevAxisRange, polarity: AxisPolarity) -> i16 {
    if range.max <= range.min {
        return 0;
    }
    let clamped = value.clamp(range.min, range.max);
    let span = i64::from(range.max) - i64::from(range.min);
    let raw_offset = i64::from(clamped) - i64::from(range.min);
    let offset = match polarity {
        AxisPolarity::Normal => raw_offset,
        AxisPolarity::Inverted => span - raw_offset,
    };
    let scaled = -32768i64 + (offset * 65535i64) / span;
    i16::try_from(scaled.clamp(-32768, 32767)).unwrap_or(0)
}

/// normalize_trigger_u8 - Memetakan nilai mentah trigger `evdev` ke rentang `0..=255` XInput.
///
/// # Parameters
/// - `value`: Nilai trigger mentah dari `ABS_Z`/`ABS_RZ`.
/// - `range`: Batas `(min, max)` perangkat dari `EVIOCGABS`.
///
/// # Returns
/// Nilai trigger `0..=255` (atau `0` jika `range.max <= range.min`).
///
/// # Context
/// Perhitungan memakai `i64` agar aman untuk rentang signed seperti `(-32768, 32767)`.
pub fn normalize_trigger_u8(value: i32, range: EvdevAxisRange) -> u8 {
    if range.max <= range.min {
        return 0;
    }
    let clamped = value.clamp(range.min, range.max);
    let span = i64::from(range.max) - i64::from(range.min);
    let offset = i64::from(clamped) - i64::from(range.min);
    let scaled = (offset * 255i64) / span;
    u8::try_from(scaled.clamp(0, 255)).unwrap_or(0)
}

/// GamepadButtonState - Penyimpan status tombol, D-pad, trigger, dan stick analog satu controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GamepadButtonState {
    /// Bitmask tombol digital termasuk `XINPUT_GAMEPAD_GUIDE` sebelum disaring.
    pub buttons: u16,
    /// Trigger kiri (`0..=255`).
    pub left_trigger: u8,
    /// Trigger kanan (`0..=255`).
    pub right_trigger: u8,
    /// Stick kiri X.
    pub thumb_lx: i16,
    /// Stick kiri Y (sudah berorientasi XInput).
    pub thumb_ly: i16,
    /// Stick kanan X.
    pub thumb_rx: i16,
    /// Stick kanan Y (sudah berorientasi XInput).
    pub thumb_ry: i16,
}

impl GamepadButtonState {
    /// new - Membuat status gamepad netral dengan seluruh tombol dilepas.
    pub const fn new() -> Self {
        Self {
            buttons: 0,
            left_trigger: 0,
            right_trigger: 0,
            thumb_lx: 0,
            thumb_ly: 0,
            thumb_rx: 0,
            thumb_ry: 0,
        }
    }

    /// apply_evdev_key - Menerapkan event `EV_KEY` Linux gamepad ke bitmask tombol XInput.
    ///
    /// # Parameters
    /// - `code`: Kode tombol `BTN_*` dari `linux/input-event-codes.h`.
    /// - `pressed`: `true` bila ditekan, `false` bila dilepas.
    ///
    /// # Returns
    /// `true` jika bitmask tombol benar-benar berubah.
    pub fn apply_evdev_key(&mut self, code: u16, pressed: bool) -> bool {
        let mask = match code {
            0x130 => XINPUT_GAMEPAD_A,              // BTN_SOUTH / BTN_A
            0x131 => XINPUT_GAMEPAD_B,              // BTN_EAST / BTN_B
            0x133 => XINPUT_GAMEPAD_X,              // BTN_NORTH / BTN_X
            0x134 => XINPUT_GAMEPAD_Y,              // BTN_WEST / BTN_Y
            0x136 => XINPUT_GAMEPAD_LEFT_SHOULDER,  // BTN_TL
            0x137 => XINPUT_GAMEPAD_RIGHT_SHOULDER, // BTN_TR
            0x13a => XINPUT_GAMEPAD_BACK,           // BTN_SELECT
            0x13b => XINPUT_GAMEPAD_START,          // BTN_START
            0x13c => XINPUT_GAMEPAD_GUIDE,          // BTN_MODE
            0x13d => XINPUT_GAMEPAD_LEFT_THUMB,     // BTN_THUMBL
            0x13e => XINPUT_GAMEPAD_RIGHT_THUMB,    // BTN_THUMBR
            _ => return false,
        };
        let old = self.buttons;
        if pressed {
            self.buttons |= mask;
        } else {
            self.buttons &= !mask;
        }
        self.buttons != old
    }

    /// apply_evdev_hat_x - Menerapkan event sumbu `ABS_HAT0X` ke bit D-pad kiri/kanan.
    pub fn apply_evdev_hat_x(&mut self, hat_x: i32) -> bool {
        let old = self.buttons;
        self.buttons &= !(XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_RIGHT);
        if hat_x < 0 {
            self.buttons |= XINPUT_GAMEPAD_DPAD_LEFT;
        } else if hat_x > 0 {
            self.buttons |= XINPUT_GAMEPAD_DPAD_RIGHT;
        }
        self.buttons != old
    }

    /// apply_evdev_hat_y - Menerapkan event sumbu `ABS_HAT0Y` ke bit D-pad atas/bawah.
    pub fn apply_evdev_hat_y(&mut self, hat_y: i32) -> bool {
        let old = self.buttons;
        self.buttons &= !(XINPUT_GAMEPAD_DPAD_UP | XINPUT_GAMEPAD_DPAD_DOWN);
        if hat_y < 0 {
            self.buttons |= XINPUT_GAMEPAD_DPAD_UP;
        } else if hat_y > 0 {
            self.buttons |= XINPUT_GAMEPAD_DPAD_DOWN;
        }
        self.buttons != old
    }

    /// apply_evdev_hat - Menerapkan pasangan `(ABS_HAT0X, ABS_HAT0Y)` ke keempat bit D-pad.
    pub fn apply_evdev_hat(&mut self, hat_x: i32, hat_y: i32) -> bool {
        let cx = self.apply_evdev_hat_x(hat_x);
        let cy = self.apply_evdev_hat_y(hat_y);
        cx || cy
    }

    /// to_xinput_state - Membentuk snapshot ABI `XINPUT_STATE` 16 byte untuk dikirim ke guest.
    ///
    /// # Parameters
    /// - `packet_number`: Counter perubahan state gamepad.
    /// - `guide_mask`: Menyaring bit `XINPUT_GAMEPAD_GUIDE` sesuai API standar atau ordinal `#100`.
    pub fn to_xinput_state(
        &self,
        packet_number: u32,
        guide_mask: GuideButtonMask,
    ) -> XInputStateLayout {
        let w_buttons = match guide_mask {
            GuideButtonMask::Standard => self.buttons & !XINPUT_GAMEPAD_GUIDE,
            GuideButtonMask::IncludeGuide => self.buttons,
        };
        XInputStateLayout {
            dw_packet_number: packet_number,
            gamepad: XInputGamepadLayout {
                w_buttons,
                b_left_trigger: self.left_trigger,
                b_right_trigger: self.right_trigger,
                s_thumb_lx: self.thumb_lx,
                s_thumb_ly: self.thumb_ly,
                s_thumb_rx: self.thumb_rx,
                s_thumb_ry: self.thumb_ry,
            },
        }
    }
}

#[cfg(test)]
mod tests {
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
}
