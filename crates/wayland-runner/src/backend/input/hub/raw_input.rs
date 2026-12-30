// Copyright (c) budicuy by dolphin developer 2026
//! Tabel `vk_to_dik`, layout ABI `RAWINPUT*`, dan paket `RawInputPacket`.

use super::RawInputHeaderLayout;

/// vk_to_dik - Memetakan virtual-key Windows (`VK_*`) umum ke scancode Set-1 DirectInput (`DIK_*`).
pub fn vk_to_dik(vk: u8) -> Option<u8> {
    let code = match vk {
        0x1B => 0x01, // ESC
        0x31..=0x39 => vk - 0x31 + 0x02,
        0x30 => 0x0B, // 0
        0x08 => 0x0E, // BACK
        0x09 => 0x0F, // TAB
        0x51 => 0x10, // Q
        0x57 => 0x11, // W
        0x45 => 0x12, // E
        0x52 => 0x13, // R
        0x54 => 0x14, // T
        0x59 => 0x15, // Y
        0x55 => 0x16, // U
        0x49 => 0x17, // I
        0x4F => 0x18, // O
        0x50 => 0x19, // P
        0x0D => 0x1C, // RETURN
        0x11 | 0xA2 => 0x1D, // LCONTROL
        0x41 => 0x1E, // A
        0x53 => 0x1F, // S
        0x44 => 0x20, // D
        0x46 => 0x21, // F
        0x47 => 0x22, // G
        0x48 => 0x23, // H
        0x4A => 0x24, // J
        0x4B => 0x25, // K
        0x4C => 0x26, // L
        0x10 | 0xA0 => 0x2A, // LSHIFT
        0x5A => 0x2C, // Z
        0x58 => 0x2D, // X
        0x43 => 0x2E, // C
        0x56 => 0x2F, // V
        0x42 => 0x30, // B
        0x4E => 0x31, // N
        0x4D => 0x32, // M
        0xA1 => 0x36, // RSHIFT
        0x12 | 0xA4 => 0x38, // LMENU
        0x20 => 0x39, // SPACE
        0x70..=0x79 => vk - 0x70 + 0x3B, // F1..F10
        0x7A => 0x57, // F11
        0x7B => 0x58, // F12
        0x26 => 0xC8, // UP
        0x25 => 0xCB, // LEFT
        0x27 => 0xCD, // RIGHT
        0x28 => 0xD0, // DOWN
        _ => return None,
    };
    Some(code)
}

/// Kode Win32 `ERROR_INVALID_HANDLE`.
pub(super) const ERROR_INVALID_HANDLE: u32 = 6;
/// Kode Win32 `ERROR_INVALID_PARAMETER`.
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
/// Kode Win32 `ERROR_INSUFFICIENT_BUFFER`.
pub(super) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Kapasitas maksimum store `HRAWINPUT` non-destruktif (mendukung beberapa WndProc per pesan).
pub(super) const MAX_RAW_INPUT_STORE: usize = 2048;
/// Kapasitas maksimum antrean `GetRawInputBuffer`.
pub(super) const MAX_RAW_BUFFER_QUEUE: usize = 512;

/// RawKeyboardLayout - Layout ABI `RAWKEYBOARD` Windows x64 (16 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawKeyboardLayout {
    /// Kode scan perangkat keras (`MakeCode`).
    pub make_code: u16,
    /// Flag tombol (`RI_KEY_MAKE`/`RI_KEY_BREAK`/`RI_KEY_E0`).
    pub flags: u16,
    /// Bidang cadangan ABI Windows.
    pub reserved: u16,
    /// Virtual key Windows (`VKey`).
    pub vkey: u16,
    /// Pesan Windows terkait (`WM_KEYDOWN`/`WM_KEYUP`/`WM_SYSKEYDOWN`/`WM_SYSKEYUP`).
    pub message: u32,
    /// Informasi ekstra perangkat.
    pub extra_information: u32,
}

const _: () = assert!(core::mem::size_of::<RawKeyboardLayout>() == 16);

/// RawInputKeyboardLayout - Layout ABI gabungan `RAWINPUT` keyboard Windows x64 (40 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawInputKeyboardLayout {
    /// Header `RAWINPUTHEADER` (24 byte).
    pub header: RawInputHeaderLayout,
    /// Payload `RAWKEYBOARD` (16 byte).
    pub keyboard: RawKeyboardLayout,
}

const _: () = assert!(core::mem::size_of::<RawInputKeyboardLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(RawInputKeyboardLayout, keyboard) == 24);

/// RawInputHidLayout - Layout ABI gabungan `RAWINPUT` HID kanonik Windows x64 (48 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawInputHidLayout {
    /// Header `RAWINPUTHEADER` (24 byte).
    pub header: RawInputHeaderLayout,
    /// Ukuran satu laporan HID dalam byte (`16`).
    pub dw_size_hid: u32,
    /// Jumlah laporan HID dalam paket (`1`).
    pub dw_count: u32,
    /// Data laporan HID kanonik 16 byte.
    pub data: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<RawInputHidLayout>() == 48);
const _: () = assert!(core::mem::offset_of!(RawInputHidLayout, dw_size_hid) == 24);
const _: () = assert!(core::mem::offset_of!(RawInputHidLayout, data) == 32);

/// RawDeviceListEntryLayout - Layout ABI `RAWINPUTDEVICELIST` Windows x64 (16 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawDeviceListEntryLayout {
    /// Handle perangkat sintetis (`hDevice`).
    pub h_device: u64,
    /// Tipe perangkat (`RIM_TYPEMOUSE` / `RIM_TYPEKEYBOARD` / `RIM_TYPEHID`).
    pub dw_type: u32,
    /// Padding penyelarasan 64-bit.
    pub pad0: u32,
}

const _: () = assert!(core::mem::size_of::<RawDeviceListEntryLayout>() == 16);

/// RidDeviceInfoLayout - Layout ABI `RID_DEVICE_INFO` Windows x64 (32 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RidDeviceInfoLayout {
    /// Ukuran struktur (`32`).
    pub cb_size: u32,
    /// Tipe perangkat (`RIM_TYPEMOUSE` / `RIM_TYPEKEYBOARD` / `RIM_TYPEHID`).
    pub dw_type: u32,
    /// Union informasi perangkat spesifik (24 byte).
    pub payload: [u32; 6],
}

const _: () = assert!(core::mem::size_of::<RidDeviceInfoLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(RidDeviceInfoLayout, payload) == 8);

/// RawMousePacket - Payload internal satu event mouse RawInput.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawMousePacket {
    /// Delta horizontal relatif.
    pub dx: i32,
    /// Delta vertikal relatif.
    pub dy: i32,
    /// Bitmask tombol/roda (`RI_MOUSE_*`).
    pub button_flags: u16,
    /// Data roda mouse bertanda (dinyatakan sebagai `u16`).
    pub button_data: u16,
    /// Timestamp event (ms).
    pub time_ms: u32,
}

/// RawKeyboardPacket - Payload internal satu event keyboard RawInput.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawKeyboardPacket {
    /// Kode scan perangkat keras.
    pub make_code: u16,
    /// Flag `RI_KEY_*`.
    pub flags: u16,
    /// Virtual key Windows.
    pub vkey: u16,
    /// Kode pesan Win32 (`WM_KEYDOWN`/`WM_KEYUP`).
    pub message: u32,
    /// Informasi ekstra perangkat.
    pub extra_info: u32,
    /// Timestamp event (ms).
    pub time_ms: u32,
}

/// RawHidPacket - Payload internal satu laporan HID kanonik 16 byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawHidPacket {
    /// Handle perangkat HID (`0x100 + slot`).
    pub h_device: u64,
    /// Data laporan HID 16 byte.
    pub report: [u8; 16],
}

/// RawInputPacket - Representasi terdiskriminasi untuk seluruh paket `RAWINPUT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawInputPacket {
    /// Paket mouse (48 byte).
    Mouse(RawMousePacket),
    /// Paket keyboard (40 byte).
    Keyboard(RawKeyboardPacket),
    /// Paket HID (48 byte; disuplai `evdev_hub`).
    Hid(RawHidPacket),
}
