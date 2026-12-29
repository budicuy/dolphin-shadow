// Copyright (c) budicuy by dolphin developer 2026
//! Model gamepad kanonik 8-slot, layout ABI DirectInput 8, dan codec laporan HID `#![no_std]` (Miri-verified).

use crate::xinput_types::{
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

/// DiMouseStateLayout - Representasi ABI `DIMOUSESTATE` Windows (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiMouseStateLayout {
    /// Delta/posisi sumbu X.
    pub l_x: i32,
    /// Delta/posisi sumbu Y.
    pub l_y: i32,
    /// Delta roda gulir Z.
    pub l_z: i32,
    /// Status tombol mouse (`0x80` = ditekan).
    pub rgb_buttons: [u8; 4],
}

const _: () = assert!(core::mem::size_of::<DiMouseStateLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(DiMouseStateLayout, rgb_buttons) == 12);

/// DiMouseState2Layout - Representasi ABI `DIMOUSESTATE2` Windows (20 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiMouseState2Layout {
    /// Delta/posisi sumbu X.
    pub l_x: i32,
    /// Delta/posisi sumbu Y.
    pub l_y: i32,
    /// Delta roda gulir Z.
    pub l_z: i32,
    /// Status hingga 8 tombol mouse (`0x80` = ditekan).
    pub rgb_buttons: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<DiMouseState2Layout>() == 20);
const _: () = assert!(core::mem::offset_of!(DiMouseState2Layout, rgb_buttons) == 12);

/// DiJoyStateLayout - Representasi ABI `DIJOYSTATE` Windows (80 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiJoyStateLayout {
    /// Sumbu utama X.
    pub l_x: i32,
    /// Sumbu utama Y.
    pub l_y: i32,
    /// Sumbu Z / trigger kiri.
    pub l_z: i32,
    /// Sumbu rotasi X / stick kanan X.
    pub l_rx: i32,
    /// Sumbu rotasi Y / stick kanan Y.
    pub l_ry: i32,
    /// Sumbu rotasi Z / trigger kanan.
    pub l_rz: i32,
    /// Dua slider tambahan.
    pub rgl_slider: [i32; 2],
    /// Empat POV hat (seperseratus derajat, `0xFFFF_FFFF` = netral).
    pub rgdw_pov: [u32; 4],
    /// Status 32 tombol (`0x80` = ditekan).
    pub rgb_buttons: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<DiJoyStateLayout>() == 80);
const _: () = assert!(core::mem::offset_of!(DiJoyStateLayout, rgdw_pov) == 32);
const _: () = assert!(core::mem::offset_of!(DiJoyStateLayout, rgb_buttons) == 48);

/// DiJoyState2Layout - Representasi ABI `DIJOYSTATE2` Windows (272 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiJoyState2Layout {
    /// Sumbu utama X.
    pub l_x: i32,
    /// Sumbu utama Y.
    pub l_y: i32,
    /// Sumbu Z / trigger kiri.
    pub l_z: i32,
    /// Sumbu rotasi X / stick kanan X.
    pub l_rx: i32,
    /// Sumbu rotasi Y / stick kanan Y.
    pub l_ry: i32,
    /// Sumbu rotasi Z / trigger kanan.
    pub l_rz: i32,
    /// Dua slider posisi.
    pub rgl_slider: [i32; 2],
    /// Empat POV hat.
    pub rgdw_pov: [u32; 4],
    /// Status hingga 128 tombol (`0x80` = ditekan).
    pub rgb_buttons: [u8; 128],
    /// Kecepatan linear `(vx, vy, vz)`.
    pub l_vx: i32,
    /// Kecepatan linear Y.
    pub l_vy: i32,
    /// Kecepatan linear Z.
    pub l_vz: i32,
    /// Kecepatan sudut `(vrx, vry, vrz)`.
    pub l_vrx: i32,
    /// Kecepatan sudut Y.
    pub l_vry: i32,
    /// Kecepatan sudut Z.
    pub l_vrz: i32,
    /// Kecepatan dua slider.
    pub rgl_v_slider: [i32; 2],
    /// Percepatan linear X.
    pub l_ax: i32,
    /// Percepatan linear Y.
    pub l_ay: i32,
    /// Percepatan linear Z.
    pub l_az: i32,
    /// Percepatan sudut X.
    pub l_arx: i32,
    /// Percepatan sudut Y.
    pub l_ary: i32,
    /// Percepatan sudut Z.
    pub l_arz: i32,
    /// Percepatan dua slider.
    pub rgl_a_slider: [i32; 2],
    /// Gaya linear X.
    pub l_fx: i32,
    /// Gaya linear Y.
    pub l_fy: i32,
    /// Gaya linear Z.
    pub l_fz: i32,
    /// Torsi sudut X.
    pub l_frx: i32,
    /// Torsi sudut Y.
    pub l_fry: i32,
    /// Torsi sudut Z.
    pub l_frz: i32,
    /// Gaya dua slider.
    pub rgl_f_slider: [i32; 2],
}

impl Default for DiJoyState2Layout {
    fn default() -> Self {
        Self {
            l_x: 0,
            l_y: 0,
            l_z: 0,
            l_rx: 0,
            l_ry: 0,
            l_rz: 0,
            rgl_slider: [0; 2],
            rgdw_pov: [POV_CENTERED; 4],
            rgb_buttons: [0; 128],
            l_vx: 0,
            l_vy: 0,
            l_vz: 0,
            l_vrx: 0,
            l_vry: 0,
            l_vrz: 0,
            rgl_v_slider: [0; 2],
            l_ax: 0,
            l_ay: 0,
            l_az: 0,
            l_arx: 0,
            l_ary: 0,
            l_arz: 0,
            rgl_a_slider: [0; 2],
            l_fx: 0,
            l_fy: 0,
            l_fz: 0,
            l_frx: 0,
            l_fry: 0,
            l_frz: 0,
            rgl_f_slider: [0; 2],
        }
    }
}

const _: () = assert!(core::mem::size_of::<DiJoyState2Layout>() == 272);
const _: () = assert!(core::mem::offset_of!(DiJoyState2Layout, rgb_buttons) == 48);
const _: () = assert!(core::mem::offset_of!(DiJoyState2Layout, l_vx) == 176);

/// DiDeviceObjectDataLayout - Representasi ABI `DIDEVICEOBJECTDATA` Windows x64 (24 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiDeviceObjectDataLayout {
    /// Offset byte objek di struct state.
    pub dw_ofs: u32,
    /// Data nilai objek.
    pub dw_data: u32,
    /// Timestamp event (ms).
    pub dw_time_stamp: u32,
    /// Nomor urut event.
    pub dw_sequence: u32,
    /// Data aplikasi (`UINT_PTR`).
    pub u_app_data: u64,
}

const _: () = assert!(core::mem::size_of::<DiDeviceObjectDataLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(DiDeviceObjectDataLayout, u_app_data) == 16);

/// DiDeviceInstanceWLayout - Representasi ABI `DIDEVICEINSTANCEW` Windows SDK (1100 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiDeviceInstanceWLayout {
    /// Ukuran struct (`1100` penuh atau `1080` subset DX3).
    pub dw_size: u32,
    /// GUID instance perangkat.
    pub guid_instance: [u8; 16],
    /// GUID produk perangkat.
    pub guid_product: [u8; 16],
    /// Tipe perangkat (`DI8DEVTYPE_*`).
    pub dw_dev_type: u32,
    /// Nama instance UTF-16LE.
    pub tsz_instance_name: [u16; 260],
    /// Nama produk UTF-16LE.
    pub tsz_product_name: [u16; 260],
    /// GUID driver force-feedback.
    pub guid_ff_driver: [u8; 16],
    /// Usage page HID.
    pub w_usage_page: u16,
    /// Usage ID HID.
    pub w_usage: u16,
}

impl Default for DiDeviceInstanceWLayout {
    fn default() -> Self {
        Self {
            dw_size: DIDEVICEINSTANCEW_SIZE,
            guid_instance: [0; 16],
            guid_product: [0; 16],
            dw_dev_type: 0,
            tsz_instance_name: [0; 260],
            tsz_product_name: [0; 260],
            guid_ff_driver: [0; 16],
            w_usage_page: 0,
            w_usage: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<DiDeviceInstanceWLayout>() == 1100);
const _: () = assert!(core::mem::offset_of!(DiDeviceInstanceWLayout, guid_ff_driver) == 1080);
const _: () = assert!(core::mem::offset_of!(DiDeviceInstanceWLayout, w_usage_page) == 1096);

/// DiDeviceInstanceALayout - Representasi ABI `DIDEVICEINSTANCEA` Windows SDK (580 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiDeviceInstanceALayout {
    /// Ukuran struct (`580` penuh atau `560` subset DX3).
    pub dw_size: u32,
    /// GUID instance perangkat.
    pub guid_instance: [u8; 16],
    /// GUID produk perangkat.
    pub guid_product: [u8; 16],
    /// Tipe perangkat (`DI8DEVTYPE_*`).
    pub dw_dev_type: u32,
    /// Nama instance ANSI/ASCII.
    pub tsz_instance_name: [u8; 260],
    /// Nama produk ANSI/ASCII.
    pub tsz_product_name: [u8; 260],
    /// GUID driver force-feedback.
    pub guid_ff_driver: [u8; 16],
    /// Usage page HID.
    pub w_usage_page: u16,
    /// Usage ID HID.
    pub w_usage: u16,
}

impl Default for DiDeviceInstanceALayout {
    fn default() -> Self {
        Self {
            dw_size: DIDEVICEINSTANCEA_SIZE,
            guid_instance: [0; 16],
            guid_product: [0; 16],
            dw_dev_type: 0,
            tsz_instance_name: [0; 260],
            tsz_product_name: [0; 260],
            guid_ff_driver: [0; 16],
            w_usage_page: 0,
            w_usage: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<DiDeviceInstanceALayout>() == 580);
const _: () = assert!(core::mem::offset_of!(DiDeviceInstanceALayout, guid_ff_driver) == 560);
const _: () = assert!(core::mem::offset_of!(DiDeviceInstanceALayout, w_usage_page) == 576);

/// DiDevCapsLayout - Representasi ABI `DIDEVCAPS` Windows (44 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiDevCapsLayout {
    /// Ukuran struct (`44`).
    pub dw_size: u32,
    /// Bitmask flag kapabilitas (`DIDC_*`).
    pub dw_flags: u32,
    /// Tipe perangkat (`DI8DEVTYPE_*`).
    pub dw_dev_type: u32,
    /// Jumlah sumbu analog.
    pub dw_axes: u32,
    /// Jumlah tombol.
    pub dw_buttons: u32,
    /// Jumlah POV hat.
    pub dw_povs: u32,
    /// Resolusi sampling force-feedback (us).
    pub dw_ff_sample_period: u32,
    /// Resolusi waktu minimum force-feedback (us).
    pub dw_ff_min_time_resolution: u32,
    /// Versi firmware perangkat.
    pub dw_firmware_revision: u32,
    /// Versi hardware perangkat.
    pub dw_hardware_revision: u32,
    /// Versi driver force-feedback.
    pub dw_ff_driver_version: u32,
}

const _: () = assert!(core::mem::size_of::<DiDevCapsLayout>() == 44);

/// HidAttributesLayout - Representasi ABI `HIDD_ATTRIBUTES` Windows (12 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidAttributesLayout {
    /// Ukuran struct (`12`).
    pub size: u32,
    /// Vendor ID HID.
    pub vendor_id: u16,
    /// Product ID HID.
    pub product_id: u16,
    /// Versi rilis perangkat.
    pub version_number: u16,
    /// Padding penyelarasan 4-byte akhir.
    pub pad0: u16,
}

const _: () = assert!(core::mem::size_of::<HidAttributesLayout>() == 12);
const _: () = assert!(core::mem::offset_of!(HidAttributesLayout, vendor_id) == 4);
const _: () = assert!(core::mem::offset_of!(HidAttributesLayout, product_id) == 6);

/// HidCapsLayout - Representasi ABI `HIDP_CAPS` Windows (64 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidCapsLayout {
    /// Usage perangkat (`0x05` = Gamepad).
    pub usage: u16,
    /// Usage page perangkat (`0x01` = Generic Desktop).
    pub usage_page: u16,
    /// Panjang laporan input dalam byte (`16`).
    pub input_report_byte_length: u16,
    /// Panjang laporan output dalam byte (`8`).
    pub output_report_byte_length: u16,
    /// Panjang laporan feature dalam byte (`0`).
    pub feature_report_byte_length: u16,
    /// Bidang cadangan ABI Windows.
    pub reserved: [u16; 17],
    /// Jumlah node link collection.
    pub number_link_collection_nodes: u16,
    /// Jumlah grup button caps input.
    pub number_input_button_caps: u16,
    /// Jumlah grup value caps input.
    pub number_input_value_caps: u16,
    /// Jumlah data index input.
    pub number_input_data_indices: u16,
    /// Jumlah grup button caps output.
    pub number_output_button_caps: u16,
    /// Jumlah grup value caps output.
    pub number_output_value_caps: u16,
    /// Jumlah data index output.
    pub number_output_data_indices: u16,
    /// Jumlah grup button caps feature.
    pub number_feature_button_caps: u16,
    /// Jumlah grup value caps feature.
    pub number_feature_value_caps: u16,
    /// Jumlah data index feature.
    pub number_feature_data_indices: u16,
}

const _: () = assert!(core::mem::size_of::<HidCapsLayout>() == 64);
const _: () = assert!(core::mem::offset_of!(HidCapsLayout, input_report_byte_length) == 4);
const _: () = assert!(core::mem::offset_of!(HidCapsLayout, number_input_button_caps) == 46);
const _: () = assert!(core::mem::offset_of!(HidCapsLayout, number_input_value_caps) == 48);
const _: () = assert!(core::mem::offset_of!(HidCapsLayout, number_input_data_indices) == 50);

/// HidPreparsedDescriptorLayout - Header magic + `HidCapsLayout` untuk `RIDI_PREPARSEDDATA` & `hid.dll` (80 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidPreparsedDescriptorLayout {
    /// Magic validator (`HID_PREPARSED_MAGIC`).
    pub magic: u64,
    /// Indeks slot gamepad kanonik (`0..8`).
    pub slot: u32,
    /// Bidang cadangan penyelarasan 8-byte.
    pub reserved: u32,
    /// Kapabilitas laporan kanonik (`HIDP_CAPS`, 64 byte).
    pub caps: HidCapsLayout,
}

const _: () = assert!(core::mem::size_of::<HidPreparsedDescriptorLayout>() == 80);
const _: () = assert!(core::mem::offset_of!(HidPreparsedDescriptorLayout, slot) == 8);
const _: () = assert!(core::mem::offset_of!(HidPreparsedDescriptorLayout, caps) == 16);

impl HidPreparsedDescriptorLayout {
    /// new_for_slot - Membangun deskriptor preparsed kanonik untuk `slot`.
    pub fn new_for_slot(slot: usize) -> Self {
        Self {
            magic: HID_PREPARSED_MAGIC,
            slot: u32::try_from(slot).unwrap_or(0),
            reserved: 0,
            caps: canonical_hid_caps(),
        }
    }
}

/// HidButtonCapsLayout - Representasi ABI `HIDP_BUTTON_CAPS` Windows (72 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidButtonCapsLayout {
    /// Usage page tombol (`0x09`).
    pub usage_page: u16,
    /// ID laporan HID (`1`).
    pub report_id: u8,
    /// Apakah merupakan alias.
    pub is_alias: u8,
    /// Bit field descriptor.
    pub bit_field: u16,
    /// Indeks link collection.
    pub link_collection: u16,
    /// Usage link collection.
    pub link_usage: u16,
    /// Usage page link collection.
    pub link_usage_page: u16,
    /// Apakah rentang usage (`1`).
    pub is_range: u8,
    /// Apakah rentang string.
    pub is_string_range: u8,
    /// Apakah rentang designator.
    pub is_designator_range: u8,
    /// Apakah nilai absolut (`1`).
    pub is_absolute: u8,
    /// Jumlah laporan.
    pub report_count: u16,
    /// Reserved Windows.
    pub reserved2: u16,
    /// Reserved Windows (`DWORD[9]`).
    pub reserved: [u32; 9],
    /// Usage minimum rentang (`1`).
    pub usage_min: u16,
    /// Usage maksimum rentang (`16`).
    pub usage_max: u16,
    /// String index minimum.
    pub string_min: u16,
    /// String index maksimum.
    pub string_max: u16,
    /// Designator index minimum.
    pub designator_min: u16,
    /// Designator index maksimum.
    pub designator_max: u16,
    /// Data index minimum (`0`).
    pub data_index_min: u16,
    /// Data index maksimum (`15`).
    pub data_index_max: u16,
}

const _: () = assert!(core::mem::size_of::<HidButtonCapsLayout>() == 72);
const _: () = assert!(core::mem::offset_of!(HidButtonCapsLayout, usage_min) == 56);
const _: () = assert!(core::mem::offset_of!(HidButtonCapsLayout, data_index_min) == 68);

/// HidValueCapsLayout - Representasi ABI `HIDP_VALUE_CAPS` Windows (72 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidValueCapsLayout {
    /// Usage page nilai (`0x01`).
    pub usage_page: u16,
    /// ID laporan HID (`1`).
    pub report_id: u8,
    /// Apakah merupakan alias.
    pub is_alias: u8,
    /// Bit field descriptor.
    pub bit_field: u16,
    /// Indeks link collection.
    pub link_collection: u16,
    /// Usage link collection.
    pub link_usage: u16,
    /// Usage page link collection.
    pub link_usage_page: u16,
    /// Apakah rentang usage (`0`).
    pub is_range: u8,
    /// Apakah rentang string.
    pub is_string_range: u8,
    /// Apakah rentang designator.
    pub is_designator_range: u8,
    /// Apakah nilai absolut (`1`).
    pub is_absolute: u8,
    /// Apakah mendukung null state.
    pub has_null: u8,
    /// Reserved byte.
    pub reserved: u8,
    /// Lebar bit nilai.
    pub bit_size: u16,
    /// Jumlah laporan.
    pub report_count: u16,
    /// Reserved Windows.
    pub reserved2: [u16; 5],
    /// Eksponen satuan.
    pub units_exp: u32,
    /// Kode satuan.
    pub units: u32,
    /// Batas bawah logis.
    pub logical_min: i32,
    /// Batas atas logis.
    pub logical_max: i32,
    /// Batas bawah fisik.
    pub physical_min: i32,
    /// Batas atas fisik.
    pub physical_max: i32,
    /// Usage ID nilai.
    pub usage: u16,
    /// Reserved union padding.
    pub usage_pad: u16,
    /// String index.
    pub string_index: u16,
    /// Reserved padding.
    pub string_pad: u16,
    /// Designator index.
    pub designator_index: u16,
    /// Reserved padding.
    pub designator_pad: u16,
    /// Data index nilai (`16..=22`).
    pub data_index: u16,
    /// Reserved padding.
    pub data_index_pad: u16,
}

const _: () = assert!(core::mem::size_of::<HidValueCapsLayout>() == 72);
const _: () = assert!(core::mem::offset_of!(HidValueCapsLayout, logical_min) == 40);
const _: () = assert!(core::mem::offset_of!(HidValueCapsLayout, usage) == 56);
const _: () = assert!(core::mem::offset_of!(HidValueCapsLayout, data_index) == 68);

/// HidDataLayout - Representasi ABI `HIDP_DATA` Windows (8 byte fixed-width di x86 & x64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidDataLayout {
    /// Indeks data (`0..=15` tombol, `16..=22` sumbu & hat).
    pub data_index: u16,
    /// Reserved Windows.
    pub reserved: u16,
    /// Nilai mentah (`u32`, `1` untuk tombol aktif).
    pub raw_value: u32,
}

const _: () = assert!(core::mem::size_of::<HidDataLayout>() == 8);
const _: () = assert!(core::mem::offset_of!(HidDataLayout, raw_value) == 4);

/// HidUsageAndPageLayout - Representasi ABI `USAGE_AND_PAGE` Windows (4 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidUsageAndPageLayout {
    /// Usage ID.
    pub usage: u16,
    /// Usage page.
    pub usage_page: u16,
}

const _: () = assert!(core::mem::size_of::<HidUsageAndPageLayout>() == 4);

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

#[cfg(test)]
mod tests {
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
}
