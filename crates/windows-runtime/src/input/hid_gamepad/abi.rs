// Copyright (c) budicuy by dolphin developer 2026
//! Layout biner ABI `#[repr(C)]` DirectInput 8 dan HID beserta compile-time assertions.

use super::{
    DIDEVICEINSTANCEA_SIZE, DIDEVICEINSTANCEW_SIZE, HID_PREPARSED_MAGIC, POV_CENTERED,
    canonical_hid_caps,
};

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

