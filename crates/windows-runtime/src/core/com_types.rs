// Copyright (c) budicuy by dolphin developer 2026
//! Layout ABI `GUID` dan konstanta `HRESULT` standar COM/OLE.

/// GuidLayout - Layout ABI `GUID` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuidLayout {
    /// Komponen `Data1` 32-bit little-endian.
    pub data1: u32,
    /// Komponen `Data2` 16-bit little-endian.
    pub data2: u16,
    /// Komponen `Data3` 16-bit little-endian.
    pub data3: u16,
    /// Komponen `Data4` 8 byte berurutan.
    pub data4: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<GuidLayout>() == 16);

impl GuidLayout {
    /// from_bytes - Mengonversi representasi biner 16 byte `GUID` menjadi `GuidLayout`.
    ///
    /// # Parameters
    /// - `b`: Array 16 byte berurutan sesuai tata letak memori `GUID` Windows.
    ///
    /// # Returns
    /// `GuidLayout` terstruktur.
    ///
    /// # Context
    /// Fungsi `const` murni `#![no_std]` tanpa `unsafe`.
    pub const fn from_bytes(b: [u8; 16]) -> Self {
        Self {
            data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_le_bytes([b[4], b[5]]),
            data3: u16::from_le_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    /// to_bytes - Mengubah `GuidLayout` kembali ke array 16 byte `GUID` Windows.
    ///
    /// # Returns
    /// Array 16 byte dalam urutan memori Windows.
    ///
    /// # Context
    /// Fungsi `const` murni `#![no_std]` tanpa `unsafe`.
    pub const fn to_bytes(self) -> [u8; 16] {
        let d1 = self.data1.to_le_bytes();
        let d2 = self.data2.to_le_bytes();
        let d3 = self.data3.to_le_bytes();
        [
            d1[0], d1[1], d1[2], d1[3], d2[0], d2[1], d3[0], d3[1], self.data4[0], self.data4[1],
            self.data4[2], self.data4[3], self.data4[4], self.data4[5], self.data4[6],
            self.data4[7],
        ]
    }

    /// eq_bytes - Membandingkan kesamaan nilai terhadap array 16 byte mentah.
    ///
    /// # Parameters
    /// - `other`: Referensi array 16 byte pembanding.
    ///
    /// # Returns
    /// `true` jika seluruh 16 byte sama persis.
    ///
    /// # Context
    /// Fungsi `const` murni `#![no_std]` tanpa `unsafe`.
    pub const fn eq_bytes(&self, other: &[u8; 16]) -> bool {
        let me = self.to_bytes();
        let mut i = 0usize;
        while i < 16 {
            if me[i] != other[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Keberhasilan standar (`0x0000_0000`).
pub const S_OK: u32 = 0x0000_0000;
/// Keberhasilan parsial / nilai false (`0x0000_0001`).
pub const S_FALSE: u32 = 0x0000_0001;
/// Metode belum diimplementasikan (`0x8000_4001`).
pub const E_NOTIMPL: u32 = 0x8000_4001;
/// Interface COM tidak didukung (`0x8000_4002`).
pub const E_NOINTERFACE: u32 = 0x8000_4002;
/// Pointer output/input tidak valid (`0x8000_4003`).
pub const E_POINTER: u32 = 0x8000_4003;
/// Kegagalan umum COM (`0x8000_4005`).
pub const E_FAIL: u32 = 0x8000_4005;
/// Alokasi memori gagal (`0x8007_000E`).
pub const E_OUTOFMEMORY: u32 = 0x8007_000E;
/// Argumen tidak valid (`0x8007_0057`).
pub const E_INVALIDARG: u32 = 0x8007_0057;
/// Kelas COM tidak tersedia (`0x8004_0111`).
pub const CLASS_E_CLASSNOTAVAILABLE: u32 = 0x8004_0111;
/// `CoInitializeEx` belum dipanggil pada thread ini (`0x8004_01F0`).
pub const CO_E_NOTINITIALIZED: u32 = 0x8004_01F0;

/// IID standar `IUnknown` (`{00000000-0000-0000-C000-000000000046}`).
pub const IID_IUNKNOWN: GuidLayout = GuidLayout {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_types_guid_layout_roundtrip_and_eq_bytes_are_exact() {
        assert_eq!(core::mem::size_of::<GuidLayout>(), 16);
        let raw = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ];
        let parsed = GuidLayout::from_bytes(raw);
        assert_eq!(parsed, IID_IUNKNOWN);
        assert!(parsed.eq_bytes(&raw));
        assert_eq!(parsed.to_bytes(), raw);
        assert!(!parsed.eq_bytes(&[0u8; 16]));
    }
}
