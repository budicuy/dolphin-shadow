// Copyright (c) budicuy by dolphin developer 2026
//! Tipe domain `#[repr(transparent)]` untuk alamat dan offset Portable Executable.

/// RelativeVirtualAddress - Offset relatif terhadap alamat basis image PE32+ terpetakan.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativeVirtualAddress(u32);

const _: () = assert!(core::mem::size_of::<RelativeVirtualAddress>() == 4);

impl RelativeVirtualAddress {
    /// new - Membungkus nilai `u32` menjadi `RelativeVirtualAddress`.
    ///
    /// # Parameters
    /// - `value`: Offset relatif 32-bit terhadap basis image.
    ///
    /// # Returns
    /// Instance `RelativeVirtualAddress` yang membungkus `value`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// as_u32 - Mengembalikan nilai numerik 32-bit mentah.
    ///
    /// # Returns
    /// Nilai `u32` di dalam newtype.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// checked_add_u32 - Menambahkan delta `u32` dengan pengecekan overflow.
    ///
    /// # Parameters
    /// - `delta`: Jumlah byte yang ingin ditambahkan.
    ///
    /// # Returns
    /// `Some(RelativeVirtualAddress)` bila tidak overflow, atau `None` jika overflow.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn checked_add_u32(self, delta: u32) -> Option<Self> {
        match self.0.checked_add(delta) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// checked_sub - Menghitung selisih byte antara dua `RelativeVirtualAddress`.
    ///
    /// # Parameters
    /// - `base`: Alamat basis yang lebih kecil atau sama.
    ///
    /// # Returns
    /// `Some(u32)` bila `self >= base`, atau `None` jika underflow.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn checked_sub(self, base: Self) -> Option<u32> {
        self.0.checked_sub(base.0)
    }
}

/// FileOffset - Offset byte di dalam berkas PE32+ mentah di disk atau memori.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileOffset(usize);

impl FileOffset {
    /// new - Membungkus nilai `usize` menjadi `FileOffset`.
    ///
    /// # Parameters
    /// - `value`: Posisi byte di dalam slice berkas.
    ///
    /// # Returns
    /// Instance `FileOffset` yang membungkus `value`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn new(value: usize) -> Self {
        Self(value)
    }

    /// as_usize - Mengembalikan offset byte sebagai `usize` untuk indexing slice.
    ///
    /// # Returns
    /// Nilai `usize` di dalam newtype.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn as_usize(self) -> usize {
        self.0
    }

    /// checked_add - Menambahkan jumlah byte dengan pengecekan overflow.
    ///
    /// # Parameters
    /// - `delta`: Jumlah byte yang ingin ditambahkan.
    ///
    /// # Returns
    /// `Some(FileOffset)` bila tidak overflow, atau `None` jika overflow.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn checked_add(self, delta: usize) -> Option<Self> {
        match self.0.checked_add(delta) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }
}

/// VirtualAddress - Alamat virtual 64-bit absolut di ruang alamat proses Windows x64.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualAddress(u64);

const _: () = assert!(core::mem::size_of::<VirtualAddress>() == 8);

impl VirtualAddress {
    /// new - Membungkus nilai `u64` menjadi `VirtualAddress`.
    ///
    /// # Parameters
    /// - `value`: Alamat virtual 64-bit absolut.
    ///
    /// # Returns
    /// Instance `VirtualAddress` yang membungkus `value`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// as_u64 - Mengembalikan nilai numerik 64-bit mentah.
    ///
    /// # Returns
    /// Nilai `u64` di dalam newtype.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// to_le_bytes - Mengubah alamat virtual menjadi representasi byte little-endian.
    ///
    /// # Returns
    /// Array `[u8; 8]` berurutan little-endian.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// checked_add_u64 - Menambahkan offset 64-bit dengan pengecekan overflow.
    ///
    /// # Parameters
    /// - `delta`: Offset byte 64-bit tak bertanda.
    ///
    /// # Returns
    /// `Some(VirtualAddress)` bila tidak overflow, atau `None` jika overflow.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn checked_add_u64(self, delta: u64) -> Option<Self> {
        match self.0.checked_add(delta) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// wrapping_add_signed - Menggeser alamat virtual dengan delta bertanda untuk relokasi.
    ///
    /// # Parameters
    /// - `delta`: Selisih bertanda antara basis aktual dan basis preferensi.
    ///
    /// # Returns
    /// Alamat virtual baru setelah pergeseran wrapping 64-bit.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap maupun efek samping.
    pub const fn wrapping_add_signed(self, delta: i64) -> Self {
        Self(self.0.wrapping_add_signed(delta))
    }
}
