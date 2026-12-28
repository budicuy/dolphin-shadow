// Copyright (c) budicuy by dolphin developer 2026
//! Newtype domain `#[repr(transparent)]` fixed-width untuk tipe dasar NT dan Win32.

/// NtStatus - Kode status kembalian 32-bit NT (`NTSTATUS`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NtStatus(pub u32);

const _: () = assert!(core::mem::size_of::<NtStatus>() == 4);

impl NtStatus {
    /// Operasi berhasil.
    pub const STATUS_SUCCESS: Self = Self(0x0000_0000);
    /// Operasi tunggu melewati batas waktu.
    pub const STATUS_TIMEOUT: Self = Self(0x0000_0102);
    /// Handle tidak dikenal atau sudah ditutup.
    pub const STATUS_INVALID_HANDLE: Self = Self(0xC000_0008);
    /// Memori tidak mencukupi untuk memenuhi permintaan.
    pub const STATUS_NO_MEMORY: Self = Self(0xC000_0017);
}

/// Handle - Representasi `HANDLE` Win64 64-bit.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Handle(pub u64);

const _: () = assert!(core::mem::size_of::<Handle>() == 8);

impl Handle {
    /// Nilai sentinel handle tidak valid (`(HANDLE)-1`).
    pub const INVALID_HANDLE_VALUE: Self = Self(u64::MAX);
    /// Pseudo-handle standar input konsol (`(DWORD)-10`).
    pub const STD_INPUT_HANDLE: Self = Self(0xFFFF_FFFF_FFFF_FFF6);
    /// Pseudo-handle standar output konsol (`(DWORD)-11`).
    pub const STD_OUTPUT_HANDLE: Self = Self(0xFFFF_FFFF_FFFF_FFF5);
    /// Pseudo-handle standar error konsol (`(DWORD)-12`).
    pub const STD_ERROR_HANDLE: Self = Self(0xFFFF_FFFF_FFFF_FFF4);
    /// Pseudo-handle proses aktif (`(HANDLE)-1`).
    pub const CURRENT_PROCESS: Self = Self(u64::MAX);
    /// Handle sintetis untuk heap proses default.
    pub const PROCESS_HEAP_HANDLE: Self = Self(0x0000_0000_0010_0000);
}

/// Win32Error - Kode error last-error Win32 32-bit (`DWORD`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Win32Error(pub u32);

const _: () = assert!(core::mem::size_of::<Win32Error>() == 4);

impl Win32Error {
    /// Tidak ada error.
    pub const ERROR_SUCCESS: Self = Self(0);
    /// Handle tidak valid atau sudah ditutup.
    pub const ERROR_INVALID_HANDLE: Self = Self(6);
    /// Memori tidak mencukupi.
    pub const ERROR_NOT_ENOUGH_MEMORY: Self = Self(8);
    /// Parameter yang diberikan tidak valid.
    pub const ERROR_INVALID_PARAMETER: Self = Self(87);
    /// Buffer output terlalu kecil.
    pub const ERROR_INSUFFICIENT_BUFFER: Self = Self(122);
}

/// Objek tunggu sudah dalam keadaan signaled (`WAIT_OBJECT_0`).
pub const WAIT_OBJECT_0: u32 = 0x0000_0000;
/// Operasi tunggu melewati batas waktu (`WAIT_TIMEOUT`).
pub const WAIT_TIMEOUT: u32 = 0x0000_0102;
/// Operasi tunggu gagal (`WAIT_FAILED`).
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
/// Nilai batas waktu tak terhingga (`INFINITE`).
pub const INFINITE: u32 = 0xFFFF_FFFF;
/// Kapasitas maksimum slot PE Static TLS per thread pada `gs:[0x58]`.
pub const MAX_STATIC_TLS_SLOTS: usize = 64;

/// ModuleHandle - Representasi `HMODULE` / `HINSTANCE` Win64 64-bit.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ModuleHandle(pub u64);

const _: () = assert!(core::mem::size_of::<ModuleHandle>() == 8);

/// FileDescriptorRaw - Pembungkus `#[repr(transparent)]` file descriptor OS pada `HandleTable`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileDescriptorRaw(pub i32);

const _: () = assert!(core::mem::size_of::<FileDescriptorRaw>() == 4);

/// FileAccessMode - Mode akses file yang diminta saat membuka file Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileAccessMode {
    /// Hanya membaca.
    ReadOnly,
    /// Hanya menulis.
    WriteOnly,
    /// Membaca dan menulis.
    ReadWrite,
}

/// FileCreationDisposition - Kebijakan pembuatan/pembukaan file (`dwCreationDisposition`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileCreationDisposition {
    /// Membuat file baru; gagal jika sudah ada (`CREATE_NEW = 1`).
    CreateNew,
    /// Membuat atau menimpa file yang sudah ada (`CREATE_ALWAYS = 2`).
    CreateAlways,
    /// Membuka file yang harus sudah ada (`OPEN_EXISTING = 3`).
    OpenExisting,
    /// Membuka bila ada, membuat bila belum ada (`OPEN_ALWAYS = 4`).
    OpenAlways,
    /// Membuka file yang sudah ada lalu memangkas ke 0 byte (`TRUNCATE_EXISTING = 5`).
    TruncateExisting,
}
