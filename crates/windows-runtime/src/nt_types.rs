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

/// ThreadId - Newtype `#[repr(transparent)]` untuk identifikator thread Linux/Win32 (`DWORD`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ThreadId(pub u32);

const _: () = assert!(core::mem::size_of::<ThreadId>() == 4);

/// ProcessId - Newtype `#[repr(transparent)]` untuk identifikator proses Linux/Win32 (`DWORD`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessId(pub u32);

const _: () = assert!(core::mem::size_of::<ProcessId>() == 4);

/// ThreadObjectId - Identifikator slot objek thread internal pada `ThreadManager`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ThreadObjectId(pub u32);

const _: () = assert!(core::mem::size_of::<ThreadObjectId>() == 4);

/// ProcessObjectId - Identifikator slot objek proses anak pada `ProcessManager`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessObjectId(pub u32);

const _: () = assert!(core::mem::size_of::<ProcessObjectId>() == 4);

/// FindSearchId - Identifikator slot pencarian direktori `FindFirstFile*`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FindSearchId(pub u32);

const _: () = assert!(core::mem::size_of::<FindSearchId>() == 4);

/// FileMappingId - Identifikator slot pemetaan berkas `CreateFileMapping*`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileMappingId(pub u32);

const _: () = assert!(core::mem::size_of::<FileMappingId>() == 4);

/// NamedPipeId - Identifikator slot objek named pipe `CreateNamedPipe*` / `\\.\pipe\*`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamedPipeId(pub u32);

const _: () = assert!(core::mem::size_of::<NamedPipeId>() == 4);

/// JobObjectId - Identifikator slot objek job `CreateJobObjectW`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct JobObjectId(pub u32);

const _: () = assert!(core::mem::size_of::<JobObjectId>() == 4);

/// WaitMode - Mode tunggu untuk `WaitForMultipleObjects` (pengganti parameter `bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitMode {
    /// Kembali begitu salah satu objek signaled (`bWaitAll == FALSE`).
    Any,
    /// Kembali hanya ketika seluruh objek signaled (`bWaitAll == TRUE`).
    All,
}

impl WaitMode {
    /// from_win32_flag - Mengonversi flag `bWaitAll` Win32 menjadi enum `WaitMode`.
    ///
    /// # Parameters
    /// - `value`: Nilai integer Win32 (`0` = `Any`, non-nol = `All`).
    ///
    /// # Returns
    /// `WaitMode::All` bila non-nol, selain itu `WaitMode::Any`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn from_win32_flag(value: i32) -> Self {
        if value != 0 {
            Self::All
        } else {
            Self::Any
        }
    }
}

/// MemoryState - Status pemetaan halaman memori virtual Win32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryState {
    /// Belum di-reserve maupun di-commit (`MEM_FREE = 0x10000`).
    Free,
    /// Ruang alamat sudah di-reserve namun belum dapat diakses (`MEM_RESERVE = 0x2000`).
    Reserve,
    /// Halaman sudah di-commit dan memiliki backing memori (`MEM_COMMIT = 0x1000`).
    Commit,
}

impl MemoryState {
    /// to_win32_flags - Mengonversi status ke konstanta bitmask Win32.
    ///
    /// # Returns
    /// Nilai `MEM_FREE`, `MEM_RESERVE`, atau `MEM_COMMIT`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn to_win32_flags(self) -> u32 {
        match self {
            Self::Free => 0x0001_0000,
            Self::Reserve => 0x0000_2000,
            Self::Commit => 0x0000_1000,
        }
    }
}

/// MemoryProtection - Proteksi halaman memori virtual Win32 yang bertipe kuat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryProtection {
    /// Tanpa izin akses (`PAGE_NOACCESS = 0x01`).
    NoAccess,
    /// Hanya baca (`PAGE_READONLY = 0x02`).
    ReadOnly,
    /// Baca dan tulis (`PAGE_READWRITE = 0x04`).
    ReadWrite,
    /// Hanya eksekusi (`PAGE_EXECUTE = 0x10`).
    Execute,
    /// Eksekusi dan baca (`PAGE_EXECUTE_READ = 0x20`).
    ExecuteRead,
    /// Eksekusi, baca, dan tulis (`PAGE_EXECUTE_READWRITE = 0x40`).
    ExecuteReadWrite,
}

impl MemoryProtection {
    /// from_win32_flags - Memetakan flag `flProtect` Win32 ke enum `MemoryProtection`.
    ///
    /// # Parameters
    /// - `flags`: Nilai proteksi halaman Win32 (bit modifier seperti `PAGE_GUARD` diabaikan pada pemeriksaan dasar bila tidak diset).
    ///
    /// # Returns
    /// `Some(MemoryProtection)` bila dikenal, atau `None` bila nilai tidak didukung.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn from_win32_flags(flags: u32) -> Option<Self> {
        match flags {
            0x01 => Some(Self::NoAccess),
            0x02 => Some(Self::ReadOnly),
            0x04 => Some(Self::ReadWrite),
            0x10 => Some(Self::Execute),
            0x20 => Some(Self::ExecuteRead),
            0x40 => Some(Self::ExecuteReadWrite),
            _ => None,
        }
    }

    /// to_win32_flags - Mengonversi `MemoryProtection` kembali ke konstanta Win32.
    ///
    /// # Returns
    /// Konstanta `PAGE_*` sesuai ABI Windows.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn to_win32_flags(self) -> u32 {
        match self {
            Self::NoAccess => 0x01,
            Self::ReadOnly => 0x02,
            Self::ReadWrite => 0x04,
            Self::Execute => 0x10,
            Self::ExecuteRead => 0x20,
            Self::ExecuteReadWrite => 0x40,
        }
    }
}
