// Copyright (c) budicuy by dolphin developer 2026
//! Definisi error parsing dan validasi Portable Executable 64-bit (PE32+).

/// PortableExecutableError - Kegagalan yang dapat terjadi saat memvalidasi image PE32+.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableExecutableError {
    /// Signature awal DOS bukan `MZ` (`0x5A4D`).
    InvalidDosSignature,
    /// Signature NT bukan `PE\0\0`.
    InvalidPeSignature,
    /// Arsitektur mesin COFF bukan AMD64 (`0x8664`).
    UnsupportedMachine(u16),
    /// Magic optional header bukan PE32+ (`0x020B`).
    UnsupportedOptionalMagic(u16),
    /// Buffer input lebih pendek dari header yang diharapkan.
    TruncatedHeader,
    /// Offset atau RVA melampaui batas buffer maupun `SizeOfImage`.
    OutOfBounds,
    /// Kalkulasi ukuran, offset, atau alamat mengalami integer overflow.
    IntegerOverflow,
    /// Nilai `SectionAlignment` tidak valid (bukan pangkat 2 atau kurang dari ukuran halaman).
    InvalidAlignment,
    /// Blok base relocation terpotong atau memiliki ukuran tidak valid.
    InvalidRelocationBlock,
    /// Jenis entri base relocation tidak didukung pada PE32+ x86-64.
    UnsupportedRelocationType(u16),
    /// Struktur direktori impor atau string C-nya rusak / tidak berakhiran nol.
    InvalidImportDirectory,
    /// Nama DLL atau simbol impor bukan UTF-8 yang valid.
    InvalidUtf8String,
    /// Struktur Export Directory rusak atau memiliki indeks/count tidak valid.
    InvalidExportDirectory,
    /// Struktur `IMAGE_TLS_DIRECTORY64` terpotong atau memiliki rentang `end < start`.
    InvalidTlsDirectory,
    /// Struktur direktori exception `.pdata` tidak valid atau terpotong.
    InvalidExceptionDirectory,
}
