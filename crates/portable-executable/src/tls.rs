// Copyright (c) budicuy by dolphin developer 2026
//! Parser direktori PE Static TLS (`IMAGE_TLS_DIRECTORY64`).

use crate::error::PortableExecutableError;
use crate::header::{PortableExecutable, TLS_DIRECTORY_INDEX};
use crate::reader::{checked_add_usize, read_u32_le, read_u64_le};
use crate::types::VirtualAddress;

const TLS_DIRECTORY64_SIZE: u32 = 40;

/// TlsDirectory64 - Representasi fixed-width `IMAGE_TLS_DIRECTORY64` (40 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsDirectory64 {
    /// Alamat virtual awal data template `.tls` (sebelum relokasi disesuaikan saat loading).
    pub start_address_of_raw_data: VirtualAddress,
    /// Alamat virtual akhir data template `.tls` (eksklusif).
    pub end_address_of_raw_data: VirtualAddress,
    /// Alamat virtual slot `u32` tempat loader menulis indeks Static TLS modul.
    pub address_of_index: VirtualAddress,
    /// Alamat virtual array null-terminated pointer fungsi TLS callback (`0` bila tidak ada).
    pub address_of_callbacks: VirtualAddress,
    /// Jumlah byte nol tambahan tepat setelah raw template `.tls`.
    pub size_of_zero_fill: u32,
    /// Karakteristik TLS (alignment).
    pub characteristics: u32,
}

const _: () = assert!(core::mem::size_of::<TlsDirectory64>() == 40);

impl TlsDirectory64 {
    /// raw_data_size - Menghitung ukuran byte template `.tls` mentah.
    ///
    /// # Returns
    /// Selisih `end_address_of_raw_data - start_address_of_raw_data`.
    ///
    /// # Errors
    /// Mengembalikan `InvalidTlsDirectory` bila `end < start`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn raw_data_size(&self) -> Result<u64, PortableExecutableError> {
        self.end_address_of_raw_data
            .as_u64()
            .checked_sub(self.start_address_of_raw_data.as_u64())
            .ok_or(PortableExecutableError::InvalidTlsDirectory)
    }
}

impl<'a> PortableExecutable<'a> {
    /// parse_tls_directory - Mem-parse `IMAGE_TLS_DIRECTORY64` bila tersedia.
    ///
    /// # Returns
    /// `Ok(Some(TlsDirectory64))` bila direktori TLS ada dan valid, atau `Ok(None)` bila absen.
    ///
    /// # Errors
    /// Mengembalikan `InvalidTlsDirectory`, `OutOfBounds`, atau `IntegerOverflow` bila rusak.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn parse_tls_directory(&self) -> Result<Option<TlsDirectory64>, PortableExecutableError> {
        let Some(directory) = self.data_directory(TLS_DIRECTORY_INDEX) else {
            return Ok(None);
        };
        if directory.size == 0 || directory.virtual_address.as_u32() == 0 {
            return Ok(None);
        }
        if directory.size < TLS_DIRECTORY64_SIZE {
            return Err(PortableExecutableError::InvalidTlsDirectory);
        }

        let off = self.rva_to_file_offset(directory.virtual_address)?.as_usize();
        let bytes = self.raw_bytes();
        let start = VirtualAddress::new(read_u64_le(bytes, off)?);
        let end = VirtualAddress::new(read_u64_le(bytes, checked_add_usize(off, 8)?)?);
        let index_va = VirtualAddress::new(read_u64_le(bytes, checked_add_usize(off, 16)?)?);
        let callbacks_va = VirtualAddress::new(read_u64_le(bytes, checked_add_usize(off, 24)?)?);
        let size_of_zero_fill = read_u32_le(bytes, checked_add_usize(off, 32)?)?;
        let characteristics = read_u32_le(bytes, checked_add_usize(off, 36)?)?;

        if end.as_u64() < start.as_u64() {
            return Err(PortableExecutableError::InvalidTlsDirectory);
        }

        Ok(Some(TlsDirectory64 {
            start_address_of_raw_data: start,
            end_address_of_raw_data: end,
            address_of_index: index_va,
            address_of_callbacks: callbacks_va,
            size_of_zero_fill,
            characteristics,
        }))
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
