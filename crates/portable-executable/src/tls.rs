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
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::header::IMAGE_SCN_MEM_READ;

    fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn build_pe_with_tls(tls_rva: u32, tls_size: u32, rdata: &[u8]) -> Vec<u8> {
        let pe_offset: usize = 0x80;
        let optional_offset = pe_offset + 24;
        let sections_offset = optional_offset + 240;
        let headers_aligned: usize = 0x200;
        let mut buf = vec![0u8; headers_aligned + 0x200];

        write_u16(&mut buf, 0, 0x5A4D);
        write_u32(&mut buf, 0x3C, u32::try_from(pe_offset).unwrap_or(0));
        buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        write_u16(&mut buf, pe_offset + 4, 0x8664);
        write_u16(&mut buf, pe_offset + 6, 1);
        write_u16(&mut buf, pe_offset + 20, 240);

        write_u16(&mut buf, optional_offset, 0x020B);
        write_u32(&mut buf, optional_offset + 16, 0x1000);
        write_u64(&mut buf, optional_offset + 24, 0x1_4000_0000);
        write_u32(&mut buf, optional_offset + 32, 0x1000);
        write_u32(&mut buf, optional_offset + 56, 0x2000);
        write_u32(&mut buf, optional_offset + 60, 0x200);
        write_u16(&mut buf, optional_offset + 68, 3);
        write_u32(&mut buf, optional_offset + 108, 16);

        let dir_off = optional_offset + 112 + TLS_DIRECTORY_INDEX * 8;
        write_u32(&mut buf, dir_off, tls_rva);
        write_u32(&mut buf, dir_off + 4, tls_size);

        buf[sections_offset..sections_offset + 8].copy_from_slice(b".rdata\0\0");
        write_u32(&mut buf, sections_offset + 8, 0x200);
        write_u32(&mut buf, sections_offset + 12, 0x1000);
        write_u32(&mut buf, sections_offset + 16, 0x200);
        write_u32(&mut buf, sections_offset + 20, 0x200);
        write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

        buf[headers_aligned..headers_aligned + rdata.len()].copy_from_slice(rdata);
        buf
    }

    #[test]
    fn parse_tls_directory_extracts_valid_fields_and_raw_size() {
        let mut rdata = vec![0u8; 64];
        write_u64(&mut rdata, 0, 0x1_4000_2000);
        write_u64(&mut rdata, 8, 0x1_4000_2010);
        write_u64(&mut rdata, 16, 0x1_4000_3000);
        write_u64(&mut rdata, 24, 0x1_4000_4000);
        write_u32(&mut rdata, 32, 32);
        write_u32(&mut rdata, 36, 0x0040_0000);

        let bytes = build_pe_with_tls(0x1000, 40, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        let Some(tls) = (match pe.parse_tls_directory() {
            Ok(t) => t,
            Err(err) => panic!("expected valid TLS dir: {err:?}"),
        }) else {
            panic!("expected Some(TlsDirectory64)");
        };
        assert_eq!(tls.raw_data_size(), Ok(16));
        assert_eq!(tls.size_of_zero_fill, 32);
        assert_eq!(tls.address_of_callbacks, VirtualAddress::new(0x1_4000_4000));
    }

    #[test]
    fn parse_tls_directory_missing_returns_none_and_inverted_range_returns_error() {
        let empty_bytes = build_pe_with_tls(0, 0, &[0u8; 64]);
        let pe_empty = match PortableExecutable::parse(&empty_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(pe_empty.parse_tls_directory(), Ok(None));

        let tiny_bytes = build_pe_with_tls(0x1000, 20, &[0u8; 64]);
        let pe_tiny = match PortableExecutable::parse(&tiny_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_tiny.parse_tls_directory(),
            Err(PortableExecutableError::InvalidTlsDirectory)
        );

        let mut inverted = vec![0u8; 64];
        write_u64(&mut inverted, 0, 0x1_4000_2020);
        write_u64(&mut inverted, 8, 0x1_4000_2010);
        let inv_bytes = build_pe_with_tls(0x1000, 40, &inverted);
        let pe_inv = match PortableExecutable::parse(&inv_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_inv.parse_tls_directory(),
            Err(PortableExecutableError::InvalidTlsDirectory)
        );
    }
}
