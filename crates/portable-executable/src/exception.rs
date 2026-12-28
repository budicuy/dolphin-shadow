// Copyright (c) budicuy by dolphin developer 2026
//! Parser direktori exception PE32+ (`.pdata` `RUNTIME_FUNCTION`) dan pencarian biner.

use smallvec::SmallVec;

use crate::error::PortableExecutableError;
use crate::header::{EXCEPTION_DIRECTORY_INDEX, PortableExecutable};
use crate::reader::{checked_add_usize, read_u32_le, u32_to_usize};
use crate::types::RelativeVirtualAddress;

const RUNTIME_FUNCTION_SIZE: u32 = 12;

/// RuntimeFunction - Entri `RUNTIME_FUNCTION` PE32+ x64 (12 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeFunction {
    /// RVA awal fungsi (inklusif).
    pub begin_address: RelativeVirtualAddress,
    /// RVA akhir fungsi (eksklusif).
    pub end_address: RelativeVirtualAddress,
    /// RVA menuju struktur `UNWIND_INFO` di `.xdata`.
    pub unwind_data: RelativeVirtualAddress,
}

const _: () = assert!(core::mem::size_of::<RuntimeFunction>() == 12);
const _: () = assert!(core::mem::offset_of!(RuntimeFunction, begin_address) == 0);
const _: () = assert!(core::mem::offset_of!(RuntimeFunction, end_address) == 4);
const _: () = assert!(core::mem::offset_of!(RuntimeFunction, unwind_data) == 8);

impl<'a> PortableExecutable<'a> {
    /// validate_exception_directory_bounds - Memvalidasi batas dan alignment tabel `.pdata` tanpa alokasi heap.
    ///
    /// # Returns
    /// `Ok(Some((rva, entry_count)))` bila direktori `.pdata` ada, kelipatan 12 byte,
    /// dan seluruhnya berada dalam satu rentang kontigu header/section.
    /// Mengembalikan `Ok(None)` jika direktori exception tidak ada atau berukuran nol.
    ///
    /// # Errors
    /// Mengembalikan `InvalidExceptionDirectory`, `OutOfBounds`, atau `IntegerOverflow`
    /// bila ukuran bukan kelipatan 12 byte atau melampaui batas raw section/berkas.
    ///
    /// # Context
    /// Fungsi `no_std` murni bebas alokasi heap; aman dipanggil pada image PE jumbo (> 512 MB).
    pub fn validate_exception_directory_bounds(
        &self,
    ) -> Result<Option<(RelativeVirtualAddress, usize)>, PortableExecutableError> {
        let Some(directory) = self.data_directory(EXCEPTION_DIRECTORY_INDEX) else {
            return Ok(None);
        };
        if directory.size == 0 || directory.virtual_address.as_u32() == 0 {
            return Ok(None);
        }
        if !directory.size.is_multiple_of(RUNTIME_FUNCTION_SIZE) {
            return Err(PortableExecutableError::InvalidExceptionDirectory);
        }

        let start_offset = self
            .rva_to_file_offset(directory.virtual_address)?
            .as_usize();
        let dir_size_usize = u32_to_usize(directory.size)?;
        let end_offset = checked_add_usize(start_offset, dir_size_usize)?;
        if end_offset > self.raw_bytes().len() {
            return Err(PortableExecutableError::InvalidExceptionDirectory);
        }

        // Pastikan seluruh direktori .pdata berada dalam satu rentang kontigu section atau header.
        let within_contiguous_region = if directory.virtual_address.as_u32() < self.size_of_headers()
        {
            let remaining = self
                .size_of_headers()
                .checked_sub(directory.virtual_address.as_u32())
                .ok_or(PortableExecutableError::InvalidExceptionDirectory)?;
            directory.size <= remaining
        } else {
            self.sections().iter().any(|section| {
                let Some(within_section) = directory
                    .virtual_address
                    .checked_sub(section.virtual_address)
                else {
                    return false;
                };
                if within_section >= section.size_of_raw_data {
                    return false;
                }
                match section.size_of_raw_data.checked_sub(within_section) {
                    Some(remaining) => directory.size <= remaining,
                    None => false,
                }
            })
        };
        if !within_contiguous_region {
            return Err(PortableExecutableError::InvalidExceptionDirectory);
        }

        let entry_count = u32_to_usize(directory.size / RUNTIME_FUNCTION_SIZE)?;
        Ok(Some((directory.virtual_address, entry_count)))
    }

    /// parse_exception_directory - Mem-parse tabel `.pdata` menjadi daftar `RuntimeFunction` terurut.
    ///
    /// # Returns
    /// `SmallVec<[RuntimeFunction; 32]>` berisi entri terurut menaik berdasarkan `begin_address`.
    /// Mengembalikan vector kosong bila direktori exception tidak ada atau berukuran nol.
    ///
    /// # Errors
    /// Mengembalikan `InvalidExceptionDirectory`, `OutOfBounds`, atau `IntegerOverflow`
    /// bila ukuran direktori bukan kelipatan 12 byte, terpotong, atau `end_address <= begin_address`.
    ///
    /// # Context
    /// Fungsi `no_std` murni; menyimpan hingga 32 entri secara inline di stack.
    pub fn parse_exception_directory(
        &self,
    ) -> Result<SmallVec<[RuntimeFunction; 32]>, PortableExecutableError> {
        let Some((pdata_rva, entry_count)) = self.validate_exception_directory_bounds()? else {
            return Ok(SmallVec::new());
        };
        let start_offset = self.rva_to_file_offset(pdata_rva)?.as_usize();
        let bytes = self.raw_bytes();
        let mut functions = SmallVec::<[RuntimeFunction; 32]>::new();
        for index in 0..entry_count {
            let delta = index
                .checked_mul(12)
                .ok_or(PortableExecutableError::IntegerOverflow)?;
            let entry_offset = checked_add_usize(start_offset, delta)?;
            let begin = RelativeVirtualAddress::new(read_u32_le(bytes, entry_offset)?);
            let end = RelativeVirtualAddress::new(read_u32_le(
                bytes,
                checked_add_usize(entry_offset, 4)?,
            )?);
            let unwind = RelativeVirtualAddress::new(read_u32_le(
                bytes,
                checked_add_usize(entry_offset, 8)?,
            )?);
            if end <= begin {
                return Err(PortableExecutableError::InvalidExceptionDirectory);
            }
            functions.push(RuntimeFunction {
                begin_address: begin,
                end_address: end,
                unwind_data: unwind,
            });
        }

        functions.sort_unstable_by_key(|entry| entry.begin_address.as_u32());
        Ok(functions)
    }
}

/// find_runtime_function - Mencari entri `RuntimeFunction` yang mencakup `rva` via binary search.
///
/// # Parameters
/// - `functions`: Slice `RuntimeFunction` yang sudah terurut menaik berdasarkan `begin_address`.
/// - `rva`: Alamat relatif instruksi (`control_pc - image_base`) yang dicari.
///
/// # Returns
/// `Some(RuntimeFunction)` bila `begin_address <= rva < end_address`, atau `None` jika tidak ditemukan.
///
/// # Context
/// Fungsi `no_std` murni bebas alokasi heap dan bebas integer overflow.
pub fn find_runtime_function(
    functions: &[RuntimeFunction],
    rva: RelativeVirtualAddress,
) -> Option<RuntimeFunction> {
    let idx = functions.partition_point(|entry| entry.begin_address <= rva);
    let candidate_idx = idx.checked_sub(1)?;
    let entry = functions.get(candidate_idx)?;
    if rva >= entry.begin_address && rva < entry.end_address {
        Some(*entry)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::header::{EXCEPTION_DIRECTORY_INDEX, IMAGE_SCN_MEM_READ};

    fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_runtime_function(buf: &mut [u8], offset: usize, begin: u32, end: u32, unwind: u32) {
        write_u32(buf, offset, begin);
        write_u32(buf, offset + 4, end);
        write_u32(buf, offset + 8, unwind);
    }

    fn build_pe_with_exception_dir(pdata_rva: u32, pdata_size: u32, pdata: &[u8]) -> Vec<u8> {
        let pe_offset: usize = 0x80;
        let optional_offset = pe_offset + 24;
        let sections_offset = optional_offset + 240;
        let headers_aligned: usize = 0x200;
        let raw_len = 0x200usize.max((pdata.len() + 0x1FF) & !0x1FF);
        let mut buf = vec![0u8; headers_aligned + raw_len];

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

        let dir_off = optional_offset + 112 + EXCEPTION_DIRECTORY_INDEX * 8;
        write_u32(&mut buf, dir_off, pdata_rva);
        write_u32(&mut buf, dir_off + 4, pdata_size);

        buf[sections_offset..sections_offset + 8].copy_from_slice(b".pdata\0\0");
        write_u32(&mut buf, sections_offset + 8, u32::try_from(raw_len).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 12, 0x1000);
        write_u32(&mut buf, sections_offset + 16, u32::try_from(raw_len).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 20, 0x200);
        write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

        buf[headers_aligned..headers_aligned + pdata.len()].copy_from_slice(pdata);
        buf
    }

    #[test]
    fn parse_exception_directory_extracts_valid_runtime_functions() {
        let mut pdata = vec![0u8; 36];
        // Sengaja dibuat belum terurut untuk menguji pengurutan internal.
        write_runtime_function(&mut pdata, 0, 0x1300, 0x1380, 0x2200);
        write_runtime_function(&mut pdata, 12, 0x1000, 0x1080, 0x2000);
        write_runtime_function(&mut pdata, 24, 0x1100, 0x1200, 0x2100);

        let bytes = build_pe_with_exception_dir(0x1000, 36, &pdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        let funcs = match pe.parse_exception_directory() {
            Ok(list) => list,
            Err(err) => panic!("expected valid .pdata directory: {err:?}"),
        };
        assert_eq!(funcs.len(), 3);
        assert_eq!(
            funcs[0],
            RuntimeFunction {
                begin_address: RelativeVirtualAddress::new(0x1000),
                end_address: RelativeVirtualAddress::new(0x1080),
                unwind_data: RelativeVirtualAddress::new(0x2000),
            }
        );
        assert_eq!(funcs[1].begin_address, RelativeVirtualAddress::new(0x1100));
        assert_eq!(funcs[2].begin_address, RelativeVirtualAddress::new(0x1300));
    }

    #[test]
    fn parse_exception_directory_missing_returns_empty_vec() {
        let bytes = build_pe_with_exception_dir(0, 0, &[]);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        let funcs = match pe.parse_exception_directory() {
            Ok(list) => list,
            Err(err) => panic!("expected empty list when .pdata missing: {err:?}"),
        };
        assert!(funcs.is_empty());
    }

    #[test]
    fn parse_exception_directory_rejects_unaligned_size_and_inverted_range() {
        let bytes_unaligned = build_pe_with_exception_dir(0x1000, 10, &[0u8; 16]);
        let pe_unaligned = match PortableExecutable::parse(&bytes_unaligned) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_unaligned.parse_exception_directory(),
            Err(PortableExecutableError::InvalidExceptionDirectory)
        );

        let mut inverted = vec![0u8; 12];
        write_runtime_function(&mut inverted, 0, 0x1200, 0x1200, 0x2000);
        let bytes_eq = build_pe_with_exception_dir(0x1000, 12, &inverted);
        let pe_eq = match PortableExecutable::parse(&bytes_eq) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_eq.parse_exception_directory(),
            Err(PortableExecutableError::InvalidExceptionDirectory)
        );

        write_runtime_function(&mut inverted, 0, 0x1300, 0x1200, 0x2000);
        let bytes_inv = build_pe_with_exception_dir(0x1000, 12, &inverted);
        let pe_inv = match PortableExecutable::parse(&bytes_inv) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_inv.parse_exception_directory(),
            Err(PortableExecutableError::InvalidExceptionDirectory)
        );

        // RVA melebihi ukuran raw section (.pdata di 0x1000..0x1200, size=0x300).
        let bytes_trunc = build_pe_with_exception_dir(0x1000, 0x300, &[0u8; 12]);
        let pe_trunc = match PortableExecutable::parse(&bytes_trunc) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_trunc.parse_exception_directory(),
            Err(PortableExecutableError::InvalidExceptionDirectory)
        );
    }

    #[test]
    fn find_runtime_function_handles_empty_boundaries_and_missing_rva() {
        assert_eq!(
            find_runtime_function(&[], RelativeVirtualAddress::new(0x1000)),
            None
        );

        let f1 = RuntimeFunction {
            begin_address: RelativeVirtualAddress::new(0x1000),
            end_address: RelativeVirtualAddress::new(0x1050),
            unwind_data: RelativeVirtualAddress::new(0x2000),
        };
        let f2 = RuntimeFunction {
            begin_address: RelativeVirtualAddress::new(0x1100),
            end_address: RelativeVirtualAddress::new(0x1180),
            unwind_data: RelativeVirtualAddress::new(0x2040),
        };
        let single = [f1];
        assert_eq!(
            find_runtime_function(&single, RelativeVirtualAddress::new(0x1000)),
            Some(f1)
        );
        assert_eq!(
            find_runtime_function(&single, RelativeVirtualAddress::new(0x104F)),
            Some(f1)
        );
        assert_eq!(
            find_runtime_function(&single, RelativeVirtualAddress::new(0x1050)),
            None
        );

        let table = [f1, f2];
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x0FFF)),
            None
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x1000)),
            Some(f1)
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x104F)),
            Some(f1)
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x1050)),
            None
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x10AF)),
            None
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x1100)),
            Some(f2)
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x117F)),
            Some(f2)
        );
        assert_eq!(
            find_runtime_function(&table, RelativeVirtualAddress::new(0x1180)),
            None
        );
    }

    #[test]
    fn validate_exception_directory_bounds_accepts_valid_missing_and_rejects_unaligned_or_oob() {
        let pdata = vec![0u8; 36];
        let valid_bytes = build_pe_with_exception_dir(0x1000, 36, &pdata);
        let valid_pe = match PortableExecutable::parse(&valid_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            valid_pe.validate_exception_directory_bounds(),
            Ok(Some((RelativeVirtualAddress::new(0x1000), 3)))
        );

        let missing_bytes = build_pe_with_exception_dir(0, 0, &[]);
        let missing_pe = match PortableExecutable::parse(&missing_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(missing_pe.validate_exception_directory_bounds(), Ok(None));

        let unaligned_bytes = build_pe_with_exception_dir(0x1000, 14, &[0u8; 24]);
        let unaligned_pe = match PortableExecutable::parse(&unaligned_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            unaligned_pe.validate_exception_directory_bounds(),
            Err(PortableExecutableError::InvalidExceptionDirectory)
        );

        let oob_bytes = build_pe_with_exception_dir(0x1000, 0x300, &[0u8; 12]);
        let oob_pe = match PortableExecutable::parse(&oob_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            oob_pe.validate_exception_directory_bounds(),
            Err(PortableExecutableError::InvalidExceptionDirectory)
        );
    }
}
