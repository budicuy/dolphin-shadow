// Copyright (c) budicuy by dolphin developer 2026
//! Parser header DOS, COFF, Optional PE32+, dan tabel section beserta translasi RVA.

use core::num::NonZeroU32;
use smallvec::SmallVec;

use crate::error::PortableExecutableError;
use crate::reader::{
    checked_add_u32, checked_add_usize, read_slice, read_u16_le, read_u32_le, read_u64_le,
    u32_to_usize,
};
use crate::types::{FileOffset, RelativeVirtualAddress, VirtualAddress};

const DOS_SIGNATURE_MZ: u16 = 0x5A4D;
const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const PE32_PLUS_MAGIC: u16 = 0x020B;
const DOS_LFANEW_OFFSET: usize = 0x3C;
const COFF_HEADER_SIZE: usize = 20;
const MINIMUM_OPTIONAL_HEADER_SIZE: usize = 112;
const SECTION_HEADER_SIZE: usize = 40;
const MINIMUM_PAGE_ALIGNMENT: u32 = 0x1000;
const MAX_DATA_DIRECTORIES: usize = 16;

/// Indeks direktori Export Table pada Optional Header PE32+.
pub const EXPORT_DIRECTORY_INDEX: usize = 0;
/// Indeks direktori Import Table pada Optional Header PE32+.
pub const IMPORT_DIRECTORY_INDEX: usize = 1;
/// Indeks direktori Resource Table (`.rsrc`) pada Optional Header PE32+.
pub const RESOURCE_DIRECTORY_INDEX: usize = 2;
/// Indeks direktori Exception Table (`.pdata`) pada Optional Header PE32+.
pub const EXCEPTION_DIRECTORY_INDEX: usize = 3;
/// Indeks direktori Base Relocation Table pada Optional Header PE32+.
pub const BASE_RELOCATION_DIRECTORY_INDEX: usize = 5;
/// Indeks direktori TLS Table (`IMAGE_TLS_DIRECTORY64`) pada Optional Header PE32+.
pub const TLS_DIRECTORY_INDEX: usize = 9;

/// Flag karakteristik section: memori dapat dieksekusi.
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// Flag karakteristik section: memori dapat dibaca.
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
/// Flag karakteristik section: memori dapat ditulis.
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// DataDirectory - Entri tabel direktori data PE32+ (RVA dan ukuran byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataDirectory {
    /// Alamat relatif awal direktori di dalam image virtual.
    pub virtual_address: RelativeVirtualAddress,
    /// Ukuran byte direktori.
    pub size: u32,
}

const _: () = assert!(core::mem::size_of::<DataDirectory>() == 8);

/// SectionHeader - Deskriptor satu section PE32+ dalam bentuk fixed-width.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionHeader {
    /// Nama ASCII section 8-byte (di-pad nol di akhir).
    pub name: [u8; 8],
    /// Ukuran section saat dipetakan ke memori virtual.
    pub virtual_size: u32,
    /// Alamat relatif awal section terhadap basis image.
    pub virtual_address: RelativeVirtualAddress,
    /// Ukuran data mentah section di dalam berkas.
    pub size_of_raw_data: u32,
    /// Offset byte data mentah section di dalam berkas.
    pub pointer_to_raw_data: u32,
    /// Bitmask karakteristik proteksi dan jenis section (`IMAGE_SCN_*`).
    pub characteristics: u32,
}

const _: () = assert!(core::mem::size_of::<SectionHeader>() == 28);

/// PortableExecutable - Representasi ter-parse dari berkas PE32+ x86-64.
#[derive(Clone, Debug)]
pub struct PortableExecutable<'a> {
    raw_bytes: &'a [u8],
    image_base: VirtualAddress,
    size_of_image: u32,
    size_of_headers: u32,
    entry_point_rva: RelativeVirtualAddress,
    section_alignment: NonZeroU32,
    subsystem: u16,
    data_directories: [DataDirectory; 16],
    sections: SmallVec<[SectionHeader; 16]>,
}

impl<'a> PortableExecutable<'a> {
    /// parse - Mem-parse header DOS, COFF, Optional PE32+, dan seluruh section.
    ///
    /// # Parameters
    /// - `bytes`: Isi lengkap berkas PE32+.
    ///
    /// # Returns
    /// Instance `PortableExecutable` siap divalidasi atau diinspeksi.
    ///
    /// # Errors
    /// Mengembalikan varian `PortableExecutableError` bila signature, arsitektur,
    /// magic header, atau batas byte tidak valid.
    ///
    /// # Context
    /// Fungsi `no_std` murni; menyimpan hingga 16 section secara inline di stack.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PortableExecutableError> {
        let dos_magic = read_u16_le(bytes, 0)?;
        if dos_magic != DOS_SIGNATURE_MZ {
            return Err(PortableExecutableError::InvalidDosSignature);
        }

        let pe_offset = u32_to_usize(read_u32_le(bytes, DOS_LFANEW_OFFSET)?)?;
        let signature = read_slice(bytes, pe_offset, PE_SIGNATURE.len())?;
        if signature != PE_SIGNATURE {
            return Err(PortableExecutableError::InvalidPeSignature);
        }

        let coff_offset = checked_add_usize(pe_offset, PE_SIGNATURE.len())?;
        let machine = read_u16_le(bytes, coff_offset)?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(PortableExecutableError::UnsupportedMachine(machine));
        }

        let section_count = usize::from(read_u16_le(bytes, checked_add_usize(coff_offset, 2)?)?);
        let optional_header_size =
            usize::from(read_u16_le(bytes, checked_add_usize(coff_offset, 16)?)?);
        if optional_header_size < MINIMUM_OPTIONAL_HEADER_SIZE {
            return Err(PortableExecutableError::TruncatedHeader);
        }

        let optional_offset = checked_add_usize(coff_offset, COFF_HEADER_SIZE)?;
        let magic = read_u16_le(bytes, optional_offset)?;
        if magic != PE32_PLUS_MAGIC {
            return Err(PortableExecutableError::UnsupportedOptionalMagic(magic));
        }

        let entry_point_rva =
            RelativeVirtualAddress::new(read_u32_le(bytes, checked_add_usize(optional_offset, 16)?)?);
        let image_base =
            VirtualAddress::new(read_u64_le(bytes, checked_add_usize(optional_offset, 24)?)?);
        let raw_alignment = read_u32_le(bytes, checked_add_usize(optional_offset, 32)?)?;
        let section_alignment =
            NonZeroU32::new(raw_alignment).ok_or(PortableExecutableError::InvalidAlignment)?;
        let size_of_image = read_u32_le(bytes, checked_add_usize(optional_offset, 56)?)?;
        let size_of_headers = read_u32_le(bytes, checked_add_usize(optional_offset, 60)?)?;
        let subsystem = read_u16_le(bytes, checked_add_usize(optional_offset, 68)?)?;
        let directory_count =
            u32_to_usize(read_u32_le(bytes, checked_add_usize(optional_offset, 108)?)?)?;

        let bounded_count = directory_count.min(MAX_DATA_DIRECTORIES);
        let directories_offset = checked_add_usize(optional_offset, MINIMUM_OPTIONAL_HEADER_SIZE)?;
        let mut data_directories = [DataDirectory {
            virtual_address: RelativeVirtualAddress::new(0),
            size: 0,
        }; MAX_DATA_DIRECTORIES];
        for (index, slot) in data_directories.iter_mut().enumerate().take(bounded_count) {
            let entry_offset = index
                .checked_mul(8)
                .and_then(|delta| directories_offset.checked_add(delta))
                .ok_or(PortableExecutableError::IntegerOverflow)?;
            let optional_end = checked_add_usize(optional_offset, optional_header_size)?;
            if checked_add_usize(entry_offset, 8)? > optional_end {
                break;
            }
            *slot = DataDirectory {
                virtual_address: RelativeVirtualAddress::new(read_u32_le(bytes, entry_offset)?),
                size: read_u32_le(bytes, checked_add_usize(entry_offset, 4)?)?,
            };
        }

        let sections_offset = checked_add_usize(optional_offset, optional_header_size)?;
        let mut sections = SmallVec::<[SectionHeader; 16]>::new();
        for index in 0..section_count {
            let entry_offset = index
                .checked_mul(SECTION_HEADER_SIZE)
                .and_then(|delta| sections_offset.checked_add(delta))
                .ok_or(PortableExecutableError::IntegerOverflow)?;
            let raw_name = read_slice(bytes, entry_offset, 8)?;
            let name: [u8; 8] = raw_name
                .try_into()
                .map_err(|_| PortableExecutableError::TruncatedHeader)?;
            sections.push(SectionHeader {
                name,
                virtual_size: read_u32_le(bytes, checked_add_usize(entry_offset, 8)?)?,
                virtual_address: RelativeVirtualAddress::new(read_u32_le(
                    bytes,
                    checked_add_usize(entry_offset, 12)?,
                )?),
                size_of_raw_data: read_u32_le(bytes, checked_add_usize(entry_offset, 16)?)?,
                pointer_to_raw_data: read_u32_le(bytes, checked_add_usize(entry_offset, 20)?)?,
                characteristics: read_u32_le(bytes, checked_add_usize(entry_offset, 36)?)?,
            });
        }

        Ok(Self {
            raw_bytes: bytes,
            image_base,
            size_of_image,
            size_of_headers,
            entry_point_rva,
            section_alignment,
            subsystem,
            data_directories,
            sections,
        })
    }

    /// image_base - Mengembalikan alamat basis preferensi image PE32+.
    ///
    /// # Returns
    /// `VirtualAddress` preferensi pemetaan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn image_base(&self) -> VirtualAddress {
        self.image_base
    }

    /// size_of_image - Mengembalikan ukuran total image virtual dalam byte.
    ///
    /// # Returns
    /// Nilai `SizeOfImage` dari Optional Header.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn size_of_image(&self) -> u32 {
        self.size_of_image
    }

    /// size_of_headers - Mengembalikan ukuran gabungan seluruh header PE32+.
    ///
    /// # Returns
    /// Nilai `SizeOfHeaders` dari Optional Header.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn size_of_headers(&self) -> u32 {
        self.size_of_headers
    }

    /// entry_point_rva - Mengembalikan RVA titik masuk executable.
    ///
    /// # Returns
    /// `RelativeVirtualAddress` fungsi entry point.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn entry_point_rva(&self) -> RelativeVirtualAddress {
        self.entry_point_rva
    }

    /// section_alignment - Mengembalikan alignment virtual section (dijamin non-nol).
    ///
    /// # Returns
    /// `NonZeroU32` nilai `SectionAlignment`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn section_alignment(&self) -> NonZeroU32 {
        self.section_alignment
    }

    /// subsystem - Mengembalikan nilai `Subsystem` Windows dari Optional Header.
    ///
    /// # Returns
    /// Kode subsystem 16-bit (mis. `3` untuk console).
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn subsystem(&self) -> u16 {
        self.subsystem
    }

    /// sections - Mengembalikan seluruh header section yang ter-parse.
    ///
    /// # Returns
    /// Slice `&[SectionHeader]`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn sections(&self) -> &[SectionHeader] {
        &self.sections
    }

    /// data_directory - Mengambil direktori data berdasarkan indeksnya.
    ///
    /// # Parameters
    /// - `index`: Indeks direktori (`0..16`).
    ///
    /// # Returns
    /// `Some(DataDirectory)` jika indeks valid, atau `None` bila di luar rentang.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories.get(index).copied()
    }

    /// rva_to_file_offset - Menerjemahkan `RelativeVirtualAddress` ke `FileOffset`.
    ///
    /// # Parameters
    /// - `rva`: Alamat relatif terhadap basis image.
    ///
    /// # Returns
    /// `FileOffset` byte di dalam `raw_bytes`.
    ///
    /// # Errors
    /// Mengembalikan `OutOfBounds` jika RVA tidak jatuh dalam header maupun raw data section,
    /// atau `IntegerOverflow` bila kalkulasi offset meluap.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn rva_to_file_offset(
        &self,
        rva: RelativeVirtualAddress,
    ) -> Result<FileOffset, PortableExecutableError> {
        if rva.as_u32() < self.size_of_headers {
            let offset = u32_to_usize(rva.as_u32())?;
            if offset < self.raw_bytes.len() {
                return Ok(FileOffset::new(offset));
            }
            return Err(PortableExecutableError::OutOfBounds);
        }

        for section in &self.sections {
            let Some(within_section) = rva.checked_sub(section.virtual_address) else {
                continue;
            };
            if within_section < section.size_of_raw_data {
                let raw_offset = checked_add_u32(section.pointer_to_raw_data, within_section)?;
                let offset = u32_to_usize(raw_offset)?;
                if offset < self.raw_bytes.len() {
                    return Ok(FileOffset::new(offset));
                }
                return Err(PortableExecutableError::OutOfBounds);
            }
        }

        Err(PortableExecutableError::OutOfBounds)
    }

    /// validate_image_layout - Memvalidasi alignment, header, entry point, dan batas section.
    ///
    /// # Returns
    /// `Ok(())` bila seluruh layout memenuhi invarian keamanan PE32+.
    ///
    /// # Errors
    /// Mengembalikan `InvalidAlignment`, `OutOfBounds`, atau `IntegerOverflow` bila ada
    /// pelanggaran layout.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn validate_image_layout(&self) -> Result<(), PortableExecutableError> {
        let alignment = self.section_alignment.get();
        if !alignment.is_power_of_two() || alignment < MINIMUM_PAGE_ALIGNMENT {
            return Err(PortableExecutableError::InvalidAlignment);
        }

        if self.size_of_headers == 0 || self.size_of_headers > self.size_of_image {
            return Err(PortableExecutableError::OutOfBounds);
        }

        if self.entry_point_rva.as_u32() >= self.size_of_image {
            return Err(PortableExecutableError::OutOfBounds);
        }

        for section in &self.sections {
            let span = section.virtual_size.max(section.size_of_raw_data);
            let virtual_end = checked_add_u32(section.virtual_address.as_u32(), span)?;
            if virtual_end > self.size_of_image {
                return Err(PortableExecutableError::OutOfBounds);
            }

            if section.size_of_raw_data > 0 {
                let raw_end =
                    u32_to_usize(checked_add_u32(section.pointer_to_raw_data, section.size_of_raw_data)?)?;
                if raw_end > self.raw_bytes.len() {
                    return Err(PortableExecutableError::OutOfBounds);
                }
            }
        }

        Ok(())
    }

    /// raw_bytes - Mengembalikan slice berkas PE32+ mentah yang dipinjam.
    ///
    /// # Returns
    /// Slice `&'a [u8]` sumber.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw_bytes
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn build_synthetic_pe(section_count: u16) -> Vec<u8> {
        let pe_offset: usize = 0x80;
        let coff_offset = pe_offset + 4;
        let optional_offset = coff_offset + 20;
        let optional_size: usize = 240;
        let sections_offset = optional_offset + optional_size;
        let headers_end = sections_offset + usize::from(section_count) * 40;
        let headers_aligned = (headers_end + 0x1FF) & !0x1FF;
        let file_size = headers_aligned + usize::from(section_count) * 0x200;
        let mut buf = vec![0u8; file_size];

        write_u16(&mut buf, 0, 0x5A4D);
        write_u32(&mut buf, 0x3C, u32::try_from(pe_offset).unwrap_or(0));
        buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

        write_u16(&mut buf, coff_offset, 0x8664);
        write_u16(&mut buf, coff_offset + 2, section_count);
        write_u16(
            &mut buf,
            coff_offset + 16,
            u16::try_from(optional_size).unwrap_or(0),
        );

        let size_of_image = 0x1000u32 + u32::from(section_count) * 0x1000u32;
        write_u16(&mut buf, optional_offset, 0x020B);
        write_u32(&mut buf, optional_offset + 16, 0x1000);
        write_u64(&mut buf, optional_offset + 24, 0x1_4000_0000);
        write_u32(&mut buf, optional_offset + 32, 0x1000);
        write_u32(&mut buf, optional_offset + 36, 0x200);
        write_u32(&mut buf, optional_offset + 56, size_of_image);
        write_u32(
            &mut buf,
            optional_offset + 60,
            u32::try_from(headers_aligned).unwrap_or(0),
        );
        write_u16(&mut buf, optional_offset + 68, 3);
        write_u32(&mut buf, optional_offset + 108, 16);

        for index in 0..section_count {
            let entry = sections_offset + usize::from(index) * 40;
            let name = if index == 0 {
                *b".text\0\0\0"
            } else {
                *b".rdata\0\0"
            };
            buf[entry..entry + 8].copy_from_slice(&name);
            let va = 0x1000u32 + u32::from(index) * 0x1000u32;
            let raw_ptr = u32::try_from(headers_aligned).unwrap_or(0) + u32::from(index) * 0x200u32;
            write_u32(&mut buf, entry + 8, 0x200);
            write_u32(&mut buf, entry + 12, va);
            write_u32(&mut buf, entry + 16, 0x200);
            write_u32(&mut buf, entry + 20, raw_ptr);
            let chars = if index == 0 {
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE
            } else {
                IMAGE_SCN_MEM_READ
            };
            write_u32(&mut buf, entry + 36, chars);
        }

        buf
    }

    #[test]
    fn parse_valid_pe32_plus_extracts_headers_and_sections() {
        let bytes = build_synthetic_pe(2);
        let parsed = match PortableExecutable::parse(&bytes) {
            Ok(pe) => pe,
            Err(err) => panic!("expected valid PE32+, got error: {err:?}"),
        };

        assert_eq!(parsed.image_base(), VirtualAddress::new(0x1_4000_0000));
        assert_eq!(parsed.entry_point_rva(), RelativeVirtualAddress::new(0x1000));
        assert_eq!(parsed.size_of_image(), 0x3000);
        assert_eq!(parsed.section_alignment().get(), 0x1000);
        assert_eq!(parsed.subsystem(), 3);
        assert_eq!(parsed.sections().len(), 2);
        assert_eq!(
            parsed.rva_to_file_offset(RelativeVirtualAddress::new(0x1020)),
            Ok(FileOffset::new(0x220))
        );
        assert_eq!(parsed.validate_image_layout(), Ok(()));
    }

    #[test]
    fn parse_pe32_plus_with_twenty_sections_spills_smallvec() {
        let bytes = build_synthetic_pe(20);
        let parsed = match PortableExecutable::parse(&bytes) {
            Ok(pe) => pe,
            Err(err) => panic!("expected 20-section PE32+ to parse, got: {err:?}"),
        };
        assert_eq!(parsed.sections().len(), 20);
        assert_eq!(parsed.validate_image_layout(), Ok(()));
    }

    #[test]
    fn parse_pe32_plus_invalid_signatures_and_truncated_input_returns_errors() {
        assert_eq!(
            PortableExecutable::parse(&[]).err(),
            Some(PortableExecutableError::TruncatedHeader)
        );

        let mut bad_dos = build_synthetic_pe(1);
        bad_dos[0] = b'X';
        assert_eq!(
            PortableExecutable::parse(&bad_dos).err(),
            Some(PortableExecutableError::InvalidDosSignature)
        );

        let mut bad_pe = build_synthetic_pe(1);
        bad_pe[0x80] = b'X';
        assert_eq!(
            PortableExecutable::parse(&bad_pe).err(),
            Some(PortableExecutableError::InvalidPeSignature)
        );

        let mut bad_machine = build_synthetic_pe(1);
        write_u16(&mut bad_machine, 0x84, 0x014C);
        assert_eq!(
            PortableExecutable::parse(&bad_machine).err(),
            Some(PortableExecutableError::UnsupportedMachine(0x014C))
        );

        let mut bad_magic = build_synthetic_pe(1);
        write_u16(&mut bad_magic, 0x98, 0x010B);
        assert_eq!(
            PortableExecutable::parse(&bad_magic).err(),
            Some(PortableExecutableError::UnsupportedOptionalMagic(0x010B))
        );
    }

    #[test]
    fn validate_image_layout_unaligned_and_overflow_section_returns_errors() {
        let mut bad_align = build_synthetic_pe(1);
        write_u32(&mut bad_align, 0x98 + 32, 0x1500);
        let parsed = match PortableExecutable::parse(&bad_align) {
            Ok(pe) => pe,
            Err(err) => panic!("expected parse to succeed before layout check: {err:?}"),
        };
        assert_eq!(
            parsed.validate_image_layout(),
            Err(PortableExecutableError::InvalidAlignment)
        );

        let mut oob_section = build_synthetic_pe(1);
        write_u32(&mut oob_section, 0x98 + 240 + 8, 0x4000);
        let parsed_oob = match PortableExecutable::parse(&oob_section) {
            Ok(pe) => pe,
            Err(err) => panic!("expected parse to succeed before layout check: {err:?}"),
        };
        assert_eq!(
            parsed_oob.validate_image_layout(),
            Err(PortableExecutableError::OutOfBounds)
        );

        let mut overflow_section = build_synthetic_pe(1);
        write_u32(&mut overflow_section, 0x98 + 240 + 8, u32::MAX);
        let parsed_ovf = match PortableExecutable::parse(&overflow_section) {
            Ok(pe) => pe,
            Err(err) => panic!("expected parse to succeed before layout check: {err:?}"),
        };
        assert_eq!(
            parsed_ovf.validate_image_layout(),
            Err(PortableExecutableError::IntegerOverflow)
        );
    }

    #[test]
    fn rva_to_file_offset_out_of_section_returns_out_of_bounds() {
        let bytes = build_synthetic_pe(1);
        let parsed = match PortableExecutable::parse(&bytes) {
            Ok(pe) => pe,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        assert_eq!(
            parsed.rva_to_file_offset(RelativeVirtualAddress::new(0x1800)),
            Err(PortableExecutableError::OutOfBounds)
        );
    }
}
