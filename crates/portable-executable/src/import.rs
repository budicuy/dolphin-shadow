// Copyright (c) budicuy by dolphin developer 2026
//! Parser Import Directory PE32+ (dukungan impor berdasarkan nama dan ordinal).

use smallvec::SmallVec;

use crate::error::PortableExecutableError;
use crate::header::{IMPORT_DIRECTORY_INDEX, PortableExecutable};
use crate::reader::{checked_add_u32, checked_add_usize, read_u32_le, read_u64_le};
use crate::types::RelativeVirtualAddress;

const IMPORT_DESCRIPTOR_SIZE: u32 = 20;
const ORDINAL_IMPORT_FLAG_64: u64 = 1u64 << 63;
const THUNK_ENTRY_SIZE: u32 = 8;
const HINT_PREFIX_SIZE: u32 = 2;

/// SymbolLookup - Cara pencarian simbol impor pada Import Lookup Table PE32+.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolLookup<'a> {
    /// Pencarian berdasarkan nama ASCII/UTF-8 fungsi.
    Name(&'a str),
    /// Pencarian berdasarkan ordinal 16-bit.
    Ordinal(u16),
}

/// ImportedLibrary - Satu pustaka DLL yang diimpor beserta nama kanonis lowercase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedLibrary<'a> {
    /// Nama asli pustaka sebagaimana tertulis di berkas PE32+.
    pub original_name: &'a str,
    /// Nama pustaka dalam huruf kecil ASCII (inline hingga 32 byte).
    pub canonical_name: SmallVec<[u8; 32]>,
}

impl<'a> ImportedLibrary<'a> {
    /// canonical_str - Mengembalikan nama pustaka lowercase sebagai `&str`.
    ///
    /// # Returns
    /// String irisan lowercase ASCII dari `canonical_name`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn canonical_str(&self) -> &str {
        core::str::from_utf8(&self.canonical_name).unwrap_or("")
    }
}

/// ImportedSymbol - Satu entri simbol impor beserta RVA slot IAT yang harus ditambal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportedSymbol<'a> {
    /// Indeks pustaka induk di dalam `ImportTable::libraries`.
    pub library_index: usize,
    /// Metode pencarian simbol (nama atau ordinal).
    pub lookup: SymbolLookup<'a>,
    /// Alamat relatif slot 8-byte di dalam Import Address Table (IAT).
    pub iat_slot_rva: RelativeVirtualAddress,
}

/// ImportTable - Hasil parsing lengkap Import Directory PE32+.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportTable<'a> {
    /// Daftar pustaka DLL yang diimpor (inline hingga 8 entri).
    pub libraries: SmallVec<[ImportedLibrary<'a>; 8]>,
    /// Daftar seluruh simbol impor lintas pustaka (inline hingga 64 entri).
    pub symbols: SmallVec<[ImportedSymbol<'a>; 64]>,
}

impl<'a> PortableExecutable<'a> {
    /// parse_imports - Mem-parse Import Directory PE32+ beserta tabel lookup dan IAT.
    ///
    /// # Returns
    /// `ImportTable` berisi daftar pustaka (lowercase) dan seluruh simbol impor.
    ///
    /// # Errors
    /// Mengembalikan `InvalidImportDirectory`, `InvalidUtf8String`, `OutOfBounds`,
    /// atau `IntegerOverflow` bila direktori atau string impor rusak.
    ///
    /// # Context
    /// Fungsi `no_std` murni; menyimpan hingga 8 DLL dan 64 simbol secara inline di stack.
    pub fn parse_imports(&self) -> Result<ImportTable<'a>, PortableExecutableError> {
        let Some(directory) = self.data_directory(IMPORT_DIRECTORY_INDEX) else {
            return Ok(ImportTable::default());
        };
        if directory.size == 0 || directory.virtual_address.as_u32() == 0 {
            return Ok(ImportTable::default());
        }

        let dir_start = self.rva_to_file_offset(directory.virtual_address)?.as_usize();
        let dir_end_u32 =
            checked_add_u32(directory.virtual_address.as_u32(), directory.size)?;
        let max_descriptors = usize::try_from(directory.size / IMPORT_DESCRIPTOR_SIZE)
            .map_err(|_| PortableExecutableError::IntegerOverflow)?;

        let mut table = ImportTable::default();
        for desc_index in 0..max_descriptors {
            let desc_byte_offset = desc_index
                .checked_mul(20)
                .and_then(|delta| dir_start.checked_add(delta))
                .ok_or(PortableExecutableError::IntegerOverflow)?;
            let desc_rva = checked_add_u32(
                directory.virtual_address.as_u32(),
                u32::try_from(desc_index)
                    .ok()
                    .and_then(|i| i.checked_mul(IMPORT_DESCRIPTOR_SIZE))
                    .ok_or(PortableExecutableError::IntegerOverflow)?,
            )?;
            if checked_add_u32(desc_rva, IMPORT_DESCRIPTOR_SIZE)? > dir_end_u32 {
                break;
            }

            let original_first_thunk = read_u32_le(self.raw_bytes(), desc_byte_offset)?;
            let time_date_stamp =
                read_u32_le(self.raw_bytes(), checked_add_usize(desc_byte_offset, 4)?)?;
            let forwarder_chain =
                read_u32_le(self.raw_bytes(), checked_add_usize(desc_byte_offset, 8)?)?;
            let name_rva_raw =
                read_u32_le(self.raw_bytes(), checked_add_usize(desc_byte_offset, 12)?)?;
            let first_thunk =
                read_u32_le(self.raw_bytes(), checked_add_usize(desc_byte_offset, 16)?)?;

            if original_first_thunk == 0
                && time_date_stamp == 0
                && forwarder_chain == 0
                && name_rva_raw == 0
                && first_thunk == 0
            {
                break;
            }

            let original_name =
                self.read_c_string(RelativeVirtualAddress::new(name_rva_raw))?;
            let mut canonical_name = SmallVec::<[u8; 32]>::new();
            for byte in original_name.bytes() {
                canonical_name.push(byte.to_ascii_lowercase());
            }

            let library_index = table.libraries.len();
            table.libraries.push(ImportedLibrary {
                original_name,
                canonical_name,
            });

            let lookup_base_raw = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };
            if lookup_base_raw == 0 || first_thunk == 0 {
                return Err(PortableExecutableError::InvalidImportDirectory);
            }

            let mut thunk_index: u32 = 0;
            loop {
                let byte_delta = thunk_index
                    .checked_mul(THUNK_ENTRY_SIZE)
                    .ok_or(PortableExecutableError::IntegerOverflow)?;
                let lookup_rva =
                    RelativeVirtualAddress::new(checked_add_u32(lookup_base_raw, byte_delta)?);
                let iat_slot_rva =
                    RelativeVirtualAddress::new(checked_add_u32(first_thunk, byte_delta)?);
                let thunk_offset = self.rva_to_file_offset(lookup_rva)?.as_usize();
                let thunk_value = read_u64_le(self.raw_bytes(), thunk_offset)?;

                if thunk_value == 0 {
                    break;
                }

                let lookup = if (thunk_value & ORDINAL_IMPORT_FLAG_64) != 0 {
                    let ordinal = u16::try_from(thunk_value & 0xFFFF)
                        .map_err(|_| PortableExecutableError::InvalidImportDirectory)?;
                    SymbolLookup::Ordinal(ordinal)
                } else {
                    let hint_name_rva = RelativeVirtualAddress::new(
                        u32::try_from(thunk_value)
                            .map_err(|_| PortableExecutableError::InvalidImportDirectory)?,
                    );
                    let name_rva = hint_name_rva
                        .checked_add_u32(HINT_PREFIX_SIZE)
                        .ok_or(PortableExecutableError::IntegerOverflow)?;
                    SymbolLookup::Name(self.read_c_string(name_rva)?)
                };

                table.symbols.push(ImportedSymbol {
                    library_index,
                    lookup,
                    iat_slot_rva,
                });

                thunk_index = checked_add_u32(thunk_index, 1)?;
            }
        }

        Ok(table)
    }

    /// read_c_string - Membaca C-string UTF-8 null-terminated di `rva`.
    ///
    /// # Parameters
    /// - `rva`: Alamat relatif byte awal string di dalam image PE32+.
    ///
    /// # Returns
    /// Irisan `&'a str` tanpa byte null penutup.
    ///
    /// # Errors
    /// Mengembalikan `OutOfBounds` bila `rva` tidak valid, `InvalidImportDirectory`
    /// bila terminator nol tidak ditemukan sebelum akhir buffer, atau
    /// `InvalidUtf8String` bila byte bukan UTF-8 valid.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    fn read_c_string(
        &self,
        rva: RelativeVirtualAddress,
    ) -> Result<&'a str, PortableExecutableError> {
        let start = self.rva_to_file_offset(rva)?.as_usize();
        let tail = self
            .raw_bytes()
            .get(start..)
            .ok_or(PortableExecutableError::OutOfBounds)?;
        let Some(nul_pos) = tail.iter().position(|byte| *byte == 0) else {
            return Err(PortableExecutableError::InvalidImportDirectory);
        };
        let raw_text = tail
            .get(..nul_pos)
            .ok_or(PortableExecutableError::InvalidImportDirectory)?;
        core::str::from_utf8(raw_text).map_err(|_| PortableExecutableError::InvalidUtf8String)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::header::{IMAGE_SCN_MEM_READ, IMPORT_DIRECTORY_INDEX};

    fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_cstr(buf: &mut [u8], offset: usize, text: &[u8]) {
        buf[offset..offset + text.len()].copy_from_slice(text);
        buf[offset + text.len()] = 0;
    }

    fn build_pe_with_imports(import_dir_rva: u32, import_dir_size: u32, rdata: &[u8]) -> Vec<u8> {
        let pe_offset: usize = 0x80;
        let coff_offset = pe_offset + 4;
        let optional_offset = coff_offset + 20;
        let optional_size: usize = 240;
        let sections_offset = optional_offset + optional_size;
        let headers_aligned: usize = 0x200;
        let rdata_raw_size = ((rdata.len() + 0x1FF) & !0x1FF).max(0x200);
        let rdata_virt_size = rdata_raw_size;
        let size_of_image = 0x1000u32 + u32::try_from((rdata_virt_size + 0xFFF) & !0xFFF).unwrap_or(0);
        let mut buf = vec![0u8; headers_aligned + rdata_raw_size];

        write_u16(&mut buf, 0, 0x5A4D);
        write_u32(&mut buf, 0x3C, u32::try_from(pe_offset).unwrap_or(0));
        buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        write_u16(&mut buf, coff_offset, 0x8664);
        write_u16(&mut buf, coff_offset + 2, 1);
        write_u16(&mut buf, coff_offset + 16, u16::try_from(optional_size).unwrap_or(0));

        write_u16(&mut buf, optional_offset, 0x020B);
        write_u32(&mut buf, optional_offset + 16, 0x1000);
        write_u64(&mut buf, optional_offset + 24, 0x1_4000_0000);
        write_u32(&mut buf, optional_offset + 32, 0x1000);
        write_u32(&mut buf, optional_offset + 36, 0x200);
        write_u32(&mut buf, optional_offset + 56, size_of_image);
        write_u32(&mut buf, optional_offset + 60, u32::try_from(headers_aligned).unwrap_or(0));
        write_u16(&mut buf, optional_offset + 68, 3);
        write_u32(&mut buf, optional_offset + 108, 16);

        let dir_offset = optional_offset + 112 + IMPORT_DIRECTORY_INDEX * 8;
        write_u32(&mut buf, dir_offset, import_dir_rva);
        write_u32(&mut buf, dir_offset + 4, import_dir_size);

        buf[sections_offset..sections_offset + 8].copy_from_slice(b".rdata\0\0");
        write_u32(&mut buf, sections_offset + 8, u32::try_from(rdata_virt_size).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 12, 0x1000);
        write_u32(&mut buf, sections_offset + 16, u32::try_from(rdata_raw_size).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 20, u32::try_from(headers_aligned).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

        buf[headers_aligned..headers_aligned + rdata.len()].copy_from_slice(rdata);
        buf
    }

    #[test]
    fn parse_imports_mixed_case_dll_and_ordinal_and_name_succeeds() {
        let mut rdata = vec![0u8; 0x200];
        let base_rva = 0x1000u32;

        // Descriptor 0: KERNEL32.DLL (OFT=0x1060, IAT=0x1080, Name=0x1100)
        write_u32(&mut rdata, 0x00, base_rva + 0x60);
        write_u32(&mut rdata, 0x0C, base_rva + 0x100);
        write_u32(&mut rdata, 0x10, base_rva + 0x80);

        // Descriptor 1: Api-Ms-Win-Core-ProcessThreads-L1-1-0.dll (OFT=0 -> fallback IAT=0x10B0)
        write_u32(&mut rdata, 0x14, 0);
        write_u32(&mut rdata, 0x20, base_rva + 0x120);
        write_u32(&mut rdata, 0x24, base_rva + 0xB0);

        // OFT 0: WriteFile (0x1160), ordinal #42, terminator
        write_u64(&mut rdata, 0x60, u64::from(base_rva + 0x160));
        write_u64(&mut rdata, 0x68, 0x8000_0000_0000_002A);
        write_u64(&mut rdata, 0x70, 0);

        // IAT 1 (OFT fallback): ExitProcess (0x1180), terminator
        write_u64(&mut rdata, 0xB0, u64::from(base_rva + 0x180));
        write_u64(&mut rdata, 0xB8, 0);

        write_cstr(&mut rdata, 0x100, b"KERNEL32.DLL");
        write_cstr(&mut rdata, 0x120, b"Api-Ms-Win-Core-ProcessThreads-L1-1-0.dll");
        write_cstr(&mut rdata, 0x162, b"WriteFile");
        write_cstr(&mut rdata, 0x182, b"ExitProcess");

        let bytes = build_pe_with_imports(base_rva, 60, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        let table = match pe.parse_imports() {
            Ok(t) => t,
            Err(err) => panic!("expected valid imports, got: {err:?}"),
        };

        assert_eq!(table.libraries.len(), 2);
        assert_eq!(table.libraries[0].canonical_str(), "kernel32.dll");
        assert_eq!(
            table.libraries[1].canonical_str(),
            "api-ms-win-core-processthreads-l1-1-0.dll"
        );
        assert_eq!(table.symbols.len(), 3);
        assert_eq!(table.symbols[0].lookup, SymbolLookup::Name("WriteFile"));
        assert_eq!(table.symbols[0].iat_slot_rva, RelativeVirtualAddress::new(0x1080));
        assert_eq!(table.symbols[1].lookup, SymbolLookup::Ordinal(42));
        assert_eq!(table.symbols[1].iat_slot_rva, RelativeVirtualAddress::new(0x1088));
        assert_eq!(table.symbols[2].library_index, 1);
        assert_eq!(table.symbols[2].lookup, SymbolLookup::Name("ExitProcess"));
        assert_eq!(table.symbols[2].iat_slot_rva, RelativeVirtualAddress::new(0x10B0));
    }

    #[test]
    fn parse_imports_many_libraries_and_symbols_spills_smallvec() {
        let mut rdata = vec![0u8; 0x1000];
        let base_rva = 0x1000u32;
        let desc_count = 10usize;
        let thunks_start = 0x100usize;
        let strings_start = 0x600usize;
        let mut thunk_cursor = thunks_start;
        let mut str_cursor = strings_start;

        for lib_index in 0..desc_count {
            let desc_off = lib_index * 20;
            let lib_name_off = str_cursor;
            write_cstr(&mut rdata, lib_name_off, b"lib.dll");
            str_cursor += 8;

            let lib_thunk_off = thunk_cursor;
            for _sym_index in 0..7 {
                let sym_hint_off = str_cursor;
                write_cstr(&mut rdata, sym_hint_off + 2, b"Func");
                str_cursor += 8;
                write_u64(&mut rdata, thunk_cursor, u64::from(base_rva) + u64::try_from(sym_hint_off).unwrap_or(0));
                thunk_cursor += 8;
            }
            write_u64(&mut rdata, thunk_cursor, 0);
            thunk_cursor += 8;

            write_u32(&mut rdata, desc_off, base_rva + u32::try_from(lib_thunk_off).unwrap_or(0));
            write_u32(&mut rdata, desc_off + 12, base_rva + u32::try_from(lib_name_off).unwrap_or(0));
            write_u32(&mut rdata, desc_off + 16, base_rva + u32::try_from(lib_thunk_off).unwrap_or(0));
        }

        let dir_size = u32::try_from((desc_count + 1) * 20).unwrap_or(0);
        let bytes = build_pe_with_imports(base_rva, dir_size, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        let table = match pe.parse_imports() {
            Ok(t) => t,
            Err(err) => panic!("expected spilled import table, got: {err:?}"),
        };
        assert_eq!(table.libraries.len(), 10);
        assert_eq!(table.symbols.len(), 70);
    }

    #[test]
    fn parse_imports_missing_directory_returns_empty_table() {
        let rdata = vec![0u8; 0x200];
        let bytes = build_pe_with_imports(0, 0, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        let table = match pe.parse_imports() {
            Ok(t) => t,
            Err(err) => panic!("expected empty import table, got: {err:?}"),
        };
        assert!(table.libraries.is_empty());
        assert!(table.symbols.is_empty());
    }

    #[test]
    fn parse_imports_unterminated_string_or_oob_rva_returns_error() {
        let mut rdata = vec![0x41u8; 0x200];
        let base_rva = 0x1000u32;
        rdata[0..20].fill(0);
        rdata[20..40].fill(0);
        write_u32(&mut rdata, 0x00, base_rva + 0x40);
        write_u32(&mut rdata, 0x0C, base_rva + 0x100);
        write_u32(&mut rdata, 0x10, base_rva + 0x40);

        let bytes = build_pe_with_imports(base_rva, 40, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        assert_eq!(
            pe.parse_imports(),
            Err(PortableExecutableError::InvalidImportDirectory)
        );

        let oob_bytes = build_pe_with_imports(0x9000, 40, &[0u8; 0x200]);
        let pe_oob = match PortableExecutable::parse(&oob_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        assert_eq!(
            pe_oob.parse_imports(),
            Err(PortableExecutableError::OutOfBounds)
        );
    }
}
