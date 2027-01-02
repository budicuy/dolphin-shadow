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
#[path = "import_tests.rs"]
mod tests;
