// Copyright (c) budicuy by dolphin developer 2026
//! Parser Export Directory PE32+ (ekspor berdasarkan nama, ordinal, dan forwarder).

use smallvec::SmallVec;

use crate::error::PortableExecutableError;
use crate::header::{EXPORT_DIRECTORY_INDEX, PortableExecutable};
use crate::reader::{checked_add_u32, checked_add_usize, read_u16_le, read_u32_le, u32_to_usize};
use crate::types::RelativeVirtualAddress;

const EXPORT_DIRECTORY_HEADER_SIZE: u32 = 40;

/// ExportTarget - Tujuan satu simbol pada Export Address Table (EAT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportTarget<'a> {
    /// Alamat relatif kode/data aktual di dalam modul ini.
    Rva(RelativeVirtualAddress),
    /// String forwarder (`"dll.symbol"` atau `"dll.#ordinal"`) ke modul lain.
    Forwarder(&'a str),
}

/// ExportedSymbol - Satu entri simbol yang diekspor oleh berkas PE32+.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportedSymbol<'a> {
    /// Nomor ordinal akhir (`ordinal_base + eat_index`).
    pub ordinal: u32,
    /// Nama ekspor bila tersedia, atau `None` untuk ekspor ordinal-only.
    pub name: Option<&'a str>,
    /// RVA tujuan atau string forwarder.
    pub target: ExportTarget<'a>,
}

/// ExportTable - Hasil parsing lengkap Export Directory PE32+.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportTable<'a> {
    /// Nama DLL sebagaimana tertulis di `IMAGE_EXPORT_DIRECTORY.Name`.
    pub dll_name: &'a str,
    /// Basis ordinal ekspor (`IMAGE_EXPORT_DIRECTORY.Base`).
    pub ordinal_base: u32,
    /// Daftar seluruh simbol ekspor aktif (inline hingga 64 entri).
    pub symbols: SmallVec<[ExportedSymbol<'a>; 64]>,
}

impl<'a> ExportTable<'a> {
    /// find_by_name - Mencari simbol ekspor berdasarkan nama exact case-sensitive.
    ///
    /// # Parameters
    /// - `name`: Nama simbol yang dicari.
    ///
    /// # Returns
    /// `Some(&ExportedSymbol)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_name(&self, name: &str) -> Option<&ExportedSymbol<'a>> {
        self.symbols
            .iter()
            .find(|symbol| symbol.name == Some(name))
    }

    /// find_by_ordinal - Mencari simbol ekspor berdasarkan nomor ordinal akhir.
    ///
    /// # Parameters
    /// - `ordinal`: Nomor ordinal ekspor.
    ///
    /// # Returns
    /// `Some(&ExportedSymbol)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_ordinal(&self, ordinal: u32) -> Option<&ExportedSymbol<'a>> {
        self.symbols
            .iter()
            .find(|symbol| symbol.ordinal == ordinal)
    }
}

impl<'a> PortableExecutable<'a> {
    /// parse_exports - Mem-parse Export Directory PE32+ termasuk nama, ordinal, dan forwarder.
    ///
    /// # Returns
    /// `ExportTable` (kosong bila image tidak memiliki Export Directory).
    ///
    /// # Errors
    /// Mengembalikan `InvalidExportDirectory`, `InvalidUtf8String`, `OutOfBounds`,
    /// atau `IntegerOverflow` bila struktur ekspor rusak.
    ///
    /// # Context
    /// Fungsi `no_std` murni; menyimpan hingga 64 ekspor secara inline di stack.
    pub fn parse_exports(&self) -> Result<ExportTable<'a>, PortableExecutableError> {
        let Some(directory) = self.data_directory(EXPORT_DIRECTORY_INDEX) else {
            return Ok(ExportTable::default());
        };
        if directory.size == 0 || directory.virtual_address.as_u32() == 0 {
            return Ok(ExportTable::default());
        }
        if directory.size < EXPORT_DIRECTORY_HEADER_SIZE {
            return Err(PortableExecutableError::InvalidExportDirectory);
        }

        let dir_start_rva = directory.virtual_address.as_u32();
        let dir_end_rva = checked_add_u32(dir_start_rva, directory.size)?;
        let header_off = self.rva_to_file_offset(directory.virtual_address)?.as_usize();

        let name_rva = RelativeVirtualAddress::new(read_u32_le(
            self.raw_bytes(),
            checked_add_usize(header_off, 12)?,
        )?);
        let ordinal_base =
            read_u32_le(self.raw_bytes(), checked_add_usize(header_off, 16)?)?;
        let num_functions =
            read_u32_le(self.raw_bytes(), checked_add_usize(header_off, 20)?)?;
        let num_names =
            read_u32_le(self.raw_bytes(), checked_add_usize(header_off, 24)?)?;
        let addr_of_functions =
            read_u32_le(self.raw_bytes(), checked_add_usize(header_off, 28)?)?;
        let addr_of_names =
            read_u32_le(self.raw_bytes(), checked_add_usize(header_off, 32)?)?;
        let addr_of_name_ordinals =
            read_u32_le(self.raw_bytes(), checked_add_usize(header_off, 36)?)?;

        if num_names > num_functions {
            return Err(PortableExecutableError::InvalidExportDirectory);
        }

        let dll_name = if name_rva.as_u32() == 0 {
            ""
        } else {
            self.read_export_c_string(name_rva)?
        };

        let mut name_for_index = SmallVec::<[Option<&'a str>; 64]>::new();
        name_for_index.resize(u32_to_usize(num_functions)?, None);

        for name_idx in 0..num_names {
            let name_ptr_rva = RelativeVirtualAddress::new(checked_add_u32(
                addr_of_names,
                name_idx
                    .checked_mul(4)
                    .ok_or(PortableExecutableError::IntegerOverflow)?,
            )?);
            let ord_ptr_rva = RelativeVirtualAddress::new(checked_add_u32(
                addr_of_name_ordinals,
                name_idx
                    .checked_mul(2)
                    .ok_or(PortableExecutableError::IntegerOverflow)?,
            )?);

            let name_ptr_off = self.rva_to_file_offset(name_ptr_rva)?.as_usize();
            let ord_ptr_off = self.rva_to_file_offset(ord_ptr_rva)?.as_usize();
            let str_rva = RelativeVirtualAddress::new(read_u32_le(self.raw_bytes(), name_ptr_off)?);
            let eat_index = usize::from(read_u16_le(self.raw_bytes(), ord_ptr_off)?);
            let Some(slot) = name_for_index.get_mut(eat_index) else {
                return Err(PortableExecutableError::InvalidExportDirectory);
            };
            *slot = Some(self.read_export_c_string(str_rva)?);
        }

        let mut symbols = SmallVec::<[ExportedSymbol<'a>; 64]>::new();
        for eat_idx in 0..num_functions {
            let func_slot_rva = RelativeVirtualAddress::new(checked_add_u32(
                addr_of_functions,
                eat_idx
                    .checked_mul(4)
                    .ok_or(PortableExecutableError::IntegerOverflow)?,
            )?);
            let func_slot_off = self.rva_to_file_offset(func_slot_rva)?.as_usize();
            let raw_target = read_u32_le(self.raw_bytes(), func_slot_off)?;
            if raw_target == 0 {
                continue;
            }

            let target = if raw_target >= dir_start_rva && raw_target < dir_end_rva {
                ExportTarget::Forwarder(
                    self.read_export_c_string(RelativeVirtualAddress::new(raw_target))?,
                )
            } else {
                ExportTarget::Rva(RelativeVirtualAddress::new(raw_target))
            };

            let ordinal = checked_add_u32(ordinal_base, eat_idx)?;
            let name = name_for_index
                .get(u32_to_usize(eat_idx)?)
                .copied()
                .flatten();
            symbols.push(ExportedSymbol {
                ordinal,
                name,
                target,
            });
        }

        Ok(ExportTable {
            dll_name,
            ordinal_base,
            symbols,
        })
    }

    /// read_export_c_string - Membaca C-string UTF-8 null-terminated di dalam Export Directory.
    ///
    /// # Parameters
    /// - `rva`: Alamat relatif byte awal string.
    ///
    /// # Returns
    /// Irisan `&'a str` tanpa byte null penutup.
    ///
    /// # Errors
    /// Mengembalikan `OutOfBounds`, `InvalidExportDirectory`, atau `InvalidUtf8String`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    fn read_export_c_string(
        &self,
        rva: RelativeVirtualAddress,
    ) -> Result<&'a str, PortableExecutableError> {
        let start = self.rva_to_file_offset(rva)?.as_usize();
        let tail = self
            .raw_bytes()
            .get(start..)
            .ok_or(PortableExecutableError::OutOfBounds)?;
        let Some(nul_pos) = tail.iter().position(|byte| *byte == 0) else {
            return Err(PortableExecutableError::InvalidExportDirectory);
        };
        let raw_text = tail
            .get(..nul_pos)
            .ok_or(PortableExecutableError::InvalidExportDirectory)?;
        core::str::from_utf8(raw_text).map_err(|_| PortableExecutableError::InvalidUtf8String)
    }
}

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
