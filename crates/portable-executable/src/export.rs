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

    fn write_cstr(buf: &mut [u8], offset: usize, text: &[u8]) {
        buf[offset..offset + text.len()].copy_from_slice(text);
        buf[offset + text.len()] = 0;
    }

    fn build_pe_with_exports(export_rva: u32, export_size: u32, rdata: &[u8]) -> Vec<u8> {
        let pe_offset: usize = 0x80;
        let coff_offset = pe_offset + 4;
        let optional_offset = coff_offset + 20;
        let optional_size: usize = 240;
        let sections_offset = optional_offset + optional_size;
        let headers_aligned: usize = 0x200;
        let raw_size = ((rdata.len() + 0x1FF) & !0x1FF).max(0x200);
        let size_of_image = 0x1000u32 + u32::try_from((raw_size + 0xFFF) & !0xFFF).unwrap_or(0);
        let mut buf = vec![0u8; headers_aligned + raw_size];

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

        let dir_off = optional_offset + 112 + EXPORT_DIRECTORY_INDEX * 8;
        write_u32(&mut buf, dir_off, export_rva);
        write_u32(&mut buf, dir_off + 4, export_size);

        buf[sections_offset..sections_offset + 8].copy_from_slice(b".edata\0\0");
        write_u32(&mut buf, sections_offset + 8, u32::try_from(raw_size).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 12, 0x1000);
        write_u32(&mut buf, sections_offset + 16, u32::try_from(raw_size).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 20, u32::try_from(headers_aligned).unwrap_or(0));
        write_u32(&mut buf, sections_offset + 36, IMAGE_SCN_MEM_READ);

        buf[headers_aligned..headers_aligned + rdata.len()].copy_from_slice(rdata);
        buf
    }

    #[test]
    fn parse_exports_name_ordinal_and_forwarder_succeeds() {
        let mut rdata = vec![0u8; 0x200];
        let base_rva = 0x1000u32;

        write_u32(&mut rdata, 12, base_rva + 0x60); // Name
        write_u32(&mut rdata, 16, 10); // OrdinalBase
        write_u32(&mut rdata, 20, 3); // NumberOfFunctions
        write_u32(&mut rdata, 24, 2); // NumberOfNames
        write_u32(&mut rdata, 28, base_rva + 0x30); // AddressOfFunctions
        write_u32(&mut rdata, 32, base_rva + 0x40); // AddressOfNames
        write_u32(&mut rdata, 36, base_rva + 0x50); // AddressOfNameOrdinals

        // EAT: [0]=0x1800, [1]=forwarder@0x1080, [2]=0x1900 (ordinal-only #12)
        write_u32(&mut rdata, 0x30, 0x1800);
        write_u32(&mut rdata, 0x34, base_rva + 0x80);
        write_u32(&mut rdata, 0x38, 0x1900);

        // Names + Ordinals
        write_u32(&mut rdata, 0x40, base_rva + 0xA0);
        write_u32(&mut rdata, 0x44, base_rva + 0xB0);
        write_u16(&mut rdata, 0x50, 0);
        write_u16(&mut rdata, 0x52, 1);

        write_cstr(&mut rdata, 0x60, b"plugin_forwarder.dll");
        write_cstr(&mut rdata, 0x80, b"plugin_core.AddNumbers");
        write_cstr(&mut rdata, 0xA0, b"AddNumbers");
        write_cstr(&mut rdata, 0xB0, b"ForwardedAdd");

        let bytes = build_pe_with_exports(base_rva, 0x100, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        let table = match pe.parse_exports() {
            Ok(t) => t,
            Err(err) => panic!("expected valid exports: {err:?}"),
        };

        assert_eq!(table.dll_name, "plugin_forwarder.dll");
        assert_eq!(table.ordinal_base, 10);
        assert_eq!(table.symbols.len(), 3);
        assert_eq!(
            table.find_by_name("AddNumbers").map(|s| s.target),
            Some(ExportTarget::Rva(RelativeVirtualAddress::new(0x1800)))
        );
        assert_eq!(
            table.find_by_name("ForwardedAdd").map(|s| s.target),
            Some(ExportTarget::Forwarder("plugin_core.AddNumbers"))
        );
        assert_eq!(
            table.find_by_ordinal(12).map(|s| (s.name, s.target)),
            Some((None, ExportTarget::Rva(RelativeVirtualAddress::new(0x1900))))
        );
    }

    #[test]
    fn parse_exports_missing_directory_returns_empty_table() {
        let bytes = build_pe_with_exports(0, 0, &[0u8; 0x200]);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        let table = match pe.parse_exports() {
            Ok(t) => t,
            Err(err) => panic!("expected empty export table: {err:?}"),
        };
        assert!(table.symbols.is_empty());
    }

    #[test]
    fn parse_exports_invalid_counts_or_oob_rva_returns_error() {
        let mut rdata = vec![0u8; 0x200];
        write_u32(&mut rdata, 20, 1); // NumberOfFunctions
        write_u32(&mut rdata, 24, 3); // NumberOfNames > NumberOfFunctions
        let bytes = build_pe_with_exports(0x1000, 0x100, &rdata);
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe.parse_exports(),
            Err(PortableExecutableError::InvalidExportDirectory)
        );

        let oob_bytes = build_pe_with_exports(0x9000, 0x40, &[0u8; 0x200]);
        let pe_oob = match PortableExecutable::parse(&oob_bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+: {err:?}"),
        };
        assert_eq!(
            pe_oob.parse_exports(),
            Err(PortableExecutableError::OutOfBounds)
        );
    }
}
