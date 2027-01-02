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
#[path = "exception_tests.rs"]
mod tests;
