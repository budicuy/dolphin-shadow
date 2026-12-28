// Copyright (c) budicuy by dolphin developer 2026
//! Pemrosesan Base Relocation Directory PE32+ (`IMAGE_REL_BASED_ABSOLUTE` dan `DIR64`).

use crate::error::PortableExecutableError;
use crate::header::DataDirectory;
use crate::reader::{checked_add_u32, checked_add_usize, read_u16_le, read_u32_le, read_u64_le, u32_to_usize};

const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_DIR64: u16 = 10;
const RELOCATION_BLOCK_HEADER_SIZE: u32 = 8;

/// apply_relocations - Menggeser alamat slot 64-bit di dalam image PE32+ terpetakan.
///
/// Menelusuri blok base relocation di dalam `image` berdasarkan `relocation_directory`
/// dan menerapkan `delta` bertanda pada setiap entri `IMAGE_REL_BASED_DIR64` (`10`)
/// sambil melewati entri padding `IMAGE_REL_BASED_ABSOLUTE` (`0`).
///
/// # Parameters
/// - `image`: Slice mutable yang mencakup seluruh image virtual terpetakan.
/// - `relocation_directory`: RVA dan ukuran byte direktori `.reloc`.
/// - `delta`: Selisih bertanda (`alamat_aktual - alamat_preferensi`).
///
/// # Returns
/// Jumlah slot 64-bit yang berhasil direlokasi.
///
/// # Errors
/// Mengembalikan `IntegerOverflow` bila rentang overflow, `InvalidRelocationBlock`
/// bila blok terpotong/ganjil, `UnsupportedRelocationType` bila tipe selain `0`/`10`,
/// atau `OutOfBounds` bila direktori atau slot target melampaui `image.len()`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn apply_relocations(
    image: &mut [u8],
    relocation_directory: DataDirectory,
    delta: i64,
) -> Result<usize, PortableExecutableError> {
    if relocation_directory.size == 0 || relocation_directory.virtual_address.as_u32() == 0 {
        return Ok(0);
    }

    let dir_start_u32 = relocation_directory.virtual_address.as_u32();
    let dir_end_u32 = checked_add_u32(dir_start_u32, relocation_directory.size)?;
    let mut cursor = u32_to_usize(dir_start_u32)?;
    let dir_end = u32_to_usize(dir_end_u32)?;
    if dir_end > image.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }

    let mut applied_count: usize = 0;
    while cursor < dir_end {
        let remaining = dir_end
            .checked_sub(cursor)
            .ok_or(PortableExecutableError::InvalidRelocationBlock)?;
        if remaining < u32_to_usize(RELOCATION_BLOCK_HEADER_SIZE)? {
            return Err(PortableExecutableError::InvalidRelocationBlock);
        }

        let page_rva = read_u32_le(image, cursor)?;
        let block_size = read_u32_le(image, checked_add_usize(cursor, 4)?)?;
        if block_size < RELOCATION_BLOCK_HEADER_SIZE || !block_size.is_multiple_of(2) {
            return Err(PortableExecutableError::InvalidRelocationBlock);
        }

        let block_size_usize = u32_to_usize(block_size)?;
        let block_end = checked_add_usize(cursor, block_size_usize)?;
        if block_end > dir_end {
            return Err(PortableExecutableError::InvalidRelocationBlock);
        }

        let mut entry_cursor = checked_add_usize(cursor, u32_to_usize(RELOCATION_BLOCK_HEADER_SIZE)?)?;
        while entry_cursor < block_end {
            let entry = read_u16_le(image, entry_cursor)?;
            let entry_type = entry >> 12;
            let offset = u32::from(entry & 0x0FFF);

            match entry_type {
                IMAGE_REL_BASED_ABSOLUTE => {}
                IMAGE_REL_BASED_DIR64 => {
                    let slot_rva = checked_add_u32(page_rva, offset)?;
                    let slot_offset = u32_to_usize(slot_rva)?;
                    let slot_end = checked_add_usize(slot_offset, 8)?;
                    if slot_end > image.len() {
                        return Err(PortableExecutableError::OutOfBounds);
                    }
                    let original = read_u64_le(image, slot_offset)?;
                    let relocated = original.wrapping_add_signed(delta);
                    let target = image
                        .get_mut(slot_offset..slot_end)
                        .ok_or(PortableExecutableError::OutOfBounds)?;
                    target.copy_from_slice(&relocated.to_le_bytes());
                    applied_count = checked_add_usize(applied_count, 1)?;
                }
                other => return Err(PortableExecutableError::UnsupportedRelocationType(other)),
            }

            entry_cursor = checked_add_usize(entry_cursor, 2)?;
        }

        cursor = block_end;
    }

    Ok(applied_count)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;

    use super::*;
    use crate::types::RelativeVirtualAddress;

    fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn read_u64(buf: &[u8], offset: usize) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&buf[offset..offset + 8]);
        u64::from_le_bytes(bytes)
    }

    #[test]
    fn apply_relocations_dir64_and_absolute_updates_slots_with_signed_delta() {
        let mut image = vec![0u8; 0x3000];
        write_u64(&mut image, 0x1010, 0x1_4000_2000);
        write_u64(&mut image, 0x1028, 0x1_4000_3000);

        write_u32(&mut image, 0x2000, 0x1000);
        write_u32(&mut image, 0x2004, 16);
        write_u16(&mut image, 0x2008, (10u16 << 12) | 0x010);
        write_u16(&mut image, 0x200A, 0);
        write_u16(&mut image, 0x200C, (10u16 << 12) | 0x028);
        write_u16(&mut image, 0x200E, 0);

        let dir = DataDirectory {
            virtual_address: RelativeVirtualAddress::new(0x2000),
            size: 16,
        };

        let applied = match apply_relocations(&mut image, dir, 0x1000_0000) {
            Ok(count) => count,
            Err(err) => panic!("expected positive relocation success, got: {err:?}"),
        };
        assert_eq!(applied, 2);
        assert_eq!(read_u64(&image, 0x1010), 0x1_5000_2000);
        assert_eq!(read_u64(&image, 0x1028), 0x1_5000_3000);

        let applied_neg = match apply_relocations(&mut image, dir, -0x2000_0000) {
            Ok(count) => count,
            Err(err) => panic!("expected negative relocation success, got: {err:?}"),
        };
        assert_eq!(applied_neg, 2);
        assert_eq!(read_u64(&image, 0x1010), 0x1_3000_2000);
        assert_eq!(read_u64(&image, 0x1028), 0x1_3000_3000);
    }

    #[test]
    fn apply_relocations_empty_directory_returns_zero() {
        let mut image = vec![0u8; 0x1000];
        let dir = DataDirectory {
            virtual_address: RelativeVirtualAddress::new(0),
            size: 0,
        };
        assert_eq!(apply_relocations(&mut image, dir, 0x4000), Ok(0));
    }

    #[test]
    fn apply_relocations_truncated_block_and_out_of_bounds_slot_returns_error() {
        let mut image = vec![0u8; 0x2100];

        write_u32(&mut image, 0x2000, 0x1000);
        write_u32(&mut image, 0x2004, 4);
        let tiny_block = DataDirectory {
            virtual_address: RelativeVirtualAddress::new(0x2000),
            size: 8,
        };
        assert_eq!(
            apply_relocations(&mut image, tiny_block, 0x100),
            Err(PortableExecutableError::InvalidRelocationBlock)
        );

        write_u32(&mut image, 0x2004, 16);
        assert_eq!(
            apply_relocations(&mut image, tiny_block, 0x100),
            Err(PortableExecutableError::InvalidRelocationBlock)
        );

        write_u32(&mut image, 0x2004, 10);
        write_u16(&mut image, 0x2008, (3u16 << 12) | 0x010);
        let unsupported = DataDirectory {
            virtual_address: RelativeVirtualAddress::new(0x2000),
            size: 10,
        };
        assert_eq!(
            apply_relocations(&mut image, unsupported, 0x100),
            Err(PortableExecutableError::UnsupportedRelocationType(3))
        );

        write_u32(&mut image, 0x2000, 0x20FC);
        write_u16(&mut image, 0x2008, 10u16 << 12);
        assert_eq!(
            apply_relocations(&mut image, unsupported, 0x100),
            Err(PortableExecutableError::OutOfBounds)
        );

        let overflow = DataDirectory {
            virtual_address: RelativeVirtualAddress::new(u32::MAX - 2),
            size: 16,
        };
        assert_eq!(
            apply_relocations(&mut image, overflow, 0x100),
            Err(PortableExecutableError::IntegerOverflow)
        );
    }
}
