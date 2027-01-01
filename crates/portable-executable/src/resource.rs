// Copyright (c) budicuy by dolphin developer 2026
//! Parser direktori resource PE32+ (`.rsrc`) `#![no_std]` untuk lookup 3 tingkat `Type -> Name -> Language`.

use crate::error::PortableExecutableError;
use crate::reader::{checked_add_u32, checked_add_usize, read_u16_le, read_u32_le, u32_to_usize};
use crate::types::RelativeVirtualAddress;

const RESOURCE_DIR_HEADER_SIZE: usize = 16;
const RESOURCE_DIR_ENTRY_SIZE: usize = 8;
const RESOURCE_DATA_ENTRY_SIZE: usize = 16;
const HIGH_BIT_FLAG: u32 = 0x8000_0000;
const OFFSET_MASK: u32 = 0x7FFF_FFFF;
const LANG_EN_US: u16 = 0x0409;

/// ImageResourceDirectory - Header `IMAGE_RESOURCE_DIRECTORY` (16 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageResourceDirectory {
    /// Field karakteristik (umumnya nol).
    pub characteristics: u32,
    /// Stamp waktu pembuatan direktori.
    pub time_date_stamp: u32,
    /// Versi mayor.
    pub major_version: u16,
    /// Versi minor.
    pub minor_version: u16,
    /// Jumlah entri bernama tepat setelah header.
    pub number_of_named_entries: u16,
    /// Jumlah entri ID numerik tepat setelah entri bernama.
    pub number_of_id_entries: u16,
}

const _: () = assert!(core::mem::size_of::<ImageResourceDirectory>() == 16);
const _: () = assert!(core::mem::offset_of!(ImageResourceDirectory, number_of_named_entries) == 12);
const _: () = assert!(core::mem::offset_of!(ImageResourceDirectory, number_of_id_entries) == 14);

/// ImageResourceDirectoryEntry - Entri `IMAGE_RESOURCE_DIRECTORY_ENTRY` (8 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageResourceDirectoryEntry {
    /// ID numerik (bit 31 = 0) atau offset string nama relatif ke awal `.rsrc` (bit 31 = 1).
    pub name_or_id: u32,
    /// Offset data (bit 31 = 0) atau offset subdirektori (bit 31 = 1) relatif ke awal `.rsrc`.
    pub offset_to_data_or_dir: u32,
}

const _: () = assert!(core::mem::size_of::<ImageResourceDirectoryEntry>() == 8);
const _: () = assert!(core::mem::offset_of!(ImageResourceDirectoryEntry, offset_to_data_or_dir) == 4);

/// ImageResourceDataEntry - Entri daun `IMAGE_RESOURCE_DATA_ENTRY` (16 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageResourceDataEntry {
    /// RVA data resource relatif terhadap basis image.
    pub offset_to_data: u32,
    /// Ukuran data resource dalam byte.
    pub size: u32,
    /// Code page data resource.
    pub code_page: u32,
    /// Bidang cadangan (nol).
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<ImageResourceDataEntry>() == 16);
const _: () = assert!(core::mem::offset_of!(ImageResourceDataEntry, size) == 4);
const _: () = assert!(core::mem::offset_of!(ImageResourceDataEntry, code_page) == 8);

/// ResourceId - Kunci pencarian resource berdasarkan ID numerik atau nama UTF-16LE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceId<'a> {
    /// ID numerik 16-bit (`MAKEINTRESOURCE`).
    Id(u16),
    /// Nama UTF-16LE tanpa terminator nol.
    Name(&'a [u16]),
}

/// ResourceDataLocation - Hasil lokasi resource valid di dalam image terpetakan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceDataLocation {
    /// RVA byte awal payload resource terhadap basis image.
    pub data_rva: RelativeVirtualAddress,
    /// Ukuran payload resource dalam byte.
    pub size: u32,
    /// Code page payload resource.
    pub code_page: u32,
    /// Offset byte `IMAGE_RESOURCE_DATA_ENTRY` relatif terhadap awal `.rsrc`.
    pub data_entry_offset: u32,
}

/// parse_int_or_hash_resource_id - Mem-parse format `"#123"` menjadi `ResourceId::Id(123)`.
///
/// # Parameters
/// - `name`: Slice code unit UTF-16LE tanpa terminator nol.
///
/// # Returns
/// `Some(ResourceId::Id(n))` bila diawali `'#'` dan diikuti digit desimal valid 1..=65535.
pub fn parse_int_or_hash_resource_id(name: &[u16]) -> Option<u16> {
    let digits = name.strip_prefix(&[u16::from(b'#')])?;
    if digits.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &u in digits {
        if u < u16::from(b'0') || u > u16::from(b'9') {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(u - u16::from(b'0')))?;
        if acc > u32::from(u16::MAX) {
            return None;
        }
    }
    u16::try_from(acc).ok()
}

fn ascii_upper_u16(ch: u16) -> u16 {
    if ch >= u16::from(b'a') && ch <= u16::from(b'z') {
        ch - 32
    } else {
        ch
    }
}

fn read_dir_header(rsrc: &[u8], dir_off: usize) -> Result<(usize, usize), PortableExecutableError> {
    let _end = checked_add_usize(dir_off, RESOURCE_DIR_HEADER_SIZE)?;
    if _end > rsrc.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }
    let named = usize::from(read_u16_le(rsrc, checked_add_usize(dir_off, 12)?)?);
    let id_count = usize::from(read_u16_le(rsrc, checked_add_usize(dir_off, 14)?)?);
    Ok((named, id_count))
}

fn read_dir_entry(
    rsrc: &[u8],
    dir_off: usize,
    index: usize,
) -> Result<ImageResourceDirectoryEntry, PortableExecutableError> {
    let base = checked_add_usize(dir_off, RESOURCE_DIR_HEADER_SIZE)?;
    let delta = index
        .checked_mul(RESOURCE_DIR_ENTRY_SIZE)
        .ok_or(PortableExecutableError::IntegerOverflow)?;
    let off = checked_add_usize(base, delta)?;
    let end = checked_add_usize(off, RESOURCE_DIR_ENTRY_SIZE)?;
    if end > rsrc.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }
    Ok(ImageResourceDirectoryEntry {
        name_or_id: read_u32_le(rsrc, off)?,
        offset_to_data_or_dir: read_u32_le(rsrc, checked_add_usize(off, 4)?)?,
    })
}

fn entry_name_matches(
    rsrc: &[u8],
    name_offset: u32,
    target: &[u16],
) -> Result<bool, PortableExecutableError> {
    let off = u32_to_usize(name_offset)?;
    let char_len = usize::from(read_u16_le(rsrc, off)?);
    let str_start = checked_add_usize(off, 2)?;
    let str_bytes = char_len
        .checked_mul(2)
        .ok_or(PortableExecutableError::IntegerOverflow)?;
    let str_end = checked_add_usize(str_start, str_bytes)?;
    if str_end > rsrc.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }
    if char_len != target.len() {
        return Ok(false);
    }
    for (idx, &want) in target.iter().enumerate() {
        let pos = checked_add_usize(str_start, idx * 2)?;
        let got = read_u16_le(rsrc, pos)?;
        if ascii_upper_u16(got) != ascii_upper_u16(want) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn find_child_entry(
    rsrc: &[u8],
    dir_off: usize,
    key: ResourceId<'_>,
) -> Result<ImageResourceDirectoryEntry, PortableExecutableError> {
    let (named_count, id_count) = read_dir_header(rsrc, dir_off)?;
    match key {
        ResourceId::Name(target) => {
            if let Some(num) = parse_int_or_hash_resource_id(target) {
                return find_child_entry(rsrc, dir_off, ResourceId::Id(num));
            }
            for i in 0..named_count {
                let entry = read_dir_entry(rsrc, dir_off, i)?;
                if (entry.name_or_id & HIGH_BIT_FLAG) == 0 {
                    continue;
                }
                let name_off = entry.name_or_id & OFFSET_MASK;
                if entry_name_matches(rsrc, name_off, target)? {
                    return Ok(entry);
                }
            }
        }
        ResourceId::Id(target_id) => {
            for i in 0..id_count {
                let entry = read_dir_entry(rsrc, dir_off, named_count + i)?;
                if (entry.name_or_id & HIGH_BIT_FLAG) != 0 {
                    continue;
                }
                if entry.name_or_id == u32::from(target_id) {
                    return Ok(entry);
                }
            }
        }
    }
    Err(PortableExecutableError::OutOfBounds)
}

fn find_language_entry(
    rsrc: &[u8],
    dir_off: usize,
    language: u16,
) -> Result<ImageResourceDirectoryEntry, PortableExecutableError> {
    let (named_count, id_count) = read_dir_header(rsrc, dir_off)?;
    let total = named_count
        .checked_add(id_count)
        .ok_or(PortableExecutableError::IntegerOverflow)?;
    if total == 0 {
        return Err(PortableExecutableError::OutOfBounds);
    }
    if language != 0 {
        return find_child_entry(rsrc, dir_off, ResourceId::Id(language));
    }
    if let Ok(en_us) = find_child_entry(rsrc, dir_off, ResourceId::Id(LANG_EN_US)) {
        return Ok(en_us);
    }
    read_dir_entry(rsrc, dir_off, 0)
}

fn resolve_subdir_offset(
    rsrc_len: usize,
    entry: ImageResourceDirectoryEntry,
) -> Result<usize, PortableExecutableError> {
    if (entry.offset_to_data_or_dir & HIGH_BIT_FLAG) == 0 {
        return Err(PortableExecutableError::OutOfBounds);
    }
    let off = u32_to_usize(entry.offset_to_data_or_dir & OFFSET_MASK)?;
    if checked_add_usize(off, RESOURCE_DIR_HEADER_SIZE)? > rsrc_len {
        return Err(PortableExecutableError::OutOfBounds);
    }
    Ok(off)
}

/// find_resource_in_mapped_image - Mencari satu resource pada pohon `.rsrc` PE32+ yang sudah terpetakan.
///
/// # Parameters
/// - `image_base`: Slice seluruh image virtual PE32+ terpetakan.
/// - `rsrc_rva`: RVA awal direktori `.rsrc`.
/// - `rsrc_size`: Ukuran byte direktori `.rsrc`.
/// - `res_type`: Kunci tingkat 1 (`Type`).
/// - `res_name`: Kunci tingkat 2 (`Name`).
/// - `language`: ID bahasa tingkat 3 (`0` memilih en-US jika ada lalu entri pertama).
///
/// # Returns
/// `ResourceDataLocation` berisi RVA payload, ukuran, code page, dan offset `IMAGE_RESOURCE_DATA_ENTRY`.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::OutOfBounds` atau `IntegerOverflow` bila resource
/// tidak ditemukan atau direktori rusak/OOB.
///
/// # Context
/// Fungsi `no_std` murni dengan batas kedalaman tepat 3 tingkat (kebal terhadap siklus offset).
pub fn find_resource_in_mapped_image(
    image_base: &[u8],
    rsrc_rva: RelativeVirtualAddress,
    rsrc_size: u32,
    res_type: ResourceId<'_>,
    res_name: ResourceId<'_>,
    language: u16,
) -> Result<ResourceDataLocation, PortableExecutableError> {
    if rsrc_rva.as_u32() == 0 || rsrc_size < u32::try_from(RESOURCE_DIR_HEADER_SIZE).unwrap_or(16) {
        return Err(PortableExecutableError::OutOfBounds);
    }
    let start = u32_to_usize(rsrc_rva.as_u32())?;
    let end = u32_to_usize(checked_add_u32(rsrc_rva.as_u32(), rsrc_size)?)?;
    if end > image_base.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }
    let rsrc = &image_base[start..end];

    let type_entry = find_child_entry(rsrc, 0, res_type)?;
    let name_dir = resolve_subdir_offset(rsrc.len(), type_entry)?;
    let name_entry = find_child_entry(rsrc, name_dir, res_name)?;
    let lang_dir = resolve_subdir_offset(rsrc.len(), name_entry)?;
    let lang_entry = find_language_entry(rsrc, lang_dir, language)?;

    if (lang_entry.offset_to_data_or_dir & HIGH_BIT_FLAG) != 0 {
        return Err(PortableExecutableError::OutOfBounds);
    }
    let data_entry_off_u32 = lang_entry.offset_to_data_or_dir & OFFSET_MASK;
    let data_entry_off = u32_to_usize(data_entry_off_u32)?;
    let data_entry_end = checked_add_usize(data_entry_off, RESOURCE_DATA_ENTRY_SIZE)?;
    if data_entry_end > rsrc.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }

    let data_rva = read_u32_le(rsrc, data_entry_off)?;
    let size = read_u32_le(rsrc, checked_add_usize(data_entry_off, 4)?)?;
    let code_page = read_u32_le(rsrc, checked_add_usize(data_entry_off, 8)?)?;
    let data_end = u32_to_usize(checked_add_u32(data_rva, size)?)?;
    if data_end > image_base.len() {
        return Err(PortableExecutableError::OutOfBounds);
    }
    Ok(ResourceDataLocation {
        data_rva: RelativeVirtualAddress::new(data_rva),
        size,
        code_page,
        data_entry_offset: data_entry_off_u32,
    })
}
