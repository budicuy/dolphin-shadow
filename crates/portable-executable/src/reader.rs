// Copyright (c) budicuy by dolphin developer 2026
//! Pembaca biner little-endian aman dan helper aritmetika berpemeriksaan batas.

use crate::error::PortableExecutableError;

/// read_u16_le - Membaca integer `u16` little-endian dari `bytes` pada `offset`.
///
/// # Parameters
/// - `bytes`: Slice byte sumber.
/// - `offset`: Posisi byte awal pembacaan.
///
/// # Returns
/// Nilai `u16` hasil decode `from_le_bytes`.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::TruncatedHeader` jika rentang melebihi `bytes.len()`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, PortableExecutableError> {
    let slice = read_slice(bytes, offset, 2)?;
    let array: [u8; 2] = slice
        .try_into()
        .map_err(|_| PortableExecutableError::TruncatedHeader)?;
    Ok(u16::from_le_bytes(array))
}

/// read_u32_le - Membaca integer `u32` little-endian dari `bytes` pada `offset`.
///
/// # Parameters
/// - `bytes`: Slice byte sumber.
/// - `offset`: Posisi byte awal pembacaan.
///
/// # Returns
/// Nilai `u32` hasil decode `from_le_bytes`.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::TruncatedHeader` jika rentang melebihi `bytes.len()`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, PortableExecutableError> {
    let slice = read_slice(bytes, offset, 4)?;
    let array: [u8; 4] = slice
        .try_into()
        .map_err(|_| PortableExecutableError::TruncatedHeader)?;
    Ok(u32::from_le_bytes(array))
}

/// read_u64_le - Membaca integer `u64` little-endian dari `bytes` pada `offset`.
///
/// # Parameters
/// - `bytes`: Slice byte sumber.
/// - `offset`: Posisi byte awal pembacaan.
///
/// # Returns
/// Nilai `u64` hasil decode `from_le_bytes`.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::TruncatedHeader` jika rentang melebihi `bytes.len()`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, PortableExecutableError> {
    let slice = read_slice(bytes, offset, 8)?;
    let array: [u8; 8] = slice
        .try_into()
        .map_err(|_| PortableExecutableError::TruncatedHeader)?;
    Ok(u64::from_le_bytes(array))
}

/// read_slice - Mengambil sub-slice sepanjang `length` mulai dari `offset`.
///
/// # Parameters
/// - `bytes`: Slice byte sumber.
/// - `offset`: Posisi byte awal.
/// - `length`: Panjang sub-slice yang diminta.
///
/// # Returns
/// Sub-slice `&[u8]` yang berada dalam batas `bytes`.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::IntegerOverflow` bila `offset + length` overflow,
/// atau `PortableExecutableError::TruncatedHeader` bila melampaui `bytes.len()`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn read_slice(
    bytes: &[u8],
    offset: usize,
    length: usize,
) -> Result<&[u8], PortableExecutableError> {
    let end = checked_add_usize(offset, length)?;
    bytes
        .get(offset..end)
        .ok_or(PortableExecutableError::TruncatedHeader)
}

/// checked_add_u32 - Menjumlahkan dua `u32` dengan pengecekan overflow eksplisit.
///
/// # Parameters
/// - `left`: Operan pertama.
/// - `right`: Operan kedua.
///
/// # Returns
/// Jumlah `u32` yang valid.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::IntegerOverflow` bila melebihi `u32::MAX`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn checked_add_u32(left: u32, right: u32) -> Result<u32, PortableExecutableError> {
    left.checked_add(right)
        .ok_or(PortableExecutableError::IntegerOverflow)
}

/// checked_add_usize - Menjumlahkan dua `usize` dengan pengecekan overflow eksplisit.
///
/// # Parameters
/// - `left`: Operan pertama.
/// - `right`: Operan kedua.
///
/// # Returns
/// Jumlah `usize` yang valid.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::IntegerOverflow` bila melebihi `usize::MAX`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn checked_add_usize(left: usize, right: usize) -> Result<usize, PortableExecutableError> {
    left.checked_add(right)
        .ok_or(PortableExecutableError::IntegerOverflow)
}

/// u32_to_usize - Mengonversi `u32` ke `usize` memakai `TryFrom` tanpa cast `as`.
///
/// # Parameters
/// - `value`: Nilai `u32` dari header atau direktori PE.
///
/// # Returns
/// Nilai `usize` yang ekuivalen.
///
/// # Errors
/// Mengembalikan `PortableExecutableError::IntegerOverflow` pada target yang lebih sempit dari 32-bit.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap dan tanpa `unsafe`.
pub fn u32_to_usize(value: u32) -> Result<usize, PortableExecutableError> {
    usize::try_from(value).map_err(|_| PortableExecutableError::IntegerOverflow)
}
