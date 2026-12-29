// Copyright (c) budicuy by dolphin developer 2026
//! Parser header `UNWIND_INFO` dan language handler PE32+ x64.

use portable_executable::RelativeVirtualAddress;

use super::{
    UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UnwindError, UnwindHandlerInfo,
    UnwindHandlerKind, UnwindInfoHeader,
};

pub(super) fn read_u32_le_at(bytes: &[u8], offset: usize) -> Result<u32, UnwindError> {
    let end = offset.checked_add(4).ok_or(UnwindError::TruncatedInfo)?;
    let raw = bytes.get(offset..end).ok_or(UnwindError::TruncatedInfo)?;
    let arr: [u8; 4] = raw.try_into().map_err(|_| UnwindError::TruncatedInfo)?;
    Ok(u32::from_le_bytes(arr))
}


/// parse_unwind_handler - Mengekstrak RVA language handler dan offset data bahasa dari `UNWIND_INFO`.
///
/// Mengembalikan `Ok(None)` apabila `UNW_FLAG_CHAININFO` aktif atau tidak ada flag handler.
///
/// # Parameters
/// - `unwind_bytes`: Slice byte `UNWIND_INFO` dalam section readable modul.
///
/// # Returns
/// `Ok(Some(UnwindHandlerInfo))` jika handler valid ditemukan, atau `Ok(None)` jika tidak ada.
///
/// # Errors
/// Mengembalikan `UnwindError` jika header/versi tidak valid atau RVA handler terpotong.
pub fn parse_unwind_handler(
    unwind_bytes: &[u8],
) -> Result<Option<UnwindHandlerInfo>, UnwindError> {
    let header = parse_unwind_header(unwind_bytes)?;
    let flags = header.flags();
    if (flags & UNW_FLAG_CHAININFO) != 0 {
        return Ok(None);
    }
    let has_e = (flags & UNW_FLAG_EHANDLER) != 0;
    let has_u = (flags & UNW_FLAG_UHANDLER) != 0;
    let kind = match (has_e, has_u) {
        (true, true) => UnwindHandlerKind::Both,
        (true, false) => UnwindHandlerKind::ExceptionOnly,
        (false, true) => UnwindHandlerKind::UnwindOnly,
        (false, false) => return Ok(None),
    };
    let aligned_codes = usize::from(header.count_of_codes)
        .checked_add(1)
        .ok_or(UnwindError::TruncatedInfo)?
        & !1usize;
    let rva_offset = 4usize
        .checked_add(
            aligned_codes
                .checked_mul(2)
                .ok_or(UnwindError::TruncatedInfo)?,
        )
        .ok_or(UnwindError::TruncatedInfo)?;
    let rva = RelativeVirtualAddress::new(read_u32_le_at(unwind_bytes, rva_offset)?);
    let handler_data_offset = rva_offset
        .checked_add(4)
        .ok_or(UnwindError::TruncatedInfo)?;
    Ok(Some(UnwindHandlerInfo {
        kind,
        handler_rva: rva,
        handler_data_offset,
    }))
}



/// parse_unwind_header - Membaca 4-byte header `UNWIND_INFO` dan memvalidasi versinya.
///
/// # Parameters
/// - `bytes`: Slice mulai dari awal struktur `UNWIND_INFO`.
///
/// # Returns
/// `UnwindInfoHeader` tervalidasi.
///
/// # Errors
/// Mengembalikan `TruncatedInfo` jika panjang < 4 byte, atau `UnsupportedVersion`
/// bila versi bukan `1` atau `2`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_unwind_header(bytes: &[u8]) -> Result<UnwindInfoHeader, UnwindError> {
    if bytes.len() < 4 {
        return Err(UnwindError::TruncatedInfo);
    }
    let header = UnwindInfoHeader {
        version_and_flags: bytes[0],
        size_of_prolog: bytes[1],
        count_of_codes: bytes[2],
        frame_register_and_offset: bytes[3],
    };
    let version = header.version();
    if version != 1 && version != 2 {
        return Err(UnwindError::UnsupportedVersion(version));
    }
    Ok(header)
}
