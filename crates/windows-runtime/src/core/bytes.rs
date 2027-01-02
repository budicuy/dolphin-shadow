// Copyright (c) budicuy by dolphin developer 2026
//! Helper byte little-endian, alignment terverifikasi, dan hex formatter/parser bebas alokasi.

use core::num::NonZeroUsize;

const PAGE_SIZE_USIZE: usize = 4096;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// read_u16_le - Membaca integer `u16` little-endian dari slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte sumber.
/// - `off`: Offset awal pembacaan dalam byte.
///
/// # Returns
/// `Some(value)` jika `off..off+2` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = data.get(off..end)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

/// read_u32_le - Membaca integer `u32` little-endian dari slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte sumber.
/// - `off`: Offset awal pembacaan dalam byte.
///
/// # Returns
/// `Some(value)` jika `off..off+4` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

/// read_u64_le - Membaca integer `u64` little-endian dari slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte sumber.
/// - `off`: Offset awal pembacaan dalam byte.
///
/// # Returns
/// `Some(value)` jika `off..off+8` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = data.get(off..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// read_i32_le - Membaca integer `i32` little-endian dari slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte sumber.
/// - `off`: Offset awal pembacaan dalam byte.
///
/// # Returns
/// `Some(value)` jika `off..off+4` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

/// write_u16_le - Menulis integer `u16` little-endian ke slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte tujuan.
/// - `off`: Offset awal penulisan dalam byte.
/// - `val`: Nilai yang akan ditulis.
///
/// # Returns
/// `Some(())` jika `off..off+2` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn write_u16_le(data: &mut [u8], off: usize, val: u16) -> Option<()> {
    let end = off.checked_add(2)?;
    data.get_mut(off..end)?.copy_from_slice(&val.to_le_bytes());
    Some(())
}

/// write_u32_le - Menulis integer `u32` little-endian ke slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte tujuan.
/// - `off`: Offset awal penulisan dalam byte.
/// - `val`: Nilai yang akan ditulis.
///
/// # Returns
/// `Some(())` jika `off..off+4` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn write_u32_le(data: &mut [u8], off: usize, val: u32) -> Option<()> {
    let end = off.checked_add(4)?;
    data.get_mut(off..end)?.copy_from_slice(&val.to_le_bytes());
    Some(())
}

/// write_u64_le - Menulis integer `u64` little-endian ke slice pada `off`.
///
/// # Parameters
/// - `data`: Irisan byte tujuan.
/// - `off`: Offset awal penulisan dalam byte.
/// - `val`: Nilai yang akan ditulis.
///
/// # Returns
/// `Some(())` jika `off..off+8` berada dalam batas `data`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn write_u64_le(data: &mut [u8], off: usize, val: u64) -> Option<()> {
    let end = off.checked_add(8)?;
    data.get_mut(off..end)?.copy_from_slice(&val.to_le_bytes());
    Some(())
}

/// align_up_usize - Membulatkan `val` ke atas menuju kelipatan `align` (pangkat 2).
///
/// # Parameters
/// - `val`: Nilai awal.
/// - `align`: Batas alignment (wajib pangkat 2 dan > 0).
///
/// # Returns
/// `Some(aligned)` atau `None` jika `align` tidak valid atau terjadi overflow.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    if !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    val.checked_add(mask).map(|v| v & !mask)
}

/// align_up_u64 - Membulatkan `val` ke atas menuju kelipatan `align` (pangkat 2).
///
/// # Parameters
/// - `val`: Nilai awal 64-bit.
/// - `align`: Batas alignment 64-bit (wajib pangkat 2 dan > 0).
///
/// # Returns
/// `Some(aligned)` atau `None` jika `align` tidak valid atau terjadi overflow.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    if !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    val.checked_add(mask).map(|v| v & !mask)
}

/// align_down_u64 - Membulatkan `val` ke bawah menuju kelipatan `align` (pangkat 2).
///
/// # Parameters
/// - `val`: Nilai awal 64-bit.
/// - `align`: Batas alignment 64-bit (wajib pangkat 2 dan > 0).
///
/// # Returns
/// `Some(aligned)` atau `None` jika `align` bukan pangkat 2.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn align_down_u64(val: u64, align: u64) -> Option<u64> {
    if !align.is_power_of_two() {
        return None;
    }
    Some(val & !(align - 1))
}

/// align_up_page_nonzero - Membulatkan ukuran minimum 1 byte ke kelipatan halaman 4 KiB.
///
/// # Parameters
/// - `size`: Ukuran awal dalam byte (0 dinaikkan menjadi 1 sebelum pembulatan).
///
/// # Returns
/// `Some(NonZeroUsize)` berkelipatan `4096`, atau `None` saat overflow.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn align_up_page_nonzero(size: usize) -> Option<NonZeroUsize> {
    align_up_usize(size.max(1), PAGE_SIZE_USIZE).and_then(NonZeroUsize::new)
}

/// push_hex_u64 - Menulis representasi heksadesimal lowercase ringkas dari `val` ke `out[*pos..]`.
///
/// # Parameters
/// - `out`: Buffer tujuan.
/// - `pos`: Posisi tulis saat ini (diperbarui sebesar jumlah byte yang ditulis).
/// - `val`: Nilai 64-bit yang diformat.
///
/// # Context
/// Berhenti aman tanpa panic apabila `out` penuh.
pub fn push_hex_u64(out: &mut [u8], pos: &mut usize, val: u64) {
    if val == 0 {
        if let Some(slot) = out.get_mut(*pos) {
            *slot = b'0';
            *pos += 1;
        }
        return;
    }
    let mut digits = [0u8; 16];
    let mut len = 0usize;
    let mut cur = val;
    while cur != 0 {
        let nibble = usize::from((cur & 0xF) as u8);
        digits[len] = HEX_LOWER[nibble];
        len += 1;
        cur >>= 4;
    }
    for &b in digits[..len].iter().rev() {
        let Some(slot) = out.get_mut(*pos) else {
            return;
        };
        *slot = b;
        *pos += 1;
    }
}

/// push_hex_u64_fixed16 - Menulis tepat 16 digit heksadesimal lowercase dari `val` ke `out[*pos..]`.
///
/// # Parameters
/// - `out`: Buffer tujuan.
/// - `pos`: Posisi tulis saat ini (diperbarui sebesar jumlah byte yang ditulis).
/// - `val`: Nilai 64-bit yang diformat.
///
/// # Context
/// Berhenti aman tanpa panic apabila `out` penuh.
pub fn push_hex_u64_fixed16(out: &mut [u8], pos: &mut usize, val: u64) {
    for shift in (0..16).rev() {
        let Some(slot) = out.get_mut(*pos) else {
            return;
        };
        let nibble = usize::from(((val >> (shift * 4)) & 0xF) as u8);
        *slot = HEX_LOWER[nibble];
        *pos += 1;
    }
}

/// parse_hex_u64 - Mengurai slice ASCII heksadesimal (opsional prefix `0x`/`0X`) menjadi `u64`.
///
/// # Parameters
/// - `bytes`: Slice byte ASCII input.
///
/// # Returns
/// `Some(value)` bila seluruh byte adalah digit hex valid dan muat di `u64`, selain itu `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    let digits = match bytes {
        [b'0', b'x' | b'X', rest @ ..] => rest,
        other => other,
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in digits {
        let nibble = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return None,
        };
        acc = acc.checked_mul(16)?.checked_add(nibble)?;
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;

    use super::*;

    #[test]
    fn bytes_le_readers_and_writers_handle_happy_boundary_and_truncated_input() {
        let mut buf = [0u8; 8];
        assert_eq!(write_u16_le(&mut buf, 0, 0x1234), Some(()));
        assert_eq!(write_u32_le(&mut buf, 2, 0x89AB_CDEF), Some(()));
        assert_eq!(read_u16_le(&buf, 0), Some(0x1234));
        assert_eq!(read_u32_le(&buf, 2), Some(0x89AB_CDEF));
        assert_eq!(read_i32_le(&(-42i32).to_le_bytes(), 0), Some(-42));
        assert_eq!(write_u64_le(&mut buf, 0, 0x0102_0304_0506_0708), Some(()));
        assert_eq!(read_u64_le(&buf, 0), Some(0x0102_0304_0506_0708));
        // Boundary & truncated / offset overflow
        assert_eq!(read_u16_le(&buf, 7), None);
        assert_eq!(read_u32_le(&buf, 5), None);
        assert_eq!(read_u64_le(&buf, 1), None);
        assert_eq!(read_u32_le(&buf, usize::MAX), None);
        assert_eq!(write_u64_le(&mut buf, 1, 0), None);
    }

    #[test]
    fn bytes_align_and_hex_handle_zero_non_pow2_and_overflow() {
        assert_eq!(align_up_usize(0, 4096), Some(0));
        assert_eq!(align_up_usize(1, 4096), Some(4096));
        assert_eq!(align_up_usize(16, 0), None);
        assert_eq!(align_up_usize(16, 3), None);
        assert_eq!(align_up_usize(usize::MAX, 16), None);
        assert_eq!(align_up_u64(0x1001, 0x1000), Some(0x2000));
        assert_eq!(align_up_u64(u64::MAX, 4096), None);
        assert_eq!(align_up_u64(8, 6), None);
        assert_eq!(align_down_u64(0x1FFF, 0x1000), Some(0x1000));
        assert_eq!(align_down_u64(0x1FFF, 0), None);
        assert_eq!(align_down_u64(0x1FFF, 3), None);
        assert_eq!(align_up_page_nonzero(0).map(NonZeroUsize::get), Some(4096));
        assert_eq!(align_up_page_nonzero(4097).map(NonZeroUsize::get), Some(8192));
        assert_eq!(align_up_page_nonzero(usize::MAX), None);

        let mut out = [0u8; 20];
        let mut pos = 0usize;
        push_hex_u64(&mut out, &mut pos, 0x1A0F);
        assert_eq!(&out[..pos], b"1a0f");
        pos = 0;
        push_hex_u64(&mut out, &mut pos, 0);
        assert_eq!(&out[..pos], b"0");
        pos = 0;
        push_hex_u64_fixed16(&mut out, &mut pos, 0xBEEF);
        assert_eq!(&out[..pos], b"000000000000beef");
        // Truncated output buffer must never panic
        let mut tiny = [0u8; 2];
        pos = 0;
        push_hex_u64_fixed16(&mut tiny, &mut pos, 0xDEAD_BEEF);
        assert_eq!(pos, 2);

        assert_eq!(parse_hex_u64(b"0x1aF0"), Some(0x1AF0));
        assert_eq!(parse_hex_u64(b"deadbeef"), Some(0xDEAD_BEEF));
        assert_eq!(parse_hex_u64(b""), None);
        assert_eq!(parse_hex_u64(b"0x"), None);
        assert_eq!(parse_hex_u64(b"123g"), None);
        assert_eq!(parse_hex_u64(b"10000000000000000"), None);
    }
}
