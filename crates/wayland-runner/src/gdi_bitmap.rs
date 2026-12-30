// Copyright (c) budicuy by dolphin developer 2026
//! Store GDI bitmap & DIB section (`CreateDIBSection`, `CreateBitmap`, `GetObjectW`, `Get/SetDIBits`, `DeleteObject`).

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use windows_runtime::input::cursor_bitmap::{BitmapInfoHeaderLayout, BitmapObjectLayout};
use windows_runtime::core::nt_types::Handle;

/// Handle awal sintetis `HBITMAP` (terpisah dari `0x0003_xxxx` font/brush dan `0x0040_xxxx` DC).
pub const HBITMAP_BASE: u64 = 0x0060_0001;
/// Batas maksimum bitmap GDI aktif bersamaan untuk mencegah kebocoran memori tak terbatas.
pub const MAX_GDI_BITMAPS: usize = 4096;
/// Batas dimensi maksimum bitmap GDI umum (`4096×4096`).
pub const MAX_BITMAP_DIM: u32 = 4096;
/// Flag `HEAP_ZERO_MEMORY` pada `win64_heap_alloc`.
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;

/// BitmapSnapshot - Salinan independen piksel bitmap agar pemanggil tidak menahan lock GDI.
///
/// # Context
/// Dipakai oleh `CursorStore` pada `CreateIconIndirect` (Wave 2 Task 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitmapSnapshot {
    /// Lebar bitmap dalam piksel.
    pub width: u32,
    /// Tinggi bitmap (positif = bottom-up, negatif = top-down).
    pub height: i32,
    /// Bit per piksel (`1`, `24`, atau `32`).
    pub bit_count: u16,
    /// Panjang scanline dalam byte (DWORD-aligned).
    pub stride_bytes: usize,
    /// Salinan byte piksel.
    pub pixels: Vec<u8>,
}

enum BitmapBacking {
    DibSection {
        ptr: *mut u8,
        len: usize,
        from_guest_heap: bool,
    },
    Owned(Vec<u8>),
}

// SAFETY: Pointer `DibSection` dialokasikan via `win64_heap_alloc` (heap proses bersama)
// dan seluruh akses baca/metadata/dealokasi diserialisasi oleh `GDI_BITMAP_TABLE`.
unsafe impl Send for BitmapBacking {}

struct BitmapEntry {
    width: u32,
    height: i32,
    bit_count: u16,
    stride_bytes: usize,
    backing: BitmapBacking,
}

static NEXT_HBITMAP: AtomicU64 = AtomicU64::new(HBITMAP_BASE);
static GDI_BITMAP_TABLE: OnceLock<Mutex<HashMap<u64, BitmapEntry>>> = OnceLock::new();

fn bitmap_table() -> &'static Mutex<HashMap<u64, BitmapEntry>> {
    GDI_BITMAP_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dib_stride_bytes(width: u32, bit_count: u16) -> Option<usize> {
    let bits = u64::from(width).checked_mul(u64::from(bit_count))?;
    let bytes = bits.checked_add(31)? / 32;
    usize::try_from(bytes.checked_mul(4)?).ok()
}

fn word_stride_bytes(width: u32, bit_count: u16) -> Option<usize> {
    let bits = u64::from(width).checked_mul(u64::from(bit_count))?;
    let words = bits.checked_add(15)? / 16;
    usize::try_from(words.checked_mul(2)?).ok()
}

fn validate_bitmap_dims(width: u32, height: i32, bit_count: u16) -> Option<(u32, usize, usize)> {
    if width == 0 || width > MAX_BITMAP_DIM || height == 0 {
        return None;
    }
    let abs_h = height.unsigned_abs();
    if abs_h > MAX_BITMAP_DIM {
        return None;
    }
    if !matches!(bit_count, 1 | 24 | 32) {
        return None;
    }
    let stride = dib_stride_bytes(width, bit_count)?;
    let total = stride.checked_mul(usize::try_from(abs_h).ok()?)?;
    Some((abs_h, stride, total))
}

fn insert_entry(entry: BitmapEntry) -> u64 {
    let mut g = bitmap_table().lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= MAX_GDI_BITMAPS {
        return 0;
    }
    let hbm = NEXT_HBITMAP.fetch_add(1, Ordering::Relaxed);
    g.insert(hbm, entry);
    hbm
}

/// snapshot_bitmap - Menyalin metadata dan piksel bitmap terdaftar keluar dari lock `GDI_BITMAP_TABLE`.
///
/// # Parameters
/// - `hbm`: Handle `HBITMAP` yang hendak di-snapshot.
///
/// # Returns
/// `Some(BitmapSnapshot)` bila handle valid dan terdaftar, selain itu `None`.
///
/// # Context
/// Dipakai oleh `user32_api::user32_create_icon_indirect` (Wave 2 Task 4).
pub fn snapshot_bitmap(hbm: u64) -> Option<BitmapSnapshot> {
    if hbm == 0 {
        return None;
    }
    let g = bitmap_table().lock().unwrap_or_else(|e| e.into_inner());
    let entry = g.get(&hbm)?;
    let pixels = match &entry.backing {
        BitmapBacking::DibSection { ptr, len, .. } => {
            if ptr.is_null() || *len == 0 {
                return None;
            }
            // SAFETY: `GDI_BITMAP_TABLE` terkunci sehingga `ptr` belum dibebaskan `DeleteObject`.
            unsafe { core::slice::from_raw_parts(*ptr, *len).to_vec() }
        }
        BitmapBacking::Owned(buf) => buf.clone(),
    };
    Some(BitmapSnapshot {
        width: entry.width,
        height: entry.height,
        bit_count: entry.bit_count,
        stride_bytes: entry.stride_bytes,
        pixels,
    })
}

/// create_dib_section - Implementasi ABI `gdi32!CreateDIBSection`.
///
/// # Parameters
/// - `hdc`: Handle device context (boleh `0`).
/// - `pbmi`: Pointer `BITMAPINFO` (`BITMAPINFOHEADER` 40 byte di awal).
/// - `usage`: Mode warna (`DIB_RGB_COLORS = 0`).
/// - `ppv_bits`: Output pointer buffer piksel yang dapat ditulis guest.
/// - `hsection`: Handle file mapping opsional (diabaikan pada jalur anonim).
/// - `offset`: Offset section opsional.
///
/// # Returns
/// Handle `HBITMAP` non-nol bila berhasil, atau `0` pada parameter invalid/overflow.
///
/// # Context
/// Mengalokasikan buffer piksel via `win64_heap_alloc(PROCESS_HEAP_HANDLE, HEAP_ZERO_MEMORY, total)`.
pub fn create_dib_section(
    _hdc: u64,
    pbmi: *const u8,
    _usage: u32,
    ppv_bits: *mut *mut u8,
    _hsection: u64,
    _offset: u32,
) -> u64 {
    if !ppv_bits.is_null() {
        // SAFETY: `ppv_bits` non-null dan writable 8 byte.
        unsafe { ppv_bits.write_unaligned(core::ptr::null_mut()) };
    }
    if pbmi.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin `pbmi` readable minimal 40 byte (`BITMAPINFOHEADER`).
    let hdr = unsafe { pbmi.cast::<BitmapInfoHeaderLayout>().read_unaligned() };
    if hdr.bi_size < 40 || hdr.bi_width <= 0 || hdr.bi_height == i32::MIN {
        return 0;
    }
    let Ok(width) = u32::try_from(hdr.bi_width) else {
        return 0;
    };
    let Some((_, stride, total)) = validate_bitmap_dims(width, hdr.bi_height, hdr.bi_bit_count)
    else {
        return 0;
    };
    let total_u64 = match u64::try_from(total) {
        Ok(n) if n > 0 => n,
        _ => return 0,
    };
    let heap_ptr = linux_host::win32::kernel32::win64_heap_alloc(
        Handle::PROCESS_HEAP_HANDLE.0,
        HEAP_ZERO_MEMORY,
        total_u64,
    );
    #[cfg(test)]
    let (ptr, from_guest_heap) = if !heap_ptr.is_null() {
        (heap_ptr, true)
    } else {
        // Fallback hanya pada unit test terisolasi ketika heap proses guest belum terpasang.
        let boxed = vec![0u8; total].into_boxed_slice();
        let raw = Box::into_raw(boxed).cast::<u8>();
        (raw, false)
    };
    #[cfg(not(test))]
    let (ptr, from_guest_heap) = if !heap_ptr.is_null() {
        (heap_ptr, true)
    } else {
        return 0;
    };
    let hbm = insert_entry(BitmapEntry {
        width,
        height: hdr.bi_height,
        bit_count: hdr.bi_bit_count,
        stride_bytes: stride,
        backing: BitmapBacking::DibSection {
            ptr,
            len: total,
            from_guest_heap,
        },
    });
    if hbm == 0 {
        if from_guest_heap {
            // SAFETY: `ptr` dialokasikan langsung oleh `win64_heap_alloc` di atas.
            let _ = unsafe {
                linux_host::win32::kernel32::win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr)
            };
        } else {
            // SAFETY: `ptr` berasal dari `Box::into_raw(vec![0u8; total].into_boxed_slice())`.
            unsafe {
                drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, total)));
            }
        }
        return 0;
    }
    if !ppv_bits.is_null() {
        // SAFETY: `ppv_bits` non-null dan writable 8 byte.
        unsafe { ppv_bits.write_unaligned(ptr) };
    }
    hbm
}

/// create_bitmap - Implementasi ABI `gdi32!CreateBitmap`.
///
/// # Parameters
/// - `width`: Lebar bitmap dalam piksel.
/// - `height`: Tinggi bitmap dalam piksel (positif = bottom-up, negatif = top-down).
/// - `planes`: Jumlah plane warna (diperlakukan `1`).
/// - `bpp`: Bit per piksel (`1`, `24`, atau `32`).
/// - `bits`: Pointer data awal opsional (DWORD/WORD-aligned).
///
/// # Returns
/// Handle `HBITMAP` non-nol bila berhasil, selain itu `0`.
///
/// # Context
/// Dipakai oleh game untuk membuat `hbmMask` 1bpp dan bitmap kursor.
pub fn create_bitmap(width: i32, height: i32, _planes: u32, bpp: u32, bits: *const u8) -> u64 {
    if width <= 0 || height == i32::MIN {
        return 0;
    }
    let Ok(w) = u32::try_from(width) else {
        return 0;
    };
    let Ok(bit_count) = u16::try_from(bpp) else {
        return 0;
    };
    let Some((abs_h, dst_stride, total)) = validate_bitmap_dims(w, height, bit_count) else {
        return 0;
    };
    let mut buf = vec![0u8; total];
    if !bits.is_null()
        && let Some(src_stride) = word_stride_bytes(w, bit_count)
    {
        let copy_row = src_stride.min(dst_stride);
        if let Ok(rows) = usize::try_from(abs_h) {
            for row in 0..rows {
                let src_off = row.saturating_mul(src_stride);
                let dst_off = row.saturating_mul(dst_stride);
                // SAFETY: Kontrak `CreateBitmap` menjamin `bits` readable `rows * src_stride` byte.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bits.add(src_off),
                        buf.as_mut_ptr().add(dst_off),
                        copy_row,
                    );
                }
            }
        }
    }
    insert_entry(BitmapEntry {
        width: w,
        height,
        bit_count,
        stride_bytes: dst_stride,
        backing: BitmapBacking::Owned(buf),
    })
}

/// create_compatible_bitmap - Implementasi ABI `gdi32!CreateCompatibleBitmap`.
///
/// # Parameters
/// - `hdc`: Handle device context (boleh `0`).
/// - `width`: Lebar bitmap dalam piksel.
/// - `height`: Tinggi bitmap dalam piksel.
///
/// # Returns
/// Handle `HBITMAP` 32bpp non-nol bila dimensi valid, selain itu `0`.
///
/// # Context
/// Menyediakan bitmap 32bpp ter-zero di `GDI_BITMAP_TABLE`.
pub fn create_compatible_bitmap(_hdc: u64, width: i32, height: i32) -> u64 {
    create_bitmap(width, height, 1, 32, core::ptr::null())
}

/// get_object_w - Mengisi `BITMAP` (32 byte) bila `hgdiobj` adalah `HBITMAP` terdaftar.
///
/// # Parameters
/// - `hgdiobj`: Handle objek GDI.
/// - `cb_buffer`: Ukuran buffer keluaran guest dalam byte.
/// - `lpv_object`: Buffer tujuan `BITMAP` (boleh `null` untuk query ukuran).
///
/// # Returns
/// `Some(bytes_written)` bila `hgdiobj` adalah `HBITMAP`, atau `None` untuk objek GDI lain (mis. font).
///
/// # Context
/// Dipanggil pertama kali dari `gdi32_wave5b::gdi_get_object_w`.
pub fn get_object_w(hgdiobj: u64, cb_buffer: i32, lpv_object: *mut u8) -> Option<i32> {
    if hgdiobj == 0 {
        return None;
    }
    let obj = {
        let g = bitmap_table().lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.get(&hgdiobj)?;
        let bm_bits = match &entry.backing {
            BitmapBacking::DibSection { ptr, .. } => u64::try_from(ptr.addr()).unwrap_or(0),
            BitmapBacking::Owned(_) => 0,
        };
        BitmapObjectLayout {
            bm_type: 0,
            bm_width: i32::try_from(entry.width).unwrap_or(0),
            bm_height: i32::try_from(entry.height.unsigned_abs()).unwrap_or(0),
            bm_width_bytes: i32::try_from(entry.stride_bytes).unwrap_or(0),
            bm_planes: 1,
            bm_bits_pixel: entry.bit_count,
            pad0: 0,
            bm_bits,
        }
    };
    let size = i32::try_from(core::mem::size_of::<BitmapObjectLayout>()).unwrap_or(32);
    if lpv_object.is_null() {
        return Some(size);
    }
    if cb_buffer <= 0 {
        return Some(0);
    }
    let mut raw = [0u8; 32];
    // SAFETY: `obj` adalah `#[repr(C)]` `BitmapObjectLayout` tepat 32 byte tanpa uninit padding.
    unsafe {
        core::ptr::write_unaligned(raw.as_mut_ptr().cast::<BitmapObjectLayout>(), obj);
    }
    let copy_len = usize::try_from(cb_buffer).unwrap_or(0).min(raw.len());
    // SAFETY: `lpv_object` non-null dan writable minimal `cb_buffer` byte.
    unsafe { core::ptr::copy_nonoverlapping(raw.as_ptr(), lpv_object, copy_len) };
    Some(i32::try_from(copy_len).unwrap_or(0))
}

/// get_dibits - Implementasi ABI `gdi32!GetDIBits`.
///
/// # Parameters
/// - `hdc`: Handle device context.
/// - `hbm`: Handle `HBITMAP` terdaftar.
/// - `start`: Indeks scanline awal.
/// - `lines`: Jumlah scanline yang disalin.
/// - `lpv_bits`: Buffer tujuan piksel (bila `null`, mengisi header `lpbmi`).
/// - `lpbmi`: Header `BITMAPINFOHEADER` (40 byte).
/// - `usage`: Mode warna.
///
/// # Returns
/// Jumlah scanline tersalin (atau `1` untuk query header), `0` bila gagal.
///
/// # Context
/// Menyalin antar buffer guest dan `GDI_BITMAP_TABLE` secara aman berbasis batas ukuran.
pub fn get_dibits(
    _hdc: u64,
    hbm: u64,
    start: u32,
    lines: u32,
    lpv_bits: *mut u8,
    lpbmi: *mut u8,
    _usage: u32,
) -> i32 {
    if hbm == 0 || lpbmi.is_null() {
        return 0;
    }
    let g = bitmap_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = g.get(&hbm) else {
        return 0;
    };
    let abs_h = entry.height.unsigned_abs();
    let img_bytes = entry
        .stride_bytes
        .saturating_mul(usize::try_from(abs_h).unwrap_or(0));
    if lpv_bits.is_null() {
        let out_hdr = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: i32::try_from(entry.width).unwrap_or(0),
            bi_height: entry.height,
            bi_planes: 1,
            bi_bit_count: entry.bit_count,
            bi_compression: 0,
            bi_size_image: u32::try_from(img_bytes).unwrap_or(0),
            ..BitmapInfoHeaderLayout::default()
        };
        // SAFETY: `lpbmi` non-null dan writable minimal 40 byte (`BITMAPINFOHEADER`).
        unsafe { lpbmi.cast::<BitmapInfoHeaderLayout>().write_unaligned(out_hdr) };
        return 1;
    }
    // SAFETY: `lpbmi` non-null dan readable minimal 40 byte.
    let hdr = unsafe { lpbmi.cast::<BitmapInfoHeaderLayout>().read_unaligned() };
    if hdr.bi_size < 40 || (hdr.bi_bit_count != 0 && hdr.bi_bit_count != entry.bit_count) {
        return 0;
    }
    if start >= abs_h || lines == 0 {
        return 0;
    }
    let count = lines.min(abs_h.saturating_sub(start));
    let Ok(start_usize) = usize::try_from(start) else {
        return 0;
    };
    let Ok(count_usize) = usize::try_from(count) else {
        return 0;
    };
    let Ok(abs_h_usize) = usize::try_from(abs_h) else {
        return 0;
    };
    let flip = hdr.bi_height != 0 && (hdr.bi_height < 0) != (entry.height < 0);
    let stride = entry.stride_bytes;
    let total_src = match &entry.backing {
        BitmapBacking::DibSection { ptr, len, .. } => {
            if ptr.is_null() {
                return 0;
            }
            // SAFETY: `GDI_BITMAP_TABLE` terkunci sehingga `ptr` masih hidup sepanjang `len`.
            unsafe { core::slice::from_raw_parts(*ptr, *len) }
        }
        BitmapBacking::Owned(buf) => buf.as_slice(),
    };
    for i in 0..count_usize {
        let src_row = if flip {
            abs_h_usize.saturating_sub(1).saturating_sub(start_usize.saturating_add(i))
        } else {
            start_usize.saturating_add(i)
        };
        let src_off = src_row.saturating_mul(stride);
        let Some(row) = total_src.get(src_off..src_off.saturating_add(stride)) else {
            return 0;
        };
        let dst_off = i.saturating_mul(stride);
        // SAFETY: `lpv_bits` non-null dan pemanggil menjamin kapasitas `count * stride` byte.
        unsafe { core::ptr::copy_nonoverlapping(row.as_ptr(), lpv_bits.add(dst_off), stride) };
    }
    i32::try_from(count).unwrap_or(0)
}

/// set_dibits - Implementasi ABI `gdi32!SetDIBits`.
///
/// # Parameters
/// - `hdc`: Handle device context.
/// - `hbm`: Handle `HBITMAP` terdaftar.
/// - `start`: Indeks scanline awal.
/// - `lines`: Jumlah scanline yang disalin.
/// - `lpv_bits`: Buffer sumber piksel.
/// - `lpbmi`: Header `BITMAPINFOHEADER` (40 byte).
/// - `usage`: Mode warna.
///
/// # Returns
/// Jumlah scanline tersalin, `0` bila gagal.
///
/// # Context
/// Menulis piksel dari buffer guest ke `GDI_BITMAP_TABLE`.
pub fn set_dibits(
    _hdc: u64,
    hbm: u64,
    start: u32,
    lines: u32,
    lpv_bits: *const u8,
    lpbmi: *const u8,
    _usage: u32,
) -> i32 {
    if hbm == 0 || lpv_bits.is_null() || lpbmi.is_null() || lines == 0 {
        return 0;
    }
    // SAFETY: `lpbmi` non-null dan readable minimal 40 byte (`BITMAPINFOHEADER`).
    let hdr = unsafe { lpbmi.cast::<BitmapInfoHeaderLayout>().read_unaligned() };
    if hdr.bi_size < 40 {
        return 0;
    }
    let mut g = bitmap_table().lock().unwrap_or_else(|e| e.into_inner());
    let Some(entry) = g.get_mut(&hbm) else {
        return 0;
    };
    if hdr.bi_bit_count != 0 && hdr.bi_bit_count != entry.bit_count {
        return 0;
    }
    let abs_h = entry.height.unsigned_abs();
    if start >= abs_h {
        return 0;
    }
    let count = lines.min(abs_h.saturating_sub(start));
    let Ok(start_usize) = usize::try_from(start) else {
        return 0;
    };
    let Ok(count_usize) = usize::try_from(count) else {
        return 0;
    };
    let Ok(abs_h_usize) = usize::try_from(abs_h) else {
        return 0;
    };
    let flip = hdr.bi_height != 0 && (hdr.bi_height < 0) != (entry.height < 0);
    let stride = entry.stride_bytes;
    for i in 0..count_usize {
        let dst_row = if flip {
            abs_h_usize.saturating_sub(1).saturating_sub(start_usize.saturating_add(i))
        } else {
            start_usize.saturating_add(i)
        };
        let dst_off = dst_row.saturating_mul(stride);
        let src_off = i.saturating_mul(stride);
        match &mut entry.backing {
            BitmapBacking::DibSection { ptr, len, .. } => {
                if ptr.is_null() || dst_off.saturating_add(stride) > *len {
                    return 0;
                }
                // SAFETY: `GDI_BITMAP_TABLE` terkunci dan `dst_off + stride <= len`.
                unsafe {
                    core::ptr::copy_nonoverlapping(lpv_bits.add(src_off), ptr.add(dst_off), stride);
                }
            }
            BitmapBacking::Owned(buf) => {
                let Some(dst) = buf.get_mut(dst_off..dst_off.saturating_add(stride)) else {
                    return 0;
                };
                // SAFETY: `lpv_bits` non-null dan pemanggil menjamin `count * stride` byte readable.
                unsafe {
                    core::ptr::copy_nonoverlapping(lpv_bits.add(src_off), dst.as_mut_ptr(), stride);
                }
            }
        }
    }
    i32::try_from(count).unwrap_or(0)
}

/// delete_object - Menghapus handle `HBITMAP` dari `GDI_BITMAP_TABLE` dan membebaskan buffer terkait.
///
/// # Parameters
/// - `hobj`: Handle objek GDI.
///
/// # Returns
/// `Some(1)` bila `HBITMAP` ditemukan dan dibebaskan, `None` bila bukan handle `HBITMAP`.
///
/// # Context
/// Aman terhadap *double-delete* karena entri dicabut dari map sebelum `win64_heap_free`.
pub fn delete_object(hobj: u64) -> Option<i32> {
    if hobj == 0 {
        return None;
    }
    let removed = {
        let mut g = bitmap_table().lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&hobj)
    }?;
    if let BitmapBacking::DibSection {
        ptr,
        len,
        from_guest_heap,
    } = removed.backing
        && !ptr.is_null()
    {
        if from_guest_heap {
            // SAFETY: `ptr` dialokasikan `win64_heap_alloc(PROCESS_HEAP_HANDLE, ...)` dan telah dicabut dari tabel.
            unsafe {
                let _ =
                    linux_host::win32::kernel32::win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr);
            }
        } else {
            // SAFETY: `ptr` berasal dari `Box::into_raw(vec![0u8; len].into_boxed_slice())` dan telah dicabut dari tabel.
            unsafe {
                drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)));
            }
        }
    }
    Some(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use portable_executable::SymbolLookup;

    #[test]
    fn gdi_bitmap_create_dib_section_allocates_guest_writable_bits_and_snapshots() {
        let bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 4,
            bi_height: -4,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut bits_ptr: *mut u8 = core::ptr::null_mut();
        let hbm = create_dib_section(
            0,
            core::ptr::from_ref(&bmi).cast::<u8>(),
            0,
            &mut bits_ptr,
            0,
            0,
        );
        assert_ne!(hbm, 0);
        assert!(!bits_ptr.is_null());

        let pattern = [0x11u8, 0x22, 0x33, 0xFF];
        // SAFETY: `bits_ptr` dialokasikan `create_dib_section` untuk 4×4×4 = 64 byte.
        unsafe {
            core::ptr::copy_nonoverlapping(pattern.as_ptr(), bits_ptr, 4);
        }
        let Some(snap) = snapshot_bitmap(hbm) else {
            panic!("snapshot_bitmap failed for live DIB section");
        };
        assert_eq!(snap.width, 4);
        assert_eq!(snap.height, -4);
        assert_eq!(snap.bit_count, 32);
        assert_eq!(snap.stride_bytes, 16);
        assert_eq!(&snap.pixels[0..4], &pattern);

        let mut obj = BitmapObjectLayout::default();
        assert_eq!(
            get_object_w(hbm, 32, core::ptr::from_mut(&mut obj).cast::<u8>()),
            Some(32)
        );
        assert_eq!(obj.bm_width, 4);
        assert_eq!(obj.bm_height, 4);
        assert_eq!(obj.bm_bits_pixel, 32);
        assert_eq!(obj.bm_bits, bits_ptr.addr() as u64);

        assert_eq!(delete_object(hbm), Some(1));
        assert!(snapshot_bitmap(hbm).is_none());
    }

    #[test]
    fn gdi_bitmap_create_bitmap_1bpp_mask_and_get_set_dibits_round_trip() {
        let init = [0xAAu8, 0x55, 0xCC, 0x33, 0xF0, 0x0F, 0x00, 0xFF];
        let hbm = create_bitmap(16, 4, 1, 1, init.as_ptr());
        assert_ne!(hbm, 0);

        let mut bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 16,
            bi_height: 4, // cocokkan orientasi bottom-up bitmap
            bi_planes: 1,
            bi_bit_count: 1,
            bi_compression: 0,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut read_buf = [0u8; 16];
        let lines_read = get_dibits(
            0,
            hbm,
            0,
            4,
            read_buf.as_mut_ptr(),
            core::ptr::from_mut(&mut bmi).cast::<u8>(),
            0,
        );
        assert_eq!(lines_read, 4);
        assert_eq!(&read_buf[0..2], &[0xAA, 0x55]);

        let write_buf = [0xDEu8, 0xAD, 0, 0, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let lines_written = set_dibits(
            0,
            hbm,
            0,
            2,
            write_buf.as_ptr(),
            core::ptr::from_ref(&bmi).cast::<u8>(),
            0,
        );
        assert_eq!(lines_written, 2);
        let Some(snap) = snapshot_bitmap(hbm) else {
            panic!("snapshot_bitmap missing after set_dibits");
        };
        assert_eq!(&snap.pixels[0..2], &[0xDE, 0xAD]);
        assert_eq!(&snap.pixels[4..6], &[0xBE, 0xEF]);
        assert_eq!(delete_object(hbm), Some(1));
    }

    #[test]
    fn gdi_bitmap_rejects_invalid_and_overflowing_dib_dimensions() {
        let mut bits_ptr = core::ptr::without_provenance_mut::<u8>(0xDEAD);
        assert_eq!(
            create_dib_section(0, core::ptr::null(), 0, &mut bits_ptr, 0, 0),
            0
        );
        assert!(bits_ptr.is_null());

        for (w, h, bpp) in [
            (0i32, 4i32, 32u16),
            (-1, 4, 32),
            (4, i32::MIN, 32),
            (5000, 4, 32),
            (4, 4, 12),
        ] {
            let bmi = BitmapInfoHeaderLayout {
                bi_size: 40,
                bi_width: w,
                bi_height: h,
                bi_planes: 1,
                bi_bit_count: bpp,
                ..BitmapInfoHeaderLayout::default()
            };
            bits_ptr = core::ptr::without_provenance_mut::<u8>(0xDEAD);
            assert_eq!(
                create_dib_section(
                    0,
                    core::ptr::from_ref(&bmi).cast::<u8>(),
                    0,
                    &mut bits_ptr,
                    0,
                    0,
                ),
                0
            );
            assert!(bits_ptr.is_null());
        }
    }

    #[test]
    fn gdi_bitmap_delete_object_double_free_safe_and_non_bitmap_returns_none() {
        let hbm = create_compatible_bitmap(0, 2, 2);
        assert_ne!(hbm, 0);
        assert_eq!(delete_object(hbm), Some(1));
        assert_eq!(delete_object(hbm), None);
        assert_eq!(get_object_w(0x0003_0001, 92, core::ptr::null_mut()), None);
    }

    #[test]
    fn gdi_bitmap_symbol_wiring_in_gdi32() {
        for sym in [
            "CreateDIBSection",
            "CreateBitmap",
            "CreateCompatibleBitmap",
            "GetObjectW",
            "GetDIBits",
            "SetDIBits",
            "DeleteObject",
        ] {
            assert!(
                crate::gdi32_api::resolve_gdi32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing gdi32 symbol: {sym}"
            );
        }
        assert_eq!(
            crate::gdi32_api::resolve_gdi32_symbol(SymbolLookup::Name("CreateDIBSection"))
                .map(|va| va.as_u64()),
            Some((crate::gdi32_api::gdi32_create_dib_section as *const ()).addr() as u64)
        );
    }

    #[test]
    fn gdi_bitmap_dibits_validates_bi_size_and_flips_rows_on_sign_mismatch() {
        // 2×2 32bpp bottom-up: baris 0 tersimpan = BIRU, baris 1 tersimpan = MERAH (atas visual).
        let init = [
            255u8, 0, 0, 255, 255, 0, 0, 255, // row 0 (bottom = blue)
            0, 0, 255, 255, 0, 0, 255, 255, // row 1 (top = red)
        ];
        let hbm = create_bitmap(2, 2, 1, 32, init.as_ptr());
        assert_ne!(hbm, 0);

        let mut bad_bmi = BitmapInfoHeaderLayout {
            bi_size: 12, // terlalu kecil (< 40)
            bi_width: 2,
            bi_height: 2,
            bi_planes: 1,
            bi_bit_count: 32,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut buf = [0u8; 16];
        assert_eq!(
            get_dibits(
                0,
                hbm,
                0,
                2,
                buf.as_mut_ptr(),
                core::ptr::from_mut(&mut bad_bmi).cast::<u8>(),
                0,
            ),
            0
        );
        assert_eq!(
            set_dibits(
                0,
                hbm,
                0,
                2,
                buf.as_ptr(),
                core::ptr::from_ref(&bad_bmi).cast::<u8>(),
                0,
            ),
            0
        );

        let mut td_bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 2,
            bi_height: -2, // top-down melawan bottom-up internal
            bi_planes: 1,
            bi_bit_count: 32,
            ..BitmapInfoHeaderLayout::default()
        };
        assert_eq!(
            get_dibits(
                0,
                hbm,
                0,
                2,
                buf.as_mut_ptr(),
                core::ptr::from_mut(&mut td_bmi).cast::<u8>(),
                0,
            ),
            2
        );
        // Baris 0 top-down harus MERAH (bukan BIRU!).
        assert_eq!(&buf[0..4], &[0, 0, 255, 255]);
        assert_eq!(&buf[8..12], &[255, 0, 0, 255]);

        // SetDIBits top-down: baris 0 = HIJAU -> tersimpan di row 1 internal (atas visual).
        let green_top = [
            0u8, 255, 0, 255, 0, 255, 0, 255, // top-down row 0 = green
            1, 2, 3, 255, 1, 2, 3, 255, // top-down row 1
        ];
        assert_eq!(
            set_dibits(
                0,
                hbm,
                0,
                2,
                green_top.as_ptr(),
                core::ptr::from_ref(&td_bmi).cast::<u8>(),
                0,
            ),
            2
        );
        let Some(snap) = snapshot_bitmap(hbm) else {
            panic!("snapshot_bitmap missing");
        };
        assert_eq!(&snap.pixels[0..4], &[1, 2, 3, 255]);
        assert_eq!(&snap.pixels[8..12], &[0, 255, 0, 255]);
        assert_eq!(delete_object(hbm), Some(1));
    }
}
