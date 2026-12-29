// Copyright (c) budicuy by dolphin developer 2026
//! Konverter bitmap kursor Win32 ke premultiplied `WL_SHM_FORMAT_ARGB8888` bebas-syscall (`#![no_std]`).

extern crate alloc;

use alloc::vec::Vec;

/// Batas dimensi maksimum kursor hardware Wayland (`256×256`).
pub const MAX_CURSOR_DIM: u32 = 256;
/// Kode format `WL_SHM_FORMAT_ARGB8888` sesuai `wayland.xml` (`0`).
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;

/// BitmapInfoHeaderLayout - Layout ABI `BITMAPINFOHEADER` Win32 x64 (40 byte).
///
/// # Context
/// Dipakai oleh `CreateDIBSection`, `GetDIBits`, dan `SetDIBits`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitmapInfoHeaderLayout {
    /// Ukuran struktur (`40`).
    pub bi_size: u32,
    /// Lebar bitmap dalam piksel.
    pub bi_width: i32,
    /// Tinggi bitmap (positif = bottom-up, negatif = top-down).
    pub bi_height: i32,
    /// Jumlah plane warna (selalu `1`).
    pub bi_planes: u16,
    /// Bit per piksel (`1`, `24`, atau `32`).
    pub bi_bit_count: u16,
    /// Jenis kompresi (`BI_RGB = 0`, `BI_BITFIELDS = 3`).
    pub bi_compression: u32,
    /// Ukuran data citra dalam byte (boleh `0` untuk `BI_RGB`).
    pub bi_size_image: u32,
    /// Resolusi horizontal piksel/meter.
    pub bi_x_pels_per_meter: i32,
    /// Resolusi vertikal piksel/meter.
    pub bi_y_pels_per_meter: i32,
    /// Jumlah entri palet yang dipakai.
    pub bi_clr_used: u32,
    /// Jumlah entri palet penting.
    pub bi_clr_important: u32,
}

const _: () = assert!(core::mem::size_of::<BitmapInfoHeaderLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(BitmapInfoHeaderLayout, bi_bit_count) == 14);
const _: () = assert!(core::mem::offset_of!(BitmapInfoHeaderLayout, bi_size_image) == 20);

/// IconInfoLayout - Layout ABI `ICONINFO` Win32 x64 (32 byte).
///
/// # Context
/// Digunakan oleh `CreateIconIndirect` dan `GetIconInfo`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IconInfoLayout {
    /// `1` untuk ikon, `0` untuk kursor.
    pub f_icon: i32,
    /// Koordinat X hotspot kursor dalam piksel.
    pub x_hotspot: u32,
    /// Koordinat Y hotspot kursor dalam piksel.
    pub y_hotspot: u32,
    /// Padding penyelarasan x64 sebelum `HBITMAP` 64-bit.
    pub pad0: u32,
    /// Handle bitmap AND/XOR mask (`hbmMask`).
    pub hbm_mask: u64,
    /// Handle bitmap warna (`hbmColor`, `0` untuk kursor monokrom).
    pub hbm_color: u64,
}

const _: () = assert!(core::mem::size_of::<IconInfoLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(IconInfoLayout, hbm_mask) == 16);
const _: () = assert!(core::mem::offset_of!(IconInfoLayout, hbm_color) == 24);

/// BitmapObjectLayout - Layout ABI `BITMAP` Win32 x64 (32 byte) untuk `GetObjectW`.
///
/// # Context
/// Dikembalikan saat `GetObjectW` dipanggil pada handle `HBITMAP`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitmapObjectLayout {
    /// Tipe objek bitmap (`0`).
    pub bm_type: i32,
    /// Lebar bitmap dalam piksel.
    pub bm_width: i32,
    /// Tinggi bitmap positif dalam piksel.
    pub bm_height: i32,
    /// Jumlah byte per scanline.
    pub bm_width_bytes: i32,
    /// Jumlah plane warna (`1`).
    pub bm_planes: u16,
    /// Bit per piksel.
    pub bm_bits_pixel: u16,
    /// Padding penyelarasan x64 sebelum pointer `bmBits`.
    pub pad0: u32,
    /// Alamat pointer piksel (`0` bila bukan DIB section).
    pub bm_bits: u64,
}

const _: () = assert!(core::mem::size_of::<BitmapObjectLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(BitmapObjectLayout, bm_bits_pixel) == 18);
const _: () = assert!(core::mem::offset_of!(BitmapObjectLayout, bm_bits) == 24);

/// RawBitmapView - Tampilan baca-saja atas buffer piksel bitmap GDI.
///
/// # Context
/// Diberikan ke `convert_icon_to_argb8888` tanpa mengambil lock tabel GDI.
#[derive(Clone, Copy, Debug)]
pub struct RawBitmapView<'a> {
    /// Lebar citra dalam piksel.
    pub width: u32,
    /// Tinggi citra (positif = bottom-up, negatif = top-down).
    pub height: i32,
    /// Bit per piksel (`1`, `24`, atau `32`).
    pub bit_count: u16,
    /// Panjang satu scanline dalam byte.
    pub stride_bytes: usize,
    /// Slice piksel sumber.
    pub pixels: &'a [u8],
}

/// ConvertedCursor - Snapshot kursor premultiplied `ARGB8888` siap diunggah ke `wl_shm`.
///
/// # Context
/// Disimpan oleh `CursorStore` sehingga penghapusan `hbmColor`/`hbmMask` tidak memicu *use-after-free*.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvertedCursor {
    /// Lebar kursor fisik dalam piksel (`1..=256`).
    pub width: u32,
    /// Tinggi kursor fisik dalam piksel (`1..=256`).
    pub height: u32,
    /// Koordinat X hotspot ter-clamp (`0..width`).
    pub hotspot_x: u32,
    /// Koordinat Y hotspot ter-clamp (`0..height`).
    pub hotspot_y: u32,
    /// Hash FNV-1a 64-bit atas dimensi, hotspot, dan piksel.
    pub hash_fnv1a: u64,
    /// Piksel premultiplied `WL_SHM_FORMAT_ARGB8888` little-endian `[B, G, R, A]`.
    pub pixels_argb8888: Vec<u8>,
}

/// premultiply_bgra_to_argb8888 - Mengalikan kanal BGR dengan alpha ke format premultiplied little-endian `ARGB8888`.
///
/// # Parameters
/// - `b`: Kanal biru (`0..=255`).
/// - `g`: Kanal hijau (`0..=255`).
/// - `r`: Kanal merah (`0..=255`).
/// - `a`: Kanal alpha (`0..=255`).
///
/// # Returns
/// Array `[B', G', R', A]` sesuai urutan byte little-endian `WL_SHM_FORMAT_ARGB8888`.
///
/// # Context
/// Fungsi murni `#![no_std]` tanpa alokasi.
pub fn premultiply_bgra_to_argb8888(b: u8, g: u8, r: u8, a: u8) -> [u8; 4] {
    let a16 = u16::from(a);
    let mul = |ch: u8| -> u8 {
        let scaled = u16::from(ch) * a16 + 127;
        u8::try_from(scaled / 255).unwrap_or(0)
    };
    [mul(b), mul(g), mul(r), a]
}

/// fnv1a_cursor_hash - Menghitung hash FNV-1a 64-bit atas metadata dan byte piksel kursor.
///
/// # Parameters
/// - `width`: Lebar kursor dalam piksel.
/// - `height`: Tinggi kursor dalam piksel.
/// - `hx`: Hotspot X.
/// - `hy`: Hotspot Y.
/// - `pixels`: Slice byte `ARGB8888`.
///
/// # Returns
/// Nilai hash FNV-1a 64-bit.
///
/// # Context
/// Dipakai sebagai kunci LRU `CursorSurfaceCache`.
pub fn fnv1a_cursor_hash(width: u32, height: u32, hx: u32, hy: u32, pixels: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for chunk in [
        width.to_le_bytes(),
        height.to_le_bytes(),
        hx.to_le_bytes(),
        hy.to_le_bytes(),
    ] {
        for byte in chunk {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    for &byte in pixels {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// compute_cursor_logical_size - Menghitung ukuran dan hotspot logis kursor untuk skala HiDPI fraksional (`scale_120`).
///
/// # Parameters
/// - `phys_w`: Lebar fisik kursor dalam piksel.
/// - `phys_h`: Tinggi fisik kursor dalam piksel.
/// - `hx`: Hotspot X fisik.
/// - `hy`: Hotspot Y fisik.
/// - `scale_120`: Skala `wp_fractional_scale_v1` (mis. `120` = 1.0×, `150` = 1.25×, `180` = 1.5×).
///
/// # Returns
/// Tuple `(logical_w, logical_h, logical_hx, logical_hy)` dengan `logical_w/h >= 1`.
///
/// # Context
/// `scale_120 == 0` diperlakukan aman sebagai `120`.
pub fn compute_cursor_logical_size(
    phys_w: u32,
    phys_h: u32,
    hx: u32,
    hy: u32,
    scale_120: u32,
) -> (i32, i32, i32, i32) {
    let eff_scale = u64::from(if scale_120 == 0 { 120 } else { scale_120 });
    let half = eff_scale / 2;
    let scale_dim = |v: u32| -> u64 {
        u64::from(v)
            .saturating_mul(120)
            .saturating_add(half)
            / eff_scale
    };
    let lw_u64 = scale_dim(phys_w).max(1);
    let lh_u64 = scale_dim(phys_h).max(1);
    let lhx_u64 = scale_dim(hx).min(lw_u64.saturating_sub(1));
    let lhy_u64 = scale_dim(hy).min(lh_u64.saturating_sub(1));
    (
        i32::try_from(lw_u64).unwrap_or(1),
        i32::try_from(lh_u64).unwrap_or(1),
        i32::try_from(lhx_u64).unwrap_or(0),
        i32::try_from(lhy_u64).unwrap_or(0),
    )
}

fn abs_height_checked(height: i32) -> Option<(u32, bool)> {
    if height == 0 {
        return None;
    }
    let abs = height.unsigned_abs();
    Some((abs, height < 0))
}

fn read_mask_bit(mask: &RawBitmapView<'_>, x: u32, visual_row: u32, total_rows: u32) -> Option<u8> {
    let (_, top_down) = abs_height_checked(mask.height)?;
    let src_row = if top_down {
        visual_row
    } else {
        total_rows.checked_sub(1)?.checked_sub(visual_row)?
    };
    let row_off = usize::try_from(src_row).ok()?.checked_mul(mask.stride_bytes)?;
    let byte_off = row_off.checked_add(usize::try_from(x / 8).ok()?)?;
    let byte = *mask.pixels.get(byte_off)?;
    let shift = 7u32.checked_sub(x & 7)?;
    Some((byte >> shift) & 1)
}

fn convert_monochrome(
    hotspot_x: u32,
    hotspot_y: u32,
    mask: &RawBitmapView<'_>,
) -> Option<ConvertedCursor> {
    if mask.bit_count != 1 {
        return None;
    }
    let (full_h, top_down) = abs_height_checked(mask.height)?;
    if full_h < 2 || full_h % 2 != 0 {
        return None;
    }
    let width = mask.width;
    let height = full_h / 2;
    if width == 0 || width > MAX_CURSOR_DIM || height == 0 || height > MAX_CURSOR_DIM {
        return None;
    }
    let min_stride = usize::try_from(width.div_ceil(8)).ok()?;
    if mask.stride_bytes < min_stride {
        return None;
    }
    let need_bytes = mask.stride_bytes.checked_mul(usize::try_from(full_h).ok()?)?;
    if mask.pixels.len() < need_bytes {
        return None;
    }
    let out_len = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    let mut pixels = Vec::with_capacity(out_len);
    for y in 0..height {
        // Pada monokrom Windows, separuh pertama secara logis = AND, separuh kedua = XOR.
        // Untuk top-down: AND = 0..H, XOR = H..2H. Untuk bottom-up: baris bawah XOR dulu (0..H), lalu AND (H..2H).
        let (and_row, xor_row) = if top_down {
            (y, y.checked_add(height)?)
        } else {
            (
                full_h.checked_sub(1)?.checked_sub(y)?,
                height.checked_sub(1)?.checked_sub(y)?,
            )
        };
        let and_off = usize::try_from(and_row).ok()?.checked_mul(mask.stride_bytes)?;
        let xor_off = usize::try_from(xor_row).ok()?.checked_mul(mask.stride_bytes)?;
        for x in 0..width {
            let byte_idx = usize::try_from(x / 8).ok()?;
            let shift = 7u32.checked_sub(x & 7)?;
            let and_bit = (*mask.pixels.get(and_off.checked_add(byte_idx)?)? >> shift) & 1;
            let xor_bit = (*mask.pixels.get(xor_off.checked_add(byte_idx)?)? >> shift) & 1;
            let px = match (and_bit, xor_bit) {
                (0, 0) => [0, 0, 0, 255],
                (0, 1) => [255, 255, 255, 255],
                (1, 0) => [0, 0, 0, 0],
                _ => [0, 0, 0, 255],
            };
            pixels.extend_from_slice(&px);
        }
    }
    let hx = hotspot_x.min(width.saturating_sub(1));
    let hy = hotspot_y.min(height.saturating_sub(1));
    let hash_fnv1a = fnv1a_cursor_hash(width, height, hx, hy, &pixels);
    Some(ConvertedCursor {
        width,
        height,
        hotspot_x: hx,
        hotspot_y: hy,
        hash_fnv1a,
        pixels_argb8888: pixels,
    })
}

/// convert_icon_to_argb8888 - Mengonversi `hbmColor`/`hbmMask` Win32 menjadi `ConvertedCursor` premultiplied.
///
/// # Parameters
/// - `hotspot_x`: Hotspot X mentah dari `ICONINFO`.
/// - `hotspot_y`: Hotspot Y mentah dari `ICONINFO`.
/// - `color`: Tampilan bitmap warna opsional (32bpp atau 24bpp).
/// - `mask`: Tampilan bitmap 1bpp AND-mask (atau AND+XOR bila `color` `None`).
///
/// # Returns
/// `Some(ConvertedCursor)` jika valid, atau `None` jika dimensi nol, `> 256×256`, format tak didukung, atau buffer terpotong.
///
/// # Context
/// Menangani *bottom-up* (`height > 0`), *top-down* (`height < 0`), fallback *all-zero-alpha* ke 1bpp AND-mask, dan kursor monokrom.
pub fn convert_icon_to_argb8888(
    hotspot_x: u32,
    hotspot_y: u32,
    color: Option<RawBitmapView<'_>>,
    mask: Option<RawBitmapView<'_>>,
) -> Option<ConvertedCursor> {
    let Some(color_view) = color else {
        return convert_monochrome(hotspot_x, hotspot_y, &mask?);
    };
    let (height, top_down) = abs_height_checked(color_view.height)?;
    let width = color_view.width;
    if width == 0 || width > MAX_CURSOR_DIM || height == 0 || height > MAX_CURSOR_DIM {
        return None;
    }
    let bytes_per_px: usize = match color_view.bit_count {
        32 => 4,
        24 => 3,
        _ => return None,
    };
    let min_stride = usize::try_from(width).ok()?.checked_mul(bytes_per_px)?;
    if color_view.stride_bytes < min_stride {
        return None;
    }
    let need_bytes = color_view
        .stride_bytes
        .checked_mul(usize::try_from(height).ok()?)?;
    if color_view.pixels.len() < need_bytes {
        return None;
    }

    let valid_mask = mask.filter(|m| {
        if m.bit_count != 1 || m.width < width {
            return false;
        }
        let Ok(m_min_stride) = usize::try_from(width.div_ceil(8)) else {
            return false;
        };
        let Some((mh, _)) = abs_height_checked(m.height) else {
            return false;
        };
        if mh < height || m.stride_bytes < m_min_stride {
            return false;
        }
        let Ok(mh_usize) = usize::try_from(mh) else {
            return false;
        };
        m.stride_bytes
            .checked_mul(mh_usize)
            .is_some_and(|need| m.pixels.len() >= need)
    });

    // Cek apakah seluruh piksel 32bpp memiliki alpha == 0 namun ada RGB non-nol.
    let mut use_mask_alpha = color_view.bit_count == 24;
    if color_view.bit_count == 32 {
        let mut any_alpha = false;
        let mut any_rgb = false;
        for y in 0..height {
            let src_row = if top_down {
                y
            } else {
                height.checked_sub(1)?.checked_sub(y)?
            };
            let row_off = usize::try_from(src_row).ok()?.checked_mul(color_view.stride_bytes)?;
            for x in 0..width {
                let px_off = row_off.checked_add(usize::try_from(x).ok()?.checked_mul(4)?)?;
                let b = *color_view.pixels.get(px_off)?;
                let g = *color_view.pixels.get(px_off.checked_add(1)?)?;
                let r = *color_view.pixels.get(px_off.checked_add(2)?)?;
                let a = *color_view.pixels.get(px_off.checked_add(3)?)?;
                if a != 0 {
                    any_alpha = true;
                }
                if (b | g | r) != 0 {
                    any_rgb = true;
                }
            }
        }
        if !any_alpha && any_rgb && valid_mask.is_some() {
            use_mask_alpha = true;
        }
    }

    let out_len = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    let mut pixels = Vec::with_capacity(out_len);
    for y in 0..height {
        let src_row = if top_down {
            y
        } else {
            height.checked_sub(1)?.checked_sub(y)?
        };
        let row_off = usize::try_from(src_row).ok()?.checked_mul(color_view.stride_bytes)?;
        for x in 0..width {
            let px_off = row_off.checked_add(usize::try_from(x).ok()?.checked_mul(bytes_per_px)?)?;
            let b = *color_view.pixels.get(px_off)?;
            let g = *color_view.pixels.get(px_off.checked_add(1)?)?;
            let r = *color_view.pixels.get(px_off.checked_add(2)?)?;
            let a = if use_mask_alpha {
                if let Some(m) = valid_mask.as_ref() {
                    let (mh, _) = abs_height_checked(m.height)?;
                    let bit = read_mask_bit(m, x, y, mh).unwrap_or(0);
                    if bit == 0 { 0xFF } else { 0x00 }
                } else {
                    0xFF
                }
            } else {
                *color_view.pixels.get(px_off.checked_add(3)?)?
            };
            pixels.extend_from_slice(&premultiply_bgra_to_argb8888(b, g, r, a));
        }
    }

    let hx = hotspot_x.min(width.saturating_sub(1));
    let hy = hotspot_y.min(height.saturating_sub(1));
    let hash_fnv1a = fnv1a_cursor_hash(width, height, hx, hy, &pixels);
    Some(ConvertedCursor {
        width,
        height,
        hotspot_x: hx,
        hotspot_y: hy,
        hash_fnv1a,
        pixels_argb8888: pixels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_bitmap_abi_sizes_match_win64_sdk() {
        assert_eq!(core::mem::size_of::<BitmapInfoHeaderLayout>(), 40);
        assert_eq!(core::mem::size_of::<IconInfoLayout>(), 32);
        assert_eq!(core::mem::size_of::<BitmapObjectLayout>(), 32);
        assert_eq!(core::mem::offset_of!(IconInfoLayout, hbm_mask), 16);
        assert_eq!(core::mem::offset_of!(IconInfoLayout, hbm_color), 24);
        assert_eq!(core::mem::offset_of!(BitmapObjectLayout, bm_bits), 24);
    }

    #[test]
    fn cursor_bitmap_premultiply_and_32bpp_top_down_bottom_up() {
        assert_eq!(premultiply_bgra_to_argb8888(128, 255, 64, 128), [64, 128, 32, 128]);
        assert_eq!(premultiply_bgra_to_argb8888(255, 255, 255, 0), [0, 0, 0, 0]);
        assert_eq!(premultiply_bgra_to_argb8888(10, 20, 30, 255), [10, 20, 30, 255]);

        // Baris 0 visual = merah, baris 1 visual = biru (bottom-up: baris biru disimpan pertama).
        let bottom_up = [
            255u8, 0, 0, 255, 255, 0, 0, 255, // baris bawah (biru)
            0, 0, 255, 255, 0, 0, 255, 255, // baris atas (merah)
        ];
        let Some(c_bu) = convert_icon_to_argb8888(
            0,
            0,
            Some(RawBitmapView {
                width: 2,
                height: 2,
                bit_count: 32,
                stride_bytes: 8,
                pixels: &bottom_up,
            }),
            None,
        ) else {
            panic!("32bpp bottom-up conversion failed");
        };
        assert_eq!(&c_bu.pixels_argb8888[0..4], &[0, 0, 255, 255]);
        assert_eq!(&c_bu.pixels_argb8888[8..12], &[255, 0, 0, 255]);

        // Top-down: baris atas (merah) disimpan pertama.
        let top_down = [
            0u8, 0, 255, 255, 0, 0, 255, 255, // baris atas (merah)
            255, 0, 0, 255, 255, 0, 0, 255, // baris bawah (biru)
        ];
        let Some(c_td) = convert_icon_to_argb8888(
            0,
            0,
            Some(RawBitmapView {
                width: 2,
                height: -2,
                bit_count: 32,
                stride_bytes: 8,
                pixels: &top_down,
            }),
            None,
        ) else {
            panic!("32bpp top-down conversion failed");
        };
        assert_eq!(c_bu.pixels_argb8888, c_td.pixels_argb8888);
        assert_eq!(c_bu.hash_fnv1a, c_td.hash_fnv1a);

        let hash_diff_hs = fnv1a_cursor_hash(2, 2, 1, 0, &c_bu.pixels_argb8888);
        assert_ne!(hash_diff_hs, c_bu.hash_fnv1a);
    }

    #[test]
    fn cursor_bitmap_32bpp_all_zero_alpha_falls_back_to_and_mask() {
        let color = [0u8, 0, 255, 0, 255, 0, 0, 0];
        let mask = [0b0100_0000u8, 0, 0, 0];
        let Some(cur) = convert_icon_to_argb8888(
            0,
            0,
            Some(RawBitmapView {
                width: 2,
                height: -1,
                bit_count: 32,
                stride_bytes: 8,
                pixels: &color,
            }),
            Some(RawBitmapView {
                width: 2,
                height: -1,
                bit_count: 1,
                stride_bytes: 4,
                pixels: &mask,
            }),
        ) else {
            panic!("all-zero-alpha fallback conversion failed");
        };
        assert_eq!(&cur.pixels_argb8888[0..4], &[0, 0, 255, 255]);
        assert_eq!(&cur.pixels_argb8888[4..8], &[0, 0, 0, 0]);
    }

    #[test]
    fn cursor_bitmap_24bpp_and_monochrome_and_hotspot_clamp() {
        let color_24 = [0u8, 255, 0, 255, 0, 0, 0, 0];
        let mask_24 = [0b0100_0000u8, 0, 0, 0];
        let Some(c24) = convert_icon_to_argb8888(
            999,
            999,
            Some(RawBitmapView {
                width: 2,
                height: -1,
                bit_count: 24,
                stride_bytes: 8,
                pixels: &color_24,
            }),
            Some(RawBitmapView {
                width: 2,
                height: -1,
                bit_count: 1,
                stride_bytes: 4,
                pixels: &mask_24,
            }),
        ) else {
            panic!("24bpp conversion failed");
        };
        assert_eq!(c24.hotspot_x, 1);
        assert_eq!(c24.hotspot_y, 0);
        assert_eq!(&c24.pixels_argb8888[0..4], &[0, 255, 0, 255]);
        assert_eq!(&c24.pixels_argb8888[4..8], &[0, 0, 0, 0]);

        // Monokrom 2×2 top-down (tinggi 4 = 2 baris AND + 2 baris XOR).
        // Baris 0: (AND=0, XOR=0)=hitam opak, (AND=0, XOR=1)=putih opak
        // Baris 1: (AND=1, XOR=0)=transparan, (AND=1, XOR=1)=hitam opak (inversi)
        let mono = [
            0b0000_0000u8, 0, 0, 0, // AND row 0
            0b1100_0000u8, 0, 0, 0, // AND row 1
            0b0100_0000u8, 0, 0, 0, // XOR row 0
            0b0100_0000u8, 0, 0, 0, // XOR row 1
        ];
        let Some(cm) = convert_icon_to_argb8888(
            999,
            999,
            None,
            Some(RawBitmapView {
                width: 2,
                height: -4,
                bit_count: 1,
                stride_bytes: 4,
                pixels: &mono,
            }),
        ) else {
            panic!("monochrome conversion failed");
        };
        assert_eq!(cm.width, 2);
        assert_eq!(cm.height, 2);
        assert_eq!(cm.hotspot_x, 1);
        assert_eq!(cm.hotspot_y, 1);
        assert_eq!(&cm.pixels_argb8888[0..4], &[0, 0, 0, 255]);
        assert_eq!(&cm.pixels_argb8888[4..8], &[255, 255, 255, 255]);
        assert_eq!(&cm.pixels_argb8888[8..12], &[0, 0, 0, 0]);
        assert_eq!(&cm.pixels_argb8888[12..16], &[0, 0, 0, 255]);
    }

    #[test]
    fn cursor_bitmap_rejects_zero_oversized_and_truncated_buffers() {
        assert!(convert_icon_to_argb8888(0, 0, None, None).is_none());
        let ok_buf = [0u8; 16];
        for (w, h, bpp) in [
            (0u32, 1i32, 32u16),
            (1, 0, 32),
            (257, 1, 32),
            (1, -257, 32),
            (1, i32::MIN, 32),
            (2, 2, 16),
        ] {
            assert!(
                convert_icon_to_argb8888(
                    0,
                    0,
                    Some(RawBitmapView {
                        width: w,
                        height: h,
                        bit_count: bpp,
                        stride_bytes: 8,
                        pixels: &ok_buf,
                    }),
                    None,
                )
                .is_none()
            );
        }
        let short = [0u8; 4];
        assert!(
            convert_icon_to_argb8888(
                0,
                0,
                Some(RawBitmapView {
                    width: 2,
                    height: 2,
                    bit_count: 32,
                    stride_bytes: 8,
                    pixels: &short,
                }),
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn cursor_bitmap_logical_size_handles_fractional_hidpi_and_zero_scale() {
        assert_eq!(compute_cursor_logical_size(32, 32, 4, 8, 150), (26, 26, 3, 6));
        assert_eq!(compute_cursor_logical_size(32, 32, 0, 0, 180), (21, 21, 0, 0));
        assert_eq!(compute_cursor_logical_size(1, 1, 0, 0, 240), (1, 1, 0, 0));
        assert_eq!(compute_cursor_logical_size(32, 32, 10, 12, 0), (32, 32, 10, 12));
    }

    #[test]
    fn cursor_bitmap_rejects_truncated_and_mask_with_zero_alpha_color() {
        let color = [0u8, 0, 255, 0, 255, 0, 0, 0, 0, 255, 0, 0, 255, 255, 0, 0];
        let truncated_mask = [0u8; 4]; // hanya cukup 1 baris padahal height = 2 (stride = 4 -> butuh 8 byte)
        let Some(cur) = convert_icon_to_argb8888(
            0,
            0,
            Some(RawBitmapView {
                width: 2,
                height: -2,
                bit_count: 32,
                stride_bytes: 8,
                pixels: &color,
            }),
            Some(RawBitmapView {
                width: 2,
                height: -2,
                bit_count: 1,
                stride_bytes: 4,
                pixels: &truncated_mask,
            }),
        ) else {
            panic!("32bpp conversion with ignored truncated mask should still succeed");
        };
        assert_eq!(
            &cur.pixels_argb8888[0..4],
            &[0, 0, 0, 0],
            "mask terpotong tidak boleh mengubah piksel alpha-0 menjadi opak 0xFF"
        );
    }
}
