// Copyright (c) budicuy by dolphin developer 2026
//! Ekstraktor ikon `RT_ICON` dari resource `.rsrc` PE32+ dan `app_id` Wayland untuk jendela utama.

use std::ffi::CString;
use std::path::Path;
use std::sync::OnceLock;

use portable_executable::{PortableExecutable, RelativeVirtualAddress};

const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
const RT_ICON: u32 = 3;

/// ProcessIcon - Buffer piksel persegi `ARGB8888` premultiplied untuk `xdg_toplevel_icon_v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIcon {
    /// Lebar ikon (piksel, persegi sama dengan tinggi).
    pub width: i32,
    /// Tinggi ikon (piksel).
    pub height: i32,
    /// Byte piksel `ARGB8888` (little-endian `BGRA`) siap disalin ke `wl_shm`.
    pub argb8888: Vec<u8>,
}

static PROCESS_ICON: OnceLock<Option<ProcessIcon>> = OnceLock::new();
static PROCESS_APP_ID: OnceLock<CString> = OnceLock::new();

/// init_from_main_exe - Menginisialisasi `app_id` dan ikon proses sekali dari executable utama.
pub fn init_from_main_exe(exe_path: &str, pe_bytes: &[u8]) {
    let _ = PROCESS_APP_ID.get_or_init(|| derive_app_id(exe_path));
    let _ = PROCESS_ICON.get_or_init(|| extract_best_rt_icon(pe_bytes));
}

/// process_app_id - Mengembalikan `app_id` Wayland null-terminated untuk proses ini.
pub fn process_app_id() -> &'static CString {
    PROCESS_APP_ID.get_or_init(|| c"win64-wayland-runner".to_owned())
}

/// process_icon - Mengembalikan ikon persegi `ARGB8888` hasil ekstraksi PE bila tersedia.
pub fn process_icon() -> Option<&'static ProcessIcon> {
    PROCESS_ICON.get().and_then(Option::as_ref)
}

fn derive_app_id(exe_path: &str) -> CString {
    let stem = Path::new(exe_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("win64-wayland-runner");
    let mut clean = String::new();
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            clean.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == '.') && !clean.is_empty() && !clean.ends_with('-')
        {
            clean.push('-');
        }
    }
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        c"win64-wayland-runner".to_owned()
    } else {
        CString::new(trimmed).unwrap_or_else(|_| c"win64-wayland-runner".to_owned())
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn res_dir_entries(rsrc: &[u8], dir_off: usize) -> Option<Vec<(u32, u32)>> {
    let named = usize::from(read_u16_le(rsrc, dir_off.checked_add(12)?)?);
    let id_count = usize::from(read_u16_le(rsrc, dir_off.checked_add(14)?)?);
    let total = named.checked_add(id_count)?.min(256);
    let mut out = Vec::with_capacity(total);
    let mut pos = dir_off.checked_add(16)?;
    for _ in 0..total {
        let name_or_id = read_u32_le(rsrc, pos)?;
        let data_or_subdir = read_u32_le(rsrc, pos.checked_add(4)?)?;
        out.push((name_or_id, data_or_subdir));
        pos = pos.checked_add(8)?;
    }
    Some(out)
}

fn decode_dib_icon_32bpp(dib: &[u8]) -> Option<ProcessIcon> {
    let bi_size = read_u32_le(dib, 0)?;
    if bi_size < 40 {
        return None;
    }
    let width = read_i32_le(dib, 4)?;
    let raw_height = read_i32_le(dib, 8)?;
    let bpp = read_u16_le(dib, 14)?;
    let comp = read_u32_le(dib, 16)?;
    if bpp != 32 || comp != 0 || width <= 0 || width > 512 {
        return None;
    }
    let abs_h = raw_height.unsigned_abs();
    let vis_h = i32::try_from(abs_h / 2).ok()?;
    if vis_h != width || vis_h <= 0 {
        return None;
    }
    let w_usize = usize::try_from(width).ok()?;
    let h_usize = usize::try_from(vis_h).ok()?;
    let header_off = usize::try_from(bi_size).ok()?;
    let xor_len = w_usize.checked_mul(h_usize)?.checked_mul(4)?;
    let xor = dib.get(header_off..header_off.checked_add(xor_len)?)?;

    let mut out = vec![0u8; xor_len];
    let mut any_alpha = false;
    let bottom_up = raw_height > 0;
    for y in 0..h_usize {
        let src_y = if bottom_up { h_usize - 1 - y } else { y };
        let src_row = &xor[src_y * w_usize * 4..(src_y + 1) * w_usize * 4];
        let dst_row = &mut out[y * w_usize * 4..(y + 1) * w_usize * 4];
        dst_row.copy_from_slice(src_row);
        for px in dst_row.as_chunks::<4>().0 {
            if px[3] != 0 {
                any_alpha = true;
            }
        }
    }

    if !any_alpha {
        let mask_off = header_off.checked_add(xor_len)?;
        let mask_stride = w_usize.div_ceil(32).checked_mul(4)?;
        let mask_len = mask_stride.checked_mul(h_usize)?;
        let mask = dib.get(mask_off..mask_off.checked_add(mask_len)?);
        for y in 0..h_usize {
            let src_y = if bottom_up { h_usize - 1 - y } else { y };
            for x in 0..w_usize {
                let transparent = mask.is_some_and(|m| {
                    let b = m[src_y * mask_stride + x / 8];
                    (b & (0x80 >> (x % 8))) != 0
                });
                out[(y * w_usize + x) * 4 + 3] = if transparent { 0 } else { 255 };
            }
        }
    }

    // Premultiply alpha untuk `WL_SHM_FORMAT_ARGB8888`.
    for px in out.as_chunks_mut::<4>().0 {
        let a = u16::from(px[3]);
        if a < 255 {
            px[0] = u8::try_from((u16::from(px[0]) * a + 127) / 255).unwrap_or(0);
            px[1] = u8::try_from((u16::from(px[1]) * a + 127) / 255).unwrap_or(0);
            px[2] = u8::try_from((u16::from(px[2]) * a + 127) / 255).unwrap_or(0);
        }
    }

    Some(ProcessIcon {
        width,
        height: vis_h,
        argb8888: out,
    })
}

/// extract_best_rt_icon - Mengekstrak `RT_ICON` 32bpp persegi terbaik (target ukuran `64x64`).
pub fn extract_best_rt_icon(pe_bytes: &[u8]) -> Option<ProcessIcon> {
    let pe = PortableExecutable::parse(pe_bytes).ok()?;
    let res_dir = pe.data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)?;
    if res_dir.size == 0 || res_dir.virtual_address.as_u32() == 0 {
        return None;
    }
    let rsrc_off = pe.rva_to_file_offset(res_dir.virtual_address).ok()?.as_usize();
    let rsrc_len = usize::try_from(res_dir.size).ok()?;
    let rsrc = pe_bytes.get(rsrc_off..rsrc_off.checked_add(rsrc_len)?)?;
    let root_entries = res_dir_entries(rsrc, 0)?;
    let (_, type_val) = root_entries
        .into_iter()
        .find(|&(id, val)| id == RT_ICON && (val & 0x8000_0000) != 0)?;
    let icon_dir_off = usize::try_from(type_val & 0x7FFF_FFFF).ok()?;
    let icon_entries = res_dir_entries(rsrc, icon_dir_off)?;

    let mut best: Option<(i32, ProcessIcon)> = None;
    for (_, name_val) in icon_entries {
        if (name_val & 0x8000_0000) == 0 {
            continue;
        }
        let lang_dir_off = usize::try_from(name_val & 0x7FFF_FFFF).ok()?;
        let Some(langs) = res_dir_entries(rsrc, lang_dir_off) else {
            continue;
        };
        let Some((_, data_entry_val)) = langs.into_iter().next() else {
            continue;
        };
        if (data_entry_val & 0x8000_0000) != 0 {
            continue;
        }
        let data_entry_off = usize::try_from(data_entry_val).ok()?;
        let (Some(data_rva), Some(data_sz)) = (
            read_u32_le(rsrc, data_entry_off),
            read_u32_le(rsrc, data_entry_off.saturating_add(4)),
        ) else {
            continue;
        };
        let Ok(file_off) = pe.rva_to_file_offset(RelativeVirtualAddress::new(data_rva)) else {
            continue;
        };
        let file_off = file_off.as_usize();
        let Ok(sz) = usize::try_from(data_sz) else {
            continue;
        };
        let Some(raw) = pe_bytes.get(file_off..file_off.saturating_add(sz)) else {
            continue;
        };
        let Some(icon) = decode_dib_icon_32bpp(raw) else {
            continue;
        };
        let score = (icon.width - 64).abs() + if icon.width < 32 { 1000 } else { 0 };
        if best.as_ref().is_none_or(|(s, _)| score < *s) {
            best = Some((score, icon));
        }
    }
    best.map(|(_, icon)| icon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_icon_derives_app_id_and_decodes_32bpp_dib() {
        assert_eq!(
            derive_app_id("/mnt/game/StarRail.exe").as_bytes(),
            b"starrail"
        );
        assert_eq!(extract_best_rt_icon(b"not a pe"), None);

        // Minimal 2x2 32bpp bottom-up DIB (`biHeight = 4`).
        let mut dib = vec![0u8; 40 + 2 * 2 * 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&2i32.to_le_bytes());
        dib[8..12].copy_from_slice(&4i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        // Bottom row pixel 0: half-transparent blue `(B=200, G=0, R=0, A=128)`.
        dib[40..44].copy_from_slice(&[200, 0, 0, 128]);
        let icon = match decode_dib_icon_32bpp(&dib) {
            Some(i) => i,
            None => panic!("expected valid 2x2 icon"),
        };
        assert_eq!((icon.width, icon.height), (2, 2));
        // Top row y=0 comes from src_y=1 (zeros); bottom row y=1 pixel 0 premultiplied.
        let b_idx = 2 * 4;
        assert_eq!(icon.argb8888[b_idx + 3], 128);
        assert!(icon.argb8888[b_idx] > 95 && icon.argb8888[b_idx] < 105);
    }
}
