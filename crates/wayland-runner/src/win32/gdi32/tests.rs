// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `gdi32.dll`, bitmap DIB, dan objek GDI.

use super::*;
use super::bitmap_dib::*;
use windows_runtime::input::cursor_bitmap::{BitmapInfoHeaderLayout, BitmapObjectLayout};
use super::stubs::*;

mod api_tests {
    use super::*;
    use windows_runtime::symbols::GRAPHICS_BASE_SYMBOLS;

    #[test]
    fn gdi32_resolves_all_twenty_one_base_symbols() {
        let mut count = 0usize;
        for entry in &GRAPHICS_BASE_SYMBOLS {
            if entry.library == "gdi32.dll" {
                let resolved = resolve_gdi32_symbol(SymbolLookup::Name(entry.name));
                assert!(resolved.is_some(), "missing gdi32 symbol: {}", entry.name);
                count += 1;
            }
        }
        assert_eq!(count, 21);
    }

    #[test]
    fn gdi32_dc_lifecycle_and_d3dkmt_return_safe_status() {
        let dc = gdi32_create_compatible_dc(0);
        assert_ne!(dc, 0);
        assert_eq!(gdi32_delete_dc(dc), 1);
        assert_eq!(gdi32_delete_dc(dc), 0);
        assert_eq!(
            gdi32_d3dkmt_open_adapter_from_luid(core::ptr::null_mut()),
            STATUS_NOT_SUPPORTED
        );
        assert_eq!(gdi32_d3dkmt_close_adapter(core::ptr::null()), STATUS_SUCCESS);
    }

    #[test]
    fn gdi32_pixel_format_and_stretch_dibits_resolve() {
        for sym in ["DescribePixelFormat", "GetPixelFormat", "StretchDIBits"] {
            assert!(
                resolve_gdi32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing gdi32 wave5a symbol: {sym}"
            );
        }
        assert_eq!(gdi32_get_pixel_format(0), 1);
        assert_eq!(gdi32_describe_pixel_format(0, 1, 0, core::ptr::null_mut()), 0);
        assert_eq!(gdi_stub_stretch_dibits(), 0);
    }
}

mod bitmap_tests {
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
                crate::win32::gdi32::resolve_gdi32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing gdi32 symbol: {sym}"
            );
        }
        assert_eq!(
            crate::win32::gdi32::resolve_gdi32_symbol(SymbolLookup::Name("CreateDIBSection"))
                .map(|va| va.as_u64()),
            Some((crate::win32::gdi32::gdi32_create_dib_section as *const ()).addr() as u64)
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

mod ext_tests {
    use super::*;
    use windows_runtime::symbols::SymbolRegistry;


    #[test]
    fn gdi32_ext_resolves_all_94_symbols_and_allocates_safe_object_handles() {
        assert_ne!(gdi_create_solid_brush(0x00FF_0000), 0);
        assert_ne!(gdi_create_pen(0, 1, 0), 0);
        assert_ne!(gdi_create_rect_rgn(0, 0, 10, 10), 0);
        assert_ne!(gdi_create_font_indirect_w(core::ptr::null()), 0);

        let reg = SymbolRegistry::full();
        let mut resolved = 0usize;
        for entry in reg.entries() {
            if entry.library == "gdi32.dll" {
                let va = crate::win32::gdi32::resolve_gdi32_symbol(SymbolLookup::Name(entry.name));
                assert!(va.is_some(), "missing gdi32.dll!{}", entry.name);
                if resolve_gdi32_ext_symbol(entry.name).is_some() {
                    resolved += 1;
                }
            }
        }
        assert_eq!(resolved, 94);
    }

    #[test]
    fn gdi32_get_object_w_and_get_text_metrics_w_populate_valid_win64_structs() {
        let Some(get_obj_raw) = resolve_gdi32_ext_symbol("GetObjectW") else {
            panic!("missing gdi32.dll!GetObjectW");
        };
        let Some(get_tm_raw) = resolve_gdi32_ext_symbol("GetTextMetricsW") else {
            panic!("missing gdi32.dll!GetTextMetricsW");
        };
        // SAFETY: Alamat berasal dari `resolve_gdi32_ext_symbol`.
        let get_obj: extern "win64" fn(u64, i32, *mut u8) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(get_obj_raw))
        };
        // SAFETY: Alamat berasal dari `resolve_gdi32_ext_symbol`.
        let get_tm: extern "win64" fn(u64, *mut u8) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(get_tm_raw))
        };

        let mut lf_in = [0u8; 92];
        lf_in[0..4].copy_from_slice(&(-16i32).to_le_bytes());
        lf_in[16..20].copy_from_slice(&400i32.to_le_bytes());
        for (i, ch) in "Arial\0".encode_utf16().enumerate() {
            let off = 28 + i * 2;
            lf_in[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let hfont = gdi_create_font_indirect_w(lf_in.as_ptr());
        assert_ne!(hfont, 0);
        assert_eq!(get_obj(hfont, 92, core::ptr::null_mut()), 92);

        let mut lf_out = [0xFFu8; 92];
        assert_eq!(get_obj(hfont, 92, lf_out.as_mut_ptr()), 92);
        assert_eq!(lf_out, lf_in);

        let mut tm = [0xFFu8; 60];
        assert_eq!(get_tm(0, tm.as_mut_ptr()), 0);
        assert_eq!(get_tm(1, core::ptr::null_mut()), 0);
        assert_eq!(get_tm(1, tm.as_mut_ptr()), 1);
        let height = i32::from_le_bytes([tm[0], tm[1], tm[2], tm[3]]);
        let ascent = i32::from_le_bytes([tm[4], tm[5], tm[6], tm[7]]);
        let descent = i32::from_le_bytes([tm[8], tm[9], tm[10], tm[11]]);
        assert!(height > 0 && ascent > 0 && descent > 0);
        assert_eq!(height, ascent + descent);
    }
}
