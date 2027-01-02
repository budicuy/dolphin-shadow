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
                "missing gdi32 compat symbol: {sym}"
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
            bi_height: -4, // cocokkan orientasi top-down DDB `CreateBitmap`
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
        // DDB `CreateBitmap` 2×2 32bpp selalu top-down: baris 0 = MERAH (atas), baris 1 = BIRU (bawah).
        let init = [
            0u8, 0, 255, 255, 0, 0, 255, 255, // row 0 (top = red)
            255, 0, 0, 255, 255, 0, 0, 255, // row 1 (bottom = blue)
        ];
        let hbm = create_bitmap(2, 2, 1, 32, init.as_ptr());
        assert_ne!(hbm, 0);
        let snap_init = snapshot_bitmap(hbm).unwrap_or_else(|| panic!("snapshot missing"));
        assert_eq!(snap_init.height, -2, "CreateBitmap DDB wajib bertanda top-down");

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

        let mut bu_bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 2,
            bi_height: 2, // bottom-up melawan top-down internal DDB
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
                core::ptr::from_mut(&mut bu_bmi).cast::<u8>(),
                0,
            ),
            2
        );
        // Baris 0 bottom-up harus BIRU (bukan MERAH!).
        assert_eq!(&buf[0..4], &[255, 0, 0, 255]);
        assert_eq!(&buf[8..12], &[0, 0, 255, 255]);

        // SetDIBits bottom-up: baris 0 = [1,2,3], baris 1 = HIJAU -> tersimpan top-down (HIJAU di row 0).
        let green_top_bu = [
            1u8, 2, 3, 255, 1, 2, 3, 255, // bottom-up row 0 (bottom)
            0, 255, 0, 255, 0, 255, 0, 255, // bottom-up row 1 (top = green)
        ];
        assert_eq!(
            set_dibits(
                0,
                hbm,
                0,
                2,
                green_top_bu.as_ptr(),
                core::ptr::from_ref(&bu_bmi).cast::<u8>(),
                0,
            ),
            2
        );
        let Some(snap) = snapshot_bitmap(hbm) else {
            panic!("snapshot_bitmap missing");
        };
        assert_eq!(&snap.pixels[0..4], &[0, 255, 0, 255]);
        assert_eq!(&snap.pixels[8..12], &[1, 2, 3, 255]);

        // Pastikan konversi kursor menjaga baris 0 visual (HIJAU) tetap di atas pada WL_SHM_FORMAT_ARGB8888.
        let conv = windows_runtime::input::cursor_bitmap::convert_icon_to_argb8888(
            0,
            0,
            Some(windows_runtime::input::cursor_bitmap::RawBitmapView {
                width: snap.width,
                height: snap.height,
                bit_count: snap.bit_count,
                stride_bytes: snap.stride_bytes,
                pixels: &snap.pixels,
            }),
            None,
        )
        .unwrap_or_else(|| panic!("cursor conversion failed"));
        assert_eq!(&conv.pixels_argb8888[0..4], &[0, 255, 0, 255]);
        assert_eq!(&conv.pixels_argb8888[8..12], &[1, 2, 3, 255]);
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

    #[test]
    fn gdi_create_dib_section_with_hsection_shares_backing_memory() {
        use linux_host::platform::filesystem::HostFilesystem;
        use linux_host::platform::ntsync_device::LinuxNtSyncDevice;
        use linux_host::runtime::state::RuntimeState;
        use linux_host::win32::kernel32::{
            ActiveRuntimeGuard, common_trap_stub_address, k32_create_file_mapping_w,
            k32_map_view_of_file, k32_unmap_view_of_file,
        };
        use linux_host::platform::trap_thunk::TrapTable;
        use linux_host::{FutexLock, ModuleLoader, SymbolTraceMode};
        use smallvec::SmallVec;

        let Ok(ntsync) = LinuxNtSyncDevice::open() else {
            panic!("/dev/ntsync unavailable");
        };
        let Ok(trap_table) = TrapTable::build(SmallVec::new(), common_trap_stub_address()) else {
            panic!("trap table build failed");
        };
        let loader = ModuleLoader::new(HostFilesystem::new(b"/tmp"), common_trap_stub_address());
        let state = RuntimeState::new(
            ntsync,
            trap_table,
            loader,
            SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        const INVALID_HANDLE_VALUE: u64 = u64::MAX;
        const PAGE_READWRITE: u32 = 0x04;
        const FILE_MAP_READ: u32 = 0x04;
        let size = 4096u32 * 4;
        let h_sec =
            k32_create_file_mapping_w(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, size, core::ptr::null());
        assert_ne!(h_sec, 0);

        let reader = k32_map_view_of_file(h_sec, FILE_MAP_READ, 0, 0, u64::from(size));
        assert!(!reader.is_null());

        let hdr = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 16,
            bi_height: -16,
            bi_planes: 1,
            bi_bit_count: 32,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut bits: *mut u8 = core::ptr::null_mut();
        let hbm = create_dib_section(
            0,
            core::ptr::from_ref(&hdr).cast::<u8>(),
            0,
            &mut bits,
            h_sec,
            4096,
        );
        assert_ne!(hbm, 0);
        assert!(!bits.is_null());

        // SAFETY: `bits` dan `reader + 4096` harus menunjuk halaman fisik `h_sec` yang sama.
        unsafe {
            bits.cast::<u32>().write(0x80AB_CDEF);
            assert_eq!(
                reader.add(4096).cast::<u32>().read(),
                0x80AB_CDEF,
                "CreateDIBSection(hSection != 0) must share backing pages with hSection"
            );
        }

        assert_eq!(delete_object(hbm), Some(1));
        assert_eq!(k32_unmap_view_of_file(reader), 1);
    }

    #[test]
    fn gdi_script_string_out_draws_to_analysed_dc_pixels() {
        let Some(ssa_analyse_raw) = resolve_gdi32_symbol(SymbolLookup::Name("ScriptStringAnalyse")) else {
            panic!("ScriptStringAnalyse missing");
        };
        let Some(ssa_out_raw) = resolve_gdi32_symbol(SymbolLookup::Name("ScriptStringOut")) else {
            panic!("ScriptStringOut missing");
        };
        let Some(ssa_free_raw) = resolve_gdi32_symbol(SymbolLookup::Name("ScriptStringFree")) else {
            panic!("ScriptStringFree missing");
        };
        let Some(set_tc_raw) = resolve_gdi32_symbol(SymbolLookup::Name("SetTextColor")) else {
            panic!("SetTextColor missing");
        };
        // SAFETY: `ScriptStringAnalyse` ber-ABI `extern "win64"`.
        let ssa_analyse: extern "win64" fn(
            u64, *const u16, i32, i32, i32, u32, i32,
            *const u8, *const u8, *const i32, *const u8, *const u8, *mut usize,
        ) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(ssa_analyse_raw.as_u64() as usize))
        };
        // SAFETY: `ScriptStringOut` ber-ABI `extern "win64"`.
        let ssa_out: extern "win64" fn(usize, i32, i32, u32, *const u8, i32, i32, i32) -> u32 =
            unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(ssa_out_raw.as_u64() as usize))
            };
        // SAFETY: `ScriptStringFree` ber-ABI `extern "win64"`.
        let ssa_free: extern "win64" fn(*mut usize) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(ssa_free_raw.as_u64() as usize))
        };
        // SAFETY: `SetTextColor` ber-ABI `extern "win64"`.
        let set_tc: extern "win64" fn(u64, u32) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(set_tc_raw.as_u64() as usize))
        };

        let hdc = gdi32_create_compatible_dc(0);
        assert_ne!(hdc, 0);
        let bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 128,
            bi_height: -32,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut bits: *mut u8 = core::ptr::null_mut();
        let hbm = create_dib_section(
            hdc,
            core::ptr::from_ref(&bmi).cast::<u8>(),
            0,
            &mut bits,
            0,
            0,
        );
        assert_ne!(hbm, 0);
        assert!(!bits.is_null());
        // Isi buffer dengan putih solid (BGRA = 0xFF,0xFF,0xFF,0xFF).
        // SAFETY: `bits` berukuran 128*32*4 byte.
        unsafe { core::ptr::write_bytes(bits, 0xFF, 128 * 32 * 4) };
        let _ = canvas::select_object(hdc, hbm);
        let _ = set_tc(hdc, 0x0000_0000);

        let text: Vec<u16> = "Hello".encode_utf16().collect();
        let mut ssa: usize = 0;
        let hr = ssa_analyse(
            hdc,
            text.as_ptr(),
            text.len() as i32,
            (text.len() * 2 + 16) as i32,
            -1,
            0,
            0,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            &mut ssa,
        );
        assert_eq!(hr, 0);
        assert_ne!(ssa, 0);
        assert_eq!(ssa_out(ssa, 4, 4, 0, core::ptr::null(), 0, 0, 0), 0);
        assert_eq!(ssa_free(&mut ssa), 0);
        assert_eq!(ssa, 0);

        let Some(snap) = snapshot_bitmap(hbm) else {
            panic!("snapshot failed");
        };
        let dark_pixels = snap
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] < 200 || px[1] < 200 || px[2] < 200)
            .count();
        assert!(
            dark_pixels > 0,
            "ScriptStringOut must draw text pixels into the hdc passed to ScriptStringAnalyse"
        );

        let _ = delete_object(hbm);
        let _ = gdi32_delete_dc(hdc);
    }

    #[test]
    fn gdi32_delete_object_removes_font_table_entry() {
        let mut lf = [0u8; 92];
        lf[0..4].copy_from_slice(&(-16i32).to_le_bytes());
        let hfont = stubs::gdi_create_font_indirect_w(lf.as_ptr());
        assert_ne!(hfont, 0);
        assert!(stubs::font_table_contains_for_test(hfont));
        assert_eq!(gdi32_delete_object(hfont), 1);
        assert!(!stubs::font_table_contains_for_test(hfont), "DeleteObject must remove font_table entry");
    }

    #[test]
    fn gdi32_premul_scratch_shrinks_after_oversized_blit() {
        let mut buf = Vec::with_capacity(8 * 1024 * 1024);
        buf.resize(512 * 1024, 0u8);
        canvas_ops::shrink_scratch_if_oversized(&mut buf);
        assert!(buf.capacity() <= 1024 * 1024 + 4096, "oversized scratch must shrink toward 1 MiB");
        // Saat frame aktif masih besar (>= 1 MiB, <= 16 MiB), kapasitas tidak disusutkan secara prematur.
        let mut big = Vec::with_capacity(6 * 1024 * 1024);
        big.resize(2 * 1024 * 1024, 0u8);
        let cap_before = big.capacity();
        canvas_ops::shrink_scratch_if_oversized(&mut big);
        assert_eq!(big.capacity(), cap_before);

        // Setelah frame raksasa 4K (> 16 MiB), buffer wajib menyusut kembali ke <= 4 MiB agar tidak tertahan permanen.
        let mut ultra = Vec::with_capacity(34 * 1024 * 1024);
        ultra.resize(33 * 1024 * 1024, 0u8);
        canvas_ops::shrink_scratch_if_oversized(&mut ultra);
        assert!(
            ultra.capacity() <= 4 * 1024 * 1024 + 4096,
            "4K scratch must not stay pinned at 33 MiB, got {}",
            ultra.capacity()
        );
    }

    #[test]
    fn gdi32_delete_dc_clip_also_removes_canvas_dc_state() {
        let win_dc = 0x0050_BEEFu64;
        let _ = gdi32_set_text_color(win_dc, 0x0011_2233);
        assert!(canvas::dc_state_contains_for_test(win_dc));
        crate::win32::gdi32::delete_dc_clip(win_dc);
        assert!(
            !canvas::dc_state_contains_for_test(win_dc),
            "delete_dc_clip must clean CanvasState::dcs to prevent unbounded leak on ReleaseDC/DestroyWindow"
        );
    }

    #[test]
    fn gdi32_text_extent_handles_unaligned_utf16_pointer() {
        let wide: [u16; 4] = [b'H' as u16, b'i' as u16, b'!' as u16, 0];
        let mut raw = [0u8; 16];
        for (i, u) in wide.iter().enumerate() {
            let b = u.to_le_bytes();
            raw[1 + i * 2] = b[0];
            raw[1 + i * 2 + 1] = b[1];
        }
        // SAFETY: Offset ganjil 1 pada buffer stack valid untuk menguji jalur unaligned.
        let odd_ptr = unsafe { raw.as_ptr().add(1).cast::<u16>() };
        let mut sz = [0i32; 2];
        assert_eq!(gdi32_get_text_extent_point32_w(0, odd_ptr, 3, sz.as_mut_ptr()), 1);
        assert!(sz[0] > 0 && sz[1] > 0);
    }
}
