// Copyright (c) budicuy by dolphin developer 2026
//! Unit test ekstensi `user32.dll` (rect, prop, display ex, DPI, class info).

use super::*;
use crate::win32::user32::stubs::*;

    use windows_runtime::symbols::SymbolRegistry;
    use windows_runtime::input::window_types::RectLayout;


    #[test]
    fn user32_ext_resolves_all_118_symbols_and_handles_rects_props_messages_and_display_ex() {
        let _user32_test_guard = super::lock_user32_test();
        let mut r1 = RectLayout { left: 0, top: 0, right: 100, bottom: 50 };
        let r2 = RectLayout { left: 50, top: 25, right: 150, bottom: 75 };
        assert_eq!(u32_equal_rect(&r1, &r1), 1);
        assert_eq!(u32_equal_rect(&r1, &r2), 0);
        assert_eq!(u32_equal_rect(core::ptr::null(), &r1), 0);

        let mut inter = RectLayout::default();
        assert_eq!(u32_intersect_rect(&mut inter, &r1, &r2), 1);
        assert_eq!(inter, RectLayout { left: 50, top: 25, right: 100, bottom: 50 });

        let disjoint = RectLayout { left: 200, top: 200, right: 250, bottom: 250 };
        assert_eq!(u32_intersect_rect(&mut inter, &r1, &disjoint), 0);
        assert_eq!(u32_is_rect_empty(&inter), 1);

        assert_eq!(u32_inflate_rect(&mut r1, 10, 5), 1);
        assert_eq!(r1, RectLayout { left: -10, top: -5, right: 110, bottom: 55 });
        assert_eq!(u32_set_rect_empty(&mut r1), 1);
        assert_eq!(u32_is_rect_empty(&r1), 1);

        let key: [u16; 5] = [b'T'.into(), b'e'.into(), b's'.into(), b't'.into(), 0];
        assert_eq!(u32_set_prop_w(0x555, key.as_ptr(), 0xCAFE), 1);
        assert_eq!(u32_get_prop_w(0x555, key.as_ptr()), 0xCAFE);
        assert_eq!(u32_remove_prop_w(0x555, key.as_ptr()), 0xCAFE);
        assert_eq!(u32_get_prop_w(0x555, key.as_ptr()), 0);

        let atom_ptr = core::ptr::with_exposed_provenance::<u16>(0x1234);
        assert_eq!(u32_set_prop_w(0x555, atom_ptr, 0xBEEF), 1);
        assert_eq!(u32_get_prop_w(0x555, atom_ptr), 0xBEEF);
        assert_eq!(u32_remove_prop_w(0x555, atom_ptr), 0xBEEF);

        let m1 = u32_register_window_message_w(key.as_ptr());
        let m2 = u32_register_window_message_w(key.as_ptr());
        assert_eq!(m1, m2);
        assert!((0xC000..=0xFFFF).contains(&m1));

        // SAFETY: Zeroed `DevModeWLayout` valid untuk uji `EnumDisplaySettingsExW`.
        let mut dm: DevModeWLayout = unsafe { core::mem::zeroed() };
        assert_eq!(u32_enum_display_settings_ex_w(core::ptr::null(), 0, &mut dm, 0), 1);
        assert_eq!(u32_enum_display_settings_ex_w(core::ptr::null(), u32::MAX, &mut dm, 0), 1);
        assert_eq!(u32_enum_display_settings_ex_w(core::ptr::null(), 1, &mut dm, 0), 0);

        let reg = SymbolRegistry::full();
        let mut resolved = 0usize;
        for entry in reg.entries() {
            if entry.library == "user32.dll" {
                let va = crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name(entry.name));
                assert!(va.is_some(), "missing user32.dll!{}", entry.name);
                if resolve_user32_ext_symbol(entry.name).is_some() {
                    resolved += 1;
                }
            }
        }
        assert_eq!(resolved, 118);

        // Important #5: GetKeyboardState/SetKeyboardState & MapVirtualKeyW/ExW real backing.
        let mut ks = [0u8; 256];
        ks[0x41] = 0x80;
        assert_eq!(u32_set_keyboard_state(ks.as_ptr()), 1);
        let mut out_ks = [0u8; 256];
        assert_eq!(u32_get_keyboard_state(out_ks.as_mut_ptr()), 1);
        assert_eq!(out_ks[0x41], 0x80);
        assert_eq!(u32_map_virtual_key_w(0x41, 2), u32::from(b'A'));
        assert_eq!(u32_map_virtual_key_ex_w(0x41, 2, 0), u32::from(b'A'));
    }

    #[test]
    fn user32_dpi_awareness_contracts() {
        let _user32_test_guard = super::lock_user32_test();
        let resolve = |name: &str| {
            let Some(va) = crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name(name)) else {
                panic!("missing user32.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Alamat berasal dari `resolve_user32_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let set_ctx: extern "win64" fn(isize) -> i32 =
                core::mem::transmute(resolve("SetProcessDpiAwarenessContext"));
            assert_eq!(set_ctx(-4), 1);
            assert_eq!(set_ctx(-1), 1);
            assert_eq!(set_ctx(-5), 1);
            assert_eq!(set_ctx(0), 0);
            assert_eq!(set_ctx(-6), 0);

            let set_internal: extern "win64" fn(u32) -> i32 =
                core::mem::transmute(resolve("SetProcessDpiAwarenessInternal"));
            assert_eq!(set_internal(0), 0);
            assert_eq!(set_internal(2), 0);
            assert_eq!(
                set_internal(3),
                i32::from_ne_bytes(0x8007_0057u32.to_ne_bytes())
            );
        }
    }

    #[test]
    fn user32_get_class_info_ex_w_returns_registered_class_by_atom_and_name() {
        let _user32_test_guard = super::lock_user32_test();
        let reg_va = crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name("RegisterClassExW"))
            .unwrap_or_else(|| panic!("missing RegisterClassExW"));
        let get_va = crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name("GetClassInfoExW"))
            .unwrap_or_else(|| panic!("missing GetClassInfoExW"));
        let name: Vec<u16> = "ExtTestClass\0".encode_utf16().collect();
        let wc = crate::win32::user32::WndClassExWLayout {
            cb_size: 80,
            style: 0x0003,
            wnd_proc: 0x1_8427_6CE0,
            cls_extra: 4,
            wnd_extra: 8,
            instance: 0x1_4000_0000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: name.as_ptr(),
            icon_sm: 0,
        };
        // SAFETY: Alamat berasal dari `resolve_user32_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let reg_fn: extern "win64" fn(*const crate::win32::user32::WndClassExWLayout) -> u16 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(reg_va.as_u64()).unwrap_or(0),
                ));
            let get_fn: extern "win64" fn(
                u64,
                *const u16,
                *mut crate::win32::user32::WndClassExWLayout,
            ) -> i32 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(get_va.as_u64()).unwrap_or(0),
            ));
            let atom = reg_fn(&wc);
            assert_ne!(atom, 0);

            // Lookup by atom.
            let mut out = crate::win32::user32::WndClassExWLayout {
                cb_size: 80,
                ..core::mem::zeroed()
            };
            let atom_ptr = core::ptr::with_exposed_provenance::<u16>(usize::from(atom));
            assert_eq!(get_fn(0x1_4000_0000, atom_ptr, &mut out), 1);
            assert_eq!(out.wnd_proc, 0x1_8427_6CE0);
            assert_eq!(out.style, 0x0003);
            assert_eq!(out.cls_extra, 4);
            assert_eq!(out.wnd_extra, 8);
            assert_eq!(out.instance, 0x1_4000_0000);

            // Lookup by name (case-insensitive).
            let name_ci: Vec<u16> = "exttestclass\0".encode_utf16().collect();
            let mut out2 = crate::win32::user32::WndClassExWLayout {
                cb_size: 80,
                ..core::mem::zeroed()
            };
            assert_eq!(get_fn(0x1_4000_0000, name_ci.as_ptr(), &mut out2), 1);
            assert_eq!(out2.wnd_proc, 0x1_8427_6CE0);

            // Lookup missing class returns 0.
            let missing: Vec<u16> = "NoSuchExtTestClass\0".encode_utf16().collect();
            assert_eq!(get_fn(0x1_4000_0000, missing.as_ptr(), &mut out2), 0);
        }
    }

    #[test]
    fn user32_enum_display_settings_a_populates_devmode_a_156_and_validates_args() {
        let _user32_test_guard = super::lock_user32_test();
        assert_eq!(core::mem::size_of::<DevModeALayout>(), 156);
        let mut dm = DevModeALayout::zeroed();
        assert_eq!(
            user32_enum_display_settings_a(core::ptr::null(), u32::MAX, &mut dm),
            1
        );
        assert_eq!(dm.dm_size, 156);
        assert_eq!(dm.dm_bits_per_pel, 32);
        assert!(dm.dm_pels_width > 0);
        assert!(dm.dm_pels_height > 0);
        assert_eq!(dm.dm_display_frequency, 60);
        assert_eq!(
            user32_enum_display_settings_a(core::ptr::null(), 999, &mut dm),
            0
        );
        assert_eq!(
            user32_enum_display_settings_a(core::ptr::null(), u32::MAX, core::ptr::null_mut()),
            0
        );
        assert!(
            crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name("EnumDisplaySettingsA"))
                .is_some()
        );
    }

    #[test]
    fn user32_map_virtual_key_ex_a_matches_w_for_ascii_keys() {
        let _user32_test_guard = super::lock_user32_test();
        let Some(va) =
            crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name("MapVirtualKeyExA"))
        else {
            panic!("missing MapVirtualKeyExA");
        };
        // SAFETY: Alamat berasal dari `resolve_user32_symbol` ber-ABI `extern "win64"`.
        let map_a: extern "win64" fn(u32, u32, u64) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ))
        };
        assert_eq!(
            map_a(u32::from(b'A'), 0, 0),
            u32_map_virtual_key_ex_w(u32::from(b'A'), 0, 0)
        );
        assert_eq!(map_a(u32::from(b'A'), 2, 0), u32::from(b'A'));
        assert_eq!(map_a(0, 0, 0), 0);
    }

    #[test]
    fn user32_wsprintf_a_handles_zero_reg_and_stack_variadic_args() {
        let _user32_test_guard = super::lock_user32_test();
        let Some(va) = crate::win32::user32::resolve_user32_symbol(SymbolLookup::Name("wsprintfA"))
        else {
            panic!("missing wsprintfA");
        };
        let fn_ptr =
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0));
        // SAFETY: Trampoline `wsprintfA` menerima argumen variadik ABI Microsoft x64.
        unsafe {
            let f0: extern "win64" fn(*mut u8, *const u8) -> i32 = core::mem::transmute(fn_ptr);
            let f2: extern "win64" fn(*mut u8, *const u8, *const u8, i32) -> i32 =
                core::mem::transmute(fn_ptr);
            let f5: extern "win64" fn(*mut u8, *const u8, i32, i32, i32, i32, i32) -> i32 =
                core::mem::transmute(fn_ptr);

            let mut out = [0xAAu8; 1024];
            assert_eq!(f0(core::ptr::null_mut(), c"hello".as_ptr().cast::<u8>()), 0);
            assert_eq!(f0(out.as_mut_ptr(), c"hello".as_ptr().cast::<u8>()), 5);
            assert_eq!(&out[..6], b"hello\0");

            assert_eq!(
                f2(
                    out.as_mut_ptr(),
                    c"%s=%d".as_ptr().cast::<u8>(),
                    c"fps".as_ptr().cast::<u8>(),
                    60,
                ),
                6
            );
            assert_eq!(&out[..7], b"fps=60\0");

            assert_eq!(
                f5(
                    out.as_mut_ptr(),
                    c"%d-%d-%d-%d-%d".as_ptr().cast::<u8>(),
                    1,
                    2,
                    3,
                    4,
                    5,
                ),
                9
            );
            assert_eq!(&out[..10], b"1-2-3-4-5\0");

            let long_fmt = [b'x'; 1100];
            let mut long_fmt_nul = [0u8; 1101];
            long_fmt_nul[..1100].copy_from_slice(&long_fmt);
            let n = f0(out.as_mut_ptr(), long_fmt_nul.as_ptr());
            assert!(n <= 1023);
            assert_eq!(out[usize::try_from(n).unwrap_or(0)], 0);
        }
    }
