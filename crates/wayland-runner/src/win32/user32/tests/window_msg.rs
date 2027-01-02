// Copyright (c) budicuy by dolphin developer 2026
//! Unit test jendela, kelas, display/monitor, `SystemParametersInfo`, dan `SendMessageCallback`.

use super::*;

    use windows_runtime::symbols::GRAPHICS_BASE_SYMBOLS;

    #[test]
    fn user32_handles_null_invalid_destroyed_hwnd_and_rect_edges() {
        let _user32_test_guard = super::lock_user32_test();
        assert_eq!(user32_set_rect(core::ptr::null_mut(), 0, 0, 10, 10), 0);
        assert_eq!(user32_offset_rect(core::ptr::null_mut(), 1, 1), 0);
        assert_eq!(
            user32_adjust_window_rect_ex(core::ptr::null_mut(), 0, 0, 0),
            0
        );

        let mut rect = RectLayout {
            left: i32::MAX - 2,
            top: i32::MIN + 2,
            right: i32::MAX,
            bottom: i32::MIN + 10,
        };
        assert_eq!(user32_offset_rect(&mut rect, 100, -100), 1);
        assert_eq!(rect.left, i32::MAX);
        assert_eq!(rect.top, i32::MIN);

        assert_eq!(user32_is_window(0), 0);
        assert_eq!(user32_destroy_window(0xDEAD), 0);
        assert_eq!(user32_get_client_rect(0, &mut rect), 0);

        let class_name: [u16; 9] = [
            b'U' as u16,
            b'n' as u16,
            b'r' as u16,
            b'e' as u16,
            b'g' as u16,
            b'C' as u16,
            b'l' as u16,
            b's' as u16,
            0,
        ];
        assert_eq!(
            user32_create_window_ex_w(
                0,
                class_name.as_ptr(),
                core::ptr::null(),
                0,
                0,
                0,
                320,
                240,
                0,
                0,
                0,
                core::ptr::null_mut(),
            ),
            0
        );
    }

    #[test]
    fn user32_resolves_all_twenty_five_base_symbols() {
        let _user32_test_guard = super::lock_user32_test();
        let mut count = 0usize;
        for entry in &GRAPHICS_BASE_SYMBOLS {
            if entry.library == "user32.dll" {
                let resolved = resolve_user32_symbol(SymbolLookup::Name(entry.name));
                assert!(resolved.is_some(), "missing user32 symbol: {}", entry.name);
                count += 1;
            }
        }
        assert_eq!(count, 25);
    }

    #[test]
    fn user32_rejects_atom_in_register_class_and_handles_atom_in_create_window() {
        let _user32_test_guard = super::lock_user32_test();
        let atom_ptr = core::ptr::without_provenance::<u16>(1);
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: 0x1000,
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x2000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: atom_ptr,
            icon_sm: 0,
        };
        assert_eq!(user32_register_class_ex_w(&wc), 0);

        // Atom tak terdaftar harus gagal bersih tanpa SIGSEGV.
        let invalid_atom = core::ptr::without_provenance::<u16>(0xF001);
        assert_eq!(
            user32_create_window_ex_w(
                0,
                invalid_atom,
                core::ptr::null(),
                0,
                0,
                0,
                64,
                64,
                0,
                0,
                0,
                core::ptr::null_mut(),
            ),
            0
        );
    }

    #[test]
    fn user32_and_gdi32_resolve_every_ext_symbol() {
        let _user32_test_guard = super::lock_user32_test();
        let reg = SymbolRegistry::net_media();
        let mut u32_count = 0usize;
        let mut g32_count = 0usize;
        for entry in &windows_runtime::symbols::NET_MEDIA_SYMBOLS {
            if entry.library == "user32.dll" {
                assert!(
                    resolve_user32_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing user32 symbol: {}",
                    entry.name
                );
                u32_count += 1;
            } else if entry.library == "gdi32.dll" {
                assert!(
                    crate::win32::gdi32::resolve_gdi32_symbol(SymbolLookup::Name(entry.name))
                        .is_some(),
                    "missing gdi32 symbol: {}",
                    entry.name
                );
                g32_count += 1;
            }
        }
        let _ = reg;
        assert_eq!(u32_count, 136);
        assert_eq!(g32_count, 33);
    }

    extern "win64" fn reentrant_test_wndproc(
        hwnd: u64,
        msg: u32,
        wp: u64,
        _lp: i64,
    ) -> i64 {
        let tag = user32_get_window_long_ptr_w(hwnd, -21);
        if msg == 0x0401 {
            user32_post_quit_message(i32::try_from(wp).unwrap_or(0));
            return i64::from_ne_bytes(tag.to_ne_bytes());
        }
        0
    }

    #[test]
    fn user32_dispatch_message_invokes_wndproc_without_holding_lock_allowing_reentrant_get_window_long()
    {
        let _user32_test_guard = super::lock_user32_test();
        let cls_name: [u16; 9] = [
            b'R' as u16, b'e' as u16, b'e' as u16, b'n' as u16, b't' as u16, b'r' as u16,
            b'y' as u16, b'1' as u16, 0,
        ];
        let hwnd = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut name_vec = SmallVec::<[u16; 64]>::new();
            name_vec.extend_from_slice(&cls_name[..8]);
            let _ = g.registry.register_class(WindowClassRecord {
                class_name: name_vec.clone(),
                window_proc: u64::try_from((reentrant_test_wndproc as *const ()).addr()).unwrap_or(0),
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            });
            let rect = RectLayout {
                left: 0,
                top: 0,
                right: 64,
                bottom: 64,
            };
            let h = g.registry.create_window(
                &name_vec,
                &name_vec,
                0,
                0,
                rect,
                rect,
                0,
                0,
            );
            if let Some(hw) = h {
                let _ = g.registry.set_window_long(hw, -21, 0xCAFE_BABE);
                hw.0
            } else {
                0
            }
        };
        assert_ne!(hwnd, 0);
        // SendMessageW reentrant memanggil GetWindowLongPtrW + PostQuitMessage(7)
        assert_eq!(user32_send_message_w(hwnd, 0x0401, 7, 0), 0xCAFE_BABE);
        let mut msg = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut msg, 0, 0, 0, 1), 1);
        assert_eq!(msg.message, WM_QUIT);
        assert_eq!(msg.w_param, 7);
        // DispatchMessageW juga tidak deadlock
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.msg_queue.push(MsgLayout {
                hwnd,
                message: 0x0401,
                padding0: 0,
                w_param: 9,
                l_param: 0,
                time: 0,
                pt: PointLayout::default(),
                padding1: 0,
            });
        }
        let mut m2 = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut m2, hwnd, 0, 0, 1), 1);
        assert_eq!(user32_dispatch_message_w(&m2), 0xCAFE_BABE);
        let mut m3 = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut m3, 0, 0, 0, 1), 1);
        assert_eq!(m3.message, WM_QUIT);
        assert_eq!(m3.w_param, 9);
    }

    #[test]
    fn user32_register_class_w_and_destroy_window_clear_stale_focus() {
        let _user32_test_guard = super::lock_user32_test();
        let cls_name: [u16; 7] = [b'W' as u16, b'C' as u16, b'l' as u16, b's' as u16, b'1' as u16, b'W' as u16, 0];
        let wc = WndClassWLayout {
            style: 0,
            padding0: 0,
            wnd_proc: u64::try_from((reentrant_test_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
        };
        assert_ne!(user32_register_class_w(&wc), 0);
        let hwnd = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let mut nv = SmallVec::<[u16; 64]>::new();
            nv.extend_from_slice(&cls_name[..6]);
            assert!(g.registry.find_class(&nv).is_some());
            let r = RectLayout { left: 0, top: 0, right: 32, bottom: 32 };
            g.registry.create_window(&nv, &nv, 0, 0, r, r, 0, 0).map(|h| h.0).unwrap_or(0)
        };
        assert_ne!(hwnd, 0);
        let _ = user32_set_focus(hwnd);
        let _ = user32_set_foreground_window(hwnd);
        assert_eq!(user32_get_focus(), hwnd);
        assert_eq!(user32_destroy_window(hwnd), 1);
        assert_ne!(user32_get_focus(), hwnd);
        assert_ne!(user32_get_active_window(), hwnd);
    }

    #[test]
    fn user32_raw_input_mouse_and_clip_cursor_fallback_without_compositor_globals() {
        let _user32_test_guard = super::lock_user32_test();
        assert_eq!(core::mem::size_of::<RawInputHeaderLayout>(), 24);
        assert_eq!(core::mem::size_of::<RawMouseLayout>(), 24);
        assert_eq!(core::mem::size_of::<RawInputMouseLayout>(), 48);
        assert_eq!(core::mem::offset_of!(RawInputMouseLayout, mouse), 24);

        let dev = RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 2,
            dw_flags: 0,
            hwnd_target: 0,
        };
        assert_eq!(
            user32_register_raw_input_devices(&dev, 1, 16),
            1
        );

        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.raw_input_store.push_back((
                1,
                0,
                RawInputPacket::Mouse(RawMousePacket {
                    dx: 12,
                    dy: -7,
                    button_flags: 0,
                    button_data: 0,
                    time_ms: 42,
                }),
            ));
        }

        let mut raw = RawInputMouseLayout::default();
        let mut size = u32::try_from(core::mem::size_of::<RawInputMouseLayout>()).unwrap_or(0);
        let written = user32_get_raw_input_data(
            1,
            RID_INPUT,
            (&mut raw as *mut RawInputMouseLayout).cast::<u8>(),
            &mut size,
            24,
        );
        assert_eq!(written, 48);
        assert_eq!(raw.header.dw_type, RIM_TYPEMOUSE);
        assert_eq!(raw.mouse.us_flags, MOUSE_MOVE_RELATIVE);
        assert_eq!(raw.mouse.l_last_x, 12);
        assert_eq!(raw.mouse.l_last_y, -7);

        let clip = RectLayout {
            left: 10,
            top: 10,
            right: 200,
            bottom: 200,
        };
        assert_eq!(user32_clip_cursor(&clip), 1);
        assert_eq!(user32_clip_cursor(core::ptr::null()), 1);
        // Semantik Win32 ShowCursor: counter awal 0 (terlihat), FALSE -> -1 (tersembunyi), TRUE -> 0.
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.pointer_fsm = windows_runtime::input::input_fabric::PointerModeMachine::new();
        }
        assert_eq!(user32_show_cursor(0), -1);
        assert_eq!(user32_show_cursor(1), 0);

        // RID_HEADER mengembalikan 24 byte header mouse tanpa mengonsumsi antrean.
        let mut hdr = RawInputHeaderLayout {
            dw_type: 99,
            dw_size: 0,
            h_device: 0,
            w_param: 0,
        };
        let mut hdr_sz = 24u32;
        assert_eq!(
            user32_get_raw_input_data(
                1,
                0x1000_0005,
                (&mut hdr as *mut RawInputHeaderLayout).cast::<u8>(),
                &mut hdr_sz,
                24,
            ),
            24
        );
        assert_eq!(hdr.dw_type, RIM_TYPEMOUSE);
        assert_eq!(hdr.dw_size, 48);
    }

    #[test]
    fn user32_focus_loss_and_destroy_window_release_pointer_lock() {
        let _user32_test_guard = super::lock_user32_test();
        let mut state = User32State::new_for_test();
        let cls: SmallVec<[u16; 64]> = SmallVec::from_slice(&[b'L' as u16, b'k' as u16]);
        state.registry.register_class(WindowClassRecord {
            class_name: cls.clone(),
            window_proc: 0,
            instance: 0,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        });
        let r = RectLayout { left: 0, top: 0, right: 64, bottom: 64 };
        let Some(hwnd) = state.registry.create_window(&cls, &cls, 0, 0, r, r, 0, 0).map(|h| h.0)
        else {
            panic!("failed to create test window");
        };
        state.active_hwnd = hwnd;
        state.focus_hwnd = hwnd;
        state.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 32,
            top: 32,
            right: 32,
            bottom: 32,
        }));
        state.locked_hwnd = hwnd;

        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::FocusLost);
        assert_eq!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Free);
        assert_eq!(state.locked_hwnd, 0);

        state.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 32,
            top: 32,
            right: 32,
            bottom: 32,
        }));
        state.locked_hwnd = hwnd;
        release_pointer_lock_for_hwnd(&mut state, hwnd);
        assert_eq!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Free);
        assert_eq!(state.locked_hwnd, 0);
    }

    #[test]
    fn user32_peek_message_w_resolves_and_wsprintf_w_terminates() {
        let _user32_test_guard = super::lock_user32_test();
        assert!(resolve_user32_symbol(SymbolLookup::Name("PeekMessageW")).is_some());
        let mut src = [b'A' as u16; 600];
        src[599] = 0;
        let mut dst = [0x1111u16; 520];
        let written = user32_wsprintf_w(dst.as_mut_ptr(), src.as_ptr());
        assert_eq!(written, 511);
        assert_eq!(dst[511], 0);
    }

    #[test]
    fn user32_message_box_formats_title_and_text_and_returns_idok() {
        let _user32_test_guard = super::lock_user32_test();
        assert_eq!(
            format_message_box_line("Fatal", "Test body"),
            "[MSGBOX] \"Fatal\": \"Test body\""
        );
        let title = b"Title\0";
        let body = b"Body\0";
        assert_eq!(u32_message_box_a(0, body.as_ptr(), title.as_ptr(), 0), 1);
    }

    #[test]
    fn user32_enum_thread_windows_send_callback_and_wvsprintf_a() {
        let _user32_test_guard = super::lock_user32_test();
        for sym in ["EnumThreadWindows", "SendMessageCallbackW", "wvsprintfA"] {
            assert!(
                resolve_user32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing user32 sdk/crypto symbol: {sym}"
            );
        }
        let Some(va) = resolve_user32_symbol(SymbolLookup::Name("wvsprintfA")) else {
            panic!("missing wvsprintfA");
        };
        // SAFETY: Signature `wvsprintfA(LPSTR, LPCSTR, va_list) -> int`.
        let wvs: extern "win64" fn(*mut u8, *const u8, *const u64) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ))
        };
        let mut out = [0u8; 64];
        let label = c"ok";
        let args: [u64; 3] = [42, 0xAB, u64::try_from(label.as_ptr().addr()).unwrap_or(0)];
        let n = wvs(
            out.as_mut_ptr(),
            c"id=%d hex=%x str=%s".as_ptr().cast::<u8>(),
            args.as_ptr(),
        );
        assert_eq!(&out[..usize::try_from(n).unwrap_or(0)], b"id=42 hex=ab str=ok");
        assert_eq!(out[usize::try_from(n).unwrap_or(0)], 0);
    }

    #[test]
    fn user32_get_class_name_a_and_w_return_registered_class_name() {
        let _user32_test_guard = super::lock_user32_test();
        let Some(va_a) = resolve_user32_symbol(SymbolLookup::Name("GetClassNameA")) else {
            panic!("missing user32.dll!GetClassNameA");
        };
        let Some(va_w) = resolve_user32_symbol(SymbolLookup::Name("GetClassNameW")) else {
            panic!("missing user32.dll!GetClassNameW");
        };
        // SAFETY: Signature `GetClassNameA/W(HWND, LPSTR/LPWSTR, int) -> int`.
        let get_a: extern "win64" fn(u64, *mut u8, i32) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va_a.as_u64()).unwrap_or(0),
            ))
        };
        // SAFETY: Signature `GetClassNameW(HWND, LPWSTR, int) -> int`.
        let get_w: extern "win64" fn(u64, *mut u16, i32) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va_w.as_u64()).unwrap_or(0),
            ))
        };
        let cls_w: [u16; 9] = [
            b'T' as u16, b'e' as u16, b's' as u16, b't' as u16, b'C' as u16, b'l' as u16,
            b's' as u16, b'1' as u16, 0,
        ];
        let rect = RectLayout {
            left: 0,
            top: 0,
            right: 100,
            bottom: 100,
        };
        let hwnd = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let _atom = g.registry.register_class(WindowClassRecord {
                class_name: SmallVec::from_slice(&cls_w[..8]),
                window_proc: 0,
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            });
            let Some(hwnd) = g
                .registry
                .create_window(&cls_w[..8], &[], 0, 0, rect, rect, 0, 0)
            else {
                panic!("create window failed");
            };
            hwnd.0
        };
        let mut buf_a = [0xFFu8; 16];
        assert_eq!(get_a(hwnd, buf_a.as_mut_ptr(), 16), 8);
        assert_eq!(&buf_a[..9], b"TestCls1\0");

        let mut buf_w = [0xFFFFu16; 16];
        assert_eq!(get_w(hwnd, buf_w.as_mut_ptr(), 16), 8);
        assert_eq!(&buf_w[..9], &cls_w);

        let mut small_a = [0xFFu8; 5];
        assert_eq!(get_a(hwnd, small_a.as_mut_ptr(), 5), 4);
        assert_eq!(&small_a, b"Test\0");

        let mut small_w = [0xFFFFu16; 5];
        assert_eq!(get_w(hwnd, small_w.as_mut_ptr(), 5), 4);
        assert_eq!(
            &small_w[..5],
            &[b'T' as u16, b'e' as u16, b's' as u16, b't' as u16, 0]
        );
        assert_eq!(get_a(0, small_a.as_mut_ptr(), 5), 0);
        assert_eq!(get_w(0, small_w.as_mut_ptr(), 5), 0);
        assert_eq!(get_a(hwnd, core::ptr::null_mut(), 5), 0);
        assert_eq!(get_a(hwnd, small_a.as_mut_ptr(), 0), 0);

        let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let _ = g.registry.destroy_window(WindowHandle(hwnd));
    }

    #[test]
    fn user32_system_parameters_info_w_populates_non_client_metrics() {
        let _user32_test_guard = super::lock_user32_test();
        let mut ncm = [0xAAu8; 504];
        assert_eq!(user32_system_parameters_info_w(0x0029, 504, ncm.as_mut_ptr(), 0), 1);
        assert_eq!(u32::from_le_bytes([ncm[0], ncm[1], ncm[2], ncm[3]]), 504);
        // lfMessageFont starts at offset 408: lfHeight=-12, lfWeight=400, face="DejaVu Sans".
        assert_eq!(i32::from_le_bytes([ncm[408], ncm[409], ncm[410], ncm[411]]), -12);
        assert_eq!(i32::from_le_bytes([ncm[424], ncm[425], ncm[426], ncm[427]]), 400);
        let first_ch = u16::from_le_bytes([ncm[436], ncm[437]]);
        assert_eq!(first_ch, b'D' as u16);
    }

    #[test]
    fn user32_system_parameters_info_w_enables_font_smoothing() {
        let _user32_test_guard = super::lock_user32_test();
        let mut enabled: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(0x004A, 0, core::ptr::from_mut(&mut enabled).cast(), 0),
            1
        );
        assert_eq!(enabled, 1, "SPI_GETFONTSMOOTHING must report TRUE");

        let mut smooth_type: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(
                0x200A,
                0,
                core::ptr::from_mut(&mut smooth_type).cast(),
                0
            ),
            1
        );
        assert_eq!(smooth_type, 1, "SPI_GETFONTSMOOTHINGTYPE must report FE_FONTSMOOTHINGSTANDARD");

        let mut contrast: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(
                0x200C,
                0,
                core::ptr::from_mut(&mut contrast).cast(),
                0
            ),
            1
        );
        assert_eq!(contrast, 1200, "SPI_GETFONTSMOOTHINGCONTRAST must report 1200");

        let mut orientation: u32 = 0;
        assert_eq!(
            user32_system_parameters_info_w(
                0x2012,
                0,
                core::ptr::from_mut(&mut orientation).cast(),
                0
            ),
            1
        );
        assert_eq!(
            orientation, 1,
            "SPI_GETFONTSMOOTHINGORIENTATION must report FE_FONTSMOOTHINGORIENTATIONRGB"
        );

        // Null pointer must remain safe.
        assert_eq!(user32_system_parameters_info_w(0x004A, 0, core::ptr::null_mut(), 0), 0);
    }

    #[test]
    fn user32_post_message_queue_status_load_cursor_and_all_11_symbols_resolve() {
        let _user32_test_guard = super::lock_user32_test();
        for sym in [
            "CreateWindowExA",
            "GetClassInfoW",
            "GetQueueStatus",
            "InvalidateRect",
            "LoadCursorW",
            "MsgWaitForMultipleObjectsEx",
            "PostMessageW",
            "SendInput",
            "SetProcessDPIAware",
            "UnregisterClassA",
            "WindowFromDC",
        ] {
            assert!(
                resolve_user32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing user32 compat symbol: {sym}"
            );
        }
        let cursor = user32_load_cursor_w(0, 32512);
        assert_ne!(cursor, 0);
        assert_eq!(user32_set_process_dpi_aware(), 1);
        assert_eq!(user32_post_message_w(0x100, 0x0401, 7, 9), 1);
        assert_ne!(user32_get_queue_status(0xFFFF) & 0x0008, 0);
        let mut msg = MsgLayout::default();
        assert_eq!(peek_message_inner(&mut msg, 0x100, 0x0401, 0x0401, 1), 1);
        assert_eq!(msg.message, 0x0401);
        assert_eq!(msg.w_param, 7);
        assert_eq!(msg.l_param, 9);

        // Finding #5: MsgWaitForMultipleObjectsEx memeriksa msg_queue juga saat count > 0,
        // dan tidak busy-spin saat queue kosong dengan INFINITE timeout.
        assert_eq!(user32_post_message_w(0x100, 0x0402, 1, 2), 1);
        let dummy_handle = 0x10u64;
        assert_eq!(
            user32_msg_wait_for_multiple_objects_ex(1, &dummy_handle, 0, 0xFFFF, 0),
            1 // WAIT_OBJECT_0 + count (1)
        );
        let mut drained = MsgLayout::default();
        assert_eq!(peek_message_inner(&mut drained, 0x100, 0x0402, 0x0402, 1), 1);
        let t0 = std::time::Instant::now();
        assert_eq!(
            user32_msg_wait_for_multiple_objects_ex(0, core::ptr::null(), u32::MAX, 0xFFFF, 0),
            0x0000_0102
        );
        assert!(
            t0.elapsed() >= std::time::Duration::from_millis(5),
            "expected bounded sleep instead of busy-spin on INFINITE"
        );
    }

    #[test]
    fn user32_wvsprintf_a_parses_width_precision_long_and_pointer_modifiers() {
        let _user32_test_guard = super::lock_user32_test();
        let mut out = [0u8; 128];
        let text = c"abcdef";
        let args: [u64; 5] = [
            0xAB,
            (-7i64).cast_unsigned(),
            u64::try_from(text.as_ptr().addr()).unwrap_or(0),
            0x1234_5678,
            0x1_0000_0001,
        ];
        let n = user32_wvsprintf_a(
            out.as_mut_ptr(),
            c"%08x %ld %.3s %p %% %I64x".as_ptr().cast::<u8>(),
            args.as_ptr(),
        );
        let written = usize::try_from(n).unwrap_or(0);
        assert_eq!(
            core::str::from_utf8(&out[..written]),
            Ok("000000ab -7 abc 0000000012345678 % 100000001")
        );
        assert_eq!(out[written], 0);
    }

    #[test]
    fn user32_enum_display_settings_w_stops_enumeration_past_mode_zero() {
        let _user32_test_guard = super::lock_user32_test();
        // SAFETY: `DevModeWLayout` hanya berisi array dan integer primitif yang valid diinisialisasi nol.
        let mut dm: DevModeWLayout = unsafe { core::mem::zeroed() };
        assert_eq!(user32_enum_display_settings_w(core::ptr::null(), 0, &mut dm), 1);
        assert!(dm.dm_pels_width > 0 && dm.dm_pels_height > 0);
        assert_eq!(
            user32_enum_display_settings_w(core::ptr::null(), u32::MAX, &mut dm),
            1
        );
        assert_eq!(
            user32_enum_display_settings_w(core::ptr::null(), u32::MAX - 1, &mut dm),
            1
        );
        assert_eq!(user32_enum_display_settings_w(core::ptr::null(), 1, &mut dm), 0);
        assert_eq!(user32_enum_display_settings_w(core::ptr::null(), 2, &mut dm), 0);
    }

    #[test]
    fn user32_display_devices_monitor_info_ex_window_placement_and_message_only_isolation() {
        let _user32_test_guard = super::lock_user32_test();
        // 1. GetMonitorInfoW (MONITORINFOEXW, cbSize=104) dan GetMonitorInfoA (MONITORINFOEXA, cbSize=72) menulis `\\.\DISPLAY1`.
        let mut miw = [0u8; 104];
        miw[0..4].copy_from_slice(&104u32.to_le_bytes());
        assert_eq!(
            user32_get_monitor_info_w(PRIMARY_MONITOR_HANDLE, miw.as_mut_ptr().cast::<MonitorInfoLayout>()),
            1
        );
        let dev_w: Vec<u16> = miw[40..66]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        assert_eq!(String::from_utf16_lossy(&dev_w), r"\\.\DISPLAY1");

        let mut mia = [0u8; 72];
        mia[0..4].copy_from_slice(&72u32.to_le_bytes());
        assert_eq!(
            user32_get_monitor_info_a(PRIMARY_MONITOR_HANDLE, mia.as_mut_ptr().cast::<MonitorInfoLayout>()),
            1
        );
        assert_eq!(&mia[40..53], b"\\\\.\\DISPLAY1\0");

        // 2. EnumDisplayDevicesA & EnumDisplayDevicesW mengembalikan adapter & monitor index 0 dan 0 untuk index > 0.
        let mut dda = DisplayDeviceALayout {
            cb: 424,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_a(core::ptr::null(), 0, &mut dda, 0), 1);
        assert_eq!(&dda.device_name[..13], b"\\\\.\\DISPLAY1\0");
        assert_eq!(dda.state_flags, 0x0000_0005);
        assert_eq!(user32_enum_display_devices_a(core::ptr::null(), 1, &mut dda, 0), 0);
        assert_eq!(
            user32_enum_display_devices_a(c"\\\\.\\DISPLAY1".as_ptr().cast::<u8>(), 0, &mut dda, 0),
            1
        );
        assert_eq!(&dda.device_name[..22], b"\\\\.\\DISPLAY1\\Monitor0\0");

        let mut ddw = DisplayDeviceWLayout {
            cb: 840,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_w(core::ptr::null(), 0, &mut ddw, 0), 1);
        assert_eq!(ddw.state_flags, 0x0000_0005);
        assert_eq!(user32_enum_display_devices_w(core::ptr::null(), 1, &mut ddw, 0), 0);

        // 3. Message-only window & hidden 1x1 window tidak menimpa GetForegroundWindow, tetap menerima WM_CREATE,
        //    serta GetWindowPlacement + ShowWindow mengirim WM_SHOWWINDOW/WM_SIZE/WM_ACTIVATEAPP/WM_ACTIVATE/WM_SETFOCUS.
        static SEEN_MSGS: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
        extern "win64" fn tracking_wndproc(_hwnd: u64, msg: u32, _wp: u64, _lp: i64) -> i64 {
            SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
            0
        }
        SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let cls_name: Vec<u16> = "M5DispTestCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((tracking_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);

        // Buat hidden 1x1 window: tidak perlu Wayland surface, tetap memanggil WM_CREATE (0x0001).
        let hidden_hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0, // tanpa WS_VISIBLE
            10,
            20,
            1,
            1,
            0,
            0,
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(hidden_hwnd, 0);
        assert!(SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).contains(&0x0001));

        // GetWindowPlacement mengisi length=44, show_cmd=1, dan rc_normal_position.
        let mut wp = WindowPlacementLayout {
            length: 44,
            ..Default::default()
        };
        assert_eq!(user32_get_window_placement(hidden_hwnd, &mut wp), 1);
        assert_eq!(wp.show_cmd, 1);
        assert_eq!(wp.rc_normal_position.left, 10);
        assert_eq!(wp.rc_normal_position.top, 20);
        assert_eq!(user32_get_window_placement(0, &mut wp), 0);

        // ShowWindow(SW_SHOW) pada jendela tersembunyi mengembalikan 0 (sebelumnya hidden), lalu 1 saat sudah visible.
        SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert_eq!(user32_show_window(hidden_hwnd, 5), 0);
        assert_eq!(user32_show_window(hidden_hwnd, 5), 1);
        assert_eq!(user32_get_foreground_window(), hidden_hwnd);
        {
            let seen = SEEN_MSGS.lock().unwrap_or_else(|e| e.into_inner());
            for expected in [0x0018u32, 0x0005, 0x001C, 0x0006, 0x0007] {
                assert!(seen.contains(&expected), "missing msg 0x{expected:04x} in {seen:?}");
            }
        }

        // Message-only window (parent = HWND_MESSAGE = -3) tidak boleh mencuri foreground window!
        let msg_only_hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0x1000_0000,
            0,
            0,
            64,
            64,
            0xFFFF_FFFF_FFFF_FFFDu64,
            0,
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(msg_only_hwnd, 0);
        assert_eq!(user32_get_foreground_window(), hidden_hwnd);
        // ShowWindow pada message-only window juga tidak boleh mencuri foreground window.
        assert_eq!(user32_show_window(msg_only_hwnd, 5), 1);
        assert_eq!(user32_get_foreground_window(), hidden_hwnd);

        // Validasi batas ukuran `cb_size`/`cb` & nama perangkat tidak dikenal pada Monitor/Display API.
        let mut short_mi = MonitorInfoLayout {
            cb_size: 20,
            ..Default::default()
        };
        assert_eq!(user32_get_monitor_info_w(PRIMARY_MONITOR_HANDLE, &mut short_mi), 0);
        assert_eq!(user32_get_monitor_info_a(PRIMARY_MONITOR_HANDLE, &mut short_mi), 0);
        let mut short_dda = DisplayDeviceALayout {
            cb: 100,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_a(core::ptr::null(), 0, &mut short_dda, 0), 0);
        let mut ok_dda = DisplayDeviceALayout {
            cb: 424,
            ..Default::default()
        };
        assert_eq!(
            user32_enum_display_devices_a(c"\\\\.\\DISPLAY99".as_ptr().cast::<u8>(), 0, &mut ok_dda, 0),
            0
        );
        let mut short_ddw = DisplayDeviceWLayout {
            cb: 100,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_w(core::ptr::null(), 0, &mut short_ddw, 0), 0);
        let bad_disp_w: Vec<u16> = "\\\\.\\DISPLAY99\0".encode_utf16().collect();
        let mut ok_ddw = DisplayDeviceWLayout {
            cb: 840,
            ..Default::default()
        };
        assert_eq!(user32_enum_display_devices_w(bad_disp_w.as_ptr(), 0, &mut ok_ddw, 0), 0);

        assert_eq!(user32_destroy_window(msg_only_hwnd), 1);
        assert_eq!(user32_destroy_window(hidden_hwnd), 1);
    }

    #[test]
    fn user32_def_window_proc_w_destroys_window_on_wm_close_and_sc_close() {
        let _user32_test_guard = super::lock_user32_test();
        let cls_w: [u16; 12] = [
            b'C' as u16, b'l' as u16, b'o' as u16, b's' as u16, b'e' as u16, b'T' as u16,
            b'e' as u16, b's' as u16, b't' as u16, b'C' as u16, b'l' as u16, 0,
        ];
        let rect = RectLayout {
            left: 0,
            top: 0,
            right: 200,
            bottom: 120,
        };
        let make_hwnd = || {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            let _ = g.registry.register_class(WindowClassRecord {
                class_name: SmallVec::from_slice(&cls_w[..11]),
                window_proc: 0,
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            });
            g.registry
                .create_window(&cls_w[..11], &[], 0, 0, rect, rect, 0, 0)
                .map_or(0, |h| h.0)
        };

        let h1 = make_hwnd();
        assert_ne!(h1, 0);
        assert_eq!(user32_is_window(h1), 1);
        assert_eq!(user32_def_window_proc_w(h1, 0x0010 /* WM_CLOSE */, 0, 0), 0);
        assert_eq!(user32_is_window(h1), 0, "WM_CLOSE must destroy window");

        let h2 = make_hwnd();
        assert_ne!(h2, 0);
        assert_eq!(user32_is_window(h2), 1);
        assert_eq!(
            user32_def_window_proc_w(h2, 0x0112 /* WM_SYSCOMMAND */, 0xF060 /* SC_CLOSE */, 0),
            0
        );
        assert_eq!(user32_is_window(h2), 0, "SC_CLOSE must close/destroy window");
    }

    #[test]
    fn user32_skips_eager_toplevel_for_popup_tool_layered_and_noactivate() {
        let _user32_test_guard = super::lock_user32_test();
        assert!(!should_skip_eager_toplevel(0x10CF_0000, 0));
        assert!(should_skip_eager_toplevel(0x9000_0000, 0));
        assert!(should_skip_eager_toplevel(0x1000_0000, 0x0000_0080));
        assert!(should_skip_eager_toplevel(0x1000_0000, 0x0008_0000));
        assert!(should_skip_eager_toplevel(0x1000_0000, 0x0800_0000));
    }

    #[test]
    fn user32_destroy_window_cleans_up_prop_store_and_dc_clip_entries() {
        let _user32_test_guard = super::lock_user32_test();
        let make_win = |cls: &str| -> u64 {
            let cls_w: Vec<u16> = cls.encode_utf16().chain(core::iter::once(0)).collect();
            let wc = WndClassExWLayout {
                cb_size: 80,
                style: 0,
                wnd_proc: 0,
                cls_extra: 0,
                wnd_extra: 0,
                instance: 0x2000,
                icon: 0,
                cursor: 0,
                background: 0,
                menu_name: core::ptr::null(),
                class_name: cls_w.as_ptr(),
                icon_sm: 0,
            };
            assert_ne!(user32_register_class_ex_w(&wc), 0);
            let hwnd = user32_create_window_ex_w(
                0,
                cls_w.as_ptr(),
                core::ptr::null(),
                0,
                0,
                0,
                120,
                80,
                0,
                0,
                0x2000,
                core::ptr::null_mut(),
            );
            assert_ne!(hwnd, 0);
            hwnd
        };
        let hwnd_a = make_win("PropClipWinA");
        let hwnd_b = make_win("PropClipWinB");
        let key: Vec<u16> = "TestPropKey\0".encode_utf16().collect();
        assert_eq!(stubs::u32_set_prop_w(hwnd_a, key.as_ptr(), 0x1111), 1);
        assert_eq!(stubs::u32_set_prop_w(hwnd_b, key.as_ptr(), 0x2222), 1);

        let hdc_a = message_pump::user32_get_dc(hwnd_a);
        let hdc_b = message_pump::user32_get_dc(hwnd_b);
        crate::win32::gdi32::insert_dc_clip_for_test(hdc_a);
        crate::win32::gdi32::insert_dc_clip_for_test(hdc_b);

        // 1. ReleaseDC membersihkan dc_clip_table untuk hdc_b saja.
        assert_eq!(message_pump::user32_release_dc(hwnd_b, hdc_b), 1);
        assert!(!crate::win32::gdi32::dc_clip_contains_for_test(hdc_b));
        assert!(crate::win32::gdi32::dc_clip_contains_for_test(hdc_a));

        // 2. DestroyWindow(hwnd_a) membersihkan prop_store & dc_clip_table milik hwnd_a tanpa mengganggu hwnd_b.
        assert_eq!(window::user32_destroy_window(hwnd_a), 1);
        assert_eq!(stubs::u32_get_prop_w(hwnd_a, key.as_ptr()), 0);
        assert_eq!(stubs::u32_get_prop_w(hwnd_b, key.as_ptr()), 0x2222);
        assert!(!crate::win32::gdi32::dc_clip_contains_for_test(hdc_a));

        // 3. Eviksi MAX_TRACKED_DCS pada user32_get_dc membersihkan dc_clip_table milik DC tertua.
        let hdc_oldest = message_pump::user32_get_dc(hwnd_b);
        crate::win32::gdi32::insert_dc_clip_for_test(hdc_oldest);
        for _ in 0..MAX_TRACKED_DCS {
            let _ = message_pump::user32_get_dc(hwnd_b);
        }
        assert!(!crate::win32::gdi32::dc_clip_contains_for_test(hdc_oldest));
        assert_eq!(window::user32_destroy_window(hwnd_b), 1);
    }

    #[test]
    fn user32_release_dc_and_destroy_window_preserve_memory_dc_clip() {
        let _user32_test_guard = super::lock_user32_test();
        let mem_dc: u64 = 0x0040_0001; // Basis `gdi32::NEXT_DC` untuk `CreateCompatibleDC`.
        let cls_w: Vec<u16> = "MemDcSafeWin\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: 0,
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x2000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_w.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);
        let hwnd = user32_create_window_ex_w(
            0, cls_w.as_ptr(), core::ptr::null(), 0, 0, 0, 120, 80, 0, 0, 0x2000, core::ptr::null_mut(),
        );
        assert_ne!(hwnd, 0);

        crate::win32::gdi32::insert_dc_clip_for_test(mem_dc);
        let win_dc = message_pump::user32_get_dc(hwnd);
        assert_ne!(win_dc, mem_dc, "window DC handle range must not collide with gdi32::NEXT_DC");
        assert_eq!(message_pump::user32_release_dc(hwnd, mem_dc), 1);
        assert!(
            crate::win32::gdi32::dc_clip_contains_for_test(mem_dc),
            "ReleaseDC on an untracked memory DC must not wipe its clip region"
        );
        assert_eq!(message_pump::user32_release_dc(hwnd, win_dc), 1);
        assert_eq!(window::user32_destroy_window(hwnd), 1);
        assert!(crate::win32::gdi32::dc_clip_contains_for_test(mem_dc));
        crate::win32::gdi32::delete_dc_clip(mem_dc);
    }
