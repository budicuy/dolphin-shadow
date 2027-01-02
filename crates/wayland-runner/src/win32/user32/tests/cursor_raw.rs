// Copyright (c) budicuy by dolphin developer 2026
//! Unit test clipboard, kursor kustom/sistem, drag, Raw Input, dan hotplug gamepad.

use super::*;

    #[test]
    fn user32_focus_lost_synthesizes_keyup_for_held_modifiers_and_focus_gained_restores() {
        let _user32_test_guard = super::lock_user32_test();
        let mut state = User32State::new_for_test();
        let cls: smallvec::SmallVec<[u16; 64]> =
            "FocusKeyClass".encode_utf16().collect();
        let _ = state.registry.register_class(WindowClassRecord {
            class_name: cls.clone(),
            window_proc: 0,
            instance: 0,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        });
        let r = RectLayout { left: 0, top: 0, right: 640, bottom: 480 };
        let Some(hwnd) = state.registry.create_window(&cls, &cls, 0, 0, r, r, 0, 0).map(|h| h.0)
        else {
            panic!("failed to create test window");
        };
        state.active_hwnd = hwnd;
        state.focus_hwnd = hwnd;
        state.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 320,
            top: 240,
            right: 320,
            bottom: 240,
        }));
        state.locked_hwnd = hwnd;

        // Tekan Alt (56), Ctrl (29), dan 'a' (30).
        apply_wayland_event_to_state(
            &mut state,
            hwnd,
            WaylandInputEvent::Key {
                key: 56,
                pressed: true,
                time_ms: 10,
                key_text: XkbKeyText::NoChar,
            },
        );
        apply_wayland_event_to_state(
            &mut state,
            hwnd,
            WaylandInputEvent::Key {
                key: 29,
                pressed: true,
                time_ms: 11,
                key_text: XkbKeyText::NoChar,
            },
        );
        apply_wayland_event_to_state(
            &mut state,
            hwnd,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 12,
                key_text: XkbKeyText::NoChar,
            },
        );
        while state.msg_queue.peek(0, 0, 0, 1).is_some() {}

        // Sesuai desain §6.1.1: PointerLeave tidak menghapus lock/clip maupun status tombol keyboard.
        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::PointerLeave);
        assert!(matches!(
            state.hub.pointer_fsm.mode(),
            PointerConstraintMode::Locked(_)
        ));
        assert!(state.modifiers.alt && state.modifiers.ctrl);

        // FocusLost (on_kbd_leave) WAJIB menyintesis WM_KEYUP untuk VK_MENU, VK_CONTROL, dan 'A'
        // agar ZFGameBrowser tidak pernah menyimpan modifier macet setelah Alt+Tab.
        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::FocusLost);
        let mut keyups = Vec::new();
        let mut saw_killfocus = false;
        while let Some(m) = state.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_KEYUP {
                keyups.push(m.w_param);
            }
            if m.message == WM_KILLFOCUS {
                saw_killfocus = true;
            }
        }
        assert!(
            keyups.contains(&0x12),
            "FocusLost must synthesize WM_KEYUP for held VK_MENU (0x12): {keyups:?}"
        );
        assert!(
            keyups.contains(&0x11),
            "FocusLost must synthesize WM_KEYUP for held VK_CONTROL (0x11): {keyups:?}"
        );
        assert!(
            keyups.contains(&u64::from(b'A')),
            "FocusLost must synthesize WM_KEYUP for held 'A': {keyups:?}"
        );
        assert!(saw_killfocus, "FocusLost must send WM_KILLFOCUS (0x0008)");
        assert!(!state.modifiers.alt && !state.modifiers.ctrl);
        assert_eq!(state.hub.pointer_fsm.mode(), PointerConstraintMode::Free);

        // FocusGained (on_kbd_enter) memulihkan WM_ACTIVATEAPP/WM_ACTIVATE/WM_SETFOCUS.
        apply_wayland_event_to_state(&mut state, hwnd, WaylandInputEvent::FocusGained);
        let mut saw_setfocus = false;
        while let Some(m) = state.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_SETFOCUS {
                saw_setfocus = true;
            }
        }
        assert!(saw_setfocus, "FocusGained must send WM_SETFOCUS");
    }

    #[test]
    fn user32_clipboard_roundtrip_unicode_ansi_and_cross_process_ipc_file() {
        let _user32_test_guard = super::lock_user32_test();
        let Some(open_va) = resolve_user32_symbol(SymbolLookup::Name("OpenClipboard")) else {
            panic!("OpenClipboard must resolve");
        };
        let Some(close_va) = resolve_user32_symbol(SymbolLookup::Name("CloseClipboard")) else {
            panic!("CloseClipboard must resolve");
        };
        let Some(empty_va) = resolve_user32_symbol(SymbolLookup::Name("EmptyClipboard")) else {
            panic!("EmptyClipboard must resolve");
        };
        let Some(avail_va) = resolve_user32_symbol(SymbolLookup::Name("IsClipboardFormatAvailable"))
        else {
            panic!("IsClipboardFormatAvailable must resolve");
        };
        let Some(get_va) = resolve_user32_symbol(SymbolLookup::Name("GetClipboardData")) else {
            panic!("GetClipboardData must resolve");
        };
        let Some(set_va) = resolve_user32_symbol(SymbolLookup::Name("SetClipboardData")) else {
            panic!("SetClipboardData must resolve");
        };
        let Some(seq_va) = resolve_user32_symbol(SymbolLookup::Name("GetClipboardSequenceNumber"))
        else {
            panic!("GetClipboardSequenceNumber must resolve");
        };
        // SAFETY: Seluruh alamat berasal dari resolver `user32.dll` ber-ABI `extern "win64"`.
        let (open_cb, close_cb, empty_cb, is_avail, get_cb, set_cb, get_seq) = unsafe {
            (
                core::mem::transmute::<*const (), extern "win64" fn(u64) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(open_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(close_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(empty_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u32) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(avail_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u32) -> u64>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(get_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u32, u64) -> u64>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(set_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> u32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(seq_va.as_u64()).unwrap_or(0),
                    ),
                ),
            )
        };

        let tmp_ipc = std::env::temp_dir().join(format!(
            "win64_cb_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_ipc);
        assert!(std::fs::create_dir_all(&tmp_ipc).is_ok());
        let prev_ipc = linux_host::ipc::namespace::active_ipc_root();
        linux_host::ipc::namespace::set_active_ipc_root(tmp_ipc.to_string_lossy().as_bytes());

        assert_eq!(open_cb(0), 1, "OpenClipboard must succeed");
        assert_eq!(empty_cb(), 1);
        assert_eq!(is_avail(13), 0);
        assert_eq!(close_cb(), 1);

        // Simulasi proses induk Wayland menulis teks clipboard ke namespace IPC bersama.
        assert!(std::fs::write(tmp_ipc.join("clipboard.utf8"), "482910").is_ok());
        assert!(get_seq() > 0, "GetClipboardSequenceNumber must be non-zero after update");
        assert_eq!(is_avail(13), 1, "CF_UNICODETEXT must be available");
        assert_eq!(is_avail(1), 1, "CF_TEXT must be available");
        assert_eq!(open_cb(0), 1);
        let h_uni = get_cb(13);
        assert_ne!(h_uni, 0, "GetClipboardData(CF_UNICODETEXT) must return non-null buffer");
        let uni_ptr =
            core::ptr::with_exposed_provenance::<u16>(usize::try_from(h_uni).unwrap_or(0));
        let got_uni = read_wide_cstr(uni_ptr, 64);
        assert_eq!(String::from_utf16_lossy(&got_uni), "482910");

        let h_ansi = get_cb(1);
        assert_ne!(h_ansi, 0);
        let ansi_ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(h_ansi).unwrap_or(0));
        assert_eq!(read_ansi_lossy(ansi_ptr, 64), "482910");

        // SetClipboardData(CF_UNICODETEXT) memperbarui clipboard + file IPC.
        let mut new_w = windows_runtime::utf8_to_utf16le("991234");
        new_w.push(0);
        let new_ptr = u64::try_from(new_w.as_ptr().addr()).unwrap_or(0);
        assert_eq!(empty_cb(), 1);
        assert_eq!(set_cb(13, new_ptr), new_ptr);
        assert_eq!(close_cb(), 1);
        assert_eq!(
            std::fs::read_to_string(tmp_ipc.join("clipboard.utf8")).ok().as_deref(),
            Some("991234")
        );

        // Error/boundary: format tak didukung -> 0, EmptyClipboard mengosongkan.
        assert_eq!(is_avail(9999), 0);
        assert_eq!(open_cb(0), 1);
        assert_eq!(get_cb(9999), 0);
        assert_eq!(empty_cb(), 1);
        assert_eq!(close_cb(), 1);
        assert_eq!(is_avail(13), 0);

        linux_host::ipc::namespace::set_active_ipc_root(&prev_ipc);
        let _ = std::fs::remove_dir_all(&tmp_ipc);
    }

    #[test]
    fn user32_cursor_visibility_tracks_win32_zero_base_show_set_and_clip() {
        let _user32_test_guard = super::lock_user32_test();
        let mut st = User32State::new_empty();
        // Semantik Win32: counter awal = 0 (terlihat); satu ShowCursor(FALSE) -> -1 (tersembunyi).
        assert_eq!(st.hub.pointer_fsm.cursor_display_count(), 0);
        assert!(!should_hide_wayland_cursor(&st));

        assert_eq!(st.hub.pointer_fsm.show_cursor(false), -1);
        assert!(should_hide_wayland_cursor(&st));

        assert_eq!(st.hub.pointer_fsm.show_cursor(true), 0);
        st.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 100,
            top: 100,
            right: 100,
            bottom: 100,
        }));
        assert!(should_hide_wayland_cursor(&st));

        st.hub.pointer_fsm.set_clip_cursor(None);
        let _ = st.hub.pointer_fsm.set_cursor(0);
        assert!(should_hide_wayland_cursor(&st));

        let _ = st.hub.pointer_fsm.set_cursor(DEFAULT_CURSOR_HANDLE);
        assert!(!should_hide_wayland_cursor(&st));

        // LoadCursorA harus mengembalikan handle non-nol (sama seperti LoadCursorW).
        let load_a = resolve_user32_symbol(SymbolLookup::Name("LoadCursorA"));
        assert!(load_a.is_some());
        assert_ne!(user32_load_cursor_w(0, 32512), 0);

        // SetCursor(0) mengembalikan handle sebelumnya dan menyembunyikan kursor.
        let prev = user32_set_cursor(0);
        assert_ne!(prev, 0);
        assert_eq!(user32_get_cursor(), 0);
        assert_eq!(user32_set_cursor(DEFAULT_CURSOR_HANDLE), 0);
        assert_eq!(user32_get_cursor(), DEFAULT_CURSOR_HANDLE);

        // CreateIconIndirect dengan ICONINFO valid mengembalikan handle non-nol dan tetap valid setelah DeleteObject.
        let px_2x2 = [255u8; 2 * 2 * 4];
        let hbm = crate::win32::gdi32::bitmap_dib::create_bitmap(2, -2, 1, 32, px_2x2.as_ptr());
        let icon_info = windows_runtime::input::cursor_bitmap::IconInfoLayout {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            pad0: 0,
            hbm_mask: 0,
            hbm_color: hbm,
        };
        let icon = user32_create_icon_indirect(core::ptr::from_ref(&icon_info).cast::<u8>());
        assert_ne!(icon, 0);
        let _ = crate::win32::gdi32::bitmap_dib::delete_object(hbm);
        assert_eq!(user32_destroy_icon(icon), 1);

        // Akumulasi fraksi RelativeMotion meneruskan gerak halus tanpa dibulatkan habis ke 0.
        st.hub.mouse_reg.apply_flags(0);
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::RelativeMotion {
                dx_unaccel: 0.6,
                dy_unaccel: -0.6,
                time_ms: 10,
            },
        );
        assert!(st.hub.raw_input_store.is_empty());
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::RelativeMotion {
                dx_unaccel: 0.6,
                dy_unaccel: -0.6,
                time_ms: 11,
            },
        );
        let ev = st.hub.raw_input_store.back().map(|(_, _, p)| match *p {
            RawInputPacket::Mouse(m) => (m.dx, m.dy),
            _ => (0, 0),
        });
        assert_eq!(ev, Some((1, -1)));
    }

    #[test]
    fn user32_raw_input_buffer_and_mouse_wheel_deliver_motion_wheel_and_lparam() {
        let _user32_test_guard = super::lock_user32_test();
        let mut st = User32State::new_empty();
        st.cursor_pos = PointLayout { x: 640, y: 360 };
        st.hub.mouse_reg.apply_flags(0);
        st.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
            left: 640,
            top: 360,
            right: 640,
            bottom: 360,
        }));

        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::RelativeMotion {
                dx_unaccel: 14.0,
                dy_unaccel: -9.0,
                time_ms: 100,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerAxis {
                vertical_delta_120: -120,
                horizontal_delta_120: 0,
                time_ms: 101,
            },
        );

        // WM_MOUSEWHEEL wajib membawa lParam = MAKELPARAM(cursor_pos.x, cursor_pos.y), bukan 0.
        let mut saw_wheel_msg = false;
        while let Some(msg) = st.msg_queue.peek(0, 0, 0, 1) {
            if msg.message == WM_MOUSEWHEEL {
                saw_wheel_msg = true;
                assert_eq!(msg.l_param, pack_point_lparam(PointLayout { x: 640, y: 360 }));
                let delta = ((msg.w_param >> 16) as u16) as i16;
                assert_eq!(delta, -120);
            }
        }
        assert!(saw_wheel_msg, "PointerAxis harus mengirim WM_MOUSEWHEEL");

        // Pindahkan state ke global untuk uji ABI user32_get_raw_input_buffer.
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.raw_buffer_queue.clear();
            g.cursor_pos = PointLayout { x: 640, y: 360 };
            g.hub.mouse_reg.apply_flags(0);
            g.hub.pointer_fsm.set_clip_cursor(Some(RectLayout {
                left: 640,
                top: 360,
                right: 640,
                bottom: 360,
            }));
            apply_wayland_event_to_state(
                &mut g,
                1,
                WaylandInputEvent::RelativeMotion {
                    dx_unaccel: 14.0,
                    dy_unaccel: -9.0,
                    time_ms: 100,
                },
            );
            apply_wayland_event_to_state(
                &mut g,
                1,
                WaylandInputEvent::PointerAxis {
                    vertical_delta_120: -120,
                    horizontal_delta_120: 0,
                    time_ms: 101,
                },
            );
        }

        let mut req_sz = 0u32;
        assert_eq!(user32_get_raw_input_buffer(core::ptr::null_mut(), &mut req_sz, 24), 0);
        assert_eq!(req_sz, 48);

        let mut small_sz = 16u32;
        let mut small_buf = [0u8; 16];
        assert_eq!(
            user32_get_raw_input_buffer(small_buf.as_mut_ptr(), &mut small_sz, 24),
            u32::MAX
        );
        assert_eq!(small_sz, 48);

        let mut buf = [RawInputMouseLayout::default(); 4];
        let mut cap = u32::try_from(core::mem::size_of_val(&buf)).unwrap_or(0);
        let count = user32_get_raw_input_buffer(buf.as_mut_ptr().cast::<u8>(), &mut cap, 24);
        assert_eq!(count, 2);
        assert_eq!(buf[0].header.dw_type, RIM_TYPEMOUSE);
        assert_eq!(buf[0].header.dw_size, 48);
        assert_eq!(buf[0].mouse.us_flags, MOUSE_MOVE_RELATIVE);
        assert_eq!(buf[0].mouse.l_last_x, 14);
        assert_eq!(buf[0].mouse.l_last_y, -9);
        assert_eq!(buf[1].header.dw_type, RIM_TYPEMOUSE);
        assert_eq!(buf[1].header.dw_size, 48);
        assert_eq!(buf[1].mouse.us_button_flags, 0x0400);
        assert_eq!(buf[1].mouse.us_button_data as i16, -120);

        // Antrean sudah terkuras -> panggilan berikutnya kembali 0.
        let mut cap2 = u32::try_from(core::mem::size_of_val(&buf)).unwrap_or(0);
        assert_eq!(user32_get_raw_input_buffer(buf.as_mut_ptr().cast::<u8>(), &mut cap2, 24), 0);
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            while g.msg_queue.peek(1, 0, 0, 1).is_some() {}
            g.hub.pointer_fsm.set_clip_cursor(None);
            g.hub.mouse_reg.apply_flags(windows_runtime::input::input_fabric::RawInputRegFlags::RIDEV_REMOVE);
        }
    }

    #[test]
    fn user32_drag_and_multi_handler_raw_input_preserve_mk_lbutton_capture_and_hraw() {
        let _user32_test_guard = super::lock_user32_test();
        // GetCapture wajib mengembalikan hwnd yang diset oleh SetCapture, bukan stub 0.
        let get_cap_addr = resolve_user32_symbol(SymbolLookup::Name("GetCapture"));
        assert!(get_cap_addr.is_some());
        let get_cap_raw = get_cap_addr.map_or(0usize, |va| usize::try_from(va.as_u64()).unwrap_or(0));
        // SAFETY: Alamat `GetCapture` memiliki ABI `extern "win64" fn() -> u64`.
        let get_capture: extern "win64" fn() -> u64 =
            unsafe { core::mem::transmute::<usize, extern "win64" fn() -> u64>(get_cap_raw) };
        let prev = user32_set_capture(0x55AA);
        assert_eq!(get_capture(), 0x55AA);
        assert_eq!(user32_release_capture(), 1);
        assert_eq!(get_capture(), 0);
        let _ = prev;

        // Tahan klik kiri + geser -> WM_MOUSEMOVE wajib menyertakan MK_LBUTTON (0x0001),
        // dan dua panggilan GetRawInputData pada HRAWINPUT (lParam) yang sama harus sama-sama sukses.
        let mut st = User32State::new_empty();
        st.hub.mouse_reg.apply_flags(0);
        st.has_cursor_pos = false;
        st.cursor_pos = PointLayout { x: 0, y: 0 };

        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerMotion {
                x: 100.0,
                y: 200.0,
                time_ms: 10,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 11,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerMotion {
                x: 140.0,
                y: 230.0,
                time_ms: 12,
            },
        );

        let mut saw_drag_move = false;
        let mut last_raw_handle = 0u64;
        while let Some(msg) = st.msg_queue.peek(0, 0, 0, 1) {
            if msg.message == WM_MOUSEMOVE && msg.time == 12 {
                saw_drag_move = true;
                assert_ne!(
                    msg.w_param & 0x0001,
                    0,
                    "WM_MOUSEMOVE saat drag wajib menyertakan MK_LBUTTON"
                );
            }
            if msg.message == WM_INPUT && msg.time == 12 {
                last_raw_handle = u64::from_ne_bytes(msg.l_param.to_ne_bytes());
            }
        }
        assert!(saw_drag_move);
        assert_ne!(last_raw_handle, 0);
        let drag_pkt = st
            .hub
            .raw_input_store
            .iter()
            .rev()
            .find_map(|&(h, _, p)| if h == last_raw_handle { Some(p) } else { None });
        let Some(drag_pkt) = drag_pkt else {
            panic!("HRAWINPUT untuk drag tidak tersimpan di raw_input_store");
        };

        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: false,
                time_ms: 13,
            },
        );
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerMotion {
                x: 150.0,
                y: 235.0,
                time_ms: 14,
            },
        );
        let mut saw_post_release_move = false;
        while let Some(msg) = st.msg_queue.peek(0, 0, 0, 1) {
            if msg.message == WM_MOUSEMOVE && msg.time == 14 {
                saw_post_release_move = true;
                assert_eq!(msg.w_param & 0x0001, 0);
            }
        }
        assert!(saw_post_release_move);

        let hraw_drag = 0x7777_0001u64;
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.hub.raw_input_store.push_back((hraw_drag, 0, drag_pkt));
        }

        // Dua pembacaan berurutan GetRawInputData pada hRawInput yang sama (seperti 2 WndProc Unity) harus sama-sama sukses.
        for _ in 0..2 {
            let mut raw = RawInputMouseLayout::default();
            let mut sz = u32::try_from(core::mem::size_of::<RawInputMouseLayout>()).unwrap_or(0);
            let rc = user32_get_raw_input_data(
                hraw_drag,
                RID_INPUT,
                (&mut raw as *mut RawInputMouseLayout).cast::<u8>(),
                &mut sz,
                24,
            );
            assert_eq!(rc, 48);
            assert_eq!(raw.mouse.l_last_x, 40);
            assert_eq!(raw.mouse.l_last_y, 30);
        }
    }

    #[test]
    fn user32_surface_leave_preserves_capture_and_clip_while_focus_lost_clears() {
        let _user32_test_guard = super::lock_user32_test();
        let mut st = User32State::new_empty();
        let full = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        st.capture_hwnd = 0x1001;
        st.hub.pointer_fsm.set_clip_cursor(Some(full));
        apply_wayland_event_to_state(
            &mut st,
            0x1001,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 10,
            },
        );
        while st.msg_queue.peek(0, 0, 0, 1).is_some() {}

        // PointerLeave transien tidak boleh menghapus capture_hwnd atau clip_rect.
        apply_wayland_event_to_state(&mut st, 0x1001, WaylandInputEvent::PointerLeave);
        assert_eq!(st.capture_hwnd, 0x1001);
        assert_eq!(
            st.hub.pointer_fsm.mode(),
            PointerConstraintMode::Confined(full)
        );

        // FocusLost wajib menghapus capture, melepas clip, dan menyintesis WM_LBUTTONUP.
        apply_wayland_event_to_state(&mut st, 0x1001, WaylandInputEvent::FocusLost);
        assert_eq!(st.capture_hwnd, 0);
        assert_eq!(st.hub.pointer_fsm.mode(), PointerConstraintMode::Free);
        let mut saw_lbtn_up = false;
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_LBUTTONUP {
                saw_lbtn_up = true;
            }
        }
        assert!(saw_lbtn_up, "FocusLost harus menyintesis WM_LBUTTONUP bila klik kiri tertahan");
    }

    #[test]
    fn user32_confined_clip_cursor_allows_drag_motion_and_get_clip_cursor_returns_rect() {
        let _user32_test_guard = super::lock_user32_test();
        let full = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        assert_eq!(user32_clip_cursor(&full), 1);
        let mut out = RectLayout::default();
        assert_eq!(user32_get_clip_cursor(&mut out), 1);
        assert_eq!(out, full);
        assert_eq!(user32_clip_cursor(core::ptr::null()), 1);

        // Drag pada mode Confined: 3 motion berturut-turut ter-coalesce jadi 1 WM_MOUSEMOVE ber-MK_LBUTTON.
        let mut st = User32State::new_empty();
        st.hub.pointer_fsm.set_clip_cursor(Some(full));
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 20,
            },
        );
        for (x, y, t) in [(100.0, 100.0, 21), (120.0, 110.0, 22), (140.0, 130.0, 23)] {
            apply_wayland_event_to_state(&mut st, 1, WaylandInputEvent::PointerMotion { x, y, time_ms: t });
        }
        sync_global_key_bitmap(&st);
        assert!(user32_get_async_key_state(0x01) < 0);
        let mut moves = Vec::new();
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_MOUSEMOVE {
                moves.push((m.pt.x, m.pt.y, m.w_param));
            }
        }
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].0, 140);
        assert_eq!(moves[0].1, 130);
        assert_ne!(moves[0].2 & 0x0001, 0);

        GLOBAL_KEY_BITMAP.clear_non_locks();
    }

    #[test]
    fn user32_horizontal_scroll_emits_wm_mousehwheel_and_ri_mouse_hwheel() {
        let _user32_test_guard = super::lock_user32_test();
        let mut st = User32State::new_empty();
        st.cursor_pos = PointLayout { x: 500, y: 300 };
        st.hub.mouse_reg.apply_flags(0);
        apply_wayland_event_to_state(
            &mut st,
            1,
            WaylandInputEvent::PointerAxis {
                vertical_delta_120: 0,
                horizontal_delta_120: 120,
                time_ms: 50,
            },
        );
        let mut saw_hwheel_msg = false;
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_MOUSEHWHEEL {
                saw_hwheel_msg = true;
                assert_eq!(m.l_param, pack_point_lparam(PointLayout { x: 500, y: 300 }));
                assert_eq!(((m.w_param >> 16) as u16) as i16, 120);
            }
        }
        assert!(saw_hwheel_msg);
        let saw_ri_hwheel = st.hub.raw_input_store.iter().any(|(_, _, pkt)| match *pkt {
            RawInputPacket::Mouse(m) => m.button_flags == RI_MOUSE_HWHEEL && m.button_data == 120,
            _ => false,
        });
        assert!(saw_ri_hwheel);
        assert!(resolve_user32_symbol(SymbolLookup::Name("GetClipCursor")).is_some());
        assert!(resolve_user32_symbol(SymbolLookup::Name("SwapMouseButton")).is_some());
        assert_eq!(user32_swap_mouse_button(1), 0);
        assert_eq!(user32_swap_mouse_button(0), 1);
    }

    #[test]
    fn user32_sync_global_key_bitmap_preserves_held_caps_num_and_scroll_toggle() {
        let _user32_test_guard = super::lock_user32_test();
        let mut st = User32State::new_empty();
        // Simulasikan VK_CAPITAL (0x14) sedang ditahan dengan toggle=1, VK_NUMLOCK (0x90)
        // toggle=1, dan VK_SCROLL (0x91) toggle=1 saat GLOBAL_KEY_BITMAP berbeda.
        st.kbd_bytes[0x14] = 0x81;
        st.kbd_bytes[0x90] = 0x81;
        st.kbd_bytes[0x91] = 0x01;
        GLOBAL_KEY_BITMAP.set_vk(0x14, true); // down=1, toggle=1 -> paksa mismatch dengan melepas/ubah
        let mut snap = [0u8; 256];
        GLOBAL_KEY_BITMAP.copy_to_256(&mut snap);
        // Set Caps di state ke 0x80 (down=1, toggle=0) agar berbeda dari bitmap (toggle=1).
        st.kbd_bytes[0x14] = 0x80;
        sync_global_key_bitmap(&st);
        let mut after = [0u8; 256];
        GLOBAL_KEY_BITMAP.copy_to_256(&mut after);
        assert_eq!(after[0x14], 0x80, "VK_CAPITAL yang ditahan tidak boleh lepas/korup");
        assert_eq!(after[0x90], 0x81, "VK_NUMLOCK yang ditahan harus sinkron 0x81");
        assert_eq!(after[0x91], 0x01, "VK_SCROLL toggle bit harus ikut disinkronkan");

        apply_wayland_event_to_state(&mut st, 1, WaylandInputEvent::FocusLost);
        assert_eq!(
            st.kbd_bytes[0x91] & 0x01,
            0x01,
            "FocusLost harus mempertahankan bit toggle VK_SCROLL (0x91)"
        );
        GLOBAL_KEY_BITMAP.clear_non_locks();
    }

    #[test]
    fn user32_drag_detect_waits_past_200ms_until_threshold_crossed() {
        let _user32_test_guard = super::lock_user32_test();
        let saved_wayland = {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.cursor_pos = PointLayout { x: 100, y: 100 };
            g.kbd_bytes[0x01] = 0x80;
            g.focus_hwnd = 0x2001;
            GLOBAL_KEY_BITMAP.set_vk(0x01, true);
            g.wayland.take()
        };
        let mover = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(260));
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.cursor_pos = PointLayout { x: 112, y: 100 };
        });
        let detected = user32_drag_detect(0x2001, PointLayout { x: 100, y: 100 });
        let _ = mover.join();
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.wayland = saved_wayland;
            g.kbd_bytes[0x01] = 0;
            g.focus_hwnd = 0;
            GLOBAL_KEY_BITMAP.set_vk(0x01, false);
        }
        assert_eq!(
            detected, 1,
            "DragDetect wajib menunggu hingga drag >=4px atau tombol dilepas walau >200ms"
        );
    }

    #[test]
    fn user32_raw_input_inputsink_routes_to_target_hwnd_with_rim_inputsink() {
        let _user32_test_guard = super::lock_user32_test();
        use crate::backend::input::hub::{RID_HEADER, RIM_INPUTSINK};
        use windows_runtime::RawInputRegFlags;

        let mut st = User32State::new_empty();
        st.focus_hwnd = 0x1001;
        let bg_hwnd = 0x2002u64;
        let devs = [RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 2,
            dw_flags: RawInputRegFlags::RIDEV_INPUTSINK,
            hwnd_target: bg_hwnd,
        }];
        assert_eq!(st.hub.register_raw_devices(&devs), 1);
        apply_wayland_event_to_state(
            &mut st,
            0x1001,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 99,
            },
        );
        let mut wm_input = None;
        while let Some(m) = st.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_INPUT {
                wm_input = Some(m);
            }
        }
        let Some(msg) = wm_input else {
            panic!("WM_INPUT RIDEV_INPUTSINK tidak dikirim");
        };
        assert_eq!(msg.hwnd, bg_hwnd, "WM_INPUT harus diarahkan ke hwnd_target");
        assert_eq!(msg.w_param, RIM_INPUTSINK, "wParam harus RIM_INPUTSINK (1)");

        let hraw = u64::from_ne_bytes(msg.l_param.to_ne_bytes());
        let mut hdr = RawInputHeaderLayout::default();
        let mut sz = 24u32;
        assert_eq!(
            st.hub.read_raw_input_data(
                hraw,
                RID_HEADER,
                core::ptr::from_mut(&mut hdr).cast::<u8>(),
                &mut sz,
            ),
            24
        );
        assert_eq!(hdr.w_param, RIM_INPUTSINK);

        let mut raw = RawInputMouseLayout::default();
        let mut raw_sz = 48u32;
        assert_eq!(
            st.hub.read_raw_input_data(
                hraw,
                RID_INPUT,
                core::ptr::from_mut(&mut raw).cast::<u8>(),
                &mut raw_sz,
            ),
            48
        );
        assert_eq!(raw.header.w_param, RIM_INPUTSINK);
    }

    #[test]
    fn user32_drag_detect_loop_handles_release_cancel_and_delayed_drag() {
        let _user32_test_guard = super::lock_user32_test();
        let start = PointLayout { x: 50, y: 50 };
        let mut ticks = 0u32;
        let rc_drag = drag_detect_loop(start, || {
            ticks = ticks.saturating_add(1);
            DragPollState {
                button_down: true,
                cursor_pos: if ticks >= 50 {
                    PointLayout { x: 54, y: 50 }
                } else {
                    start
                },
                cancelled: false,
            }
        });
        assert_eq!(rc_drag, 1);
        assert_eq!(ticks, 50);

        let rc_release = drag_detect_loop(start, || DragPollState {
            button_down: false,
            cursor_pos: start,
            cancelled: false,
        });
        assert_eq!(rc_release, 0);

        let rc_cancel = drag_detect_loop(start, || DragPollState {
            button_down: true,
            cursor_pos: start,
            cancelled: true,
        });
        assert_eq!(rc_cancel, 0);
    }

    #[test]
    fn user32_create_icon_indirect_survives_immediate_delete_object() {
        let _user32_test_guard = super::lock_user32_test();
        use windows_runtime::input::cursor_bitmap::{BitmapInfoHeaderLayout, IconInfoLayout};

        let bmi = BitmapInfoHeaderLayout {
            bi_size: 40,
            bi_width: 4,
            bi_height: -4,
            bi_planes: 1,
            bi_bit_count: 32,
            ..BitmapInfoHeaderLayout::default()
        };
        let mut bits: *mut u8 = core::ptr::null_mut();
        let hbm_color = crate::win32::gdi32::bitmap_dib::create_dib_section(
            0,
            core::ptr::from_ref(&bmi).cast::<u8>(),
            0,
            &mut bits,
            0,
            0,
        );
        assert_ne!(hbm_color, 0);
        assert!(!bits.is_null());
        for px in 0..16usize {
            let red = [0u8, 0, 255, 255];
            // SAFETY: `bits` dialokasikan `create_dib_section` sebesar 4×4×4 = 64 byte.
            unsafe {
                core::ptr::copy_nonoverlapping(red.as_ptr(), bits.add(px * 4), 4);
            }
        }
        let icon_info = IconInfoLayout {
            f_icon: 0,
            x_hotspot: 2,
            y_hotspot: 3,
            pad0: 0,
            hbm_mask: 0,
            hbm_color,
        };
        let hcur = user32_create_icon_indirect(core::ptr::from_ref(&icon_info).cast::<u8>());
        assert_ne!(hcur, 0);

        // Hapus hbmColor segera setelah CreateIconIndirect: snapshot di CursorStore wajib tetap hidup.
        assert_eq!(crate::win32::gdi32::bitmap_dib::delete_object(hbm_color), Some(1));

        let mut out_info = IconInfoLayout::default();
        assert_eq!(
            user32_get_icon_info(hcur, core::ptr::from_mut(&mut out_info).cast::<u8>()),
            1
        );
        assert_eq!(out_info.x_hotspot, 2);
        assert_eq!(out_info.y_hotspot, 3);

        let _ = user32_set_cursor(hcur);
        assert_eq!(user32_get_cursor(), hcur);
        assert_eq!(user32_destroy_icon(hcur), 1);
        assert_eq!(user32_get_cursor(), DEFAULT_CURSOR_HANDLE);
        assert_eq!(
            user32_get_icon_info(hcur, core::ptr::from_mut(&mut out_info).cast::<u8>()),
            0
        );
    }

    #[test]
    fn user32_load_cursor_maps_standard_idc_shapes_and_resolves_get_icon_info() {
        let _user32_test_guard = super::lock_user32_test();
        use crate::backend::wayland::protocol::{
            WP_CURSOR_SHAPE_CROSSHAIR, WP_CURSOR_SHAPE_DEFAULT, WP_CURSOR_SHAPE_POINTER,
            WP_CURSOR_SHAPE_TEXT, WP_CURSOR_SHAPE_WAIT,
        };
        let cases = [
            (32512u64, WP_CURSOR_SHAPE_DEFAULT),
            (32513, WP_CURSOR_SHAPE_TEXT),
            (32514, WP_CURSOR_SHAPE_WAIT),
            (32515, WP_CURSOR_SHAPE_CROSSHAIR),
            (32649, WP_CURSOR_SHAPE_POINTER),
        ];
        for (idc, expected_shape) in cases {
            let h = user32_load_cursor_w(0, idc);
            assert_ne!(h, 0);
            assert_eq!(system_shape_for_handle(h), Some(expected_shape));
        }
        assert_eq!(
            resolve_user32_symbol(SymbolLookup::Name("GetIconInfo")).map(|va| va.as_u64()),
            Some((user32_get_icon_info as *const ()).addr() as u64)
        );
    }

    #[test]
    fn user32_create_icon_indirect_rejects_null_and_invalid_bitmaps() {
        let _user32_test_guard = super::lock_user32_test();
        use windows_runtime::input::cursor_bitmap::IconInfoLayout;

        assert_eq!(user32_create_icon_indirect(core::ptr::null()), 0);
        let invalid = IconInfoLayout {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            pad0: 0,
            hbm_mask: 0xDEAD_BEEF,
            hbm_color: 0,
        };
        assert_eq!(
            user32_create_icon_indirect(core::ptr::from_ref(&invalid).cast::<u8>()),
            0
        );
    }

    #[test]
    fn user32_cursor_sync_deduplicates_unchanged_state() {
        let _user32_test_guard = super::lock_user32_test();
        assert!(should_sync_cursor(None, (DEFAULT_CURSOR_HANDLE, false, 120)));
        assert!(!should_sync_cursor(
            Some((DEFAULT_CURSOR_HANDLE, false, 120)),
            (DEFAULT_CURSOR_HANDLE, false, 120)
        ));
        assert!(should_sync_cursor(
            Some((DEFAULT_CURSOR_HANDLE, false, 120)),
            (DEFAULT_CURSOR_HANDLE, true, 120)
        ));
        assert!(should_sync_cursor(
            Some((DEFAULT_CURSOR_HANDLE, false, 120)),
            (DEFAULT_CURSOR_HANDLE, false, 150)
        ));
    }

    #[test]
    fn user32_get_system_metrics_reports_standard_cursor_and_icon_sizes() {
        let _user32_test_guard = super::lock_user32_test();
        assert_eq!(user32_get_system_metrics(11), 32); // SM_CXICON
        assert_eq!(user32_get_system_metrics(12), 32); // SM_CYICON
        assert_eq!(user32_get_system_metrics(13), 32); // SM_CXCURSOR
        assert_eq!(user32_get_system_metrics(14), 32); // SM_CYCURSOR
        assert_eq!(user32_get_system_metrics(49), 16); // SM_CXSMICON
        assert_eq!(user32_get_system_metrics(50), 16); // SM_CYSMICON
    }

    #[test]
    fn user32_register_device_notification_dispatches_wm_devicechange_for_hid_hotplug() {
        let _user32_test_guard = super::lock_user32_test();
        let mut st = User32State::new_for_test();
        let hwnd = 0x5151u64;
        let filter = DevBroadcastDeviceInterfaceWLayout {
            dbcc_size: 284,
            dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
            dbcc_reserved: 0,
            dbcc_classguid: windows_runtime::input::hid_gamepad::GUID_DEVINTERFACE_HID,
            dbcc_name: [0; 128],
        };
        st.dev_notifications
            .push((0x999, hwnd, filter.dbcc_classguid, false));
        let ri = [RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 5,
            dw_flags: windows_runtime::input::input_fabric::RawInputRegFlags::RIDEV_DEVNOTIFY,
            hwnd_target: hwnd,
        }];
        assert_eq!(st.hub.register_raw_devices(&ri), 1);
        dispatch_gamepad_hotplug_messages(&mut st, hwnd, &[(0, true)]);

        let m1 = st.msg_queue.peek(0, 0, 0, 1);
        let m2 = st.msg_queue.peek(0, 0, 0, 1);
        let m3 = st.msg_queue.peek(0, 0, 0, 1);
        assert_eq!(m1.map(|m| (m.message, m.w_param)), Some((WM_DEVICECHANGE, DBT_DEVICEARRIVAL)));
        assert_ne!(m1.map(|m| m.l_param), Some(0));
        assert_eq!(m2.map(|m| (m.message, m.w_param)), Some((WM_DEVICECHANGE, DBT_DEVNODES_CHANGED)));
        assert_eq!(m3.map(|m| (m.message, m.w_param)), Some((WM_INPUT_DEVICE_CHANGE, GIDC_ARRIVAL)));
    }
