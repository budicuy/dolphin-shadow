// Copyright (c) budicuy by dolphin developer 2026
//! Unit test pointer scaling, keyboard `evdev`/XKB, `WM_CREATE`, DC, dan timer per-thread.

use super::*;

    #[test]
    fn user32_set_window_pos_dispatches_wm_size_when_resized() {
        let _user32_test_guard = super::lock_user32_test();
        static SIZE_EVENTS: std::sync::Mutex<Vec<(u32, i64, i32, i32)>> =
            std::sync::Mutex::new(Vec::new());
        extern "win64" fn resize_wndproc(hwnd: u64, msg: u32, _wp: u64, lp: i64) -> i64 {
            if msg == WM_SIZE {
                // Re-entrancy check: `GetClientRect` acquires `state_lock()`, proving the lock was released.
                let mut rc = RectLayout::default();
                let _ = user32_get_client_rect(hwnd, &mut rc);
                SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).push((
                    msg,
                    lp,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                ));
            }
            0
        }

        SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let cls_name: Vec<u16> = "M5ResizeTestCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((resize_wndproc as *const ()).addr()).unwrap_or(0),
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

        let hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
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
        );
        assert_ne!(hwnd, 0);
        SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();

        // SetWindowPos tanpa SWP_NOSIZE harus mengirim WM_SIZE(1920, 1080).
        assert_eq!(user32_set_window_pos(hwnd, 0, 0, 0, 1920, 1080, 0x0150), 1);
        {
            let evs = SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner());
            let expected_lp = (1080i64 << 16) | 1920i64;
            assert_eq!(evs.as_slice(), &[(WM_SIZE, expected_lp, 1920, 1080)]);
        }

        // SetWindowPos dengan SWP_NOSIZE tidak boleh mengirim WM_SIZE.
        SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        assert_eq!(
            user32_set_window_pos(hwnd, 0, 10, 20, 800, 600, SWP_NOSIZE),
            1
        );
        assert!(SIZE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

        assert_eq!(user32_destroy_window(hwnd), 1);
    }

    #[test]
    fn user32_pointer_motion_and_buttons_scale_logical_coords_and_pack_lparam() {
        let _user32_test_guard = super::lock_user32_test();
        let scale_125 = crate::backend::wayland::FractionalScale120::from_raw_or_unity(150);
        // Tengah layar logis 1536x864 @ 1.25x -> tepat tengah fisik 1920x1080 = (960, 540).
        let mid = map_logical_pointer_to_client(768.0, 432.0, scale_125, 1920, 1080);
        assert_eq!(mid, PointLayout { x: 960, y: 540 });
        // Koordinat negatif dan melewati batas tepi harus di-clamp ke [0, w-1] x [0, h-1].
        let neg = map_logical_pointer_to_client(-10.0, -5.0, scale_125, 1920, 1080);
        assert_eq!(neg, PointLayout { x: 0, y: 0 });
        let over = map_logical_pointer_to_client(1600.0, 900.0, scale_125, 1920, 1080);
        assert_eq!(over, PointLayout { x: 1919, y: 1079 });

        // `WM_LBUTTONDOWN` wajib membawa `l_param = (y << 16) | x` sesuai `cursor_pos`.
        let mut state = User32State::new_empty();
        state.cursor_pos = PointLayout { x: 960, y: 540 };
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 42,
            },
        );
        let Some(msg) = state.msg_queue.peek(0, 0, 0, 1) else {
            panic!("expected WM_LBUTTONDOWN message");
        };
        assert_eq!(msg.message, WM_LBUTTONDOWN);
        assert_eq!(msg.l_param, (540i64 << 16) | 960i64);

        // `primary_output_dimensions` mengembalikan dimensi positif dan konsisten dengan `GetSystemMetrics`.
        let (w, h) = primary_output_dimensions();
        assert!(w > 0 && h > 0);
        assert_eq!(user32_get_system_metrics(0), w);
        assert_eq!(user32_get_system_metrics(1), h);
    }

    #[test]
    fn user32_pointer_motion_resolves_scale_via_native_id_not_hwnd() {
        let _user32_test_guard = super::lock_user32_test();
        let mut registry = WindowRegistry::new();
        let rect = RectLayout {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        let cls_utf16: Vec<u16> = "ScaleTestCls".encode_utf16().collect();
        let title_utf16: Vec<u16> = "Test".encode_utf16().collect();
        let cls_rec = windows_runtime::input::window_types::WindowClassRecord {
            class_name: smallvec::SmallVec::from_slice(&cls_utf16),
            window_proc: 0,
            instance: 0,
            style: 0,
            cls_extra: 0,
            wnd_extra: 0,
        };
        assert_ne!(registry.register_class(cls_rec), 0);
        let Some(hwnd) = registry.create_window(
            &cls_utf16,
            &title_utf16,
            0,
            0,
            rect,
            rect,
            0,
            7,
        ) else {
            panic!("failed to register test window");
        };
        assert_ne!(hwnd.0, 7);
        // `windows` di-key oleh `native_id` (7), bukan `hwnd` (0x10010+).
        assert_eq!(lookup_native_window_id(&registry, hwnd.0), Some(7));
        assert_eq!(lookup_native_window_id(&registry, 0xDEAD), None);

        // Integrasi end-to-end dengan jendela Wayland live jika tersedia.
        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Ok(mut conn) = WaylandConnection::connect()
            && let Ok(wl_win) = conn.create_window("ptr-scale-test", 1920, 1080)
        {
            let expected_scale = wl_win.scale_120();
            let mut state = User32State::new_empty();
            let live_cls: Vec<u16> = "PtrLiveCls".encode_utf16().collect();
            let live_title: Vec<u16> = "Live".encode_utf16().collect();
            let live_rec = windows_runtime::input::window_types::WindowClassRecord {
                class_name: smallvec::SmallVec::from_slice(&live_cls),
                window_proc: 0,
                instance: 0,
                style: 0,
                cls_extra: 0,
                wnd_extra: 0,
            };
            assert_ne!(state.registry.register_class(live_rec), 0);
            let Some(live_hwnd) =
                state
                    .registry
                    .create_window(&live_cls, &live_title, 0, 0, rect, rect, 0, 42)
            else {
                conn.destroy_window(wl_win);
                panic!("failed to register live window");
            };
            state.windows.push((42, wl_win));
            apply_wayland_event_to_state(
                &mut state,
                live_hwnd.0,
                WaylandInputEvent::PointerMotion {
                    x: 768.0,
                    y: 432.0,
                    time_ms: 99,
                },
            );
            let expected_x = logical_coord_to_physical(768.0, expected_scale).clamp(0, 1919);
            let expected_y = logical_coord_to_physical(432.0, expected_scale).clamp(0, 1079);
            assert_eq!(
                state.cursor_pos,
                PointLayout {
                    x: expected_x,
                    y: expected_y,
                }
            );
            if let Some((_, win)) = state.windows.pop() {
                conn.destroy_window(win);
            }
        }
    }

    #[test]
    fn user32_evdev_table_maps_all_oem_navigation_modifiers_and_numpad() {
        let _user32_test_guard = super::lock_user32_test();
        let cases: &[(u32, u8)] = &[
            (12, 0xBD), // -
            (13, 0xBB), // =
            (26, 0xDB), // [
            (27, 0xDD), // ]
            (39, 0xBA), // ;
            (40, 0xDE), // '
            (41, 0xC0), // `
            (43, 0xDC), // \
            (51, 0xBC), // ,
            (52, 0xBE), // .
            (53, 0xBF), // /
            (86, 0xE2), // ISO 102nd (< / > / |)
            (29, 0xA2), // LCtrl
            (97, 0xA3), // RCtrl
            (42, 0xA0), // LShift
            (54, 0xA1), // RShift
            (56, 0xA4), // LAlt
            (100, 0xA5), // RAlt
            (125, 0x5B), // LWin
            (126, 0x5C), // RWin
            (58, 0x14),  // CapsLock
            (69, 0x90),  // NumLock
            (70, 0x91),  // ScrollLock
            (102, 0x24), // Home
            (104, 0x21), // PageUp
            (107, 0x23), // End
            (109, 0x22), // PageDown
            (110, 0x2D), // Insert
            (111, 0x2E), // Delete
            (55, 0x6A),  // Numpad *
            (71, 0x67),  // Numpad 7
            (72, 0x68),  // Numpad 8
            (73, 0x69),  // Numpad 9
            (74, 0x6D),  // Numpad -
            (75, 0x64),  // Numpad 4
            (76, 0x65),  // Numpad 5
            (77, 0x66),  // Numpad 6
            (78, 0x6B),  // Numpad +
            (79, 0x61),  // Numpad 1
            (80, 0x62),  // Numpad 2
            (81, 0x63),  // Numpad 3
            (82, 0x60),  // Numpad 0
            (83, 0x6E),  // Numpad .
            (96, 0x0D),  // Numpad Enter
            (98, 0x6F),  // Numpad /
        ];
        for &(evdev, expected_vk) in cases {
            let Some(m) = evdev_to_key_mapping(evdev) else {
                panic!("missing evdev mapping for {evdev}");
            };
            assert_eq!(m.vk, expected_vk, "wrong VK for evdev {evdev}");
            assert_ne!(m.scan_code, 0, "missing scan code for evdev {evdev}");
        }
    }

    #[test]
    fn user32_keyboard_handles_shift_symbols_ctrl_a_altgr_and_lparam() {
        let _user32_test_guard = super::lock_user32_test();
        let mut state = User32State::new_empty();
        // Fallback US QWERTY saat `text_utf32: None`: '.', ',', Shift+2 -> '@', Shift+a -> 'A'.
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 52,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let _ = state.msg_queue.peek(0, 0, 0, 1);
        let Some(dot_char) = state.msg_queue.peek(0, 0, 0, 1) else {
            panic!("expected WM_CHAR('.')");
        };
        assert_eq!(dot_char.message, WM_CHAR);
        assert_eq!(dot_char.w_param, u64::from(b'.'));

        // Shift + 2 -> '@'
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 42,
                pressed: true,
                time_ms: 2,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        assert_eq!(state.kbd_bytes[0xA0], 0x80);
        assert_eq!(state.kbd_bytes[0x10], 0x80);
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 3,
                pressed: true,
                time_ms: 3,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        while state.msg_queue.peek(0, 0, 0, 1).is_some_and(|m| m.message != WM_CHAR) {}
        let mut state2 = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state2,
            0x10010,
            WaylandInputEvent::Key {
                key: 42,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        apply_wayland_event_to_state(
            &mut state2,
            0x10010,
            WaylandInputEvent::Key {
                key: 3,
                pressed: true,
                time_ms: 2,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let mut saw_at = false;
        while let Some(m) = state2.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_CHAR && m.w_param == u64::from(b'@') {
                saw_at = true;
            }
        }
        assert!(saw_at, "expected Shift+2 -> WM_CHAR('@')");

        // CapsLock + 'a' -> 'A'
        let mut state_caps = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_caps,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    caps_lock: true,
                    ..ModifierFlags::default()
                },
            },
        );
        apply_wayland_event_to_state(
            &mut state_caps,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let mut saw_upper_a = false;
        while let Some(m) = state_caps.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_CHAR && m.w_param == u64::from(b'A') {
                saw_upper_a = true;
            }
        }
        assert!(saw_upper_a, "expected CapsLock + a -> WM_CHAR('A')");

        // Ctrl + A: VK_LCONTROL & VK_CONTROL aktif, l_param berisi scan code, WM_CHAR == 0x01.
        let mut state_ctrl = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_ctrl,
            0x10010,
            WaylandInputEvent::Key {
                key: 29,
                pressed: true,
                time_ms: 10,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        assert_eq!(state_ctrl.kbd_bytes[0xA2], 0x80);
        assert_eq!(state_ctrl.kbd_bytes[0x11], 0x80);
        assert!(state_ctrl.key_state.key_state(0x11) < 0);
        assert!(state_ctrl.key_state.key_state(0xA2) < 0);
        apply_wayland_event_to_state(
            &mut state_ctrl,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 11,
                key_text: XkbKeyText::Char(u32::from(b'a')),
            },
        );
        apply_wayland_event_to_state(
            &mut state_ctrl,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: false,
                time_ms: 12,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        let mut saw_ctrl_a_char = false;
        let mut saw_plain_a = false;
        let mut saw_keydown_lp = false;
        let mut saw_keyup_lp = false;
        while let Some(m) = state_ctrl.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_KEYDOWN && m.w_param == u64::from(b'A') {
                assert_eq!(m.l_param & 0xFFFF, 1);
                assert_eq!((m.l_param >> 16) & 0xFF, 0x1E);
                saw_keydown_lp = true;
            }
            if m.message == WM_KEYUP && m.w_param == u64::from(b'A') {
                assert_eq!(m.l_param & 0xC000_0000, 0xC000_0000);
                saw_keyup_lp = true;
            }
            if m.message == WM_CHAR {
                if m.w_param == 0x01 {
                    saw_ctrl_a_char = true;
                } else if m.w_param == u64::from(b'a') {
                    saw_plain_a = true;
                }
            }
        }
        assert!(saw_keydown_lp && saw_keyup_lp && saw_ctrl_a_char && !saw_plain_a);

        // AltGr (Ctrl + Alt bersama) tidak boleh menelan '@'.
        let mut state_altgr = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_altgr,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    ctrl: true,
                    alt: true,
                    ..ModifierFlags::default()
                },
            },
        );
        apply_wayland_event_to_state(
            &mut state_altgr,
            0x10010,
            WaylandInputEvent::Key {
                key: 3,
                pressed: true,
                time_ms: 20,
                key_text: XkbKeyText::Char(u32::from(b'@')),
            },
        );
        let mut saw_altgr_at = false;
        while let Some(m) = state_altgr.msg_queue.peek(0, 0, 0, 1) {
            if m.message == WM_CHAR && m.w_param == u64::from(b'@') {
                saw_altgr_at = true;
            }
        }
        assert!(saw_altgr_at, "AltGr '@' must not be swallowed");

        // Alt saja (tanpa Ctrl) tidak mengirim WM_CHAR('a').
        let mut state_alt = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state_alt,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    alt: true,
                    ..ModifierFlags::default()
                },
            },
        );
        apply_wayland_event_to_state(
            &mut state_alt,
            0x10010,
            WaylandInputEvent::Key {
                key: 30,
                pressed: true,
                time_ms: 30,
                key_text: XkbKeyText::Char(u32::from(b'a')),
            },
        );
        while let Some(m) = state_alt.msg_queue.peek(0, 0, 0, 1) {
            assert_ne!(m.message, WM_CHAR, "Alt-only must not emit WM_CHAR");
        }
    }

    #[test]
    fn user32_map_virtual_key_to_unicode_and_keyboard_layout_work() {
        let _user32_test_guard = super::lock_user32_test();
        assert_eq!(map_virtual_key(0x41, 0), 0x1E);
        assert_eq!(map_virtual_key(0x1E, 1), 0x41);
        assert_eq!(map_virtual_key(0xBE, 2), u32::from(b'.'));
        assert_eq!(map_virtual_key(0xBC, 2), u32::from(b','));

        let mut ks = [0u8; 256];
        ks[0x10] = 0x80; // Shift
        let mut out = [0u16; 4];
        assert_eq!(
            translate_vk_to_unicode(u32::from(b'2'), ks.as_ptr(), out.as_mut_ptr(), 4),
            1
        );
        assert_eq!(out[0], u16::from(b'@'));

        let mut ks_ctrl = [0u8; 256];
        ks_ctrl[0x11] = 0x80; // Ctrl
        assert_eq!(
            translate_vk_to_unicode(0x41, ks_ctrl.as_ptr(), out.as_mut_ptr(), 4),
            1
        );
        assert_eq!(out[0], 0x0001);

        // Buffer null atau kapasitas 0 harus aman mengembalikan 0.
        assert_eq!(translate_vk_to_unicode(0x41, ks.as_ptr(), core::ptr::null_mut(), 4), 0);
        assert_eq!(translate_vk_to_unicode(0x41, ks.as_ptr(), out.as_mut_ptr(), 0), 0);

        let hkl_addr = match stubs::resolve_user32_ext_symbol("GetKeyboardLayout") {
            Some(a) => a,
            None => panic!("GetKeyboardLayout must resolve"),
        };
        let get_kl: extern "win64" fn(u32) -> u64 =
            // SAFETY: Alamat berasal dari tabel handler `user32::stubs` ber-ABI `extern "win64"`.
            unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(hkl_addr)) };
        assert_eq!(get_kl(0), 0x0409_0409);
    }

    #[test]
    fn user32_keyboard_review_fixes_sync_modifiers_xkb_nochar_azerty_numpad_and_wparam() {
        let _user32_test_guard = super::lock_user32_test();
        // Critical #1: sync_modifiers_to_state(ctrl=false) wajib melepas VK_LCONTROL & VK_RCONTROL.
        let mut state = User32State::new_empty();
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Key {
                key: 29,
                pressed: true,
                time_ms: 1,
                key_text: XkbKeyText::NoKeymap,
            },
        );
        assert_eq!(state.kbd_bytes[0xA2], 0x80);
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags::default(),
            },
        );
        assert_eq!(state.kbd_bytes[0xA2], 0);
        assert_eq!(state.kbd_bytes[0xA3], 0);
        assert_eq!(state.kbd_bytes[0x11], 0);
        assert_eq!(key_state_from_byte(state.kbd_bytes[0xA2]), 0);

        // Important #6: WM_KEYDOWN untuk LCtrl wajib memakai VK_CONTROL (0x11) di w_param.
        let Some(ctrl_down) = state.msg_queue.peek(0, 0, 0, 1) else {
            panic!("expected WM_KEYDOWN for LCtrl");
        };
        assert_eq!(ctrl_down.message, WM_KEYDOWN);
        assert_eq!(ctrl_down.w_param, 0x11);

        // Important #1: GetKeyState & GetKeyboardState selalu konsisten untuk CapsLock toggle.
        apply_wayland_event_to_state(
            &mut state,
            0x10010,
            WaylandInputEvent::Modifiers {
                mods: ModifierFlags {
                    caps_lock: true,
                    ..ModifierFlags::default()
                },
            },
        );
        assert_eq!(state.kbd_bytes[0x14] & 0x01, 0x01);
        assert_eq!(key_state_from_byte(state.kbd_bytes[0x14]) & 0x0001, 0x0001);

        // Important #2: XkbKeyText::NoChar (mis. dead key) tidak boleh fallback ke US QWERTY.
        assert_eq!(
            resolve_wm_char(b'A', 30, XkbKeyText::NoChar, ModifierFlags::default()),
            None
        );

        // Important #3: Ctrl+A pada AZERTY (evdev 16 = 'Q' fisik, XKB kirim Char(0x01)) -> 0x01.
        assert_eq!(
            resolve_wm_char(
                b'Q',
                16,
                XkbKeyText::Char(0x01),
                ModifierFlags {
                    ctrl: true,
                    ..ModifierFlags::default()
                }
            ),
            Some(0x01)
        );

        // Important #4: Numpad Shift membalik NumLock (`num_lock ^ shift`).
        let np7 = KEY_MAPPINGS.iter().find(|e| e.evdev == 71);
        let Some(np7_entry) = np7 else {
            panic!("missing numpad 7 entry");
        };
        assert_eq!(us_qwerty_char_for_entry(np7_entry, false, false, true), Some(u32::from(b'7')));
        assert_eq!(us_qwerty_char_for_entry(np7_entry, true, false, true), None);
        assert_eq!(us_qwerty_char_for_entry(np7_entry, true, false, false), Some(u32::from(b'7')));
    }

    #[test]
    fn user32_create_window_ex_w_dispatches_wm_nccreate_before_wm_create() {
        let _user32_test_guard = super::lock_user32_test();
        static MSGS: std::sync::Mutex<Vec<(u32, u64)>> = std::sync::Mutex::new(Vec::new());
        extern "win64" fn capture_wndproc(_hwnd: u64, msg: u32, _wp: u64, lp: i64) -> i64 {
            let param = if (msg == 0x0081 || msg == 0x0001) && lp != 0 {
                // SAFETY: `lp` menunjuk `CREATESTRUCTW` sementara selama `CreateWindowExW`.
                unsafe {
                    (*core::ptr::with_exposed_provenance::<CreateStructWLayout>(
                        usize::try_from(u64::from_ne_bytes(lp.to_ne_bytes())).unwrap_or(0),
                    ))
                    .lp_create_params
                }
            } else {
                0
            };
            MSGS.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((msg, param));
            if msg == 0x0081 { 1 } else { 0 }
        }
        MSGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let cls_name: Vec<u16> = "NcCreateTestCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((capture_wndproc as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x1_4000_0000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);
        let hwnd = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0,
            0,
            0,
            1,
            1,
            HWND_MESSAGE,
            0,
            0x1_4000_0000,
            core::ptr::with_exposed_provenance_mut(0xCAFE_BABEu64 as usize),
        );
        assert_ne!(hwnd, 0);
        let msgs = MSGS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(msgs, vec![(0x0081, 0xCAFE_BABE), (0x0001, 0xCAFE_BABE)]);
        assert_eq!(user32_def_window_proc_w(hwnd, 0x0081, 0, 0), 1);
        let _ = user32_destroy_window(hwnd);
    }

    #[test]
    fn user32_get_dc_and_window_from_dc_track_hwnd_and_desktop() {
        let _user32_test_guard = super::lock_user32_test();
        {
            let mut g = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            g.active_hwnd = 0;
        }
        let hdc_desktop = user32_get_dc(0);
        assert_ne!(hdc_desktop, 0);
        assert_eq!(
            user32_window_from_dc(hdc_desktop),
            user32_get_desktop_window()
        );

        let custom_hwnd = 0x0010_ABCD;
        let hdc_win = user32_get_dc(custom_hwnd);
        assert_ne!(hdc_win, 0);
        assert_ne!(hdc_win, hdc_desktop);
        assert_eq!(user32_window_from_dc(hdc_win), custom_hwnd);
        assert_eq!(user32_window_from_dc(0), 0);

        assert_eq!(user32_release_dc(custom_hwnd, hdc_win), 1);
        assert_eq!(user32_window_from_dc(hdc_win), 0);
        assert_eq!(
            user32_window_from_dc(hdc_desktop),
            user32_get_desktop_window()
        );
        assert_eq!(user32_release_dc(0, hdc_desktop), 1);
        assert_eq!(user32_window_from_dc(hdc_desktop), 0);
    }

    #[test]
    fn user32_message_queues_are_isolated_per_thread() {
        let _user32_test_guard = super::lock_user32_test();
        let cls_name: Vec<u16> = "PerThreadMsgTestCls\0".encode_utf16().collect();
        let wc = WndClassExWLayout {
            cb_size: 80,
            style: 0,
            wnd_proc: u64::try_from((user32_def_window_proc_w as *const ()).addr()).unwrap_or(0),
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0x1_4000_0000,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: cls_name.as_ptr(),
            icon_sm: 0,
        };
        assert_ne!(user32_register_class_ex_w(&wc), 0);

        let tid_a = linux_host::platform::syscall::sys_gettid();
        let hwnd_a = user32_create_window_ex_w(
            0,
            cls_name.as_ptr(),
            core::ptr::null(),
            0,
            0,
            0,
            1,
            1,
            HWND_MESSAGE,
            0,
            0x1_4000_0000,
            core::ptr::null_mut(),
        );
        assert_ne!(hwnd_a, 0);
        assert_eq!(
            user32_get_window_thread_process_id(hwnd_a, core::ptr::null_mut()),
            tid_a
        );

        let cls_clone = cls_name.clone();
        let (tx_b_ready, rx_b_ready) = std::sync::mpsc::channel::<(u32, u64)>();
        let (tx_a_done, rx_a_done) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let tid_b = linux_host::platform::syscall::sys_gettid();
            let hwnd_b = user32_create_window_ex_w(
                0,
                cls_clone.as_ptr(),
                core::ptr::null(),
                0,
                0,
                0,
                1,
                1,
                HWND_MESSAGE,
                0,
                0x1_4000_0000,
                core::ptr::null_mut(),
            );
            assert_ne!(hwnd_b, 0);
            assert_eq!(
                user32_get_window_thread_process_id(hwnd_a, core::ptr::null_mut()),
                tid_a
            );
            assert_eq!(
                user32_get_window_thread_process_id(hwnd_b, core::ptr::null_mut()),
                tid_b
            );
            // Thread B mem-post pesan ke jendela milik Thread A: Thread B TIDAK boleh mencurinya.
            assert_eq!(user32_post_message_w(hwnd_a, 0x0410, 0xAA, 0), 1);
            let mut stolen = MsgLayout::default();
            assert_eq!(
                user32_peek_message_a(&mut stolen, 0, 0, 0, 1),
                0,
                "thread B must not steal message posted to thread A's HWND"
            );
            assert_eq!(user32_get_queue_status(0xFFFF), 0);
            if tx_b_ready.send((tid_b, hwnd_b)).is_err() {
                panic!("send tid_b failed");
            }
            if rx_a_done.recv().is_err() {
                panic!("wait thread A failed");
            }
            let mut got = MsgLayout::default();
            assert_eq!(user32_peek_message_a(&mut got, 0, 0, 0, 1), 1);
            assert_eq!(got.hwnd, 0);
            assert_eq!(got.message, 0x0411);
            assert_eq!(got.w_param, 0xBB);
            let _ = user32_destroy_window(hwnd_b);
        });

        let Ok((tid_b, _hwnd_b)) = rx_b_ready.recv() else {
            panic!("recv tid_b failed");
        };
        assert_ne!(tid_a, tid_b);
        // Thread A menerima pesan miliknya sendiri dari Thread B.
        let mut msg_a = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut msg_a, 0, 0, 0, 1), 1);
        assert_eq!(msg_a.hwnd, hwnd_a);
        assert_eq!(msg_a.message, 0x0410);
        assert_eq!(msg_a.w_param, 0xAA);

        // Thread A mengirim PostThreadMessageW ke Thread B; Thread A tidak boleh mencurinya.
        let Some(ptm_sym) = resolve_user32_symbol(SymbolLookup::Name("PostThreadMessageW")) else {
            panic!("PostThreadMessageW must resolve");
        };
        let ptm_addr = ptm_sym.as_u64();
        // SAFETY: `ptm_addr` adalah pointer fungsi `extern "win64" fn(u32, u32, u64, i64) -> i32`.
        let post_thread_msg: extern "win64" fn(u32, u32, u64, i64) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(ptm_addr).unwrap_or(0),
            ))
        };
        assert_eq!(post_thread_msg(tid_b, 0x0411, 0xBB, 0), 1);
        let mut not_mine = MsgLayout::default();
        assert_eq!(user32_peek_message_a(&mut not_mine, 0, 0, 0, 1), 0);
        if tx_a_done.send(()).is_err() {
            panic!("signal thread B failed");
        }
        if worker.join().is_err() {
            panic!("join thread B failed");
        }
        let _ = user32_destroy_window(hwnd_a);
    }

    #[test]
    fn user32_set_timer_delivers_wm_timer_and_kill_timer_stops_it() {
        let _user32_test_guard = super::lock_user32_test();
        let handle = std::thread::spawn(|| {
            const HWND_MESSAGE: u64 = 0xFFFF_FFFF_FFFF_FFFD;
            const WM_TIMER_ID: u32 = 0x0113;

            let class_name: Vec<u16> = "TimerMsgPumpTestCls\0".encode_utf16().collect();
            let wc = WndClassExWLayout {
                cb_size: 80,
                style: 0,
                wnd_proc: u64::try_from((user32_def_window_proc_w as *const ()).addr()).unwrap_or(0),
                cls_extra: 0,
                wnd_extra: 0,
                instance: 0x1_4000_0000,
                icon: 0,
                cursor: 0,
                background: 0,
                menu_name: core::ptr::null(),
                class_name: class_name.as_ptr(),
                icon_sm: 0,
            };
            assert_ne!(user32_register_class_ex_w(&wc), 0);
            let hwnd = user32_create_window_ex_w(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                1,
                1,
                HWND_MESSAGE,
                0,
                0x1_4000_0000,
                core::ptr::null_mut(),
            );
            assert_ne!(hwnd, 0);

            let Some(set_sym) = resolve_user32_symbol(SymbolLookup::Name("SetTimer")) else {
                panic!("SetTimer must resolve");
            };
            let set_addr = set_sym.as_u64();
            let Some(kill_sym) = resolve_user32_symbol(SymbolLookup::Name("KillTimer")) else {
                panic!("KillTimer must resolve");
            };
            let kill_addr = kill_sym.as_u64();
            // SAFETY: `set_addr` dan `kill_addr` adalah pointer fungsi `extern "win64"` dari resolver user32.
            let set_timer: extern "win64" fn(u64, u64, u32, u64) -> u64 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(set_addr).unwrap_or(0),
                ))
            };
            // SAFETY: `kill_addr` adalah pointer fungsi `extern "win64"` dari resolver user32.
            let kill_timer: extern "win64" fn(u64, u64) -> i32 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(kill_addr).unwrap_or(0),
                ))
            };

            assert_eq!(set_timer(hwnd, 42, 15, 0), 42);
            // Tunggu lewat MsgWaitForMultipleObjectsEx sampai WM_TIMER terpicu.
            let wait_rc =
                user32_msg_wait_for_multiple_objects_ex(0, core::ptr::null(), 100, 0xFFFF, 0);
            assert_eq!(
                wait_rc, 0,
                "MsgWaitForMultipleObjectsEx must wake with WAIT_OBJECT_0 when SetTimer expires"
            );
            let mut msg = MsgLayout::default();
            assert_eq!(user32_peek_message_a(&mut msg, 0, 0, 0, 1), 1);
            assert_eq!(msg.hwnd, hwnd);
            assert_eq!(msg.message, WM_TIMER_ID);
            assert_eq!(msg.w_param, 42);

            // KillTimer menghentikan timer sehingga tidak ada WM_TIMER lagi.
            assert_eq!(kill_timer(hwnd, 42), 1);
            assert_eq!(kill_timer(hwnd, 42), 0);
            std::thread::sleep(std::time::Duration::from_millis(30));
            let mut after_kill = MsgLayout::default();
            assert_eq!(user32_peek_message_a(&mut after_kill, 0, 0, 0, 1), 0);
            let _ = user32_destroy_window(hwnd);
        });
        if handle.join().is_err() {
            panic!("timer test thread panicked");
        }
    }

    #[test]
    fn user32_set_active_window_updates_active_hwnd_and_returns_previous() {
        let _user32_test_guard = super::lock_user32_test();
        let Some(va) = resolve_user32_symbol(SymbolLookup::Name("SetActiveWindow")) else {
            panic!("user32.dll!SetActiveWindow must resolve");
        };
        let ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        );
        // SAFETY: `va` berasal dari resolver `user32.dll!SetActiveWindow` ber-ABI `extern "win64"`.
        let set_active: extern "win64" fn(u64) -> u64 = unsafe { core::mem::transmute(ptr) };

        let _prev0 = set_active(0x10010);
        assert_eq!(user32_get_active_window(), 0x10010);
        let prev1 = set_active(0x10020);
        assert_eq!(prev1, 0x10010);
        assert_eq!(user32_get_active_window(), 0x10020);
        let _ = set_active(0);
    }
