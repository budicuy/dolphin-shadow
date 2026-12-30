// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `evdev` hub dan kemampuan gamepad.

use super::*;

    #[test]
    fn evdev_hub_isolated_dir_ignores_host_controllers() {
        let dir = std::env::temp_dir().join(format!("evdev-hub-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        hub.poll_all();
        assert!(hub.active_slots().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hub_classify_rejects_keyboard_mouse_and_accepts_gamepad() {
        let mut ev_kbd = [0u8; 8];
        ev_kbd[0] = 1 << 1;
        let key_all = [0xFFu8; 96];
        let mut abs_xy = [0u8; 8];
        abs_xy[0] = (1 << 0) | (1 << 1);
        assert!(!is_gamepad_capabilities(&ev_kbd, &key_all, &abs_xy));

        let mut ev_key_abs = [0u8; 8];
        ev_key_abs[0] = (1 << 1) | (1 << 3);
        let mut key_mouse = [0u8; 96];
        key_mouse[0x110 / 8] |= 1 << (0x110 % 8);
        assert!(!is_gamepad_capabilities(&ev_key_abs, &key_mouse, &abs_xy));

        let mut key_pad = [0u8; 96];
        key_pad[0x130 / 8] |= 1 << (0x130 % 8);
        assert!(is_gamepad_capabilities(&ev_key_abs, &key_pad, &abs_xy));

        let mut key_joy = [0u8; 96];
        key_joy[0x120 / 8] |= 1 << (0x120 % 8);
        assert!(is_gamepad_capabilities(&ev_key_abs, &key_joy, &abs_xy));
    }

    #[test]
    fn evdev_hub_disconnect_on_enodev_and_eio_clears_slot() {
        assert!(!is_disconnect_errno(11));
        assert!(is_disconnect_errno(ERRNO_ENODEV));
        assert!(is_disconnect_errno(ERRNO_EIO));

        let Ok(null_file) = std::fs::File::open("/dev/null") else {
            panic!("open /dev/null failed");
        };
        let mut slot = Some(EvdevDevice::dummy_for_test(null_file, "/dev/null", 0));
        assert!(!disconnect_evdev_slot(&mut slot, 11));
        assert!(slot.is_some());
        assert!(disconnect_evdev_slot(&mut slot, ERRNO_ENODEV));
        assert!(slot.is_none());
    }

    #[test]
    fn evdev_hub_inotify_hotplug_detects_new_file_without_polling_scan() {
        let dir = std::env::temp_dir().join(format!("evdev-hub-inotify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        assert!(!hub.drain_inotify());
        let marker = dir.join("event999");
        let Ok(()) = std::fs::write(&marker, b"") else {
            panic!("create event file failed");
        };
        assert!(hub.drain_inotify());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hub_key_bits_and_handle_wrap_have_no_collisions() {
        assert_ne!(
            evdev_key_to_generic_bit(0x130),
            evdev_key_to_generic_bit(0x120)
        );
        assert_eq!(evdev_key_to_generic_bit(0x223), None);

        let dir = std::env::temp_dir().join(format!("evdev-hub-wrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        hub.next_hid_handle = HID_HANDLE_END;
        let h1 = hub.allocate_next_hid_handle();
        let h2 = hub.allocate_next_hid_handle();
        assert_eq!(h1, Some(HID_HANDLE_END));
        assert_eq!(h2, Some(HID_HANDLE_BASE));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hub_tracks_hotplug_events_and_clears_on_drain() {
        let dir = std::env::temp_dir().join(format!("evdev-hub-hp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let Ok(()) = std::fs::create_dir_all(&dir) else {
            panic!("create temp dir failed");
        };
        let mut hub = EvdevHub::new_for_dir(&dir);
        hub.hotplug_events.push((0, true));
        hub.hotplug_events.push((0, false));
        assert_eq!(hub.drain_hotplug_events(), vec![(0, true), (0, false)]);
        assert!(hub.drain_hotplug_events().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evdev_hid_hook_open_read_write_cancel_close_lifecycle() {
        let mut buf = [0u8; 16];
        assert!(EVDEV_HID_HOOK.open_device(br"C:\not_hid.txt", false).is_none());
        assert!(matches!(
            EVDEV_HID_HOOK.read_report(linux_host::runtime::hid_hook::HID_HANDLE_BASE + 55, &mut buf, true),
            HidReadOutcome::Disconnected
        ));
        assert!(!EVDEV_HID_HOOK.close_device(linux_host::runtime::hid_hook::HID_HANDLE_BASE + 55));
        assert!(!EVDEV_HID_HOOK.cancel_io(linux_host::runtime::hid_hook::HID_HANDLE_BASE + 55));
    }
