// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `InputHub`, `AtomicKeyBitmap`, dan antrian Raw Input.

use super::*;
    use crate::win32::user32::{RawInputDeviceLayout, RawInputHeaderLayout, RawInputMouseLayout};
    use windows_runtime::input::window_types::{MOUSE_MOVE_RELATIVE, RIM_TYPEKEYBOARD, RIM_TYPEMOUSE};

    #[test]
    fn input_hub_atomic_key_bitmap_lockfree_press_toggle_and_clear() {
        let bm = AtomicKeyBitmap::new();
        assert_eq!(bm.get_async_key_state(0x41), 0);
        assert_eq!(bm.get_key_state(0x41), 0);

        bm.set_vk(0x41, true);
        assert!(bm.is_down(0x41));
        assert_eq!(
            bm.get_async_key_state(0x41),
            i16::from_ne_bytes(0x8001u16.to_ne_bytes())
        );
        assert_eq!(
            bm.get_key_state(0x41),
            i16::from_ne_bytes(0x8001u16.to_ne_bytes())
        );

        bm.set_vk(0x14, true); // VK_CAPITAL toggle ON
        bm.set_vk(0x14, false);
        assert_eq!(bm.get_key_state(0x14) & 1, 1);

        bm.set_vk(0x90, true); // VK_NUMLOCK toggle ON
        bm.set_vk(0x90, false);
        assert_eq!(bm.get_key_state(0x90) & 1, 1);

        bm.set_vk(0x01, true); // VK_LBUTTON down
        bm.clear_non_locks();
        assert!(!bm.is_down(0x41));
        assert!(!bm.is_down(0x01));
        assert_eq!(bm.get_key_state(0x14) & 1, 1);
        assert_eq!(bm.get_key_state(0x90) & 1, 1);

        let mut snap = [0u8; 256];
        bm.copy_to_256(&mut snap);
        assert_eq!(snap[0x14] & 1, 1);
        assert_eq!(snap[0x41] & 0x80, 0);
    }

    #[test]
    fn input_hub_raw_input_buffer_variable_stride_and_ridev_flags() {
        let mut hub = InputHub::new();
        let devs = [
            RawInputDeviceLayout {
                us_usage_page: 1,
                us_usage: 2,
                dw_flags: RawInputRegFlags::RIDEV_NOLEGACY,
                hwnd_target: 0,
            },
            RawInputDeviceLayout {
                us_usage_page: 1,
                us_usage: 6,
                dw_flags: RawInputRegFlags::RIDEV_INPUTSINK,
                hwnd_target: 0,
            },
        ];
        assert_eq!(hub.register_raw_devices(&devs), 1);
        assert!(hub.mouse_reg.suppress_legacy());
        assert!(hub.kbd_reg.wants_inputsink());

        let m_pkt = RawInputPacket::Mouse(RawMousePacket {
            dx: 15,
            dy: -8,
            button_flags: 0,
            button_data: 0,
            time_ms: 10,
        });
        let k_pkt = RawInputPacket::Keyboard(RawKeyboardPacket {
            make_code: 0x1E,
            flags: 0,
            vkey: 0x41,
            message: 0x0100,
            extra_info: 0,
            time_ms: 11,
        });
        let h_pkt = RawInputPacket::Hid(RawHidPacket {
            h_device: 0x100,
            report: [1; 16],
        });
        assert_eq!(h_pkt.byte_size(), 48);
        assert_eq!(h_pkt.dw_type(), windows_runtime::input::window_types::RIM_TYPEHID);
        assert!(hub.push_raw_packet(m_pkt, true).is_some());
        assert!(hub.push_raw_packet(k_pkt, false).is_some());

        // Boundary: buffer lebih kecil dari entri pertama (48 byte) -> ERROR_INSUFFICIENT_BUFFER (122).
        let mut small = [0u8; 32];
        let mut small_sz = 32u32;
        assert_eq!(
            hub.drain_raw_input_buffer_checked(small.as_mut_ptr(), &mut small_sz, 24),
            Err(ERROR_INSUFFICIENT_BUFFER)
        );
        assert_eq!(small_sz, 48);

        // Drain variabel stride: Mouse (48B di offset 0) + Keyboard (40B di offset 48).
        let mut buf = [0u8; 128];
        let mut cap = 128u32;
        let count = hub.drain_raw_input_buffer(buf.as_mut_ptr(), &mut cap, 24);
        assert_eq!(count, 2);
        // SAFETY: `buf` berkapasitas 128 byte, offset 0 dan 48 ter-align 8 byte.
        unsafe {
            let hdr0 = buf.as_ptr().cast::<RawInputHeaderLayout>().read_unaligned();
            assert_eq!(hdr0.dw_type, RIM_TYPEMOUSE);
            assert_eq!(hdr0.dw_size, 48);
            let m0 = buf.as_ptr().cast::<RawInputMouseLayout>().read_unaligned();
            assert_eq!(m0.mouse.us_flags, MOUSE_MOVE_RELATIVE);
            assert_eq!(m0.mouse.l_last_x, 15);
            assert_eq!(m0.mouse.l_last_y, -8);

            let hdr1 = buf
                .as_ptr()
                .add(48)
                .cast::<RawInputHeaderLayout>()
                .read_unaligned();
            assert_eq!(hdr1.dw_type, RIM_TYPEKEYBOARD);
            assert_eq!(hdr1.dw_size, 40);
            let k1 = buf
                .as_ptr()
                .add(48)
                .cast::<RawInputKeyboardLayout>()
                .read_unaligned();
            assert_eq!(k1.keyboard.vkey, 0x41);
            assert_eq!(k1.keyboard.make_code, 0x1E);
        }

        // RIDEV_REMOVE mencabut mouse -> paket mouse baru tidak diantrekan.
        let rm = [RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 2,
            dw_flags: RawInputRegFlags::RIDEV_REMOVE,
            hwnd_target: 0,
        }];
        assert_eq!(hub.register_raw_devices(&rm), 1);
        assert!(!hub.mouse_reg.is_registered());
        assert!(hub.push_raw_packet(m_pkt, true).is_none());
        let mut cap2 = 128u32;
        assert_eq!(hub.drain_raw_input_buffer(buf.as_mut_ptr(), &mut cap2, 24), 0);
    }

    #[test]
    fn input_hub_raw_device_list_and_info_expose_mouse_and_keyboard() {
        let hub = InputHub::new();
        let mut count = 0u32;
        assert_eq!(
            hub.enumerate_raw_devices(core::ptr::null_mut(), &mut count, 16, &[]),
            0
        );
        assert_eq!(count, 2);

        let mut list = [RawDeviceListEntryLayout::default(); 2];
        assert_eq!(
            hub.enumerate_raw_devices(list.as_mut_ptr(), &mut count, 16, &[]),
            2
        );
        assert_eq!(list[0].h_device, 1);
        assert_eq!(list[0].dw_type, RIM_TYPEMOUSE);
        assert_eq!(list[1].h_device, 2);
        assert_eq!(list[1].dw_type, RIM_TYPEKEYBOARD);

        let mut info = RidDeviceInfoLayout::default();
        let mut info_sz = 32u32;
        assert_eq!(
            hub.get_raw_device_info_w(
                1,
                RIDI_DEVICEINFO,
                core::ptr::from_mut(&mut info).cast::<u8>(),
                &mut info_sz,
                &[],
            ),
            32
        );
        assert_eq!(info.cb_size, 32);
        assert_eq!(info.dw_type, RIM_TYPEMOUSE);

        let mut name_buf = [0u16; 64];
        let mut name_chars = 64u32;
        let written = hub.get_raw_device_info_w(
            1,
            RIDI_DEVICENAME,
            name_buf.as_mut_ptr().cast::<u8>(),
            &mut name_chars,
            &[],
        );
        assert!(written > 1);
        assert_eq!(name_buf[usize::try_from(written - 1).unwrap_or(0)], 0);
    }

    #[test]
    fn input_hub_preserves_rim_inputsink_in_buffer_and_header_and_sync_byte() {
        let bmp = AtomicKeyBitmap::new();
        bmp.set_vk(0x14, true); // down=1, toggle=1
        bmp.sync_byte(0x14, 0x80); // down=1, toggle=0 (single atomic store)
        assert!(bmp.is_down(0x14));
        assert_eq!(bmp.get_key_state(0x14) & 1, 0);
        bmp.sync_byte(0x91, 0x01);
        assert_eq!(bmp.get_key_state(0x91) & 1, 1);

        let mut hub = InputHub::new();
        let dev = [RawInputDeviceLayout {
            us_usage_page: 1,
            us_usage: 2,
            dw_flags: RawInputRegFlags::RIDEV_INPUTSINK,
            hwnd_target: 0x2222,
        }];
        assert_eq!(hub.register_raw_devices(&dev), 1);
        let pkt = RawInputPacket::Mouse(RawMousePacket {
            dx: 3,
            dy: -4,
            button_flags: 0,
            button_data: 0,
            time_ms: 5,
        });
        assert_eq!(hub.target_hwnd_for_packet(&pkt), 0x2222);
        let Some((hraw, wp)) = hub.push_raw_packet(pkt, false) else {
            panic!("paket background RIDEV_INPUTSINK harus diterima");
        };
        assert_eq!(wp, RIM_INPUTSINK);

        let mut hdr = RawInputHeaderLayout::default();
        let mut hsz = 24u32;
        assert_eq!(
            hub.read_raw_input_data(
                hraw,
                RID_HEADER,
                core::ptr::from_mut(&mut hdr).cast::<u8>(),
                &mut hsz,
            ),
            24
        );
        assert_eq!(hdr.w_param, RIM_INPUTSINK);

        let mut buf = [0u8; 64];
        let mut bsz = 64u32;
        assert_eq!(hub.drain_raw_input_buffer(buf.as_mut_ptr(), &mut bsz, 24), 1);
        // SAFETY: `buf` berkapasitas 64 byte dan menyimpan 1 `RawInputMouseLayout` (48 byte).
        let drained = unsafe { buf.as_ptr().cast::<RawInputMouseLayout>().read_unaligned() };
        assert_eq!(drained.header.w_param, RIM_INPUTSINK);
    }

    #[test]
    fn input_hub_enumerates_hid_gamepads_with_ig_tag_and_device_info() {
        let hub = InputHub::new();
        let hid_devs = [
            (RAW_DEVICE_HID_HANDLE_BASE, 0x045Eu16, 0x02FFu16),
            (RAW_DEVICE_HID_HANDLE_BASE + 4, 0x1209u16, 0x0001u16),
        ];
        let mut count = 0u32;
        assert_eq!(
            hub.enumerate_raw_devices(core::ptr::null_mut(), &mut count, 16, &hid_devs),
            0
        );
        assert_eq!(count, 4);
        let mut list = [RawDeviceListEntryLayout::default(); 4];
        assert_eq!(
            hub.enumerate_raw_devices(list.as_mut_ptr(), &mut count, 16, &hid_devs),
            4
        );
        assert_eq!(list[2].dw_type, RIM_TYPEHID);
        assert_eq!(list[3].dw_type, RIM_TYPEHID);

        let mut name0 = [0u16; 128];
        let mut n0 = 128u32;
        let w0 = hub.get_raw_device_info_w(
            RAW_DEVICE_HID_HANDLE_BASE,
            RIDI_DEVICENAME,
            name0.as_mut_ptr().cast::<u8>(),
            &mut n0,
            &hid_devs,
        );
        let s0 = String::from_utf16_lossy(&name0[..usize::try_from(w0 - 1).unwrap_or(0)]);
        assert!(s0.contains("&ig_00"), "slot 0 must carry &ig_00: {s0}");

        let mut name4 = [0u16; 128];
        let mut n4 = 128u32;
        let w4 = hub.get_raw_device_info_w(
            RAW_DEVICE_HID_HANDLE_BASE + 4,
            RIDI_DEVICENAME,
            name4.as_mut_ptr().cast::<u8>(),
            &mut n4,
            &hid_devs,
        );
        let s4 = String::from_utf16_lossy(&name4[..usize::try_from(w4 - 1).unwrap_or(0)]);
        assert!(!s4.contains("&ig_"), "slot 4 must not carry &ig_: {s4}");

        let mut info = RidDeviceInfoLayout::default();
        let mut isz = 32u32;
        assert_eq!(
            hub.get_raw_device_info_w(
                RAW_DEVICE_HID_HANDLE_BASE,
                RIDI_DEVICEINFO,
                core::ptr::from_mut(&mut info).cast::<u8>(),
                &mut isz,
                &hid_devs,
            ),
            32
        );
        assert_eq!(info.dw_type, RIM_TYPEHID);
        assert_eq!(info.payload[0], 0x045E);
        assert_eq!(info.payload[1], 0x02FF);
        assert_eq!(info.payload[3], (5u32 << 16) | 1u32);

        let mut pd = [0u8; 80];
        let mut pdsz = 80u32;
        assert_eq!(
            hub.get_raw_device_info_w(
                RAW_DEVICE_HID_HANDLE_BASE,
                RIDI_PREPARSEDDATA,
                pd.as_mut_ptr(),
                &mut pdsz,
                &hid_devs,
            ),
            80
        );
        // SAFETY: `pd` berkapasitas 80 byte berisi `HidPreparsedDescriptorLayout`.
        let parsed = unsafe {
            pd.as_ptr()
                .cast::<windows_runtime::input::hid_gamepad::HidPreparsedDescriptorLayout>()
                .read_unaligned()
        };
        assert_eq!(
            parsed.magic,
            windows_runtime::input::hid_gamepad::HID_PREPARSED_MAGIC
        );
    }

    #[test]
    fn input_hub_dinput_snapshot_tracks_mouse_delta_and_dik_keys() {
        let mut hub = InputHub::new();
        hub.record_dinput_mouse_delta(7, -3);
        hub.record_dinput_mouse_delta(2, 5);
        hub.record_dinput_wheel(120);
        let mut kbd = [0u8; 256];
        kbd[0x01] = 0x80; // VK_LBUTTON
        kbd[0x57] = 0x80; // W
        kbd[0x41] = 0x80; // A
        kbd[0x53] = 0x80; // S
        kbd[0x44] = 0x80; // D
        let snap1 = hub.take_dinput_snapshot(&kbd);
        assert_eq!(snap1.mouse_dx, 9);
        assert_eq!(snap1.mouse_dy, 2);
        assert_eq!(snap1.mouse_wheel, 120);
        assert_eq!(snap1.mouse_buttons[0], 0x80);
        assert_eq!(snap1.dik_keys[0x11], 0x80); // DIK_W
        assert_eq!(snap1.dik_keys[0x1E], 0x80); // DIK_A
        assert_eq!(snap1.dik_keys[0x1F], 0x80); // DIK_S
        assert_eq!(snap1.dik_keys[0x20], 0x80); // DIK_D
        let snap2 = hub.take_dinput_snapshot(&kbd);
        assert_eq!(snap2.mouse_dx, 0);
        assert_eq!(snap2.mouse_dy, 0);
        assert_eq!(snap2.mouse_wheel, 0);
    }
