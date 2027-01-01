// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `setupapi.dll` (HID device enumeration).

use super::*;

    #[test]
    fn setupapi_hid_enumerates_interfaces_with_ig_tag_and_falls_back_cleanly() {
        let non_hid_guid = [0x11u8; 16];
        let empty_set = setup_di_get_class_devs_w(&non_hid_guid, core::ptr::null(), 0, 0);
        assert_ne!(empty_set, INVALID_HANDLE_VALUE);
        let mut empty_di = SpDevinfoDataLayout {
            cb_size: 32,
            ..SpDevinfoDataLayout::default()
        };
        assert_eq!(setup_di_enum_device_info(empty_set, 0, &mut empty_di), 0);
        assert_eq!(setup_di_destroy_device_info_list(empty_set), 1);
        assert!(
            resolve_setupapi_symbol(SymbolLookup::Name("SetupDiOpenDevRegKey")).is_some(),
            "fallback to dxvk_support_api must remain intact"
        );

        let mut st0 = CanonicalGamepadState::neutral(0);
        st0.connected = true;
        st0.name_utf8[..7].copy_from_slice(b"PadZero");
        let mut st4 = CanonicalGamepadState::neutral(4);
        st4.connected = true;
        st4.name_utf8[..7].copy_from_slice(b"PadFour");

        let hset = insert_devinfo_set(vec![
            DevInfoEntry {
                slot: 0,
                state: st0,
            },
            DevInfoEntry {
                slot: 4,
                state: st4,
            },
        ]);
        assert_ne!(hset, INVALID_HANDLE_VALUE);

        let mut if_data = SpDeviceInterfaceDataLayout {
            cb_size: 32,
            ..SpDeviceInterfaceDataLayout::default()
        };
        assert_eq!(
            setup_di_enum_device_interfaces(hset, core::ptr::null(), &GUID_DEVINTERFACE_HID, 0, &mut if_data),
            1
        );
        let mut req = 0u32;
        assert_eq!(
            setup_di_get_device_interface_detail_w(
                hset,
                &if_data,
                core::ptr::null_mut(),
                0,
                &mut req,
                core::ptr::null_mut()
            ),
            0
        );
        assert!(req > 8);
        let mut detail_buf = vec![0u8; req as usize];
        detail_buf[0..4].copy_from_slice(&8u32.to_le_bytes());
        let mut di_data = SpDevinfoDataLayout {
            cb_size: 32,
            ..SpDevinfoDataLayout::default()
        };
        assert_eq!(
            setup_di_get_device_interface_detail_w(
                hset,
                &if_data,
                detail_buf.as_mut_ptr(),
                req,
                &mut req,
                &mut di_data
            ),
            1
        );
        let u16_slice: Vec<u16> = detail_buf[4..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        let path0 = String::from_utf16_lossy(&u16_slice);
        assert!(path0.contains("&ig_00"), "expected &ig_00 in {path0}");

        // Slot 4 must NOT contain &ig_
        assert_eq!(
            setup_di_enum_device_interfaces(hset, core::ptr::null(), &GUID_DEVINTERFACE_HID, 1, &mut if_data),
            1
        );
        assert_eq!(
            setup_di_get_device_interface_detail_w(
                hset,
                &if_data,
                core::ptr::null_mut(),
                0,
                &mut req,
                core::ptr::null_mut()
            ),
            0
        );
        let mut detail4 = vec![0u8; req as usize];
        detail4[0..4].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(
            setup_di_get_device_interface_detail_w(
                hset,
                &if_data,
                detail4.as_mut_ptr(),
                req,
                &mut req,
                core::ptr::null_mut()
            ),
            1
        );
        let u16_4: Vec<u16> = detail4[4..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        let path4 = String::from_utf16_lossy(&u16_4);
        assert!(!path4.contains("&ig_"), "slot 4 must not have &ig_: {path4}");

        assert_eq!(
            setup_di_enum_device_interfaces(hset, core::ptr::null(), &GUID_DEVINTERFACE_HID, 2, &mut if_data),
            0
        );

        let mut di_enum = SpDevinfoDataLayout {
            cb_size: 32,
            ..SpDevinfoDataLayout::default()
        };
        assert_eq!(setup_di_enum_device_info(hset, 0, &mut di_enum), 1);

        let mut id_w = [0u16; 128];
        let mut id_req = 0u32;
        assert_eq!(
            setup_di_get_device_instance_id_w(hset, &di_enum, id_w.as_mut_ptr(), 128, &mut id_req),
            1
        );
        let id_str = String::from_utf16_lossy(&id_w[..(id_req as usize - 1)]);
        assert!(id_str.contains("&IG_00"), "expected &IG_00 in {id_str}");

        let mut id_a = [0u8; 128];
        assert_eq!(
            setup_di_get_device_instance_id_a(hset, &di_enum, id_a.as_mut_ptr(), 128, &mut id_req),
            1
        );
        assert_eq!(
            core::str::from_utf8(&id_a[..(id_req as usize - 1)]).ok(),
            Some(id_str.as_str())
        );

        let mut reg_type = 0u32;
        let mut prop_w = [0u8; 128];
        let mut prop_req = 0u32;
        assert_eq!(
            setup_di_get_device_registry_property_w(
                hset,
                &di_enum,
                SPDRP_DEVICEDESC,
                &mut reg_type,
                prop_w.as_mut_ptr(),
                128,
                &mut prop_req
            ),
            1
        );
        assert_eq!(reg_type, REG_SZ);

        let mut prop_a = [0u8; 128];
        assert_eq!(
            setup_di_get_device_registry_property_a(
                hset,
                &di_enum,
                SPDRP_HARDWAREID,
                &mut reg_type,
                prop_a.as_mut_ptr(),
                128,
                &mut prop_req
            ),
            1
        );
        assert_eq!(reg_type, REG_MULTI_SZ);

        assert_eq!(setup_di_destroy_device_info_list(hset), 1);
        assert_eq!(setup_di_destroy_device_info_list(hset), 0);
    }

    fn resolve_win64_addr(name: &str) -> *const () {
        let Some(va) = resolve_setupapi_symbol(SymbolLookup::Name(name)) else {
            panic!("missing setupapi.dll export: {name}");
        };
        let Ok(addr) = usize::try_from(va.as_u64()) else {
            panic!("address out of usize range for {name}");
        };
        core::ptr::with_exposed_provenance::<()>(addr)
    }

    #[test]
    fn setupapi_delay_load_symbols_resolve_and_handle_contracts() {
        let create_ptr = resolve_win64_addr("SetupDiCreateDeviceInfoList");
        let open_info_ptr = resolve_win64_addr("SetupDiOpenDeviceInfoW");
        let open_iface_ptr = resolve_win64_addr("SetupDiOpenDeviceInterfaceW");
        let get_prop_ptr = resolve_win64_addr("SetupDiGetDevicePropertyW");

        // SAFETY: Alamat berasal dari resolver `setupapi.dll` dengan ABI `extern "win64"`.
        let (create_fn, open_info_fn, open_iface_fn, get_prop_fn) = unsafe {
            (
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const [u8; 16], u64) -> u64,
                >(create_ptr),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(u64, *const u16, u64, u32, *mut SpDevinfoDataLayout) -> u32,
                >(open_info_ptr),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(
                        u64,
                        *const u16,
                        u32,
                        *mut SpDeviceInterfaceDataLayout,
                    ) -> u32,
                >(open_iface_ptr),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(
                        u64,
                        *const SpDevinfoDataLayout,
                        *const u8,
                        *mut u32,
                        *mut u8,
                        u32,
                        *mut u32,
                        u32,
                    ) -> u32,
                >(get_prop_ptr),
            )
        };

        // Happy path: alokasi HDEVINFO kosong (GUID null dan non-null) lalu destroy.
        let empty_null = create_fn(core::ptr::null(), 0);
        assert_ne!(empty_null, INVALID_HANDLE_VALUE);
        assert_eq!(setup_di_destroy_device_info_list(empty_null), 1);

        let custom_guid = [0x42u8; 16];
        let empty_guid = create_fn(&custom_guid, 0);
        assert_ne!(empty_guid, INVALID_HANDLE_VALUE);

        // Error path: lookup pada set kosong / pointer null / handle invalid.
        let missing_id = utf8_to_utf16le("HID\\VID_0000&PID_0000\\SLOT_9\0");
        assert_eq!(
            open_info_fn(empty_guid, missing_id.as_ptr(), 0, 0, core::ptr::null_mut()),
            0
        );
        assert_eq!(
            open_info_fn(empty_guid, core::ptr::null(), 0, 0, core::ptr::null_mut()),
            0
        );
        assert_eq!(
            open_iface_fn(empty_guid, missing_id.as_ptr(), 0, core::ptr::null_mut()),
            0
        );
        assert_eq!(
            open_iface_fn(empty_guid, core::ptr::null(), 0, core::ptr::null_mut()),
            0
        );
        assert_eq!(setup_di_destroy_device_info_list(empty_guid), 1);

        // Happy path pada set berisi slot 0.
        let mut st0 = CanonicalGamepadState::neutral(0);
        st0.connected = true;
        let hset = insert_devinfo_set(vec![DevInfoEntry {
            slot: 0,
            state: st0,
        }]);
        let mut inst_id = utf8_to_utf16le(&format_instance_id(0).to_ascii_lowercase());
        inst_id.push(0);
        let mut di_out = SpDevinfoDataLayout {
            cb_size: 32,
            ..SpDevinfoDataLayout::default()
        };
        assert_eq!(open_info_fn(hset, inst_id.as_ptr(), 0, 0, &mut di_out), 1);
        assert_eq!(di_out.dev_inst, dev_inst_for_slot(0));

        // Boundary: cb_size salah ditolak.
        let mut bad_di = SpDevinfoDataLayout {
            cb_size: 16,
            ..SpDevinfoDataLayout::default()
        };
        assert_eq!(open_info_fn(hset, inst_id.as_ptr(), 0, 0, &mut bad_di), 0);

        let mut path_buf = [0u8; 128];
        let path_len = format_hid_device_path(0, &mut path_buf);
        let path_str = core::str::from_utf8(&path_buf[..path_len]).unwrap_or("");
        let mut iface_path = utf8_to_utf16le(&path_str.to_ascii_uppercase());
        iface_path.push(0);
        let mut if_out = SpDeviceInterfaceDataLayout {
            cb_size: 32,
            ..SpDeviceInterfaceDataLayout::default()
        };
        assert_eq!(open_iface_fn(hset, iface_path.as_ptr(), 0, &mut if_out), 1);
        assert_eq!(if_out.interface_class_guid, GUID_DEVINTERFACE_HID);

        let mut bad_if = SpDeviceInterfaceDataLayout {
            cb_size: 16,
            ..SpDeviceInterfaceDataLayout::default()
        };
        assert_eq!(open_iface_fn(hset, iface_path.as_ptr(), 0, &mut bad_if), 0);

        // SetupDiGetDevicePropertyW mengembalikan 0 & required_size=0 untuk key tidak dikenal.
        let devprop_key = [0x01u8; 20];
        let mut prop_type = 99u32;
        let mut req_size = 77u32;
        assert_eq!(
            get_prop_fn(
                hset,
                &di_out,
                devprop_key.as_ptr(),
                &mut prop_type,
                core::ptr::null_mut(),
                0,
                &mut req_size,
                0,
            ),
            0
        );
        assert_eq!(req_size, 0);
        assert_eq!(
            get_prop_fn(
                hset,
                &di_out,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            ),
            0
        );

        assert_eq!(setup_di_destroy_device_info_list(hset), 1);
    }
