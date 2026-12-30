// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `hid.dll`.

use super::*;
    use core::sync::atomic::{AtomicU16, Ordering};
    use linux_host::runtime::hid_hook::{HidDeviceHook, HidReadOutcome, set_active_hid_hook};
    use std::sync::Mutex;
    use windows_runtime::input::hid_gamepad::{
        CanonicalGamepadState, UNIVERSAL_XINPUT_PID, UNIVERSAL_XINPUT_VID, encode_hid_input_report,
    };

    static TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());
    static LAST_RUMBLE_LEFT: AtomicU16 = AtomicU16::new(0);
    static LAST_RUMBLE_RIGHT: AtomicU16 = AtomicU16::new(0);

    struct MockHidHook;
    static MOCK_HID_HOOK: MockHidHook = MockHidHook;

    impl HidDeviceHook for MockHidHook {
        fn open_device(&self, _path_utf8: &[u8], _overlapped: bool) -> Option<u64> {
            Some(0x5400_0000_0000_0001)
        }
        fn read_report(&self, _handle: u64, _dst: &mut [u8], _overlapped: bool) -> HidReadOutcome {
            HidReadOutcome::Pending
        }
        fn poll_overlapped(&self, _handle: u64, _wait: bool, _dst: &mut [u8]) -> HidReadOutcome {
            HidReadOutcome::Pending
        }
        fn write_report(&self, handle: u64, src: &[u8]) -> Option<usize> {
            if handle != 0x5400_0000_0000_0001 {
                return None;
            }
            let (l, r) = decode_hid_output_rumble(src)?;
            LAST_RUMBLE_LEFT.store(l, Ordering::Release);
            LAST_RUMBLE_RIGHT.store(r, Ordering::Release);
            Some(src.len())
        }
        fn cancel_io(&self, _handle: u64) -> bool {
            false
        }
        fn close_device(&self, _handle: u64) -> bool {
            true
        }
        fn query_device_path(&self, _handle: u64, _out: &mut [u8; 128]) -> Option<usize> {
            None
        }
        fn query_slot(&self, handle: u64) -> Option<usize> {
            (handle == 0x5400_0000_0000_0001).then_some(0)
        }
    }

    struct HookGuard(Option<&'static dyn HidDeviceHook>);
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_active_hid_hook(self.0);
        }
    }

    #[test]
    fn hid_api_resolves_all_19_symbols_and_decodes_preparsed_report() {
        let _guard = TEST_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = active_hid_hook();
        set_active_hid_hook(Some(&MOCK_HID_HOOK));
        let _restore = HookGuard(prev);

        let all_19 = [
            "HidD_GetHidGuid",
            "HidD_GetAttributes",
            "HidD_GetManufacturerString",
            "HidD_GetProductString",
            "HidD_GetSerialNumberString",
            "HidD_GetPreparsedData",
            "HidD_FreePreparsedData",
            "HidP_GetCaps",
            "HidP_GetButtonCaps",
            "HidP_GetValueCaps",
            "HidP_GetData",
            "HidP_GetUsageValue",
            "HidP_GetScaledUsageValue",
            "HidP_GetUsagesEx",
            "HidP_MaxDataListLength",
            "HidP_SetUsages",
            "HidP_SetUsageValue",
            "HidD_SetOutputReport",
            "HidD_GetFeature",
        ];
        for sym in all_19 {
            assert!(
                resolve_hid_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing symbol {sym}"
            );
        }

        let mut guid = [0u8; 16];
        hid_d_get_hid_guid(&mut guid);
        assert_eq!(guid, GUID_DEVINTERFACE_HID);

        let h = 0x5400_0000_0000_0001u64;
        let mut attrs = HidAttributesLayout {
            size: 12,
            ..HidAttributesLayout::default()
        };
        assert_eq!(hid_d_get_attributes(h, &mut attrs), 1);
        assert_eq!(attrs.vendor_id, UNIVERSAL_XINPUT_VID);
        assert_eq!(attrs.product_id, UNIVERSAL_XINPUT_PID);

        let mut ppd = 0u64;
        assert_eq!(hid_d_get_preparsed_data(h, &mut ppd), 1);
        assert_ne!(ppd, 0);

        let mut caps = HidCapsLayout::default();
        assert_eq!(hid_p_get_caps(ppd, &mut caps), HIDP_STATUS_SUCCESS);
        assert_eq!(caps.input_report_byte_length, 16);
        assert_eq!(hid_p_max_data_list_length(HIDP_INPUT, ppd), 23);

        let mut btn_caps = HidButtonCapsLayout::default();
        let mut btn_len = 1u16;
        assert_eq!(
            hid_p_get_button_caps(HIDP_INPUT, &mut btn_caps, &mut btn_len, ppd),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(btn_len, 1);

        let mut val_caps = [HidValueCapsLayout::default(); 7];
        let mut val_len = 7u16;
        assert_eq!(
            hid_p_get_value_caps(HIDP_INPUT, val_caps.as_mut_ptr(), &mut val_len, ppd),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(val_len, 7);

        let mut st = CanonicalGamepadState::neutral(0);
        st.buttons_mask = 0b0101; // tombol 1 dan 3
        st.lx = 16_384;
        st.lt = 200;
        let report = encode_hid_input_report(&st);

        let mut data = [HidDataLayout::default(); 23];
        let mut data_len = 23u32;
        assert_eq!(
            hid_p_get_data(
                HIDP_INPUT,
                data.as_mut_ptr(),
                &mut data_len,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(data_len, 9); // 2 tombol + 7 sumbu

        let mut raw_lt = 0u32;
        assert_eq!(
            hid_p_get_usage_value(
                HIDP_INPUT,
                HID_USAGE_PAGE_GENERIC,
                0,
                0x32,
                &mut raw_lt,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(raw_lt, 200);

        let mut scaled_lx = 0i32;
        assert_eq!(
            hid_p_get_scaled_usage_value(
                HIDP_INPUT,
                HID_USAGE_PAGE_GENERIC,
                0,
                0x30,
                &mut scaled_lx,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(scaled_lx, 16_384);

        let mut usages = [HidUsageAndPageLayout::default(); 16];
        let mut usages_len = 16u32;
        assert_eq!(
            hid_p_get_usages_ex(
                HIDP_INPUT,
                0,
                usages.as_mut_ptr(),
                &mut usages_len,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(usages_len, 2);
        assert_eq!(usages[0].usage, 1);
        assert_eq!(usages[1].usage, 3);

        assert_eq!(hid_d_free_preparsed_data(ppd), 1);
    }

    #[test]
    fn hid_api_output_report_and_fallback_safety() {
        let _guard = TEST_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = active_hid_hook();
        set_active_hid_hook(Some(&MOCK_HID_HOOK));
        let _restore = HookGuard(prev);

        LAST_RUMBLE_LEFT.store(0, Ordering::Release);
        LAST_RUMBLE_RIGHT.store(0, Ordering::Release);
        let h = 0x5400_0000_0000_0001u64;

        let short = [HID_REPORT_ID, 1, 2];
        assert_eq!(hid_d_set_output_report(h, short.as_ptr(), 3), 0);
        assert_eq!(hid_d_set_output_report(h, core::ptr::null(), 8), 0);

        let mut out = [0u8; 8];
        out[0] = HID_REPORT_ID;
        out[1..3].copy_from_slice(&0x1234u16.to_le_bytes());
        out[3..5].copy_from_slice(&0x5678u16.to_le_bytes());
        assert_eq!(hid_d_set_output_report(h, out.as_ptr(), 8), 1);
        assert_eq!(LAST_RUMBLE_LEFT.load(Ordering::Acquire), 0x1234);
        assert_eq!(LAST_RUMBLE_RIGHT.load(Ordering::Acquire), 0x5678);

        let mut caps = HidCapsLayout::default();
        assert_eq!(
            hid_p_get_caps(0xDEAD_BEEF, &mut caps),
            HIDP_STATUS_INVALID_PREPARSED_DATA
        );

        let ext_buf = HidPreparsedDescriptorLayout::new_for_slot(0);
        let ext_addr = core::ptr::from_ref(&ext_buf).addr() as u64;
        register_external_preparsed(ext_addr, 0);
        assert_eq!(hid_p_get_caps(ext_addr, &mut caps), HIDP_STATUS_SUCCESS);
        let _ = free_preparsed_token(ext_addr);

        let ppd = alloc_preparsed_for_slot(0);
        let mut rep = [0u8; 16];
        let mut short_len = 1u32;
        let bad_usage = 99u16;
        assert_eq!(
            hid_p_set_usages(
                HIDP_INPUT,
                HID_USAGE_PAGE_BUTTON,
                0,
                &bad_usage,
                &mut short_len,
                ppd,
                rep.as_mut_ptr(),
                8,
            ),
            HIDP_STATUS_INVALID_REPORT_LENGTH
        );
        assert_eq!(
            hid_p_set_usages(
                HIDP_INPUT,
                HID_USAGE_PAGE_BUTTON,
                0,
                &bad_usage,
                &mut short_len,
                ppd,
                rep.as_mut_ptr(),
                16,
            ),
            HIDP_STATUS_USAGE_NOT_FOUND
        );
        assert_eq!(short_len, 0);
        assert_eq!(
            hid_p_set_usage_value(
                HIDP_INPUT,
                HID_USAGE_PAGE_GENERIC,
                0,
                0x39,
                256,
                ppd,
                rep.as_mut_ptr(),
                16,
            ),
            HIDP_STATUS_VALUE_OUT_OF_RANGE
        );
        assert_eq!(hid_d_free_preparsed_data(ppd), 1);
    }
