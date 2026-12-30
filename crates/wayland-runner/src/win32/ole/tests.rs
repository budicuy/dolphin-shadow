// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `ole32.dll`, `oleaut32.dll`, dan WASAPI/`mmdevapi`.

use super::*;
use portable_executable::SymbolLookup;

    const OLE32_NAMES: &[&str] = &[
        "CoCreateFreeThreadedMarshaler",
        "CoCreateGuid",
        "CoCreateInstance",
        "CoGetContextToken",
        "CoInitialize",
        "CoInitializeEx",
        "CoInitializeSecurity",
        "CoSetProxyBlanket",
        "CoTaskMemAlloc",
        "CoTaskMemFree",
        "CoUninitialize",
        "PropVariantClear",
        "PropVariantCopy",
        "StringFromGUID2",
    ];
    const OLEAUT32_ORDINALS: &[u16] = &[2, 4, 6, 7, 8, 9, 12, 23, 24];

    #[test]
    fn ole_com_resolves_all_symbols_ordinals_and_wasapi_vtable_lifecycle() {
        for name in OLE32_NAMES {
            assert!(
                resolve_ole32_symbol(SymbolLookup::Name(name)).is_some(),
                "missing ole32 symbol {name}"
            );
        }
        for ord in OLEAUT32_ORDINALS {
            assert!(
                resolve_oleaut32_symbol(SymbolLookup::Ordinal(*ord)).is_some(),
                "missing oleaut32 ordinal #{ord}"
            );
        }

        // BSTR round-trip
        let src: Vec<u16> = "HSR".encode_utf16().chain(core::iter::once(0)).collect();
        let bstr = oa_sys_alloc_string(src.as_ptr());
        assert!(!bstr.is_null());
        assert_eq!(oa_sys_string_len(bstr), 3);
        oa_sys_free_string(bstr);

        // CoTaskMem round-trip
        let mem = ole_co_task_mem_alloc(64);
        assert!(!mem.is_null());
        ole_co_task_mem_free(mem);

        // WASAPI full COM vtable lifecycle
        assert_eq!(ole_co_init_ex(0, 0), S_OK);
        let mut enum_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &CLSID_MMDEVICE_ENUMERATOR,
                &mut enum_raw
            ),
            S_OK
        );
        let enumerator = enum_raw.cast::<MmDeviceEnumeratorObj>();
        assert!(!enumerator.is_null());
        let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
        // SAFETY: `enumerator` berasal dari `CoCreateInstance` dan `vtbl` statis valid.
        unsafe {
            assert_eq!(((*(*enumerator).vtbl).get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
            let client = client_raw.cast::<AudioClientObj>();
            let mut fmt_ptr: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*client).vtbl).get_mix_format)(client, &mut fmt_ptr), S_OK);
            assert!(!fmt_ptr.is_null());
            ole_co_task_mem_free(fmt_ptr);
            assert_eq!(((*(*client).vtbl).initialize)(client, 0, 0, 100_000, 0, core::ptr::null(), core::ptr::null()), S_OK);
            let mut buf_frames = 0u32;
            assert_eq!(((*(*client).vtbl).get_buffer_size)(client, &mut buf_frames), S_OK);
            assert!(buf_frames >= 2048);
            let mut rc_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*client).vtbl).get_service)(client, &IID_IAUDIO_RENDER_CLIENT, &mut rc_raw), S_OK);
            let rc = rc_raw.cast::<AudioRenderClientObj>();
            let mut pcm_ptr: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, 256, &mut pcm_ptr), S_OK);
            assert!(!pcm_ptr.is_null());
            assert_eq!(((*(*rc).vtbl).release_buffer)(rc, 256, 0), S_OK);
            assert_eq!(((*(*client).vtbl).start)(client), S_OK);
            assert_eq!(((*(*client).vtbl).stop)(client), S_OK);
            assert_eq!(((*(*rc).vtbl).release)(rc), 0);
            assert_eq!(((*(*client).vtbl).release)(client), 0);
            assert_eq!(((*(*dev).vtbl).release)(dev), 0);
            assert_eq!(((*(*enumerator).vtbl).release)(enumerator), 0);
        }
        ole_co_uninit();
    }

    #[test]
    fn ole_com_rejects_oversized_or_overlapping_get_buffer_wrong_iid_and_variant_change_type() {
        let mut enum_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &IID_IAUDIO_RENDER_CLIENT,
                &mut enum_raw,
            ),
            E_NOINTERFACE
        );
        assert!(enum_raw.is_null());

        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &IID_IMMDEVICE_ENUMERATOR,
                &mut enum_raw,
            ),
            S_OK
        );
        let enumerator = enum_raw.cast::<MmDeviceEnumeratorObj>();
        let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
        // SAFETY: Vtable COM valid.
        unsafe {
            assert_eq!(((*(*enumerator).vtbl).get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
            let mut bogus: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).query_interface)(dev, &IID_IAUDIO_RENDER_CLIENT, &mut bogus), E_NOINTERFACE);
            assert!(bogus.is_null());
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
            let client = client_raw.cast::<AudioClientObj>();
            let mut rc_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*client).vtbl).get_service)(client, &IID_IAUDIO_RENDER_CLIENT, &mut rc_raw), S_OK);
            let rc = rc_raw.cast::<AudioRenderClientObj>();
            let mut p1: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, u32::MAX, &mut p1), AUDCLNT_E_BUFFER_TOO_LARGE);
            assert!(p1.is_null());
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, 64, &mut p1), S_OK);
            let mut p2: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*rc).vtbl).get_buffer)(rc, 64, &mut p2), AUDCLNT_E_OUTOFORDER);
            assert_eq!(((*(*rc).vtbl).release_buffer)(rc, 64, 0), S_OK);
            assert_eq!(((*(*rc).vtbl).release)(rc), 0);
            assert_eq!(((*(*client).vtbl).release)(client), 0);
            assert_eq!(((*(*dev).vtbl).release)(dev), 0);
            assert_eq!(((*(*enumerator).vtbl).release)(enumerator), 0);
        }

        // Ordinal #12 adalah VariantChangeType: konversi vt berbeda mengembalikan E_NOTIMPL.
        let mut src = [0u8; 24];
        src[0..2].copy_from_slice(&3u16.to_le_bytes()); // VT_I4
        let mut dst = [0u8; 24];
        assert_eq!(oa_variant_change_type(dst.as_mut_ptr(), src.as_ptr(), 0, 8), E_NOTIMPL);
        assert_eq!(oa_variant_change_type(src.as_mut_ptr(), src.as_ptr(), 0, 3), S_OK);
    }

    #[test]
    fn ole_co_get_context_token_returns_error_instead_of_fake_pointer() {
        let mut token = 0xDEAD_BEEFu64;
        let hr = ole_co_get_context_token(&mut token);
        assert_eq!(hr, 0x8004_01F0, "CoGetContextToken must not fabricate S_OK with fake pointer");
        assert_eq!(token, 0);
    }

    #[test]
    fn ole32_initialize_spy_symbols_resolve() {
        for sym in ["CoRegisterInitializeSpy", "CoRevokeInitializeSpy"] {
            assert!(
                resolve_ole32_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing ole32 wave5a symbol: {sym}"
            );
        }
        let mut cookie = 0u64;
        assert_eq!(ole_co_register_init_spy(core::ptr::null(), &mut cookie), S_OK);
        assert_eq!(ole_co_revoke_init_spy(cookie), S_OK);
        assert!(resolve_ole32_symbol(SymbolLookup::Name("OleInitialize")).is_some());
        assert!(resolve_ole32_symbol(SymbolLookup::Name("OleUninitialize")).is_some());
        assert!(resolve_ole32_symbol(SymbolLookup::Name("RoInitialize")).is_some());
        assert!(resolve_ole32_symbol(SymbolLookup::Name("RoUninitialize")).is_some());
    }

    #[test]
    fn oleaut32_resolves_all_22_ordinals_without_collision() {
        let reg = windows_runtime::symbols::SymbolRegistry::full();
        let mut seen = Vec::new();
        let mut count = 0usize;
        for entry in reg.ordinal_entries() {
            if entry.library == "oleaut32.dll" {
                let Some(va) = resolve_oleaut32_symbol(SymbolLookup::Ordinal(entry.ordinal)) else {
                    panic!("missing oleaut32.dll!#{}", entry.ordinal);
                };
                assert_ne!(va.as_u64(), 0);
                assert!(!seen.contains(&entry.ordinal));
                seen.push(entry.ordinal);
                count += 1;
            }
        }
        assert_eq!(count, 22);
        // Critical #3: SafeArrayGetDim (#17), VariantTimeToSystemTime (#185), SafeArrayCreateVector (#411) return 0/NULL; VarUI4FromStr (#277) returns E_NOTIMPL.
        let call_ord = |ord: u16| -> u64 {
            let va = resolve_oleaut32_symbol(SymbolLookup::Ordinal(ord))
                .unwrap_or(portable_executable::VirtualAddress::new(0));
            assert_ne!(va.as_u64(), 0);
            // SAFETY: Alamat berasal dari resolver `extern "win64"` stub nol-argumen.
            let f: extern "win64" fn() -> u64 = unsafe {
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va.as_u64()).unwrap_or(0),
                ))
            };
            f()
        };
        assert_eq!(call_ord(17), 0);
        assert_eq!(call_ord(185), 0);
        assert_eq!(call_ord(277), u64::from(E_NOTIMPL));
        assert_eq!(call_ord(411), 0);
    }

    #[test]
    fn ole_com_device_collection_property_store_endpoint_audioclient3_and_event_pacing() {
        let mut enum_raw: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            ole_co_create_instance(
                &CLSID_MMDEVICE_ENUMERATOR,
                core::ptr::null_mut(),
                1,
                &IID_IMMDEVICE_ENUMERATOR,
                &mut enum_raw,
            ),
            S_OK
        );
        let enumerator = enum_raw.cast::<MmDeviceEnumeratorObj>();
        // SAFETY: Vtable COM statis valid.
        unsafe {
            // 1. EnumAudioEndpoints(eRender=0) -> 1 device; eCapture=1 -> 0 devices.
            let mut coll_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*(*enumerator).vtbl).enum_audio_endpoints)(enumerator, 0, 1, &mut coll_raw),
                S_OK
            );
            let coll = coll_raw.cast::<MmDeviceCollectionObj>();
            let mut cnt = 99u32;
            assert_eq!(((*(*coll).vtbl).get_count)(coll, &mut cnt), S_OK);
            assert_eq!(cnt, 1);
            let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
            assert_eq!(((*(*coll).vtbl).item)(coll, 0, &mut dev), S_OK);
            assert!(!dev.is_null());
            let mut bogus_dev: *mut MmDeviceObj = core::ptr::null_mut();
            assert_eq!(((*(*coll).vtbl).item)(coll, 1, &mut bogus_dev), E_INVALIDARG);
            assert_eq!(((*(*coll).vtbl).release)(coll), 0);

            let mut cap_coll_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*(*enumerator).vtbl).enum_audio_endpoints)(enumerator, 1, 1, &mut cap_coll_raw),
                S_OK
            );
            let cap_coll = cap_coll_raw.cast::<MmDeviceCollectionObj>();
            assert_eq!(((*(*cap_coll).vtbl).get_count)(cap_coll, &mut cnt), S_OK);
            assert_eq!(cnt, 0);
            assert_eq!(((*(*cap_coll).vtbl).release)(cap_coll), 0);

            // 2. IMMEndpoint via QueryInterface -> eRender (0) + identitas COM IUnknown/IMMDevice utuh.
            let mut ep_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).query_interface)(dev, &IID_IMMENDPOINT, &mut ep_raw), S_OK);
            let ep = ep_raw.cast::<MmEndpointObj>();
            let mut flow = 99u32;
            assert_eq!(((*(*ep).vtbl).get_data_flow)(ep, &mut flow), S_OK);
            assert_eq!(flow, 0);
            // QueryInterface balik dari IMMEndpoint -> IMMDevice dan IUnknown wajib mengembalikan
            // pointer identitas yang sama persis dengan `dev`.
            let mut dev_back: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*ep).vtbl).query_interface)(ep, &IID_IMMDEVICE, &mut dev_back), S_OK);
            assert_eq!(dev_back, dev.cast::<u8>());
            let mut unk_from_ep: *mut u8 = core::ptr::null_mut();
            let mut unk_from_dev: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*ep).vtbl).query_interface)(ep, &IID_IUNKNOWN, &mut unk_from_ep), S_OK);
            assert_eq!(((*(*dev).vtbl).query_interface)(dev, &IID_IUNKNOWN, &mut unk_from_dev), S_OK);
            assert_eq!(unk_from_ep, unk_from_dev);
            assert_eq!(unk_from_ep, dev.cast::<u8>());
            let _ = ((*(*dev).vtbl).release)(dev);
            let _ = ((*(*dev).vtbl).release)(dev);
            let _ = ((*(*dev).vtbl).release)(dev);
            assert_eq!(((*(*ep).vtbl).release)(ep), 1);

            // 3. IPropertyStore -> PKEY_Device_FriendlyName (VT_LPWSTR=31) & PKEY_AudioEngine_DeviceFormat (VT_BLOB=65).
            let mut ps_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*dev).vtbl).open_property_store)(dev, 0, &mut ps_raw), S_OK);
            let ps = ps_raw.cast::<PropertyStoreObj>();
            let mut pv_name = [0u8; 24];
            assert_eq!(
                ((*(*ps).vtbl).get_value)(ps, &PKEY_DEVICE_FRIENDLY_NAME, pv_name.as_mut_ptr()),
                S_OK
            );
            assert_eq!(u16::from_le_bytes([pv_name[0], pv_name[1]]), 31);
            assert_eq!(ole_prop_variant_clear(pv_name.as_mut_ptr()), S_OK);

            let mut pv_fmt = [0u8; 24];
            assert_eq!(
                ((*(*ps).vtbl).get_value)(ps, &PKEY_AUDIO_ENGINE_DEVICE_FORMAT, pv_fmt.as_mut_ptr()),
                S_OK
            );
            assert_eq!(u16::from_le_bytes([pv_fmt[0], pv_fmt[1]]), 65);
            assert_eq!(u32::from_le_bytes([pv_fmt[8], pv_fmt[9], pv_fmt[10], pv_fmt[11]]), 40);
            assert_eq!(ole_prop_variant_clear(pv_fmt.as_mut_ptr()), S_OK);
            assert_eq!(((*(*ps).vtbl).release)(ps), 0);

            // 4. IAudioClient3 via Activate + SetEventHandle + Start/Stop/Release joins pacing thread cleanly.
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*(*dev).vtbl).activate)(dev, &IID_IAUDIO_CLIENT3, 1, core::ptr::null(), &mut client_raw),
                S_OK
            );
            let client = client_raw.cast::<AudioClientObj>();
            assert_eq!(((*(*client).vtbl).set_event_handle)(client, 0x1234), S_OK);
            assert_eq!(((*(*client).vtbl).start)(client), S_OK);
            std::thread::sleep(std::time::Duration::from_millis(25));
            assert_eq!(((*(*client).vtbl).stop)(client), S_OK);
            assert_eq!(((*(*client).vtbl).release)(client), 0);

            assert_eq!(((*(*dev).vtbl).release)(dev), 0);
            assert_eq!(((*(*enumerator).vtbl).release)(enumerator), 0);
        }
    }
