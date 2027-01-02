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
            assert_eq!(((*enumerator).header.vtbl.get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*dev).header.vtbl.activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
            let client = client_raw.cast::<AudioClientObj>();
            let mut fmt_ptr: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*client).header.vtbl.get_mix_format)(client, &mut fmt_ptr), S_OK);
            assert!(!fmt_ptr.is_null());
            ole_co_task_mem_free(fmt_ptr);
            assert_eq!(((*client).header.vtbl.initialize)(client, 0, 0, 100_000, 0, core::ptr::null(), core::ptr::null()), S_OK);
            let mut buf_frames = 0u32;
            assert_eq!(((*client).header.vtbl.get_buffer_size)(client, &mut buf_frames), S_OK);
            assert!(buf_frames >= 2048);
            let mut rc_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*client).header.vtbl.get_service)(client, &IID_IAUDIO_RENDER_CLIENT, &mut rc_raw), S_OK);
            let rc = rc_raw.cast::<AudioRenderClientObj>();
            let mut pcm_ptr: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*rc).header.vtbl.get_buffer)(rc, 256, &mut pcm_ptr), S_OK);
            assert!(!pcm_ptr.is_null());
            assert_eq!(((*rc).header.vtbl.release_buffer)(rc, 256, 0), S_OK);
            assert_eq!(((*client).header.vtbl.start)(client), S_OK);
            assert_eq!(((*client).header.vtbl.stop)(client), S_OK);
            assert_eq!(((*rc).header.vtbl.release)(rc), 0);
            assert_eq!(((*client).header.vtbl.release)(client), 0);
            assert_eq!(((*dev).header.vtbl.release)(dev), 0);
            assert_eq!(((*enumerator).header.vtbl.release)(enumerator), 0);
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
            assert_eq!(((*enumerator).header.vtbl.get_default_audio_endpoint)(enumerator, 0, 0, &mut dev), S_OK);
            let mut bogus: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*dev).header.vtbl.query_interface)(dev, &IID_IAUDIO_RENDER_CLIENT, &mut bogus), E_NOINTERFACE);
            assert!(bogus.is_null());
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*dev).header.vtbl.activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw), S_OK);
            let client = client_raw.cast::<AudioClientObj>();
            let mut rc_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*client).header.vtbl.get_service)(client, &IID_IAUDIO_RENDER_CLIENT, &mut rc_raw), S_OK);
            let rc = rc_raw.cast::<AudioRenderClientObj>();
            let mut p1: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*rc).header.vtbl.get_buffer)(rc, u32::MAX, &mut p1), AUDCLNT_E_BUFFER_TOO_LARGE);
            assert!(p1.is_null());
            assert_eq!(((*rc).header.vtbl.get_buffer)(rc, 64, &mut p1), S_OK);
            let mut p2: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*rc).header.vtbl.get_buffer)(rc, 64, &mut p2), AUDCLNT_E_OUTOFORDER);
            assert_eq!(((*rc).header.vtbl.release_buffer)(rc, 64, 0), S_OK);
            assert_eq!(((*rc).header.vtbl.release)(rc), 0);
            assert_eq!(((*client).header.vtbl.release)(client), 0);
            assert_eq!(((*dev).header.vtbl.release)(dev), 0);
            assert_eq!(((*enumerator).header.vtbl.release)(enumerator), 0);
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
        assert_eq!(count, 23);
        // VariantTimeToSystemTime (#185), SafeArrayCreateVector (#411) return 0/NULL; VarUI4FromStr (#277) returns E_NOTIMPL.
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
        assert_eq!(call_ord(185), 0);
        assert_eq!(call_ord(277), u64::from(E_NOTIMPL));
        assert_eq!(call_ord(411), 0);
    }

    #[test]
    fn oleaut32_safearray_lifecycle_1d_2d_negative_lbound_and_errors() {
        const DISP_E_BADINDEX: u32 = 0x8002_000B;
        assert_eq!(core::mem::size_of::<SafeArrayBoundLayout>(), 8);
        assert_eq!(core::mem::size_of::<SafeArrayLayout>(), 32);

        let resolve_ord = |ord: u16| {
            let Some(va) = resolve_oleaut32_symbol(SymbolLookup::Ordinal(ord)) else {
                panic!("missing oleaut32.dll!#{ord}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Seluruh ordinal berasal dari `resolve_oleaut32_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let sa_create: extern "win64" fn(
                u16,
                u32,
                *const SafeArrayBoundLayout,
            ) -> *mut SafeArrayLayout = core::mem::transmute(resolve_ord(15));
            let sa_destroy: extern "win64" fn(*mut SafeArrayLayout) -> u32 =
                core::mem::transmute(resolve_ord(16));
            let sa_get_dim: extern "win64" fn(*const SafeArrayLayout) -> u32 =
                core::mem::transmute(resolve_ord(17));
            let sa_get_ubound: extern "win64" fn(*const SafeArrayLayout, u32, *mut i32) -> u32 =
                core::mem::transmute(resolve_ord(19));
            let sa_get_lbound: extern "win64" fn(*const SafeArrayLayout, u32, *mut i32) -> u32 =
                core::mem::transmute(resolve_ord(20));
            let sa_access: extern "win64" fn(*mut SafeArrayLayout, *mut *mut u8) -> u32 =
                core::mem::transmute(resolve_ord(23));
            let sa_unaccess: extern "win64" fn(*mut SafeArrayLayout) -> u32 =
                core::mem::transmute(resolve_ord(24));

            // 1D VT_I4 (3), 5 elemen mulai indeks 0
            let b1 = [SafeArrayBoundLayout {
                c_elements: 5,
                l_lbound: 0,
            }];
            let psa1 = sa_create(3, 1, b1.as_ptr());
            assert!(!psa1.is_null());
            assert_eq!(sa_get_dim(psa1), 1);
            let mut lb = -99i32;
            let mut ub = -99i32;
            assert_eq!(sa_get_lbound(psa1, 1, &mut lb), S_OK);
            assert_eq!(sa_get_ubound(psa1, 1, &mut ub), S_OK);
            assert_eq!((lb, ub), (0, 4));
            assert_eq!(sa_get_lbound(psa1, 0, &mut lb), DISP_E_BADINDEX);
            assert_eq!(sa_get_ubound(psa1, 2, &mut ub), DISP_E_BADINDEX);

            let mut data: *mut u8 = core::ptr::null_mut();
            assert_eq!(sa_access(psa1, &mut data), S_OK);
            assert!(!data.is_null());
            let ints = core::slice::from_raw_parts_mut(data.cast::<i32>(), 5);
            assert_eq!(ints, &[0, 0, 0, 0, 0]);
            ints[2] = 42;
            assert_eq!(ints[2], 42);
            assert_eq!(sa_unaccess(psa1), S_OK);
            assert_eq!(sa_destroy(psa1), S_OK);

            // 2D VT_UI1 (17), Win32 right-to-left: dim 1 = rgsabound[1], dim 2 = rgsabound[0]
            let b2 = [
                SafeArrayBoundLayout {
                    c_elements: 3,
                    l_lbound: -2,
                },
                SafeArrayBoundLayout {
                    c_elements: 4,
                    l_lbound: 1,
                },
            ];
            let psa2 = sa_create(17, 2, b2.as_ptr());
            assert!(!psa2.is_null());
            assert_eq!(sa_get_dim(psa2), 2);
            assert_eq!(sa_get_lbound(psa2, 1, &mut lb), S_OK);
            assert_eq!(sa_get_ubound(psa2, 1, &mut ub), S_OK);
            assert_eq!((lb, ub), (1, 4));
            assert_eq!(sa_get_lbound(psa2, 2, &mut lb), S_OK);
            assert_eq!(sa_get_ubound(psa2, 2, &mut ub), S_OK);
            assert_eq!((lb, ub), (-2, 0));
            assert_eq!(sa_destroy(psa2), S_OK);

            // Error paths
            assert!(sa_create(3, 0, b1.as_ptr()).is_null());
            assert!(sa_create(3, 65, b1.as_ptr()).is_null());
            assert!(sa_create(3, 1, core::ptr::null()).is_null());
            assert!(sa_create(0, 1, b1.as_ptr()).is_null()); // VT_EMPTY
            assert!(sa_create(1, 1, b1.as_ptr()).is_null()); // VT_NULL
            assert!(sa_create(0x2003, 1, b1.as_ptr()).is_null()); // VT_ARRAY | VT_I4
            assert!(sa_create(0x4003, 1, b1.as_ptr()).is_null()); // VT_BYREF | VT_I4
            let b_overflow = [
                SafeArrayBoundLayout {
                    c_elements: u32::MAX,
                    l_lbound: 0,
                },
                SafeArrayBoundLayout {
                    c_elements: 2,
                    l_lbound: 0,
                },
            ];
            assert!(sa_create(3, 2, b_overflow.as_ptr()).is_null());

            // Null safety
            assert_eq!(sa_destroy(core::ptr::null_mut()), S_OK);
            assert_eq!(sa_get_dim(core::ptr::null()), 0);
            assert_eq!(sa_get_lbound(core::ptr::null(), 1, &mut lb), E_INVALIDARG);
            assert_eq!(sa_get_ubound(core::ptr::null(), 1, &mut ub), E_INVALIDARG);
            assert_eq!(sa_access(core::ptr::null_mut(), &mut data), E_INVALIDARG);

            // cElements == 0 -> lLbound - 1
            let b_empty = [SafeArrayBoundLayout {
                c_elements: 0,
                l_lbound: 5,
            }];
            let psa_empty = sa_create(3, 1, b_empty.as_ptr());
            assert!(!psa_empty.is_null());
            assert_eq!(sa_get_ubound(psa_empty, 1, &mut ub), S_OK);
            assert_eq!(ub, 4);
            assert_eq!(sa_destroy(psa_empty), S_OK);

            // Underflow lLbound == i32::MIN, cElements == 0
            let b_under = [SafeArrayBoundLayout {
                c_elements: 0,
                l_lbound: i32::MIN,
            }];
            let psa_under = sa_create(3, 1, b_under.as_ptr());
            assert!(!psa_under.is_null());
            assert_eq!(sa_get_ubound(psa_under, 1, &mut ub), DISP_E_BADINDEX);
            assert_eq!(sa_destroy(psa_under), S_OK);
        }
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
                ((*enumerator).header.vtbl.enum_audio_endpoints)(enumerator, 0, 1, &mut coll_raw),
                S_OK
            );
            let coll = coll_raw.cast::<MmDeviceCollectionObj>();
            let mut cnt = 99u32;
            assert_eq!(((*coll).header.vtbl.get_count)(coll, &mut cnt), S_OK);
            assert_eq!(cnt, 1);
            let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
            assert_eq!(((*coll).header.vtbl.item)(coll, 0, &mut dev), S_OK);
            assert!(!dev.is_null());
            let mut bogus_dev: *mut MmDeviceObj = core::ptr::null_mut();
            assert_eq!(((*coll).header.vtbl.item)(coll, 1, &mut bogus_dev), E_INVALIDARG);
            assert_eq!(((*coll).header.vtbl.release)(coll), 0);

            let mut cap_coll_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*enumerator).header.vtbl.enum_audio_endpoints)(enumerator, 1, 1, &mut cap_coll_raw),
                S_OK
            );
            let cap_coll = cap_coll_raw.cast::<MmDeviceCollectionObj>();
            assert_eq!(((*cap_coll).header.vtbl.get_count)(cap_coll, &mut cnt), S_OK);
            assert_eq!(cnt, 0);
            assert_eq!(((*cap_coll).header.vtbl.release)(cap_coll), 0);

            // 2. IMMEndpoint via QueryInterface -> eRender (0) + identitas COM IUnknown/IMMDevice utuh.
            let mut ep_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*dev).header.vtbl.query_interface)(dev, &IID_IMMENDPOINT, &mut ep_raw), S_OK);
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
            assert_eq!(((*dev).header.vtbl.query_interface)(dev, &IID_IUNKNOWN, &mut unk_from_dev), S_OK);
            assert_eq!(unk_from_ep, unk_from_dev);
            assert_eq!(unk_from_ep, dev.cast::<u8>());
            let _ = ((*dev).header.vtbl.release)(dev);
            let _ = ((*dev).header.vtbl.release)(dev);
            let _ = ((*dev).header.vtbl.release)(dev);
            assert_eq!(((*(*ep).vtbl).release)(ep), 1);

            // 3. IPropertyStore -> PKEY_Device_FriendlyName (VT_LPWSTR=31) & PKEY_AudioEngine_DeviceFormat (VT_BLOB=65).
            let mut ps_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*dev).header.vtbl.open_property_store)(dev, 0, &mut ps_raw), S_OK);
            let ps = ps_raw.cast::<PropertyStoreObj>();
            let mut pv_name = [0u8; 24];
            assert_eq!(
                ((*ps).header.vtbl.get_value)(ps, &PKEY_DEVICE_FRIENDLY_NAME, pv_name.as_mut_ptr()),
                S_OK
            );
            assert_eq!(u16::from_le_bytes([pv_name[0], pv_name[1]]), 31);
            assert_eq!(ole_prop_variant_clear(pv_name.as_mut_ptr()), S_OK);

            let mut pv_fmt = [0u8; 24];
            assert_eq!(
                ((*ps).header.vtbl.get_value)(ps, &PKEY_AUDIO_ENGINE_DEVICE_FORMAT, pv_fmt.as_mut_ptr()),
                S_OK
            );
            assert_eq!(u16::from_le_bytes([pv_fmt[0], pv_fmt[1]]), 65);
            assert_eq!(u32::from_le_bytes([pv_fmt[8], pv_fmt[9], pv_fmt[10], pv_fmt[11]]), 40);
            assert_eq!(ole_prop_variant_clear(pv_fmt.as_mut_ptr()), S_OK);
            assert_eq!(((*ps).header.vtbl.release)(ps), 0);

            // 4. IAudioClient3 via Activate + SetEventHandle + Start/Stop/Release joins pacing thread cleanly.
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*dev).header.vtbl.activate)(dev, &IID_IAUDIO_CLIENT3, 1, core::ptr::null(), &mut client_raw),
                S_OK
            );
            let client = client_raw.cast::<AudioClientObj>();
            assert_eq!(((*client).header.vtbl.set_event_handle)(client, 0x1234), S_OK);
            assert_eq!(((*client).header.vtbl.start)(client), S_OK);
            std::thread::sleep(std::time::Duration::from_millis(25));
            assert_eq!(((*client).header.vtbl.stop)(client), S_OK);
            assert_eq!(((*client).header.vtbl.release)(client), 0);

            assert_eq!(((*dev).header.vtbl.release)(dev), 0);
            assert_eq!(((*enumerator).header.vtbl.release)(enumerator), 0);
        }
    }

    #[test]
    fn wasapi_is_format_supported_rejects_16ch_with_s_false_and_closest_2ch_mix_format() {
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
            let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
            assert_eq!(
                ((*enumerator).header.vtbl.get_default_audio_endpoint)(enumerator, 0, 0, &mut dev),
                S_OK
            );
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*dev).header.vtbl.activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw),
                S_OK
            );
            let client = client_raw.cast::<AudioClientObj>();
            // Build 16-ch 48kHz 32-bit IEEE float WAVEFORMATEX (CriWare probe).
            let mut fmt16 = [0u8; 40];
            fmt16[0..2].copy_from_slice(&0x0003u16.to_le_bytes()); // WAVE_FORMAT_IEEE_FLOAT
            fmt16[2..4].copy_from_slice(&16u16.to_le_bytes()); // nChannels = 16
            fmt16[4..8].copy_from_slice(&48_000u32.to_le_bytes()); // nSamplesPerSec = 48000
            fmt16[8..12].copy_from_slice(&(48_000u32 * 64).to_le_bytes());
            fmt16[12..14].copy_from_slice(&64u16.to_le_bytes()); // nBlockAlign = 64
            fmt16[14..16].copy_from_slice(&32u16.to_le_bytes()); // wBitsPerSample = 32

            let mut closest: *mut u8 = core::ptr::null_mut();
            let hr_sup = ((*client).header.vtbl.is_format_supported)(
                client,
                0, // AUDCLNT_SHAREMODE_SHARED
                fmt16.as_ptr(),
                &mut closest,
            );
            assert_eq!(hr_sup, 1, "16-ch shared probe must return S_FALSE (1)");
            assert!(!closest.is_null(), "closest match must be populated");
            let closest_ch = closest.add(2).cast::<u16>().read_unaligned();
            let closest_rate = closest.add(4).cast::<u32>().read_unaligned();
            assert_eq!(closest_ch, 2);
            assert_eq!(closest_rate, 48_000);
            ole_co_task_mem_free(closest);

            let hr_init = ((*client).header.vtbl.initialize)(
                client,
                0,
                0,
                0,
                0,
                fmt16.as_ptr(),
                core::ptr::null(),
            );
            assert_eq!(
                hr_init, 0x8889_0008,
                "Initialize with unsupported 16-ch format must return AUDCLNT_E_UNSUPPORTED_FORMAT"
            );

            // IAudioClient3::InitializeSharedAudioStream must also reject unsupported 16-ch format.
            let mut client3_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*dev).header.vtbl.activate)(dev, &IID_IAUDIO_CLIENT3, 1, core::ptr::null(), &mut client3_raw),
                S_OK
            );
            let client3 = client3_raw.cast::<AudioClientObj>();
            let hr_shared3 = ((*client3).header.vtbl.initialize_shared_audio_stream)(
                client3,
                0,
                480,
                fmt16.as_ptr(),
                core::ptr::null(),
            );
            assert_eq!(
                hr_shared3, 0x8889_0008,
                "IAudioClient3::InitializeSharedAudioStream must reject unsupported 16-ch format"
            );
            assert_eq!(((*client3).header.vtbl.release)(client3), 0);

            assert_eq!(((*client).header.vtbl.release)(client), 0);
            assert_eq!(((*dev).header.vtbl.release)(dev), 0);
            assert_eq!(((*enumerator).header.vtbl.release)(enumerator), 0);
        }
    }

    #[test]
    fn ole_co_initialize_ex_sets_teb_reserved_for_ole_apartment_flags() {
        let handle = std::thread::spawn(|| {
            let Ok(mut ctx) = linux_host::runtime::thread::ThreadContext::allocate(
                0x1_4000_0000,
                0x7FFF_1000,
                0x7FFF_0000,
            ) else {
                panic!("ThreadContext::allocate failed");
            };
            let self_ptr = core::ptr::from_mut(&mut ctx);
            ctx.set_host_context_ptr(self_ptr);
            assert_eq!(ctx.install_gs(), Ok(()));

            let read_reserved_for_ole = || -> u64 {
                let val: u64;
                // SAFETY: `ctx.install_gs()` memasang TEB valid >= 0x1788 byte di `GS`.
                unsafe {
                    core::arch::asm!(
                        "mov {}, gs:[0x1758]",
                        out(reg) val,
                        options(nostack, readonly, preserves_flags),
                    );
                }
                val
            };

            assert_eq!(read_reserved_for_ole(), 0);
            assert_eq!(ole_co_init_ex(0, 0), S_OK); // COINIT_MULTITHREADED
            let tls_mta = read_reserved_for_ole();
            assert_ne!(tls_mta, 0, "CoInitializeEx(MTA) must populate TEB->ReservedForOle (gs:[0x1758])");
            // SAFETY: `tls_mta` adalah struct `oletls` valid minimal 0x28 byte.
            let flags_mta = unsafe {
                core::ptr::with_exposed_provenance::<u32>(usize::try_from(tls_mta + 0x14).unwrap_or(0))
                    .read_unaligned()
            };
            assert_eq!(flags_mta & 0x140, 0x140, "MTA must set OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE");
            assert_eq!(flags_mta & 0x80, 0, "MTA must not set OLETLS_APARTMENTTHREADED");

            // Nested init with same apartment returns S_FALSE (1); mismatched returns RPC_E_CHANGED_MODE.
            assert_eq!(ole_co_init_ex(0, 0), 1);
            assert_eq!(ole_co_init_ex(0, 2), 0x8001_0106);

            ole_co_uninit();
            assert_ne!(read_reserved_for_ole(), 0, "first CoUninitialize must keep TLS while refcount > 0");
            ole_co_uninit();
            assert_eq!(read_reserved_for_ole(), 0, "final CoUninitialize must clear TEB->ReservedForOle");

            // STA via CoInitialize(NULL)
            assert_eq!(ole_co_init(0), S_OK);
            let tls_sta = read_reserved_for_ole();
            assert_ne!(tls_sta, 0);
            // SAFETY: `tls_sta` adalah struct `oletls` valid minimal 0x28 byte.
            let flags_sta = unsafe {
                core::ptr::with_exposed_provenance::<u32>(usize::try_from(tls_sta + 0x14).unwrap_or(0))
                    .read_unaligned()
            };
            assert_eq!(flags_sta & 0x80, 0x80, "STA must set OLETLS_APARTMENTTHREADED");
            assert_eq!(flags_sta & 0x100, 0, "STA must not set OLETLS_MULTITHREADED");
            ole_co_uninit();
            assert_eq!(read_reserved_for_ole(), 0);
        });
        if handle.join().is_err() { panic!("thread panicked"); }
    }

    #[test]
    fn ole_iid_from_string_rejects_trailing_garbage_after_brace() {
        let mut guid = GuidLayout { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
        let bad: Vec<u16> = "{00000000-0000-0000-0000-000000000000}garbage\0"
            .encode_utf16()
            .collect();
        let hr = super::oleaut32::ole_iid_from_string(bad.as_ptr(), &mut guid);
        assert_ne!(hr, 0, "IIDFromString must reject trailing characters after closing brace");

        let good: Vec<u16> = "{00000001-0002-0003-0405-060708090a0b}\0"
            .encode_utf16()
            .collect();
        let hr_ok = super::oleaut32::ole_iid_from_string(good.as_ptr(), &mut guid);
        assert_eq!(hr_ok, 0);
        assert_eq!(guid.data1, 1);
    }

    #[test]
    fn ole_co_task_mem_realloc_handles_fallback_alloc_safely() {
        use std::alloc::{Layout, alloc_zeroed};
        let Ok(layout) = Layout::from_size_align(32, 16) else {
            panic!("layout failed");
        };
        // SAFETY: `layout` is valid and non-zero.
        let raw = unsafe { alloc_zeroed(layout) };
        assert!(!raw.is_null());
        // SAFETY: `raw` is 32 bytes writable.
        unsafe { core::ptr::write_bytes(raw, 0x5A, 32) };
        if let Ok(mut map) = super::wasapi::FALLBACK_ALLOCS.lock() {
            map.insert(raw.addr(), 32);
        }
        // SAFETY: `raw` is tracked in `FALLBACK_ALLOCS` as a valid 32-byte allocation.
        let grown = unsafe { super::oleaut32::ole_co_task_mem_realloc(raw, 128) };
        assert!(!grown.is_null());
        // SAFETY: `grown` contains the preserved 32 bytes from `raw`.
        let preserved = unsafe { core::slice::from_raw_parts(grown, 32) };
        assert!(preserved.iter().all(|&b| b == 0x5A));
        super::wasapi::co_free(grown);
    }

    #[test]
    fn com_drop_cleanups_and_dual_interface_clock2_release_preserve_lifetimes() {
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
            let mut dev: *mut MmDeviceObj = core::ptr::null_mut();
            assert_eq!(
                ((*enumerator).header.vtbl.get_default_audio_endpoint)(enumerator, 0, 0, &mut dev),
                S_OK
            );
            let mut client_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*dev).header.vtbl.activate)(dev, &IID_IAUDIO_CLIENT, 1, core::ptr::null(), &mut client_raw),
                S_OK
            );
            let client = client_raw.cast::<AudioClientObj>();
            let mut clk_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*client).header.vtbl.get_service)(client, &IID_IAUDIO_CLOCK, &mut clk_raw),
                S_OK
            );
            let clk = clk_raw.cast::<AudioClockObj>();
            let mut clk2_raw: *mut u8 = core::ptr::null_mut();
            assert_eq!(
                ((*clk).header.vtbl.query_interface)(clk, &IID_IAUDIO_CLOCK2, &mut clk2_raw),
                S_OK
            );
            assert_eq!(clk2_raw.addr(), clk_raw.addr() + 16);
            // Lepas referensi client terlebih dulu: AudioClientObj tetap hidup sampai AudioClockObj di-drop.
            assert_eq!(((*client).header.vtbl.release)(client), 1);
            let clk2 = clk2_raw.cast::<AudioClock2SubObj>();
            let mut unk_back: *mut u8 = core::ptr::null_mut();
            assert_eq!(((*(*clk2).vtbl).query_interface)(clk2, &IID_IUNKNOWN, &mut unk_back), S_OK);
            assert_eq!(unk_back, clk_raw);
            assert_eq!(((*clk).header.vtbl.release)(clk), 2);
            assert_eq!(((*(*clk2).vtbl).release)(clk2), 1);
            assert_eq!(((*clk).header.vtbl.release)(clk), 0);
            assert_eq!(((*dev).header.vtbl.release)(dev), 0);
            assert_eq!(((*enumerator).header.vtbl.release)(enumerator), 0);
        }

        // HGlobalStream: verifikasi Write + QI + final Release (memicu impl Drop)
        let mut stm: *mut core::ffi::c_void = core::ptr::null_mut();
        assert_eq!(hglobal_stream::ole_create_stream_on_hglobal(0, 1, &mut stm), 0);
        assert!(!stm.is_null());
        // SAFETY: `stm` adalah `HGlobalStream*` dengan `vtbl` di offset 0.
        unsafe {
            let vtbl = stm.cast::<*const hglobal_stream::IStreamVtbl>().read_unaligned();
            let mut written = 0u32;
            assert_eq!(((*vtbl).write)(stm, b"hello".as_ptr(), 5, &mut written), 0);
            assert_eq!(written, 5);
            assert_eq!(((*vtbl).release)(stm), 0);
        }
    }
