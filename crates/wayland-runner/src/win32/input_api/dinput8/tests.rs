// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `dinput8.dll`.

use super::*;
use portable_executable::SymbolLookup;
use windows_runtime::input::hid_gamepad::{
    DiJoyState2Layout, DiJoyStateLayout, DiMouseState2Layout, DiMouseStateLayout,
};
    use core::sync::atomic::AtomicUsize;

    const DIENUM_CONTINUE: i32 = 1;

    static CB_REENTRANT_OK: AtomicBool = AtomicBool::new(false);
    static CB_COUNT: AtomicUsize = AtomicUsize::new(0);

    extern "win64" fn enum_cb(inst: *const u8, pv_ref: *mut c_void) -> i32 {
        CB_COUNT.fetch_add(1, Ordering::Relaxed);
        let di = pv_ref.cast::<DirectInput8Obj>();
        // SAFETY: `enum_cb` selalu menerima `DiDeviceInstanceWLayout` (>= 20 byte) dengan `guid_instance` pada offset `+4`.
        let guid_ptr = unsafe { inst.add(4) };
        let status = di8_get_device_status(di, guid_ptr);
        if status == DI_OK {
            let mut dev: *mut c_void = core::ptr::null_mut();
            if di8_create_device(di, guid_ptr, &mut dev, 0) == DI_OK && !dev.is_null() {
                CB_REENTRANT_OK.store(true, Ordering::Release);
                let _ = dev_release(dev.cast::<DirectInputDevice8Obj>());
            }
        }
        DIENUM_CONTINUE
    }

    #[test]
    fn dinput8_create_validates_iid_and_refcount() {
        assert!(resolve_dinput8_symbol(SymbolLookup::Name("DirectInput8Create")).is_some());
        let mut out: *mut c_void = core::ptr::null_mut();
        let bad_iid = [0xAAu8; 16];
        assert_eq!(
            direct_input8_create(0, 0x0800, bad_iid.as_ptr(), &mut out, 0),
            E_NOINTERFACE
        );
        assert!(out.is_null());

        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8W.as_ptr(), &mut out, 0),
            DI_OK
        );
        assert!(!out.is_null());
        let obj = out.cast::<DirectInput8Obj>();
        assert_eq!(di8_add_ref(obj), 2);
        assert_eq!(di8_release(obj), 1);
        assert_eq!(di8_release(obj), 0);

        let mut out_a: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8A.as_ptr(), &mut out_a, 0),
            DI_OK
        );
        assert_eq!(di8_release(out_a.cast::<DirectInput8Obj>()), 0);
    }

    #[test]
    fn dinput8_sysmouse_exclusive_and_syskeyboard_state() {
        let _user32_test_guard = crate::win32::user32::lock_user32_test();
        let mut di_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8W.as_ptr(), &mut di_ptr, 0),
            DI_OK
        );
        let di = di_ptr.cast::<DirectInput8Obj>();

        let mut mouse_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSMOUSE.as_ptr(), &mut mouse_ptr, 0),
            DI_OK
        );
        let mouse = mouse_ptr.cast::<DirectInputDevice8Obj>();
        assert_eq!(dev_set_cooperative_level(mouse, 0, DISCL_EXCLUSIVE), DI_OK);
        assert_eq!(dev_acquire(mouse), DI_OK);
        let mut m1 = DiMouseStateLayout::default();
        assert_eq!(
            dev_get_device_state(mouse, 16, core::ptr::from_mut(&mut m1).cast::<u8>()),
            DI_OK
        );
        let mut m2 = DiMouseState2Layout::default();
        assert_eq!(
            dev_get_device_state(mouse, 20, core::ptr::from_mut(&mut m2).cast::<u8>()),
            DI_OK
        );
        assert_eq!(dev_unacquire(mouse), DI_OK);
        assert_eq!(dev_release(mouse), 0);

        // Review Focus #2: release langsung tanpa Unacquire tetap melepaskan exclusive count via Drop.
        let mut mouse2_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSMOUSE.as_ptr(), &mut mouse2_ptr, 0),
            DI_OK
        );
        let mouse2 = mouse2_ptr.cast::<DirectInputDevice8Obj>();
        assert_eq!(dev_set_cooperative_level(mouse2, 0, DISCL_EXCLUSIVE), DI_OK);
        assert_eq!(dev_acquire(mouse2), DI_OK);
        assert_eq!(MOUSE_EXCLUSIVE_COUNT.load(Ordering::Acquire), 1);
        assert_eq!(dev_release(mouse2), 0);
        assert_eq!(MOUSE_EXCLUSIVE_COUNT.load(Ordering::Acquire), 0);

        let mut kbd_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSKEYBOARD.as_ptr(), &mut kbd_ptr, 0),
            DI_OK
        );
        let kbd = kbd_ptr.cast::<DirectInputDevice8Obj>();
        assert_eq!(dev_acquire(kbd), DI_OK);
        let mut keys = [0u8; 256];
        assert_eq!(dev_get_device_state(kbd, 256, keys.as_mut_ptr()), DI_OK);
        assert_eq!(dev_release(kbd), 0);
        assert_eq!(di8_release(di), 0);
    }

    #[test]
    fn dinput8_enum_devices_releases_lock_before_callback() {
        CB_REENTRANT_OK.store(false, Ordering::Release);
        CB_COUNT.store(0, Ordering::Relaxed);
        let mut di_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            direct_input8_create(0, 0x0800, IID_IDIRECTINPUT8W.as_ptr(), &mut di_ptr, 0),
            DI_OK
        );
        let di = di_ptr.cast::<DirectInput8Obj>();
        assert_eq!(
            di8_enum_devices(di, DI8DEVCLASS_ALL, enum_cb as *const c_void, di_ptr, 0),
            DI_OK
        );
        assert!(CB_COUNT.load(Ordering::Relaxed) >= 2);
        assert!(CB_REENTRANT_OK.load(Ordering::Acquire));

        let mut mouse_ptr: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            di8_create_device(di, GUID_SYSMOUSE.as_ptr(), &mut mouse_ptr, 0),
            DI_OK
        );
        let mouse = mouse_ptr.cast::<DirectInputDevice8Obj>();
        let mut inst_bad = [0u8; 32];
        inst_bad[0..4].copy_from_slice(&32u32.to_le_bytes());
        assert_eq!(
            dev_get_device_info(mouse, inst_bad.as_mut_ptr()),
            DIERR_INVALIDPARAM
        );
        let mut inst_ok = DiDeviceInstanceWLayout::default();
        assert_eq!(
            dev_get_device_info(mouse, core::ptr::from_mut(&mut inst_ok).cast::<u8>()),
            DI_OK
        );
        let mut inst_dx3 = DiDeviceInstanceWLayout {
            dw_size: 1080,
            ..DiDeviceInstanceWLayout::default()
        };
        assert_eq!(
            dev_get_device_info(mouse, core::ptr::from_mut(&mut inst_dx3).cast::<u8>()),
            DI_OK
        );
        assert_eq!(dev_release(mouse), 0);
        assert_eq!(di8_release(di), 0);
    }

    #[test]
    fn dinput8_gamepad_diprop_range_deadzone_and_guidandpath() {
        let dev = allocate_device(DeviceKind::Gamepad(0), true);
        let range = DiPropRangeLayout {
            diph: DiPropHeaderLayout {
                dw_size: 24,
                dw_header_size: 16,
                dw_obj: 0,
                dw_how: 0,
            },
            l_min: -32768,
            l_max: 32767,
        };
        assert_eq!(
            dev_set_property(dev, DIPROP_RANGE, core::ptr::from_ref(&range).cast()),
            DI_OK
        );
        let mut range_out = DiPropRangeLayout {
            diph: range.diph,
            l_min: 0,
            l_max: 0,
        };
        assert_eq!(
            dev_get_property(dev, DIPROP_RANGE, core::ptr::from_mut(&mut range_out).cast()),
            DI_OK
        );
        assert_eq!(range_out.l_min, -32768);
        assert_eq!(range_out.l_max, 32767);

        let dz = DiPropDwordLayout {
            diph: DiPropHeaderLayout {
                dw_size: 20,
                dw_header_size: 16,
                dw_obj: 0,
                dw_how: 0,
            },
            dw_data: 1500,
        };
        assert_eq!(
            dev_set_property(dev, DIPROP_DEADZONE, core::ptr::from_ref(&dz).cast()),
            DI_OK
        );

        let mut gp = DiPropGuidAndPathLayout {
            diph: DiPropHeaderLayout {
                dw_size: 552,
                dw_header_size: 16,
                dw_obj: 0,
                dw_how: 0,
            },
            guid_class: [0; 16],
            wsz_path: [0; 260],
        };
        assert_eq!(
            dev_get_property(dev, DIPROP_GUIDANDPATH, core::ptr::from_mut(&mut gp).cast()),
            DI_OK
        );
        let end = gp.wsz_path.iter().position(|&c| c == 0).unwrap_or(260);
        let path_s = String::from_utf16_lossy(&gp.wsz_path[..end]);
        assert!(path_s.contains("&ig_00"), "expected &ig_00 in {path_s}");

        assert_eq!(dev_acquire(dev), DI_OK);
        let mut j1 = DiJoyStateLayout::default();
        assert_eq!(
            dev_get_device_state(dev, 80, core::ptr::from_mut(&mut j1).cast::<u8>()),
            DI_OK
        );
        let mut j2 = DiJoyState2Layout::default();
        assert_eq!(
            dev_get_device_state(dev, 272, core::ptr::from_mut(&mut j2).cast::<u8>()),
            DI_OK
        );
        let bad_hdr = DiPropHeaderLayout {
            dw_size: 16,
            dw_header_size: 16,
            dw_obj: 0,
            dw_how: 0,
        };
        assert_eq!(
            dev_set_property(dev, DIPROP_RANGE, core::ptr::from_ref(&bad_hdr)),
            DIERR_INVALIDPARAM
        );
        let mut qi_out: *mut c_void = core::ptr::null_mut();
        assert_eq!(
            dev_query_interface(dev, IID_IDIRECTINPUTDEVICE8W.as_ptr(), &mut qi_out),
            DI_OK
        );
        assert_eq!(dev_release(qi_out.cast::<DirectInputDevice8Obj>()), 1);

        static OBJ_COUNT: AtomicUsize = AtomicUsize::new(0);
        extern "win64" fn obj_cb(_inst: *const u8, _pv: *mut c_void) -> i32 {
            OBJ_COUNT.fetch_add(1, Ordering::Relaxed);
            DIENUM_CONTINUE
        }
        OBJ_COUNT.store(0, Ordering::Relaxed);
        assert_eq!(
            dev_enum_objects(dev, obj_cb as *const c_void, core::ptr::null_mut(), DIDFT_ALL),
            DI_OK
        );
        assert_eq!(OBJ_COUNT.load(Ordering::Relaxed), 8);

        assert_eq!(dev_release(dev), 0);
    }
