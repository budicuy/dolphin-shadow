// Copyright (c) budicuy by dolphin developer 2026
//! Unit test layout dan versi interface protokol Wayland.

use super::*;

    #[test]
    fn wayland_protocol_abi_matches_libwayland_x86_64() {
        assert_eq!(core::mem::size_of::<WlMessage>(), 24);
        assert_eq!(core::mem::size_of::<WlInterface>(), 40);
        assert_eq!(core::mem::size_of::<WlArgument>(), 8);
        let null_iface = core::ptr::null::<WlInterface>();
        let xdg = XdgShellInterfaces::build(null_iface, null_iface, null_iface);
        // SAFETY: `XdgShellInterfaces::init` mengembalikan pointer statis hidup selamanya.
        unsafe {
            assert_eq!((*xdg.wm_base).version, 7);
            assert_eq!((*xdg.wm_base).method_count, 4);
            assert_eq!((*xdg.wm_base).event_count, 1);
            assert_eq!((*xdg.surface).method_count, 5);
            assert_eq!((*xdg.surface).event_count, 1);
            assert_eq!((*xdg.toplevel).method_count, 14);
            assert_eq!((*xdg.toplevel).event_count, 4);
            let get_xdg_surface_sig =
                core::ffi::CStr::from_ptr((*(*xdg.wm_base).methods.add(2)).signature);
            assert_eq!(get_xdg_surface_sig.to_bytes(), b"no");
            let toplevel_cfg_sig = core::ffi::CStr::from_ptr((*(*xdg.toplevel).events).signature);
            assert_eq!(toplevel_cfg_sig.to_bytes(), b"iia");
            let toplevel_caps_sig =
                core::ffi::CStr::from_ptr((*(*xdg.toplevel).events.add(3)).signature);
            assert_eq!(toplevel_caps_sig.to_bytes(), b"5a");
        }
    }

    #[test]
    fn wayland_protocol_seat_keyboard_pointer_listener_sizes_match_v8_abi() {
        assert_eq!(core::mem::size_of::<WlSeatListener>(), 16);
        assert_eq!(core::mem::size_of::<WlPointerListener>(), 80);
        assert_eq!(core::mem::size_of::<WlKeyboardListener>(), 48);
        assert_eq!(WL_SEAT_MAX_VERSION, 8);
        assert_eq!(11u32.min(WL_SEAT_MAX_VERSION), 8);
        assert_eq!(5u32.min(WL_SEAT_MAX_VERSION), 5);
        assert_eq!(3u32.min(WL_SEAT_MAX_VERSION), 3);
    }

    #[test]
    fn wayland_protocol_unstable_pointer_interfaces_match_xml_v1() {
        assert_eq!(core::mem::size_of::<ZwpRelativePointerListener>(), 8);
        assert_eq!(core::mem::size_of::<ZwpLockedPointerListener>(), 16);
        assert_eq!(core::mem::size_of::<ZwpConfinedPointerListener>(), 16);
        assert_eq!(ZWP_PTR_CONSTRAINTS_CONFINE_POINTER, 2);
        assert_eq!(ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT, 1);
        assert_eq!(ZWP_CONFINED_PTR_DESTROY, 0);
        assert_eq!(ZWP_CONFINED_PTR_SET_REGION, 1);
        let null_iface = core::ptr::null::<WlInterface>();
        let unstable = UnstablePointerInterfaces::build(null_iface, null_iface);
        // SAFETY: Pointer berasal dari `UnstablePointerInterfaces::build` yang hidup `'static`.
        unsafe {
            assert_eq!((*unstable.relative_pointer_manager).version, 1);
            assert_eq!((*unstable.relative_pointer_manager).method_count, 2);
            assert_eq!((*unstable.relative_pointer).version, 1);
            assert_eq!((*unstable.relative_pointer).event_count, 1);
            let rel_sig =
                core::ffi::CStr::from_ptr((*(*unstable.relative_pointer).events).signature);
            assert_eq!(rel_sig.to_bytes(), b"uuffff");

            assert_eq!((*unstable.pointer_constraints).version, 1);
            assert_eq!((*unstable.pointer_constraints).method_count, 3);
            let lock_sig = core::ffi::CStr::from_ptr(
                (*(*unstable.pointer_constraints).methods.add(1)).signature,
            );
            assert_eq!(lock_sig.to_bytes(), b"noo?ou");
            let confine_sig = core::ffi::CStr::from_ptr(
                (*(*unstable.pointer_constraints).methods.add(2)).signature,
            );
            assert_eq!(confine_sig.to_bytes(), b"noo?ou");

            assert_eq!((*unstable.locked_pointer).version, 1);
            assert_eq!((*unstable.locked_pointer).event_count, 2);
            assert_eq!((*unstable.locked_pointer).method_count, 3);
            let hint_sig =
                core::ffi::CStr::from_ptr((*(*unstable.locked_pointer).methods.add(1)).signature);
            assert_eq!(hint_sig.to_bytes(), b"ff");

            assert_eq!((*unstable.confined_pointer).version, 1);
            assert_eq!((*unstable.confined_pointer).method_count, 2);
            assert_eq!((*unstable.confined_pointer).event_count, 2);
        }
    }

    #[test]
    fn wayland_protocol_scaling_and_fullscreen_interfaces_match_xml_v1() {
        assert_eq!(XDG_TOPLEVEL_SET_FULLSCREEN, 11);
        assert_eq!(XDG_TOPLEVEL_UNSET_FULLSCREEN, 12);
        assert_eq!(WP_VIEWPORTER_DESTROY, 0);
        assert_eq!(WP_VIEWPORTER_GET_VIEWPORT, 1);
        assert_eq!(WP_VIEWPORT_DESTROY, 0);
        assert_eq!(WP_VIEWPORT_SET_DESTINATION, 2);
        assert_eq!(WP_FRACTIONAL_SCALE_MGR_DESTROY, 0);
        assert_eq!(WP_FRACTIONAL_SCALE_MGR_GET, 1);
        assert_eq!(WP_FRACTIONAL_SCALE_DESTROY, 0);
        assert_eq!(core::mem::size_of::<WpFractionalScaleListener>(), 8);

        let null_iface = core::ptr::null::<WlInterface>();
        let scaling = ScalingInterfaces::build(null_iface);
        // SAFETY: Pointer berasal dari `ScalingInterfaces::build` yang hidup `'static`.
        unsafe {
            assert_eq!((*scaling.viewporter).version, 1);
            assert_eq!((*scaling.viewporter).method_count, 2);
            assert_eq!((*scaling.viewporter).event_count, 0);
            let get_vp_sig =
                core::ffi::CStr::from_ptr((*(*scaling.viewporter).methods.add(1)).signature);
            assert_eq!(get_vp_sig.to_bytes(), b"no");

            assert_eq!((*scaling.viewport).version, 1);
            assert_eq!((*scaling.viewport).method_count, 3);
            assert_eq!((*scaling.viewport).event_count, 0);
            let set_dst_sig =
                core::ffi::CStr::from_ptr((*(*scaling.viewport).methods.add(2)).signature);
            assert_eq!(set_dst_sig.to_bytes(), b"ii");

            assert_eq!((*scaling.fractional_scale_manager).version, 1);
            assert_eq!((*scaling.fractional_scale_manager).method_count, 2);
            assert_eq!((*scaling.fractional_scale_manager).event_count, 0);
            let get_fs_sig = core::ffi::CStr::from_ptr(
                (*(*scaling.fractional_scale_manager).methods.add(1)).signature,
            );
            assert_eq!(get_fs_sig.to_bytes(), b"no");

            assert_eq!((*scaling.fractional_scale).version, 1);
            assert_eq!((*scaling.fractional_scale).method_count, 1);
            assert_eq!((*scaling.fractional_scale).event_count, 1);
            let pref_sig =
                core::ffi::CStr::from_ptr((*(*scaling.fractional_scale).events).signature);
            assert_eq!(pref_sig.to_bytes(), b"u");
        }
    }

    #[test]
    fn wayland_protocol_cursor_shape_interfaces_match_xml_v1() {
        assert_eq!(WL_POINTER_SET_CURSOR, 0);
        assert_eq!(WP_CURSOR_SHAPE_MGR_DESTROY, 0);
        assert_eq!(WP_CURSOR_SHAPE_MGR_GET_POINTER, 1);
        assert_eq!(WP_CURSOR_SHAPE_DEV_DESTROY, 0);
        assert_eq!(WP_CURSOR_SHAPE_DEV_SET_SHAPE, 1);
        assert_eq!(WP_CURSOR_SHAPE_DEFAULT, 1);

        let null_iface = core::ptr::null::<WlInterface>();
        let cs = CursorShapeInterfaces::build(null_iface);
        // SAFETY: Pointer berasal dari `CursorShapeInterfaces::build` yang hidup `'static`.
        unsafe {
            assert_eq!((*cs.manager).version, 1);
            assert_eq!((*cs.manager).method_count, 3);
            assert_eq!((*cs.manager).event_count, 0);
            let get_ptr_sig = core::ffi::CStr::from_ptr((*(*cs.manager).methods.add(1)).signature);
            assert_eq!(get_ptr_sig.to_bytes(), b"no");

            assert_eq!((*cs.device).version, 1);
            assert_eq!((*cs.device).method_count, 2);
            assert_eq!((*cs.device).event_count, 0);
            let set_shape_sig = core::ffi::CStr::from_ptr((*(*cs.device).methods.add(1)).signature);
            assert_eq!(set_shape_sig.to_bytes(), b"uu");
        }
    }

    #[test]
    fn wayland_protocol_shm_interfaces_and_cursor_shapes_match_xml() {
        assert_eq!(WL_SHM_CREATE_POOL, 0);
        assert_eq!(WL_SHM_RELEASE, 1);
        assert_eq!(WL_SHM_POOL_CREATE_BUFFER, 0);
        assert_eq!(WL_SHM_POOL_DESTROY, 1);
        assert_eq!(WL_BUFFER_DESTROY, 0);
        assert_eq!(WL_SURFACE_ATTACH, 1);
        assert_eq!(WL_SURFACE_DAMAGE, 2);
        assert_eq!(WL_SURFACE_SET_BUFFER_SCALE, 8);
        assert_eq!(WL_SURFACE_DAMAGE_BUFFER, 9);
        assert_eq!(core::mem::size_of::<WlBufferListener>(), 8);
        assert_eq!(WP_CURSOR_SHAPE_DEFAULT, 1);
        assert_eq!(WP_CURSOR_SHAPE_HELP, 3);
        assert_eq!(WP_CURSOR_SHAPE_POINTER, 4);
        assert_eq!(WP_CURSOR_SHAPE_PROGRESS, 5);
        assert_eq!(WP_CURSOR_SHAPE_WAIT, 6);
        assert_eq!(WP_CURSOR_SHAPE_CROSSHAIR, 8);
        assert_eq!(WP_CURSOR_SHAPE_TEXT, 9);
        assert_eq!(WP_CURSOR_SHAPE_NOT_ALLOWED, 15);
        assert_eq!(WP_CURSOR_SHAPE_EW_RESIZE, 26);
        assert_eq!(WP_CURSOR_SHAPE_NS_RESIZE, 27);
        assert_eq!(WP_CURSOR_SHAPE_NESW_RESIZE, 28);
        assert_eq!(WP_CURSOR_SHAPE_NWSE_RESIZE, 29);
        assert_eq!(WP_CURSOR_SHAPE_ALL_SCROLL, 32);
    }
