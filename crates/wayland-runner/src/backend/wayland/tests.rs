// Copyright (c) budicuy by dolphin developer 2026
//! Unit test klien Wayland, skala fraksional, kursor LRU, dan constraint pointer.

use super::*;
use super::pointer_constraints::{DisplayPumpOps, pump_display_step};
use crate::backend::input::xkb::{XkbKeyText, XkbKeymapState};
use crate::backend::wayland::protocol::{
    WL_MARSHAL_FLAG_DESTROY, WL_SURFACE_COMMIT, WP_CURSOR_SHAPE_DEFAULT, WlArray,
    XDG_TOPLEVEL_STATE_FULLSCREEN, ZWP_LOCKED_PTR_DESTROY, ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT,
};
use core::ffi::c_void;


    #[test]
    fn wayland_client_opens_configures_and_destroys_real_window() {
        let missing = WaylandConnection::connect_to(Some("nonexistent-test-socket-999"));
        assert!(missing.is_err());

        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let mut conn = match WaylandConnection::connect() {
            Ok(c) => c,
            Err(err) => panic!("expected live Wayland display: {err}"),
        };
        assert!(!conn.display_ptr().is_null());
        let win = match conn.create_window("win64-test", 320, 240) {
            Ok(w) => w,
            Err(err) => panic!("create_window failed: {err}"),
        };
        assert!(!win.display.is_null());
        assert!(!win.surface.is_null());
        assert!(win.configured());
        assert!(!win.closed());
        assert!(win.width() > 0 && win.height() > 0);
        assert!(conn.roundtrip().is_ok());
        conn.destroy_window(win);
    }

    #[test]
    fn wayland_library_stays_resident_across_failed_connects() {
        let first = WaylandLibrary::get();
        assert!(first.is_ok());
        let missing = WaylandConnection::connect_to(Some("nonexistent-test-socket-999"));
        assert!(missing.is_err());
        let second = WaylandLibrary::get();
        assert!(second.is_ok());
        if let (Ok(a), Ok(b)) = (first, second) {
            assert_eq!(core::ptr::from_ref(a), core::ptr::from_ref(b));
        }
    }

    #[test]
    fn wayland_pointer_lock_guards_target_surface_and_destroy_matching() {
        let surf_a = core::ptr::without_provenance_mut::<c_void>(0x1000);
        let surf_b = core::ptr::without_provenance_mut::<c_void>(0x2000);
        let lp_fake = core::ptr::without_provenance_mut::<c_void>(0x3000);

        assert!(!should_unlock_on_destroy(core::ptr::null_mut(), surf_a));
        assert!(!should_unlock_on_destroy(surf_a, surf_b));
        assert!(should_unlock_on_destroy(surf_a, surf_a));

        assert!(!needs_relock(lp_fake, surf_a, surf_a));
        assert!(needs_relock(lp_fake, surf_a, surf_b));
        assert!(!needs_relock(core::ptr::null_mut(), core::ptr::null_mut(), surf_a));

        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Ok(mut conn) = WaylandConnection::connect()
            && let (Ok(win_a), Ok(win_b)) = (
                conn.create_window("lock-a", 64, 64),
                conn.create_window("lock-b", 64, 64),
            )
        {
            let locked_a = conn.lock_pointer(&win_a);
            let surf_a_ptr = win_a.surface.cast::<c_void>();
            conn.destroy_window(win_b);
            if locked_a {
                assert_eq!(conn.globals.locked_surface, surf_a_ptr);
                assert!(!conn.globals.locked_pointer.is_null());
            }
            conn.destroy_window(win_a);
            assert!(conn.globals.locked_surface.is_null());
            assert!(conn.globals.locked_pointer.is_null());
        }
    }

    #[test]
    fn wayland_fractional_scale_math_handles_all_scales_and_bounds() {
        assert_eq!(FractionalScale120::from_raw_or_unity(0), FractionalScale120::UNITY);
        assert_eq!(FractionalScale120::UNITY.raw(), 120);
        assert_eq!(FractionalScale120::from_integer_scale(0).raw(), 120);
        assert_eq!(FractionalScale120::from_integer_scale(-2).raw(), 120);
        assert_eq!(FractionalScale120::from_integer_scale(2).raw(), 240);

        let scale_100 = FractionalScale120::from_raw_or_unity(120);
        let scale_125 = FractionalScale120::from_raw_or_unity(150);
        let scale_150 = FractionalScale120::from_raw_or_unity(180);
        let scale_175 = FractionalScale120::from_raw_or_unity(210);
        let scale_200 = FractionalScale120::from_raw_or_unity(240);

        assert_eq!(physical_to_logical_dim(1920, scale_100), 1920);
        assert_eq!(physical_to_logical_dim(1920, scale_125), 1536);
        assert_eq!(physical_to_logical_dim(1080, scale_125), 864);
        assert_eq!(physical_to_logical_dim(1920, scale_150), 1280);
        assert_eq!(physical_to_logical_dim(1080, scale_150), 720);
        assert_eq!(physical_to_logical_dim(1920, scale_175), 1097);
        assert_eq!(physical_to_logical_dim(1080, scale_175), 617);
        assert_eq!(physical_to_logical_dim(1920, scale_200), 960);
        assert_eq!(physical_to_logical_dim(0, scale_125), 1);
        assert_eq!(physical_to_logical_dim(-50, scale_125), 1);

        assert_eq!(logical_coord_to_physical(0.0, scale_125), 0);
        assert_eq!(logical_coord_to_physical(768.0, scale_125), 960);
        assert_eq!(logical_coord_to_physical(1536.0, scale_125), 1920);
        assert_eq!(logical_coord_to_physical(432.0, scale_125), 540);
        assert_eq!(logical_coord_to_physical(864.0, scale_125), 1080);
        assert_eq!(logical_coord_to_physical(-4.0, scale_125), -5);
        assert_eq!(logical_coord_to_physical(f64::NAN, scale_125), 0);

        assert!(should_be_fullscreen(1920, 1080, 1920, 1080));
        assert!(!should_be_fullscreen(1280, 720, 1920, 1080));
        assert!(!should_be_fullscreen(320, 240, 1920, 1080));
        assert!(!should_be_fullscreen(0, 1080, 1920, 1080));

        // Simulasi `on_preferred_scale` dinamis dengan proxy null: tidak boleh deref null
        // dan tidak boleh menimpa ukuran fisik guest.
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut ctx = WindowCallbackCtx {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_get_version: lib.proxy_get_version,
            display_flush: lib.display_flush,
            display: core::ptr::null_mut(),
            wl_surface: core::ptr::null_mut(),
            phys_width: 1920,
            phys_height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            configured_max_width: 0,
            configured_max_height: 0,
            scale_120: FractionalScale120::UNITY,
            fullscreen: false,
            configured: false,
            needs_expose: false,
            closed: false,
            viewport: core::ptr::null_mut(),
            xdg_surface: core::ptr::null_mut(),
        };
        let ctx_ptr = core::ptr::from_mut(&mut ctx).cast::<c_void>();
        // SAFETY: `ctx_ptr` menunjuk `WindowCallbackCtx` lokal yang valid dan seluruh proxy null.
        unsafe {
            on_preferred_scale(ctx_ptr, core::ptr::null_mut(), 180);
        }
        assert_eq!(ctx.scale_120.raw(), 180);
        assert_eq!(ctx.phys_width, 1920);
        assert_eq!(ctx.phys_height, 1080);
        // Tanpa `wp_viewport`, `logical_width`/`logical_height` tetap ukuran fisik agar tidak terpotong.
        assert_eq!(ctx.logical_width, 1920);
        assert_eq!(ctx.logical_height, 1080);
        // Dengan `wp_viewport`, `effective_scale_120` memakai `ctx.scale_120` (180 -> 1280x720).
        let eff_with_vp = effective_scale_120(
            ctx.scale_120,
            core::ptr::without_provenance_mut::<c_void>(0x4000),
        );
        assert_eq!(physical_to_logical_dim(ctx.phys_width, eff_with_vp), 1280);
        assert_eq!(physical_to_logical_dim(ctx.phys_height, eff_with_vp), 720);

        // `preferred_scale(0)` wajib fallback ke 120 (1.0x), bukan divide-by-zero.
        // SAFETY: `ctx_ptr` valid dan seluruh proxy null.
        unsafe {
            on_preferred_scale(ctx_ptr, core::ptr::null_mut(), 0);
        }
        assert_eq!(ctx.scale_120, FractionalScale120::UNITY);
        assert_eq!(ctx.logical_width, 1920);
        assert_eq!(ctx.logical_height, 1080);
    }

    #[test]
    fn wayland_review_fixes_no_viewporter_fallback_and_fullscreen_state_parsing() {
        // Important #3: tanpa `wp_viewporter`, skala efektif adalah `UNITY` (tidak mengecilkan geometry).
        let scale_150 = FractionalScale120::from_raw_or_unity(180);
        assert_eq!(
            effective_scale_120(scale_150, core::ptr::null_mut()),
            FractionalScale120::UNITY
        );
        let fake_vp = core::ptr::without_provenance_mut::<c_void>(0x4000);
        assert_eq!(effective_scale_120(scale_150, fake_vp), scale_150);

        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut ctx_no_vp = WindowCallbackCtx {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_get_version: lib.proxy_get_version,
            display_flush: lib.display_flush,
            display: core::ptr::null_mut(),
            wl_surface: core::ptr::null_mut(),
            phys_width: 1920,
            phys_height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            configured_max_width: 0,
            configured_max_height: 0,
            scale_120: scale_150,
            fullscreen: false,
            configured: false,
            needs_expose: false,
            closed: false,
            viewport: core::ptr::null_mut(),
            xdg_surface: core::ptr::null_mut(),
        };
        apply_surface_geometry(&mut ctx_no_vp);
        // Karena `viewport` null, ukuran logis tetap ukuran buffer fisik (1920x1080), bukan 1280x720.
        assert_eq!(ctx_no_vp.logical_width, 1920);
        assert_eq!(ctx_no_vp.logical_height, 1080);

        // Important #5: `parse_toplevel_fullscreen_state` membaca `wl_array` dan tidak panik pada null.
        assert_eq!(parse_toplevel_fullscreen_state(core::ptr::null_mut()), None);
        let states_fs: [u32; 2] = [4, XDG_TOPLEVEL_STATE_FULLSCREEN];
        let arr_fs = WlArray {
            size: u64::try_from(core::mem::size_of_val(&states_fs)).unwrap_or(0),
            alloc: u64::try_from(core::mem::size_of_val(&states_fs)).unwrap_or(0),
            data: states_fs.as_ptr().cast_mut().cast::<c_void>(),
        };
        assert_eq!(
            parse_toplevel_fullscreen_state(core::ptr::from_ref(&arr_fs).cast_mut().cast()),
            Some(true)
        );
        let states_win: [u32; 1] = [4];
        let arr_win = WlArray {
            size: u64::try_from(core::mem::size_of_val(&states_win)).unwrap_or(0),
            alloc: u64::try_from(core::mem::size_of_val(&states_win)).unwrap_or(0),
            data: states_win.as_ptr().cast_mut().cast::<c_void>(),
        };
        assert_eq!(
            parse_toplevel_fullscreen_state(core::ptr::from_ref(&arr_win).cast_mut().cast()),
            Some(false)
        );
        // `on_xdg_toplevel_configure` tidak menimpa `phys_width`/`phys_height` dan memperbarui `fullscreen`.
        let ctx_ptr = core::ptr::from_mut(&mut ctx_no_vp).cast::<c_void>();
        // SAFETY: `ctx_ptr` dan `arr_fs` valid sepanjang panggilan.
        unsafe {
            on_xdg_toplevel_configure(
                ctx_ptr,
                core::ptr::null_mut(),
                1536,
                864,
                core::ptr::from_ref(&arr_fs).cast_mut().cast(),
            );
        }
        assert_eq!(ctx_no_vp.phys_width, 1920);
        assert_eq!(ctx_no_vp.phys_height, 1080);
        assert!(ctx_no_vp.fullscreen);
        assert_eq!(ctx_no_vp.configured_max_width, 1536);
        assert_eq!(ctx_no_vp.configured_max_height, 864);
    }

    #[test]
    fn wayland_live_window_applies_fractional_scale_viewport_and_fullscreen_transition() {
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let mut conn = match WaylandConnection::connect() {
            Ok(c) => c,
            Err(err) => panic!("expected live Wayland display: {err}"),
        };
        let (out_w, out_h) = conn.output_dimensions();
        let mut win = match conn.create_window("win64-scale-test", 320, 240) {
            Ok(w) => w,
            Err(err) => panic!("create_window failed: {err}"),
        };
        assert_eq!(win.physical_dimensions(), (320, 240));
        assert!(!win.is_fullscreen());
        assert!(win.scale_120().raw() >= 120);
        assert!(conn.roundtrip().is_ok());

        conn.resize_window(&mut win, out_w, out_h);
        assert!(win.is_fullscreen());
        assert_eq!(win.physical_dimensions(), (out_w, out_h));
        assert!(conn.roundtrip().is_ok());

        conn.resize_window(&mut win, 640, 360);
        assert!(!win.is_fullscreen());
        assert_eq!(win.physical_dimensions(), (640, 360));
        assert!(conn.roundtrip().is_ok());

        conn.destroy_window(win);
    }

    fn make_test_globals(lib: &'static WaylandLibrary) -> RegistryGlobals {
        RegistryGlobals {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_add_listener: lib.proxy_add_listener,
            proxy_get_version: lib.proxy_get_version,
            compositor_iface: lib.compositor_iface,
            subcompositor_iface: lib.subcompositor_iface,
            seat_iface: lib.seat_iface,
            pointer_iface: lib.pointer_iface,
            keyboard_iface: lib.keyboard_iface,
            output_iface: lib.output_iface,
            shm_iface: lib.shm_iface,
            shm_pool_iface: lib.shm_pool_iface,
            buffer_iface: lib.buffer_iface,
            data_device_mgr_iface: lib.data_device_mgr_iface,
            data_device_iface: lib.data_device_iface,
            xdg_wm_base_iface: lib.xdg.wm_base,
            rel_ptr_mgr_iface: lib.unstable_ptr.relative_pointer_manager,
            ptr_constraints_iface: lib.unstable_ptr.pointer_constraints,
            viewporter_iface: lib.scaling.viewporter,
            fractional_scale_mgr_iface: lib.scaling.fractional_scale_manager,
            cursor_shape_mgr_iface: lib.cursor_shape.manager,
            cursor_shape_dev_iface: lib.cursor_shape.device,
            toplevel_icon_mgr_iface: lib.toplevel_icon.manager,
            compositor: core::ptr::null_mut(),
            subcompositor: core::ptr::null_mut(),
            shm: core::ptr::null_mut(),
            wm_base: core::ptr::null_mut(),
            seat: core::ptr::null_mut(),
            pointer: core::ptr::null_mut(),
            keyboard: core::ptr::null_mut(),
            output: core::ptr::null_mut(),
            cursor_surface: core::ptr::null_mut(),
            cursor_viewport: core::ptr::null_mut(),
            cursor_cache: CursorLruTable::new(CURSOR_CACHE_CAPACITY),
            active_custom_cursor: None,
            active_cursor_shape: WP_CURSOR_SHAPE_DEFAULT,
            last_attached_was_custom: false,
            data_device_manager: core::ptr::null_mut(),
            data_device: core::ptr::null_mut(),
            pending_offers: Vec::new(),
            selection_offer: core::ptr::null_mut(),
            selection_mime: None,
            selection_dirty: false,
            relative_pointer_manager: core::ptr::null_mut(),
            pointer_constraints: core::ptr::null_mut(),
            viewporter: core::ptr::null_mut(),
            fractional_scale_manager: core::ptr::null_mut(),
            cursor_shape_manager: core::ptr::null_mut(),
            cursor_shape_device: core::ptr::null_mut(),
            toplevel_icon_manager: core::ptr::null_mut(),
            relative_pointer: core::ptr::null_mut(),
            locked_pointer: core::ptr::null_mut(),
            locked_surface: core::ptr::null_mut(),
            confined_pointer: core::ptr::null_mut(),
            confined_surface: core::ptr::null_mut(),
            pointer_version: 0,
            pending_frame: PendingPointerFrame::default(),
            pointer_locked: false,
            pointer_confined: false,
            pointer_inside: false,
            pointer_surface: core::ptr::null_mut(),
            keyboard_surface: core::ptr::null_mut(),
            pointer_enter_serial: 0,
            cursor_hidden: false,
            output_width: 1920,
            output_height: 1080,
            output_scale: 1,
            seat_capabilities: 0,
            xkb: XkbKeymapState::new(),
            input_events: Vec::new(),
            last_motion_time: 0,
            disconnected: false,
        }
    }

    #[test]
    fn wayland_client_keyboard_event_carries_xkb_utf32_and_modifiers() {
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut globals = Box::new(make_test_globals(lib));
        let data = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        let bytes = crate::backend::input::xkb::tests::MINIMAL_US_KEYMAP.as_bytes();
        let fd = crate::backend::input::xkb::tests::write_pipe_fd(bytes);
        let len = u32::try_from(bytes.len()).unwrap_or(0);
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_kbd_keymap(data, core::ptr::null_mut(), 1, fd, len);
            on_kbd_modifiers(data, core::ptr::null_mut(), 1, 1, 0, 0, 0);
            on_kbd_key(data, core::ptr::null_mut(), 2, 100, 3, 1);
            on_kbd_key(data, core::ptr::null_mut(), 3, 110, 3, 0);
        }
        assert_eq!(globals.input_events.len(), 3);
        match globals.input_events[0] {
            WaylandInputEvent::Modifiers { mods } => assert!(mods.shift),
            other => panic!("expected Modifiers event, got {other:?}"),
        }
        match globals.input_events[1] {
            WaylandInputEvent::Key {
                key,
                pressed,
                time_ms,
                key_text,
            } => {
                assert_eq!(key, 3);
                assert!(pressed);
                assert_eq!(time_ms, 100);
                assert_eq!(key_text, XkbKeyText::Char(u32::from(b'@')));
            }
            other => panic!("expected Key press event, got {other:?}"),
        }
        match globals.input_events[2] {
            WaylandInputEvent::Key {
                key,
                pressed,
                key_text,
                ..
            } => {
                assert_eq!(key, 3);
                assert!(!pressed);
                assert_eq!(key_text, XkbKeyText::NoChar);
            }
            other => panic!("expected Key release event, got {other:?}"),
        }
    }

    #[test]
    fn wayland_client_pointer_frame_batches_axis_value120_and_falls_back_below_v5() {
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut globals = Box::new(make_test_globals(lib));
        let data = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        globals.pointer_version = 8;
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_ptr_axis_value120(data, core::ptr::null_mut(), 0, 120);
            on_ptr_axis(data, core::ptr::null_mut(), 77, 0, 15 * 256);
            on_ptr_axis_value120(data, core::ptr::null_mut(), 1, -120);
            assert!(globals.input_events.is_empty());
            on_ptr_frame(data, core::ptr::null_mut());
        }
        assert_eq!(globals.input_events.len(), 1);
        match globals.input_events[0] {
            WaylandInputEvent::PointerAxis {
                vertical_delta_120,
                horizontal_delta_120,
                time_ms,
            } => {
                assert_eq!(vertical_delta_120, -120);
                assert_eq!(horizontal_delta_120, -120);
                assert_eq!(time_ms, 77);
            }
            other => panic!("expected PointerAxis event, got {other:?}"),
        }

        // Fallback v1..v4: tanpa `wl_pointer.frame`, event `axis` dipancarkan langsung.
        globals.input_events.clear();
        globals.pointer_version = 4;
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_ptr_axis(data, core::ptr::null_mut(), 88, 0, 15 * 256);
        }
        assert_eq!(globals.input_events.len(), 1);
        match globals.input_events[0] {
            WaylandInputEvent::PointerAxis {
                vertical_delta_120,
                horizontal_delta_120,
                time_ms,
            } => {
                assert_eq!(vertical_delta_120, -120);
                assert_eq!(horizontal_delta_120, 0);
                assert_eq!(time_ms, 88);
            }
            other => panic!("expected PointerAxis fallback event, got {other:?}"),
        }
    }

    #[test]
    fn wayland_client_constraint_transition_destroys_previous_before_creating_new() {
        let surf_a = core::ptr::without_provenance_mut::<c_void>(0x1000);
        let surf_b = core::ptr::without_provenance_mut::<c_void>(0x2000);
        let cur_locked_a = ActiveConstraint::Locked(surf_a);
        let cur_confined_a = ActiveConstraint::Confined(surf_a);

        let same_locked = plan_constraint_transition(cur_locked_a, ActiveConstraint::Locked(surf_a));
        assert!(!same_locked.destroy_existing);
        assert!(!same_locked.create_new);
        assert!(!same_locked.send_position_hint);

        let lock_to_confine =
            plan_constraint_transition(cur_locked_a, ActiveConstraint::Confined(surf_a));
        assert!(lock_to_confine.destroy_existing);
        assert!(lock_to_confine.send_position_hint);
        assert!(lock_to_confine.create_new);

        let confine_to_lock =
            plan_constraint_transition(cur_confined_a, ActiveConstraint::Locked(surf_a));
        assert!(confine_to_lock.destroy_existing);
        assert!(!confine_to_lock.send_position_hint);
        assert!(confine_to_lock.create_new);

        let switch_surf =
            plan_constraint_transition(cur_locked_a, ActiveConstraint::Locked(surf_b));
        assert!(switch_surf.destroy_existing);
        assert!(switch_surf.send_position_hint);
        assert!(switch_surf.create_new);

        let unlock = plan_constraint_transition(cur_locked_a, ActiveConstraint::None);
        assert!(unlock.destroy_existing);
        assert!(unlock.send_position_hint);
        assert!(!unlock.create_new);
    }

    #[test]
    fn wayland_client_pointer_frame_preserves_order_of_axis_button_and_motion() {
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut globals = Box::new(make_test_globals(lib));
        let data = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        globals.pointer_version = 8;
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_ptr_axis_value120(data, core::ptr::null_mut(), 0, -120);
            on_ptr_axis(data, core::ptr::null_mut(), 91, 0, -15 * 256);
            on_ptr_button(data, core::ptr::null_mut(), 1, 92, 0x110, 1);
            on_ptr_motion(data, core::ptr::null_mut(), 93, 42 * 256, 84 * 256);
            assert!(
                globals.input_events.is_empty(),
                "seluruh event pointer v5+ harus menunggu wl_pointer.frame"
            );
            on_ptr_frame(data, core::ptr::null_mut());
        }
        assert_eq!(globals.input_events.len(), 3);
        assert!(matches!(
            globals.input_events[0],
            WaylandInputEvent::PointerAxis {
                vertical_delta_120: 120,
                horizontal_delta_120: 0,
                time_ms: 91
            }
        ));
        assert!(matches!(
            globals.input_events[1],
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 92
            }
        ));
        assert!(matches!(
            globals.input_events[2],
            WaylandInputEvent::PointerMotion { time_ms: 93, .. }
        ));
    }

    #[test]
    fn wayland_client_locked_pointer_teardown_commits_surface_after_hint() {
        let locked_ptr = core::ptr::without_provenance_mut::<c_void>(0x3000);
        let locked_surf = core::ptr::without_provenance_mut::<c_void>(0x4000);
        let mut calls = Vec::new();
        WaylandConnection::emit_locked_pointer_teardown(
            locked_ptr,
            locked_surf,
            Some((120.5, 240.0)),
            |proxy, op, flags, _args| {
                calls.push((proxy, op, flags));
            },
        );
        assert_eq!(
            calls,
            vec![
                (locked_ptr, ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT, 0),
                (locked_surf, WL_SURFACE_COMMIT, 0),
                (locked_ptr, ZWP_LOCKED_PTR_DESTROY, WL_MARSHAL_FLAG_DESTROY),
            ]
        );
    }

    #[test]
    fn wayland_client_cursor_lru_hit_and_eviction_prefers_released_slots() {
        struct DummyEntry {
            id: u64,
            in_use: bool,
        }
        let mut cache = CursorLruTable::new(CURSOR_CACHE_CAPACITY);
        for i in 0..16u64 {
            let evicted = cache.insert(i, 32, 32, DummyEntry { id: i, in_use: i == 0 }, |e| e.in_use);
            assert!(evicted.is_none());
        }
        // Hit pada id=2 memindahkan MRU tanpa eviksi.
        assert_eq!(cache.get_hit_mut(2, 32, 32).map(|e| e.id), Some(2));
        // Saat slot #17 masuk, #0 masih `in_use = true`, maka #1 harus dieviksi.
        let evicted = cache.insert(
            99,
            32,
            32,
            DummyEntry { id: 99, in_use: false },
            |e| e.in_use,
        );
        assert_eq!(evicted.map(|e| e.id), Some(1));
        assert!(cache.get_hit_mut(0, 32, 32).is_some());
        assert!(cache.get_hit_mut(1, 32, 32).is_none());
        assert_eq!(cache.drain_all().len(), 16);
    }

    #[test]
    fn wayland_client_cursor_commit_plan_handles_viewporter_and_fallback() {
        let vp = plan_cursor_commit(32, 32, 4, 8, 150, true);
        assert!(vp.use_viewporter);
        assert_eq!((vp.logical_w, vp.logical_h, vp.hotspot_x, vp.hotspot_y), (26, 26, 3, 6));

        let no_vp = plan_cursor_commit(32, 32, 4, 8, 150, false);
        assert!(!no_vp.use_viewporter);
        assert_eq!((no_vp.logical_w, no_vp.logical_h, no_vp.hotspot_x, no_vp.hotspot_y), (32, 32, 4, 8));
        assert_eq!(no_vp.buffer_scale, 1);
    }

    #[test]
    fn wayland_client_shm_cursor_pool_round_trip_no_fd_leak() {
        let pixels = [0x12u8, 0x34, 0x56, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF];
        let Some(backing) = CursorShmBacking::create(&pixels) else {
            panic!("CursorShmBacking::create failed");
        };
        assert_eq!(backing.mmap_len.get(), pixels.len());
        // SAFETY: `backing.mmap_ptr` valid sepanjang `backing.mmap_len`.
        let slice = unsafe {
            core::slice::from_raw_parts(backing.mmap_ptr.as_ptr(), backing.mmap_len.get())
        };
        assert_eq!(slice, &pixels);
        drop(backing);
    }

    #[test]
    fn wayland_client_visible_cursor_action_clears_custom_without_cursor_shape() {
        assert_eq!(
            plan_visible_cursor_action(true, false, false),
            VisibleCursorAction::AttachCustom
        );
        assert_eq!(
            plan_visible_cursor_action(false, true, true),
            VisibleCursorAction::SetSystemShape
        );
        assert_eq!(
            plan_visible_cursor_action(false, false, true),
            VisibleCursorAction::ClearToNull
        );
        assert_eq!(
            plan_visible_cursor_action(false, false, false),
            VisibleCursorAction::NoOp
        );
    }

    #[test]
    fn wayland_pump_display_step_follows_mt_safe_prepare_read_protocol() {
        use core::cell::RefCell;

        // 1) Idle (poll timeout): harus memanggil cancel_read, tidak pernah read_events.
        let ops = RefCell::new(Vec::<&'static str>::new());
        let ok = pump_display_step(
            DisplayPumpOps {
                prepare_read: || {
                    ops.borrow_mut().push("prepare");
                    0
                },
                dispatch_pending: || {
                    ops.borrow_mut().push("dispatch");
                    0
                },
                flush: || {
                    ops.borrow_mut().push("flush");
                    0
                },
                get_fd: || 42,
                poll_fd: |fd, t| {
                    assert_eq!((fd, t), (42, 0));
                    ops.borrow_mut().push("poll");
                    (0, 0)
                },
                read_events: || {
                    ops.borrow_mut().push("read");
                    0
                },
                cancel_read: || ops.borrow_mut().push("cancel"),
            },
            0,
        );
        assert!(ok);
        assert_eq!(
            *ops.borrow(),
            vec!["prepare", "flush", "poll", "cancel", "flush"]
        );

        // 2) Queue kotor (prepare=-1 sekali) lalu POLLIN: dispatch -> prepare -> flush -> poll -> read -> dispatch -> flush.
        let ops2 = RefCell::new(Vec::<&'static str>::new());
        let mut prep_calls = 0;
        let ok2 = pump_display_step(
            DisplayPumpOps {
                prepare_read: || {
                    ops2.borrow_mut().push("prepare");
                    prep_calls += 1;
                    if prep_calls == 1 { -1 } else { 0 }
                },
                dispatch_pending: || {
                    ops2.borrow_mut().push("dispatch");
                    0
                },
                flush: || {
                    ops2.borrow_mut().push("flush");
                    0
                },
                get_fd: || 7,
                poll_fd: |_, _| {
                    ops2.borrow_mut().push("poll");
                    (1, 0x0001)
                },
                read_events: || {
                    ops2.borrow_mut().push("read");
                    0
                },
                cancel_read: || ops2.borrow_mut().push("cancel"),
            },
            0,
        );
        assert!(ok2);
        assert_eq!(
            *ops2.borrow(),
            vec!["prepare", "dispatch", "prepare", "flush", "poll", "read", "dispatch", "flush"]
        );

        // 3) POLLHUP: harus cancel_read dan mengembalikan false (disconnected).
        let mut cancelled = false;
        let ok3 = pump_display_step(
            DisplayPumpOps {
                prepare_read: || 0,
                dispatch_pending: || 0,
                flush: || 0,
                get_fd: || 7,
                poll_fd: |_, _| (1, 0x0010),
                read_events: || panic!("read_events must not run on POLLHUP"),
                cancel_read: || cancelled = true,
            },
            0,
        );
        assert!(!ok3);
        assert!(cancelled);

        // 4) fd < 0: harus cancel_read agar reader_count dilepas.
        let mut cancelled_fd = false;
        let ok4 = pump_display_step(
            DisplayPumpOps {
                prepare_read: || 0,
                dispatch_pending: || 0,
                flush: || 0,
                get_fd: || -1,
                poll_fd: |_, _| panic!("poll must not run when fd < 0"),
                read_events: || panic!("read_events must not run when fd < 0"),
                cancel_read: || cancelled_fd = true,
            },
            0,
        );
        assert!(ok4);
        assert!(cancelled_fd);
    }
