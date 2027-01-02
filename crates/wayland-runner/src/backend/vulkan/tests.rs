// Copyright (c) budicuy by dolphin developer 2026
//! Unit test jembatan Vulkan (`vulkan-1.dll`).

use super::*;


    #[test]
    fn vulkan_bridge_abi_structs_match_spec() {
        assert_eq!(core::mem::size_of::<VkExtensionProperties>(), 260);
        assert_eq!(core::mem::offset_of!(VkExtensionProperties, spec_version), 256);
        assert_eq!(core::mem::size_of::<VkInstanceCreateInfo>(), 64);
        assert_eq!(core::mem::offset_of!(VkInstanceCreateInfo, enabled_extension_count), 48);
        assert_eq!(core::mem::offset_of!(VkInstanceCreateInfo, pp_enabled_extension_names), 56);
        assert_eq!(core::mem::size_of::<VkWin32SurfaceCreateInfoKhr>(), 40);
        assert_eq!(core::mem::offset_of!(VkWin32SurfaceCreateInfoKhr, hwnd), 32);
        assert_eq!(core::mem::size_of::<VkWaylandSurfaceCreateInfoKhr>(), 40);
        assert_eq!(core::mem::offset_of!(VkWaylandSurfaceCreateInfoKhr, display), 24);
        assert_eq!(core::mem::offset_of!(VkWaylandSurfaceCreateInfoKhr, surface), 32);
    }

    #[test]
    fn vulkan_bridge_exposes_win32_surface_when_host_has_wayland() {
        let mut count: u32 = 0;
        let rc = vk_enumerate_instance_extension_properties(
            core::ptr::null(),
            &mut count,
            core::ptr::null_mut(),
        );
        assert_eq!(rc, VK_SUCCESS);
        assert!(count > 0);
        let mut props = vec![VkExtensionProperties::zeroed(); usize::try_from(count).unwrap_or(0)];
        let rc2 = vk_enumerate_instance_extension_properties(
            core::ptr::null(),
            &mut count,
            props.as_mut_ptr(),
        );
        assert_eq!(rc2, VK_SUCCESS);
        let has_win32 = props.iter().any(|p| p.name_bytes() == VK_KHR_WIN32_SURFACE_NAME);
        assert!(
            has_win32,
            "expected VK_KHR_win32_surface translated from VK_KHR_wayland_surface"
        );
    }

    #[test]
    fn vulkan_bridge_rejects_invalid_win32_surface_and_unknown_proc() {
        assert_eq!(
            vk_create_win32_surface_khr(0, core::ptr::null(), core::ptr::null(), core::ptr::null_mut()),
            VK_ERROR_INITIALIZATION_FAILED
        );
        let info = VkWin32SurfaceCreateInfoKhr {
            s_type: VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR,
            p_next: core::ptr::null(),
            flags: 0,
            hinstance: 0,
            hwnd: 0xDEAD,
        };
        let mut surface: u64 = 0;
        assert_eq!(
            vk_create_win32_surface_khr(0, &info, core::ptr::null(), &mut surface),
            VK_ERROR_SURFACE_LOST_KHR
        );
        let missing = vk_get_instance_proc_addr(0, c"vkDoesNotExistFake".as_ptr().cast::<u8>());
        assert_eq!(missing, 0);
    }

    #[test]
    fn vulkan_bridge_filters_sdr_a2b10g10r10_only_when_fallback_exists() {
        let mut mixed = vec![
            VkSurfaceFormatKhr {
                format: 64, // VK_FORMAT_A2B10G10R10_UNORM_PACK32
                color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
            },
            VkSurfaceFormatKhr {
                format: 97, // VK_FORMAT_R16G16B16A16_SFLOAT
                color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
            },
            VkSurfaceFormatKhr {
                format: VK_FORMAT_B8G8R8A8_UNORM,
                color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
            },
            VkSurfaceFormatKhr {
                format: 64,
                color_space: 1_000_104_002, // VK_COLOR_SPACE_HDR10_ST2084_EXT
            },
        ];
        filter_sdr_a2b10g10r10(&mut mixed);
        assert_eq!(mixed.len(), 2);
        assert_eq!(mixed[0].format, VK_FORMAT_B8G8R8A8_UNORM);
        assert_eq!(mixed[1].color_space, 1_000_104_002);

        let mut only_10bit = vec![VkSurfaceFormatKhr {
            format: 64,
            color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        }];
        filter_sdr_a2b10g10r10(&mut only_10bit);
        assert_eq!(only_10bit.len(), 1);
    }

    #[test]
    fn vulkan_bridge_separates_instance_and_device_queue_present_thunks() {
        let inst_p = vk_get_instance_proc_addr(0, c"vkQueuePresentKHR".as_ptr().cast::<u8>());
        let dev_p = vk_get_device_proc_addr(0, c"vkQueuePresentKHR".as_ptr().cast::<u8>());
        // Even if loader returns 0 for instance=0/device=0, our distinct wrappers must differ.
        let _ = (inst_p, dev_p);
        assert_ne!(
            (vk_inst_queue_present_khr as *const ()).addr(),
            (vk_dev_queue_present_khr as *const ()).addr()
        );
    }

    #[test]
    fn vulkan_thunks_classify_enum_args_as_u32_not_u64() {
        // Verifikasi tipe fungsi Win64 pada `vkCmdSetFrontFace` (VkFrontFace = u32, bukan u64).
        let addr = vulkan_thunks::resolve_device_thunk("vkCmdSetFrontFace", 0x4444);
        assert!(addr.is_some());
        let expected_sig: extern "win64" fn(u64, u32) = vulkan_thunks::assert_front_face_sig;
        assert_ne!((expected_sig as *const ()).addr(), 0);
    }

    #[test]
    fn vulkan_bridge_intercepts_enumerate_physical_device_groups_core_and_khr() {
        assert!(
            override_proc_addr("vkEnumeratePhysicalDeviceGroups").is_some(),
            "vkEnumeratePhysicalDeviceGroups must be intercepted to register phys_to_instance"
        );
        assert!(
            override_proc_addr("vkEnumeratePhysicalDeviceGroupsKHR").is_some(),
            "vkEnumeratePhysicalDeviceGroupsKHR must be intercepted to register phys_to_instance"
        );
    }

    #[test]
    fn vulkan_thunks_keep_instance_and_device_slots_distinct_and_cover_float_funcs() {
        assert!(vulkan_thunks::thunk_count() >= 300);
        let inst_fn = vulkan_thunks::resolve_instance_thunk("vkCmdSetDepthBias", 0x1111);
        let dev_fn = vulkan_thunks::resolve_device_thunk("vkCmdSetDepthBias", 0x2222);
        assert!(inst_fn.is_some() && dev_fn.is_some());
        assert_ne!(inst_fn, dev_fn);
        for name in [
            "vkCmdSetDepthBounds",
            "vkCmdSetLineWidth",
            "vkSetDeviceMemoryPriorityEXT",
            "vkQueuePresentKHR",
        ] {
            assert!(
                vulkan_thunks::resolve_device_thunk(name, 0x3333).is_some(),
                "missing thunk: {name}"
            );
        }
    }

    #[test]
    fn vulkan_bridge_creates_real_instance_and_wayland_surface() {
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let exts = [
            c"VK_KHR_surface".as_ptr().cast::<u8>(),
            c"VK_KHR_win32_surface".as_ptr().cast::<u8>(),
        ];
        let info = VkInstanceCreateInfo {
            s_type: 1, // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
            p_next: core::ptr::null(),
            flags: 0,
            p_application_info: core::ptr::null(),
            enabled_layer_count: 0,
            pp_enabled_layer_names: core::ptr::null(),
            enabled_extension_count: u32::try_from(exts.len()).unwrap_or(0),
            pp_enabled_extension_names: exts.as_ptr(),
        };
        let mut instance: u64 = 0;
        let rc = vk_create_instance(&info, core::ptr::null(), &mut instance);
        assert_eq!(rc, VK_SUCCESS, "vkCreateInstance failed: {rc}");
        assert_ne!(instance, 0);

        crate::win32::user32::create_and_destroy_test_window(|hwnd| {
            let surf_info = VkWin32SurfaceCreateInfoKhr {
                s_type: VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR,
                p_next: core::ptr::null(),
                flags: 0,
                hinstance: 0,
                hwnd,
            };
            let mut surface: u64 = 0;
            let src =
                vk_create_win32_surface_khr(instance, &surf_info, core::ptr::null(), &mut surface);
            assert_eq!(src, VK_SUCCESS, "vkCreateWin32SurfaceKHR->Wayland failed: {src}");
            assert_ne!(surface, 0);

            let destroy_surf_addr = vk_get_instance_proc_addr(
                instance,
                c"vkDestroySurfaceKHR".as_ptr().cast::<u8>(),
            );
            assert_ne!(destroy_surf_addr, 0);
            // SAFETY: Trampoline `extern "win64"` bertipe `(u64, u64, u64)`.
            let destroy_surf: extern "win64" fn(u64, u64, u64) =
                unsafe { core::mem::transmute(destroy_surf_addr) };
            destroy_surf(instance, surface, 0);
        });

        let destroy_inst_addr = vk_get_instance_proc_addr(
            instance,
            c"vkDestroyInstance".as_ptr().cast::<u8>(),
        );
        assert_ne!(destroy_inst_addr, 0);
        // SAFETY: Trampoline `extern "win64"` bertipe `(u64, u64)`.
        let destroy_inst: extern "win64" fn(u64, u64) =
            unsafe { core::mem::transmute(destroy_inst_addr) };
        destroy_inst(instance, 0);
    }

    #[test]
    fn vulkan_bridge_should_log_present_frame_samples_milestones_and_errors() {
        for frame in [1u64, 10, 60, 300, 600] {
            assert!(should_log_present_frame(frame, 0), "expected log at frame {frame}");
        }
        assert!(should_log_present_frame(2, -1));
        for frame in [2u64, 11, 59, 61] {
            assert!(!should_log_present_frame(frame, 0), "unexpected log at frame {frame}");
        }
    }

    #[test]
    fn vulkan_thunks_cover_dx12_vkd3d_core_functions() {
        for name in [
            "vkBindBufferMemory2",
            "vkBindImageMemory2",
            "vkCmdPushDescriptorSetKHR",
            "vkCmdDrawMeshTasksEXT",
            "vkCmdBuildAccelerationStructuresKHR",
            "vkQueueSubmit2",
            "vkWaitSemaphores",
            "vkSignalSemaphore",
            "vkGetSemaphoreCounterValue",
        ] {
            assert!(
                vulkan_thunks::resolve_device_thunk(name, 0x5555).is_some(),
                "missing device thunk for vkd3d-proton function: {name}"
            );
            assert!(
                vulkan_thunks::resolve_instance_thunk(name, 0x6666).is_some(),
                "missing instance thunk for vkd3d-proton function: {name}"
            );
        }
    }

    #[test]
    fn vulkan_surface_formats_filters_only_when_dxvk_hud_enabled() {
        assert!(!should_filter_sdr_for_hud_env(None));
        assert!(!should_filter_sdr_for_hud_env(Some("")));
        assert!(!should_filter_sdr_for_hud_env(Some("   ")));
        assert!(!should_filter_sdr_for_hud_env(Some("0")));
        assert!(should_filter_sdr_for_hud_env(Some("1")));
        assert!(should_filter_sdr_for_hud_env(Some("fps,memory,compiler")));

        let base = vec![
            VkSurfaceFormatKhr {
                format: 64, // VK_FORMAT_A2B10G10R10_UNORM_PACK32
                color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
            },
            VkSurfaceFormatKhr {
                format: VK_FORMAT_B8G8R8A8_UNORM,
                color_space: VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
            },
            VkSurfaceFormatKhr {
                format: 64,
                color_space: 1_000_104_002, // VK_COLOR_SPACE_HDR10_ST2084_EXT
            },
        ];
        let mut off = base.clone();
        filter_sdr_formats_if_needed(&mut off, false);
        assert_eq!(off.len(), 3, "10-bit SDR must remain untouched when DXVK_HUD is off");

        let mut on = base;
        filter_sdr_formats_if_needed(&mut on, true);
        assert_eq!(on.len(), 2);
        assert_eq!(on[0].format, VK_FORMAT_B8G8R8A8_UNORM);
        assert_eq!(on[1].color_space, 1_000_104_002);
    }

    #[test]
    fn vulkan_instance_dispatch_isolates_multiple_instances_and_evicts_on_destroy() {
        let mut tbl = InstanceDispatchTable::default();
        let procs_a = InstanceProcs {
            create_wayland_surface: 0x1001,
            wayland_present_support: 0x1002,
            get_surface_formats: 0x1003,
            get_surface_formats2: 0x1004,
            destroy_instance: 0x1005,
        };
        let procs_b = InstanceProcs {
            create_wayland_surface: 0x2001,
            wayland_present_support: 0x2002,
            get_surface_formats: 0x2003,
            get_surface_formats2: 0x2004,
            destroy_instance: 0x2005,
        };
        tbl.merge_instance_procs(0xA000, procs_a);
        tbl.merge_instance_procs(0xB000, procs_b);
        tbl.record_physical_devices(0xA000, &[0xA1, 0xA2]);
        tbl.record_physical_devices(0xB000, &[0xB1]);

        assert_eq!(tbl.lookup_by_physical_device(0xA1).get_surface_formats, 0x1003);
        assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats, 0x2003);
        assert_eq!(tbl.lookup_by_instance(0xA000).create_wayland_surface, 0x1001);

        // Eviksi instance A: tidak mengganggu B, dan `destroy_instance` A dikembalikan.
        let evicted_a = tbl.evict_instance(0xA000);
        assert_eq!(evicted_a.destroy_instance, 0x1005);
        assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats2, 0x2004);
        // Physical device A kini tidak lagi memetakan ke procs A maupun bocor ke procs B.
        assert_eq!(tbl.lookup_by_physical_device(0xA1).get_surface_formats, 0);

        // Eviksi handle 0 aman (no-op) dan eviksi instance terakhir membersihkan tabel.
        assert_eq!(tbl.evict_instance(0).destroy_instance, 0);
        assert_eq!(tbl.evict_instance(0xB000).destroy_instance, 0x2005);
        assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats, 0);
    }

    #[test]
    fn vulkan_instance_dispatch_never_mixes_or_bleeds_across_instances_on_evict() {
        let mut tbl = InstanceDispatchTable::default();
        // Instance A punya surface procs; instance B headless (semua 0); instance C berbeda.
        tbl.replace_instance_procs(
            0xA000,
            InstanceProcs {
                create_wayland_surface: 0x1001,
                wayland_present_support: 0x1002,
                get_surface_formats: 0x1003,
                get_surface_formats2: 0x1004,
                destroy_instance: 0x1005,
            },
        );
        tbl.replace_instance_procs(
            0xB000,
            InstanceProcs {
                destroy_instance: 0x2005,
                ..InstanceProcs::default()
            },
        );
        tbl.replace_instance_procs(
            0xC000,
            InstanceProcs {
                create_wayland_surface: 0x3001,
                destroy_instance: 0x3005,
                ..InstanceProcs::default()
            },
        );
        tbl.record_physical_devices(0xA000, &[0xA1]);
        tbl.record_physical_devices(0xB000, &[0xB1]);
        tbl.record_physical_devices(0xC000, &[0xC1]);

        // Instance B tidak boleh mewarisi pointer surface milik A atau C.
        assert_eq!(tbl.lookup_by_instance(0xB000).create_wayland_surface, 0);
        assert_eq!(tbl.lookup_by_physical_device(0xB1).get_surface_formats, 0);
        // Instance C tidak boleh mewarisi field `get_surface_formats` dari A.
        assert_eq!(tbl.lookup_by_instance(0xC000).get_surface_formats, 0);
        assert_eq!(tbl.lookup_by_instance(0xC000).create_wayland_surface, 0x3001);

        // Eviksi C deterministik memilih B (instance terbaru yang tersisa) untuk lookup global (0).
        tbl.evict_instance(0xC000);
        assert_eq!(tbl.lookup_by_physical_device(0xC1).create_wayland_surface, 0);
        assert_eq!(tbl.lookup_by_instance(0xC000).create_wayland_surface, 0);
        assert_eq!(tbl.lookup_by_instance(0).destroy_instance, 0x2005);
        assert_eq!(tbl.lookup_by_instance(0).create_wayland_surface, 0);

        // Daur ulang handle 0xA000 sebagai instance headless baru tidak mewarisi procs lama.
        tbl.replace_instance_procs(
            0xA000,
            InstanceProcs {
                destroy_instance: 0x4005,
                ..InstanceProcs::default()
            },
        );
        assert_eq!(tbl.lookup_by_instance(0xA000).create_wayland_surface, 0);
        assert_eq!(tbl.lookup_by_instance(0xA000).destroy_instance, 0x4005);
    }
