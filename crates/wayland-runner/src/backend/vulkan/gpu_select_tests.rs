// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `gpu_select.rs`.

use super::{
    GpuSelector, probe_vulkan_gpus, write_selected_physical_devices,
};
use crate::backend::vulkan::bridge::{VK_INCOMPLETE, VK_SUCCESS};

#[test]
fn vulkan_gpu_select_cli_and_selector_parse_and_forward_gpu_flag() {
    let args = vec!["GPU=nvidia".to_string(), "app.exe".to_string()];
    let Ok(parsed) = crate::cli::parse_run_args(&args) else {
        panic!("expected GPU=nvidia to parse");
    };
    assert_eq!(parsed.gpu_spec.as_deref(), Some("nvidia"));
    assert!(parsed.forwarded_flags.iter().any(|f| f == "--gpu=nvidia"));

    let args2 = vec!["--gpu=0".to_string(), "app.exe".to_string()];
    let Ok(parsed2) = crate::cli::parse_run_args(&args2) else {
        panic!("expected --gpu=0 to parse");
    };
    assert_eq!(parsed2.gpu_spec.as_deref(), Some("0"));

    let bad = vec!["GPU=".to_string(), "app.exe".to_string()];
    assert!(crate::cli::parse_run_args(&bad).is_err());
}

#[test]
fn vulkan_gpu_select_reorders_handles_respects_count_query_incomplete_and_fallback() {
    let raw_handles = [100u64, 200u64, 300u64];
    let ordered = [1usize, 0usize, 2usize];

    let mut count = 0u32;
    // SAFETY: `count` valid di stack dan `out_buf` null (count query).
    let rc_q = unsafe {
        write_selected_physical_devices(
            &raw_handles,
            &ordered,
            &mut count,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(rc_q, VK_SUCCESS);
    assert_eq!(count, 3);

    let mut partial = [0u64; 2];
    let mut partial_count = 2u32;
    // SAFETY: `partial` valid menampung 2 elemen `u64`.
    let rc_p = unsafe {
        write_selected_physical_devices(
            &raw_handles,
            &ordered,
            &mut partial_count,
            partial.as_mut_ptr(),
        )
    };
    assert_eq!(rc_p, VK_INCOMPLETE);
    assert_eq!(partial_count, 2);
    assert_eq!(partial, [200u64, 100u64]);

    let mut full = [0u64; 3];
    let mut full_count = 3u32;
    // SAFETY: `full` valid menampung 3 elemen `u64`, dan indeks kosong memicu fallback urutan raw.
    let rc_fb = unsafe {
        write_selected_physical_devices(
            &raw_handles,
            &[],
            &mut full_count,
            full.as_mut_ptr(),
        )
    };
    assert_eq!(rc_fb, VK_SUCCESS);
    assert_eq!(full_count, 3);
    assert_eq!(full, [100u64, 200u64, 300u64]);
}

#[test]
fn vulkan_gpu_probe_enumerates_host_devices_cleanly() {
    match probe_vulkan_gpus(&GpuSelector::Auto) {
        Ok(report) => {
            assert!(report.instance_api_version > 0);
            if !report.gpus.is_empty() {
                let selected_count = report.gpus.iter().filter(|g| g.selected).count();
                assert_eq!(selected_count, 1);
            }
        }
        Err(err) => {
            // Host tanpa Vulkan ICD wajib gagal bersih tanpa panic.
            assert!(!err.is_empty() && err != "unimplemented");
        }
    }
}

#[test]
fn review_fix_vk_physical_device_props_is_8_byte_aligned() {
    assert_eq!(
        core::mem::align_of::<super::VkPhysicalDevicePropertiesHeader>(),
        8
    );
}

#[test]
fn vulkan_gpu_select_abi_driver_props_and_gpl_extension_detection() {
    assert_eq!(
        core::mem::size_of::<super::VkPhysicalDeviceProperties2>(),
        840
    );
    assert_eq!(
        core::mem::offset_of!(super::VkPhysicalDeviceProperties2, properties),
        16
    );
    assert_eq!(
        core::mem::size_of::<super::VkPhysicalDeviceDriverProperties>(),
        536
    );
    assert_eq!(
        core::mem::offset_of!(super::VkPhysicalDeviceDriverProperties, driver_id),
        16
    );
    assert_eq!(
        core::mem::offset_of!(super::VkPhysicalDeviceDriverProperties, driver_name),
        20
    );
    assert!(super::has_graphics_pipeline_library(&[
        b"VK_KHR_swapchain",
        b"VK_EXT_graphics_pipeline_library",
    ]));
    assert!(!super::has_graphics_pipeline_library(&[b"VK_KHR_swapchain"]));
    assert!(!super::has_graphics_pipeline_library(&[]));
}

#[test]
fn vulkan_gpu_probe_reports_driver_id_for_vulkan_1_2_plus_devices() {
    let Ok(report) = probe_vulkan_gpus(&GpuSelector::Auto) else {
        return;
    };
    for gpu in &report.gpus {
        let (maj, min, _) =
            windows_runtime::core::gpu_select::vulkan_api_major_minor_patch(gpu.api_version);
        if (maj, min) >= (1, 2) {
            assert!(
                gpu.driver_id.is_some(),
                "expected driver_id for Vulkan {maj}.{min} GPU {}",
                gpu.name
            );
        }
    }
}
