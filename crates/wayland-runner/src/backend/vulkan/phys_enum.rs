// Copyright (c) budicuy by dolphin developer 2026
//! Enumerasi `VkPhysicalDevice` & `VkPhysicalDeviceGroupProperties` untuk seleksi GPU dan registrasi dispatch.

use core::ffi::c_void;

use super::bridge::{
    VK_ERROR_INITIALIZATION_FAILED, VK_INCOMPLETE, VK_SUCCESS, VulkanLibrary, lock_loader,
    vk_instance_proc,
};
use super::dispatch::instance_dispatch;

type SysVkEnumPhysicalDevices = unsafe extern "C" fn(u64, *mut u32, *mut u64) -> i32;
type SysVkGetPhysicalDeviceProps =
    unsafe extern "C" fn(u64, *mut super::gpu_select::VkPhysicalDevicePropertiesHeader);

type RawPhysicalDeviceList = (
    Vec<u64>,
    Vec<super::gpu_select::VkPhysicalDevicePropertiesHeader>,
);

pub(super) fn enumerate_raw_physical_devices_with_props(
    vk: &VulkanLibrary,
    instance: u64,
) -> Result<Option<RawPhysicalDeviceList>, String> {
    // SAFETY: Query pointer `vkEnumeratePhysicalDevices` & `vkGetPhysicalDeviceProperties` dari `libvulkan.so.1`.
    let (enum_fn, props_fn) = unsafe {
        let Some(enum_fn) = vk_instance_proc::<SysVkEnumPhysicalDevices>(
            vk,
            instance,
            c"vkEnumeratePhysicalDevices",
        ) else {
            return Err(
                "missing vkEnumeratePhysicalDevices or vkGetPhysicalDeviceProperties".to_string(),
            );
        };
        let Some(props_fn) = vk_instance_proc::<SysVkGetPhysicalDeviceProps>(
            vk,
            instance,
            c"vkGetPhysicalDeviceProperties",
        ) else {
            return Err(
                "missing vkEnumeratePhysicalDevices or vkGetPhysicalDeviceProperties".to_string(),
            );
        };
        (enum_fn, props_fn)
    };

    let mut count: u32 = 0;
    // SAFETY: Query jumlah physical devices; output null diizinkan oleh spesifikasi Vulkan.
    let rc0 = unsafe { enum_fn(instance, &mut count, core::ptr::null_mut()) };
    if rc0 != VK_SUCCESS {
        return Err(format!("vkEnumeratePhysicalDevices count failed (rc={rc0})"));
    }
    let len = usize::try_from(count).unwrap_or(0);
    if len == 0 {
        return Ok(None);
    }
    let mut handles = vec![0u64; len];
    let mut actual_count = count;
    // SAFETY: `handles` berukuran tepat `count` elemen.
    let rc1 = unsafe { enum_fn(instance, &mut actual_count, handles.as_mut_ptr()) };
    if rc1 != VK_SUCCESS && rc1 != VK_INCOMPLETE {
        return Err(format!("vkEnumeratePhysicalDevices failed (rc={rc1})"));
    }
    handles.truncate(usize::try_from(actual_count).unwrap_or(len));
    let mut props_list = Vec::with_capacity(handles.len());
    for &dev in &handles {
        let mut props = super::gpu_select::VkPhysicalDevicePropertiesHeader::zeroed();
        // SAFETY: `dev` valid berasal dari `enum_fn`, `props` writable 824 byte.
        unsafe { props_fn(dev, &mut props) };
        props_list.push(props);
    }
    Ok(Some((handles, props_list)))
}

pub(super) extern "win64" fn vk_enumerate_physical_devices(
    instance: u64,
    count_out: *mut u32,
    devices_out: *mut u64,
) -> i32 {
    if count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let _loader_guard = lock_loader();
    let Ok(enumerated) = enumerate_raw_physical_devices_with_props(vk, instance) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let Some((raw_handles, props_list)) = enumerated else {
        // SAFETY: `count_out` telah diverifikasi non-null.
        unsafe { count_out.write(0) };
        return VK_SUCCESS;
    };
    instance_dispatch()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_physical_devices(instance, &raw_handles);
    let descriptors: Vec<_> = props_list
        .iter()
        .map(super::gpu_select::descriptor_from_props)
        .collect();
    let selector = super::gpu_select::active_gpu_selector();
    let (ordered, fell_back) =
        super::gpu_select::resolve_ordered_gpu_indices(&descriptors, &selector);
    if fell_back {
        debug_log!(
            "[GPU] warning: configured GPU selector matched 0 device(s); falling back to auto order"
        );
    }
    // SAFETY: Pemanggil Win64 menjamin validitas `count_out` dan kapasitas `devices_out`.
    unsafe {
        super::gpu_select::write_selected_physical_devices(
            &raw_handles,
            &ordered,
            count_out,
            devices_out,
        )
    }
}

const VK_MAX_DEVICE_GROUP_SIZE: usize = 32;

/// VkPhysicalDeviceGroupProperties - Layout ABI Vulkan 1.1+ `VkPhysicalDeviceGroupProperties` (`288` byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VkPhysicalDeviceGroupProperties {
    s_type: u32,
    p_next: *mut c_void,
    physical_device_count: u32,
    physical_devices: [u64; VK_MAX_DEVICE_GROUP_SIZE],
    subset_allocation: u32,
}

const _: () = assert!(core::mem::size_of::<VkPhysicalDeviceGroupProperties>() == 288);
const _: () = assert!(
    core::mem::offset_of!(VkPhysicalDeviceGroupProperties, physical_device_count) == 16
);
const _: () = assert!(
    core::mem::offset_of!(VkPhysicalDeviceGroupProperties, physical_devices) == 24
);
const _: () = assert!(
    core::mem::offset_of!(VkPhysicalDeviceGroupProperties, subset_allocation) == 280
);

pub(super) extern "win64" fn vk_enumerate_physical_device_groups(
    instance: u64,
    group_count_out: *mut u32,
    groups_out: *mut VkPhysicalDeviceGroupProperties,
) -> i32 {
    if instance == 0 || group_count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    type EnumGroupsFn = unsafe extern "C" fn(
        u64,
        *mut u32,
        *mut VkPhysicalDeviceGroupProperties,
    ) -> i32;
    // SAFETY: `vkEnumeratePhysicalDeviceGroups{,KHR}` memiliki ABI SysV C persis seperti `EnumGroupsFn`.
    let func_opt = unsafe {
        vk_instance_proc::<EnumGroupsFn>(vk, instance, c"vkEnumeratePhysicalDeviceGroups")
            .or_else(|| {
                vk_instance_proc::<EnumGroupsFn>(
                    vk,
                    instance,
                    c"vkEnumeratePhysicalDeviceGroupsKHR",
                )
            })
    };
    let Some(func) = func_opt else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    // SAFETY: Pointer output divalidasi oleh kontrak pemanggil Vulkan.
    let rc = unsafe { func(instance, group_count_out, groups_out) };
    if (rc == VK_SUCCESS || rc == VK_INCOMPLETE) && !groups_out.is_null() {
        // SAFETY: `group_count_out` non-null dan baru diisi oleh host Vulkan.
        let group_count =
            usize::try_from(unsafe { group_count_out.read_unaligned() }).unwrap_or(0);
        let mut discovered = Vec::new();
        for idx in 0..group_count {
            // SAFETY: `idx < group_count` berada dalam array `groups_out` yang diisi host.
            let grp = unsafe { groups_out.add(idx).read_unaligned() };
            let dev_n = usize::try_from(grp.physical_device_count)
                .unwrap_or(0)
                .min(VK_MAX_DEVICE_GROUP_SIZE);
            discovered.extend_from_slice(&grp.physical_devices[..dev_n]);
        }
        if !discovered.is_empty() {
            instance_dispatch()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_physical_devices(instance, &discovered);
        }
    }
    rc
}
