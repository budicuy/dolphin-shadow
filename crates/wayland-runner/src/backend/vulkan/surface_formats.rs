// Copyright (c) budicuy by dolphin developer 2026
//! Filter format surface SDR 8-bit (`VK_COLOR_SPACE_SRGB_NONLINEAR_KHR`) untuk kompatibilitas `DXVK_HUD`.

use super::*;

/// VkSurfaceFormat2Khr - Layout ABI `VkSurfaceFormat2KHR` (24 byte pada x86-64).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VkSurfaceFormat2Khr {
    pub(super) s_type: u32,
    pub(super) p_next: *mut u8,
    pub(super) surface_format: VkSurfaceFormatKhr,
}

const _: () = assert!(core::mem::size_of::<VkSurfaceFormatKhr>() == 8);
const _: () = assert!(core::mem::size_of::<VkSurfaceFormat2Khr>() == 24);
const _: () = assert!(core::mem::offset_of!(VkSurfaceFormat2Khr, surface_format) == 16);

type SysVkGetSurfaceFormats =
    unsafe extern "C" fn(u64, u64, *mut u32, *mut VkSurfaceFormatKhr) -> i32;
type SysVkGetSurfaceFormats2 =
    unsafe extern "C" fn(u64, *const u8, *mut u32, *mut VkSurfaceFormat2Khr) -> i32;

fn is_preferred_sdr_format(sf: VkSurfaceFormatKhr) -> bool {
    sf.color_space != VK_COLOR_SPACE_SRGB_NONLINEAR_KHR
        || matches!(
            sf.format,
            VK_FORMAT_R8G8B8A8_UNORM
                | VK_FORMAT_R8G8B8A8_SRGB
                | VK_FORMAT_B8G8R8A8_UNORM
                | VK_FORMAT_B8G8R8A8_SRGB
        )
}

/// filter_sdr_a2b10g10r10 - Membatasi `SRGB_NONLINEAR` ke format 8-bit standar bila tersedia.
///
/// Pada Wayland/NVIDIA + DXVK 3.2.1, swapchain SDR >8-bit (`A2B10G10R10_UNORM_PACK32` dan
/// `R16G16B16A16_SFLOAT`) membuat `DXVK_HUD` tidak tampil, sedangkan ruang warna HDR10 tetap utuh.
pub(super) fn filter_sdr_a2b10g10r10(formats: &mut Vec<VkSurfaceFormatKhr>) {
    if formats.iter().any(|sf| {
        sf.color_space == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR && is_preferred_sdr_format(*sf)
    }) {
        formats.retain(|sf| is_preferred_sdr_format(*sf));
    }
}

fn filter_sdr_a2b10g10r10_v2(formats: &mut Vec<VkSurfaceFormat2Khr>) {
    if formats.iter().any(|sf| {
        sf.surface_format.color_space == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR
            && is_preferred_sdr_format(sf.surface_format)
    }) {
        formats.retain(|sf| is_preferred_sdr_format(sf.surface_format));
    }
}

pub(super) extern "win64" fn vk_get_physical_device_surface_formats_khr(
    physical_device: u64,
    surface: u64,
    count_out: *mut u32,
    formats_out: *mut VkSurfaceFormatKhr,
) -> i32 {
    let raw_fn = RAW_GET_SURFACE_FORMATS.load(Ordering::Acquire);
    if raw_fn == 0 || count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: `raw_fn` berasal dari `libvulkan.so.1` sesuai signature `vkGetPhysicalDeviceSurfaceFormatsKHR`.
    let f: SysVkGetSurfaceFormats = unsafe { core::mem::transmute(raw_fn) };
    let mut host_count: u32 = 0;
    // SAFETY: Panggilan query jumlah format.
    let rc0 = unsafe { f(physical_device, surface, &mut host_count, core::ptr::null_mut()) };
    if rc0 != VK_SUCCESS {
        return rc0;
    }
    let mut formats = vec![
        VkSurfaceFormatKhr {
            format: 0,
            color_space: 0,
        };
        usize::try_from(host_count).unwrap_or(0)
    ];
    let mut fetched = host_count;
    if fetched > 0 {
        // SAFETY: `formats` valid sepanjang `fetched` elemen.
        let rc1 = unsafe { f(physical_device, surface, &mut fetched, formats.as_mut_ptr()) };
        if rc1 != VK_SUCCESS && rc1 != VK_INCOMPLETE {
            return rc1;
        }
        formats.truncate(usize::try_from(fetched).unwrap_or(formats.len()));
    }
    filter_sdr_a2b10g10r10(&mut formats);
    let total = u32::try_from(formats.len()).unwrap_or(0);
    if formats_out.is_null() {
        // SAFETY: `count_out` sudah diverifikasi non-null.
        unsafe { count_out.write(total) };
        return VK_SUCCESS;
    }
    // SAFETY: `count_out` berisi kapasitas buffer pemanggil.
    let cap = usize::try_from(unsafe { count_out.read() }).unwrap_or(0);
    let n = cap.min(formats.len());
    // SAFETY: `formats_out` writable sepanjang `n` elemen.
    unsafe {
        if n > 0 {
            core::ptr::copy_nonoverlapping(formats.as_ptr(), formats_out, n);
        }
        count_out.write(u32::try_from(n).unwrap_or(0));
    }
    if n < formats.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

pub(super) extern "win64" fn vk_get_physical_device_surface_formats2_khr(
    physical_device: u64,
    surface_info: *const u8,
    count_out: *mut u32,
    formats_out: *mut VkSurfaceFormat2Khr,
) -> i32 {
    let raw_fn = RAW_GET_SURFACE_FORMATS2.load(Ordering::Acquire);
    if raw_fn == 0 || count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: `raw_fn` berasal dari `libvulkan.so.1` sesuai signature `vkGetPhysicalDeviceSurfaceFormats2KHR`.
    let f: SysVkGetSurfaceFormats2 = unsafe { core::mem::transmute(raw_fn) };
    if !formats_out.is_null() {
        // SAFETY: `count_out` non-null dan berisi kapasitas buffer pemanggil.
        let cap = usize::try_from(unsafe { count_out.read() }).unwrap_or(0);
        // SAFETY: `formats_out` writable/readable sepanjang `cap` elemen sesuai kontrak Vulkan.
        let has_pnext = (0..cap).any(|idx| !unsafe { (*formats_out.add(idx)).p_next }.is_null());
        if has_pnext {
            // SAFETY: Teruskan langsung ke driver host agar struct output berantai `p_next` terisi utuh.
            return unsafe { f(physical_device, surface_info, count_out, formats_out) };
        }
    }
    let mut host_count: u32 = 0;
    // SAFETY: Panggilan query jumlah format.
    let rc0 = unsafe { f(physical_device, surface_info, &mut host_count, core::ptr::null_mut()) };
    if rc0 != VK_SUCCESS {
        return rc0;
    }
    let mut formats = vec![
        VkSurfaceFormat2Khr {
            s_type: 1_000_119_002, // VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR
            p_next: core::ptr::null_mut(),
            surface_format: VkSurfaceFormatKhr {
                format: 0,
                color_space: 0,
            },
        };
        usize::try_from(host_count).unwrap_or(0)
    ];
    let mut fetched = host_count;
    if fetched > 0 {
        // SAFETY: `formats` valid sepanjang `fetched` elemen.
        let rc1 = unsafe { f(physical_device, surface_info, &mut fetched, formats.as_mut_ptr()) };
        if rc1 != VK_SUCCESS && rc1 != VK_INCOMPLETE {
            return rc1;
        }
        formats.truncate(usize::try_from(fetched).unwrap_or(formats.len()));
    }
    filter_sdr_a2b10g10r10_v2(&mut formats);
    let total = u32::try_from(formats.len()).unwrap_or(0);
    if formats_out.is_null() {
        // SAFETY: `count_out` sudah diverifikasi non-null.
        unsafe { count_out.write(total) };
        return VK_SUCCESS;
    }
    // SAFETY: `count_out` berisi kapasitas buffer pemanggil.
    let cap = usize::try_from(unsafe { count_out.read() }).unwrap_or(0);
    let n = cap.min(formats.len());
    // SAFETY: `formats_out` writable sepanjang `n` elemen; salin hanya `surface_format` agar `p_next` pemanggil utuh.
    unsafe {
        for (idx, item) in formats.iter().take(n).enumerate() {
            (*formats_out.add(idx)).surface_format = item.surface_format;
        }
        count_out.write(u32::try_from(n).unwrap_or(0));
    }
    if n < formats.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

