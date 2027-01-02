// Copyright (c) budicuy by dolphin developer 2026
//! Seleksi GPU hybrid/multi-GPU Vulkan, manajemen `GpuSelector` aktif, dan probe perangkat.

use smallvec::SmallVec;
use std::sync::{Mutex, OnceLock};

use windows_runtime::core::gpu_select::{
    GpuDescriptor, GpuDeviceType, GpuDriverId, GpuSelector, GpuVendor, select_and_order_gpus,
    vulkan_api_major_minor_patch,
};

use super::bridge::{
    VK_ERROR_INITIALIZATION_FAILED, VK_INCOMPLETE, VK_SUCCESS, VkExtensionProperties,
    VulkanLibrary, lock_loader, vk_instance_proc,
};

const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2: u32 = 1_000_059_001;
const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES: u32 = 1_000_196_000;
const VK_EXT_GPL_NAME: &[u8] = b"VK_EXT_graphics_pipeline_library";

fn c_buf_to_string(buf: &[u8; 256]) -> String {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// VkPhysicalDevicePropertiesHeader - Layout ABI `VkPhysicalDeviceProperties` Vulkan 1.x (824 byte, align 8).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct VkPhysicalDevicePropertiesHeader {
    /// Versi Vulkan API perangkat.
    pub api_version: u32,
    /// Versi driver vendor.
    pub driver_version: u32,
    /// PCI vendor ID (`0x1002`, `0x10DE`, `0x8086`, dll.).
    pub vendor_id: u32,
    /// PCI device ID.
    pub device_id: u32,
    /// Tipe perangkat fisik (`VkPhysicalDeviceType`).
    pub device_type: u32,
    /// Nama perangkat null-terminated.
    pub device_name: [u8; 256],
    /// Sisa field ABI (`pipelineCacheUUID`, `limits`, `sparseProperties`, padding).
    pub rest: [u8; 548],
}

const _: () = assert!(core::mem::size_of::<VkPhysicalDevicePropertiesHeader>() == 824);
const _: () = assert!(core::mem::align_of::<VkPhysicalDevicePropertiesHeader>() == 8);
const _: () = assert!(core::mem::offset_of!(VkPhysicalDevicePropertiesHeader, vendor_id) == 8);
const _: () = assert!(core::mem::offset_of!(VkPhysicalDevicePropertiesHeader, device_type) == 16);
const _: () = assert!(core::mem::offset_of!(VkPhysicalDevicePropertiesHeader, device_name) == 20);

impl VkPhysicalDevicePropertiesHeader {
    /// zeroed - Membuat struktur properti kosong.
    pub const fn zeroed() -> Self {
        Self {
            api_version: 0,
            driver_version: 0,
            vendor_id: 0,
            device_id: 0,
            device_type: 0,
            device_name: [0u8; 256],
            rest: [0u8; 548],
        }
    }

    /// name_str - Membaca `device_name` hingga null terminator sebagai `String`.
    pub fn name_str(&self) -> String {
        c_buf_to_string(&self.device_name)
    }
}

/// VkPhysicalDeviceProperties2 - Layout ABI `VkPhysicalDeviceProperties2` (840 byte, align 8).
#[repr(C, align(8))]
pub struct VkPhysicalDeviceProperties2 {
    /// Tipe struktur (`1_000_059_001`).
    pub s_type: u32,
    /// Padding eksplisit agar `p_next` berada pada offset 8.
    pub _pad: u32,
    /// Pointer rantai ekstensi `pNext`.
    pub p_next: *mut u8,
    /// Properti fisik Vulkan 1.0.
    pub properties: VkPhysicalDevicePropertiesHeader,
}

const _: () = assert!(core::mem::size_of::<VkPhysicalDeviceProperties2>() == 840);
const _: () = assert!(core::mem::align_of::<VkPhysicalDeviceProperties2>() == 8);
const _: () = assert!(core::mem::offset_of!(VkPhysicalDeviceProperties2, properties) == 16);

/// VkPhysicalDeviceDriverProperties - Layout ABI `VkPhysicalDeviceDriverProperties` (536 byte, align 8).
#[repr(C, align(8))]
pub struct VkPhysicalDeviceDriverProperties {
    /// Tipe struktur (`1_000_196_000`).
    pub s_type: u32,
    /// Padding eksplisit agar `p_next` berada pada offset 8.
    pub _pad: u32,
    /// Pointer rantai ekstensi `pNext`.
    pub p_next: *mut u8,
    /// ID driver ICD (`VkDriverId`).
    pub driver_id: u32,
    /// Nama driver null-terminated.
    pub driver_name: [u8; 256],
    /// Info versi driver null-terminated.
    pub driver_info: [u8; 256],
    /// Versi conformance (`major`, `minor`, `subminor`, `patch`).
    pub conformance_version: [u8; 4],
}

const _: () = assert!(core::mem::size_of::<VkPhysicalDeviceDriverProperties>() == 536);
const _: () = assert!(core::mem::align_of::<VkPhysicalDeviceDriverProperties>() == 8);
const _: () = assert!(core::mem::offset_of!(VkPhysicalDeviceDriverProperties, driver_id) == 16);
const _: () = assert!(core::mem::offset_of!(VkPhysicalDeviceDriverProperties, driver_name) == 20);

/// has_graphics_pipeline_library - Mengecek keberadaan ekstensi `VK_EXT_graphics_pipeline_library`.
pub(crate) fn has_graphics_pipeline_library(ext_names: &[&[u8]]) -> bool {
    ext_names.contains(&VK_EXT_GPL_NAME)
}

/// VulkanGpuInfo - Ringkasan satu GPU Vulkan hasil probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulkanGpuInfo {
    /// Indeks asli dari loader Vulkan.
    pub index: usize,
    /// Vendor PCI GPU.
    pub vendor: GpuVendor,
    /// Klasifikasi driver ICD Vulkan 1.2 (`None` bila Vulkan < 1.2 atau tidak dilaporkan).
    pub driver_id: Option<GpuDriverId>,
    /// Nama driver mentah dari `VkPhysicalDeviceDriverProperties`.
    pub driver_name: String,
    /// Tipe perangkat Vulkan.
    pub device_type: GpuDeviceType,
    /// Versi Vulkan API terenkode.
    pub api_version: u32,
    /// Nama perangkat yang dilaporkan driver.
    pub name: String,
    /// `true` bila ekstensi `VK_EXT_graphics_pipeline_library` tersedia.
    pub has_gpl: bool,
    /// `true` untuk GPU utama yang akan dipilih sesuai `GpuSelector`.
    pub selected: bool,
}

/// VulkanProbeReport - Laporan hasil probe Vulkan host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulkanProbeReport {
    /// Versi Vulkan instance tertinggi yang didukung loader.
    pub instance_api_version: u32,
    /// Daftar GPU yang terdeteksi (dalam urutan asli loader).
    pub gpus: Vec<VulkanGpuInfo>,
}

static ACTIVE_GPU_SELECTOR: OnceLock<Mutex<GpuSelector>> = OnceLock::new();

fn selector_slot() -> &'static Mutex<GpuSelector> {
    ACTIVE_GPU_SELECTOR.get_or_init(|| Mutex::new(GpuSelector::Auto))
}

/// set_active_gpu_selector - Menetapkan kebijakan seleksi GPU aktif untuk proses ini.
///
/// # Parameters
/// - `selector`: kebijakan `GpuSelector` baru.
///
/// # Context
/// Dipanggil saat startup sebelum eksekusi PE dimulai.
pub fn set_active_gpu_selector(selector: GpuSelector) {
    let mut guard = selector_slot().lock().unwrap_or_else(|e| e.into_inner());
    *guard = selector;
}

/// active_gpu_selector - Mengambil salinan kebijakan seleksi GPU aktif.
///
/// # Returns
/// `GpuSelector` aktif (default `GpuSelector::Auto`).
///
/// # Context
/// Aman dipanggil lintas thread.
pub fn active_gpu_selector() -> GpuSelector {
    selector_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// write_selected_physical_devices - Menulis handle `VkPhysicalDevice` terpilih sesuai kontrak Vulkan.
///
/// # Parameters
/// - `raw_handles`: array handle perangkat mentah dari loader Vulkan.
/// - `ordered_indices`: urutan indeks terpilih (jika kosong saat `raw_handles` ada, fallback ke urutan raw).
/// - `count_out`: pointer `pPhysicalDeviceCount` pemanggil.
/// - `out_buf`: pointer `pPhysicalDevices` pemanggil (boleh null).
///
/// # Returns
/// `VK_SUCCESS`, `VK_INCOMPLETE`, atau `VK_ERROR_INITIALIZATION_FAILED`.
///
/// # Safety
/// Pemanggil menjamin `count_out` valid writable bila non-null, dan `out_buf` mampu menampung
/// minimal `*count_out` elemen `u64` bila non-null.
pub unsafe fn write_selected_physical_devices(
    raw_handles: &[u64],
    ordered_indices: &[usize],
    count_out: *mut u32,
    out_buf: *mut u64,
) -> i32 {
    if count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let effective_len = if ordered_indices.is_empty() && !raw_handles.is_empty() {
        raw_handles.len()
    } else {
        ordered_indices.len()
    };
    let handle_at = |pos: usize| -> u64 {
        if ordered_indices.is_empty() {
            raw_handles[pos]
        } else {
            raw_handles[ordered_indices[pos]]
        }
    };

    if out_buf.is_null() {
        // SAFETY: `count_out` telah diverifikasi non-null.
        unsafe { count_out.write(u32::try_from(effective_len).unwrap_or(0)) };
        return VK_SUCCESS;
    }

    // SAFETY: `count_out` telah diverifikasi non-null dan berisi kapasitas elemen `out_buf`.
    let capacity = usize::try_from(unsafe { count_out.read() }).unwrap_or(0);
    let write_count = capacity.min(effective_len);
    for pos in 0..write_count {
        // SAFETY: `pos < write_count <= capacity` menjamin dalam batas buffer pemanggil.
        unsafe { out_buf.add(pos).write(handle_at(pos)) };
    }
    // SAFETY: `count_out` telah diverifikasi non-null.
    unsafe { count_out.write(u32::try_from(write_count).unwrap_or(0)) };
    if write_count < effective_len {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

/// resolve_ordered_gpu_indices - Mengurutkan/menyaring indeks GPU dengan fallback aman ke `Auto`.
///
/// # Parameters
/// - `descriptors`: deskriptor GPU dalam urutan asli loader.
/// - `selector`: kebijakan seleksi aktif.
///
/// # Returns
/// Tuple `(ordered_indices, fell_back_to_auto)`.
pub(super) fn resolve_ordered_gpu_indices(
    descriptors: &[GpuDescriptor],
    selector: &GpuSelector,
) -> (SmallVec<[usize; 8]>, bool) {
    let selected = select_and_order_gpus(descriptors, selector);
    if selected.is_empty() && !descriptors.is_empty() {
        (select_and_order_gpus(descriptors, &GpuSelector::Auto), true)
    } else {
        (selected, false)
    }
}

pub(super) fn descriptor_from_props(props: &VkPhysicalDevicePropertiesHeader) -> GpuDescriptor {
    let name = props.name_str();
    let mut name_buf = SmallVec::<[u8; 128]>::new();
    let copy_len = name.len().min(128);
    name_buf.extend_from_slice(&name.as_bytes()[..copy_len]);
    GpuDescriptor {
        vendor_id: props.vendor_id,
        device_type: GpuDeviceType::from_vk_type(props.device_type),
        api_version: props.api_version,
        name: name_buf,
    }
}

/// probe_vulkan_gpus - Mengenumerasi seluruh GPU Vulkan host secara non-destruktif.
///
/// # Parameters
/// - `selector`: kebijakan seleksi untuk menandai GPU utama (`selected = true`).
///
/// # Returns
/// `Ok(VulkanProbeReport)` bila loader Vulkan dan instance berhasil dibuat.
///
/// # Errors
/// Mengembalikan `Err(String)` bila `libvulkan.so.1` atau `vkCreateInstance` gagal.
///
/// # Context
/// Dipakai oleh perintah diagnostik `dolphin-shadow doctor`.
pub fn probe_vulkan_gpus(selector: &GpuSelector) -> Result<VulkanProbeReport, String> {
    let vk = VulkanLibrary::get()?;
    let _guard = lock_loader();

    let mut instance_api_version: u32 = 1 << 22; // Vulkan 1.0 fallback
    if let Some(enum_ver) = vk.enum_instance_version {
        // SAFETY: `instance_api_version` writable 4 byte pada stack.
        let _ = unsafe { enum_ver(&mut instance_api_version) };
    }

    let (imaj, imin, _ipatch) = vulkan_api_major_minor_patch(instance_api_version);
    let requested_api = if (imaj, imin) >= (1, 2) {
        (1 << 22) | (2 << 12)
    } else {
        1 << 22
    };
    #[repr(C)]
    struct VkApplicationInfo {
        s_type: u32,
        _pad: u32,
        p_next: *const u8,
        p_application_name: *const core::ffi::c_char,
        application_version: u32,
        _pad2: u32,
        p_engine_name: *const core::ffi::c_char,
        engine_version: u32,
        api_version: u32,
    }
    const _: () = assert!(core::mem::size_of::<VkApplicationInfo>() == 48);
    const _: () = assert!(core::mem::offset_of!(VkApplicationInfo, api_version) == 44);
    let app_info = VkApplicationInfo {
        s_type: 0, // VK_STRUCTURE_TYPE_APPLICATION_INFO
        _pad: 0,
        p_next: core::ptr::null(),
        p_application_name: c"vulkan-probe".as_ptr(),
        application_version: 0,
        _pad2: 0,
        p_engine_name: c"vulkan-probe".as_ptr(),
        engine_version: 0,
        api_version: requested_api,
    };

    let create_info = super::bridge::VkInstanceCreateInfo {
        s_type: 1, // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        p_application_info: core::ptr::from_ref(&app_info).cast::<u8>(),
        enabled_layer_count: 0,
        pp_enabled_layer_names: core::ptr::null(),
        enabled_extension_count: 0,
        pp_enabled_extension_names: core::ptr::null(),
    };
    let mut instance: u64 = 0;
    // SAFETY: `create_info` valid tanpa layer/ekstensi, `instance` writable 8 byte.
    let rc_inst = unsafe { (vk.create_instance)(&create_info, core::ptr::null(), &mut instance) };
    if rc_inst != VK_SUCCESS || instance == 0 {
        return Err(format!("vkCreateInstance failed (rc={rc_inst})"));
    }

    type SysVkGetPhysicalDeviceProps2 =
        unsafe extern "C" fn(u64, *mut VkPhysicalDeviceProperties2);
    type SysVkEnumDeviceExts =
        unsafe extern "C" fn(u64, *const core::ffi::c_char, *mut u32, *mut VkExtensionProperties) -> i32;
    type SysVkDestroyInstance = unsafe extern "C" fn(u64, *const u8);

    let result = (|| -> Result<VulkanProbeReport, String> {
        let Some((raw_handles, props_list)) =
            super::bridge::enumerate_raw_physical_devices_with_props(vk, instance)?
        else {
            return Ok(VulkanProbeReport {
                instance_api_version,
                gpus: Vec::new(),
            });
        };
        let props2_fn =
            // SAFETY: `instance` valid dan non-zero; signature `vkGetPhysicalDeviceProperties2` sesuai ABI C.
            unsafe {
                vk_instance_proc::<SysVkGetPhysicalDeviceProps2>(
                    vk,
                    instance,
                    c"vkGetPhysicalDeviceProperties2",
                )
            };
        let enum_dev_exts_fn =
            // SAFETY: `instance` valid dan non-zero; signature `vkEnumerateDeviceExtensionProperties` sesuai ABI C.
            unsafe {
                vk_instance_proc::<SysVkEnumDeviceExts>(
                    vk,
                    instance,
                    c"vkEnumerateDeviceExtensionProperties",
                )
            };
        let descriptors: Vec<GpuDescriptor> =
            props_list.iter().map(descriptor_from_props).collect();
        let (ordered, _fell_back) = resolve_ordered_gpu_indices(&descriptors, selector);
        let primary_idx = ordered.first().copied();

        let mut gpus = Vec::with_capacity(raw_handles.len());
        for (idx, props) in props_list.iter().enumerate() {
            let phys = raw_handles[idx];
            let (maj, min, _patch) = vulkan_api_major_minor_patch(props.api_version);
            let mut driver_id = None;
            let mut driver_name = String::new();
            if (maj, min) >= (1, 2)
                && let Some(get_props2) = props2_fn
            {
                let mut driver_props = VkPhysicalDeviceDriverProperties {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES,
                    _pad: 0,
                    p_next: core::ptr::null_mut(),
                    driver_id: 0,
                    driver_name: [0u8; 256],
                    driver_info: [0u8; 256],
                    conformance_version: [0u8; 4],
                };
                let mut props2 = VkPhysicalDeviceProperties2 {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
                    _pad: 0,
                    p_next: (&mut driver_props as *mut VkPhysicalDeviceDriverProperties).cast::<u8>(),
                    properties: VkPhysicalDevicePropertiesHeader::zeroed(),
                };
                // SAFETY: `phys` valid dari `enumerate_raw_physical_devices_with_props`, rantai `p_next` valid selama panggilan.
                unsafe { get_props2(phys, &mut props2) };
                if driver_props.driver_id != 0 {
                    driver_id = Some(GpuDriverId::from_vk_driver_id(driver_props.driver_id));
                }
                driver_name = c_buf_to_string(&driver_props.driver_name);
            }

            let mut has_gpl = false;
            if let Some(enum_exts) = enum_dev_exts_fn {
                let mut ext_count: u32 = 0;
                // SAFETY: Query jumlah ekstensi perangkat dengan buffer output null.
                let rc0 = unsafe { enum_exts(phys, core::ptr::null(), &mut ext_count, core::ptr::null_mut()) };
                if rc0 == VK_SUCCESS && ext_count > 0 {
                    let len = usize::try_from(ext_count).unwrap_or(0);
                    let mut exts = vec![VkExtensionProperties::zeroed(); len];
                    let mut fetched = ext_count;
                    // SAFETY: `exts` berukuran tepat `ext_count` elemen.
                    let rc1 = unsafe { enum_exts(phys, core::ptr::null(), &mut fetched, exts.as_mut_ptr()) };
                    if rc1 == VK_SUCCESS || rc1 == VK_INCOMPLETE {
                        exts.truncate(usize::try_from(fetched).unwrap_or(len));
                        let names: Vec<&[u8]> = exts.iter().map(VkExtensionProperties::name_bytes).collect();
                        has_gpl = has_graphics_pipeline_library(&names);
                    }
                }
            }

            gpus.push(VulkanGpuInfo {
                index: idx,
                vendor: GpuVendor::from_pci_id(props.vendor_id),
                driver_id,
                driver_name,
                device_type: GpuDeviceType::from_vk_type(props.device_type),
                api_version: props.api_version,
                name: props.name_str(),
                has_gpl,
                selected: primary_idx == Some(idx),
            });
        }
        Ok(VulkanProbeReport {
            instance_api_version,
            gpus,
        })
    })();

    if let Some(destroy_fn) =
        // SAFETY: `instance` valid dibuat di atas dan wajib dihancurkan sebelum kembali.
        unsafe { vk_instance_proc::<SysVkDestroyInstance>(vk, instance, c"vkDestroyInstance") }
    {
        // SAFETY: `instance` dihancurkan tepat satu kali setelah seluruh query selesai.
        unsafe { destroy_fn(instance, core::ptr::null()) };
    }

    result
}

#[cfg(test)]
mod tests {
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
}
