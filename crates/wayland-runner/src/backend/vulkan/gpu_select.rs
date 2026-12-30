// Copyright (c) budicuy by dolphin developer 2026
//! Seleksi GPU hybrid/multi-GPU Vulkan, manajemen `GpuSelector` aktif, dan probe perangkat.

use smallvec::SmallVec;
use std::sync::{Mutex, OnceLock};

use windows_runtime::core::gpu_select::{
    GpuDescriptor, GpuDeviceType, GpuSelector, GpuVendor, select_and_order_gpus,
};

use super::bridge::{
    VK_ERROR_INITIALIZATION_FAILED, VK_INCOMPLETE, VK_SUCCESS, VulkanLibrary, lock_loader,
};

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
        let len = self
            .device_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.device_name.len());
        String::from_utf8_lossy(&self.device_name[..len]).into_owned()
    }
}

/// VulkanGpuInfo - Ringkasan satu GPU Vulkan hasil probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulkanGpuInfo {
    /// Indeks asli dari loader Vulkan.
    pub index: usize,
    /// Vendor PCI GPU.
    pub vendor: GpuVendor,
    /// Tipe perangkat Vulkan.
    pub device_type: GpuDeviceType,
    /// Versi Vulkan API terenkode.
    pub api_version: u32,
    /// Nama perangkat yang dilaporkan driver.
    pub name: String,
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

    let create_info = super::bridge::VkInstanceCreateInfo {
        s_type: 1, // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
        p_next: core::ptr::null(),
        flags: 0,
        p_application_info: core::ptr::null(),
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

    let result = (|| -> Result<VulkanProbeReport, String> {
        let Some((raw_handles, props_list)) =
            super::bridge::enumerate_raw_physical_devices_with_props(vk, instance)?
        else {
            return Ok(VulkanProbeReport {
                instance_api_version,
                gpus: Vec::new(),
            });
        };
        let descriptors: Vec<GpuDescriptor> =
            props_list.iter().map(descriptor_from_props).collect();
        let (ordered, _fell_back) = resolve_ordered_gpu_indices(&descriptors, selector);
        let primary_idx = ordered.first().copied();

        let mut gpus = Vec::with_capacity(raw_handles.len());
        for (idx, props) in props_list.iter().enumerate() {
            gpus.push(VulkanGpuInfo {
                index: idx,
                vendor: GpuVendor::from_pci_id(props.vendor_id),
                device_type: GpuDeviceType::from_vk_type(props.device_type),
                api_version: props.api_version,
                name: props.name_str(),
                selected: primary_idx == Some(idx),
            });
        }
        Ok(VulkanProbeReport {
            instance_api_version,
            gpus,
        })
    })();

    // SAFETY: `instance` valid dibuat di atas dan wajib dihancurkan sebelum kembali.
    unsafe {
        let destroy_ptr = (vk.get_instance_proc_addr)(instance, c"vkDestroyInstance".as_ptr());
        if !destroy_ptr.is_null() {
            let destroy_fn: unsafe extern "C" fn(u64, *const u8) =
                core::mem::transmute(destroy_ptr);
            destroy_fn(instance, core::ptr::null());
        }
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
}
