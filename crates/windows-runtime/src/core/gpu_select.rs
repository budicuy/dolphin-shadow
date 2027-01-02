// Copyright (c) budicuy by dolphin developer 2026
//! Logika `#![no_std]` untuk klasifikasi, pemeringkatan, dan seleksi GPU Vulkan.

use smallvec::SmallVec;

/// PCI vendor ID resmi AMD.
const PCI_VENDOR_AMD: u32 = 0x1002;
/// PCI vendor ID resmi NVIDIA.
const PCI_VENDOR_NVIDIA: u32 = 0x10DE;
/// PCI vendor ID resmi Intel.
const PCI_VENDOR_INTEL: u32 = 0x8086;

/// GpuVendor - Vendor GPU berdasarkan PCI vendor ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuVendor {
    /// AMD (`0x1002`).
    Amd,
    /// NVIDIA (`0x10DE`).
    Nvidia,
    /// Intel (`0x8086`).
    Intel,
    /// Vendor lain dengan PCI vendor ID mentah.
    Other(u32),
}

impl GpuVendor {
    /// from_pci_id - Memetakan PCI vendor ID menjadi `GpuVendor`.
    ///
    /// # Parameters
    /// - `vendor_id`: nilai `vendorID` dari `VkPhysicalDeviceProperties`.
    ///
    /// # Returns
    /// Varian `GpuVendor` yang sesuai.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn from_pci_id(vendor_id: u32) -> Self {
        match vendor_id {
            PCI_VENDOR_AMD => Self::Amd,
            PCI_VENDOR_NVIDIA => Self::Nvidia,
            PCI_VENDOR_INTEL => Self::Intel,
            other => Self::Other(other),
        }
    }

    /// label - Label kanonis lowercase untuk pencocokan nama dan laporan.
    ///
    /// # Returns
    /// Slice string statis nama vendor.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Amd => "amd",
            Self::Nvidia => "nvidia",
            Self::Intel => "intel",
            Self::Other(_) => "other",
        }
    }
}

/// GpuDriverId - Klasifikasi driver ICD Vulkan 1.2 berdasarkan `VkDriverId` resmi Khronos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuDriverId {
    /// Driver proprietary AMD (`VK_DRIVER_ID_AMD_PROPRIETARY = 1`).
    AmdProprietary,
    /// Driver open-source AMDVLK (`VK_DRIVER_ID_AMD_OPEN_SOURCE = 2`).
    AmdOpenSource,
    /// Mesa RADV (`VK_DRIVER_ID_MESA_RADV = 3`).
    MesaRadv,
    /// Driver proprietary NVIDIA (`VK_DRIVER_ID_NVIDIA_PROPRIETARY = 4`).
    NvidiaProprietary,
    /// Mesa Intel ANV (`VK_DRIVER_ID_INTEL_OPEN_SOURCE_MESA = 6`).
    IntelOpenSourceMesa,
    /// Mesa software rasterizer llvmpipe (`VK_DRIVER_ID_MESA_LLVMPIPE = 13`).
    MesaLlvmpipe,
    /// Mesa NVIDIA NVK (`VK_DRIVER_ID_MESA_NVK = 24`).
    MesaNvk,
    /// ID driver lain atau belum dikenal.
    Other(u32),
}

impl GpuDriverId {
    /// from_vk_driver_id - Memetakan nilai integer `VkDriverId` ke `GpuDriverId`.
    ///
    /// # Parameters
    /// - `id`: Nilai `driverID` dari `VkPhysicalDeviceDriverProperties`.
    ///
    /// # Returns
    /// Varian `GpuDriverId` yang sesuai.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn from_vk_driver_id(id: u32) -> Self {
        match id {
            1 => Self::AmdProprietary,
            2 => Self::AmdOpenSource,
            3 => Self::MesaRadv,
            4 => Self::NvidiaProprietary,
            6 => Self::IntelOpenSourceMesa,
            13 => Self::MesaLlvmpipe,
            24 => Self::MesaNvk,
            other => Self::Other(other),
        }
    }

    /// label - Label kanonis singkat driver Vulkan untuk output diagnostik.
    ///
    /// # Returns
    /// Slice string statis lowercase.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::AmdProprietary => "amd-pro",
            Self::AmdOpenSource => "amdvlk",
            Self::MesaRadv => "radv",
            Self::NvidiaProprietary => "nvidia",
            Self::IntelOpenSourceMesa => "anv",
            Self::MesaLlvmpipe => "llvmpipe",
            Self::MesaNvk => "nvk",
            Self::Other(_) => "other",
        }
    }
}

/// GpuDeviceType - Klasifikasi tipe perangkat fisik Vulkan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuDeviceType {
    /// Discrete GPU (`VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU = 2`).
    Discrete,
    /// Integrated GPU (`VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU = 1`).
    Integrated,
    /// Virtual GPU (`VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU = 3`).
    Virtual,
    /// Software rasterizer / CPU (`VK_PHYSICAL_DEVICE_TYPE_CPU = 4`).
    Cpu,
    /// Tipe lain / tidak dikenal.
    Other,
}

impl GpuDeviceType {
    /// from_vk_type - Memetakan nilai `VkPhysicalDeviceType` menjadi `GpuDeviceType`.
    ///
    /// # Parameters
    /// - `vk_type`: integer mentah `deviceType` dari Vulkan.
    ///
    /// # Returns
    /// Varian `GpuDeviceType` yang sesuai.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn from_vk_type(vk_type: u32) -> Self {
        match vk_type {
            1 => Self::Integrated,
            2 => Self::Discrete,
            3 => Self::Virtual,
            4 => Self::Cpu,
            _ => Self::Other,
        }
    }

    /// tag - Label singkat untuk output diagnostik.
    ///
    /// # Returns
    /// Salah satu dari `"dGPU"`, `"iGPU"`, `"vGPU"`, `"CPU"`, atau `"OTHER"`.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Discrete => "dGPU",
            Self::Integrated => "iGPU",
            Self::Virtual => "vGPU",
            Self::Cpu => "CPU",
            Self::Other => "OTHER",
        }
    }

    fn auto_rank(self) -> u8 {
        match self {
            Self::Discrete => 0,
            Self::Integrated => 1,
            Self::Virtual => 2,
            Self::Other => 3,
            Self::Cpu => 4,
        }
    }
}

/// GpuDescriptor - Deskripsi ringkas satu `VkPhysicalDevice` untuk seleksi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuDescriptor {
    /// PCI vendor ID perangkat.
    pub vendor_id: u32,
    /// Klasifikasi tipe GPU Vulkan.
    pub device_type: GpuDeviceType,
    /// Versi Vulkan API perangkat (`VK_MAKE_API_VERSION` encoded).
    pub api_version: u32,
    /// Nama perangkat UTF-8 dari `VkPhysicalDeviceProperties.deviceName`.
    pub name: SmallVec<[u8; 128]>,
}

/// GpuSelector - Kebijakan pemilihan dan pengurutan GPU dari CLI atau environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuSelector {
    /// Urutkan dGPU > iGPU > vGPU > Other > CPU tanpa menyembunyikan perangkat.
    Auto,
    /// Hanya izinkan discrete GPU.
    DiscreteOnly,
    /// Hanya izinkan integrated GPU.
    IntegratedOnly,
    /// Pilih indeks Vulkan asli tertentu.
    Index(usize),
    /// Cocokkan substring case-insensitive terhadap nama perangkat atau label vendor.
    NameSubstring(SmallVec<[u8; 64]>),
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|window| {
        window
            .iter()
            .zip(needle_lower.iter())
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
    })
}

/// GpuSelectorError - Kesalahan saat mengurai spesifikasi `GPU=` / `--gpu=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuSelectorError {
    /// Spesifikasi kosong atau hanya whitespace.
    Empty,
    /// Indeks numerik tidak dapat diparse ke `usize`.
    InvalidIndex,
}

/// parse_gpu_selector - Mengurai spesifikasi `GPU=` / `--gpu=`.
///
/// # Parameters
/// - `spec`: teks konfigurasi (misalnya `"auto"`, `"dgpu"`, `"igpu"`, `"0"`, `"nvidia"`).
///
/// # Returns
/// `Ok(GpuSelector)` bila valid.
///
/// # Errors
/// Mengembalikan `GpuSelectorError::Empty` bila `spec` kosong/whitespace, atau
/// `GpuSelectorError::InvalidIndex` bila angka meluap dari `usize`.
///
/// # Context
/// Murni dan `#![no_std]`.
pub fn parse_gpu_selector(spec: &str) -> Result<GpuSelector, GpuSelectorError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(GpuSelectorError::Empty);
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(GpuSelector::Auto);
    }
    if trimmed.eq_ignore_ascii_case("dgpu") || trimmed.eq_ignore_ascii_case("discrete") {
        return Ok(GpuSelector::DiscreteOnly);
    }
    if trimmed.eq_ignore_ascii_case("igpu") || trimmed.eq_ignore_ascii_case("integrated") {
        return Ok(GpuSelector::IntegratedOnly);
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let index = trimmed
            .parse::<usize>()
            .map_err(|_| GpuSelectorError::InvalidIndex)?;
        return Ok(GpuSelector::Index(index));
    }
    let mut lower = SmallVec::<[u8; 64]>::new();
    for b in trimmed.bytes() {
        lower.push(b.to_ascii_lowercase());
    }
    Ok(GpuSelector::NameSubstring(lower))
}

/// select_and_order_gpus - Menyaring dan mengurutkan indeks GPU berdasarkan `GpuSelector`.
///
/// # Parameters
/// - `devices`: irisan deskriptor GPU Vulkan dalam urutan asli loader.
/// - `selector`: kebijakan seleksi aktif.
///
/// # Returns
/// Daftar indeks asli ke `devices` yang telah disaring dan diurutkan.
///
/// # Context
/// Mengembalikan list kosong jika filter eksplisit tidak cocok satu pun perangkat.
#[must_use]
pub fn select_and_order_gpus(
    devices: &[GpuDescriptor],
    selector: &GpuSelector,
) -> SmallVec<[usize; 8]> {
    let mut indices = SmallVec::<[usize; 8]>::new();
    match selector {
        GpuSelector::Auto => {
            indices.extend(0..devices.len());
        }
        GpuSelector::DiscreteOnly => {
            for (idx, dev) in devices.iter().enumerate() {
                if dev.device_type == GpuDeviceType::Discrete {
                    indices.push(idx);
                }
            }
        }
        GpuSelector::IntegratedOnly => {
            for (idx, dev) in devices.iter().enumerate() {
                if dev.device_type == GpuDeviceType::Integrated {
                    indices.push(idx);
                }
            }
        }
        GpuSelector::Index(target) => {
            if *target < devices.len() {
                indices.push(*target);
            }
        }
        GpuSelector::NameSubstring(needle_lower) => {
            for (idx, dev) in devices.iter().enumerate() {
                let vendor_label = GpuVendor::from_pci_id(dev.vendor_id).label().as_bytes();
                if contains_ascii_case_insensitive(&dev.name, needle_lower)
                    || contains_ascii_case_insensitive(vendor_label, needle_lower)
                {
                    indices.push(idx);
                }
            }
        }
    }

    indices.sort_by_key(|&idx| (devices[idx].device_type.auto_rank(), idx));
    indices
}

/// vulkan_api_major_minor_patch - Mendekode `apiVersion` Vulkan ke `(major, minor, patch)`.
///
/// # Parameters
/// - `api_version`: integer 32-bit terenkode ala `VK_MAKE_API_VERSION`.
///
/// # Returns
/// Tuple `(major, minor, patch)`.
///
/// # Context
/// Murni dan bebas alokasi.
#[must_use]
pub fn vulkan_api_major_minor_patch(api_version: u32) -> (u32, u32, u32) {
    let major = (api_version >> 22) & 0x7F;
    let minor = (api_version >> 12) & 0x3FF;
    let patch = api_version & 0xFFF;
    (major, minor, patch)
}

#[cfg(test)]
mod tests {
    use super::{
        GpuDescriptor, GpuDeviceType, GpuDriverId, GpuSelector, GpuSelectorError, GpuVendor,
        parse_gpu_selector, select_and_order_gpus, vulkan_api_major_minor_patch,
    };
    use smallvec::SmallVec;

    fn make_gpu(vendor_id: u32, device_type: GpuDeviceType, name: &str) -> GpuDescriptor {
        GpuDescriptor {
            vendor_id,
            device_type,
            api_version: (1 << 22) | (3 << 12) | 275,
            name: SmallVec::from_slice(name.as_bytes()),
        }
    }

    #[test]
    fn gpu_select_orders_dgpu_first_and_filters_by_index_type_vendor_and_name() {
        let devices = [
            make_gpu(0x8086, GpuDeviceType::Integrated, "UHD Graphics 770"),
            make_gpu(0x10DE, GpuDeviceType::Discrete, "NVIDIA GeForce RTX 4060"),
            make_gpu(0x10005, GpuDeviceType::Cpu, "llvmpipe (LLVM 19)"),
        ];

        assert_eq!(GpuVendor::from_pci_id(0x1002), GpuVendor::Amd);
        assert_eq!(GpuVendor::from_pci_id(0x10DE).label(), "nvidia");
        assert_eq!(GpuVendor::from_pci_id(0x8086).label(), "intel");
        assert_eq!(GpuDeviceType::from_vk_type(2), GpuDeviceType::Discrete);
        assert_eq!(GpuDeviceType::from_vk_type(1).tag(), "iGPU");
        assert_eq!(GpuDeviceType::from_vk_type(4).tag(), "CPU");
        assert_eq!(
            vulkan_api_major_minor_patch((1 << 22) | (3 << 12) | 275),
            (1, 3, 275)
        );

        assert_eq!(
            select_and_order_gpus(&devices, &GpuSelector::Auto).as_slice(),
            &[1, 0, 2]
        );
        assert_eq!(
            select_and_order_gpus(&devices, &GpuSelector::DiscreteOnly).as_slice(),
            &[1]
        );
        assert_eq!(
            select_and_order_gpus(&devices, &GpuSelector::IntegratedOnly).as_slice(),
            &[0]
        );
        assert_eq!(
            select_and_order_gpus(&devices, &GpuSelector::Index(0)).as_slice(),
            &[0]
        );
        assert!(select_and_order_gpus(&devices, &GpuSelector::Index(9)).is_empty());

        let nvidia = match parse_gpu_selector("nvidia") {
            Ok(s) => s,
            Err(e) => panic!("expected nvidia selector, got {e:?}"),
        };
        assert_eq!(select_and_order_gpus(&devices, &nvidia).as_slice(), &[1]);

        let intel = match parse_gpu_selector("INTEL") {
            Ok(s) => s,
            Err(e) => panic!("expected intel selector, got {e:?}"),
        };
        assert_eq!(select_and_order_gpus(&devices, &intel).as_slice(), &[0]);

        assert_eq!(parse_gpu_selector(""), Err(GpuSelectorError::Empty));
        assert_eq!(parse_gpu_selector("   "), Err(GpuSelectorError::Empty));
        assert_eq!(parse_gpu_selector("auto"), Ok(GpuSelector::Auto));
        assert_eq!(parse_gpu_selector("dgpu"), Ok(GpuSelector::DiscreteOnly));
        assert_eq!(parse_gpu_selector("igpu"), Ok(GpuSelector::IntegratedOnly));
        assert_eq!(parse_gpu_selector("1"), Ok(GpuSelector::Index(1)));
    }

    #[test]
    fn gpu_select_maps_vk_driver_id_for_radv_amdvlk_nvidia_nvk_anv_and_llvmpipe() {
        assert_eq!(GpuDriverId::from_vk_driver_id(1), GpuDriverId::AmdProprietary);
        assert_eq!(GpuDriverId::from_vk_driver_id(2), GpuDriverId::AmdOpenSource);
        assert_eq!(GpuDriverId::from_vk_driver_id(3), GpuDriverId::MesaRadv);
        assert_eq!(GpuDriverId::from_vk_driver_id(4), GpuDriverId::NvidiaProprietary);
        assert_eq!(GpuDriverId::from_vk_driver_id(6), GpuDriverId::IntelOpenSourceMesa);
        assert_eq!(GpuDriverId::from_vk_driver_id(13), GpuDriverId::MesaLlvmpipe);
        assert_eq!(GpuDriverId::from_vk_driver_id(24), GpuDriverId::MesaNvk);
        assert_eq!(GpuDriverId::from_vk_driver_id(0), GpuDriverId::Other(0));
        assert_eq!(GpuDriverId::from_vk_driver_id(999), GpuDriverId::Other(999));

        assert_eq!(GpuDriverId::MesaRadv.label(), "radv");
        assert_eq!(GpuDriverId::AmdOpenSource.label(), "amdvlk");
        assert_eq!(GpuDriverId::AmdProprietary.label(), "amd-pro");
        assert_eq!(GpuDriverId::NvidiaProprietary.label(), "nvidia");
        assert_eq!(GpuDriverId::MesaNvk.label(), "nvk");
        assert_eq!(GpuDriverId::IntelOpenSourceMesa.label(), "anv");
        assert_eq!(GpuDriverId::MesaLlvmpipe.label(), "llvmpipe");
        assert_eq!(GpuDriverId::Other(7).label(), "other");
    }
}
