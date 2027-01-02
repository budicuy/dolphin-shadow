// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `gpu_select.rs`.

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
