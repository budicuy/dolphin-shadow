// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `doctor.rs`.

use smallvec::SmallVec;
use windows_runtime::core::distro_info::{DistroFamily, DistroInfo};

use super::{CheckSeverity, DoctorCheck, compute_exit_code, format_report};
use crate::cli::{CliCommand, classify_cli_command};

#[test]
fn doctor_cli_classifies_doctor_subcommand_and_rejects_extra_args() {
    assert_eq!(
        classify_cli_command(&["doctor".to_string()]),
        Ok(CliCommand::Doctor)
    );
    assert_eq!(
        classify_cli_command(&["--doctor".to_string()]),
        Ok(CliCommand::Doctor)
    );
    assert!(classify_cli_command(&["doctor".to_string(), "extra".to_string()]).is_err());
}

#[test]
fn doctor_exit_code_is_zero_on_ok_and_warn_and_one_on_fail() {
    let warn_only = [
        DoctorCheck {
            name: "ntsync",
            severity: CheckSeverity::Ok,
            detail: "ok".to_string(),
            hint: None,
        },
        DoctorCheck {
            name: "gamepad",
            severity: CheckSeverity::Warn,
            detail: "0 devices".to_string(),
            hint: Some("udev"),
        },
    ];
    assert_eq!(compute_exit_code(&warn_only), 0);

    let with_fail = [
        warn_only[0].clone(),
        DoctorCheck {
            name: "wayland",
            severity: CheckSeverity::Fail,
            detail: "missing".to_string(),
            hint: Some("start compositor"),
        },
    ];
    assert_eq!(compute_exit_code(&with_fail), 1);
}

#[test]
fn doctor_formats_report_with_distro_family_and_hints_only_for_warn_or_fail() {
    let distro = DistroInfo {
        pretty_name: SmallVec::from_slice(b"CachyOS Linux"),
        family: DistroFamily::Arch,
    };
    let checks = [
        DoctorCheck {
            name: "ntsync",
            severity: CheckSeverity::Ok,
            detail: "ready".to_string(),
            hint: Some("should-not-appear"),
        },
        DoctorCheck {
            name: "vulkan",
            severity: CheckSeverity::Warn,
            detail: "old driver".to_string(),
            hint: Some("upgrade mesa"),
        },
        DoctorCheck {
            name: "wayland",
            severity: CheckSeverity::Fail,
            detail: "no display".to_string(),
            hint: Some("export WAYLAND_DISPLAY"),
        },
    ];
    let extra = vec!["gpu[0] [dGPU] Test GPU (Vulkan 1.3.0) [selected]".to_string()];
    let report = format_report(&distro, "6.14.0-cachyos", &checks, &extra);

    assert!(report.contains("Distro: CachyOS Linux (family: arch)"));
    assert!(report.contains("Kernel: 6.14.0-cachyos"));
    assert!(report.contains("[OK]"));
    assert!(report.contains("[WARN]"));
    assert!(report.contains("[FAIL]"));
    assert!(!report.contains("should-not-appear"));
    assert!(report.contains("hint: upgrade mesa"));
    assert!(report.contains("hint: export WAYLAND_DISPLAY"));
    assert!(report.contains("gpu[0] [dGPU] Test GPU"));
    assert!(report.contains("Summary: 1 ok, 1 warn, 1 fail"));
}

#[test]
fn doctor_reports_cpu_v3_hwcap_fsgsbase_icd_driver_gpl_and_wine_runtime_bundle() {
    use windows_runtime::core::gpu_select::{GpuDeviceType, GpuDriverId, GpuVendor};
    use windows_runtime::core::hw_topology::evaluate_x86_64_v3_flags;

    use super::{
        GraphicsSource, VulkanGpuInfo, evaluate_vulkan_gpu_lines, format_cpu_isa_check,
        source_has_dlls,
    };

    let ok_isa = evaluate_x86_64_v3_flags(
        "cx16 lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave abm",
    );
    let chk_ok = format_cpu_isa_check(&ok_isa, false, DistroFamily::Arch);
    assert_eq!(chk_ok.name, "cpu-isa");
    assert_eq!(chk_ok.severity, CheckSeverity::Ok);
    assert!(chk_ok.detail.contains("x86-64-v3 ok"));
    assert!(chk_ok.detail.contains("fsgsbase=no"));

    let bad_isa = evaluate_x86_64_v3_flags("sse2 pni");
    let chk_fail = format_cpu_isa_check(&bad_isa, false, DistroFamily::Arch);
    assert_eq!(chk_fail.severity, CheckSeverity::Fail);
    assert!(chk_fail.hint.is_some());

    // GPU RADV 1.3 dengan GPL -> Ok; GPU ANV 1.3 tanpa GPL -> Warn (hint GPL); llvmpipe -> Warn (hint Vulkan 1.3).
    let radv = VulkanGpuInfo {
        index: 0,
        vendor: GpuVendor::Amd,
        driver_id: Some(GpuDriverId::MesaRadv),
        driver_name: "radv".to_string(),
        device_type: GpuDeviceType::Discrete,
        api_version: (1 << 22) | (3 << 12) | 290,
        name: "AMD Radeon RX 7800 XT".to_string(),
        has_gpl: true,
        selected: true,
    };
    let (sev_radv, hint_radv, lines_radv) =
        evaluate_vulkan_gpu_lines(&[radv], DistroFamily::Arch);
    assert_eq!(sev_radv, CheckSeverity::Ok);
    assert!(hint_radv.is_none());
    assert!(lines_radv[0].contains("amd/radv") && lines_radv[0].contains("gpl=yes"));

    let anv_no_gpl = VulkanGpuInfo {
        index: 0,
        vendor: GpuVendor::Intel,
        driver_id: Some(GpuDriverId::IntelOpenSourceMesa),
        driver_name: "anv".to_string(),
        device_type: GpuDeviceType::Integrated,
        api_version: (1 << 22) | (3 << 12) | 275,
        name: "Intel Arc Graphics".to_string(),
        has_gpl: false,
        selected: true,
    };
    let (sev_anv, hint_anv, lines_anv) =
        evaluate_vulkan_gpu_lines(&[anv_no_gpl], DistroFamily::Fedora);
    assert_eq!(sev_anv, CheckSeverity::Warn);
    assert!(hint_anv.is_some_and(|h| h.contains("VK_EXT_graphics_pipeline_library")));
    assert!(lines_anv[0].contains("intel/anv") && lines_anv[0].contains("gpl=no"));

    let sw = VulkanGpuInfo {
        index: 0,
        vendor: GpuVendor::Other(0x10005),
        driver_id: Some(GpuDriverId::MesaLlvmpipe),
        driver_name: "llvmpipe".to_string(),
        device_type: GpuDeviceType::Cpu,
        api_version: (1 << 22) | (3 << 12),
        name: "llvmpipe".to_string(),
        has_gpl: true,
        selected: true,
    };
    let (sev_sw, _, _) = evaluate_vulkan_gpu_lines(&[sw], DistroFamily::Debian);
    assert_eq!(sev_sw, CheckSeverity::Warn);

    // Bundle wine-runtime yang hanya berisi 2 DLL lama wajib gagal cek penuh 10 DLL.
    let tmp = std::env::temp_dir().join(format!("doctor_wine_rt_check_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::create_dir_all(&tmp);
    let _ = std::fs::write(tmp.join("vcruntime140.dll"), b"mz");
    let _ = std::fs::write(tmp.join("msvcp140.dll"), b"mz");
    assert!(!source_has_dlls(
        &GraphicsSource::Explicit(tmp.clone()),
        crate::graphics_sync::WINE_RUNTIME_ALL_DLLS
    ));
    let _ = std::fs::remove_dir_all(&tmp);
}
