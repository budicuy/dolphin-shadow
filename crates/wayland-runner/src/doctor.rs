// Copyright (c) budicuy by dolphin developer 2026
//! Perintah diagnostik lingkungan Linux modern (`dolphin-shadow doctor`).

use std::path::Path;

use linux_host::platform::hw_info::{
    host_fsgsbase_enabled, logical_cpu_count, query_memory_info,
};
use linux_host::platform::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_RDWR, PR_SYS_DISPATCH_OFF, sys_close, sys_openat,
    sys_prctl_syscall_user_dispatch,
};
use windows_runtime::core::distro_info::{
    DistroFamily, DistroInfo, DoctorHintTopic, distro_hint, parse_os_release,
};
use windows_runtime::core::gpu_select::{
    GpuDeviceType, GpuSelector, parse_gpu_selector, vulkan_api_major_minor_patch,
};
use windows_runtime::core::hw_topology::{CpuIsaProfile, evaluate_x86_64_v3_flags};

use crate::backend::audio::pipewire::{AudioBackendMode, PipeWireSink};
use crate::backend::process::ffi::DynamicLibrary;
use crate::backend::vulkan::gpu_select::{VulkanGpuInfo, probe_vulkan_gpus};
use crate::backend::wayland::WaylandConnection;
use crate::graphics_sync::{
    DXVK_ALL_DLLS, GraphicsSource, VKD3D_REQUIRED_DLLS, WINE_RUNTIME_ALL_DLLS,
    resolve_component_source,
};

const CA_BUNDLE_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

const EIGHT_GIB: u64 = 8 * 1024 * 1024 * 1024;

/// CheckSeverity - Tingkat keparahan satu baris pemeriksaan `doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckSeverity {
    /// Prasyarat terpenuhi penuh.
    Ok,
    /// Fitur opsional/degradasi; runner tetap bisa berjalan.
    Warn,
    /// Prasyarat kritis hilang atau rusak; exit code `1`.
    Fail,
}

impl CheckSeverity {
    fn tag(self) -> &'static str {
        match self {
            Self::Ok => "[OK]",
            Self::Warn => "[WARN]",
            Self::Fail => "[FAIL]",
        }
    }
}

/// DoctorCheck - Hasil satu pemeriksaan lingkungan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DoctorCheck {
    /// Nama komponen yang diperiksa.
    pub(crate) name: &'static str,
    /// Status keparahan hasil.
    pub(crate) severity: CheckSeverity,
    /// Ringkasan temuan singkat.
    pub(crate) detail: String,
    /// Saran perbaikan opsional (hanya ditampilkan untuk `Warn`/`Fail`).
    pub(crate) hint: Option<&'static str>,
}

/// compute_exit_code - Mengembalikan `0` bila tidak ada `Fail`, atau `1` bila ada minimal satu `Fail`.
pub(crate) fn compute_exit_code(checks: &[DoctorCheck]) -> i32 {
    if checks.iter().any(|c| c.severity == CheckSeverity::Fail) {
        1
    } else {
        0
    }
}

fn format_report(
    distro: &DistroInfo,
    kernel_release: &str,
    checks: &[DoctorCheck],
    extra_lines: &[String],
) -> String {
    let pretty = String::from_utf8_lossy(&distro.pretty_name);
    let mut out = String::new();
    out.push_str(&format!(
        "Distro: {} (family: {})\n",
        pretty,
        distro.family.as_str()
    ));
    out.push_str(&format!("Kernel: {kernel_release}\n\n"));

    let mut ok_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;
    for check in checks {
        match check.severity {
            CheckSeverity::Ok => ok_count += 1,
            CheckSeverity::Warn => warn_count += 1,
            CheckSeverity::Fail => fail_count += 1,
        }
        out.push_str(&format!(
            "{:<6} {:<14} {}\n",
            check.severity.tag(),
            check.name,
            check.detail
        ));
        if check.severity != CheckSeverity::Ok
            && let Some(hint) = check.hint
        {
            out.push_str(&format!("       hint: {hint}\n"));
        }
        if check.name == "vulkan" {
            for line in extra_lines {
                out.push_str(&format!("       {line}\n"));
            }
        }
    }
    out.push_str(&format!(
        "\nSummary: {ok_count} ok, {warn_count} warn, {fail_count} fail\n"
    ));
    out
}

fn detect_distro() -> DistroInfo {
    let content = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let is_ostree = Path::new("/run/ostree-booted").exists();
    parse_os_release(&content, is_ostree)
}

fn detect_kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn check_ntsync(family: DistroFamily) -> DoctorCheck {
    match sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/dev/ntsync\0",
        O_RDWR | O_CLOEXEC,
        0,
    ) {
        Ok(fd) => {
            let _ = sys_close(fd);
            DoctorCheck {
                name: "ntsync",
                severity: CheckSeverity::Ok,
                detail: "/dev/ntsync readable/writable".to_string(),
                hint: None,
            }
        }
        Err(Errno::ENOENT) => DoctorCheck {
            name: "ntsync",
            severity: CheckSeverity::Fail,
            detail: "/dev/ntsync missing (ENOENT)".to_string(),
            hint: Some(distro_hint(family, DoctorHintTopic::NtSync)),
        },
        Err(Errno::EACCES) | Err(Errno::EPERM) => DoctorCheck {
            name: "ntsync",
            severity: CheckSeverity::Fail,
            detail: "/dev/ntsync permission denied (EACCES)".to_string(),
            hint: Some(distro_hint(family, DoctorHintTopic::NtSync)),
        },
        Err(err) => DoctorCheck {
            name: "ntsync",
            severity: CheckSeverity::Fail,
            detail: format!("/dev/ntsync open failed (errno={})", err.0),
            hint: Some(distro_hint(family, DoctorHintTopic::NtSync)),
        },
    }
}

fn check_syscall_ud(family: DistroFamily) -> DoctorCheck {
    // SAFETY: `PR_SYS_DISPATCH_OFF` dengan alamat/panjang/selector nol adalah no-op aman untuk probe kernel.
    match unsafe { sys_prctl_syscall_user_dispatch(PR_SYS_DISPATCH_OFF, 0, 0, core::ptr::null_mut()) } {
        Ok(()) => DoctorCheck {
            name: "syscall-ud",
            severity: CheckSeverity::Ok,
            detail: "PR_SET_SYSCALL_USER_DISPATCH supported".to_string(),
            hint: None,
        },
        Err(err) => DoctorCheck {
            name: "syscall-ud",
            severity: CheckSeverity::Warn,
            detail: format!("not available (errno={}); seccomp-bpf fallback active", err.0),
            hint: Some(distro_hint(family, DoctorHintTopic::SyscallUserDispatch)),
        },
    }
}

fn check_wayland(family: DistroFamily) -> DoctorCheck {
    let display_name = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "(unset)".to_string());
    match WaylandConnection::connect() {
        Ok(conn) => {
            let (w, h) = conn.output_dimensions();
            DoctorCheck {
                name: "wayland",
                severity: CheckSeverity::Ok,
                detail: format!("connected ({display_name}, output={w}x{h})"),
                hint: None,
            }
        }
        Err(err) => DoctorCheck {
            name: "wayland",
            severity: CheckSeverity::Fail,
            detail: format!("connect failed ({display_name}): {err}"),
            hint: Some(distro_hint(family, DoctorHintTopic::Wayland)),
        },
    }
}

fn check_cpu_ram() -> DoctorCheck {
    let cpus = logical_cpu_count();
    let mem = query_memory_info();
    let total_gib = (mem.total_ram_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let avail_gib = (mem.avail_ram_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let severity = if mem.total_ram_bytes < EIGHT_GIB {
        CheckSeverity::Warn
    } else {
        CheckSeverity::Ok
    };
    let hint = if severity == CheckSeverity::Warn {
        Some("Less than 8 GiB total RAM detected; large modern games may hit memory pressure.")
    } else {
        None
    };
    DoctorCheck {
        name: "cpu/ram",
        severity,
        detail: format!("{cpus} logical CPUs, {total_gib:.1} GiB RAM ({avail_gib:.1} GiB available)"),
        hint,
    }
}

/// format_cpu_isa_check - Menyusun hasil pemeriksaan baseline CPU `x86-64-v3` dan status `FSGSBASE`.
pub(crate) fn format_cpu_isa_check(
    isa: &CpuIsaProfile,
    fsgsbase: bool,
    family: DistroFamily,
) -> DoctorCheck {
    let fsgs_label = if fsgsbase { "yes" } else { "no" };
    if isa.x86_64_v3 {
        DoctorCheck {
            name: "cpu-isa",
            severity: CheckSeverity::Ok,
            detail: format!("x86-64-v3 ok, fsgsbase={fsgs_label}"),
            hint: None,
        }
    } else {
        let missing = isa.missing_v3_flags.join(", ");
        DoctorCheck {
            name: "cpu-isa",
            severity: CheckSeverity::Fail,
            detail: format!("missing x86-64-v3 flags: {missing} (fsgsbase={fsgs_label})"),
            hint: Some(distro_hint(family, DoctorHintTopic::CpuIsaV3)),
        }
    }
}

fn check_cpu_isa(family: DistroFamily) -> DoctorCheck {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let isa = evaluate_x86_64_v3_flags(&cpuinfo);
    format_cpu_isa_check(&isa, host_fsgsbase_enabled(), family)
}

/// evaluate_vulkan_gpu_lines - Memformat baris detail GPU Vulkan (ICD driver + GPL) dan menilai tingkat peringatan.
pub(crate) fn evaluate_vulkan_gpu_lines(
    gpus: &[VulkanGpuInfo],
    family: DistroFamily,
) -> (CheckSeverity, Option<&'static str>, Vec<String>) {
    let mut lines = Vec::with_capacity(gpus.len());
    let mut warn_v13 = false;
    let mut warn_gpl = false;
    for gpu in gpus {
        let (maj, min, patch) = vulkan_api_major_minor_patch(gpu.api_version);
        let mark = if gpu.selected { " [selected]" } else { "" };
        let driver_tag = match gpu.driver_id {
            Some(id) => format!("{}/{}", gpu.vendor.label(), id.label()),
            None => gpu.vendor.label().to_string(),
        };
        let gpl_label = if gpu.has_gpl { "yes" } else { "no" };
        lines.push(format!(
            "gpu[{}] [{}] [{driver_tag}] {} (Vulkan {maj}.{min}.{patch}, gpl={gpl_label}){mark}",
            gpu.index,
            gpu.device_type.tag(),
            gpu.name
        ));
        if gpu.selected {
            if gpu.device_type == GpuDeviceType::Cpu || (maj, min) < (1, 3) {
                warn_v13 = true;
            } else if !gpu.has_gpl {
                warn_gpl = true;
            }
        }
    }
    if warn_v13 {
        (
            CheckSeverity::Warn,
            Some(distro_hint(family, DoctorHintTopic::VulkanVersion13)),
            lines,
        )
    } else if warn_gpl {
        (
            CheckSeverity::Warn,
            Some(distro_hint(family, DoctorHintTopic::VulkanGpl)),
            lines,
        )
    } else {
        (CheckSeverity::Ok, None, lines)
    }
}

fn check_vulkan(family: DistroFamily) -> (DoctorCheck, Vec<String>) {
    let env_gpu = std::env::var("GPU").ok().filter(|s| !s.trim().is_empty());
    let selector = env_gpu
        .as_deref()
        .and_then(|s| parse_gpu_selector(s).ok())
        .unwrap_or(GpuSelector::Auto);
    let report = match probe_vulkan_gpus(&selector) {
        Ok(r) => r,
        Err(err) => {
            return (
                DoctorCheck {
                    name: "vulkan",
                    severity: CheckSeverity::Fail,
                    detail: format!("loader/instance failed: {err}"),
                    hint: Some(distro_hint(family, DoctorHintTopic::VulkanLoader)),
                },
                Vec::new(),
            );
        }
    };
    if report.gpus.is_empty() {
        return (
            DoctorCheck {
                name: "vulkan",
                severity: CheckSeverity::Fail,
                detail: "0 Vulkan physical devices found".to_string(),
                hint: Some(distro_hint(family, DoctorHintTopic::VulkanLoader)),
            },
            Vec::new(),
        );
    }

    let (imaj, imin, ipatch) = vulkan_api_major_minor_patch(report.instance_api_version);
    let (severity, hint, lines) = evaluate_vulkan_gpu_lines(&report.gpus, family);
    (
        DoctorCheck {
            name: "vulkan",
            severity,
            detail: format!(
                "loader Vulkan {imaj}.{imin}.{ipatch}, {} device(s) (GPU={})",
                report.gpus.len(),
                env_gpu.as_deref().unwrap_or("auto")
            ),
            hint,
        },
        lines,
    )
}

fn check_audio(family: DistroFamily) -> DoctorCheck {
    let sink = PipeWireSink::open(48_000, 2);
    let mode = sink.mode();
    drop(sink);
    let severity = if mode == AudioBackendMode::SilentTimer {
        CheckSeverity::Warn
    } else {
        CheckSeverity::Ok
    };
    let hint = (severity == CheckSeverity::Warn).then(|| distro_hint(family, DoctorHintTopic::Audio));
    DoctorCheck {
        name: "audio",
        severity,
        detail: format!("active backend: {}", mode.label()),
        hint,
    }
}

fn check_tls_ca(family: DistroFamily) -> DoctorCheck {
    let ssl_ok = DynamicLibrary::open("libssl.so.3").is_ok()
        || DynamicLibrary::open("libssl.so.4").is_ok();
    let ca_path = CA_BUNDLE_CANDIDATES.iter().copied().find(|p| Path::new(p).is_file());
    match (ssl_ok, ca_path) {
        (true, Some(ca)) => DoctorCheck {
            name: "tls/ca",
            severity: CheckSeverity::Ok,
            detail: format!("OpenSSL loaded, CA={ca}"),
            hint: None,
        },
        _ => DoctorCheck {
            name: "tls/ca",
            severity: CheckSeverity::Warn,
            detail: format!(
                "openssl={}, ca={}",
                if ssl_ok { "ok" } else { "missing" },
                ca_path.unwrap_or("missing")
            ),
            hint: Some(distro_hint(family, DoctorHintTopic::OpenSsl)),
        },
    }
}

fn count_fonts_bounded(dir: &Path, depth: u32, max_count: usize, count: &mut usize) {
    if depth == 0 || *count >= max_count {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *count >= max_count {
            break;
        }
        let path = entry.path();
        if path.is_dir() {
            count_fonts_bounded(&path, depth - 1, max_count, count);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && (ext.eq_ignore_ascii_case("ttf")
                || ext.eq_ignore_ascii_case("otf")
                || ext.eq_ignore_ascii_case("ttc"))
        {
            *count += 1;
        }
    }
}

fn check_fonts(family: DistroFamily) -> DoctorCheck {
    let mut count = 0usize;
    for root in [
        "/usr/share/fonts",
        "/usr/local/share/fonts",
        "/run/current-system/sw/share/X11/fonts",
    ] {
        count_fonts_bounded(Path::new(root), 4, 500, &mut count);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        count_fonts_bounded(&Path::new(&home).join(".local/share/fonts"), 4, 500, &mut count);
    }
    if count > 0 {
        let suffix = if count >= 500 { "+" } else { "" };
        DoctorCheck {
            name: "fonts",
            severity: CheckSeverity::Ok,
            detail: format!("{count}{suffix} font files found"),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "fonts",
            severity: CheckSeverity::Warn,
            detail: "no system TTF/OTF/TTC fonts found".to_string(),
            hint: Some(distro_hint(family, DoctorHintTopic::Fonts)),
        }
    }
}

fn source_has_dlls(src: &GraphicsSource, required: &[&str]) -> bool {
    match src {
        GraphicsSource::Disabled => true,
        GraphicsSource::Explicit(dir) => required.iter().all(|dll| dir.join(dll).is_file()),
        GraphicsSource::Auto(candidates) => candidates
            .iter()
            .any(|dir| required.iter().all(|dll| dir.join(dll).is_file())),
    }
}

fn check_graphics_dlls(family: DistroFamily) -> DoctorCheck {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let cwd = std::env::current_dir().ok();
    let env_dxvk = std::env::var("WIN64_DXVK_DIR").ok();
    let env_vkd3d = std::env::var("WIN64_VKD3D_DIR").ok();
    let dxvk_src = resolve_component_source(
        env_dxvk.as_deref(),
        "dxvk",
        exe_dir.as_deref(),
        cwd.as_deref(),
    );
    let vkd3d_src = resolve_component_source(
        env_vkd3d.as_deref(),
        "vkd3d-proton",
        exe_dir.as_deref(),
        cwd.as_deref(),
    );
    let env_wine_rt = std::env::var("WIN64_WINE_RUNTIME_DIR").ok();
    let wine_rt_src = resolve_component_source(
        env_wine_rt.as_deref(),
        "wine-runtime",
        exe_dir.as_deref(),
        cwd.as_deref(),
    );
    let dxvk_ok = source_has_dlls(&dxvk_src, DXVK_ALL_DLLS);
    let vkd3d_ok = source_has_dlls(&vkd3d_src, VKD3D_REQUIRED_DLLS);
    let wine_rt_ok = source_has_dlls(&wine_rt_src, WINE_RUNTIME_ALL_DLLS);
    if dxvk_ok && vkd3d_ok && wine_rt_ok {
        DoctorCheck {
            name: "graphics-dlls",
            severity: CheckSeverity::Ok,
            detail: "DXVK, vkd3d-proton & wine-runtime DLLs ready".to_string(),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "graphics-dlls",
            severity: CheckSeverity::Warn,
            detail: format!(
                "dxvk={}, vkd3d-proton={}, wine-runtime={}",
                if dxvk_ok { "ok" } else { "missing" },
                if vkd3d_ok { "ok" } else { "missing" },
                if wine_rt_ok { "ok" } else { "missing" }
            ),
            hint: Some(distro_hint(family, DoctorHintTopic::GraphicsBundle)),
        }
    }
}

fn check_gamepad(family: DistroFamily) -> DoctorCheck {
    let mut readable = 0usize;
    if let Ok(entries) = std::fs::read_dir("/dev/input") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("event")
                && std::fs::File::open(entry.path()).is_ok()
            {
                readable += 1;
            }
        }
    }
    if readable > 0 {
        DoctorCheck {
            name: "gamepad",
            severity: CheckSeverity::Ok,
            detail: format!("{readable} readable /dev/input/event* device(s)"),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "gamepad",
            severity: CheckSeverity::Warn,
            detail: "0 readable /dev/input/event* devices".to_string(),
            hint: Some(distro_hint(family, DoctorHintTopic::GamepadPermissions)),
        }
    }
}

/// run_doctor - Menjalankan seluruh 11 pemeriksaan lingkungan non-destruktif dan mencetak laporan.
///
/// # Returns
/// `0` bila tidak ada kegagalan kritis (`[FAIL]`), atau `1` bila terdapat minimal satu `[FAIL]`.
pub(crate) fn run_doctor() -> i32 {
    let distro = detect_distro();
    let kernel = detect_kernel_release();
    let (vulkan_check, gpu_lines) = check_vulkan(distro.family);
    let checks = vec![
        check_cpu_isa(distro.family),
        check_ntsync(distro.family),
        check_syscall_ud(distro.family),
        check_wayland(distro.family),
        check_cpu_ram(),
        vulkan_check,
        check_audio(distro.family),
        check_tls_ca(distro.family),
        check_fonts(distro.family),
        check_graphics_dlls(distro.family),
        check_gamepad(distro.family),
    ];
    print!("{}", format_report(&distro, &kernel, &checks, &gpu_lines));
    compute_exit_code(&checks)
}

#[cfg(test)]
mod tests {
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
}
