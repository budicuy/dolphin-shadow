// Copyright (c) budicuy by dolphin developer 2026
//! Orkestrasi resolusi profil, `CompatOptions`, dan perencanaan environment peluncuran tunggal.

use std::path::Path;

use smallvec::SmallVec;
use windows_runtime::core::compat_config::{
    CompatOptions, DriverMode, PrefixMode, parse_driver_mode,
};
use windows_runtime::core::gpu_select::{GpuSelector, parse_gpu_selector};

use crate::cli::{self, ParsedRunArgs, USAGE};
use crate::profile::{self, ProfileConfig, is_forbidden_profile_env_key};

/// EnvAssignment - Satu entri environment yang direncanakan untuk diterapkan saat startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnvAssignment {
    /// Nama variabel environment.
    pub(crate) key: String,
    /// Nilai variabel environment.
    pub(crate) value: String,
    /// `true` bila variabel juga perlu disalin ke tabel environment guest `kernel32`.
    pub(crate) set_guest_env: bool,
}

/// LaunchCompat - Hasil resolusi opsi kompatibilitas gabungan dari CLI, env, dan profil aktif.
pub(crate) struct LaunchCompat {
    pub(crate) use_steam_shim: bool,
    pub(crate) steam_shim_path: Option<String>,
    pub(crate) parent_proc: Option<String>,
    pub(crate) block_first_net: bool,
    pub(crate) stub_wintrust: bool,
    pub(crate) compat_builtin_dos_stub: bool,
    pub(crate) elevated_token: bool,
    pub(crate) disabled_exes: Vec<String>,
    pub(crate) system32_override_dlls: Vec<String>,
    pub(crate) virtual_files: Vec<String>,
    pub(crate) driver_mode: DriverMode,
    pub(crate) gpu_selector: GpuSelector,
    pub(crate) forwarded_flags: Vec<String>,
}

impl LaunchCompat {
    /// into_compat_options - Membangun `CompatOptions` untuk `RunnerOptions`.
    pub(crate) fn into_compat_options(self, prefix_mode: PrefixMode) -> CompatOptions {
        let mut parent_process_name = None;
        if let Some(s) = self.parent_proc {
            let mut buf = SmallVec::<[u8; 64]>::new();
            buf.extend_from_slice(s.as_bytes());
            parent_process_name = Some(buf);
        }
        CompatOptions {
            prefix_mode,
            parent_process_name,
            block_first_net_req: self.block_first_net,
            stub_wintrust: self.stub_wintrust,
            driver_mode: self.driver_mode,
            compat_builtin_dos_stub: self.compat_builtin_dos_stub,
            elevated_token: self.elevated_token,
            disabled_exes: self
                .disabled_exes
                .iter()
                .map(|s| {
                    let mut b = SmallVec::<[u8; 64]>::new();
                    b.extend_from_slice(s.as_bytes());
                    b
                })
                .collect(),
            system32_override_dlls: self
                .system32_override_dlls
                .iter()
                .map(|s| {
                    let mut b = SmallVec::<[u8; 64]>::new();
                    b.extend_from_slice(s.as_bytes());
                    b
                })
                .collect(),
            virtual_files: self
                .virtual_files
                .iter()
                .map(|s| {
                    let mut b = SmallVec::<[u8; 128]>::new();
                    b.extend_from_slice(s.as_bytes());
                    b
                })
                .collect(),
        }
    }
}

fn resolve_bool_opt(cli: bool, env_key: &str, profile_val: Option<bool>) -> bool {
    if cli {
        return true;
    }
    if let Ok(v) = std::env::var(env_key) {
        if v == "1" {
            return true;
        }
        if v == "0" {
            return false;
        }
    }
    profile_val.unwrap_or(false)
}

fn push_flag_once(flags: &mut Vec<String>, flag: &str) {
    if !flags.iter().any(|f| f == flag) {
        flags.push(flag.to_string());
    }
}

/// resolve_active_profile - Memuat profil eksplisit (`--profile`/`PROFILE=`) atau auto-match exe.
pub(crate) fn resolve_active_profile(
    parsed: &ParsedRunArgs,
    runner_exe_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Result<Option<ProfileConfig>, String> {
    if parsed.no_profile {
        return Ok(None);
    }
    let env_profile = cli::resolve_env_profile_spec(std::env::var("PROFILE"))?;
    let env_xdg_cfg = std::env::var("XDG_CONFIG_HOME").ok();
    let env_home = std::env::var("HOME").ok();
    let search_dirs = profile::profile_search_dirs(
        env_xdg_cfg.as_deref(),
        env_home.as_deref(),
        runner_exe_dir,
        cwd,
    );
    if let Some(spec) = parsed.profile_spec.as_deref().or(env_profile.as_deref()) {
        Ok(Some(profile::resolve_explicit_profile(spec, &search_dirs)?))
    } else {
        profile::find_matching_profile_by_exe(&parsed.exe_path, &search_dirs)
    }
}

/// resolve_launch_compat - Menggabungkan opsi CLI, environment, dan profil aktif menjadi `LaunchCompat`.
pub(crate) fn resolve_launch_compat(
    parsed: &ParsedRunArgs,
    active_profile: Option<&ProfileConfig>,
) -> Result<LaunchCompat, String> {
    let use_steam_shim = resolve_bool_opt(
        parsed.use_steam_shim,
        "WIN64_USE_STEAM_SHIM",
        active_profile.and_then(|p| p.use_steam_shim),
    );
    let mut steam_shim_path = parsed.steam_shim_path.clone();
    if steam_shim_path.is_none()
        && let Ok(env_shim) = std::env::var("WIN64_STEAM_SHIM_PATH")
        && !env_shim.is_empty()
    {
        steam_shim_path = Some(env_shim);
    }
    let parent_proc = parsed
        .parent_proc
        .clone()
        .or_else(|| {
            std::env::var("WIN64_PARENT_PROCESS")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .or_else(|| active_profile.and_then(|p| p.emulate_parent_process.clone()));
    let block_first_net = resolve_bool_opt(
        parsed.block_first_net,
        "BLOCK_FIRST_REQ",
        active_profile.and_then(|p| p.block_first_net_req),
    );
    let stub_wintrust = resolve_bool_opt(
        parsed.stub_wintrust,
        "STUB_WINTRUST",
        active_profile.and_then(|p| p.stub_wintrust),
    );
    let compat_builtin_dos_stub = resolve_bool_opt(
        parsed.compat_builtin_dos_stub,
        "COMPAT_BUILTIN_DOS_STUB",
        active_profile.and_then(|p| p.compat_builtin_dos_stub),
    );
    let elevated_token = resolve_bool_opt(
        parsed.elevated_token,
        "ELEVATED_TOKEN",
        active_profile.and_then(|p| p.elevated_token),
    );
    let mut forwarded_flags = parsed.forwarded_flags.clone();
    let env_gpu = std::env::var("GPU").ok().filter(|s| !s.trim().is_empty());
    let gpu_raw = parsed.gpu_spec.as_deref().or(env_gpu.as_deref());
    let gpu_selector = if let Some(spec) = gpu_raw {
        let sel =
            parse_gpu_selector(spec).map_err(|_| format!("invalid GPU={spec}\n{USAGE}"))?;
        push_flag_once(&mut forwarded_flags, &format!("--gpu={}", spec.trim()));
        sel
    } else {
        GpuSelector::Auto
    };
    if stub_wintrust {
        push_flag_once(&mut forwarded_flags, "--stub-wintrust");
    }
    if compat_builtin_dos_stub {
        push_flag_once(&mut forwarded_flags, "--compat-builtin-dos-stub");
    }
    if elevated_token {
        push_flag_once(&mut forwarded_flags, "--elevated-token");
    }
    let mut disabled_exes = parsed.disabled_exes.clone();
    let mut system32_override_dlls = parsed.system32_override_dlls.clone();
    let mut virtual_files = parsed.virtual_files.clone();
    if let Some(prof) = active_profile {
        for item in &prof.disabled_exes {
            if !disabled_exes.iter().any(|x| x.eq_ignore_ascii_case(item)) {
                disabled_exes.push(item.clone());
            }
            push_flag_once(&mut forwarded_flags, &format!("--disable-exe={item}"));
        }
        for item in &prof.system32_override_dlls {
            if !system32_override_dlls
                .iter()
                .any(|x| x.eq_ignore_ascii_case(item))
            {
                system32_override_dlls.push(item.clone());
            }
            push_flag_once(&mut forwarded_flags, &format!("--system32-override={item}"));
        }
        for item in &prof.virtual_files {
            if !virtual_files.iter().any(|x| x.eq_ignore_ascii_case(item)) {
                virtual_files.push(item.clone());
            }
            push_flag_once(&mut forwarded_flags, &format!("--virtual-file={item}"));
        }
    }
    let driver_mode = if let Some(cli_mode) = parsed.driver_mode {
        cli_mode
    } else if let Ok(env_mode) = std::env::var("WIN64_DRIVER_MODE")
        && !env_mode.is_empty()
    {
        let mode = parse_driver_mode(&env_mode)
            .map_err(|_| format!("invalid WIN64_DRIVER_MODE={env_mode}\n{USAGE}"))?;
        push_flag_once(&mut forwarded_flags, &format!("--driver-mode={env_mode}"));
        mode
    } else if let Some(prof_mode) = active_profile.and_then(|p| p.driver_mode) {
        let mode_str = match prof_mode {
            DriverMode::Safe => "safe",
            DriverMode::Host => "host",
        };
        push_flag_once(&mut forwarded_flags, &format!("--driver-mode={mode_str}"));
        prof_mode
    } else {
        DriverMode::Safe
    };

    Ok(LaunchCompat {
        use_steam_shim,
        steam_shim_path,
        parent_proc,
        block_first_net,
        stub_wintrust,
        compat_builtin_dos_stub,
        elevated_token,
        disabled_exes,
        system32_override_dlls,
        virtual_files,
        driver_mode,
        gpu_selector,
        forwarded_flags,
    })
}

/// plan_launch_env - Merencanakan variabel environment peluncuran sesuai hierarki prioritas:
/// shell/CLI > profil (tersaring denylist) > default shader cache hardware (NVIDIA/Mesa) > cache prefix.
pub(crate) fn plan_launch_env(
    profile_env: &[(String, String)],
    thin_prefix_cache_dir: Option<&str>,
    has_shell_var: impl Fn(&str) -> bool,
) -> Vec<EnvAssignment> {
    let mut planned: Vec<EnvAssignment> = Vec::new();
    for (k, v) in profile_env {
        if has_shell_var(k) || is_forbidden_profile_env_key(k) {
            continue;
        }
        if let Some(existing) = planned.iter_mut().find(|e| e.key == *k) {
            existing.value.clone_from(v);
        } else {
            planned.push(EnvAssignment {
                key: k.clone(),
                value: v.clone(),
                set_guest_env: true,
            });
        }
    }

    // Perbesar batas cache shader disk NVIDIA (default 1 GiB) dan Mesa AMD/Intel (RADV/ANV)
    // agar game UE4/UE5 tidak mengompilasi ulang shader dan memicu stutter saat gameplay.
    for (k, v, set_guest_env) in [
        ("__GL_SHADER_DISK_CACHE", "1", false),
        ("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP", "1", false),
        ("__GL_SHADER_DISK_CACHE_SIZE", "10737418240", false),
        ("MESA_SHADER_CACHE_MAX_SIZE", "10G", false),
        ("MESA_SHADER_CACHE_DISABLE", "false", false),
    ] {
        if !has_shell_var(k) && !planned.iter().any(|e| e.key == k) {
            planned.push(EnvAssignment {
                key: k.to_string(),
                value: v.to_string(),
                set_guest_env,
            });
        }
    }

    if let Some(cache_dir) = thin_prefix_cache_dir {
        for k in ["DXVK_STATE_CACHE_PATH", "DXVK_SHADER_CACHE_PATH"] {
            if !has_shell_var(k) && !planned.iter().any(|e| e.key == k) {
                planned.push(EnvAssignment {
                    key: k.to_string(),
                    value: cache_dir.to_string(),
                    set_guest_env: true,
                });
            }
        }
    }
    planned
}

/// apply_launch_env - Menerapkan hasil `plan_launch_env` ke proses host dan environment guest.
///
/// Wajib dipanggil tepat sekali saat startup dalam keadaan single-thread: setelah
/// `debug::init_from_env()` dan setup prefix, serta sebelum `PeerServerGuard::start()` atau thread guest dibuat.
pub(crate) fn apply_launch_env(
    profile_env: &[(String, String)],
    thin_prefix_cache_dir: Option<&str>,
) {
    let assignments = plan_launch_env(profile_env, thin_prefix_cache_dir, |k| {
        std::env::var_os(k).is_some()
    });
    for a in assignments {
        if a.set_guest_env {
            linux_host::win32::kernel32::set_env_value(a.key.as_bytes(), a.value.as_bytes());
        }
        // SAFETY: Dipanggil ketat single-thread sebelum `PeerServerGuard::start()` dan sebelum thread guest/Vulkan dibuat.
        unsafe { std::env::set_var(&a.key, &a.value) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_env_respects_shell_debug_profile_and_hardware_precedence() {
        let profile_env = vec![
            ("MESA_SHADER_CACHE_MAX_SIZE".to_string(), "20G".to_string()),
            ("VKD3D_CONFIG".to_string(), "force_static_cbv".to_string()),
            ("DXVK_CONFIG".to_string(), "d3d11.maxFrameLatency=1".to_string()),
            // Defense-in-depth: key terlarang dari profil tetap disaring.
            ("DXVK_LOG_LEVEL".to_string(), "info".to_string()),
            ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
        ];

        // 1. Mode ThinPrefix dengan shell menimpa `__GL_SHADER_DISK_CACHE_SIZE` dan `VKD3D_CONFIG`.
        let planned = plan_launch_env(
            &profile_env,
            Some("C:\\dxvk_cache"),
            |k| matches!(k, "__GL_SHADER_DISK_CACHE_SIZE" | "VKD3D_CONFIG"),
        );
        let find = |k: &str| planned.iter().find(|e| e.key == k);
        assert_eq!(
            find("MESA_SHADER_CACHE_MAX_SIZE").map(|e| e.value.as_str()),
            Some("20G")
        );
        assert_eq!(
            find("MESA_SHADER_CACHE_DISABLE").map(|e| e.value.as_str()),
            Some("false")
        );
        assert_eq!(
            find("__GL_SHADER_DISK_CACHE").map(|e| e.value.as_str()),
            Some("1")
        );
        assert_eq!(
            find("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP").map(|e| e.value.as_str()),
            Some("1")
        );
        assert!(
            find("__GL_SHADER_DISK_CACHE_SIZE").is_none(),
            "shell override must win"
        );
        assert!(
            find("VKD3D_CONFIG").is_none(),
            "shell override must beat profile"
        );
        assert!(
            find("DXVK_LOG_LEVEL").is_none(),
            "Wave 1 debug invariant must not be overridden"
        );
        assert!(
            find("LD_PRELOAD").is_none(),
            "forbidden loader env must be stripped"
        );
        assert_eq!(
            find("DXVK_STATE_CACHE_PATH").map(|e| (e.value.as_str(), e.set_guest_env)),
            Some(("C:\\dxvk_cache", true))
        );
        assert_eq!(
            find("DXVK_SHADER_CACHE_PATH").map(|e| (e.value.as_str(), e.set_guest_env)),
            Some(("C:\\dxvk_cache", true))
        );
        assert_eq!(
            find("DXVK_CONFIG").map(|e| (e.value.as_str(), e.set_guest_env)),
            Some(("d3d11.maxFrameLatency=1", true))
        );

        // 2. Mode FlatLegacy (tanpa prefix cache dir): env profil & default cache shader NVIDIA/Mesa tetap diterapkan.
        let flat = plan_launch_env(&profile_env, None, |_| false);
        assert!(
            flat.iter()
                .any(|e| e.key == "MESA_SHADER_CACHE_MAX_SIZE" && e.value == "20G")
        );
        assert!(
            flat.iter()
                .any(|e| e.key == "__GL_SHADER_DISK_CACHE_SIZE" && e.value == "10737418240")
        );
        assert!(!flat.iter().any(|e| e.key == "DXVK_STATE_CACHE_PATH"));
    }
}
