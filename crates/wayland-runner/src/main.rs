// Copyright (c) budicuy by dolphin developer 2026
//! Binary grafis Wayland-only `dolphin-shadow` (`USER32.dll`, `GDI32.dll`, `PosixThreadSpawner`).

mod backend;
mod cli;
mod doctor;
mod graphics_sync;
mod profile;
mod win32;

use std::path::Path;
use std::process::ExitCode;

use linux_host::{
    FileDescriptor, HostFilesystem, LoaderTraceMode, RunnerOptions,
    TraceFilter, inspect_executable_with_registry, load_and_run_executable_with_options,
};
use windows_runtime::core::compat_config::{
    CompatOptions, DriverMode, PrefixMode, parse_driver_mode,
};
use windows_runtime::core::path::{DriveLetter, DriveMap};
use windows_runtime::symbols::SymbolRegistry;

const USAGE: &str = "usage: dolphin-shadow <doctor | inspect <file> | [run] [PROFILE=<id|path>] [PREFIX=<dir>] [GPU=<spec>] [--profile=<id|path>] [--no-profile] [--prefix=<dir>] [--gpu=<spec>] [--drive=<L>=<path>] [--use-steam-shim] [--steam-shim-path=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--compat-builtin-dos-stub] [--driver-mode=safe|host] [--trace-loader] [--trace-symbols | --trace-module=<csv>] [--] <exe> [guest-args...] | --wayland-check>\n";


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

fn run_executable(args: &[String]) -> Result<i32, String> {
    let parsed = cli::parse_run_args(args)?;
    let runner_exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    let active_profile = if parsed.no_profile {
        None
    } else {
        let env_profile = cli::resolve_env_profile_spec(std::env::var("PROFILE"))?;
        let env_xdg_cfg = std::env::var("XDG_CONFIG_HOME").ok();
        let env_home = std::env::var("HOME").ok();
        let cwd = std::env::current_dir().ok();
        let search_dirs = profile::profile_search_dirs(
            env_xdg_cfg.as_deref(),
            env_home.as_deref(),
            runner_exe_dir.as_deref(),
            cwd.as_deref(),
        );
        if let Some(spec) = parsed.profile_spec.as_deref().or(env_profile.as_deref()) {
            Some(profile::resolve_explicit_profile(spec, &search_dirs)?)
        } else {
            profile::find_matching_profile_by_exe(&parsed.exe_path, &search_dirs)?
        }
    };

    let drive_specs = parsed.drive_specs;
    let use_steam_shim = resolve_bool_opt(
        parsed.use_steam_shim,
        "WIN64_USE_STEAM_SHIM",
        active_profile.as_ref().and_then(|p| p.use_steam_shim),
    );
    let mut steam_shim_path = parsed.steam_shim_path;
    if steam_shim_path.is_none()
        && let Ok(env_shim) = std::env::var("WIN64_STEAM_SHIM_PATH")
        && !env_shim.is_empty()
    {
        steam_shim_path = Some(env_shim);
    }
    let parent_proc = parsed
        .parent_proc
        .or_else(|| std::env::var("WIN64_PARENT_PROCESS").ok().filter(|s| !s.is_empty()))
        .or_else(|| {
            active_profile
                .as_ref()
                .and_then(|p| p.emulate_parent_process.clone())
        });
    let block_first_net = resolve_bool_opt(
        parsed.block_first_net,
        "BLOCK_FIRST_REQ",
        active_profile.as_ref().and_then(|p| p.block_first_net_req),
    );
    let stub_wintrust = resolve_bool_opt(
        parsed.stub_wintrust,
        "STUB_WINTRUST",
        active_profile.as_ref().and_then(|p| p.stub_wintrust),
    );
    let compat_builtin_dos_stub = resolve_bool_opt(
        parsed.compat_builtin_dos_stub,
        "COMPAT_BUILTIN_DOS_STUB",
        active_profile
            .as_ref()
            .and_then(|p| p.compat_builtin_dos_stub),
    );
    let elevated_token = resolve_bool_opt(
        parsed.elevated_token,
        "ELEVATED_TOKEN",
        active_profile.as_ref().and_then(|p| p.elevated_token),
    );
    let mut forwarded_flags = parsed.forwarded_flags;
    let env_gpu = std::env::var("GPU").ok().filter(|s| !s.trim().is_empty());
    let gpu_raw = parsed.gpu_spec.as_deref().or(env_gpu.as_deref());
    let gpu_selector = if let Some(spec) = gpu_raw {
        let sel = windows_runtime::core::gpu_select::parse_gpu_selector(spec)
            .map_err(|_| format!("invalid GPU={spec}\n{USAGE}"))?;
        push_flag_once(&mut forwarded_flags, &format!("--gpu={}", spec.trim()));
        sel
    } else {
        windows_runtime::core::gpu_select::GpuSelector::Auto
    };
    backend::vulkan::gpu_select::set_active_gpu_selector(gpu_selector);
    if stub_wintrust {
        push_flag_once(&mut forwarded_flags, "--stub-wintrust");
    }
    if compat_builtin_dos_stub {
        push_flag_once(&mut forwarded_flags, "--compat-builtin-dos-stub");
    }
    if elevated_token {
        push_flag_once(&mut forwarded_flags, "--elevated-token");
    }
    let mut disabled_exes = parsed.disabled_exes;
    let mut system32_override_dlls = parsed.system32_override_dlls;
    let mut virtual_files = parsed.virtual_files;
    if let Some(prof) = active_profile.as_ref() {
        for item in &prof.disabled_exes {
            if !disabled_exes.iter().any(|x| x.eq_ignore_ascii_case(item)) {
                disabled_exes.push(item.clone());
            }
            push_flag_once(&mut forwarded_flags, &format!("--disable-exe={item}"));
        }
        for item in &prof.system32_override_dlls {
            if !system32_override_dlls.iter().any(|x| x.eq_ignore_ascii_case(item)) {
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
    } else if let Some(prof_mode) = active_profile.as_ref().and_then(|p| p.driver_mode) {
        let mode_str = match prof_mode {
            DriverMode::Safe => "safe",
            DriverMode::Host => "host",
        };
        push_flag_once(&mut forwarded_flags, &format!("--driver-mode={mode_str}"));
        prof_mode
    } else {
        DriverMode::Safe
    };

    let env_win64_pfx = std::env::var("WIN64_PREFIX").ok();
    let env_wineprefix = std::env::var("WINEPREFIX").ok();
    let env_compat_data = std::env::var("STEAM_COMPAT_DATA_PATH").ok();
    let env_xdg_data = std::env::var("XDG_DATA_HOME").ok();
    let env_home = std::env::var("HOME").ok();
    let profile_id = active_profile
        .as_ref()
        .and_then(|p| p.profile_id.as_deref());
    let needs_default_thin_prefix = active_profile.is_some() || use_steam_shim;
    let prefix_override = cli::resolve_prefix_path(
        parsed.prefix_override.as_deref(),
        env_win64_pfx.as_deref(),
        env_wineprefix.as_deref(),
        env_compat_data.as_deref(),
        needs_default_thin_prefix,
        profile_id,
        env_xdg_data.as_deref(),
        env_home.as_deref(),
    );
    if let Some(ref pfx) = prefix_override
        && parsed.prefix_override.is_none()
    {
        let _ = std::fs::create_dir_all(pfx);
    }

    let trace_symbols = parsed.trace_symbols;
    let trace_loader = parsed.trace_loader;
    let trace_module = parsed.trace_module;
    let path = parsed.exe_path;
    let guest_args = if let Some(ref prof) = active_profile {
        cli::merge_default_guest_args(&prof.default_args, &parsed.guest_args)
    } else {
        parsed.guest_args
    };

    let trace_filter = if trace_symbols {
        TraceFilter::All
    } else if let Some(csv) = trace_module {
        TraceFilter::parse_modules(&csv).map_err(|_| USAGE.to_string())?
    } else {
        TraceFilter::Disabled
    };
    let loader_trace = if trace_loader || trace_symbols {
        LoaderTraceMode::MissesOnly
    } else {
        LoaderTraceMode::Disabled
    };
    let exe_parent = Path::new(&path)
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(".")
        .to_string();
    let exe_abs = std::fs::canonicalize(&path)
        .unwrap_or_else(|_| std::path::PathBuf::from(&path));
    let exe_abs_str = exe_abs.to_string_lossy().to_string();

    let real_parent_pid = std::env::var("WIN64_PARENT_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&p| p != 0);
    let root_session_pid = std::env::var("WIN64_ROOT_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&p| p != 0 && Path::new(&format!("/proc/{p}")).exists())
        .unwrap_or_else(|| {
            let cur = std::process::id();
            // SAFETY: Dieksekusi sebelum thread guest dibuat.
            unsafe { std::env::set_var("WIN64_ROOT_PID", cur.to_string()) };
            cur
        });
    let cwd_dir = std::env::current_dir().ok();
    let (prefix_dir, prefix_mode, drive_map_opt) = if let Some(pfx) = prefix_override {
        let pfx_abs = std::fs::canonicalize(&pfx)
            .unwrap_or_else(|_| std::path::PathBuf::from(&pfx));
        let pfx_str = pfx_abs.to_string_lossy().to_string();
        cli::set_canonical_prefix_flag(&mut forwarded_flags, &pfx_str);
        let mut map = DriveMap::thin_prefix(pfx_str.as_bytes());
        let mut has_d = false;
        for (letter, host_p) in &drive_specs {
            if *letter == DriveLetter::D {
                has_d = true;
            }
            let abs = std::fs::canonicalize(host_p)
                .unwrap_or_else(|_| std::path::PathBuf::from(host_p));
            map.add_drive(*letter, abs.to_string_lossy().as_bytes())
                .map_err(|err| format!("drive mapping failed: {err:?}"))?;
        }
        if !has_d {
            let parent_abs = exe_abs
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| exe_parent.clone());
            if let Some((auto_d_root, flag)) =
                cli::resolve_auto_drive_d_flag(has_d, &parent_abs, &pfx_str)
            {
                let _ = map.add_drive(DriveLetter::D, auto_d_root.as_bytes());
                forwarded_flags.push(flag);
            }
        }
        let fs_init = HostFilesystem::new_with_drives(map.clone(), PrefixMode::ThinPrefix);
        let _ = fs_init.initialize_thin_prefix();
        let _ = fs_init.sync_system_fonts();
        let env_dxvk = std::env::var("WIN64_DXVK_DIR").ok();
        let env_vkd3d = std::env::var("WIN64_VKD3D_DIR").ok();
        let env_wine_rt = std::env::var("WIN64_WINE_RUNTIME_DIR").ok();
        let dxvk_src = graphics_sync::resolve_component_source(
            env_dxvk.as_deref(),
            "dxvk",
            runner_exe_dir.as_deref(),
            cwd_dir.as_deref(),
        );
        let vkd3d_src = graphics_sync::resolve_component_source(
            env_vkd3d.as_deref(),
            "vkd3d-proton",
            runner_exe_dir.as_deref(),
            cwd_dir.as_deref(),
        );
        let wine_rt_src = graphics_sync::resolve_component_source(
            env_wine_rt.as_deref(),
            "wine-runtime",
            runner_exe_dir.as_deref(),
            cwd_dir.as_deref(),
        );
        let _sync_report = graphics_sync::sync_graphics_dlls_to_prefix(
            Path::new(&pfx_str),
            real_parent_pid.is_some(),
            &dxvk_src,
            &vkd3d_src,
            &wine_rt_src,
        )?;
        let reg_backing = format!("{pfx_str}/user_registry.bin");
        linux_host::win32::advapi32::configure_registry_backing_file(
            reg_backing.as_bytes(),
        );
        let win_cache_dir = cli::prepare_dxvk_state_cache_windows_path(&pfx_str);
        for key in ["DXVK_STATE_CACHE_PATH", "DXVK_SHADER_CACHE_PATH"] {
            if std::env::var_os(key).is_none() {
                linux_host::win32::kernel32::set_env_value(
                    key.as_bytes(),
                    win_cache_dir.as_bytes(),
                );
                // SAFETY: Dieksekusi sebelum thread guest atau Vulkan/Wayland dibuat.
                unsafe { std::env::set_var(key, &win_cache_dir) };
            }
        }
        // Perbesar batas cache shader disk NVIDIA (default 1 GiB) dan Mesa AMD/Intel (RADV/ANV)
        // agar game UE4/UE5 tidak mengompilasi ulang shader dan memicu stutter saat gameplay.
        for (k, v) in [
            ("__GL_SHADER_DISK_CACHE", "1"),
            ("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP", "1"),
            ("__GL_SHADER_DISK_CACHE_SIZE", "10737418240"),
            ("MESA_SHADER_CACHE_MAX_SIZE", "10G"),
        ] {
            if std::env::var_os(k).is_none() {
                // SAFETY: Dieksekusi sebelum thread guest atau Vulkan/Wayland dibuat.
                unsafe { std::env::set_var(k, v) };
            }
        }
        (pfx_str, PrefixMode::ThinPrefix, Some(map))
    } else {
        (exe_parent, PrefixMode::FlatLegacy, None)
    };

    let compat_options = CompatOptions {
        prefix_mode,
        parent_process_name: parent_proc.map(|s| {
            let mut buf = smallvec::SmallVec::<[u8; 64]>::new();
            buf.extend_from_slice(s.as_bytes());
            buf
        }),
        block_first_net_req: block_first_net,
        stub_wintrust,
        driver_mode,
        compat_builtin_dos_stub,
        elevated_token,
        disabled_exes: disabled_exes
            .iter()
            .map(|s| {
                let mut b = smallvec::SmallVec::<[u8; 64]>::new();
                b.extend_from_slice(s.as_bytes());
                b
            })
            .collect(),
        system32_override_dlls: system32_override_dlls
            .iter()
            .map(|s| {
                let mut b = smallvec::SmallVec::<[u8; 64]>::new();
                b.extend_from_slice(s.as_bytes());
                b
            })
            .collect(),
        virtual_files: virtual_files
            .iter()
            .map(|s| {
                let mut b = smallvec::SmallVec::<[u8; 128]>::new();
                b.extend_from_slice(s.as_bytes());
                b
            })
            .collect(),
    };
    let env_ipc = std::env::var("WIN64_IPC_ROOT").ok();
    let env_xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let pfx_arg = if prefix_mode == PrefixMode::ThinPrefix {
        Some(prefix_dir.as_str())
    } else {
        None
    };
    let (ipc_root, should_cleanup_ipc) = cli::resolve_ipc_root(
        env_ipc.as_deref(),
        pfx_arg,
        std::process::id(),
        env_xdg.as_deref(),
    );
    if should_cleanup_ipc
        && let Ok(mut guard) = cli::EXIT_IPC_TEMP_DIR.lock()
    {
        *guard = Some(ipc_root.clone());
    }
    linux_host::ipc::namespace::set_exit_cleanup_hook(cli::cleanup_ipc_temp_dir_on_exit);
    let _ipc_cleanup_guard = cli::IpcTempDirGuard {
        path: should_cleanup_ipc.then(|| ipc_root.clone()),
    };
    let _ = linux_host::ipc::namespace::ensure_ipc_subdirs(ipc_root.as_bytes());
    let _peer_server_guard =
        match backend::process::ipc_peer_server::PeerServerGuard::start(&ipc_root, std::process::id()) {
            Ok(g) => Some(g),
            Err(err) => {
                eprintln!("[IPC] warning: peer DuplicateHandle server failed: {err}");
                None
            }
        };
    backend::process::spawner::set_ipc_root(ipc_root.clone());

    let exe_dos_display = drive_map_opt
        .as_ref()
        .and_then(|map| {
            let fs = HostFilesystem::new_with_drives(map.clone(), prefix_mode);
            fs.host_path_to_windows_path(exe_abs_str.as_bytes())
                .and_then(|b| String::from_utf8(b.into_vec()).ok())
        })
        .unwrap_or_else(|| exe_abs_str.clone());
    let mut launch_exe_abs = exe_abs_str.clone();
    let mut launch_bytes_path = path.clone();
    let env_guest_cmdline = std::env::var("WIN64_GUEST_CMDLINE_UTF8")
        .ok()
        .filter(|s| !s.is_empty());
    let guest_cmdline_owned = if use_steam_shim {
        if prefix_mode != PrefixMode::ThinPrefix {
            return Err("--use-steam-shim requires --prefix=<dir> (ThinPrefix)".to_string());
        }
        let plan = cli::build_steam_shim_launch_plan(
            &prefix_dir,
            &exe_dos_display,
            &guest_args,
            block_first_net,
        );
        let candidates = cli::resolve_steam_shim_candidates(
            steam_shim_path.as_deref(),
            runner_exe_dir.as_deref(),
            &plan.shim_prefix_dest,
        );
        let Some(src_shim) = candidates.into_iter().find(|p| p.is_file()) else {
            return Err("steam.exe shim not found; build tools/steam-shim/build.sh or pass --steam-shim-path".to_string());
        };
        let dest_shim = std::path::Path::new(&plan.shim_prefix_dest);
        if let Some(parent) = dest_shim.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let src_canon = std::fs::canonicalize(&src_shim).unwrap_or_else(|_| src_shim.clone());
        let dst_canon = std::fs::canonicalize(dest_shim).unwrap_or_else(|_| dest_shim.to_path_buf());
        if src_canon != dst_canon {
            let tmp_shim = dest_shim.with_extension(format!("exe.tmp.{}", std::process::id()));
            std::fs::copy(&src_shim, &tmp_shim)
                .map_err(|err| format!("failed to copy temp steam.exe shim: {err}"))?;
            if let Err(err) = std::fs::rename(&tmp_shim, dest_shim) {
                let _ = std::fs::remove_file(&tmp_shim);
                return Err(format!("failed to atomically stage steam.exe shim: {err}"));
            }
        }
        backend::process::spawner::set_one_hop_child_args(plan.one_hop_child_args);
        launch_exe_abs = plan.shim_prefix_dest.clone();
        launch_bytes_path = plan.shim_prefix_dest;
        Some(plan.guest_cmdline)
    } else {
        env_guest_cmdline.or_else(|| {
            if guest_args.is_empty() {
                None
            } else {
                Some(cli::build_quoted_cmdline(&exe_dos_display, &guest_args))
            }
        })
    };

    backend::process::spawner::set_forwarded_runner_args(forwarded_flags);

    let bytes = std::fs::read(&launch_bytes_path)
        .map_err(|err| format!("failed to read {launch_bytes_path}: {err}"))?;
    backend::process::exe_icon::init_from_main_exe(&path, &std::fs::read(&path).unwrap_or_else(|_| bytes.clone()));
    let extras = win32::graphics_builtins();
    let inherited_ntsync_fd = std::env::var("WIN64_NTSYNC_DEVICE_FD")
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&fd| fd >= 0)
        .map(FileDescriptor::from_raw);
    let inherited_handles = std::env::var("WIN64_INHERITED_HANDLES")
        .ok()
        .map(|s| linux_host::ipc::handle_passing::parse_inherited_handles(&s))
        .unwrap_or_default();
    let driver_service_name = parsed.driver_service;
    let options = RunnerOptions {
        trace_filter,
        loader_trace,
        thread_spawner: Some(&backend::process::spawner::POSIX_THREAD_SPAWNER),
        process_spawner: Some(&backend::process::spawner::POSIX_PROCESS_SPAWNER),
        dns_resolver: Some(&backend::net_crypto::hooks::GLIBC_DNS_RESOLVER),
        crypto_verifier: Some(&backend::net_crypto::hooks::OPENSSL_CRYPTO_VERIFIER),
        crypto_provider: Some(&backend::net_crypto::hooks::OPENSSL_CRYPTO_PROVIDER),
        hid_device_hook: Some(&backend::input::evdev::EVDEV_HID_HOOK),
        extra_builtins: &extras,
        compat_options,
        drive_map: drive_map_opt,
        main_exe_host_path: Some(launch_exe_abs.as_bytes()),
        guest_command_line: guest_cmdline_owned.as_deref(),
        ipc_root_dir: Some(ipc_root.as_bytes()),
        inherited_ntsync_fd,
        inherited_handles: &inherited_handles,
        real_parent_pid,
        driver_service_name: driver_service_name.as_deref(),
        driver_watch_pid: driver_service_name.as_ref().map(|_| root_session_pid),
    };
    load_and_run_executable_with_options(&bytes, prefix_dir.as_bytes(), options)
        .map_err(|err| format!("execution failed: {err:?}"))
}

fn run_cli() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match cli::classify_cli_command(&args)? {
        cli::CliCommand::Help => {
            print!("{USAGE}");
            Ok(0)
        }
        cli::CliCommand::Doctor => Ok(doctor::run_doctor()),
        cli::CliCommand::WaylandCheck => {
            let mut conn = backend::wayland::WaylandConnection::connect()?;
            let (w, h) = conn.output_dimensions();
            let mut win = conn.create_window("win64-wayland-check", 64, 64)?;
            conn.resize_window(&mut win, 64, 64);
            let _ = conn.dispatch_pending();
            let (pw, ph) = win.physical_dimensions();
            println!(
                "wayland ok: display={:?}/{:?} surface={:?} output={}x{} win={}x{} phys={}x{} scale120={} fs={} configured={} closed={}",
                conn.display_ptr(),
                win.display,
                win.surface,
                w,
                h,
                win.width(),
                win.height(),
                pw,
                ph,
                win.scale_120().raw(),
                win.is_fullscreen(),
                win.configured(),
                win.closed()
            );
            conn.destroy_window(win);
            Ok(0)
        }
        cli::CliCommand::Inspect(file_path) => {
            let bytes = std::fs::read(&file_path)
                .map_err(|err| format!("failed to read {file_path}: {err}"))?;
            inspect_executable_with_registry(
                &bytes,
                FileDescriptor::STANDARD_OUTPUT,
                &SymbolRegistry::full(),
            )
            .map_err(|err| format!("inspect failed: {err:?}"))?;
            Ok(0)
        }
        cli::CliCommand::Run => run_executable(&args),
    }
}

fn main() -> ExitCode {
    unsafe extern "C" {
        fn clock_gettime(
            clk_id: i32,
            tp: *mut linux_host::platform::syscall::LinuxTimespec,
        ) -> i32;
    }
    extern "C" fn vdso_clock_gettime(
        clk_id: i32,
        tp: *mut linux_host::platform::syscall::LinuxTimespec,
    ) -> i32 {
        // SAFETY: `clock_gettime` adalah fungsi libc/vDSO Linux dengan ABI `struct timespec` 16-byte valid dari pemanggil.
        unsafe { clock_gettime(clk_id, tp) }
    }
    linux_host::platform::syscall::register_vdso_clock_gettime(vdso_clock_gettime);
    match run_cli() {
        Ok(code) => {
            let clamped = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(msg) => {
            eprint!("{msg}");
            if !msg.ends_with('\n') {
                eprintln!();
            }
            ExitCode::from(2)
        }
    }
}

