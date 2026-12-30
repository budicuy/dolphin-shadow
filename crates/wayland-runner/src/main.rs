// Copyright (c) budicuy by dolphin developer 2026
//! Binary grafis Wayland-only `dolphin-shadow` (`USER32.dll`, `GDI32.dll`, `PosixThreadSpawner`).

mod backend;
mod cli;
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

const USAGE: &str = "usage: dolphin-shadow <inspect <file> | [run] [PROFILE=<id|path>] [PREFIX=<dir>] [--profile=<id|path>] [--no-profile] [--prefix=<dir>] [--drive=<L>=<path>] [--use-steam-shim] [--steam-shim-path=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--compat-builtin-dos-stub] [--driver-mode=safe|host] [--trace-loader] [--trace-symbols | --trace-module=<csv>] [--] <exe> [guest-args...] | --wayland-check>\n";


fn run_cli() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.to_string());
    };
    match cmd {
        "--wayland-check" if args.len() == 1 => {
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
        "inspect" if args.len() == 2 => {
            let bytes =
                std::fs::read(&args[1]).map_err(|err| format!("failed to read {}: {err}", args[1]))?;
            inspect_executable_with_registry(
                &bytes,
                FileDescriptor::STANDARD_OUTPUT,
                &SymbolRegistry::full(),
            )
            .map_err(|err| format!("inspect failed: {err:?}"))?;
            Ok(0)
        }
        "run" => {
            let parsed = cli::parse_run_args(&args)?;
            let mut prefix_override = parsed.prefix_override;
            let drive_specs = parsed.drive_specs;
            let mut use_steam_shim = parsed.use_steam_shim;
            let mut steam_shim_path = parsed.steam_shim_path;
            let mut parent_proc = parsed.parent_proc;
            let mut block_first_net = parsed.block_first_net;
            let mut stub_wintrust = parsed.stub_wintrust;
            let mut compat_builtin_dos_stub = parsed.compat_builtin_dos_stub;
            let driver_mode = parsed.driver_mode;
            let trace_symbols = parsed.trace_symbols;
            let trace_loader = parsed.trace_loader;
            let trace_module = parsed.trace_module;
            let path = parsed.exe_path;
            let mut forwarded_flags = parsed.forwarded_flags;
            let guest_args = parsed.guest_args;
            // Fallback env opt-in generik (nol hardcode nama game).
            if prefix_override.is_none()
                && let Ok(env_pfx) = std::env::var("WIN64_PREFIX")
                && !env_pfx.is_empty()
            {
                forwarded_flags.push(format!("--prefix={env_pfx}"));
                prefix_override = Some(env_pfx);
            }
            if !use_steam_shim && std::env::var("WIN64_USE_STEAM_SHIM").as_deref() == Ok("1") {
                use_steam_shim = true;
            }
            if steam_shim_path.is_none()
                && let Ok(env_shim) = std::env::var("WIN64_STEAM_SHIM_PATH")
                && !env_shim.is_empty()
            {
                steam_shim_path = Some(env_shim);
            }
            if parent_proc.is_none()
                && let Ok(env_parent) = std::env::var("WIN64_PARENT_PROCESS")
                && !env_parent.is_empty()
            {
                parent_proc = Some(env_parent);
            }
            if !block_first_net && std::env::var("BLOCK_FIRST_REQ").as_deref() == Ok("1") {
                block_first_net = true;
            }
            if !stub_wintrust && std::env::var("STUB_WINTRUST").as_deref() == Ok("1") {
                stub_wintrust = true;
                forwarded_flags.push("--stub-wintrust".to_string());
            }
            if !compat_builtin_dos_stub
                && std::env::var("COMPAT_BUILTIN_DOS_STUB").as_deref() == Ok("1")
            {
                compat_builtin_dos_stub = true;
                forwarded_flags.push("--compat-builtin-dos-stub".to_string());
            }
            let driver_mode = if let Some(cli_mode) = driver_mode {
                cli_mode
            } else if let Ok(env_mode) = std::env::var("WIN64_DRIVER_MODE")
                && !env_mode.is_empty()
            {
                let parsed = parse_driver_mode(&env_mode)
                    .map_err(|_| format!("invalid WIN64_DRIVER_MODE={env_mode}\n{USAGE}"))?;
                forwarded_flags.push(format!("--driver-mode={env_mode}"));
                parsed
            } else {
                DriverMode::Safe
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

            let (prefix_dir, prefix_mode, drive_map_opt) = if let Some(pfx) = prefix_override {
                let pfx_abs = std::fs::canonicalize(&pfx)
                    .unwrap_or_else(|_| std::path::PathBuf::from(&pfx));
                let pfx_str = pfx_abs.to_string_lossy().to_string();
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
                let reg_backing = format!("{pfx_str}/user_registry.bin");
                linux_host::win32::advapi32::configure_registry_backing_file(
                    reg_backing.as_bytes(),
                );
                if std::env::var_os("DXVK_STATE_CACHE_PATH").is_none() {
                    let win_cache_dir = cli::prepare_dxvk_state_cache_windows_path(&pfx_str);
                    linux_host::win32::kernel32::set_env_value(
                        b"DXVK_STATE_CACHE_PATH",
                        win_cache_dir.as_bytes(),
                    );
                    // SAFETY: Dieksekusi sebelum thread guest atau Vulkan/Wayland dibuat.
                    unsafe { std::env::set_var("DXVK_STATE_CACHE_PATH", win_cache_dir) };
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
                let runner_dir_shim = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("steam.exe")));
                let candidates: Vec<std::path::PathBuf> = [
                    steam_shim_path.map(std::path::PathBuf::from),
                    runner_dir_shim,
                    Some(std::path::PathBuf::from(&plan.shim_prefix_dest)),
                    Some(std::path::PathBuf::from("tools/steam-shim/build/steam.exe")),
                ]
                .into_iter()
                .flatten()
                .collect();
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
            let real_parent_pid = std::env::var("WIN64_PARENT_PID")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&p| p != 0);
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
            };
            load_and_run_executable_with_options(&bytes, prefix_dir.as_bytes(), options)
                .map_err(|err| format!("execution failed: {err:?}"))
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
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

