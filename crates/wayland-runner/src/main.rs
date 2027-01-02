// Copyright (c) budicuy by dolphin developer 2026
//! Binary grafis Wayland-only `dolphin-shadow` (`USER32.dll`, `GDI32.dll`, `PosixThreadSpawner`).

#[macro_use]
mod debug;
mod backend;
mod cli;
mod doctor;
mod graphics_sync;
mod launch_env;
mod profile;
mod win32;

use std::path::Path;
use std::process::ExitCode;

use linux_host::{
    FileDescriptor, HostFilesystem, RunnerOptions,
    TraceFilter, inspect_executable_with_registry, load_and_run_executable_with_options,
};
use windows_runtime::core::compat_config::PrefixMode;
use windows_runtime::core::path::{DriveLetter, DriveMap};
use windows_runtime::symbols::SymbolRegistry;

// Emit ELF `GNU_PROPERTY_X86_ISA_1_NEEDED` (`x86-64-v3`) agar `ld.so` glibc >= 2.33 menolak CPU
// pre-v3 secara bersih sebelum `main`, serta pre-check `.init_array` murni baseline x86-64 (tanpa
// instruksi VEX/AVX/BMI) sebagai pengaman jika loader tidak memeriksa note property.
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
core::arch::global_asm!(
    ".pushsection .note.gnu.property, \"a\", @note",
    ".p2align 3",
    ".long 4",
    ".long 16",
    ".long 5",
    ".asciz \"GNU\"",
    ".p2align 3",
    ".long 0xc0008002",
    ".long 4",
    ".long 7",
    ".long 0",
    ".popsection",
    ".pushsection .rodata.isa_guard, \"a\", @progbits",
    ".L_wrunner_isa_msg:",
    ".ascii \"error: CPU does not support required x86-64-v3 ISA (AVX2/BMI2/FMA)\\n\"",
    ".popsection",
    ".pushsection .text.startup.isa_guard, \"ax\", @progbits",
    ".p2align 4",
    ".L_wrunner_isa_guard:",
    "push rbx",
    "xor eax, eax",
    "cpuid",
    "cmp eax, 7",
    "jb 9f",
    "mov eax, 1",
    "cpuid",
    "and ecx, 0x38D83201",
    "cmp ecx, 0x38D83201",
    "jne 9f",
    "xor ecx, ecx",
    "xgetbv",
    "and al, 6",
    "cmp al, 6",
    "jne 9f",
    "mov eax, 7",
    "xor ecx, ecx",
    "cpuid",
    "and ebx, 0x128",
    "cmp ebx, 0x128",
    "jne 9f",
    "mov eax, 0x80000000",
    "cpuid",
    "cmp eax, 0x80000001",
    "jb 9f",
    "mov eax, 0x80000001",
    "cpuid",
    "and ecx, 0x21",
    "cmp ecx, 0x21",
    "jne 9f",
    "pop rbx",
    "ret",
    "9:",
    "mov eax, 1",
    "mov edi, 2",
    "lea rsi, [rip + .L_wrunner_isa_msg]",
    "mov edx, 67",
    "syscall",
    "mov eax, 231",
    "mov edi, 1",
    "syscall",
    "ud2",
    ".popsection",
    ".pushsection .init_array.00001, \"aw\", @init_array",
    ".p2align 3",
    ".quad .L_wrunner_isa_guard",
    ".popsection",
);

fn run_executable(args: &[String]) -> Result<i32, String> {
    let parsed = cli::parse_run_args(args)?;
    let _debug_enabled = debug::init_from_env();
    let runner_exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
    let cwd_dir = std::env::current_dir().ok();
    let active_profile =
        launch_env::resolve_active_profile(&parsed, runner_exe_dir.as_deref(), cwd_dir.as_deref())?;
    let mut compat = launch_env::resolve_launch_compat(&parsed, active_profile.as_ref())?;
    backend::vulkan::gpu_select::set_active_gpu_selector(compat.gpu_selector.clone());
    let drive_specs = parsed.drive_specs;

    let env_win64_pfx = std::env::var("WIN64_PREFIX").ok();
    let env_wineprefix = std::env::var("WINEPREFIX").ok();
    let env_compat_data = std::env::var("STEAM_COMPAT_DATA_PATH").ok();
    let env_xdg_data = std::env::var("XDG_DATA_HOME").ok();
    let env_home = std::env::var("HOME").ok();
    let profile_id = active_profile
        .as_ref()
        .and_then(|p| p.profile_id.as_deref());
    let needs_default_thin_prefix = active_profile.is_some() || compat.use_steam_shim;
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
        TraceFilter::parse_modules(&csv).map_err(|_| cli::USAGE.to_string())?
    } else {
        TraceFilter::Disabled
    };
    let loader_trace = debug::resolve_loader_trace_mode(trace_loader);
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
    let (prefix_dir, prefix_mode, drive_map_opt, win_cache_dir) = if let Some(pfx) = prefix_override {
        let pfx_abs = std::fs::canonicalize(&pfx)
            .unwrap_or_else(|_| std::path::PathBuf::from(&pfx));
        let pfx_str = pfx_abs.to_string_lossy().to_string();
        cli::set_canonical_prefix_flag(&mut compat.forwarded_flags, &pfx_str);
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
                compat.forwarded_flags.push(flag);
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
        let cache_dir = cli::prepare_dxvk_state_cache_windows_path(&pfx_str);
        (pfx_str, PrefixMode::ThinPrefix, Some(map), Some(cache_dir))
    } else {
        (exe_parent, PrefixMode::FlatLegacy, None, None)
    };

    let profile_env = active_profile
        .as_ref()
        .map(|p| p.env.as_slice())
        .unwrap_or(&[]);
    launch_env::apply_launch_env(profile_env, win_cache_dir.as_deref());

    let use_steam_shim = compat.use_steam_shim;
    let steam_shim_path = compat.steam_shim_path.clone();
    let block_first_net = compat.block_first_net;
    let forwarded_flags = compat.forwarded_flags.clone();
    let compat_options = compat.into_compat_options(prefix_mode);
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
                debug_log!("[IPC] warning: peer DuplicateHandle server failed: {err}");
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
            print!("{}", cli::USAGE);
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

