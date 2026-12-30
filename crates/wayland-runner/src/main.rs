// Copyright (c) budicuy by dolphin developer 2026
//! Binary grafis Wayland-only `win64-wayland-runner` (`USER32.dll`, `GDI32.dll`, `PosixThreadSpawner`).

mod backend;
mod win32;
mod gdi32_api;
mod gdi32_wave5b;
mod gdi_bitmap;
mod ole_com_api;
mod user32_api;
mod user32_wave5b;
mod winhttp_api;

use std::path::Path;
use std::process::ExitCode;

use linux_host::{
    BuiltinRegistration, FileDescriptor, HostFilesystem, LoaderTraceMode, RunnerOptions,
    TraceFilter, inspect_executable_with_registry, load_and_run_executable_with_options,
};
use windows_runtime::core::compat_config::{
    CompatOptions, DriverMode, PrefixMode, parse_drive_spec, parse_driver_mode,
};
use windows_runtime::core::path::{DriveLetter, DriveMap};
use windows_runtime::symbols::SymbolRegistry;

const USAGE: &str = "usage: win64-wayland-runner <inspect <file> | run [--prefix=<dir>] [--drive=<L>=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--driver-mode=safe|host] [--trace-loader] [--trace-symbols | --trace-module=<csv>] [--] <exe> [guest-args...] | --wayland-check>\n";

struct ParsedRunArgs {
    prefix_override: Option<String>,
    drive_specs: Vec<(DriveLetter, String)>,
    parent_proc: Option<String>,
    block_first_net: bool,
    stub_wintrust: bool,
    driver_mode: Option<DriverMode>,
    trace_symbols: bool,
    trace_loader: bool,
    trace_module: Option<String>,
    exe_path: String,
    forwarded_flags: Vec<String>,
    guest_args: Vec<String>,
}

fn parse_run_args(args: &[String]) -> Result<ParsedRunArgs, String> {
    let mut prefix_override: Option<String> = None;
    let mut drive_specs: Vec<(DriveLetter, String)> = Vec::new();
    let mut parent_proc: Option<String> = None;
    let mut block_first_net = false;
    let mut stub_wintrust = false;
    let mut driver_mode: Option<DriverMode> = None;
    let mut trace_symbols = false;
    let mut trace_loader = false;
    let mut trace_module: Option<String> = None;
    let mut exe_path: Option<String> = None;
    let mut forwarded_flags: Vec<String> = Vec::new();
    let mut guest_args: Vec<String> = Vec::new();
    let mut after_double_dash = false;

    let mut idx = 1usize;
    while idx < args.len() {
        let arg = &args[idx];
        if exe_path.is_some() {
            guest_args.push(arg.clone());
            idx += 1;
            continue;
        }
        if after_double_dash {
            exe_path = Some(arg.clone());
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
        } else if let Some(prefix) = arg.strip_prefix("--prefix=") {
            if prefix.is_empty() || prefix_override.is_some() {
                return Err(USAGE.to_string());
            }
            prefix_override = Some(prefix.to_string());
            forwarded_flags.push(arg.clone());
        } else if arg == "--prefix" && idx + 1 < args.len() {
            if prefix_override.is_some() {
                return Err(USAGE.to_string());
            }
            idx += 1;
            prefix_override = Some(args[idx].clone());
            forwarded_flags.push(format!("--prefix={}", args[idx]));
        } else if let Some(spec) = arg.strip_prefix("--drive=") {
            let (letter, host_p) = parse_drive_spec(spec)
                .map_err(|err| format!("invalid --drive={spec}: {err:?}"))?;
            let host_s = core::str::from_utf8(host_p)
                .map_err(|_| "invalid UTF-8 in --drive path".to_string())?;
            drive_specs.push((letter, host_s.to_string()));
            forwarded_flags.push(arg.clone());
        } else if let Some(parent) = arg.strip_prefix("--emulate-parent-process=") {
            if parent.is_empty() {
                return Err(USAGE.to_string());
            }
            parent_proc = Some(parent.to_string());
            forwarded_flags.push(arg.clone());
        } else if arg == "--block-first-net-req" {
            block_first_net = true;
        } else if arg == "--stub-wintrust" {
            stub_wintrust = true;
            forwarded_flags.push(arg.clone());
        } else if let Some(mode_raw) = arg.strip_prefix("--driver-mode=") {
            let parsed = parse_driver_mode(mode_raw)
                .map_err(|_| format!("invalid --driver-mode={mode_raw}\n{USAGE}"))?;
            driver_mode = Some(parsed);
            forwarded_flags.push(arg.clone());
        } else if arg == "--trace-loader" {
            trace_loader = true;
            forwarded_flags.push(arg.clone());
        } else if arg == "--trace-symbols" {
            if trace_symbols || trace_module.is_some() {
                return Err(USAGE.to_string());
            }
            trace_symbols = true;
        } else if let Some(csv) = arg.strip_prefix("--trace-module=") {
            if trace_symbols || trace_module.is_some() || csv.is_empty() {
                return Err(USAGE.to_string());
            }
            trace_module = Some(csv.to_string());
        } else if arg.starts_with("--") {
            return Err(USAGE.to_string());
        } else {
            exe_path = Some(arg.clone());
        }
        idx += 1;
    }

    let Some(exe_path) = exe_path else {
        return Err(USAGE.to_string());
    };
    Ok(ParsedRunArgs {
        prefix_override,
        drive_specs,
        parent_proc,
        block_first_net,
        stub_wintrust,
        driver_mode,
        trace_symbols,
        trace_loader,
        trace_module,
        exe_path,
        forwarded_flags,
        guest_args,
    })
}

fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid` adalah fungsi glibc bebas argumen yang selalu aman dipanggil.
    unsafe { geteuid() }
}

/// resolve_ipc_root - Menentukan direktori akar IPC (`ThinPrefix` atau direktori sementara `FlatLegacy`).
///
/// # Parameters
/// - `env_ipc_root`: Nilai `WIN64_IPC_ROOT` yang diwariskan dari proses induk bila ada.
/// - `prefix_dir`: Path prefix absolut bila berjalan dalam mode `ThinPrefix`.
/// - `pid`: PID proses akar untuk isolasi mode `FlatLegacy`.
/// - `xdg_runtime_dir`: Nilai `XDG_RUNTIME_DIR` bila tersedia.
///
/// # Returns
/// Pasangan `(ipc_root_path, should_cleanup_on_exit)`.
/// prepare_dxvk_state_cache_windows_path - Membuat `<prefix>/drive_c/dxvk_cache` dan mengembalikan `C:\dxvk_cache`.
fn prepare_dxvk_state_cache_windows_path(prefix_root: &str) -> String {
    let host_dir = format!("{prefix_root}/drive_c/dxvk_cache");
    let _ = std::fs::create_dir_all(&host_dir);
    r"C:\dxvk_cache".to_string()
}

fn resolve_ipc_root(
    env_ipc_root: Option<&str>,
    prefix_dir: Option<&str>,
    pid: u32,
    xdg_runtime_dir: Option<&str>,
) -> (String, bool) {
    if let Some(inherited) = env_ipc_root.filter(|s| !s.is_empty()) {
        return (inherited.to_string(), false);
    }
    if let Some(pfx) = prefix_dir.filter(|s| !s.is_empty()) {
        let trimmed = pfx.trim_end_matches('/');
        return (format!("{trimmed}/.runtime-ipc"), false);
    }
    if let Some(xdg) = xdg_runtime_dir.filter(|s| !s.is_empty()) {
        let trimmed = xdg.trim_end_matches('/');
        return (format!("{trimmed}/win64-ipc-{pid}"), true);
    }
    (format!("/tmp/win64-ipc-{}-{pid}", current_euid()), true)
}

struct IpcTempDirGuard {
    path: Option<String>,
}

static EXIT_IPC_TEMP_DIR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn cleanup_ipc_temp_dir_on_exit() {
    backend::process::ipc_peer_server::cleanup_peer_socket_on_exit();
    if let Ok(mut guard) = EXIT_IPC_TEMP_DIR.lock()
        && let Some(dir) = guard.take()
    {
        let _ = std::fs::remove_dir_all(dir);
    }
}

impl Drop for IpcTempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.path.take() {
            if let Ok(mut guard) = EXIT_IPC_TEMP_DIR.lock()
                && guard.as_deref() == Some(dir.as_str())
            {
                *guard = None;
            }
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn quote_windows_arg(arg: &str, force_quote: bool, out: &mut String) {
    let needs_quote = force_quote || arg.is_empty() || arg.contains([' ', '\t', '"']);
    if !needs_quote {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn build_quoted_cmdline(exe_display: &str, guest_args: &[String]) -> String {
    let mut out = String::new();
    quote_windows_arg(exe_display, true, &mut out);
    for arg in guest_args {
        out.push(' ');
        quote_windows_arg(arg, false, &mut out);
    }
    out
}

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
            let parsed = parse_run_args(&args)?;
            let mut prefix_override = parsed.prefix_override;
            let drive_specs = parsed.drive_specs;
            let mut parent_proc = parsed.parent_proc;
            let mut block_first_net = parsed.block_first_net;
            let mut stub_wintrust = parsed.stub_wintrust;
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
            if parent_proc.is_none()
                && let Ok(env_parent) = std::env::var("WIN64_PARENT_PROCESS")
                && !env_parent.is_empty()
            {
                forwarded_flags.push(format!("--emulate-parent-process={env_parent}"));
                parent_proc = Some(env_parent);
            }
            if !block_first_net && std::env::var("BLOCK_FIRST_REQ").as_deref() == Ok("1") {
                block_first_net = true;
            }
            if !stub_wintrust && std::env::var("STUB_WINTRUST").as_deref() == Ok("1") {
                stub_wintrust = true;
                forwarded_flags.push("--stub-wintrust".to_string());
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
                    let drive_c_prefix = format!("{pfx_str}/drive_c");
                    let inside_drive_c = parent_abs == drive_c_prefix
                        || parent_abs.starts_with(&format!("{drive_c_prefix}/"));
                    if !inside_drive_c {
                        let _ = map.add_drive(DriveLetter::D, parent_abs.as_bytes());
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
                    let win_cache_dir = prepare_dxvk_state_cache_windows_path(&pfx_str);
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
            };
            let env_ipc = std::env::var("WIN64_IPC_ROOT").ok();
            let env_xdg = std::env::var("XDG_RUNTIME_DIR").ok();
            let pfx_arg = if prefix_mode == PrefixMode::ThinPrefix {
                Some(prefix_dir.as_str())
            } else {
                None
            };
            let (ipc_root, should_cleanup_ipc) = resolve_ipc_root(
                env_ipc.as_deref(),
                pfx_arg,
                std::process::id(),
                env_xdg.as_deref(),
            );
            if should_cleanup_ipc
                && let Ok(mut guard) = EXIT_IPC_TEMP_DIR.lock()
            {
                *guard = Some(ipc_root.clone());
            }
            linux_host::ipc::namespace::set_exit_cleanup_hook(cleanup_ipc_temp_dir_on_exit);
            let _ipc_cleanup_guard = IpcTempDirGuard {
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

            let env_guest_cmdline = std::env::var("WIN64_GUEST_CMDLINE_UTF8")
                .ok()
                .filter(|s| !s.is_empty());
            let guest_cmdline_owned = env_guest_cmdline.or_else(|| {
                if guest_args.is_empty() {
                    None
                } else {
                    Some(build_quoted_cmdline(&exe_abs_str, &guest_args))
                }
            });

            backend::process::spawner::set_forwarded_runner_args(forwarded_flags);

            let bytes =
                std::fs::read(&path).map_err(|err| format!("failed to read {path}: {err}"))?;
            backend::process::exe_icon::init_from_main_exe(&path, &bytes);
            let extras = [
                BuiltinRegistration {
                    name: "user32.dll",
                    handle: user32_api::BUILTIN_USER32_HANDLE,
                    resolver: user32_api::resolve_user32_symbol,
                },
                BuiltinRegistration {
                    name: "gdi32.dll",
                    handle: gdi32_api::BUILTIN_GDI32_HANDLE,
                    resolver: gdi32_api::resolve_gdi32_symbol,
                },
                BuiltinRegistration {
                    name: "vulkan-1.dll",
                    handle: backend::vulkan::bridge::BUILTIN_VULKAN1_HANDLE,
                    resolver: backend::vulkan::bridge::resolve_vulkan1_symbol,
                },
                BuiltinRegistration {
                    name: "winhttp.dll",
                    handle: winhttp_api::BUILTIN_WINHTTP_HANDLE,
                    resolver: winhttp_api::resolve_winhttp_symbol,
                },
                BuiltinRegistration {
                    name: "ole32.dll",
                    handle: ole_com_api::BUILTIN_OLE32_HANDLE,
                    resolver: ole_com_api::resolve_ole32_symbol,
                },
                BuiltinRegistration {
                    name: "oleaut32.dll",
                    handle: ole_com_api::BUILTIN_OLEAUT32_HANDLE,
                    resolver: ole_com_api::resolve_oleaut32_symbol,
                },
                BuiltinRegistration {
                    name: "xinput1_4.dll",
                    handle: win32::input_api::xinput::BUILTIN_XINPUT_HANDLE,
                    resolver: win32::input_api::xinput::resolve_xinput_symbol,
                },
                BuiltinRegistration {
                    name: "xinput1_3.dll",
                    handle: win32::input_api::xinput::BUILTIN_XINPUT_HANDLE,
                    resolver: win32::input_api::xinput::resolve_xinput_symbol,
                },
                BuiltinRegistration {
                    name: "xinput9_1_0.dll",
                    handle: win32::input_api::xinput::BUILTIN_XINPUT_HANDLE,
                    resolver: win32::input_api::xinput::resolve_xinput_symbol,
                },
                BuiltinRegistration {
                    name: "dinput8.dll",
                    handle: win32::input_api::dinput8::BUILTIN_DINPUT8_HANDLE,
                    resolver: win32::input_api::dinput8::resolve_dinput8_symbol,
                },
                BuiltinRegistration {
                    name: "hid.dll",
                    handle: win32::input_api::hid::BUILTIN_HID_HANDLE,
                    resolver: win32::input_api::hid::resolve_hid_symbol,
                },
                BuiltinRegistration {
                    name: "setupapi.dll",
                    handle: win32::input_api::setupapi_hid::BUILTIN_SETUPAPI_HANDLE,
                    resolver: win32::input_api::setupapi_hid::resolve_setupapi_symbol,
                },
            ];
            let inherited_ntsync_fd = std::env::var("WIN64_NTSYNC_DEVICE_FD")
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|&fd| fd >= 0)
                .map(FileDescriptor::from_raw);
            let inherited_handles = std::env::var("WIN64_INHERITED_HANDLES")
                .ok()
                .map(|s| linux_host::ipc::handle_passing::parse_inherited_handles(&s))
                .unwrap_or_default();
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
                main_exe_host_path: Some(exe_abs_str.as_bytes()),
                guest_command_line: guest_cmdline_owned.as_deref(),
                ipc_root_dir: Some(ipc_root.as_bytes()),
                inherited_ntsync_fd,
                inherited_handles: &inherited_handles,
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

#[cfg(test)]
mod tests {
    use super::{parse_run_args, resolve_ipc_root};

    #[test]
    fn runner_cli_splits_runner_flags_and_guest_args_after_exe_or_double_dash() {
        let args = vec![
            "run".to_string(),
            "--prefix=/tmp/pfx".to_string(),
            "--".to_string(),
            "D:\\App\\browser.exe".to_string(),
            "--type=renderer".to_string(),
            "--zfb-channel=pipe 1".to_string(),
        ];
        let parsed = match parse_run_args(&args) {
            Ok(p) => p,
            Err(err) => panic!("parse_run_args with -- failed: {err}"),
        };
        assert_eq!(parsed.exe_path, "D:\\App\\browser.exe");
        assert_eq!(parsed.prefix_override.as_deref(), Some("/tmp/pfx"));
        assert_eq!(
            parsed.guest_args,
            vec!["--type=renderer".to_string(), "--zfb-channel=pipe 1".to_string()]
        );

        let args_no_sep = vec![
            "run".to_string(),
            "--prefix=/tmp/pfx".to_string(),
            "app.exe".to_string(),
            "--no-sandbox".to_string(),
            "--flag=1".to_string(),
        ];
        let parsed2 = match parse_run_args(&args_no_sep) {
            Ok(p) => p,
            Err(err) => panic!("parse_run_args without -- failed: {err}"),
        };
        assert_eq!(parsed2.exe_path, "app.exe");
        assert_eq!(
            parsed2.guest_args,
            vec!["--no-sandbox".to_string(), "--flag=1".to_string()]
        );
    }

    #[test]
    fn resolve_ipc_root_uses_prefix_or_temp_dir_never_exe_parent() {
        let (thin, cleanup_thin) = resolve_ipc_root(None, Some("/tmp/my_pfx"), 4242, Some("/run/user/1000"));
        assert_eq!(thin, "/tmp/my_pfx/.runtime-ipc");
        assert!(!cleanup_thin);

        let (inherited, cleanup_inh) = resolve_ipc_root(Some("/tmp/parent_ipc"), Some("/tmp/other"), 4242, Some("/run/user/1000"));
        assert_eq!(inherited, "/tmp/parent_ipc");
        assert!(!cleanup_inh);

        let (flat_xdg, cleanup_xdg) = resolve_ipc_root(None, None, 4242, Some("/run/user/1000"));
        assert_eq!(flat_xdg, "/run/user/1000/win64-ipc-4242");
        assert!(cleanup_xdg);

        let (flat_tmp, cleanup_tmp) = resolve_ipc_root(None, None, 4242, None);
        assert!(flat_tmp.starts_with("/tmp/win64-ipc-") && flat_tmp.ends_with("-4242"));
        assert!(cleanup_tmp);
    }

    #[test]
    fn build_quoted_cmdline_escapes_embedded_quotes_and_trailing_backslashes() {
        let out = super::build_quoted_cmdline(
            "D:\\App\\app.exe",
            &[
                "--zfb-channel=\"a b\"".to_string(),
                "C:\\dir with space\\".to_string(),
            ],
        );
        assert_eq!(
            out,
            "\"D:\\App\\app.exe\" \"--zfb-channel=\\\"a b\\\"\" \"C:\\dir with space\\\\\""
        );
    }

    #[test]
    fn parse_run_args_does_not_forward_block_first_net_req_to_children() {
        let args = vec![
            "run".to_string(),
            "--prefix=/tmp/pfx".to_string(),
            "--block-first-net-req".to_string(),
            "--stub-wintrust".to_string(),
            "--".to_string(),
            "app.exe".to_string(),
        ];
        let parsed = match parse_run_args(&args) {
            Ok(p) => p,
            Err(err) => panic!("parse_run_args failed: {err}"),
        };
        assert!(parsed.block_first_net);
        assert!(
            !parsed.forwarded_flags.iter().any(|f| f == "--block-first-net-req"),
            "child processes must not inherit --block-first-net-req: {:?}",
            parsed.forwarded_flags
        );
        assert!(parsed.forwarded_flags.iter().any(|f| f == "--stub-wintrust"));
    }

    #[test]
    fn dxvk_state_cache_uses_windows_drive_c_path_and_creates_host_dir() {
        let tmp = std::env::temp_dir().join(format!(
            "win64_dxvk_cache_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let pfx = tmp.to_string_lossy().to_string();
        let win_path = super::prepare_dxvk_state_cache_windows_path(&pfx);
        assert_eq!(win_path, r"C:\dxvk_cache");
        assert!(tmp.join("drive_c").join("dxvk_cache").is_dir());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
