// Copyright (c) budicuy by dolphin developer 2026
//! Parser argumen CLI `run`/`inspect`, quoting command line Windows, dan direktori IPC sementara.


use crate::backend;

use windows_runtime::core::compat_config::{
    DriverMode, parse_drive_spec, parse_driver_mode,
};
use windows_runtime::core::path::DriveLetter;

const USAGE: &str = "usage: dolphin-shadow <inspect <file> | [run] [PROFILE=<id|path>] [PREFIX=<dir>] [--profile=<id|path>] [--no-profile] [--prefix=<dir>] [--drive=<L>=<path>] [--use-steam-shim] [--steam-shim-path=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--compat-builtin-dos-stub] [--driver-mode=safe|host] [--trace-loader] [--trace-symbols | --trace-module=<csv>] [--] <exe> [guest-args...] | --wayland-check>\n";


pub(crate) struct ParsedRunArgs {
    pub(crate) prefix_override: Option<String>,
    pub(crate) drive_specs: Vec<(DriveLetter, String)>,
    pub(crate) use_steam_shim: bool,
    pub(crate) steam_shim_path: Option<String>,
    pub(crate) parent_proc: Option<String>,
    pub(crate) block_first_net: bool,
    pub(crate) stub_wintrust: bool,
    pub(crate) compat_builtin_dos_stub: bool,
    pub(crate) driver_mode: Option<DriverMode>,
    pub(crate) trace_symbols: bool,
    pub(crate) trace_loader: bool,
    pub(crate) trace_module: Option<String>,
    pub(crate) exe_path: String,
    pub(crate) forwarded_flags: Vec<String>,
    pub(crate) guest_args: Vec<String>,
}

pub(crate) fn parse_run_args(args: &[String]) -> Result<ParsedRunArgs, String> {
    let mut prefix_override: Option<String> = None;
    let mut drive_specs: Vec<(DriveLetter, String)> = Vec::new();
    let mut use_steam_shim = false;
    let mut steam_shim_path: Option<String> = None;
    let mut parent_proc: Option<String> = None;
    let mut block_first_net = false;
    let mut stub_wintrust = false;
    let mut compat_builtin_dos_stub = false;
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
        } else if arg == "--use-steam-shim" {
            use_steam_shim = true;
        } else if let Some(shim_p) = arg.strip_prefix("--steam-shim-path=") {
            if shim_p.is_empty() {
                return Err(USAGE.to_string());
            }
            steam_shim_path = Some(shim_p.to_string());
        } else if let Some(parent) = arg.strip_prefix("--emulate-parent-process=") {
            if parent.is_empty() {
                return Err(USAGE.to_string());
            }
            parent_proc = Some(parent.to_string());
        } else if arg == "--block-first-net-req" {
            block_first_net = true;
        } else if arg == "--stub-wintrust" {
            stub_wintrust = true;
            forwarded_flags.push(arg.clone());
        } else if arg == "--compat-builtin-dos-stub" {
            compat_builtin_dos_stub = true;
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
            forwarded_flags.push(arg.clone());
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
        use_steam_shim,
        steam_shim_path,
        parent_proc,
        block_first_net,
        stub_wintrust,
        compat_builtin_dos_stub,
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
pub(crate) fn prepare_dxvk_state_cache_windows_path(prefix_root: &str) -> String {
    let host_dir = format!("{prefix_root}/drive_c/dxvk_cache");
    let _ = std::fs::create_dir_all(&host_dir);
    r"C:\dxvk_cache".to_string()
}

pub(crate) fn resolve_ipc_root(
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

pub(crate) struct IpcTempDirGuard {
    pub(crate) path: Option<String>,
}

pub(crate) static EXIT_IPC_TEMP_DIR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub(crate) fn cleanup_ipc_temp_dir_on_exit() {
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

pub(crate) fn build_quoted_cmdline(exe_display: &str, guest_args: &[String]) -> String {
    let mut out = String::new();
    quote_windows_arg(exe_display, true, &mut out);
    for arg in guest_args {
        out.push(' ');
        quote_windows_arg(arg, false, &mut out);
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SteamShimLaunchPlan {
    pub(crate) shim_prefix_dest: String,
    pub(crate) guest_cmdline: String,
    pub(crate) one_hop_child_args: Vec<String>,
    pub(crate) strip_block_first_env_for_children: bool,
}

pub(crate) fn build_steam_shim_launch_plan(
    prefix_dir: &str,
    game_dos_path: &str,
    guest_args: &[String],
    block_first_net: bool,
) -> SteamShimLaunchPlan {
    let trimmed = prefix_dir.trim_end_matches('/');
    let shim_prefix_dest = format!("{trimmed}/drive_c/windows/system32/steam.exe");
    let mut guest_cmdline = String::new();
    quote_windows_arg(r"C:\windows\system32\steam.exe", true, &mut guest_cmdline);
    guest_cmdline.push(' ');
    quote_windows_arg(game_dos_path, true, &mut guest_cmdline);
    for a in guest_args {
        guest_cmdline.push(' ');
        quote_windows_arg(a, false, &mut guest_cmdline);
    }
    let one_hop_child_args = if block_first_net {
        vec!["--block-first-net-req".to_string()]
    } else {
        Vec::new()
    };
    SteamShimLaunchPlan {
        shim_prefix_dest,
        guest_cmdline,
        one_hop_child_args,
        strip_block_first_env_for_children: block_first_net,
    }
}

/// resolve_auto_drive_d_flag - Menentukan mapping otomatis `D:` dan flag `--drive=D=...` untuk child `.exe`.
///
/// Ketika pengguna meluncurkan executable di luar `prefix/drive_c` tanpa flag `--drive=D=...`,
/// direktori induk executable dipetakan ke `D:` dan wajib diteruskan ke proses anak (mis. CEF
/// `ZFGameBrowser.exe` di subdirektori `Plugins/x86_64/`) agar `D:` tidak di-remap ke subdirektori anak.
pub(crate) fn resolve_auto_drive_d_flag(
    has_d: bool,
    exe_parent_abs: &str,
    prefix_dir: &str,
) -> Option<(String, String)> {
    if has_d || exe_parent_abs.is_empty() {
        return None;
    }
    let trimmed_pfx = prefix_dir.trim_end_matches('/');
    let drive_c_prefix = format!("{trimmed_pfx}/drive_c");
    let inside_drive_c = exe_parent_abs == drive_c_prefix
        || exe_parent_abs.starts_with(&format!("{drive_c_prefix}/"));
    if inside_drive_c {
        return None;
    }
    Some((
        exe_parent_abs.to_string(),
        format!("--drive=D={exe_parent_abs}"),
    ))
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

    #[test]
    fn cli_parses_compat_builtin_dos_stub_and_forwards_it() {
        let args = vec![
            "run".to_string(),
            "--compat-builtin-dos-stub".to_string(),
            "--".to_string(),
            "app.exe".to_string(),
        ];
        let parsed = match parse_run_args(&args) {
            Ok(p) => p,
            Err(err) => panic!("parse_run_args failed: {err}"),
        };
        assert!(parsed.compat_builtin_dos_stub);
        assert!(parsed.forwarded_flags.iter().any(|f| f == "--compat-builtin-dos-stub"));
    }

    #[test]
    fn parse_run_args_use_steam_shim_is_not_forwarded_and_strips_emulate_parent() {
        let args = vec![
            "run".to_string(),
            "--prefix=/tmp/pfx".to_string(),
            "--use-steam-shim".to_string(),
            "--emulate-parent-process=steam.exe".to_string(),
            "--".to_string(),
            "game.exe".to_string(),
        ];
        let parsed = match parse_run_args(&args) {
            Ok(p) => p,
            Err(err) => panic!("parse_run_args failed: {err}"),
        };
        assert!(parsed.use_steam_shim);
        assert!(!parsed.forwarded_flags.iter().any(|f| f == "--use-steam-shim"));
        assert!(!parsed.forwarded_flags.iter().any(|f| f.starts_with("--emulate-parent-process=")));
    }

    #[test]
    fn build_steam_shim_launch_plan_computes_dos_cmdline_and_one_hop_block_flag() {
        let plan = super::build_steam_shim_launch_plan(
            "/tmp/pfx",
            r"D:\Game.exe",
            &["-force-d3d11".to_string()],
            true,
        );
        assert_eq!(plan.shim_prefix_dest, "/tmp/pfx/drive_c/windows/system32/steam.exe");
        assert_eq!(
            plan.guest_cmdline,
            "\"C:\\windows\\system32\\steam.exe\" \"D:\\Game.exe\" -force-d3d11"
        );
        assert_eq!(plan.one_hop_child_args, vec!["--block-first-net-req".to_string()]);
        assert!(plan.strip_block_first_env_for_children);
    }

    #[test]
    fn steam_shim_plan_forwards_block_first_net_one_hop_and_strips_emulate_parent() {
        let args = vec![
            "run".to_string(),
            "--prefix=/tmp/pfx".to_string(),
            "--use-steam-shim".to_string(),
            "--block-first-net-req".to_string(),
            "--emulate-parent-process=steam.exe".to_string(),
            "--stub-wintrust".to_string(),
            "--".to_string(),
            "D:\\Game\\game.exe".to_string(),
            "-force-d3d11".to_string(),
        ];
        let parsed = match parse_run_args(&args) {
            Ok(p) => p,
            Err(err) => panic!("parse_run_args failed: {err}"),
        };
        assert!(parsed.use_steam_shim);
        assert!(parsed.block_first_net);
        assert!(!parsed
            .forwarded_flags
            .iter()
            .any(|f| f.starts_with("--emulate-parent-process")));
        assert!(!parsed
            .forwarded_flags
            .iter()
            .any(|f| f == "--block-first-net-req"));
        assert!(parsed.forwarded_flags.iter().any(|f| f == "--stub-wintrust"));

        let plan = super::build_steam_shim_launch_plan(
            "/tmp/pfx",
            &parsed.exe_path,
            &parsed.guest_args,
            parsed.block_first_net,
        );
        assert_eq!(plan.one_hop_child_args, vec!["--block-first-net-req".to_string()]);
        assert!(plan.strip_block_first_env_for_children);
    }

    #[test]
    fn resolve_auto_drive_d_forwards_flag_for_external_exe_and_skips_explicit_or_drive_c() {
        assert_eq!(
            super::resolve_auto_drive_d_flag(false, "/mnt/SSD_Data/GAME/HSR", "/tmp/pfx"),
            Some((
                "/mnt/SSD_Data/GAME/HSR".to_string(),
                "--drive=D=/mnt/SSD_Data/GAME/HSR".to_string(),
            ))
        );
        assert_eq!(
            super::resolve_auto_drive_d_flag(true, "/mnt/SSD_Data/GAME/HSR", "/tmp/pfx"),
            None
        );
        assert_eq!(
            super::resolve_auto_drive_d_flag(false, "/tmp/pfx/drive_c/windows/system32", "/tmp/pfx"),
            None
        );
        assert_eq!(
            super::resolve_auto_drive_d_flag(false, "/tmp/pfx/drive_c", "/tmp/pfx"),
            None
        );
    }
}
