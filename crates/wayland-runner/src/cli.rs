// Copyright (c) budicuy by dolphin developer 2026
//! Parser argumen CLI `run`/`inspect`, quoting command line Windows, dan direktori IPC sementara.


use crate::backend;

use windows_runtime::core::compat_config::{
    DriverMode, parse_drive_spec, parse_driver_mode,
};
use windows_runtime::core::path::DriveLetter;

const USAGE: &str = "usage: dolphin-shadow <doctor | inspect <file> | [run] [PROFILE=<id|path>] [PREFIX=<dir>] [GPU=<spec>] [--profile=<id|path>] [--no-profile] [--prefix=<dir>] [--gpu=<spec>] [--drive=<L>=<path>] [--use-steam-shim] [--steam-shim-path=<path>] [--emulate-parent-process=<name>] [--block-first-net-req] [--stub-wintrust] [--compat-builtin-dos-stub] [--driver-mode=safe|host] [--trace-loader] [--trace-symbols | --trace-module=<csv>] [--] <exe> [guest-args...] | --wayland-check>\n";


pub(crate) struct ParsedRunArgs {
    pub(crate) profile_spec: Option<String>,
    pub(crate) no_profile: bool,
    pub(crate) prefix_override: Option<String>,
    pub(crate) gpu_spec: Option<String>,
    pub(crate) drive_specs: Vec<(DriveLetter, String)>,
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
    pub(crate) driver_mode: Option<DriverMode>,
    pub(crate) driver_service: Option<String>,
    pub(crate) trace_symbols: bool,
    pub(crate) trace_loader: bool,
    pub(crate) trace_module: Option<String>,
    pub(crate) exe_path: String,
    pub(crate) forwarded_flags: Vec<String>,
    pub(crate) guest_args: Vec<String>,
}

pub(crate) fn parse_run_args(args: &[String]) -> Result<ParsedRunArgs, String> {
    let mut profile_spec: Option<String> = None;
    let mut no_profile = false;
    let mut prefix_override: Option<String> = None;
    let mut gpu_spec: Option<String> = None;
    let mut drive_specs: Vec<(DriveLetter, String)> = Vec::new();
    let mut use_steam_shim = false;
    let mut steam_shim_path: Option<String> = None;
    let mut parent_proc: Option<String> = None;
    let mut block_first_net = false;
    let mut stub_wintrust = false;
    let mut compat_builtin_dos_stub = false;
    let mut elevated_token = false;
    let mut disabled_exes: Vec<String> = Vec::new();
    let mut system32_override_dlls: Vec<String> = Vec::new();
    let mut virtual_files: Vec<String> = Vec::new();
    let mut driver_mode: Option<DriverMode> = None;
    let mut driver_service: Option<String> = None;
    let mut trace_symbols = false;
    let mut trace_loader = false;
    let mut trace_module: Option<String> = None;
    let mut exe_path: Option<String> = None;
    let mut forwarded_flags: Vec<String> = Vec::new();
    let mut guest_args: Vec<String> = Vec::new();
    let mut after_double_dash = false;

    let mut idx = if args.first().map(String::as_str) == Some("run") {
        1usize
    } else {
        0usize
    };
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
        } else if let Some(prof) = arg
            .strip_prefix("PROFILE=")
            .or_else(|| arg.strip_prefix("--profile="))
        {
            if prof.is_empty() || profile_spec.is_some() {
                return Err(USAGE.to_string());
            }
            profile_spec = Some(prof.to_string());
        } else if arg == "--no-profile" {
            no_profile = true;
        } else if let Some(prefix) = arg
            .strip_prefix("PREFIX=")
            .or_else(|| arg.strip_prefix("--prefix="))
        {
            if prefix.is_empty() || prefix_override.is_some() {
                return Err(USAGE.to_string());
            }
            prefix_override = Some(prefix.to_string());
            forwarded_flags.push(format!("--prefix={prefix}"));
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
        } else if let Some(gpu) = arg
            .strip_prefix("GPU=")
            .or_else(|| arg.strip_prefix("--gpu="))
        {
            if gpu.trim().is_empty() || gpu_spec.is_some() {
                return Err(USAGE.to_string());
            }
            gpu_spec = Some(gpu.trim().to_string());
            forwarded_flags.push(format!("--gpu={}", gpu.trim()));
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
        } else if arg == "--elevated-token" {
            elevated_token = true;
            forwarded_flags.push(arg.clone());
        } else if let Some(csv) = arg.strip_prefix("--disable-exe=") {
            for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                disabled_exes.push(item.to_string());
            }
            forwarded_flags.push(arg.clone());
        } else if let Some(csv) = arg.strip_prefix("--system32-override=") {
            for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                system32_override_dlls.push(item.to_string());
            }
            forwarded_flags.push(arg.clone());
        } else if let Some(csv) = arg.strip_prefix("--virtual-file=") {
            for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                virtual_files.push(item.to_string());
            }
            forwarded_flags.push(arg.clone());
        } else if let Some(mode_raw) = arg.strip_prefix("--driver-mode=") {
            let parsed = parse_driver_mode(mode_raw)
                .map_err(|_| format!("invalid --driver-mode={mode_raw}\n{USAGE}"))?;
            driver_mode = Some(parsed);
            forwarded_flags.push(arg.clone());
        } else if let Some(svc_raw) = arg.strip_prefix("--driver-service=") {
            if svc_raw.is_empty() {
                return Err(USAGE.to_string());
            }
            driver_service = Some(svc_raw.to_string());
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
        profile_spec,
        no_profile,
        prefix_override,
        gpu_spec,
        drive_specs,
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
        driver_service,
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
    // Deteksi layout standar Unreal Engine (`<root>/<Project>/Binaries/Win64` dengan `<root>/Engine`)
    // agar path relatif `../../../Engine` & `../../../<Project>` tetap dapat diakses pada drive `D:`.
    let mut d_root = exe_parent_abs.to_string();
    let p = std::path::Path::new(exe_parent_abs);
    if let (Some(leaf), Some(bin_dir)) = (p.file_name(), p.parent())
        && leaf.to_string_lossy().eq_ignore_ascii_case("Win64")
        && bin_dir
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Binaries"))
        && let Some(project_dir) = bin_dir.parent()
        && let Some(game_root) = project_dir.parent()
        && game_root.join("Engine").is_dir()
    {
        d_root = game_root.to_string_lossy().to_string();
    }
    Some((d_root.clone(), format!("--drive=D={d_root}")))
}

/// resolve_prefix_path - Menyelesaikan path prefix dari CLI, env Proton/runner, atau default XDG `ThinPrefix`.
///
/// # Parameters
/// - `cli_prefix`: Nilai `--prefix=` / `PREFIX=`.
/// - `win64_prefix`: Nilai env `WIN64_PREFIX`.
/// - `wineprefix`: Nilai env `WINEPREFIX`.
/// - `steam_compat_data_path`: Nilai env `STEAM_COMPAT_DATA_PATH` (menjadi `<dir>/pfx`).
/// - `needs_default_thin_prefix`: `true` bila profil atau `steam.exe` shim aktif.
/// - `profile_id`: ID profil aktif untuk subdirektori default prefix.
/// - `xdg_data_home`: Nilai env `XDG_DATA_HOME`.
/// - `home`: Nilai env `HOME` sebagai fallback `${HOME}/.local/share`.
///
/// # Returns
/// `Some(path)` untuk mode `ThinPrefix`, atau `None` untuk mempertahankan `FlatLegacy`.
pub(crate) fn resolve_prefix_path(
    cli_prefix: Option<&str>,
    win64_prefix: Option<&str>,
    wineprefix: Option<&str>,
    steam_compat_data_path: Option<&str>,
    needs_default_thin_prefix: bool,
    profile_id: Option<&str>,
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> Option<String> {
    if let Some(p) = cli_prefix.filter(|s| !s.is_empty()) {
        return Some(p.to_string());
    }
    if let Some(p) = win64_prefix.filter(|s| !s.is_empty()) {
        return Some(p.to_string());
    }
    if let Some(p) = wineprefix.filter(|s| !s.is_empty()) {
        return Some(p.to_string());
    }
    if let Some(compat) = steam_compat_data_path.filter(|s| !s.is_empty()) {
        let trimmed = compat.trim_end_matches('/');
        return Some(format!("{trimmed}/pfx"));
    }
    if !needs_default_thin_prefix {
        return None;
    }
    let name = profile_id.filter(|s| !s.is_empty()).unwrap_or("default");
    if let Some(xdg) = xdg_data_home.filter(|s| !s.is_empty()) {
        let trimmed = xdg.trim_end_matches('/');
        return Some(format!("{trimmed}/dolphin-shadow/prefixes/{name}"));
    }
    if let Some(h) = home.filter(|s| !s.is_empty()) {
        let trimmed = h.trim_end_matches('/');
        return Some(format!(
            "{trimmed}/.local/share/dolphin-shadow/prefixes/{name}"
        ));
    }
    None
}

/// merge_default_guest_args - Menggabungkan argumen pengguna dengan `default_args` profil tanpa duplikasi.
///
/// # Parameters
/// - `profile_default_args`: Daftar argumen bawaan dari file profil.
/// - `user_guest_args`: Argumen guest eksplisit dari command line pengguna.
///
/// # Returns
/// Vec baru berisi seluruh `user_guest_args`, diikuti argumen default yang belum ada (case-insensitive ASCII).
pub(crate) fn merge_default_guest_args(
    profile_default_args: &[String],
    user_guest_args: &[String],
) -> Vec<String> {
    let mut out = user_guest_args.to_vec();
    for def_arg in profile_default_args {
        if !out.iter().any(|u| u.eq_ignore_ascii_case(def_arg)) {
            out.push(def_arg.clone());
        }
    }
    out
}

/// resolve_steam_shim_candidates - Menyusun urutan kandidat path file `steam.exe` shim.
///
/// # Parameters
/// - `explicit_path`: Path dari `--steam-shim-path=` atau `WIN64_STEAM_SHIM_PATH`.
/// - `runner_exe_dir`: Direktori induk binary runner aktif.
/// - `prefix_dest`: Lokasi tujuan `<prefix>/drive_c/windows/system32/steam.exe`.
///
/// # Returns
/// Daftar kandidat `PathBuf` berurutan dari prioritas tertinggi hingga fallback CWD.
pub(crate) fn resolve_steam_shim_candidates(
    explicit_path: Option<&str>,
    runner_exe_dir: Option<&std::path::Path>,
    prefix_dest: &str,
) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Some(explicit) = explicit_path.filter(|s| !s.is_empty()) {
        out.push(std::path::PathBuf::from(explicit));
    }
    if let Some(exe_dir) = runner_exe_dir {
        out.push(exe_dir.join("steam.exe"));
        if let Some(repo_root) = exe_dir.parent().and_then(|p| p.parent()) {
            out.push(repo_root.join("tools").join("steam-shim").join("build").join("steam.exe"));
        }
    }
    out.push(std::path::PathBuf::from(prefix_dest));
    out.push(std::path::PathBuf::from("tools/steam-shim/build/steam.exe"));
    out
}

/// CliCommand - Hasil klasifikasi tingkat atas argumen CLI runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CliCommand {
    /// Menampilkan teks bantuan penggunaan lalu keluar dengan status 0.
    Help,
    /// Menjalankan pemeriksaan diagnostik lingkungan Linux modern.
    Doctor,
    /// Menjalankan pemeriksaan konektivitas Wayland.
    WaylandCheck,
    /// Menginspeksi simbol import executable target.
    Inspect(String),
    /// Menjalankan executable target (subcommand `run` maupun direct-run).
    Run,
}

/// classify_cli_command - Mengklasifikasikan perintah CLI tanpa membiarkan salah aritas jatuh ke `Run`.
///
/// # Parameters
/// - `args`: Seluruh argumen CLI setelah `argv[0]`.
///
/// # Returns
/// `Ok(CliCommand)` untuk perintah valid.
///
/// # Errors
/// Mengembalikan `USAGE` jika `args` kosong atau jumlah argumen `inspect`/`--help`/`-h`/`--wayland-check` salah.
pub(crate) fn classify_cli_command(args: &[String]) -> Result<CliCommand, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(USAGE.to_string());
    };
    match cmd {
        "--help" | "-h" => {
            if args.len() == 1 {
                Ok(CliCommand::Help)
            } else {
                Err(USAGE.to_string())
            }
        }
        "doctor" | "--doctor" => {
            if args.len() == 1 {
                Ok(CliCommand::Doctor)
            } else {
                Err(USAGE.to_string())
            }
        }
        "--wayland-check" => {
            if args.len() == 1 {
                Ok(CliCommand::WaylandCheck)
            } else {
                Err(USAGE.to_string())
            }
        }
        "inspect" => {
            if args.len() == 2 {
                Ok(CliCommand::Inspect(args[1].clone()))
            } else {
                Err(USAGE.to_string())
            }
        }
        _ => Ok(CliCommand::Run),
    }
}

/// resolve_env_profile_spec - Memvalidasi nilai env `PROFILE` tanpa diam-diam jatuh ke `match_exe`.
///
/// # Parameters
/// - `var`: Hasil `std::env::var("PROFILE")`.
///
/// # Returns
/// `Ok(None)` hanya bila `VarError::NotPresent`; `Ok(Some(val))` bila terisi non-kosong.
///
/// # Errors
/// Mengembalikan pesan error jelas bila `PROFILE` kosong/whitespace atau bukan UTF-8 valid.
pub(crate) fn resolve_env_profile_spec(
    var: Result<String, std::env::VarError>,
) -> Result<Option<String>, String> {
    match var {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("PROFILE environment variable must be valid UTF-8".to_string())
        }
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err("PROFILE must not be empty".to_string())
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
    }
}

/// set_canonical_prefix_flag - Mengganti atau menambahkan `--prefix=<abs>` agar child PE tidak bergantung CWD.
///
/// # Parameters
/// - `forwarded_flags`: Daftar flag yang akan diteruskan ke child PE.
/// - `canonical_prefix`: Path prefix absolut hasil kanonisasi.
pub(crate) fn set_canonical_prefix_flag(
    forwarded_flags: &mut Vec<String>,
    canonical_prefix: &str,
) {
    forwarded_flags.retain(|f| !f.starts_with("--prefix="));
    forwarded_flags.push(format!("--prefix={canonical_prefix}"));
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

    #[test]
    fn cli_direct_run_parses_profile_prefix_kv_and_preserves_exe_with_equals() {
        let args = vec![
            "PROFILE=demo".to_string(),
            "PREFIX=/tmp/p".to_string(),
            "Game.exe".to_string(),
            "-w".to_string(),
        ];
        let parsed = match parse_run_args(&args) {
            Ok(p) => p,
            Err(err) => panic!("direct-run parse failed: {err}"),
        };
        assert_eq!(parsed.profile_spec.as_deref(), Some("demo"));
        assert_eq!(parsed.prefix_override.as_deref(), Some("/tmp/p"));
        assert_eq!(parsed.exe_path, "Game.exe");
        assert_eq!(parsed.guest_args, vec!["-w".to_string()]);
        assert!(parsed.forwarded_flags.iter().any(|f| f == "--prefix=/tmp/p"));
        assert!(!parsed.forwarded_flags.iter().any(|f| f.starts_with("PROFILE=")));

        let exe_eq = vec!["/games/Game=1.exe".to_string(), "-a".to_string()];
        let parsed_eq = match parse_run_args(&exe_eq) {
            Ok(p) => p,
            Err(err) => panic!("exe with = parse failed: {err}"),
        };
        assert_eq!(parsed_eq.exe_path, "/games/Game=1.exe");
        assert_eq!(parsed_eq.guest_args, vec!["-a".to_string()]);
        assert_eq!(parsed_eq.profile_spec, None);

        let after_dd = vec!["--".to_string(), "PROFILE=not_a_flag.exe".to_string()];
        let parsed_dd = match parse_run_args(&after_dd) {
            Ok(p) => p,
            Err(err) => panic!("after -- parse failed: {err}"),
        };
        assert_eq!(parsed_dd.exe_path, "PROFILE=not_a_flag.exe");
        assert_eq!(parsed_dd.profile_spec, None);

        assert!(parse_run_args(&["PROFILE=".to_string()]).is_err());
        assert!(parse_run_args(&["PREFIX=".to_string()]).is_err());

        let no_prof = vec![
            "run".to_string(),
            "--no-profile".to_string(),
            "--profile=demo".to_string(),
            "Game.exe".to_string(),
        ];
        let parsed_np = match parse_run_args(&no_prof) {
            Ok(p) => p,
            Err(err) => panic!("no-profile parse failed: {err}"),
        };
        assert!(parsed_np.no_profile);
        assert_eq!(parsed_np.profile_spec.as_deref(), Some("demo"));
        assert!(!parsed_np.forwarded_flags.iter().any(|f| f == "--no-profile"));
        assert!(!parsed_np.forwarded_flags.iter().any(|f| f.starts_with("--profile=")));
    }

    #[test]
    fn cli_resolve_prefix_path_supports_proton_envs_default_thin_and_preserves_flat_legacy() {
        assert_eq!(
            super::resolve_prefix_path(
                Some("/cli"),
                Some("/win64"),
                Some("/wine"),
                Some("/compat"),
                true,
                Some("demo"),
                Some("/xdg"),
                Some("/home/u"),
            )
            .as_deref(),
            Some("/cli")
        );
        assert_eq!(
            super::resolve_prefix_path(
                None,
                Some("/win64"),
                Some("/wine"),
                Some("/compat"),
                false,
                None,
                None,
                None,
            )
            .as_deref(),
            Some("/win64")
        );
        assert_eq!(
            super::resolve_prefix_path(
                None,
                None,
                Some("/wine"),
                Some("/compat"),
                false,
                None,
                None,
                None,
            )
            .as_deref(),
            Some("/wine")
        );
        assert_eq!(
            super::resolve_prefix_path(
                None,
                None,
                None,
                Some("/mnt/compat/"),
                false,
                None,
                None,
                None,
            )
            .as_deref(),
            Some("/mnt/compat/pfx")
        );
        assert_eq!(
            super::resolve_prefix_path(
                None,
                None,
                None,
                None,
                true,
                Some("demo"),
                Some("/home/u/.local/share"),
                Some("/home/u"),
            )
            .as_deref(),
            Some("/home/u/.local/share/dolphin-shadow/prefixes/demo")
        );
        assert_eq!(
            super::resolve_prefix_path(
                None,
                None,
                None,
                None,
                true,
                None,
                None,
                Some("/home/u"),
            )
            .as_deref(),
            Some("/home/u/.local/share/dolphin-shadow/prefixes/default")
        );
        assert_eq!(
            super::resolve_prefix_path(None, None, None, None, false, None, Some("/xdg"), Some("/home/u")),
            None
        );
    }

    #[test]
    fn cli_merge_default_guest_args_appends_missing_without_duplicating_user_args() {
        let defaults = vec!["-force-d3d11".to_string()];
        let user = vec!["-screen-width".to_string(), "1280".to_string()];
        assert_eq!(
            super::merge_default_guest_args(&defaults, &user),
            vec![
                "-screen-width".to_string(),
                "1280".to_string(),
                "-force-d3d11".to_string(),
            ]
        );
        let user_dup = vec!["-FORCE-D3D11".to_string(), "-popupwindow".to_string()];
        assert_eq!(
            super::merge_default_guest_args(&defaults, &user_dup),
            vec!["-FORCE-D3D11".to_string(), "-popupwindow".to_string()]
        );
    }

    #[test]
    fn cli_steam_shim_candidates_include_runner_dir_and_repo_build_dir() {
        let cands = super::resolve_steam_shim_candidates(
            Some("/custom/steam.exe"),
            Some(std::path::Path::new("/repo/target/release")),
            "/pfx/drive_c/windows/system32/steam.exe",
        );
        assert_eq!(cands[0], std::path::PathBuf::from("/custom/steam.exe"));
        assert_eq!(cands[1], std::path::PathBuf::from("/repo/target/release/steam.exe"));
        assert_eq!(
            cands[2],
            std::path::PathBuf::from("/repo/tools/steam-shim/build/steam.exe")
        );
        assert_eq!(
            cands[3],
            std::path::PathBuf::from("/pfx/drive_c/windows/system32/steam.exe")
        );
        assert_eq!(
            cands[4],
            std::path::PathBuf::from("tools/steam-shim/build/steam.exe")
        );
    }

    #[test]
    fn cli_dispatch_rejects_bad_arity_for_inspect_help_and_wayland_check() {
        assert_eq!(
            super::classify_cli_command(&["-h".to_string()]),
            Ok(super::CliCommand::Help)
        );
        assert_eq!(
            super::classify_cli_command(&["--wayland-check".to_string()]),
            Ok(super::CliCommand::WaylandCheck)
        );
        assert_eq!(
            super::classify_cli_command(&["inspect".to_string(), "a.exe".to_string()]),
            Ok(super::CliCommand::Inspect("a.exe".to_string()))
        );
        assert_eq!(
            super::classify_cli_command(&["PROFILE=demo".to_string(), "Game.exe".to_string()]),
            Ok(super::CliCommand::Run)
        );
        assert!(super::classify_cli_command(&["inspect".to_string()]).is_err());
        assert!(
            super::classify_cli_command(&[
                "inspect".to_string(),
                "a.exe".to_string(),
                "b.exe".to_string()
            ])
            .is_err()
        );
        assert!(super::classify_cli_command(&["-h".to_string(), "extra".to_string()]).is_err());
        assert!(super::classify_cli_command(&["--help".to_string(), "extra".to_string()]).is_err());
        assert!(
            super::classify_cli_command(&["--wayland-check".to_string(), "extra".to_string()])
                .is_err()
        );
    }

    #[test]
    fn cli_resolve_env_profile_spec_rejects_empty_and_non_unicode_instead_of_fallback() {
        assert_eq!(
            super::resolve_env_profile_spec(Err(std::env::VarError::NotPresent)),
            Ok(None)
        );
        assert_eq!(
            super::resolve_env_profile_spec(Ok("demo".to_string())),
            Ok(Some("demo".to_string()))
        );
        assert!(super::resolve_env_profile_spec(Ok(String::new())).is_err());
        assert!(super::resolve_env_profile_spec(Ok("   ".to_string())).is_err());
        assert!(
            super::resolve_env_profile_spec(Err(std::env::VarError::NotUnicode(
                std::ffi::OsString::from("bad")
            )))
            .is_err()
        );
    }

    #[test]
    fn cli_set_canonical_prefix_flag_replaces_relative_prefix_for_children() {
        let mut flags = vec!["--prefix=./rel_pfx".to_string(), "--stub-wintrust".to_string()];
        super::set_canonical_prefix_flag(&mut flags, "/abs/pfx");
        assert_eq!(
            flags,
            vec!["--stub-wintrust".to_string(), "--prefix=/abs/pfx".to_string()]
        );

        let mut empty_flags = vec!["--stub-wintrust".to_string()];
        super::set_canonical_prefix_flag(&mut empty_flags, "/abs/pfx2");
        assert_eq!(
            empty_flags,
            vec!["--stub-wintrust".to_string(), "--prefix=/abs/pfx2".to_string()]
        );
    }
}
