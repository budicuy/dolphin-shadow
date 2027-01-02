// Copyright (c) budicuy by dolphin developer 2026
//! Parsing argumen baris perintah `run`/`inspect`/`doctor` dan validasi env `PROFILE`.

use windows_runtime::core::compat_config::{DriverMode, parse_drive_spec, parse_driver_mode};
use windows_runtime::core::path::DriveLetter;

use super::USAGE;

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
