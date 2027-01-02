// Copyright (c) budicuy by dolphin developer 2026
//! Resolusi path prefix/IPC, direktori cache DXVK, quoting argumen Windows, dan rencana `steam.exe` shim.

use crate::backend;

fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid` adalah fungsi glibc bebas argumen yang selalu aman dipanggil.
    unsafe { geteuid() }
}

/// prepare_dxvk_state_cache_windows_path - Membuat `<prefix>/drive_c/dxvk_cache` dan mengembalikan `C:\dxvk_cache`.
pub(crate) fn prepare_dxvk_state_cache_windows_path(prefix_root: &str) -> String {
    let host_dir = format!("{prefix_root}/drive_c/dxvk_cache");
    let _ = std::fs::create_dir_all(&host_dir);
    r"C:\dxvk_cache".to_string()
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
