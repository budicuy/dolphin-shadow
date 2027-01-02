// Copyright (c) budicuy by dolphin developer 2026
//! Sinkronisasi atomik DLL grafis prebuilt (DXVK & vkd3d-proton) ke `system32/` prefix aktif.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const DXVK_REQUIRED_DLLS: &[&str] = &["d3d11.dll", "dxgi.dll"];
pub(crate) const DXVK_ALL_DLLS: &[&str] = &["d3d11.dll", "dxgi.dll", "d3d10core.dll", "d3d9.dll"];
pub(crate) const VKD3D_REQUIRED_DLLS: &[&str] = &["d3d12.dll", "d3d12core.dll"];
const WINE_RUNTIME_REQUIRED_DLLS: &[&str] = &["vcruntime140.dll", "msvcp140.dll"];
pub(crate) const WINE_RUNTIME_ALL_DLLS: &[&str] = &[
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "msvcp140_1.dll",
    "msvcp140_2.dll",
    "concrt140.dll",
    "xaudio2_9.dll",
    "comctl32.dll",
    "riched20.dll",
    "msftedit.dll",
];

/// GraphicsSource - Sumber direktori DLL grafis hasil resolusi env dan auto-discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GraphicsSource {
    /// Sinkronisasi dimatikan eksplisit (`"none"`).
    Disabled,
    /// Path eksplisit dari `WIN64_DXVK_DIR` atau `WIN64_VKD3D_DIR`.
    Explicit(PathBuf),
    /// Daftar kandidat direktori auto-discovery berurutan.
    Auto(Vec<PathBuf>),
}

/// SyncReport - Ringkasan jumlah berkas DLL yang disalin ulang pada satu pemanggilan sync.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SyncReport {
    /// Jumlah DLL DXVK yang disalin ke `system32/`.
    pub(crate) dxvk_copied: usize,
    /// Jumlah DLL vkd3d-proton yang disalin ke `system32/`.
    pub(crate) vkd3d_copied: usize,
    /// Jumlah DLL runtime open-source Wine (CRT/FAudio/UI) yang disalin ke `system32/`.
    pub(crate) wine_runtime_copied: usize,
}

/// resolve_component_source - Menentukan sumber DLL komponen grafis berdasarkan env dan lokasi binary.
///
/// # Parameters
/// - `env_val`: Nilai variabel env override (`WIN64_DXVK_DIR` / `WIN64_VKD3D_DIR`).
/// - `comp_dir_name`: Nama subdirektori komponen (`"dxvk"` atau `"vkd3d-proton"`).
/// - `exe_dir`: Direktori tempat executable runner berada.
/// - `cwd`: Direktori kerja proses saat ini.
///
/// # Returns
/// `GraphicsSource` yang menentukan apakah sync dimatikan, eksplisit, atau auto-discovery.
///
/// # Context
/// Dipanggil sekali pada proses root sebelum memasuki loader PE pada mode `ThinPrefix`.
pub(crate) fn resolve_component_source(
    env_val: Option<&str>,
    comp_dir_name: &str,
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> GraphicsSource {
    if let Some(raw) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("none") {
            return GraphicsSource::Disabled;
        }
        return GraphicsSource::Explicit(PathBuf::from(raw));
    }
    let mut candidates = Vec::with_capacity(3);
    if let Some(dir) = exe_dir {
        candidates.push(dir.join("lib").join(comp_dir_name));
        candidates.push(
            dir.join("..")
                .join("..")
                .join("build")
                .join("runtime-dlls")
                .join(comp_dir_name),
        );
    }
    if let Some(dir) = cwd {
        candidates.push(dir.join("build").join("runtime-dlls").join(comp_dir_name));
    }
    GraphicsSource::Auto(candidates)
}

fn format_source_stamp(src: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(src)
        .map_err(|err| format!("failed to stat {}: {err}", src.display()))?;
    let len = meta.len();
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    Ok(format!("{len}:{secs}:{nanos}\n"))
}

fn stamp_path_for(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".sync.stamp");
    PathBuf::from(os)
}

fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    std::fs::write(&tmp, bytes)
        .map_err(|err| format!("failed to write temp {}: {err}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed to rename {} -> {}: {err}", tmp.display(), dest.display()));
    }
    Ok(())
}

fn atomic_copy_file(src: &Path, dest: &Path) -> Result<(), String> {
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    std::fs::copy(src, &tmp)
        .map_err(|err| format!("failed to copy {} -> {}: {err}", src.display(), tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed to rename {} -> {}: {err}", tmp.display(), dest.display()));
    }
    Ok(())
}

fn validate_required_dlls(dir: &Path, required: &[&str], label: &str) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!("{label} directory does not exist: {}", dir.display()));
    }
    for name in required {
        if !dir.join(name).is_file() {
            return Err(format!(
                "{label} directory {} is missing required {name}",
                dir.display()
            ));
        }
    }
    Ok(())
}

fn resolve_active_dir(
    source: &GraphicsSource,
    required: &[&str],
    label: &str,
) -> Result<Option<PathBuf>, String> {
    match source {
        GraphicsSource::Disabled => Ok(None),
        GraphicsSource::Explicit(dir) => {
            validate_required_dlls(dir, required, label)?;
            Ok(Some(dir.clone()))
        }
        GraphicsSource::Auto(candidates) => {
            for cand in candidates {
                if cand.is_dir() && required.iter().all(|name| cand.join(name).is_file()) {
                    return Ok(Some(cand.clone()));
                }
            }
            Ok(None)
        }
    }
}

fn sync_dir_dlls(src_dir: &Path, system32: &Path, names: &[&str]) -> Result<usize, String> {
    std::fs::create_dir_all(system32)
        .map_err(|err| format!("failed to create {}: {err}", system32.display()))?;
    let mut copied = 0usize;
    for name in names {
        let src = src_dir.join(name);
        if !src.is_file() {
            continue;
        }
        let dest = system32.join(name);
        let stamp_file = stamp_path_for(&dest);
        let expected_stamp = format_source_stamp(&src)?;
        let up_to_date = dest.is_file()
            && std::fs::read_to_string(&stamp_file)
                .map(|s| s == expected_stamp)
                .unwrap_or(false);
        if up_to_date {
            continue;
        }
        atomic_copy_file(&src, &dest)?;
        atomic_write_bytes(&stamp_file, expected_stamp.as_bytes())?;
        copied += 1;
    }
    Ok(copied)
}

/// sync_graphics_dlls_to_prefix - Menyinkronkan DLL DXVK dan vkd3d-proton secara atomik ke `system32/`.
///
/// # Parameters
/// - `prefix_dir`: Root direktori `ThinPrefix`.
/// - `is_child_process`: `true` bila `WIN64_PARENT_PID` diset (proses anak PE melewati sync).
/// - `dxvk_source`: Sumber DLL DXVK.
/// - `vkd3d_source`: Sumber DLL vkd3d-proton.
///
/// # Returns
/// `SyncReport` berisi jumlah DLL yang diperbarui pada pemanggilan ini.
///
/// # Errors
/// Mengembalikan pesan error bila sumber `Explicit` tidak ada atau tidak memuat berkas wajib.
///
/// # Context
/// Hanya boleh dipanggil pada `PrefixMode::ThinPrefix`; nol efek samping di `FlatLegacy`.
pub(crate) fn sync_graphics_dlls_to_prefix(
    prefix_dir: &Path,
    is_child_process: bool,
    dxvk_source: &GraphicsSource,
    vkd3d_source: &GraphicsSource,
    wine_runtime_source: &GraphicsSource,
) -> Result<SyncReport, String> {
    if is_child_process {
        return Ok(SyncReport::default());
    }
    let system32 = prefix_dir.join("drive_c").join("windows").join("system32");
    let dxvk_copied = match resolve_active_dir(dxvk_source, DXVK_REQUIRED_DLLS, "DXVK")? {
        Some(dir) => sync_dir_dlls(&dir, &system32, DXVK_ALL_DLLS)?,
        None => 0,
    };
    let vkd3d_copied = match resolve_active_dir(vkd3d_source, VKD3D_REQUIRED_DLLS, "vkd3d-proton")? {
        Some(dir) => sync_dir_dlls(&dir, &system32, VKD3D_REQUIRED_DLLS)?,
        None => 0,
    };
    let wine_runtime_copied = match resolve_active_dir(
        wine_runtime_source,
        WINE_RUNTIME_REQUIRED_DLLS,
        "wine-runtime",
    )? {
        Some(dir) => sync_dir_dlls(&dir, &system32, WINE_RUNTIME_ALL_DLLS)?,
        None => 0,
    };
    Ok(SyncReport {
        dxvk_copied,
        vkd3d_copied,
        wine_runtime_copied,
    })
}

#[cfg(test)]
#[path = "graphics_sync_tests.rs"]
mod tests;
