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
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ds_gsync_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(err) = std::fs::create_dir_all(&dir) {
            panic!("failed to create temp dir {}: {err}", dir.display());
        }
        dir
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            panic!("failed to create parent {}: {err}", parent.display());
        }
        if let Err(err) = std::fs::write(path, bytes) {
            panic!("failed to write {}: {err}", path.display());
        }
    }

    #[test]
    fn graphics_sync_resolve_source_handles_none_explicit_and_auto_priority() {
        let exe_dir = Path::new("/opt/runner/bin");
        let cwd = Path::new("/work/repo");
        assert_eq!(
            resolve_component_source(Some("none"), "dxvk", Some(exe_dir), Some(cwd)),
            GraphicsSource::Disabled
        );
        assert_eq!(
            resolve_component_source(Some("NONE"), "vkd3d-proton", Some(exe_dir), Some(cwd)),
            GraphicsSource::Disabled
        );
        assert_eq!(
            resolve_component_source(Some("/custom/dxvk"), "dxvk", Some(exe_dir), Some(cwd)),
            GraphicsSource::Explicit(PathBuf::from("/custom/dxvk"))
        );
        assert_eq!(
            resolve_component_source(None, "dxvk", Some(exe_dir), Some(cwd)),
            GraphicsSource::Auto(vec![
                exe_dir.join("lib").join("dxvk"),
                exe_dir.join("..").join("..").join("build").join("runtime-dlls").join("dxvk"),
                cwd.join("build").join("runtime-dlls").join("dxvk"),
            ])
        );
    }

    #[test]
    fn graphics_sync_skips_when_child_process_and_syncs_when_root() {
        let root = make_temp_dir("child_root");
        let dxvk_dir = root.join("dxvk");
        let vkd3d_dir = root.join("vkd3d");
        let prefix = root.join("prefix");
        for name in ["d3d11.dll", "dxgi.dll", "d3d10core.dll", "d3d9.dll"] {
            write_file(&dxvk_dir.join(name), b"dxvk-v1");
        }
        for name in ["d3d12.dll", "d3d12core.dll"] {
            write_file(&vkd3d_dir.join(name), b"vkd3d-v1");
        }
        let dxvk = GraphicsSource::Explicit(dxvk_dir);
        let vkd3d = GraphicsSource::Explicit(vkd3d_dir);
        let wine_rt = GraphicsSource::Disabled;

        let child_rep = match sync_graphics_dlls_to_prefix(&prefix, true, &dxvk, &vkd3d, &wine_rt) {
            Ok(r) => r,
            Err(e) => panic!("child sync failed: {e}"),
        };
        assert_eq!(child_rep, SyncReport::default());
        assert!(!prefix.join("drive_c/windows/system32/d3d11.dll").exists());

        let root_rep = match sync_graphics_dlls_to_prefix(&prefix, false, &dxvk, &vkd3d, &wine_rt) {
            Ok(r) => r,
            Err(e) => panic!("root sync failed: {e}"),
        };
        assert_eq!(root_rep.dxvk_copied, 4);
        assert_eq!(root_rep.vkd3d_copied, 2);
        assert!(prefix.join("drive_c/windows/system32/d3d11.dll").is_file());
        assert!(prefix.join("drive_c/windows/system32/d3d11.dll.sync.stamp").is_file());
        assert!(prefix.join("drive_c/windows/system32/d3d12core.dll").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn graphics_sync_stamp_skips_unchanged_and_updates_when_source_changes() {
        let root = make_temp_dir("stamp");
        let dxvk_dir = root.join("dxvk");
        let vkd3d_dir = root.join("vkd3d");
        let prefix = root.join("prefix");
        for name in ["d3d11.dll", "dxgi.dll", "d3d10core.dll", "d3d9.dll"] {
            write_file(&dxvk_dir.join(name), b"v1");
        }
        for name in ["d3d12.dll", "d3d12core.dll"] {
            write_file(&vkd3d_dir.join(name), b"v1");
        }
        let dxvk = GraphicsSource::Explicit(dxvk_dir.clone());
        let vkd3d = GraphicsSource::Explicit(vkd3d_dir);
        let wine_rt = GraphicsSource::Disabled;

        let first = sync_graphics_dlls_to_prefix(&prefix, false, &dxvk, &vkd3d, &wine_rt);
        assert_eq!(
            first,
            Ok(SyncReport {
                dxvk_copied: 4,
                vkd3d_copied: 2,
                wine_runtime_copied: 0,
            })
        );

        let second = sync_graphics_dlls_to_prefix(&prefix, false, &dxvk, &vkd3d, &wine_rt);
        assert_eq!(second, Ok(SyncReport::default()));

        write_file(&dxvk_dir.join("d3d11.dll"), b"v2-updated-payload");
        let third = sync_graphics_dlls_to_prefix(&prefix, false, &dxvk, &vkd3d, &wine_rt);
        assert_eq!(
            third,
            Ok(SyncReport {
                dxvk_copied: 1,
                vkd3d_copied: 0,
                wine_runtime_copied: 0,
            })
        );
        let got = std::fs::read(prefix.join("drive_c/windows/system32/d3d11.dll")).unwrap_or_default();
        assert_eq!(got, b"v2-updated-payload");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn graphics_sync_explicit_dxvk_allows_two_dlls_and_rejects_missing_required() {
        let root = make_temp_dir("dxvk_req");
        let ok_dir = root.join("ok");
        let bad_dir = root.join("bad");
        let prefix = root.join("prefix");
        write_file(&ok_dir.join("d3d11.dll"), b"11");
        write_file(&ok_dir.join("dxgi.dll"), b"gi");
        write_file(&bad_dir.join("d3d11.dll"), b"11");

        let ok_rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Explicit(ok_dir),
            &GraphicsSource::Disabled,
            &GraphicsSource::Disabled,
        );
        assert_eq!(
            ok_rep,
            Ok(SyncReport {
                dxvk_copied: 2,
                vkd3d_copied: 0,
                wine_runtime_copied: 0,
            })
        );

        let bad_rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Explicit(bad_dir),
            &GraphicsSource::Disabled,
            &GraphicsSource::Disabled,
        );
        assert!(bad_rep.is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn graphics_sync_explicit_vkd3d_requires_both_d3d12_and_d3d12core() {
        let root = make_temp_dir("vkd3d_req");
        let ok_dir = root.join("ok");
        let bad_dir = root.join("bad");
        let prefix = root.join("prefix");
        write_file(&ok_dir.join("d3d12.dll"), b"12");
        write_file(&ok_dir.join("d3d12core.dll"), b"12c");
        write_file(&bad_dir.join("d3d12.dll"), b"12");

        let bad_rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Disabled,
            &GraphicsSource::Explicit(bad_dir),
            &GraphicsSource::Disabled,
        );
        assert!(bad_rep.is_err());

        let ok_rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Disabled,
            &GraphicsSource::Explicit(ok_dir),
            &GraphicsSource::Disabled,
        );
        assert_eq!(
            ok_rep,
            Ok(SyncReport {
                dxvk_copied: 0,
                vkd3d_copied: 2,
                wine_runtime_copied: 0,
            })
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn graphics_sync_wine_runtime_syncs_all_ten_dlls_and_requires_crt_markers() {
        let root = make_temp_dir("wine_rt");
        let ok_dir = root.join("ok");
        let bad_dir = root.join("bad");
        let prefix = root.join("prefix");
        for name in WINE_RUNTIME_ALL_DLLS {
            write_file(&ok_dir.join(name), b"wine-pe-v1");
        }
        write_file(&bad_dir.join("vcruntime140.dll"), b"only-one");

        let bad_rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Disabled,
            &GraphicsSource::Disabled,
            &GraphicsSource::Explicit(bad_dir),
        );
        assert!(bad_rep.is_err());

        let ok_rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Disabled,
            &GraphicsSource::Disabled,
            &GraphicsSource::Explicit(ok_dir),
        );
        assert_eq!(
            ok_rep,
            Ok(SyncReport {
                dxvk_copied: 0,
                vkd3d_copied: 0,
                wine_runtime_copied: 10,
            })
        );
        for name in WINE_RUNTIME_ALL_DLLS {
            assert!(prefix.join("drive_c/windows/system32").join(name).is_file());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn graphics_sync_auto_mode_is_graceful_noop_when_no_bundle_exists() {
        let root = make_temp_dir("auto_noop");
        let missing = root.join("does_not_exist");
        let prefix = root.join("prefix");
        let rep = sync_graphics_dlls_to_prefix(
            &prefix,
            false,
            &GraphicsSource::Auto(vec![missing.clone()]),
            &GraphicsSource::Auto(vec![missing.clone()]),
            &GraphicsSource::Auto(vec![missing]),
        );
        assert_eq!(rep, Ok(SyncReport::default()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn graphics_sync_dll_lists_match_bundled_sidecar_catalog() {
        let mut combined: Vec<&str> = Vec::new();
        combined.extend_from_slice(DXVK_ALL_DLLS);
        combined.extend_from_slice(VKD3D_REQUIRED_DLLS);
        combined.extend_from_slice(WINE_RUNTIME_ALL_DLLS);
        assert_eq!(
            combined.len(),
            windows_runtime::symbols::BUNDLED_SIDECAR_DLLS.len()
        );
        for dll in windows_runtime::symbols::BUNDLED_SIDECAR_DLLS {
            assert!(combined.contains(dll), "missing bundled sidecar DLL: {dll}");
        }
    }
}
