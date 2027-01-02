// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `graphics_sync.rs`.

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
