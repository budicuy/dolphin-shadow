// Copyright (c) budicuy by dolphin developer 2026
//! Integration test proses/prefix, jaringan, WinTrust, WASAPI, XInput, Vulkan override, forwarding, dan SCM.

use std::path::PathBuf;
use std::process::Command;

#[test]
fn prefix_parent_and_child_process_fixture_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3a_prefix_process_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let pfx_dir = std::env::temp_dir().join(format!("win64_e2e_prefix_proc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&pfx_dir);
    let _ = std::fs::create_dir_all(&pfx_dir);

    let quiet = match Command::new(&wayland_bin)
        .env_remove("DEBUG_INFO")
        .arg("run")
        .arg(format!("--prefix={}", pfx_dir.display()))
        .arg("--emulate-parent-process=steam.exe")
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run os_core fixture (quiet): {err}"),
    };
    let quiet_stdout = String::from_utf8_lossy(&quiet.stdout);
    let quiet_stderr = String::from_utf8_lossy(&quiet.stderr);
    assert_eq!(
        quiet.status.code(),
        Some(0),
        "stdout:\n{quiet_stdout}\nstderr:\n{quiet_stderr}"
    );
    assert!(
        quiet_stdout.contains("PASS: wave3a-complete"),
        "stdout:\n{quiet_stdout}"
    );
    assert!(
        !quiet_stderr.contains("[STUB]"),
        "expected 0 [STUB] lines without DEBUG_INFO=1, stderr:\n{quiet_stderr}"
    );
    assert!(pfx_dir.join("drive_c/windows/Fonts").is_dir());
    assert!(pfx_dir.join("drive_c/dxvk_cache").is_dir());

    let dbg = match Command::new(&wayland_bin)
        .env("DEBUG_INFO", "1")
        .arg("run")
        .arg(format!("--prefix={}", pfx_dir.display()))
        .arg("--emulate-parent-process=steam.exe")
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run os_core fixture (DEBUG_INFO=1): {err}"),
    };
    let dbg_stdout = String::from_utf8_lossy(&dbg.stdout);
    let dbg_stderr = String::from_utf8_lossy(&dbg.stderr);
    assert_eq!(
        dbg.status.code(),
        Some(0),
        "stdout:\n{dbg_stdout}\nstderr:\n{dbg_stderr}"
    );
    assert!(
        dbg_stdout.contains("PASS: wave3a-complete"),
        "stdout:\n{dbg_stdout}"
    );
    assert_eq!(
        dbg_stderr.matches("[STUB] wldap32.dll!#14").count(),
        1,
        "expected deduplicated first-call stub log with DEBUG_INFO=1, stderr:\n{dbg_stderr}"
    );
    let _ = std::fs::remove_dir_all(&pfx_dir);
}

#[test]
fn net_wintrust_msgloop_and_wasapi_fixture_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3b_net_win_audio_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin)
        .args(["run", "--block-first-net-req", "--stub-wintrust"])
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run net_media fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("NET_GATE_BLOCKED=1"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("PASS: wave3b-complete"),
        "stdout:\n{stdout}"
    );
}

#[test]
fn wintrust_disabled_rejects_catalog_stub() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3b_net_win_audio_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin)
        .args(["run", "--block-first-net-req"])
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run net_media fixture without stub-wintrust: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(30), "stdout:\n{stdout}");
    assert!(stdout.contains("WINTRUST_DISABLED"), "stdout:\n{stdout}");
}

#[test]
fn xinput_and_pointer_lock_fixture_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3c_xinput_pointer_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run input_xinput fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("PASS: wave3c-complete"),
        "stdout:\n{stdout}"
    );
}

#[test]
fn vulkan_builtin_overrides_local_disk_dll() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3c_xinput_pointer_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "win64_vk_override_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let sys32 = tmp_dir.join("drive_c/windows/system32");
    if let Err(err) = std::fs::create_dir_all(&sys32) {
        panic!("mkdir system32: {err}");
    }
    // Letakkan berkas non-PE dummy bernama `vulkan-1.dll` baik di samping exe maupun system32.
    let copied_exe = tmp_dir.join("input_xinput_override_test.exe");
    if let Err(err) = std::fs::copy(&test_exe, &copied_exe) {
        panic!("copy input_xinput exe: {err}");
    }
    let _ = std::fs::write(tmp_dir.join("vulkan-1.dll"), b"NOT_A_VALID_PE_FILE");
    let _ = std::fs::write(sys32.join("vulkan-1.dll"), b"NOT_A_VALID_PE_FILE");

    let out = match Command::new(&wayland_bin)
        .args(["run", &format!("--prefix={}", tmp_dir.display())])
        .arg(&copied_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run input_xinput override test: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("PASS: wave3c-complete"),
        "stdout:\n{stdout}"
    );
}

#[test]
fn loader_forwarding_and_trace_loader_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m4/build/wave4a_loader_forward_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }

    let quiet = match Command::new(&wayland_bin)
        .env_remove("DEBUG_INFO")
        .arg("run")
        .arg(&test_exe)
        .output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run loader_ext fixture without --trace-loader: {err}"),
    };
    let quiet_out = String::from_utf8_lossy(&quiet.stdout);
    let quiet_err = String::from_utf8_lossy(&quiet.stderr);
    assert_eq!(
        quiet.status.code(),
        Some(0),
        "stdout:\n{quiet_out}\nstderr:\n{quiet_err}"
    );
    assert!(
        quiet_out.contains("PASS: wave4a-complete"),
        "stdout:\n{quiet_out}"
    );
    assert!(
        !quiet_err.contains("[LOAD-MISS]") && !quiet_err.contains("[PROC-MISS]"),
        "expected quiet stderr without --trace-loader, got:\n{quiet_err}"
    );

    let traced = match Command::new(&wayland_bin)
        .args(["run", "--trace-loader"])
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run loader_ext fixture with --trace-loader: {err}"),
    };
    let traced_out = String::from_utf8_lossy(&traced.stdout);
    let traced_err = String::from_utf8_lossy(&traced.stderr);
    assert_eq!(
        traced.status.code(),
        Some(0),
        "stdout:\n{traced_out}\nstderr:\n{traced_err}"
    );
    assert!(
        traced_out.contains("PASS: wave4a-complete"),
        "stdout:\n{traced_out}"
    );
    assert!(
        traced_err.contains("[LOAD-MISS]") && traced_err.contains("missing_probe_4a.dll"),
        "expected [LOAD-MISS] for missing_probe_4a.dll, got:\n{traced_err}"
    );
    assert!(
        traced_err.contains("[PROC-MISS]") && traced_err.contains("MissingProc4A"),
        "expected [PROC-MISS] for MissingProc4A, got:\n{traced_err}"
    );
}

#[test]
fn seh_scm_and_device_io_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
    let test_exe = repo_root.join("fixtures/windows-m4/build/wave4b_seh_scm_devio_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let quiet = match Command::new(&wayland_bin)
        .env_remove("DEBUG_INFO")
        .args(["run", "--driver-mode=safe"])
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run scm_ipc fixture (quiet): {err}"),
    };
    let quiet_stdout = String::from_utf8_lossy(&quiet.stdout);
    let quiet_stderr = String::from_utf8_lossy(&quiet.stderr);
    assert_eq!(
        quiet.status.code(),
        Some(0),
        "stdout:\n{quiet_stdout}\nstderr:\n{quiet_stderr}"
    );
    assert!(
        quiet_stdout.contains("SEH_CAUGHT=1"),
        "stdout:\n{quiet_stdout}"
    );
    assert!(
        quiet_stdout.contains("UNWIND_CLEANUP=1"),
        "stdout:\n{quiet_stdout}"
    );
    assert!(
        quiet_stdout.contains("PASS: wave4b-complete"),
        "stdout:\n{quiet_stdout}"
    );
    assert!(
        !quiet_stderr.contains("[SCM]") && !quiet_stderr.contains("[DEVIO]"),
        "expected 0 [SCM]/[DEVIO] lines without DEBUG_INFO=1, got:\n{quiet_stderr}"
    );

    let dbg = match Command::new(&wayland_bin)
        .env("DEBUG_INFO", "1")
        .args(["run", "--driver-mode=safe"])
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run scm_ipc fixture (DEBUG_INFO=1): {err}"),
    };
    let dbg_stdout = String::from_utf8_lossy(&dbg.stdout);
    let dbg_stderr = String::from_utf8_lossy(&dbg.stderr);
    assert_eq!(
        dbg.status.code(),
        Some(0),
        "stdout:\n{dbg_stdout}\nstderr:\n{dbg_stderr}"
    );
    assert!(dbg_stdout.contains("SEH_CAUGHT=1"), "stdout:\n{dbg_stdout}");
    assert!(
        dbg_stdout.contains("UNWIND_CLEANUP=1"),
        "stdout:\n{dbg_stdout}"
    );
    assert!(
        dbg_stdout.contains("PASS: wave4b-complete"),
        "stdout:\n{dbg_stdout}"
    );
    assert!(
        dbg_stderr.contains("[SCM]") && dbg_stderr.contains("Wave4BProbe"),
        "expected [SCM] trace for Wave4BProbe with DEBUG_INFO=1, got:\n{dbg_stderr}"
    );
    assert!(
        dbg_stderr.contains("[DEVIO]") && dbg_stderr.to_ascii_lowercase().contains("wave4bprobe"),
        "expected [DEVIO] trace for wave4bprobe with DEBUG_INFO=1, got:\n{dbg_stderr}"
    );
}

