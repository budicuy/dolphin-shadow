// Copyright (c) budicuy by dolphin developer 2026
//! Integration test loader modul, CRT/FS/TLS, thread/sync/VM, SEH unwind, dan audit DXVK inti.

mod common;

use common::runner_binary;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Once;

static BUILD_RUNTIME_FIXTURES: Once = Once::new();

fn runtime_fixture_path(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("windows-m1");
    BUILD_RUNTIME_FIXTURES.call_once(|| {
        let script = root.join("build_fixtures.sh");
        let status = match Command::new("bash").arg(&script).status() {
            Ok(st) => st,
            Err(err) => panic!("failed to run Wave 1A build_fixtures.sh: {err}"),
        };
        assert!(status.success(), "Wave 1A build_fixtures.sh failed: {status}");
    });
    root.join("build").join(name)
}


#[test]
fn win64_runner_run_module_loader_test_exercises_dlls_forwarders_and_dllmain() {
    let exe = runtime_fixture_path("module_loader_test.exe");
    let output = match Command::new(runner_binary()).arg("run").arg(&exe).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run module_loader_test.exe: {err}"),
    };
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("CORE_ATTACH\n"), "stdout: {stdout}");
    assert!(stdout.contains("CORE_DETACH\n"), "stdout: {stdout}");
    assert!(stdout.contains("LOADER_OK\n"), "stdout: {stdout}");
}

#[test]
fn win64_runner_run_crt_fs_tls_test_exercises_tls_fls_fs_time_and_msvcrt() {
    let exe = runtime_fixture_path("crt_fs_tls_test.exe");
    let prefix = std::env::temp_dir().join(format!("win64_m1_prefix_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&prefix);
    assert!(std::fs::create_dir_all(&prefix).is_ok());
    let output = match Command::new(runner_binary())
        .arg("run")
        .arg("--prefix")
        .arg(&prefix)
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run crt_fs_tls_test.exe: {err}"),
    };
    let _ = std::fs::remove_dir_all(&prefix);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "CRT_FS_TLS_OK\n");
}

#[test]
fn threads_sync_vm_fixture_succeeds() {
    let exe = runtime_fixture_path("threads_sync_vm_test.exe");
    let output = match Command::new(runner_binary()).arg("run").arg(&exe).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run threads_sync_vm_test.exe: {err}"),
    };
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS THREADS_TLS_CS\n"), "stdout: {stdout}");
    assert!(stdout.contains("PASS NTSYNC_DUP\n"), "stdout: {stdout}");
    assert!(stdout.contains("PASS SRW_CV\n"), "stdout: {stdout}");
    assert!(stdout.contains("PASS VIRTUAL_MEMORY\n"), "stdout: {stdout}");
    assert!(stdout.contains("THREADS_SYNC_VM_OK\n"), "stdout: {stdout}");
}

#[test]
fn threads_sync_vm_trace_reports_key_symbols() {
    let exe = runtime_fixture_path("threads_sync_vm_test.exe");
    let output = match Command::new(runner_binary())
        .args(["run", "--trace-symbols"])
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run threads_sync_vm_test.exe with trace: {err}"),
    };
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for sym in [
        "CreateThread",
        "WaitForMultipleObjects",
        "VirtualProtect",
        "VirtualQuery",
    ] {
        let marker = format!("[CALL] kernel32.dll!{sym} -> 0x");
        assert!(stderr.contains(&marker), "missing {marker} in:\n{stderr}");
    }
}

#[test]
fn seh_unwind_fixture_succeeds() {
    let exe = runtime_fixture_path("seh_unwind_test.exe");
    let output = match Command::new(runner_binary()).arg("run").arg(&exe).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run seh_unwind_test.exe: {err}"),
    };
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS PDATA_LOOKUP\n"), "stdout: {stdout}");
    assert!(stdout.contains("PASS VIRTUAL_UNWIND\n"), "stdout: {stdout}");
    assert!(stdout.contains("PASS VEH_RAISE\n"), "stdout: {stdout}");
    assert!(stdout.contains("PASS RTL_UNWIND_EX\n"), "stdout: {stdout}");
    assert!(stdout.contains("SEH_UNWIND_OK\n"), "stdout: {stdout}");
}

#[test]
fn dxvk_inspect_audit_reports_readiness() {
    let base = PathBuf::from("/home/budicuy/Faugus/stella-sora/drive_c/windows/system32");
    for dll in ["dxgi.dll", "d3d11.dll"] {
        let path = base.join(dll);
        if !path.is_file() {
            return;
        }
        let output = match Command::new(runner_binary())
            .arg("inspect")
            .arg(&path)
            .output()
        {
            Ok(out) => out,
            Err(err) => panic!("failed to inspect {dll}: {err}"),
        };
        assert!(
            output.status.success(),
            "inspect {dll} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Summary:"), "missing Summary in {dll}: {stdout}");
        assert!(stdout.contains("Directories:"), "missing Directories line in {dll}: {stdout}");
        assert!(stdout.contains("pdata="), "missing pdata count in {dll}: {stdout}");
        let lowered = stdout.to_ascii_lowercase();
        assert!(!lowered.contains("dolphin"));
        assert!(!lowered.contains("shadow"));
    }
}

#[test]
fn external_windows_pe_smoke_check() {
    let Ok(pe_path) = std::env::var("EXTERNAL_WINDOWS_PE_PATH") else {
        return;
    };
    let path = PathBuf::from(pe_path);
    assert!(path.is_file(), "EXTERNAL_WINDOWS_PE_PATH does not exist: {}", path.display());

    let inspect = match Command::new(runner_binary())
        .arg("inspect")
        .arg(&path)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to inspect external PE: {err}"),
    };
    assert_eq!(
        inspect.status.code(),
        Some(0),
        "external inspect stderr: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );

    let run = match Command::new(runner_binary()).arg("run").arg(&path).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run external PE: {err}"),
    };
    let code = run.status.code();
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        code == Some(0) || (code == Some(127) && stderr.contains("[MISSING] ")),
        "external PE unexpected exit {code:?}, stderr: {stderr}"
    );
}

#[test]
fn dxvk_prep_fixture_and_trace_module_filter_succeed() {
    let exe = runtime_fixture_path("wave2a_dxvk_prep_test.exe");
    let prefix = std::env::temp_dir().join(format!("win64_w2a_prefix_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&prefix);
    assert!(std::fs::create_dir_all(&prefix).is_ok());

    let output = match Command::new(runner_binary())
        .arg("run")
        .arg("--trace-module=ADVAPI32")
        .arg("--prefix")
        .arg(&prefix)
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run wave2a_dxvk_prep_test.exe: {err}"),
    };
    let _ = std::fs::remove_dir_all(&prefix);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "WAVE2A_DXVK_PREP_OK\n"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[CALL] advapi32.dll!AllocateLocallyUniqueId -> 0x"),
        "expected advapi32 trace in:\n{stderr}"
    );
    assert!(
        !stderr.contains("[CALL] kernel32.dll!"),
        "unexpected kernel32 trace with --trace-module=ADVAPI32:\n{stderr}"
    );
}


#[test]
fn dxvk_inspect_reports_zero_non_graphics_missing() {
    let base = PathBuf::from("/home/budicuy/Faugus/stella-sora/drive_c/windows/system32");
    let expectations = [
        ("dxgi.dll", "Summary: 199 ready, 0 missing"),
        ("d3d11.dll", "Summary: 199 ready, 1 missing"),
    ];
    for (dll, expected_summary) in expectations {
        let path = base.join(dll);
        if !path.is_file() {
            return;
        }
        let output = match Command::new(runner_binary())
            .arg("inspect")
            .arg(&path)
            .output()
        {
            Ok(out) => out,
            Err(err) => panic!("failed to inspect {dll}: {err}"),
        };
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(expected_summary),
            "expected '{expected_summary}' for {dll}, got:\n{stdout}"
        );
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("[MISSING] ") {
                let lower = trimmed.to_ascii_lowercase();
                for non_gfx in [
                    "kernel32.dll!",
                    "msvcrt.dll!",
                    "advapi32.dll!",
                    "setupapi.dll!",
                    "version.dll!",
                ] {
                    assert!(
                        !lower.contains(non_gfx),
                        "unexpected non-graphics missing in {dll}: {trimmed}"
                    );
                }
            }
        }
    }
}

