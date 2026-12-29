// Copyright (c) budicuy by dolphin developer 2026
//! Integration test end-to-end untuk binary `#![no_std]` `win64-runner` dan 3 fixture PE64.

#[path = "../src/cli.rs"]
mod cli;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Once;

static BUILD_FIXTURES: Once = Once::new();

fn runner_binary() -> &'static str {
    env!("CARGO_BIN_EXE_win64-runner")
}

fn fixture_path(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("windows-hello");
    BUILD_FIXTURES.call_once(|| {
        let script = root.join("build_fixtures.sh");
        let status = match Command::new("bash").arg(&script).status() {
            Ok(st) => st,
            Err(err) => panic!("failed to run build_fixtures.sh: {err}"),
        };
        assert!(status.success(), "build_fixtures.sh failed: {status}");
    });
    root.join("build").join(name)
}

#[test]
fn win64_runner_binary_has_no_libc_or_libstd_dynamic_dependencies() {
    let output = match Command::new("readelf")
        .args(["-d", runner_binary()])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to invoke readelf: {err}"),
    };
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("libc.so"), "unexpected libc.so dependency: {text}");
    assert!(!text.contains("libstd"), "unexpected libstd dependency: {text}");
}

#[test]
fn win64_runner_missing_args_and_unknown_command_exits_nonzero() {
    let no_args = match Command::new(runner_binary()).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run win64-runner without args: {err}"),
    };
    assert!(!no_args.status.success());
    let stderr_no_args = String::from_utf8_lossy(&no_args.stderr);
    assert!(stderr_no_args.contains("win64-runner inspect"));
    assert!(stderr_no_args.contains("win64-runner run"));

    let unknown = match Command::new(runner_binary()).arg("unknown").output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run win64-runner with unknown cmd: {err}"),
    };
    assert!(!unknown.status.success());
    let stderr_unknown = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr_unknown.contains("win64-runner inspect"));
}

#[test]
fn win64_runner_inspect_nonexistent_and_elf_file_exits_nonzero() {
    let missing = match Command::new(runner_binary())
        .args(["inspect", "/nonexistent_pe64_fixture.exe"])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to invoke inspect on missing file: {err}"),
    };
    assert!(!missing.status.success());
    assert!(missing.status.code().is_some());
    assert!(!missing.stderr.is_empty());

    let elf = match Command::new(runner_binary())
        .args(["inspect", runner_binary()])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to invoke inspect on ELF file: {err}"),
    };
    assert!(!elf.status.success());
    assert!(elf.status.code().is_some());
    let stderr_elf = String::from_utf8_lossy(&elf.stderr);
    assert!(stderr_elf.contains("InvalidDosSignature"));
}

#[test]
fn win64_runner_inspect_hello_minimal_reports_all_ready() {
    let exe = fixture_path("hello_minimal.exe");
    let output = match Command::new(runner_binary())
        .arg("inspect")
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run inspect hello_minimal.exe: {err}"),
    };
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0 missing"), "stdout: {stdout}");
    assert!(stdout.contains("READY"), "stdout: {stdout}");
    let lowered = stdout.to_ascii_lowercase();
    assert!(!lowered.contains("dolphin"));
    assert!(!lowered.contains("shadow"));
}

#[test]
fn win64_runner_run_hello_minimal_prints_hello_and_exercises_ntsync() {
    let exe = fixture_path("hello_minimal.exe");
    let output = match Command::new(runner_binary()).arg("run").arg(&exe).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run hello_minimal.exe: {err}"),
    };
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "Hello from Windows PE64!\n");
}

#[test]
fn win64_runner_inspect_hello_missing_reports_missing_symbol() {
    let exe = fixture_path("hello_missing.exe");
    let output = match Command::new(runner_binary())
        .arg("inspect")
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to inspect hello_missing.exe: {err}"),
    };
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Sejak Wave 3A, `KERNEL32.dll!GetVolumeInformationW` sudah tersedia sehingga statusnya `[READY]`.
    assert!(stdout.contains("[READY]"), "stdout: {stdout}");
    assert!(stdout.contains("GetVolumeInformationW"), "stdout: {stdout}");
    assert!(stdout.contains("0 missing"), "stdout: {stdout}");
}

#[test]
fn win64_runner_run_hello_missing_traps_cleanly_with_exit_127() {
    let exe = fixture_path("hello_missing.exe");
    let output = match Command::new(runner_binary()).arg("run").arg(&exe).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run hello_missing.exe: {err}"),
    };
    // Sejak Wave 3A mengimplementasikan `GetVolumeInformationW`, fixture ini lulus dengan exit code 0.
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn win64_runner_run_hello_runtime_with_trace_exercises_all_handlers() {
    let exe = fixture_path("hello_runtime.exe");
    let inspect = match Command::new(runner_binary())
        .arg("inspect")
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to inspect hello_runtime.exe: {err}"),
    };
    assert!(inspect.status.success());
    let inspect_stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(
        inspect_stdout.contains("api-ms-win-core-processthreads-l1-1-0.dll"),
        "expected api-ms-win-core forwarding import in: {inspect_stdout}"
    );
    assert!(inspect_stdout.contains("0 missing"), "inspect: {inspect_stdout}");

    let run = match Command::new(runner_binary())
        .args(["run", "--trace-symbols"])
        .arg(&exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run hello_runtime.exe: {err}"),
    };
    assert_eq!(
        run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout), "Runtime OK\n");
    let stderr = String::from_utf8_lossy(&run.stderr);
    for symbol in [
        "WriteConsoleW",
        "GetFileType",
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "SetLastError",
        "GetLastError",
        "GetProcessHeap",
        "HeapAlloc",
        "HeapReAlloc",
        "HeapFree",
        "VirtualAlloc",
        "VirtualFree",
        "TlsAlloc",
        "TlsSetValue",
        "TlsGetValue",
        "TlsFree",
        "ExitProcess",
    ] {
        let marker = format!("[CALL] kernel32.dll!{symbol} -> 0x");
        assert!(stderr.contains(&marker), "missing trace '{marker}' in:\n{stderr}");
    }
}

static BUILD_M1_FIXTURES: Once = Once::new();

fn m1_fixture_path(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("windows-m1");
    BUILD_M1_FIXTURES.call_once(|| {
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
fn win64_runner_rejects_duplicate_trace_symbols_flag() {
    let output = match Command::new(runner_binary())
        .args(["run", "--trace-symbols", "--trace-symbols"])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to execute win64-runner: {err}"),
    };
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Usage:"));
}

#[test]
fn win64_runner_run_module_loader_test_exercises_dlls_forwarders_and_dllmain() {
    let exe = m1_fixture_path("module_loader_test.exe");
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
    let exe = m1_fixture_path("crt_fs_tls_test.exe");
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
fn wave_one_b_threads_sync_vm_fixture_succeeds() {
    let exe = m1_fixture_path("threads_sync_vm_test.exe");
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
fn wave_one_b_threads_sync_vm_trace_reports_key_symbols() {
    let exe = m1_fixture_path("threads_sync_vm_test.exe");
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
fn wave_one_c_seh_unwind_fixture_succeeds() {
    let exe = m1_fixture_path("seh_unwind_test.exe");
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
fn wave_one_c_dxvk_inspect_audit_reports_readiness() {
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
fn wave_one_c_external_windows_pe_smoke_check() {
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
fn wave_two_a_prep_fixture_and_trace_module_filter_succeed() {
    let exe = m1_fixture_path("wave2a_dxvk_prep_test.exe");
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
fn wave_two_a_cli_rejects_invalid_trace_module_combinations() {
    let both = match Command::new(runner_binary())
        .args(["run", "--trace-symbols", "--trace-module=dxgi", "app.exe"])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run win64-runner: {err}"),
    };
    assert_eq!(both.status.code(), Some(2));

    let empty = match Command::new(runner_binary())
        .args(["run", "--trace-module=", "app.exe"])
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run win64-runner: {err}"),
    };
    assert_eq!(empty.status.code(), Some(2));
}

#[test]
fn wave_two_a_dxvk_inspect_reports_zero_non_graphics_missing() {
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

#[test]
fn wave_three_a_cli_rejects_drive_z_and_flat_mode_avoids_drive_c() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let child_exe = repo_root.join("fixtures/windows-m3/build/wave3a_child_helper.exe");
    if !child_exe.is_file() {
        return;
    }
    let bad = match Command::new(runner_binary())
        .args(["run", "--drive=Z=/"])
        .arg(&child_exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to execute win64-runner: {err}"),
    };
    assert_eq!(bad.status.code(), Some(2));

    let flat = match Command::new(runner_binary())
        .arg("run")
        .arg(&child_exe)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed to run wave3a_child_helper.exe: {err}"),
    };
    assert_eq!(flat.status.code(), Some(42));
    assert!(
        !repo_root.join("fixtures/windows-m3/build/drive_c").exists(),
        "flat legacy mode must not create drive_c/"
    );
}

#[test]
fn wave_three_a_prefix_parent_and_child_process_fixture_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3a_prefix_process_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let pfx_dir = std::env::temp_dir().join(format!("win64_e2e_w3a_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&pfx_dir);
    let _ = std::fs::create_dir_all(&pfx_dir);

    let out = match Command::new(&wayland_bin)
        .arg("run")
        .arg(format!("--prefix={}", pfx_dir.display()))
        .arg("--emulate-parent-process=steam.exe")
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave3a fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("PASS: wave3a-complete"), "stdout:\n{stdout}");
    assert_eq!(
        stderr.matches("[STUB] wldap32.dll!#14").count(),
        1,
        "expected deduplicated first-call stub log, stderr:\n{stderr}"
    );
    assert!(pfx_dir.join("drive_c/windows/Fonts").is_dir());
    assert!(pfx_dir.join("dxvk_cache").is_dir());
    let _ = std::fs::remove_dir_all(&pfx_dir);
}

#[test]
fn wave_three_b_net_wintrust_msgloop_and_wasapi_fixture_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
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
        Err(err) => panic!("failed to run wave3b fixture: {err}"),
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
fn wave_three_b_wintrust_disabled_rejects_catalog_stub() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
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
        Err(err) => panic!("failed to run wave3b fixture without stub-wintrust: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(30), "stdout:\n{stdout}");
    assert!(stdout.contains("WINTRUST_DISABLED"), "stdout:\n{stdout}");
}

#[test]
fn wave_three_c_xinput_and_pointer_lock_fixture_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3c_xinput_pointer_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave3c fixture: {err}"),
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
fn wave_three_c_vulkan_builtin_overrides_local_disk_dll() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m3/build/wave3c_xinput_pointer_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "win64_w3c_vk_override_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let sys32 = tmp_dir.join("drive_c/windows/system32");
    if let Err(err) = std::fs::create_dir_all(&sys32) {
        panic!("mkdir system32: {err}");
    }
    // Letakkan berkas non-PE dummy bernama `vulkan-1.dll` baik di samping exe maupun system32.
    let copied_exe = tmp_dir.join("wave3c_xinput_pointer_test.exe");
    if let Err(err) = std::fs::copy(&test_exe, &copied_exe) {
        panic!("copy wave3c exe: {err}");
    }
    let _ = std::fs::write(tmp_dir.join("vulkan-1.dll"), b"NOT_A_VALID_PE_FILE");
    let _ = std::fs::write(sys32.join("vulkan-1.dll"), b"NOT_A_VALID_PE_FILE");

    let out = match Command::new(&wayland_bin)
        .args(["run", &format!("--prefix={}", tmp_dir.display())])
        .arg(&copied_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave3c override test: {err}"),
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
fn wave_four_a_loader_forwarding_and_trace_loader_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m4/build/wave4a_loader_forward_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }

    let quiet = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave4a fixture without --trace-loader: {err}"),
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
        Err(err) => panic!("failed to run wave4a fixture with --trace-loader: {err}"),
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
fn wave_four_b_seh_scm_and_device_io_passes_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m4/build/wave4b_seh_scm_devio_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin)
        .args(["run", "--driver-mode=safe"])
        .arg(&test_exe)
        .output()
    {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave4b fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("SEH_CAUGHT=1"), "stdout:\n{stdout}");
    assert!(stdout.contains("UNWIND_CLEANUP=1"), "stdout:\n{stdout}");
    assert!(stdout.contains("PASS: wave4b-complete"), "stdout:\n{stdout}");
    assert!(
        stderr.contains("[SCM]") && stderr.contains("Wave4BProbe"),
        "expected [SCM] trace for Wave4BProbe, got:\n{stderr}"
    );
    assert!(
        stderr.contains("[DEVIO]") && stderr.to_ascii_lowercase().contains("wave4bprobe"),
        "expected [DEVIO] trace for wave4bprobe, got:\n{stderr}"
    );
}

#[test]
fn wave_four_b_cli_rejects_invalid_driver_mode() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m4/build/wave4b_seh_scm_devio_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    for bin in [PathBuf::from(runner_binary()), wayland_bin] {
        let out = match Command::new(&bin)
            .args(["run", "--driver-mode=bogus"])
            .arg(&test_exe)
            .output()
        {
            Ok(o) => o,
            Err(err) => panic!("failed to invoke {}: {err}", bin.display()),
        };
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for invalid --driver-mode on {}",
            bin.display()
        );
    }
}

#[test]
fn wave_four_c_crypto_iocp_timer_winhttp_and_thin_dlls_pass_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m4/build/wave4c_sdk_gameplay_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave4c fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for marker in [
        "SHA256_OK=1",
        "HMAC_OK=1",
        "AES_OK=1",
        "IOCP_OK=1",
        "TIMER_OK=1",
        "URL_OK=1",
        "UUID_OK=1",
        "PSAPI_OK=1",
        "PASS: wave4c-complete",
    ] {
        assert!(stdout.contains(marker), "missing {marker} in stdout:\n{stdout}");
    }
}

#[test]
fn wave_four_c_inspect_four_login_sdks_and_nine_gameplay_plugins_has_zero_os_missing() {
    let hsr_plugins = PathBuf::from("/mnt/SSD_Data/GAME/HSR/StarRail_Data/Plugins/x86_64");
    if !hsr_plugins.is_dir() {
        return;
    }
    let bin = PathBuf::from(runner_binary());
    let targets = [
        "AccountPlatNative.dll",
        "HYPass.dll",
        "HoYoNetworkSDK.dll",
        "HoYoSDKNetworkFallback.dll",
        "cri_ware_unity.dll",
        "cri_mana_vpx.dll",
        "kcp.dll",
        "xlua.dll",
        "xluau.dll",
        "GfxPluginHoYoChannel.dll",
        "HoYoChannel.dll",
        "Astrolabe.dll",
        "d3dcompiler_47.dll",
    ];
    let mut os_missing = Vec::new();
    for dll in targets {
        let path = hsr_plugins.join(dll);
        assert!(path.is_file(), "expected target DLL at {}", path.display());
        let out = match Command::new(&bin).args(["inspect"]).arg(&path).output() {
            Ok(o) => o,
            Err(err) => panic!("failed to inspect {dll}: {err}"),
        };
        assert_eq!(out.status.code(), Some(0), "inspect failed on {dll}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim_start();
            if let Some(sym) = trimmed.strip_prefix("[MISSING] ") {
                let lower = sym.to_ascii_lowercase();
                let is_external_dxvk =
                    lower == "dxgi.dll!createdxgifactory" || lower == "d3d11.dll!d3d11createdevice";
                if !is_external_dxvk {
                    os_missing.push(format!("{dll}: {sym}"));
                }
            }
        }
    }
    assert!(
        os_missing.is_empty(),
        "unexpected missing OS symbols on Wave 4C 13 target DLLs:\n{}",
        os_missing.join("\n")
    );
}

#[test]
fn wave_five_a_dinput8_ucrt_and_fallback_after_disk_pass_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m5/build/wave5a_plugins_ucrt_test.exe");
    let probe_dll = repo_root.join("fixtures/windows-m5/build/vcruntime140_override_probe.dll");
    if !wayland_bin.is_file() || !test_exe.is_file() || !probe_dll.is_file() {
        return;
    }

    // Jalur 1: Tanpa `vcruntime140.dll` di disk -> wajib fallback ke builtin host.
    let out_builtin = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave5a builtin fixture: {err}"),
    };
    let stdout_b = String::from_utf8_lossy(&out_builtin.stdout);
    let stderr_b = String::from_utf8_lossy(&out_builtin.stderr);
    assert_eq!(
        out_builtin.status.code(),
        Some(0),
        "builtin stdout:\n{stdout_b}\nstderr:\n{stderr_b}"
    );
    for marker in [
        "DINPUT8_OK=1",
        "EXEC_STATE_OK=1",
        "STRCMP_OK=1",
        "UCRT_OK=1",
        "USER32_OK=1",
        "VCR_SOURCE=BUILTIN",
        "PASS: wave5a-complete",
    ] {
        assert!(
            stdout_b.contains(marker),
            "missing {marker} in builtin stdout:\n{stdout_b}"
        );
    }

    // Jalur 2: Dengan `vcruntime140.dll` sintetis di direktori exe -> wajib muat PE disk.
    let temp_dir = std::env::temp_dir().join(format!("win64_wave5a_fb_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    if let Err(err) = fs::create_dir_all(&temp_dir) {
        panic!("failed to create temp dir: {err}");
    }
    let copied_exe = temp_dir.join("wave5a_plugins_ucrt_test.exe");
    let copied_dll = temp_dir.join("vcruntime140.dll");
    if let Err(err) = fs::copy(&test_exe, &copied_exe) {
        let _ = fs::remove_dir_all(&temp_dir);
        panic!("failed to copy exe: {err}");
    }
    if let Err(err) = fs::copy(&probe_dll, &copied_dll) {
        let _ = fs::remove_dir_all(&temp_dir);
        panic!("failed to copy override dll: {err}");
    }
    let out_disk = match Command::new(&wayland_bin).arg("run").arg(&copied_exe).output() {
        Ok(o) => o,
        Err(err) => {
            let _ = fs::remove_dir_all(&temp_dir);
            panic!("failed to run wave5a disk-override fixture: {err}");
        }
    };
    let _ = fs::remove_dir_all(&temp_dir);
    let stdout_d = String::from_utf8_lossy(&out_disk.stdout);
    let stderr_d = String::from_utf8_lossy(&out_disk.stderr);
    assert_eq!(
        out_disk.status.code(),
        Some(0),
        "disk stdout:\n{stdout_d}\nstderr:\n{stderr_d}"
    );
    for marker in [
        "DINPUT8_OK=1",
        "EXEC_STATE_OK=1",
        "STRCMP_OK=1",
        "UCRT_OK=1",
        "USER32_OK=1",
        "VCR_SOURCE=DISK",
        "PASS: wave5a-complete",
    ] {
        assert!(
            stdout_d.contains(marker),
            "missing {marker} in disk stdout:\n{stdout_d}"
        );
    }
}

#[test]
fn wave_five_a_inspect_all_35_non_cef_plugins_and_starrail_has_zero_os_missing() {
    let hsr_root = PathBuf::from("/mnt/SSD_Data/GAME/HSR");
    let hsr_plugins = hsr_root.join("StarRail_Data/Plugins/x86_64");
    if !hsr_plugins.is_dir() {
        return;
    }
    let cef = ["zf_cef.dll", "zfembedweb.dll", "zfproxyweb.dll", "chrome_elf.dll"];
    let mut targets: Vec<PathBuf> = match fs::read_dir(&hsr_plugins) {
        Ok(iter) => iter
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                let ext_ok = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("dll"));
                let name_low = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                ext_ok && !cef.contains(&name_low.as_str())
            })
            .collect(),
        Err(err) => panic!("failed to read HSR plugins dir: {err}"),
    };
    targets.sort();
    assert_eq!(targets.len(), 35, "expected 35 non-CEF plugin DLLs");
    let starrail_exe = hsr_root.join("StarRail.exe");
    if starrail_exe.is_file() {
        targets.push(starrail_exe);
    }

    let bin = PathBuf::from(runner_binary());
    let mut os_missing = Vec::new();
    for path in targets {
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");
        let out = match Command::new(&bin).args(["inspect"]).arg(&path).output() {
            Ok(o) => o,
            Err(err) => panic!("failed to inspect {label}: {err}"),
        };
        assert_eq!(out.status.code(), Some(0), "inspect failed on {label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim_start();
            if let Some(sym) = trimmed.strip_prefix("[MISSING] ") {
                let lower = sym.to_ascii_lowercase();
                let is_external_disk = lower == "dxgi.dll!createdxgifactory"
                    || lower == "dxgi.dll!createdxgifactory1"
                    || lower == "d3d11.dll!d3d11createdevice"
                    || lower == "unityplayer.dll!unitymain";
                if !is_external_disk {
                    os_missing.push(format!("{label}: {sym}"));
                }
            }
        }
    }
    assert!(
        os_missing.is_empty(),
        "unexpected missing OS symbols on Wave 5A 35 non-CEF plugins + StarRail.exe:\n{}",
        os_missing.join("\n")
    );
}

#[test]
fn wave_five_b_cef_modules_and_ordinals_pass_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe = repo_root.join("fixtures/windows-m5/build/wave5b_cef_ordinals_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave5b fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for marker in [
        "WINSPOOL_OK=1",
        "UXTHEME_OK=1",
        "DWM_OK=1",
        "ORDINALS_OK=1",
        "K32_CEF_OK=1",
        "USER32_CEF_OK=1",
        "GDI32_CEF_OK=1",
        "PASS: wave5b-complete",
    ] {
        assert!(stdout.contains(marker), "missing {marker} in stdout:\n{stdout}");
    }
}

#[test]
fn wave_five_b_inspect_all_39_plugins_starrail_and_zfgamebrowser_has_zero_os_missing() {
    let hsr_root = PathBuf::from("/mnt/SSD_Data/GAME/HSR");
    let hsr_plugins = hsr_root.join("StarRail_Data/Plugins/x86_64");
    if !hsr_plugins.is_dir() {
        return;
    }
    let mut targets: Vec<PathBuf> = match fs::read_dir(&hsr_plugins) {
        Ok(iter) => iter
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("dll"))
            })
            .collect(),
        Err(err) => panic!("failed to read HSR plugins dir: {err}"),
    };
    targets.sort();
    assert_eq!(targets.len(), 39, "expected all 39 HSR plugin DLLs");
    let starrail_exe = hsr_root.join("StarRail.exe");
    let zf_browser = hsr_plugins.join("ZFGameBrowser.exe");
    if starrail_exe.is_file() {
        targets.push(starrail_exe);
    }
    if zf_browser.is_file() {
        targets.push(zf_browser);
    }
    assert_eq!(targets.len(), 41, "expected 39 DLLs + StarRail.exe + ZFGameBrowser.exe");

    let bin = PathBuf::from(runner_binary());
    let mut os_missing = Vec::new();
    for path in targets {
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");
        let out = match Command::new(&bin).args(["inspect"]).arg(&path).output() {
            Ok(o) => o,
            Err(err) => panic!("failed to inspect {label}: {err}"),
        };
        assert_eq!(out.status.code(), Some(0), "inspect failed on {label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim_start();
            if let Some(sym) = trimmed.strip_prefix("[MISSING] ") {
                let lower = sym.to_ascii_lowercase();
                let is_external_disk = lower.starts_with("zf_cef.dll!")
                    || lower.starts_with("chrome_elf.dll!")
                    || lower == "dxgi.dll!createdxgifactory"
                    || lower == "dxgi.dll!createdxgifactory1"
                    || lower == "d3d11.dll!d3d11createdevice"
                    || lower == "unityplayer.dll!unitymain";
                if !is_external_disk {
                    os_missing.push(format!("{label}: {sym}"));
                }
            }
        }
    }
    assert!(
        os_missing.is_empty(),
        "unexpected missing OS symbols across all 41 HSR binaries:\n{}",
        os_missing.join("\n")
    );
}

#[test]
fn wave_five_c_token_crypto_wvsprintf_and_display_enum_pass_e2e() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let wayland_bin = repo_root.join("target/release/win64-wayland-runner");
    let test_exe =
        repo_root.join("fixtures/windows-m5/build/wave5c_token_crypto_format_test.exe");
    if !wayland_bin.is_file() || !test_exe.is_file() {
        return;
    }
    let out = match Command::new(&wayland_bin).arg("run").arg(&test_exe).output() {
        Ok(o) => o,
        Err(err) => panic!("failed to run wave5c fixture: {err}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for marker in [
        "TOKEN_OK=1",
        "LEGACY_SHA256_OK=1",
        "WVSPRINTF_OK=1",
        "DISPLAY_ENUM_OK=1",
        "PASS: wave5c-complete",
    ] {
        assert!(stdout.contains(marker), "missing {marker} in stdout:\n{stdout}");
    }
}

#[test]
fn cli_parses_double_dash_and_guest_arguments_without_consuming_guest_flags() {
    let args: [&[u8]; 8] = [
        b"run\0",
        b"--prefix=/tmp/p\0",
        b"--\0",
        b"app.exe\0",
        b"--type=renderer\0",
        b"--flag\0",
        b"with space\0",
        b"--no-sandbox\0",
    ];
    let parsed = match cli::parse_args(&args) {
        Ok(cmd) => cmd,
        Err(msg) => panic!("expected parse_args to succeed, got: {msg}"),
    };
    let cli::Command::Run {
        path_nul,
        prefix_nul,
        guest_args,
        ..
    } = parsed
    else {
        panic!("expected Command::Run");
    };
    assert_eq!(path_nul, b"app.exe\0");
    assert_eq!(prefix_nul, Some(b"/tmp/p".as_slice()));
    assert_eq!(
        guest_args,
        vec![
            b"--type=renderer\0".as_slice(),
            b"--flag\0".as_slice(),
            b"with space\0".as_slice(),
            b"--no-sandbox\0".as_slice(),
        ]
    );
}
