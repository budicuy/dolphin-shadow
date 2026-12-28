// Copyright (c) budicuy by dolphin developer 2026
//! Integration test end-to-end untuk binary `#![no_std]` `win64-runner` dan 3 fixture PE64.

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
    assert!(stdout.contains("[MISSING]"), "stdout: {stdout}");
    assert!(stdout.contains("GetVolumeInformationW"), "stdout: {stdout}");
    assert!(stdout.contains("1 missing"), "stdout: {stdout}");
}

#[test]
fn win64_runner_run_hello_missing_traps_cleanly_with_exit_127() {
    let exe = fixture_path("hello_missing.exe");
    let output = match Command::new(runner_binary()).arg("run").arg(&exe).output() {
        Ok(out) => out,
        Err(err) => panic!("failed to run hello_missing.exe: {err}"),
    };
    assert_eq!(output.status.code(), Some(127));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[MISSING] KERNEL32.dll!GetVolumeInformationW (called from 0x")
            || stderr.contains("[MISSING] kernel32.dll!GetVolumeInformationW (called from 0x"),
        "unexpected stderr: {stderr}"
    );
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
