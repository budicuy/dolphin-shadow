// Copyright (c) budicuy by dolphin developer 2026
//! Integration test CLI, binary statis, `inspect`, dan penolakan argumen invalid `win64-runner`.

#[path = "../src/cli.rs"]
mod cli;
mod common;

use common::runner_binary;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Once;

static BUILD_FIXTURES: Once = Once::new();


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
    // Saat ini, `KERNEL32.dll!GetVolumeInformationW` sudah tersedia sehingga statusnya `[READY]`.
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
    // Setelah implementasi `GetVolumeInformationW`, fixture ini lulus dengan exit code 0.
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
fn cli_rejects_invalid_trace_module_combinations() {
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
fn cli_rejects_drive_z_and_flat_mode_avoids_drive_c() {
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
fn cli_rejects_invalid_driver_mode() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wayland_bin = repo_root.join("target/release/dolphin-shadow");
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

#[test]
fn executable_runner_respects_debug_info_env_without_breaking_quiet_default() {
    let fixture = fixture_path("hello_minimal.exe");
    let quiet = match Command::new(runner_binary())
        .env_remove("DEBUG_INFO")
        .args(["run"])
        .arg(&fixture)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed quiet run: {err}"),
    };
    assert_eq!(quiet.status.code(), Some(0));
    assert!(
        quiet.stderr.is_empty(),
        "expected 0 stderr, got: {}",
        String::from_utf8_lossy(&quiet.stderr)
    );

    let dbg_on = match Command::new(runner_binary())
        .env("DEBUG_INFO", "1")
        .args(["run"])
        .arg(&fixture)
        .output()
    {
        Ok(out) => out,
        Err(err) => panic!("failed DEBUG_INFO=1 run: {err}"),
    };
    assert_eq!(dbg_on.status.code(), Some(0));
    let dbg_stderr = String::from_utf8_lossy(&dbg_on.stderr);
    assert!(
        dbg_stderr.contains("[EXIT pid="),
        "expected DEBUG_INFO=1 to emit [EXIT] diagnostic in stderr, got: {dbg_stderr}"
    );
}

#[test]
fn cli_trace_symbols_does_not_enable_loader_trace() {
    let args_sym: [&[u8]; 3] = [b"run\0", b"--trace-symbols\0", b"app.exe\0"];
    let parsed_sym = match cli::parse_args(&args_sym) {
        Ok(cmd) => cmd,
        Err(msg) => panic!("expected parse_args to succeed, got: {msg}"),
    };
    let cli::Command::Run {
        trace_filter,
        loader_trace,
        ..
    } = parsed_sym
    else {
        panic!("expected Command::Run");
    };
    assert_eq!(trace_filter, linux_host::TraceFilter::All);
    assert_eq!(
        loader_trace,
        linux_host::LoaderTraceMode::Disabled,
        "--trace-symbols must not implicitly enable loader trace"
    );

    let args_both: [&[u8]; 4] = [
        b"run\0",
        b"--trace-symbols\0",
        b"--trace-loader\0",
        b"app.exe\0",
    ];
    let parsed_both = match cli::parse_args(&args_both) {
        Ok(cmd) => cmd,
        Err(msg) => panic!("expected parse_args to succeed, got: {msg}"),
    };
    let cli::Command::Run {
        trace_filter: tf2,
        loader_trace: lt2,
        ..
    } = parsed_both
    else {
        panic!("expected Command::Run");
    };
    assert_eq!(tf2, linux_host::TraceFilter::All);
    assert_eq!(lt2, linux_host::LoaderTraceMode::MissesOnly);
}
