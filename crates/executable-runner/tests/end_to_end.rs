// Copyright (c) budicuy by dolphin developer 2026
//! Integration test end-to-end untuk binary `#![no_std]` `win64-runner`.

use std::process::Command;

fn runner_binary() -> &'static str {
    env!("CARGO_BIN_EXE_win64-runner")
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
