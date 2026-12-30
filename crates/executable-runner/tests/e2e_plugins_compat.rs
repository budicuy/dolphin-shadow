// Copyright (c) budicuy by dolphin developer 2026
//! Integration test IOCP/WinHTTP, DInput8/UCRT, FallbackAfterDisk, CEF ordinals, token/CryptoAPI, dan audit plugin.

mod common;

use common::runner_binary;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn crypto_iocp_timer_winhttp_and_thin_dlls_pass_e2e() {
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
fn inspect_four_login_sdks_and_nine_gameplay_plugins_has_zero_os_missing() {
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
fn dinput8_ucrt_and_fallback_after_disk_pass_e2e() {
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
fn inspect_all_35_non_cef_plugins_and_main_exe_has_zero_os_missing() {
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
    let main_exe = hsr_root.join("StarRail.exe");
    if main_exe.is_file() {
        targets.push(main_exe);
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
fn cef_modules_and_ordinals_pass_e2e() {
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
fn inspect_all_39_plugins_main_exe_and_browser_has_zero_os_missing() {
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
    let main_exe = hsr_root.join("StarRail.exe");
    let browser_exe = hsr_plugins.join("ZFGameBrowser.exe");
    if main_exe.is_file() {
        targets.push(main_exe);
    }
    if browser_exe.is_file() {
        targets.push(browser_exe);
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
fn token_crypto_wvsprintf_and_display_enum_pass_e2e() {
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

