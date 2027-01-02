// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `profile.rs`.

use super::*;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "profile_test_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(err) = std::fs::create_dir_all(&dir) {
        panic!("failed to create temp dir {}: {err}", dir.display());
    }
    dir
}

#[test]
fn profile_parse_conf_parses_all_keys_comments_crlf_and_quoted_args() {
    let text = "\
# komentar awal\r\n\
\r\n\
match_exe = SampleApp.exe, AltApp.exe\r\n\
use_steam_shim = true\r\n\
emulate_parent_process = steam.exe\r\n\
block_first_net_req = false\r\n\
stub_wintrust = true\r\n\
compat_builtin_dos_stub = true\r\n\
driver_mode = safe\r\n\
default_args = -force-d3d11 \"--title=My App\" -popupwindow\r\n\
";
    let cfg = match parse_profile_conf(text) {
        Ok(c) => c,
        Err(err) => panic!("parse_profile_conf failed: {err}"),
    };
    assert_eq!(cfg.match_exe, vec!["SampleApp.exe", "AltApp.exe"]);
    assert_eq!(cfg.use_steam_shim, Some(true));
    assert_eq!(cfg.emulate_parent_process.as_deref(), Some("steam.exe"));
    assert_eq!(cfg.block_first_net_req, Some(false));
    assert_eq!(cfg.stub_wintrust, Some(true));
    assert_eq!(cfg.compat_builtin_dos_stub, Some(true));
    assert_eq!(cfg.driver_mode, Some(DriverMode::Safe));
    assert_eq!(
        cfg.default_args,
        vec!["-force-d3d11", "--title=My App", "-popupwindow"]
    );
}

#[test]
fn profile_parse_conf_rejects_unknown_key_missing_equals_and_bad_bool() {
    let bad_key = parse_profile_conf("unknown_opt = true\n");
    match bad_key {
        Err(msg) => assert!(msg.contains("line 1"), "expected line number: {msg}"),
        Ok(_) => panic!("expected error for unknown key"),
    }
    let no_eq = parse_profile_conf("# ok\njust_text\n");
    match no_eq {
        Err(msg) => assert!(msg.contains("line 2"), "expected line number: {msg}"),
        Ok(_) => panic!("expected error for missing ="),
    }
    let bad_bool = parse_profile_conf("stub_wintrust = yes\n");
    match bad_bool {
        Err(msg) => assert!(msg.contains("line 1"), "expected line number: {msg}"),
        Ok(_) => panic!("expected error for invalid bool"),
    }
    let bad_driver = parse_profile_conf("driver_mode = turbo\n");
    match bad_driver {
        Err(msg) => assert!(msg.contains("line 1"), "expected line number: {msg}"),
        Ok(_) => panic!("expected error for invalid driver_mode"),
    }
}

#[test]
fn profile_id_validation_rejects_traversal_and_special_chars() {
    assert!(is_valid_profile_id("demo"));
    assert!(is_valid_profile_id("app_2"));
    assert!(is_valid_profile_id("game-1"));
    for bad in ["", "..", "../etc/passwd", "a/b", "a\\b", "demo;rm", "a.b"] {
        assert!(!is_valid_profile_id(bad), "expected invalid id: {bad:?}");
    }
}

#[test]
fn profile_search_dirs_preserves_xdg_exe_repo_cwd_priority() {
    let dirs = profile_search_dirs(
        Some("/xdg/cfg"),
        Some("/home/tester"),
        Some(Path::new("/repo/target/release")),
        Some(Path::new("/work")),
    );
    assert_eq!(
        dirs,
        vec![
            PathBuf::from("/xdg/cfg/dolphin-shadow/profiles"),
            PathBuf::from("/repo/target/release/profiles"),
            PathBuf::from("/repo/target/release/../../profiles"),
            PathBuf::from("/work/profiles"),
        ]
    );
    let fallback_home = profile_search_dirs(None, Some("/home/tester"), None, None);
    assert_eq!(
        fallback_home,
        vec![PathBuf::from("/home/tester/.config/dolphin-shadow/profiles")]
    );
}

#[test]
fn profile_explicit_resolve_prefers_higher_priority_dir_and_supports_explicit_path() {
    let high = unique_temp_dir("high");
    let low = unique_temp_dir("low");
    let custom = unique_temp_dir("custom").join("override.conf");
    let _ = std::fs::write(high.join("demo.conf"), "stub_wintrust = true\n");
    let _ = std::fs::write(low.join("demo.conf"), "stub_wintrust = false\n");
    let _ = std::fs::write(&custom, "block_first_net_req = true\n");

    let cfg = match resolve_explicit_profile("demo", &[high.clone(), low.clone()]) {
        Ok(c) => c,
        Err(err) => panic!("resolve_explicit_profile failed: {err}"),
    };
    assert_eq!(cfg.profile_id.as_deref(), Some("demo"));
    assert_eq!(cfg.stub_wintrust, Some(true));

    let custom_spec = custom.to_string_lossy().to_string();
    let custom_cfg = match resolve_explicit_profile(&custom_spec, &[]) {
        Ok(c) => c,
        Err(err) => panic!("resolve_explicit_profile path failed: {err}"),
    };
    assert_eq!(custom_cfg.profile_id.as_deref(), Some("override"));
    assert_eq!(custom_cfg.block_first_net_req, Some(true));

    assert!(resolve_explicit_profile("missing", &[high.clone(), low.clone()]).is_err());
    assert!(resolve_explicit_profile("../escape", std::slice::from_ref(&high)).is_err());
    assert!(resolve_explicit_profile("", std::slice::from_ref(&high)).is_err());
    assert!(resolve_explicit_profile("/nonexistent/missing.conf", std::slice::from_ref(&high)).is_err());

    let _ = std::fs::remove_dir_all(&high);
    let _ = std::fs::remove_dir_all(&low);
    if let Some(p) = custom.parent() {
        let _ = std::fs::remove_dir_all(p);
    }
}

#[test]
fn profile_match_exe_matches_windows_and_linux_basenames_ignores_non_conf_and_is_sorted() {
    let dir1 = unique_temp_dir("match1");
    let dir2 = unique_temp_dir("match2");
    let _ = std::fs::write(dir1.join("README.md"), "not a conf file\n");
    let _ = std::fs::write(
        dir1.join("b_second.conf"),
        "match_exe = SampleApp.exe\nstub_wintrust = false\n",
    );
    let _ = std::fs::write(
        dir1.join("a_first.conf"),
        "match_exe = SampleApp.exe\nstub_wintrust = true\n",
    );
    let _ = std::fs::write(
        dir2.join("z_lower.conf"),
        "match_exe = SampleApp.exe\nblock_first_net_req = true\n",
    );

    let hit_win = match find_matching_profile_by_exe(
        r"D:\Dir\SampleApp.exe",
        &[dir1.clone(), dir2.clone()],
    ) {
        Ok(Some(c)) => c,
        Ok(None) => panic!("expected matching profile for Windows path"),
        Err(err) => panic!("find_matching_profile_by_exe failed: {err}"),
    };
    assert_eq!(hit_win.profile_id.as_deref(), Some("a_first"));
    assert_eq!(hit_win.stub_wintrust, Some(true));

    let hit_unix = match find_matching_profile_by_exe(
        "/mnt/games/sampleapp.exe",
        &[dir1.clone(), dir2.clone()],
    ) {
        Ok(Some(c)) => c,
        Ok(None) => panic!("expected matching profile for Linux path"),
        Err(err) => panic!("find_matching_profile_by_exe failed: {err}"),
    };
    assert_eq!(hit_unix.profile_id.as_deref(), Some("a_first"));

    match find_matching_profile_by_exe("/mnt/games/unlisted.exe", &[dir1.clone(), dir2.clone()])
    {
        Ok(None) => {}
        other => panic!("expected Ok(None), got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn profile_repo_shipped_conf_files_parse_cleanly() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(err) => panic!("failed to read profiles dir {}: {err}", dir.display()),
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("conf") {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(err) => panic!("failed to read {}: {err}", path.display()),
            };
            let cfg = match parse_profile_conf(&text) {
                Ok(c) => c,
                Err(err) => panic!("invalid profile {}: {err}", path.display()),
            };
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            assert!(
                is_valid_profile_id(stem),
                "invalid shipped profile id stem {stem:?} in {}",
                path.display()
            );
            assert!(
                !cfg.match_exe.is_empty(),
                "shipped profile {} must declare non-empty match_exe",
                path.display()
            );
            count += 1;
        }
    }
    assert!(
        count >= 3,
        "expected at least 3 shipped profile conf files, got {count}"
    );
}

#[test]
fn profile_parser_parses_multiple_env_entries_and_rejects_invalid_or_forbidden_keys() {
    let ok_conf = "\
match_exe = Demo.exe
env = MESA_SHADER_CACHE_MAX_SIZE=20G
env = DXVK_CONFIG=d3d11.maxFrameLatency=1
env = VKD3D_CONFIG=force_static_cbv
env = EMPTY_ALLOWED=
";
    let cfg = match parse_profile_conf(ok_conf) {
        Ok(c) => c,
        Err(err) => panic!("expected valid env entries: {err}"),
    };
    assert_eq!(
        cfg.env,
        vec![
            ("MESA_SHADER_CACHE_MAX_SIZE".to_string(), "20G".to_string()),
            ("DXVK_CONFIG".to_string(), "d3d11.maxFrameLatency=1".to_string()),
            ("VKD3D_CONFIG".to_string(), "force_static_cbv".to_string()),
            ("EMPTY_ALLOWED".to_string(), String::new()),
        ]
    );

    // Tolak seluruh pola terlarang (case-insensitive) dan sintaks rusak.
    for bad in [
        "env = NO_EQUALS\n",
        "env = =value\n",
        "env = BAD-KEY=1\n",
        "env = LD_PRELOAD=/tmp/x.so\n",
        "env = ld_library_path=/tmp\n",
        "env = WIN64_PREFIX=/tmp/p\n",
        "env = XDG_RUNTIME_DIR=/tmp\n",
        "env = DEBUG_INFO=1\n",
        "env = dxvk_log_level=info\n",
        "env = VKD3D_DEBUG=warn\n",
        "env = VKD3D_SHADER_DEBUG=trace\n",
        "env = PATH=/bin\n",
        "env = HOME=/root\n",
        "env = WAYLAND_DISPLAY=wayland-9\n",
        "env = GPU=nvidia\n",
        "env = WINEPREFIX=/tmp\n",
        "env = VK_ICD_FILENAMES=/tmp/evil.json\n",
        "env = vk_driver_files=/tmp/evil.json\n",
        "env = VK_LAYER_PATH=/tmp/layers\n",
        "env = VK_LOADER_DEBUG=all\n",
        "env = OPENSSL_CONF=/tmp/evil.cnf\n",
        "env = OPENSSL_MODULES=/tmp\n",
        "env = SSL_CERT_FILE=/tmp/rogue.pem\n",
        "env = WAYLAND_SOCKET=3\n",
        "env = WAYLAND_DEBUG=1\n",
        "env = MESA_VK_DEVICE_SELECT=10de:1234\n",
        "env = RUST_BACKTRACE=1\n",
        "env = GLIBC_TUNABLES=glibc.malloc.check=1\n",
        "env = GCONV_PATH=/tmp\n",
        "env = PIPEWIRE_MODULE_DIR=/tmp\n",
        "env = SPA_PLUGIN_DIR=/tmp\n",
        "env = HTTP_PROXY=http://127.0.0.1:8080\n",
        "env = WINEDEBUG=+all\n",
        "env = DXVK_LOG_PATH=/tmp\n",
        "env = TMPDIR=/tmp/evil\n",
    ] {
        assert!(
            parse_profile_conf(bad).is_err(),
            "expected rejection for: {bad:?}"
        );
    }
}
