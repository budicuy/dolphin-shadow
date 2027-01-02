// Copyright (c) budicuy by dolphin developer 2026
//! Unit test modul CLI `dolphin-shadow`.

use super::{parse_run_args, resolve_ipc_root};

#[test]
fn runner_cli_splits_runner_flags_and_guest_args_after_exe_or_double_dash() {
    let args = vec![
        "run".to_string(),
        "--prefix=/tmp/pfx".to_string(),
        "--".to_string(),
        "D:\\App\\browser.exe".to_string(),
        "--type=renderer".to_string(),
        "--zfb-channel=pipe 1".to_string(),
    ];
    let parsed = match parse_run_args(&args) {
        Ok(p) => p,
        Err(err) => panic!("parse_run_args with -- failed: {err}"),
    };
    assert_eq!(parsed.exe_path, "D:\\App\\browser.exe");
    assert_eq!(parsed.prefix_override.as_deref(), Some("/tmp/pfx"));
    assert_eq!(
        parsed.guest_args,
        vec!["--type=renderer".to_string(), "--zfb-channel=pipe 1".to_string()]
    );

    let args_no_sep = vec![
        "run".to_string(),
        "--prefix=/tmp/pfx".to_string(),
        "app.exe".to_string(),
        "--no-sandbox".to_string(),
        "--flag=1".to_string(),
    ];
    let parsed2 = match parse_run_args(&args_no_sep) {
        Ok(p) => p,
        Err(err) => panic!("parse_run_args without -- failed: {err}"),
    };
    assert_eq!(parsed2.exe_path, "app.exe");
    assert_eq!(
        parsed2.guest_args,
        vec!["--no-sandbox".to_string(), "--flag=1".to_string()]
    );
}

#[test]
fn resolve_ipc_root_uses_prefix_or_temp_dir_never_exe_parent() {
    let (thin, cleanup_thin) = resolve_ipc_root(None, Some("/tmp/my_pfx"), 4242, Some("/run/user/1000"));
    assert_eq!(thin, "/tmp/my_pfx/.runtime-ipc");
    assert!(!cleanup_thin);

    let (inherited, cleanup_inh) = resolve_ipc_root(Some("/tmp/parent_ipc"), Some("/tmp/other"), 4242, Some("/run/user/1000"));
    assert_eq!(inherited, "/tmp/parent_ipc");
    assert!(!cleanup_inh);

    let (flat_xdg, cleanup_xdg) = resolve_ipc_root(None, None, 4242, Some("/run/user/1000"));
    assert_eq!(flat_xdg, "/run/user/1000/win64-ipc-4242");
    assert!(cleanup_xdg);

    let (flat_tmp, cleanup_tmp) = resolve_ipc_root(None, None, 4242, None);
    assert!(flat_tmp.starts_with("/tmp/win64-ipc-") && flat_tmp.ends_with("-4242"));
    assert!(cleanup_tmp);
}

#[test]
fn build_quoted_cmdline_escapes_embedded_quotes_and_trailing_backslashes() {
    let out = super::build_quoted_cmdline(
        "D:\\App\\app.exe",
        &[
            "--zfb-channel=\"a b\"".to_string(),
            "C:\\dir with space\\".to_string(),
        ],
    );
    assert_eq!(
        out,
        "\"D:\\App\\app.exe\" \"--zfb-channel=\\\"a b\\\"\" \"C:\\dir with space\\\\\""
    );
}

#[test]
fn parse_run_args_does_not_forward_block_first_net_req_to_children() {
    let args = vec![
        "run".to_string(),
        "--prefix=/tmp/pfx".to_string(),
        "--block-first-net-req".to_string(),
        "--stub-wintrust".to_string(),
        "--".to_string(),
        "app.exe".to_string(),
    ];
    let parsed = match parse_run_args(&args) {
        Ok(p) => p,
        Err(err) => panic!("parse_run_args failed: {err}"),
    };
    assert!(parsed.block_first_net);
    assert!(
        !parsed.forwarded_flags.iter().any(|f| f == "--block-first-net-req"),
        "child processes must not inherit --block-first-net-req: {:?}",
        parsed.forwarded_flags
    );
    assert!(parsed.forwarded_flags.iter().any(|f| f == "--stub-wintrust"));
}

#[test]
fn dxvk_state_cache_uses_windows_drive_c_path_and_creates_host_dir() {
    let tmp = std::env::temp_dir().join(format!(
        "win64_dxvk_cache_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let pfx = tmp.to_string_lossy().to_string();
    let win_path = super::prepare_dxvk_state_cache_windows_path(&pfx);
    assert_eq!(win_path, r"C:\dxvk_cache");
    assert!(tmp.join("drive_c").join("dxvk_cache").is_dir());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_parses_compat_builtin_dos_stub_and_forwards_it() {
    let args = vec![
        "run".to_string(),
        "--compat-builtin-dos-stub".to_string(),
        "--".to_string(),
        "app.exe".to_string(),
    ];
    let parsed = match parse_run_args(&args) {
        Ok(p) => p,
        Err(err) => panic!("parse_run_args failed: {err}"),
    };
    assert!(parsed.compat_builtin_dos_stub);
    assert!(parsed.forwarded_flags.iter().any(|f| f == "--compat-builtin-dos-stub"));
}

#[test]
fn parse_run_args_use_steam_shim_is_not_forwarded_and_strips_emulate_parent() {
    let args = vec![
        "run".to_string(),
        "--prefix=/tmp/pfx".to_string(),
        "--use-steam-shim".to_string(),
        "--emulate-parent-process=steam.exe".to_string(),
        "--".to_string(),
        "game.exe".to_string(),
    ];
    let parsed = match parse_run_args(&args) {
        Ok(p) => p,
        Err(err) => panic!("parse_run_args failed: {err}"),
    };
    assert!(parsed.use_steam_shim);
    assert!(!parsed.forwarded_flags.iter().any(|f| f == "--use-steam-shim"));
    assert!(!parsed.forwarded_flags.iter().any(|f| f.starts_with("--emulate-parent-process=")));
}

#[test]
fn build_steam_shim_launch_plan_computes_dos_cmdline_and_one_hop_block_flag() {
    let plan = super::build_steam_shim_launch_plan(
        "/tmp/pfx",
        r"D:\Game.exe",
        &["-force-d3d11".to_string()],
        true,
    );
    assert_eq!(plan.shim_prefix_dest, "/tmp/pfx/drive_c/windows/system32/steam.exe");
    assert_eq!(
        plan.guest_cmdline,
        "\"C:\\windows\\system32\\steam.exe\" \"D:\\Game.exe\" -force-d3d11"
    );
    assert_eq!(plan.one_hop_child_args, vec!["--block-first-net-req".to_string()]);
    assert!(plan.strip_block_first_env_for_children);
}

#[test]
fn steam_shim_plan_forwards_block_first_net_one_hop_and_strips_emulate_parent() {
    let args = vec![
        "run".to_string(),
        "--prefix=/tmp/pfx".to_string(),
        "--use-steam-shim".to_string(),
        "--block-first-net-req".to_string(),
        "--emulate-parent-process=steam.exe".to_string(),
        "--stub-wintrust".to_string(),
        "--".to_string(),
        "D:\\Game\\game.exe".to_string(),
        "-force-d3d11".to_string(),
    ];
    let parsed = match parse_run_args(&args) {
        Ok(p) => p,
        Err(err) => panic!("parse_run_args failed: {err}"),
    };
    assert!(parsed.use_steam_shim);
    assert!(parsed.block_first_net);
    assert!(!parsed
        .forwarded_flags
        .iter()
        .any(|f| f.starts_with("--emulate-parent-process")));
    assert!(!parsed
        .forwarded_flags
        .iter()
        .any(|f| f == "--block-first-net-req"));
    assert!(parsed.forwarded_flags.iter().any(|f| f == "--stub-wintrust"));

    let plan = super::build_steam_shim_launch_plan(
        "/tmp/pfx",
        &parsed.exe_path,
        &parsed.guest_args,
        parsed.block_first_net,
    );
    assert_eq!(plan.one_hop_child_args, vec!["--block-first-net-req".to_string()]);
    assert!(plan.strip_block_first_env_for_children);
}

#[test]
fn resolve_auto_drive_d_forwards_flag_for_external_exe_and_skips_explicit_or_drive_c() {
    assert_eq!(
        super::resolve_auto_drive_d_flag(false, "/mnt/SSD_Data/GAME/HSR", "/tmp/pfx"),
        Some((
            "/mnt/SSD_Data/GAME/HSR".to_string(),
            "--drive=D=/mnt/SSD_Data/GAME/HSR".to_string(),
        ))
    );
    assert_eq!(
        super::resolve_auto_drive_d_flag(true, "/mnt/SSD_Data/GAME/HSR", "/tmp/pfx"),
        None
    );
    assert_eq!(
        super::resolve_auto_drive_d_flag(false, "/tmp/pfx/drive_c/windows/system32", "/tmp/pfx"),
        None
    );
    assert_eq!(
        super::resolve_auto_drive_d_flag(false, "/tmp/pfx/drive_c", "/tmp/pfx"),
        None
    );
}

#[test]
fn cli_direct_run_parses_profile_prefix_kv_and_preserves_exe_with_equals() {
    let args = vec![
        "PROFILE=demo".to_string(),
        "PREFIX=/tmp/p".to_string(),
        "Game.exe".to_string(),
        "-w".to_string(),
    ];
    let parsed = match parse_run_args(&args) {
        Ok(p) => p,
        Err(err) => panic!("direct-run parse failed: {err}"),
    };
    assert_eq!(parsed.profile_spec.as_deref(), Some("demo"));
    assert_eq!(parsed.prefix_override.as_deref(), Some("/tmp/p"));
    assert_eq!(parsed.exe_path, "Game.exe");
    assert_eq!(parsed.guest_args, vec!["-w".to_string()]);
    assert!(parsed.forwarded_flags.iter().any(|f| f == "--prefix=/tmp/p"));
    assert!(!parsed.forwarded_flags.iter().any(|f| f.starts_with("PROFILE=")));

    let exe_eq = vec!["/games/Game=1.exe".to_string(), "-a".to_string()];
    let parsed_eq = match parse_run_args(&exe_eq) {
        Ok(p) => p,
        Err(err) => panic!("exe with = parse failed: {err}"),
    };
    assert_eq!(parsed_eq.exe_path, "/games/Game=1.exe");
    assert_eq!(parsed_eq.guest_args, vec!["-a".to_string()]);
    assert_eq!(parsed_eq.profile_spec, None);

    let after_dd = vec!["--".to_string(), "PROFILE=not_a_flag.exe".to_string()];
    let parsed_dd = match parse_run_args(&after_dd) {
        Ok(p) => p,
        Err(err) => panic!("after -- parse failed: {err}"),
    };
    assert_eq!(parsed_dd.exe_path, "PROFILE=not_a_flag.exe");
    assert_eq!(parsed_dd.profile_spec, None);

    assert!(parse_run_args(&["PROFILE=".to_string()]).is_err());
    assert!(parse_run_args(&["PREFIX=".to_string()]).is_err());

    let no_prof = vec![
        "run".to_string(),
        "--no-profile".to_string(),
        "--profile=demo".to_string(),
        "Game.exe".to_string(),
    ];
    let parsed_np = match parse_run_args(&no_prof) {
        Ok(p) => p,
        Err(err) => panic!("no-profile parse failed: {err}"),
    };
    assert!(parsed_np.no_profile);
    assert_eq!(parsed_np.profile_spec.as_deref(), Some("demo"));
    assert!(!parsed_np.forwarded_flags.iter().any(|f| f == "--no-profile"));
    assert!(!parsed_np.forwarded_flags.iter().any(|f| f.starts_with("--profile=")));
}

#[test]
fn cli_resolve_prefix_path_supports_proton_envs_default_thin_and_preserves_flat_legacy() {
    assert_eq!(
        super::resolve_prefix_path(
            Some("/cli"),
            Some("/win64"),
            Some("/wine"),
            Some("/compat"),
            true,
            Some("demo"),
            Some("/xdg"),
            Some("/home/u"),
        )
        .as_deref(),
        Some("/cli")
    );
    assert_eq!(
        super::resolve_prefix_path(
            None,
            Some("/win64"),
            Some("/wine"),
            Some("/compat"),
            false,
            None,
            None,
            None,
        )
        .as_deref(),
        Some("/win64")
    );
    assert_eq!(
        super::resolve_prefix_path(
            None,
            None,
            Some("/wine"),
            Some("/compat"),
            false,
            None,
            None,
            None,
        )
        .as_deref(),
        Some("/wine")
    );
    assert_eq!(
        super::resolve_prefix_path(
            None,
            None,
            None,
            Some("/mnt/compat/"),
            false,
            None,
            None,
            None,
        )
        .as_deref(),
        Some("/mnt/compat/pfx")
    );
    assert_eq!(
        super::resolve_prefix_path(
            None,
            None,
            None,
            None,
            true,
            Some("demo"),
            Some("/home/u/.local/share"),
            Some("/home/u"),
        )
        .as_deref(),
        Some("/home/u/.local/share/dolphin-shadow/prefixes/demo")
    );
    assert_eq!(
        super::resolve_prefix_path(
            None,
            None,
            None,
            None,
            true,
            None,
            None,
            Some("/home/u"),
        )
        .as_deref(),
        Some("/home/u/.local/share/dolphin-shadow/prefixes/default")
    );
    assert_eq!(
        super::resolve_prefix_path(None, None, None, None, false, None, Some("/xdg"), Some("/home/u")),
        None
    );
}

#[test]
fn cli_merge_default_guest_args_appends_missing_without_duplicating_user_args() {
    let defaults = vec!["-force-d3d11".to_string()];
    let user = vec!["-screen-width".to_string(), "1280".to_string()];
    assert_eq!(
        super::merge_default_guest_args(&defaults, &user),
        vec![
            "-screen-width".to_string(),
            "1280".to_string(),
            "-force-d3d11".to_string(),
        ]
    );
    let user_dup = vec!["-FORCE-D3D11".to_string(), "-popupwindow".to_string()];
    assert_eq!(
        super::merge_default_guest_args(&defaults, &user_dup),
        vec!["-FORCE-D3D11".to_string(), "-popupwindow".to_string()]
    );
}

#[test]
fn cli_steam_shim_candidates_include_runner_dir_and_repo_build_dir() {
    let cands = super::resolve_steam_shim_candidates(
        Some("/custom/steam.exe"),
        Some(std::path::Path::new("/repo/target/release")),
        "/pfx/drive_c/windows/system32/steam.exe",
    );
    assert_eq!(cands[0], std::path::PathBuf::from("/custom/steam.exe"));
    assert_eq!(cands[1], std::path::PathBuf::from("/repo/target/release/steam.exe"));
    assert_eq!(
        cands[2],
        std::path::PathBuf::from("/repo/tools/steam-shim/build/steam.exe")
    );
    assert_eq!(
        cands[3],
        std::path::PathBuf::from("/pfx/drive_c/windows/system32/steam.exe")
    );
    assert_eq!(
        cands[4],
        std::path::PathBuf::from("tools/steam-shim/build/steam.exe")
    );
}

#[test]
fn cli_dispatch_rejects_bad_arity_for_inspect_help_and_wayland_check() {
    assert_eq!(
        super::classify_cli_command(&["-h".to_string()]),
        Ok(super::CliCommand::Help)
    );
    assert_eq!(
        super::classify_cli_command(&["--wayland-check".to_string()]),
        Ok(super::CliCommand::WaylandCheck)
    );
    assert_eq!(
        super::classify_cli_command(&["inspect".to_string(), "a.exe".to_string()]),
        Ok(super::CliCommand::Inspect("a.exe".to_string()))
    );
    assert_eq!(
        super::classify_cli_command(&["PROFILE=demo".to_string(), "Game.exe".to_string()]),
        Ok(super::CliCommand::Run)
    );
    assert!(super::classify_cli_command(&["inspect".to_string()]).is_err());
    assert!(
        super::classify_cli_command(&[
            "inspect".to_string(),
            "a.exe".to_string(),
            "b.exe".to_string()
        ])
        .is_err()
    );
    assert!(super::classify_cli_command(&["-h".to_string(), "extra".to_string()]).is_err());
    assert!(super::classify_cli_command(&["--help".to_string(), "extra".to_string()]).is_err());
    assert!(
        super::classify_cli_command(&["--wayland-check".to_string(), "extra".to_string()])
            .is_err()
    );
}

#[test]
fn cli_resolve_env_profile_spec_rejects_empty_and_non_unicode_instead_of_fallback() {
    assert_eq!(
        super::resolve_env_profile_spec(Err(std::env::VarError::NotPresent)),
        Ok(None)
    );
    assert_eq!(
        super::resolve_env_profile_spec(Ok("demo".to_string())),
        Ok(Some("demo".to_string()))
    );
    assert!(super::resolve_env_profile_spec(Ok(String::new())).is_err());
    assert!(super::resolve_env_profile_spec(Ok("   ".to_string())).is_err());
    assert!(
        super::resolve_env_profile_spec(Err(std::env::VarError::NotUnicode(
            std::ffi::OsString::from("bad")
        )))
        .is_err()
    );
}

#[test]
fn cli_set_canonical_prefix_flag_replaces_relative_prefix_for_children() {
    let mut flags = vec!["--prefix=./rel_pfx".to_string(), "--stub-wintrust".to_string()];
    super::set_canonical_prefix_flag(&mut flags, "/abs/pfx");
    assert_eq!(
        flags,
        vec!["--stub-wintrust".to_string(), "--prefix=/abs/pfx".to_string()]
    );

    let mut empty_flags = vec!["--stub-wintrust".to_string()];
    super::set_canonical_prefix_flag(&mut empty_flags, "/abs/pfx2");
    assert_eq!(
        empty_flags,
        vec!["--stub-wintrust".to_string(), "--prefix=/abs/pfx2".to_string()]
    );
}
