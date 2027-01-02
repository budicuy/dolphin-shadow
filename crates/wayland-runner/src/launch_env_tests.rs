// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `launch_env.rs`.

use super::*;

#[test]
fn launch_env_respects_shell_debug_profile_and_hardware_precedence() {
    let profile_env = vec![
        ("MESA_SHADER_CACHE_MAX_SIZE".to_string(), "20G".to_string()),
        ("VKD3D_CONFIG".to_string(), "force_static_cbv".to_string()),
        ("DXVK_CONFIG".to_string(), "d3d11.maxFrameLatency=1".to_string()),
        // Defense-in-depth: key terlarang dari profil tetap disaring.
        ("DXVK_LOG_LEVEL".to_string(), "info".to_string()),
        ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
    ];

    // 1. Mode ThinPrefix dengan shell menimpa `__GL_SHADER_DISK_CACHE_SIZE` dan `VKD3D_CONFIG`.
    let planned = plan_launch_env(
        &profile_env,
        Some("C:\\dxvk_cache"),
        |k| matches!(k, "__GL_SHADER_DISK_CACHE_SIZE" | "VKD3D_CONFIG"),
    );
    let find = |k: &str| planned.iter().find(|e| e.key == k);
    assert_eq!(
        find("MESA_SHADER_CACHE_MAX_SIZE").map(|e| e.value.as_str()),
        Some("20G")
    );
    assert_eq!(
        find("MESA_SHADER_CACHE_DISABLE").map(|e| e.value.as_str()),
        Some("false")
    );
    assert_eq!(
        find("__GL_SHADER_DISK_CACHE").map(|e| e.value.as_str()),
        Some("1")
    );
    assert_eq!(
        find("__GL_SHADER_DISK_CACHE_SKIP_CLEANUP").map(|e| e.value.as_str()),
        Some("1")
    );
    assert!(
        find("__GL_SHADER_DISK_CACHE_SIZE").is_none(),
        "shell override must win"
    );
    assert!(
        find("VKD3D_CONFIG").is_none(),
        "shell override must beat profile"
    );
    assert!(
        find("DXVK_LOG_LEVEL").is_none(),
        "Wave 1 debug invariant must not be overridden"
    );
    assert!(
        find("LD_PRELOAD").is_none(),
        "forbidden loader env must be stripped"
    );
    assert_eq!(
        find("DXVK_STATE_CACHE_PATH").map(|e| (e.value.as_str(), e.set_guest_env)),
        Some(("C:\\dxvk_cache", true))
    );
    assert_eq!(
        find("DXVK_SHADER_CACHE_PATH").map(|e| (e.value.as_str(), e.set_guest_env)),
        Some(("C:\\dxvk_cache", true))
    );
    assert_eq!(
        find("DXVK_CONFIG").map(|e| (e.value.as_str(), e.set_guest_env)),
        Some(("d3d11.maxFrameLatency=1", true))
    );

    // 2. Mode FlatLegacy (tanpa prefix cache dir): env profil & default cache shader NVIDIA/Mesa tetap diterapkan.
    let flat = plan_launch_env(&profile_env, None, |_| false);
    assert!(
        flat.iter()
            .any(|e| e.key == "MESA_SHADER_CACHE_MAX_SIZE" && e.value == "20G")
    );
    assert!(
        flat.iter()
            .any(|e| e.key == "__GL_SHADER_DISK_CACHE_SIZE" && e.value == "10737418240")
    );
    assert!(!flat.iter().any(|e| e.key == "DXVK_STATE_CACHE_PATH"));
}

#[test]
fn launch_env_deduplicates_and_respects_shell_case_insensitively() {
    let profile_env = vec![
        ("dxvk_config".to_string(), "d3d11.maxFrameLatency=1".to_string()),
        ("dxvk_state_cache_path".to_string(), "C:\\custom".to_string()),
        ("DXVK_CONFIG".to_string(), "d3d11.maxFrameLatency=3".to_string()),
    ];
    let planned = plan_launch_env(
        &profile_env,
        Some("C:\\default_cache"),
        |k| k.eq_ignore_ascii_case("DXVK_CONFIG"),
    );
    assert!(
        !planned.iter().any(|e| e.key.eq_ignore_ascii_case("DXVK_CONFIG")),
        "lowercase profile key must not bypass uppercase shell override"
    );
    let cache_entries: Vec<_> = planned
        .iter()
        .filter(|e| e.key.eq_ignore_ascii_case("DXVK_STATE_CACHE_PATH"))
        .collect();
    assert_eq!(
        cache_entries.len(),
        1,
        "case-variant profile key must deduplicate against default cache path"
    );
    assert_eq!(cache_entries[0].value, "C:\\custom");
}
