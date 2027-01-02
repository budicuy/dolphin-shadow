// Copyright (c) budicuy by dolphin developer 2026
//! Infrastruktur diagnostik opt-in (`DEBUG_INFO=1`) untuk `wayland-runner` serta sinkronisasi env sidecar.

use linux_host::LoaderTraceMode;

/// parse_env_flag - Memvalidasi nilai env `DEBUG_INFO` (`Some("1")` -> `true`, selainnya `false`).
///
/// # Parameters
/// - `val`: Nilai variabel lingkungan `DEBUG_INFO` opsional.
///
/// # Returns
/// `true` hanya apabila nilainya tepat `"1"`.
pub(crate) fn parse_env_flag(val: Option<&str>) -> bool {
    val.is_some_and(|s| linux_host::debug::parse_debug_info_env(s.as_bytes()))
}

/// resolve_loader_trace_mode - Memetakan flag eksplisit `--trace-loader` tanpa tumpang tindih dengan `--trace-symbols`.
///
/// # Parameters
/// - `trace_loader`: Nilai boolean dari argumen CLI `--trace-loader`.
///
/// # Returns
/// `LoaderTraceMode::MissesOnly` jika `trace_loader` aktif, selainnya `LoaderTraceMode::Disabled`.
pub(crate) fn resolve_loader_trace_mode(trace_loader: bool) -> LoaderTraceMode {
    if trace_loader {
        LoaderTraceMode::MissesOnly
    } else {
        LoaderTraceMode::Disabled
    }
}

/// resolve_sidecar_log_env - Menentukan nilai env log default sidecar DXVK/vkd3d tanpa menimpa override user.
///
/// # Parameters
/// - `debug_enabled`: Status `DEBUG_INFO=1`.
/// - `existing_dxvk`: Nilai env `DXVK_LOG_LEVEL` yang sudah diset user (bila ada).
/// - `existing_vkd3d`: Nilai env `VKD3D_DEBUG` yang sudah diset user (bila ada).
/// - `existing_vkd3d_shader`: Nilai env `VKD3D_SHADER_DEBUG` yang sudah diset user (bila ada).
///
/// # Returns
/// Daftar 3 pasangan `(nama_env, Some(nilai_baru) | None)` yang perlu diterapkan sebelum spawn/Vulkan.
pub(crate) fn resolve_sidecar_log_env(
    debug_enabled: bool,
    existing_dxvk: Option<&str>,
    existing_vkd3d: Option<&str>,
    existing_vkd3d_shader: Option<&str>,
) -> [(&'static str, Option<&'static str>); 3] {
    if debug_enabled {
        [
            ("DXVK_LOG_LEVEL", existing_dxvk.is_none().then_some("info")),
            ("VKD3D_DEBUG", existing_vkd3d.is_none().then_some("warn")),
            ("VKD3D_SHADER_DEBUG", None),
        ]
    } else {
        [
            ("DXVK_LOG_LEVEL", existing_dxvk.is_none().then_some("none")),
            ("VKD3D_DEBUG", existing_vkd3d.is_none().then_some("none")),
            (
                "VKD3D_SHADER_DEBUG",
                existing_vkd3d_shader.is_none().then_some("none"),
            ),
        ]
    }
}

/// has_explicit_wine_dbg_override - Memeriksa apakah user secara eksplisit menyalakan log DXVK/vkd3d non-`none`.
///
/// # Parameters
/// - `existing_dxvk`: Nilai `DXVK_LOG_LEVEL` dari shell user.
/// - `existing_vkd3d`: Nilai `VKD3D_DEBUG` dari shell user.
/// - `existing_vkd3d_shader`: Nilai `VKD3D_SHADER_DEBUG` dari shell user.
///
/// # Returns
/// `true` apabila minimal satu env diset non-kosong dan bukan `"none"` (case-insensitive).
pub(crate) fn has_explicit_wine_dbg_override(
    existing_dxvk: Option<&str>,
    existing_vkd3d: Option<&str>,
    existing_vkd3d_shader: Option<&str>,
) -> bool {
    [existing_dxvk, existing_vkd3d, existing_vkd3d_shader]
        .into_iter()
        .flatten()
        .any(|val| !val.is_empty() && !val.eq_ignore_ascii_case("none"))
}

/// init_from_env - Membaca `DEBUG_INFO=1`, menyinkronkan flag `linux-host`, dan mengonfigurasi env sidecar.
///
/// # Returns
/// `true` apabila `DEBUG_INFO=1` aktif.
///
/// # Context
/// Wajib dipanggil tepat sekali pada awal `run_executable()` dalam kondisi single-thread
/// sebelum `PeerServerGuard::start`, Wayland/Vulkan/PipeWire, atau thread guest mana pun dibuat.
pub(crate) fn init_from_env() -> bool {
    let raw_debug = std::env::var("DEBUG_INFO").ok();
    let enabled = parse_env_flag(raw_debug.as_deref());
    linux_host::debug::set_enabled(enabled);

    let existing_dxvk = std::env::var("DXVK_LOG_LEVEL").ok();
    let existing_vkd3d = std::env::var("VKD3D_DEBUG").ok();
    let existing_vkd3d_shader = std::env::var("VKD3D_SHADER_DEBUG").ok();
    linux_host::debug::set_wine_dbg_override(has_explicit_wine_dbg_override(
        existing_dxvk.as_deref(),
        existing_vkd3d.as_deref(),
        existing_vkd3d_shader.as_deref(),
    ));
    for (key, value_opt) in resolve_sidecar_log_env(
        enabled,
        existing_dxvk.as_deref(),
        existing_vkd3d.as_deref(),
        existing_vkd3d_shader.as_deref(),
    ) {
        if let Some(val) = value_opt {
            linux_host::win32::kernel32::set_env_value(key.as_bytes(), val.as_bytes());
            // SAFETY: Dipanggil di awal `run_executable()` secara ketat single-thread sebelum thread lain dimulai.
            unsafe { std::env::set_var(key, val) };
        }
    }
    enabled
}

/// is_enabled - Mengembalikan status aktif kanal diagnostik `DEBUG_INFO=1`.
#[inline]
pub(crate) fn is_enabled() -> bool {
    linux_host::debug::is_enabled()
}

/// emit_line - Mencetak satu baris diagnostik ke `stderr` pada jalur dingin bila `DEBUG_INFO=1` aktif.
#[cold]
#[inline(never)]
pub(crate) fn emit_line(args: std::fmt::Arguments<'_>) {
    if is_enabled() {
        eprintln!("{args}");
    }
}

/// debug_log - Makro diagnostik opt-in yang hanya mengevaluasi `format_args!` saat `DEBUG_INFO=1` aktif.
macro_rules! debug_log {
    ($($arg:tt)*) => {
        if crate::debug::is_enabled() {
            crate::debug::emit_line(std::format_args!($($arg)*));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_parse_wayland_env_accepts_only_literal_one() {
        assert!(parse_env_flag(Some("1")));
        assert!(!parse_env_flag(None));
        assert!(!parse_env_flag(Some("")));
        assert!(!parse_env_flag(Some("0")));
        assert!(!parse_env_flag(Some("true")));
        assert!(!parse_env_flag(Some("1 ")));
    }

    #[test]
    fn debug_sidecar_env_mutes_dxvk_and_vkd3d_when_disabled() {
        let vars = resolve_sidecar_log_env(false, None, None, None);
        assert_eq!(
            vars,
            [
                ("DXVK_LOG_LEVEL", Some("none")),
                ("VKD3D_DEBUG", Some("none")),
                ("VKD3D_SHADER_DEBUG", Some("none")),
            ]
        );
    }

    #[test]
    fn debug_sidecar_env_preserves_explicit_user_overrides() {
        let vars = resolve_sidecar_log_env(false, Some("warn"), None, Some("info"));
        assert_eq!(
            vars,
            [
                ("DXVK_LOG_LEVEL", None),
                ("VKD3D_DEBUG", Some("none")),
                ("VKD3D_SHADER_DEBUG", None),
            ]
        );
    }

    #[test]
    fn debug_sidecar_env_enables_info_and_warn_when_debug_info_enabled() {
        let vars = resolve_sidecar_log_env(true, None, None, None);
        assert_eq!(
            vars,
            [
                ("DXVK_LOG_LEVEL", Some("info")),
                ("VKD3D_DEBUG", Some("warn")),
                ("VKD3D_SHADER_DEBUG", None),
            ]
        );
    }

    #[test]
    fn wayland_cli_trace_symbols_does_not_enable_loader_trace() {
        assert_eq!(
            resolve_loader_trace_mode(false),
            linux_host::LoaderTraceMode::Disabled
        );
        assert_eq!(
            resolve_loader_trace_mode(true),
            linux_host::LoaderTraceMode::MissesOnly
        );
    }

    #[test]
    fn debug_explicit_sidecar_override_enables_wine_dbg_sink_only_for_active_levels() {
        assert!(!has_explicit_wine_dbg_override(None, None, None));
        assert!(!has_explicit_wine_dbg_override(
            Some(""),
            Some("none"),
            Some("NONE")
        ));
        assert!(has_explicit_wine_dbg_override(Some("info"), None, None));
        assert!(has_explicit_wine_dbg_override(None, Some("warn"), None));
        assert!(has_explicit_wine_dbg_override(None, None, Some("err")));
    }
}
