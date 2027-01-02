// Copyright (c) budicuy by dolphin developer 2026
//! Parser dan resolver file profil eksternal `profiles/<id>.conf` (`key = value`, nol dependency baru).

use std::path::{Path, PathBuf};

use windows_runtime::core::compat_config::{DriverMode, parse_driver_mode};

/// ProfileConfig - Konfigurasi profil kompatibilitas eksternal hasil parsing file `.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProfileConfig {
    /// Identitas profil (nama file tanpa `.conf`) bila tersedia dan valid.
    pub(crate) profile_id: Option<String>,
    /// Daftar nama basename executable Windows yang cocok (case-insensitive ASCII).
    pub(crate) match_exe: Vec<String>,
    /// Mengaktifkan peluncuran melalui `steam.exe` shim di `system32`.
    pub(crate) use_steam_shim: Option<bool>,
    /// Nama proses induk sintetis opsional untuk snapshot proses.
    pub(crate) emulate_parent_process: Option<String>,
    /// Menolak `connect`/`send` TCP non-loopback pertama dengan `WSAECONNREFUSED`.
    pub(crate) block_first_net_req: Option<bool>,
    /// Mengaktifkan stub katalog `wintrust.dll` untuk `CryptCATAdmin*`.
    pub(crate) stub_wintrust: Option<bool>,
    /// Mengaktifkan penanda DOS stub kompatibilitas pada DLL sintetis.
    pub(crate) compat_builtin_dos_stub: Option<bool>,
    /// Mengemulasikan token proses terelevasi (`TokenElevation=1`, `IsUserAnAdmin=1`).
    pub(crate) elevated_token: Option<bool>,
    /// Mode penanganan Virtual SCM / perangkat virtual (`safe` atau `host`).
    pub(crate) driver_mode: Option<DriverMode>,
    /// Argumen command line guest default yang ditambahkan bila belum ada.
    pub(crate) default_args: Vec<String>,
    /// Daftar basename executable (case-insensitive) yang ditolak spawn oleh `CreateProcess*`.
    pub(crate) disabled_exes: Vec<String>,
    /// Daftar basename DLL yang diprioritaskan dari `C:\windows\system32\`.
    pub(crate) system32_override_dlls: Vec<String>,
    /// Daftar akhiran path virtual read-only 0-byte pada batas separator.
    pub(crate) virtual_files: Vec<String>,
    /// Daftar variabel environment tambahan `(KEY, VALUE)` dari profil (telah melewati denylist).
    pub(crate) env: Vec<(String, String)>,
}

/// is_forbidden_profile_env_key - Mengecek apakah key environment profil dilarang demi isolasi host & debug.
///
/// # Parameters
/// - `key`: Nama variabel environment kandidat.
///
/// # Returns
/// `true` jika key berada pada prefix/daftar terlarang (case-insensitive ASCII).
pub(crate) fn is_forbidden_profile_env_key(key: &str) -> bool {
    const FORBIDDEN_PREFIXES: &[&str] = &["LD_", "WIN64_", "XDG_"];
    const FORBIDDEN_EXACT: &[&str] = &[
        "DEBUG_INFO",
        "DXVK_LOG_LEVEL",
        "VKD3D_DEBUG",
        "VKD3D_SHADER_DEBUG",
        "PROFILE",
        "PREFIX",
        "GPU",
        "WINEPREFIX",
        "STEAM_COMPAT_DATA_PATH",
        "BLOCK_FIRST_REQ",
        "STUB_WINTRUST",
        "COMPAT_BUILTIN_DOS_STUB",
        "ELEVATED_TOKEN",
        "PATH",
        "HOME",
        "WAYLAND_DISPLAY",
    ];
    let upper = key.to_ascii_uppercase();
    FORBIDDEN_PREFIXES.iter().any(|p| upper.starts_with(p))
        || FORBIDDEN_EXACT.contains(&upper.as_str())
}

/// is_valid_profile_id - Memvalidasi ID profil agar hanya memuat `[a-zA-Z0-9_-]`.
///
/// # Parameters
/// - `id`: String identitas profil kandidat.
///
/// # Returns
/// `true` jika non-kosong dan seluruh byte berada dalam himpunan ASCII `[a-zA-Z0-9_-]`.
///
/// # Context
/// Mencegah path traversal maupun karakter shell berbahaya saat membangun `<id>.conf`.
pub(crate) fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_bool(raw: &str, line_no: usize, key: &str) -> Result<bool, String> {
    if raw.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(format!(
            "profile parse error at line {line_no}: invalid boolean for '{key}': {raw:?} (expected true or false)"
        ))
    }
}

fn split_default_args(raw: &str, line_no: usize) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut token_started = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quote {
            if ch == '\\'
                && let Some(&next) = chars.peek()
                && (next == '"' || next == '\\')
            {
                let _ = chars.next();
                cur.push(next);
            } else if ch == '"' {
                in_quote = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quote = true;
            token_started = true;
        } else if ch.is_whitespace() {
            if token_started {
                out.push(core::mem::take(&mut cur));
                token_started = false;
            }
        } else {
            cur.push(ch);
            token_started = true;
        }
    }
    if in_quote {
        return Err(format!(
            "profile parse error at line {line_no}: unterminated quote in 'default_args'"
        ));
    }
    if token_started {
        out.push(cur);
    }
    Ok(out)
}

/// parse_profile_conf - Mem-parse isi file konfigurasi profil berformat `key = value`.
///
/// # Parameters
/// - `text`: Isi teks file `.conf` (mendukung `\r\n`, baris kosong, dan komentar `#`).
///
/// # Returns
/// `Ok(ProfileConfig)` bila seluruh baris valid.
///
/// # Errors
/// Mengembalikan pesan error beserta nomor baris jika sintaks, key, boolean, atau `driver_mode` tidak valid.
pub(crate) fn parse_profile_conf(text: &str) -> Result<ProfileConfig, String> {
    let mut cfg = ProfileConfig::default();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "profile parse error at line {line_no}: expected 'key = value', got {line:?}"
            ));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match key {
            "match_exe" => {
                for item in val.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        cfg.match_exe.push(trimmed.to_string());
                    }
                }
            }
            "use_steam_shim" => {
                cfg.use_steam_shim = Some(parse_bool(val, line_no, key)?);
            }
            "emulate_parent_process" => {
                if val.is_empty() {
                    return Err(format!(
                        "profile parse error at line {line_no}: 'emulate_parent_process' must not be empty"
                    ));
                }
                cfg.emulate_parent_process = Some(val.to_string());
            }
            "block_first_net_req" => {
                cfg.block_first_net_req = Some(parse_bool(val, line_no, key)?);
            }
            "stub_wintrust" => {
                cfg.stub_wintrust = Some(parse_bool(val, line_no, key)?);
            }
            "compat_builtin_dos_stub" => {
                cfg.compat_builtin_dos_stub = Some(parse_bool(val, line_no, key)?);
            }
            "elevated_token" => {
                cfg.elevated_token = Some(parse_bool(val, line_no, key)?);
            }
            "driver_mode" => {
                let mode = parse_driver_mode(val).map_err(|_| {
                    format!(
                        "profile parse error at line {line_no}: invalid 'driver_mode': {val:?} (expected safe or host)"
                    )
                })?;
                cfg.driver_mode = Some(mode);
            }
            "default_args" => {
                cfg.default_args.extend(split_default_args(val, line_no)?);
            }
            "disabled_exes" => {
                for item in val.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        cfg.disabled_exes.push(trimmed.to_string());
                    }
                }
            }
            "system32_override_dlls" => {
                for item in val.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        cfg.system32_override_dlls.push(trimmed.to_string());
                    }
                }
            }
            "virtual_files" => {
                for item in val.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        cfg.virtual_files.push(trimmed.to_string());
                    }
                }
            }
            "env" => {
                let Some((raw_env_key, raw_env_val)) = val.split_once('=') else {
                    return Err(format!(
                        "profile parse error at line {line_no}: expected 'env = KEY=VALUE', got {val:?}"
                    ));
                };
                let env_key = raw_env_key.trim();
                if env_key.is_empty()
                    || !env_key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(format!(
                        "profile parse error at line {line_no}: invalid env key {env_key:?}"
                    ));
                }
                if is_forbidden_profile_env_key(env_key) {
                    return Err(format!(
                        "profile parse error at line {line_no}: forbidden env key '{env_key}'"
                    ));
                }
                cfg.env
                    .push((env_key.to_string(), raw_env_val.trim().to_string()));
            }
            _ => {
                return Err(format!(
                    "profile parse error at line {line_no}: unknown key '{key}'"
                ));
            }
        }
    }
    Ok(cfg)
}

/// profile_search_dirs - Menyusun daftar direktori pencarian profil sesuai urutan prioritas.
///
/// # Parameters
/// - `xdg_config_home`: Nilai `XDG_CONFIG_HOME` bila diset.
/// - `home`: Nilai `HOME` sebagai fallback `${HOME}/.config`.
/// - `exe_dir`: Direktori induk binary runner aktif.
/// - `cwd`: Working directory proses saat ini.
///
/// # Returns
/// Daftar `PathBuf` berurutan: XDG config → `<exe_dir>/profiles` → `<exe_dir>/../../profiles` → `<cwd>/profiles`.
pub(crate) fn profile_search_dirs(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
    exe_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(xdg).join("dolphin-shadow").join("profiles"));
    } else if let Some(h) = home.filter(|s| !s.is_empty()) {
        dirs.push(
            PathBuf::from(h)
                .join(".config")
                .join("dolphin-shadow")
                .join("profiles"),
        );
    }
    if let Some(exe) = exe_dir {
        dirs.push(exe.join("profiles"));
        dirs.push(exe.join("..").join("..").join("profiles"));
    }
    if let Some(cur) = cwd {
        dirs.push(cur.join("profiles"));
    }
    dirs
}

fn load_profile_file(path: &Path, fallback_id: Option<&str>) -> Result<ProfileConfig, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read profile {}: {err}", path.display()))?;
    let mut cfg = parse_profile_conf(&content)
        .map_err(|err| format!("failed to parse profile {}: {err}", path.display()))?;
    cfg.profile_id = fallback_id
        .map(str::to_string)
        .or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| is_valid_profile_id(s))
                .map(str::to_string)
        });
    Ok(cfg)
}

/// resolve_explicit_profile - Memuat profil dari ID atau path file eksplisit.
///
/// # Parameters
/// - `spec`: ID profil (`[a-zA-Z0-9_-]`) atau path file eksplisit (mengandung `/` atau berakhiran `.conf`).
/// - `search_dirs`: Daftar direktori pencarian berurutan dari `profile_search_dirs`.
///
/// # Returns
/// `Ok(ProfileConfig)` dari berkas pertama yang cocok.
///
/// # Errors
/// Mengembalikan `Err` jika `spec` kosong, ID tidak valid, file tidak ditemukan, atau parsing gagal.
pub(crate) fn resolve_explicit_profile(
    spec: &str,
    search_dirs: &[PathBuf],
) -> Result<ProfileConfig, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("PROFILE must not be empty".to_string());
    }
    if trimmed.contains('/') || trimmed.ends_with(".conf") {
        let path = Path::new(trimmed);
        if !path.is_file() {
            return Err(format!("profile file not found: {}", path.display()));
        }
        return load_profile_file(path, None);
    }
    if !is_valid_profile_id(trimmed) {
        return Err(format!(
            "invalid profile id {trimmed:?}: allowed characters are [a-zA-Z0-9_-]"
        ));
    }
    let filename = format!("{trimmed}.conf");
    for dir in search_dirs {
        let candidate = dir.join(&filename);
        if candidate.is_file() {
            return load_profile_file(&candidate, Some(trimmed));
        }
    }
    Err(format!("profile '{trimmed}' not found in search paths"))
}

fn exe_basename(exe_path: &str) -> &str {
    exe_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(exe_path)
}

/// find_matching_profile_by_exe - Mencari profil pertama yang `match_exe` cocok dengan basename `<exe>`.
///
/// # Parameters
/// - `exe_path`: Path Windows atau Linux executable target.
/// - `search_dirs`: Daftar direktori pencarian berurutan dari `profile_search_dirs`.
///
/// # Returns
/// `Ok(Some(ProfileConfig))` bila ditemukan, atau `Ok(None)` jika tidak ada yang cocok.
///
/// # Errors
/// Mengembalikan `Err` bila file `.conf` yang dipindai gagal dibaca atau di-parse.
pub(crate) fn find_matching_profile_by_exe(
    exe_path: &str,
    search_dirs: &[PathBuf],
) -> Result<Option<ProfileConfig>, String> {
    let target = exe_basename(exe_path);
    if target.is_empty() {
        return Ok(None);
    }
    for dir in search_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut conf_files: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("conf") {
                conf_files.push(p);
            }
        }
        conf_files.sort();
        for path in conf_files {
            let cfg = load_profile_file(&path, None)?;
            if cfg
                .match_exe
                .iter()
                .any(|cand| cand.eq_ignore_ascii_case(target))
            {
                return Ok(Some(cfg));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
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
        ] {
            assert!(
                parse_profile_conf(bad).is_err(),
                "expected rejection for: {bad:?}"
            );
        }
    }
}
