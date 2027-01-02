// Copyright (c) budicuy by dolphin developer 2026
//! Opsi kompatibilitas generik (`PrefixMode`, `CompatOptions`, parser `--drive`).

use smallvec::SmallVec;

use crate::core::path::DriveLetter;

/// PrefixMode - Mode tata letak prefix filesystem Windows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrefixMode {
    /// Mode legacy datar: `C:\` langsung menunjuk direktori executable tanpa efek samping disk.
    #[default]
    FlatLegacy,
    /// Mode prefix tipis: `C:\` menunjuk `<prefix>/drive_c/` dengan `Fonts/`, `AppData/`, dan `dxvk_cache/`.
    ThinPrefix,
}

/// CompatConfigError - Kesalahan validasi argumen pemetaan drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompatConfigError {
    /// Format tidak mengikuti `<HURUF>=<PATH_LINUX>`.
    InvalidFormat,
    /// Huruf drive `Z:` dilarang dipetakan agar root Linux tidak bocor ke guest.
    ForbiddenDriveZ,
    /// Huruf drive `C:` sudah direservasi untuk root prefix.
    ReservedDriveC,
    /// Path tujuan pemetaan drive kosong.
    EmptyDrivePath,
    /// Huruf drive bukan karakter alfabet ASCII.
    InvalidDriveLetter,
}

/// DriverMode - Mode penanganan service driver kernel & perangkat virtual (`--driver-mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DriverMode {
    /// Mode default: Virtual SCM + `DeviceNamespace` terkontrol tanpa mengeksekusi kode `.sys`.
    #[default]
    Safe,
    /// Jalur eskalasi in-process: reserved untuk pemuatan PE `.sys` level-API bila dibutuhkan.
    Host,
}

/// parse_driver_mode - Mem-parse nilai `--driver-mode` / `WIN64_DRIVER_MODE`.
///
/// # Parameters
/// - `raw`: String konfigurasi (`"safe"` atau `"host"`, case-insensitive ASCII).
///
/// # Returns
/// `Ok(DriverMode)` jika valid, atau `Err(CompatConfigError::InvalidFormat)` jika tidak dikenal.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_driver_mode(raw: &str) -> Result<DriverMode, CompatConfigError> {
    if raw.eq_ignore_ascii_case("safe") {
        Ok(DriverMode::Safe)
    } else if raw.eq_ignore_ascii_case("host") {
        Ok(DriverMode::Host)
    } else {
        Err(CompatConfigError::InvalidFormat)
    }
}

/// CompatOptions - Kumpulan flag opt-in kompatibilitas generik (nol hardcode nama game).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompatOptions {
    /// Mode tata letak prefix (`FlatLegacy` atau `ThinPrefix`).
    pub prefix_mode: PrefixMode,
    /// Nama proses induk sintetis opsional (mis. `steam.exe`) untuk snapshot proses.
    pub parent_process_name: Option<SmallVec<[u8; 64]>>,
    /// Menolak `connect`/`send` TCP non-loopback pertama dengan `WSAECONNREFUSED`.
    pub block_first_net_req: bool,
    /// Mengaktifkan stub katalog `wintrust.dll` untuk `CryptCATAdmin*`.
    pub stub_wintrust: bool,
    /// Mode penanganan Virtual SCM / perangkat virtual (`Safe` default).
    pub driver_mode: DriverMode,
    /// Flag eksperimen opt-in (default `false`): menstempel penanda DOS stub kompatibilitas pada DLL sintetis.
    pub compat_builtin_dos_stub: bool,
    /// Mengemulasikan token proses terelevasi (`TokenElevation=1`, `IsUserAnAdmin=1`) bagi game/installer yang memerlukan UAC.
    pub elevated_token: bool,
    /// Daftar basename executable (case-insensitive) yang ditolak spawn oleh `CreateProcess*`.
    pub disabled_exes: SmallVec<[SmallVec<[u8; 64]>; 4]>,
    /// Daftar basename DLL yang diprioritaskan dari `C:\windows\system32\` di atas path lokal/game.
    pub system32_override_dlls: SmallVec<[SmallVec<[u8; 64]>; 4]>,
    /// Daftar akhiran path virtual read-only 0-byte pada batas separator `\`/`/`.
    pub virtual_files: SmallVec<[SmallVec<[u8; 128]>; 4]>,
}

/// path_matches_virtual_suffix - Mengecek kecocokan akhiran path virtual pada batas separator `\` atau `/`.
///
/// # Parameters
/// - `candidate`: Path Windows/Unix lengkap yang sedang diperiksa.
/// - `suffix`: Pola akhiran path relatif (tanpa drive letter).
///
/// # Returns
/// `true` bila `candidate` berakhiran `suffix` secara case-insensitive ASCII tepat pada batas separator
/// atau awal string (mencegah false match substring seperti `XThirdParty/...`).
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn path_matches_virtual_suffix(candidate: &str, suffix: &str) -> bool {
    let cand = candidate.as_bytes();
    let suf = suffix.trim_matches(|c| c == '\\' || c == '/').as_bytes();
    if suf.is_empty() || cand.len() < suf.len() {
        return false;
    }
    let start = cand.len() - suf.len();
    if start > 0 {
        let prev = cand[start - 1];
        if prev != b'\\' && prev != b'/' && prev != b':' {
            return false;
        }
    }
    cand[start..].iter().zip(suf.iter()).all(|(&a, &b)| {
        let na = if a == b'/' { b'\\' } else { a.to_ascii_lowercase() };
        let nb = if b == b'/' { b'\\' } else { b.to_ascii_lowercase() };
        na == nb
    })
}

impl CompatOptions {
    /// parent_process_str - Mengembalikan nama proses induk sintetis bila dikonfigurasi.
    ///
    /// # Returns
    /// `Some(&str)` nama proses induk ASCII/UTF-8, atau `None` jika nonaktif.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn parent_process_str(&self) -> Option<&str> {
        self.parent_process_name
            .as_ref()
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
    }
}

/// parse_drive_spec - Mem-parse spesifikasi `<HURUF>=<PATH_LINUX>` untuk opsi `--drive`.
///
/// # Parameters
/// - `spec`: String argumen CLI (mis. `"D=/mnt/game"`).
///
/// # Returns
/// Pasangan `(DriveLetter, &[u8])` bila huruf drive `'A'..='Y'` selain `'C'` dan path non-kosong.
///
/// # Errors
/// Mengembalikan varian `CompatConfigError` untuk format tidak valid, drive `Z:`, drive `C:`, atau path kosong.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_drive_spec(spec: &str) -> Result<(DriveLetter, &[u8]), CompatConfigError> {
    let (lhs, rhs) = spec.split_once('=').ok_or(CompatConfigError::InvalidFormat)?;
    if lhs.len() != 1 {
        return Err(CompatConfigError::InvalidDriveLetter);
    }
    let ch = lhs.as_bytes()[0].to_ascii_uppercase();
    if ch == b'Z' {
        return Err(CompatConfigError::ForbiddenDriveZ);
    }
    if ch == b'C' {
        return Err(CompatConfigError::ReservedDriveC);
    }
    let letter = DriveLetter::new(ch).map_err(|_| CompatConfigError::InvalidDriveLetter)?;
    if rhs.is_empty() {
        return Err(CompatConfigError::EmptyDrivePath);
    }
    Ok((letter, rhs.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_config_parse_drive_spec_accepts_non_z_and_rejects_z_or_empty() {
        let (letter, path) = match parse_drive_spec("D=/mnt/game") {
            Ok(parsed) => parsed,
            Err(err) => panic!("expected valid drive spec: {err:?}"),
        };
        assert_eq!(letter.as_upper_ascii(), b'D');
        assert_eq!(path, b"/mnt/game");
        assert_eq!(
            parse_drive_spec("Z=/"),
            Err(CompatConfigError::ForbiddenDriveZ)
        );
        assert_eq!(
            parse_drive_spec("z=/tmp"),
            Err(CompatConfigError::ForbiddenDriveZ)
        );
        assert_eq!(
            parse_drive_spec("D="),
            Err(CompatConfigError::EmptyDrivePath)
        );
        assert_eq!(
            parse_drive_spec("C=/tmp"),
            Err(CompatConfigError::ReservedDriveC)
        );
    }

    #[test]
    fn compat_config_driver_mode_defaults_safe_and_parses_safe_or_host() {
        assert_eq!(CompatOptions::default().driver_mode, DriverMode::Safe);
        assert_eq!(parse_driver_mode("safe"), Ok(DriverMode::Safe));
        assert_eq!(parse_driver_mode("HOST"), Ok(DriverMode::Host));
        assert_eq!(
            parse_driver_mode("bogus"),
            Err(CompatConfigError::InvalidFormat)
        );
    }
}
