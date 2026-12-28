// Copyright (c) budicuy by dolphin developer 2026
//! Translasi path Windows (`C:\...`, drive non-`Z:`) menjadi segmen path relatif aman di bawah prefix Linux.

use smallvec::SmallVec;

/// PathError - Kesalahan validasi atau translasi path Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// Path menyebut drive yang tidak terdaftar atau dilarang (`Z:`).
    UnsupportedDrive,
    /// Komponen `..` mencoba keluar dari root mapping drive Linux.
    TraversalOutsidePrefix,
    /// Path kosong setelah normalisasi.
    EmptyPath,
    /// Kapasitas pemetaan drive telah penuh atau root host kosong.
    InvalidDriveMapping,
}

/// DriveLetter - Newtype `#[repr(transparent)]` untuk huruf drive DOS selain `Z:` (`'A'..='Y'`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DriveLetter(u8);

const _: () = assert!(core::mem::size_of::<DriveLetter>() == 1);

impl DriveLetter {
    /// Drive `C:` standar sistem Windows.
    pub const C: Self = Self(b'C');
    /// Drive `D:` default untuk direktori game di luar `drive_c/`.
    pub const D: Self = Self(b'D');

    /// new - Memvalidasi huruf ASCII `'A'..='Y'` (menolak `'Z'`/`'z'` secara eksplisit).
    ///
    /// # Parameters
    /// - `byte`: Karakter huruf drive ASCII (huruf besar atau kecil).
    ///
    /// # Returns
    /// `Ok(DriveLetter)` dalam bentuk huruf besar ASCII.
    ///
    /// # Errors
    /// Mengembalikan `PathError::UnsupportedDrive` bila bukan `'A'..='Y'`.
    ///
    /// # Context
    /// Fungsi `const` murni; huruf `Z:` dilarang agar root `/` Linux tidak bocor ke guest.
    pub const fn new(byte: u8) -> Result<Self, PathError> {
        let upper = byte.to_ascii_uppercase();
        if upper >= b'A' && upper <= b'Y' {
            Ok(Self(upper))
        } else {
            Err(PathError::UnsupportedDrive)
        }
    }

    /// as_upper_ascii - Mengembalikan huruf drive besar ASCII (`b'A'..=b'Y'`).
    ///
    /// # Returns
    /// Byte huruf drive kapital.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn as_upper_ascii(self) -> u8 {
        self.0
    }

    /// bit_index - Mengembalikan indeks bit `0..25` untuk `GetLogicalDrives`.
    ///
    /// # Returns
    /// Nilai `0` untuk `A:`, `2` untuk `C:`, `3` untuk `D:`, dan seterusnya.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn bit_index(self) -> u32 {
        (self.0 - b'A') as u32
    }
}

/// DriveMapping - Satu pasangan huruf drive DOS non-`Z:` dan root direktori host Linux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveMapping {
    /// Huruf drive DOS (`'A'..='Y'`).
    pub letter: DriveLetter,
    /// Path root Linux tanpa byte null dan tanpa slash penutup (kecuali `"/"`).
    host_root: SmallVec<[u8; 256]>,
}

impl DriveMapping {
    /// host_root - Mengembalikan irisan path root Linux tanpa null terminator.
    ///
    /// # Returns
    /// Slice `&[u8]` direktori root Linux milik drive ini.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn host_root(&self) -> &[u8] {
        &self.host_root
    }
}

fn trim_host_root(raw: &[u8]) -> SmallVec<[u8; 256]> {
    let mut trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    while trimmed.len() > 1 && trimmed.ends_with(b"/") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let mut out = SmallVec::<[u8; 256]>::new();
    if trimmed.is_empty() {
        out.push(b'.');
    } else {
        out.extend_from_slice(trimmed);
    }
    out
}

/// DriveMap - Peta drive DOS aktif dalam satu proses (tanpa pemetaan `Z:` otomatis).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveMap {
    mappings: SmallVec<[DriveMapping; 4]>,
    default_drive: DriveLetter,
}

impl DriveMap {
    /// flat_legacy - Membuat peta drive mode legacy M1/M2 (`C:\` langsung ke `root`).
    ///
    /// # Parameters
    /// - `root`: Direktori Linux executable tanpa subfolder `drive_c/`.
    ///
    /// # Returns
    /// `DriveMap` berisi satu drive `C:` agar fixture M1/M2 tidak berubah.
    ///
    /// # Context
    /// Fungsi `no_std` inline-first.
    pub fn flat_legacy(root: &[u8]) -> Self {
        let mut mappings = SmallVec::new();
        mappings.push(DriveMapping {
            letter: DriveLetter::C,
            host_root: trim_host_root(root),
        });
        Self {
            mappings,
            default_drive: DriveLetter::C,
        }
    }

    /// thin_prefix - Membuat peta drive mode prefix tipis (`C:\` ke `<prefix_root>/drive_c`).
    ///
    /// # Parameters
    /// - `prefix_root`: Direktori prefix tipis Linux.
    ///
    /// # Returns
    /// `DriveMap` dengan `C:` menunjuk `<prefix_root>/drive_c`.
    ///
    /// # Context
    /// Fungsi `no_std` inline-first; `Z:` tidak pernah didaftarkan.
    pub fn thin_prefix(prefix_root: &[u8]) -> Self {
        let mut c_root = trim_host_root(prefix_root);
        if !c_root.ends_with(b"/") {
            c_root.push(b'/');
        }
        c_root.extend_from_slice(b"drive_c");
        let mut mappings = SmallVec::new();
        mappings.push(DriveMapping {
            letter: DriveLetter::C,
            host_root: c_root,
        });
        Self {
            mappings,
            default_drive: DriveLetter::C,
        }
    }

    /// add_drive - Mendaftarkan atau memperbarui pemetaan drive non-`Z:`.
    ///
    /// # Parameters
    /// - `letter`: Huruf drive DOS (`'A'..='Y'`).
    /// - `host_root`: Direktori root Linux yang dipetakan.
    ///
    /// # Returns
    /// `Ok(())` bila berhasil disimpan.
    ///
    /// # Errors
    /// Mengembalikan `PathError::InvalidDriveMapping` jika `host_root` kosong atau tabel meluap.
    ///
    /// # Context
    /// Fungsi `no_std` inline-first.
    pub fn add_drive(&mut self, letter: DriveLetter, host_root: &[u8]) -> Result<(), PathError> {
        let cleaned = host_root.strip_suffix(&[0]).unwrap_or(host_root);
        if cleaned.is_empty() {
            return Err(PathError::InvalidDriveMapping);
        }
        let normalized = trim_host_root(cleaned);
        if let Some(existing) = self.mappings.iter_mut().find(|m| m.letter == letter) {
            existing.host_root = normalized;
            return Ok(());
        }
        if self.mappings.len() >= 25 {
            return Err(PathError::InvalidDriveMapping);
        }
        self.mappings.push(DriveMapping {
            letter,
            host_root: normalized,
        });
        Ok(())
    }

    /// find_drive - Mencari pemetaan untuk `letter`.
    ///
    /// # Parameters
    /// - `letter`: Huruf drive DOS.
    ///
    /// # Returns
    /// `Some(&DriveMapping)` jika drive terdaftar.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_drive(&self, letter: DriveLetter) -> Option<&DriveMapping> {
        self.mappings.iter().find(|m| m.letter == letter)
    }

    /// mappings - Mengembalikan seluruh pemetaan drive aktif.
    ///
    /// # Returns
    /// Slice `&[DriveMapping]`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn mappings(&self) -> &[DriveMapping] {
        &self.mappings
    }

    /// default_drive - Mengembalikan huruf drive default untuk path relatif tanpa prefix drive.
    ///
    /// # Returns
    /// `DriveLetter` default.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn default_drive(&self) -> DriveLetter {
        self.default_drive
    }

    /// logical_drives_bitmask - Menghasilkan bitmask Win32 untuk `GetLogicalDrives`.
    ///
    /// # Returns
    /// Bitmask `u32` di mana bit `0` = `A:`, bit `2` = `C:`, dan bit `25` (`Z:`) selalu `0`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn logical_drives_bitmask(&self) -> u32 {
        let mut mask = 0u32;
        for mapping in &self.mappings {
            mask |= 1u32 << mapping.letter.bit_index();
        }
        mask
    }
}

/// RelativePathSegments - Urutan segmen path ter-normalisasi (tanpa traversal keluar prefix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelativePathSegments {
    /// Daftar segmen direktori/nama file berurutan (inline hingga 8 segmen).
    pub segments: SmallVec<[SmallVec<[u8; 32]>; 8]>,
}

/// ResolvedWindowsPath - Hasil translasi path Windows dengan huruf drive yang telah tervalidasi.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWindowsPath {
    /// Drive DOS tujuan yang terdaftar di `DriveMap`.
    pub drive: DriveLetter,
    /// Segmen path relatif aman di bawah root Linux drive tersebut (boleh kosong untuk root `C:\`).
    pub segments: RelativePathSegments,
}

fn normalize_remainder_segments(
    remainder: &str,
    allow_empty: bool,
) -> Result<RelativePathSegments, PathError> {
    let mut segments = SmallVec::<[SmallVec<[u8; 32]>; 8]>::new();
    for raw_part in remainder.split(['\\', '/']) {
        if raw_part.is_empty() || raw_part == "." {
            continue;
        }
        if raw_part == ".." {
            if segments.pop().is_none() {
                return Err(PathError::TraversalOutsidePrefix);
            }
            continue;
        }
        let mut segment = SmallVec::<[u8; 32]>::new();
        segment.extend_from_slice(raw_part.as_bytes());
        segments.push(segment);
    }

    if !allow_empty && segments.is_empty() {
        return Err(PathError::EmptyPath);
    }

    Ok(RelativePathSegments { segments })
}

/// resolve_windows_path_with_drives - Menerjemahkan path Windows memakai `DriveMap` non-`Z:`.
///
/// # Parameters
/// - `windows_path`: Path Windows (`C:\...`, `D:/...`, `\\?\D:\...`, atau relatif).
/// - `drive_map`: Peta drive aktif proses.
///
/// # Returns
/// `ResolvedWindowsPath` berisi drive valid dan segmen relatif ter-normalisasi.
///
/// # Errors
/// Mengembalikan `EmptyPath`, `UnsupportedDrive` (termasuk `Z:`), atau `TraversalOutsidePrefix`.
///
/// # Context
/// Fungsi `no_std` murni dan diverifikasi di bawah Miri.
pub fn resolve_windows_path_with_drives(
    windows_path: &str,
    drive_map: &DriveMap,
) -> Result<ResolvedWindowsPath, PathError> {
    let trimmed = windows_path.trim();
    if trimmed.is_empty() {
        return Err(PathError::EmptyPath);
    }
    let without_extended = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = without_extended.as_bytes();
    let (drive, remainder, has_explicit_drive) = if bytes.len() >= 2 && bytes[1] == b':' {
        let letter = DriveLetter::new(bytes[0])?;
        if drive_map.find_drive(letter).is_none() {
            return Err(PathError::UnsupportedDrive);
        }
        let tail = without_extended.get(2..).ok_or(PathError::EmptyPath)?;
        (letter, tail, true)
    } else {
        (drive_map.default_drive(), without_extended, false)
    };

    let segments = normalize_remainder_segments(remainder, has_explicit_drive)?;
    Ok(ResolvedWindowsPath { drive, segments })
}

/// host_path_to_windows_path - Mengonversi path Linux menjadi path Windows berdasarkan `DriveMap`.
///
/// Memilih kecocokan root terpanjang yang selaras pada batas segmen `/` sehingga `/mnt/game2`
/// tidak keliru cocok dengan root `/mnt/game`.
///
/// # Parameters
/// - `host_path`: Path absolut/relatif Linux tanpa null wajib.
/// - `drive_map`: Peta drive aktif proses.
///
/// # Returns
/// `Some(SmallVec<[u8; 256]>)` berupa path Windows UTF-8 (`D:\HSR\StarRail.exe`), atau `None` jika tidak berada di drive mana pun.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap untuk path hingga 256 byte.
pub fn host_path_to_windows_path(
    host_path: &[u8],
    drive_map: &DriveMap,
) -> Option<SmallVec<[u8; 256]>> {
    let cleaned = host_path.strip_suffix(&[0]).unwrap_or(host_path);
    let mut best: Option<(DriveLetter, &[u8], usize)> = None;

    for mapping in drive_map.mappings() {
        let root = mapping.host_root();
        let tail = if root == b"/" {
            cleaned.strip_prefix(b"/")
        } else if cleaned == root {
            Some(b"".as_slice())
        } else {
            cleaned
                .strip_prefix(root)
                .and_then(|rest| rest.strip_prefix(b"/"))
        };
        if let Some(rest) = tail {
            let root_len = root.len();
            if best.is_none_or(|(_, _, prev_len)| root_len > prev_len) {
                best = Some((mapping.letter, rest, root_len));
            }
        }
    }

    let (letter, tail, _) = best?;
    let mut out = SmallVec::<[u8; 256]>::new();
    out.push(letter.as_upper_ascii());
    out.push(b':');
    out.push(b'\\');
    for &byte in tail {
        if byte == b'/' {
            out.push(b'\\');
        } else {
            out.push(byte);
        }
    }
    Some(out)
}

/// translate_windows_path - Mengonversi path Windows menjadi daftar segmen relatif flat di bawah prefix.
///
/// Mendukung `C:\...`, `C:/...`, awalan `\\?\C:\...`, dan path relatif.
/// Menolak drive selain `C:` dan menolak `..` yang keluar melewati root prefix.
///
/// # Parameters
/// - `windows_path`: String path Windows UTF-8.
///
/// # Returns
/// `RelativePathSegments` berisi segmen nama yang tervalidasi.
///
/// # Errors
/// Mengembalikan `EmptyPath`, `UnsupportedDrive`, atau `TraversalOutsidePrefix`.
///
/// # Context
/// Fungsi `no_std` murni dan diverifikasi di bawah Miri.
pub fn translate_windows_path(windows_path: &str) -> Result<RelativePathSegments, PathError> {
    let trimmed = windows_path.trim();
    if trimmed.is_empty() {
        return Err(PathError::EmptyPath);
    }

    let without_extended = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = without_extended.as_bytes();
    let remainder = if bytes.len() >= 2 && bytes[1] == b':' {
        let drive = bytes[0].to_ascii_lowercase();
        if drive != b'c' {
            return Err(PathError::UnsupportedDrive);
        }
        without_extended.get(2..).ok_or(PathError::EmptyPath)?
    } else {
        without_extended
    };

    normalize_remainder_segments(remainder, false)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    fn seg_strs(parsed: &RelativePathSegments) -> Vec<&str> {
        parsed
            .segments
            .iter()
            .filter_map(|seg| core::str::from_utf8(seg).ok())
            .collect()
    }

    #[test]
    fn translate_windows_path_accepts_c_drive_mixed_separators_and_extended_prefix() {
        let p1 = match translate_windows_path(r"C:\Dir\Sub\file.dll") {
            Ok(path) => path,
            Err(err) => panic!("expected valid C: path: {err:?}"),
        };
        assert_eq!(seg_strs(&p1), ["Dir", "Sub", "file.dll"]);

        let p2 = match translate_windows_path("c:/dir/file.dll") {
            Ok(path) => path,
            Err(err) => panic!("expected valid lowercase c:/ path: {err:?}"),
        };
        assert_eq!(seg_strs(&p2), ["dir", "file.dll"]);

        let p3 = match translate_windows_path(r"\\?\C:\data\out.txt") {
            Ok(path) => path,
            Err(err) => panic!("expected valid extended prefix path: {err:?}"),
        };
        assert_eq!(seg_strs(&p3), ["data", "out.txt"]);

        let p4 = match translate_windows_path(r"dir\a.txt") {
            Ok(path) => path,
            Err(err) => panic!("expected valid relative path: {err:?}"),
        };
        assert_eq!(seg_strs(&p4), ["dir", "a.txt"]);
    }

    #[test]
    fn translate_windows_path_rejects_non_c_drive_and_traversal() {
        assert_eq!(
            translate_windows_path(r"D:\game\a.dll"),
            Err(PathError::UnsupportedDrive)
        );
        assert_eq!(
            translate_windows_path(r"C:\foo\..\..\etc\passwd"),
            Err(PathError::TraversalOutsidePrefix)
        );
        assert_eq!(translate_windows_path(""), Err(PathError::EmptyPath));
        assert_eq!(translate_windows_path(r"C:\"), Err(PathError::EmptyPath));
    }

    #[test]
    fn translate_windows_path_normalizes_dot_and_internal_parent_segments() {
        let parsed = match translate_windows_path(r"C:\a\.\b\..\c.txt") {
            Ok(path) => path,
            Err(err) => panic!("expected normalized path: {err:?}"),
        };
        assert_eq!(seg_strs(&parsed), ["a", "c.txt"]);
    }

    #[test]
    fn drive_map_thin_prefix_resolves_c_d_and_rejects_z_and_traversal() {
        assert_eq!(DriveLetter::new(b'Z'), Err(PathError::UnsupportedDrive));
        assert_eq!(DriveLetter::new(b'z'), Err(PathError::UnsupportedDrive));
        assert_eq!(DriveLetter::new(b'1'), Err(PathError::UnsupportedDrive));

        let drive_c = match DriveLetter::new(b'C') {
            Ok(letter) => letter,
            Err(err) => panic!("expected valid drive C: {err:?}"),
        };
        let drive_d = match DriveLetter::new(b'd') {
            Ok(letter) => letter,
            Err(err) => panic!("expected valid drive D: {err:?}"),
        };
        assert_eq!(drive_d.as_upper_ascii(), b'D');

        let mut map = DriveMap::thin_prefix(b"/tmp/pfx");
        if let Err(err) = map.add_drive(drive_d, b"/mnt/game") {
            panic!("expected drive D registration: {err:?}");
        }

        let resolved_c = match resolve_windows_path_with_drives(r"C:\windows\Fonts\a.ttf", &map) {
            Ok(path) => path,
            Err(err) => panic!("expected C: resolution: {err:?}"),
        };
        assert_eq!(resolved_c.drive, drive_c);
        assert_eq!(seg_strs(&resolved_c.segments), ["windows", "Fonts", "a.ttf"]);
        assert_eq!(
            map.find_drive(drive_c).map(|m| m.host_root()),
            Some(b"/tmp/pfx/drive_c".as_slice())
        );

        let resolved_d = match resolve_windows_path_with_drives(r"D:\HSR\StarRail.exe", &map) {
            Ok(path) => path,
            Err(err) => panic!("expected D: resolution: {err:?}"),
        };
        assert_eq!(resolved_d.drive, drive_d);
        assert_eq!(seg_strs(&resolved_d.segments), ["HSR", "StarRail.exe"]);

        assert_eq!(
            resolve_windows_path_with_drives(r"D:\a\..\..\etc\passwd", &map),
            Err(PathError::TraversalOutsidePrefix)
        );
        assert_eq!(
            resolve_windows_path_with_drives(r"Z:\etc\passwd", &map),
            Err(PathError::UnsupportedDrive)
        );

        let mask = map.logical_drives_bitmask();
        assert_ne!(mask & (1u32 << 2), 0);
        assert_ne!(mask & (1u32 << 3), 0);
        assert_eq!(mask & (1u32 << 25), 0);

        let win_path = host_path_to_windows_path(b"/mnt/game/StarRail.exe", &map);
        assert_eq!(
            win_path.as_ref().and_then(|s| core::str::from_utf8(s).ok()),
            Some(r"D:\StarRail.exe")
        );
        assert_eq!(
            host_path_to_windows_path(b"/mnt/game2/other.exe", &map),
            None
        );
    }
}
