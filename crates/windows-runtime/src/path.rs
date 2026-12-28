// Copyright (c) budicuy by dolphin developer 2026
//! Translasi path Windows (`C:\...`) menjadi segmen path relatif aman di bawah prefix Linux.

use smallvec::SmallVec;

/// PathError - Kesalahan validasi atau translasi path Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// Path menyebut drive selain `C:` yang tidak didukung di Milestone 1.
    UnsupportedDrive,
    /// Komponen `..` mencoba keluar dari root prefix Linux.
    TraversalOutsidePrefix,
    /// Path kosong setelah normalisasi.
    EmptyPath,
}

/// RelativePathSegments - Urutan segmen path ter-normalisasi (tanpa traversal keluar prefix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelativePathSegments {
    /// Daftar segmen direktori/nama file berurutan (inline hingga 8 segmen).
    pub segments: SmallVec<[SmallVec<[u8; 32]>; 8]>,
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
        without_extended
            .get(2..)
            .ok_or(PathError::EmptyPath)?
    } else {
        without_extended
    };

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

    if segments.is_empty() {
        return Err(PathError::EmptyPath);
    }

    Ok(RelativePathSegments { segments })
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
}
