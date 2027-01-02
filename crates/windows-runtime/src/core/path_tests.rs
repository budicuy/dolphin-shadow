// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `path.rs`.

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

    let resolved_d = match resolve_windows_path_with_drives(r"D:\App\SampleApp.exe", &map) {
        Ok(path) => path,
        Err(err) => panic!("expected D: resolution: {err:?}"),
    };
    assert_eq!(resolved_d.drive, drive_d);
    assert_eq!(seg_strs(&resolved_d.segments), ["App", "SampleApp.exe"]);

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

    let win_path = host_path_to_windows_path(b"/mnt/game/SampleApp.exe", &map);
    assert_eq!(
        win_path.as_ref().and_then(|s| core::str::from_utf8(s).ok()),
        Some(r"D:\SampleApp.exe")
    );
    assert_eq!(
        host_path_to_windows_path(b"/mnt/game2/other.exe", &map),
        None
    );
}
