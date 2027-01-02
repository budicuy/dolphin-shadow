// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `filesystem.rs`.

use super::*;
use crate::platform::syscall::{SEEK_SET, sys_ftruncate, sys_lseek, sys_nanosleep, sys_read, sys_write};

#[test]
fn filesystem_resolves_case_insensitive_nested_path_and_creates_directory() {
    let pid = crate::platform::syscall::sys_getpid();
    let mut root = SmallVec::<[u8; 64]>::new();
    root.extend_from_slice(b"/tmp/win64_fs_test_");
    let mut num_buf = [0u8; 16];
    let mut n = pid;
    let mut digits = 0usize;
    if n == 0 {
        num_buf[0] = b'0';
        digits = 1;
    } else {
        while n > 0 {
            num_buf[digits] = b'0' + u8::try_from(n % 10).unwrap_or(0);
            n /= 10;
            digits += 1;
        }
    }
    for i in (0..digits).rev() {
        root.push(num_buf[i]);
    }
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &root_nul, 0o755);

    let fs = HostFilesystem::new(&root);
    let _ = fs.create_directory(r"C:\SubDir");
    let fd = match fs.open_file(
        r"C:\subdir\Hello.TXT",
        FileAccessMode::ReadWrite,
        FileCreationDisposition::CreateAlways,
    ) {
        Ok(f) => f,
        Err(err) => panic!("expected file creation: {err:?}"),
    };
    assert_eq!(sys_write(fd, b"abcdef"), Ok(6));
    assert_eq!(sys_ftruncate(fd, 4), Ok(()));
    assert_eq!(sys_lseek(fd, 0, SEEK_SET), Ok(0));
    let mut out = [0u8; 4];
    assert_eq!(sys_read(fd, &mut out), Ok(4));
    assert_eq!(&out, b"abcd");
    assert_eq!(sys_close(fd), Ok(()));

    let reopened = match fs.open_file(
        r"c:\SUBDIR\hello.txt",
        FileAccessMode::ReadOnly,
        FileCreationDisposition::OpenExisting,
    ) {
        Ok(f) => f,
        Err(err) => panic!("expected case-insensitive reopen: {err:?}"),
    };
    let _ = sys_close(reopened);
    assert_eq!(sys_nanosleep(1_000_000), Ok(()));
}

#[test]
fn filesystem_rejects_traversal_and_non_c_drive() {
    let fs = HostFilesystem::new(b"/tmp");
    assert_eq!(
        fs.resolve_existing_path(r"C:\..\etc\passwd"),
        Err(HostError::SyscallFailed(Errno::ENOENT))
    );
    assert_eq!(
        fs.resolve_existing_path(r"D:\file.txt"),
        Err(HostError::SyscallFailed(Errno::ENOENT))
    );
}

#[test]
fn host_filesystem_flat_legacy_has_zero_side_effects_on_dir() {
    let pid = crate::platform::syscall::sys_getpid();
    let mut root = SmallVec::<[u8; 64]>::new();
    root.extend_from_slice(b"/tmp/win64_flat_legacy_");
    let mut num_buf = [0u8; 16];
    let mut n = pid;
    let mut digits = 0usize;
    while n > 0 {
        num_buf[digits] = b'0' + u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
        digits += 1;
    }
    for i in (0..digits).rev() {
        root.push(num_buf[i]);
    }
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &root_nul, 0o755);

    let fs = HostFilesystem::new(&root);
    assert_eq!(fs.initialize_thin_prefix(), Ok(()));
    let mut drive_c_nul = root.clone();
    drive_c_nul.extend_from_slice(b"/drive_c\0");
    assert_eq!(
        sys_openat(
            FileDescriptor::AT_FDCWD,
            &drive_c_nul,
            O_RDONLY | O_DIRECTORY | O_CLOEXEC,
            0
        ),
        Err(Errno::ENOENT)
    );
}

#[test]
fn host_filesystem_thin_prefix_creates_layout_maps_non_z_and_syncs_fonts_safely() {
    let pid = crate::platform::syscall::sys_getpid();
    let mut base = SmallVec::<[u8; 96]>::new();
    base.extend_from_slice(b"/tmp/win64_thin_pfx_");
    let mut num_buf = [0u8; 16];
    let mut n = pid;
    let mut digits = 0usize;
    while n > 0 {
        num_buf[digits] = b'0' + u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
        digits += 1;
    }
    for i in (0..digits).rev() {
        base.push(num_buf[i]);
    }
    let mut pfx = base.clone();
    pfx.extend_from_slice(b"_pfx");
    let mut game = base.clone();
    game.extend_from_slice(b"_game");
    let mut font_src = base.clone();
    font_src.extend_from_slice(b"_fonts");

    for dir in [&pfx, &game, &font_src] {
        let mut nul = dir.clone();
        nul.push(0);
        let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &nul, 0o755);
    }
    // Buat 1 font valid, 1 symlink direktori melingkar, dan 1 berkas game di D:
    let mut font_file_nul = font_src.clone();
    font_file_nul.extend_from_slice(b"/demo.ttf\0");
    if let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &font_file_nul,
        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
        0o644,
    ) {
        let _ = sys_write(fd, b"TTF");
        let _ = sys_close(fd);
    }
    let mut loop_link_nul = font_src.clone();
    loop_link_nul.extend_from_slice(b"/loop\0");
    let _ = crate::platform::syscall::sys_symlinkat(b".\0", FileDescriptor::AT_FDCWD, &loop_link_nul);

    let mut game_file_nul = game.clone();
    game_file_nul.extend_from_slice(b"/game.dat\0");
    if let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &game_file_nul,
        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
        0o644,
    ) {
        let _ = sys_write(fd, b"OK");
        let _ = sys_close(fd);
    }

    let mut map = windows_runtime::core::path::DriveMap::thin_prefix(&pfx);
    let Ok(drive_d) = windows_runtime::core::path::DriveLetter::new(b'D') else {
        panic!("expected valid drive D");
    };
    assert_eq!(map.add_drive(drive_d, &game), Ok(()));
    let fs = HostFilesystem::new_with_drives(map, windows_runtime::core::compat_config::PrefixMode::ThinPrefix);
    assert_eq!(fs.initialize_thin_prefix(), Ok(()));
    let missing_dir = b"/nonexistent_fonts_dir_win64";
    let synced = fs.sync_system_fonts_from_sources(&[font_src.as_slice(), missing_dir]);
    assert!(synced >= 1);
    assert!(fs.resolve_existing_path(r"C:\windows\Fonts\demo.ttf").is_ok());
    assert!(fs.resolve_existing_path(r"D:\game.dat").is_ok());
    assert_eq!(
        fs.resolve_existing_path(r"Z:\etc\passwd"),
        Err(HostError::SyscallFailed(Errno::ENOENT))
    );
}

#[test]
fn filesystem_stat_entry_and_filtered_listing_resolve_exact_and_ci() {
    extern crate alloc;
    let pid = crate::platform::syscall::sys_getpid();
    let dir = alloc::format!("/tmp/win64_fs_fast_{pid}");
    let mut dir_nul = dir.as_bytes().to_vec();
    dir_nul.push(0);
    let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o755);

    let f1 = alloc::format!("{dir}/AssetOne.blk");
    let f2 = alloc::format!("{dir}/Other.txt");
    for (p, payload) in [(&f1, b"1234567" as &[u8]), (&f2, b"ab" as &[u8])] {
        let mut nul = p.as_bytes().to_vec();
        nul.push(0);
        if let Ok(fd) = sys_openat(
            FileDescriptor::AT_FDCWD,
            &nul,
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o644,
        ) {
            let _ = sys_write(fd, payload);
            let _ = sys_close(fd);
        }
    }

    let fs = HostFilesystem::new(dir.as_bytes());
    let Ok(exact) = fs.stat_entry(r"C:\AssetOne.blk") else {
        panic!("exact stat_entry must succeed");
    };
    assert_eq!(exact.name.as_slice(), b"AssetOne.blk");
    assert_eq!(exact.size, 7);
    assert_eq!(exact.kind, DirectoryEntryKind::File);

    let Ok(ci) = fs.stat_entry(r"C:\assetone.BLK") else {
        panic!("case-insensitive stat_entry must succeed");
    };
    assert_eq!(ci.name.as_slice(), b"AssetOne.blk");
    assert_eq!(ci.size, 7);

    let Ok(filtered) = fs.list_directory_entries_filtered(r"C:\", |name| {
        name.ends_with(b".blk")
    }) else {
        panic!("list_directory_entries_filtered must succeed");
    };
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name.as_slice(), b"AssetOne.blk");

    for p in [&f1, &f2] {
        let mut nul = p.as_bytes().to_vec();
        nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &nul, 0);
    }
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &dir_nul, 0x200);
}
