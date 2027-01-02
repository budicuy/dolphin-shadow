// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `namespace.rs`.

use smallvec::SmallVec;

use super::{
    bind_unix_socket_in_dir, connect_unix_socket_in_dir, ensure_ipc_subdirs,
    format_pipe_filename, normalize_ipc_object_hash, unlink_in_dir,
};
use crate::platform::syscall::{
    AF_UNIX, AT_REMOVEDIR, EFD_CLOEXEC, EFD_NONBLOCK, FileDescriptor, MFD_CLOEXEC,
    SOCK_CLOEXEC, SOCK_STREAM, sys_close, sys_eventfd2, sys_ftruncate, sys_getpid, sys_listen,
    sys_memfd_create, sys_socket, sys_unlinkat,
};

#[test]
fn ipc_namespace_hashes_case_insensitively_and_binds_over_108_byte_path() {
    assert_eq!(
        normalize_ipc_object_hash(r"\\.\pipe\Tai-Channel-1"),
        normalize_ipc_object_hash(r"//./PIPE/tai-channel-1")
    );
    assert_eq!(
        normalize_ipc_object_hash(r"Global\ZfbBuf_42"),
        normalize_ipc_object_hash(r"local\zfbbuf_42")
    );

    let pid = sys_getpid();
    let mut long_root = SmallVec::<[u8; 256]>::new();
    long_root.extend_from_slice(b"/tmp/win64_ipc_long_");
    let mut num_buf = [0u8; 16];
    let mut n = pid;
    let mut pos = 0usize;
    if n == 0 {
        num_buf[0] = b'0';
        pos = 1;
    } else {
        while n > 0 {
            let digit = (n % 10) as u8;
            num_buf[pos] = b'0'.saturating_add(digit);
            n /= 10;
            pos += 1;
        }
    }
    while pos > 0 {
        pos -= 1;
        long_root.push(num_buf[pos]);
    }
    while long_root.len() < 118 {
        long_root.push(b'a');
    }
    let mut root_nul = long_root.clone();
    root_nul.push(0);
    assert!(root_nul.len() > 115);

    if let Err(err) = ensure_ipc_subdirs(&long_root) {
        panic!("ensure_ipc_subdirs failed: {err:?}");
    }
    let Ok(server_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
        panic!("server socket failed");
    };
    let Ok(client_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
        panic!("client socket failed");
    };

    let mut pipes_dir = long_root.clone();
    pipes_dir.extend_from_slice(b"/pipes\0");
    let file_nul = format_pipe_filename(r"\\.\pipe\very-long-name-1234567890");
    let _ = unlink_in_dir(&pipes_dir, &file_nul);

    if let Err(err) = bind_unix_socket_in_dir(&pipes_dir, &file_nul, server_fd) {
        panic!("bind over >108 byte path failed: {err:?}");
    }
    if let Err(err) = sys_listen(server_fd, 4) {
        panic!("listen failed: {err:?}");
    }
    if let Err(err) = connect_unix_socket_in_dir(&pipes_dir, &file_nul, client_fd) {
        panic!("connect over >108 byte path failed: {err:?}");
    }

    let Ok(ev_fd) = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC) else {
        panic!("sys_eventfd2 failed");
    };
    let _ = sys_close(ev_fd);

    let Ok(mem_fd) = sys_memfd_create(b"win64-ipc-test\0", MFD_CLOEXEC) else {
        panic!("sys_memfd_create failed");
    };
    if let Err(err) = sys_ftruncate(mem_fd, 4096) {
        panic!("ftruncate memfd failed: {err:?}");
    }
    let _ = sys_close(mem_fd);

    let _ = sys_close(client_fd);
    let _ = sys_close(server_fd);
    let _ = unlink_in_dir(&pipes_dir, &file_nul);
    let mut shm_dir = long_root.clone();
    shm_dir.extend_from_slice(b"/shm\0");
    let mut proc_dir = long_root.clone();
    proc_dir.extend_from_slice(b"/proc\0");
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, AT_REMOVEDIR);
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, AT_REMOVEDIR);
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, AT_REMOVEDIR);
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, AT_REMOVEDIR);
}

#[test]
fn ipc_namespace_preserves_active_root_longer_than_512_bytes() {
    let prev = super::active_ipc_root();
    let mut long_root = SmallVec::<[u8; 256]>::new();
    long_root.extend_from_slice(b"/tmp/");
    while long_root.len() < 600 {
        long_root.push(b'x');
    }
    super::set_active_ipc_root(&long_root);
    let got = super::active_ipc_root();
    assert_eq!(got.as_slice(), long_root.as_slice());
    super::set_active_ipc_root(&prev);
}
