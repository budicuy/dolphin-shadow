// Copyright (c) budicuy by dolphin developer 2026
//! Unit test wrapper syscall Linux x86-64.

use super::*;

#[test]
fn syscall_clock_pid_tid_and_mmap_round_trip_succeed() {
    let first_ns = match sys_clock_gettime_monotonic_ns() {
        Ok(ns) => ns,
        Err(err) => panic!("expected monotonic clock read, got: {err:?}"),
    };
    let second_ns = match sys_clock_gettime_monotonic_ns() {
        Ok(ns) => ns,
        Err(err) => panic!("expected second monotonic clock read, got: {err:?}"),
    };
    assert!(first_ns > 0);
    assert!(second_ns >= first_ns);
    assert!(sys_getpid() > 0);
    assert!(sys_gettid() > 0);

    let Some(page_len) = NonZeroUsize::new(4096) else {
        panic!("constant 4096 must be non-zero");
    };
    let mapped = match sys_mmap(
        None,
        page_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    ) {
        Ok(ptr) => ptr,
        Err(err) => panic!("expected mmap success, got: {err:?}"),
    };

    // SAFETY: `mapped` baru dipetakan dengan `PROT_READ | PROT_WRITE` sepanjang 4096 byte.
    unsafe {
        mapped.as_ptr().write(0x5A);
        assert_eq!(mapped.as_ptr().read(), 0x5A);
    }
    assert_eq!(sys_mprotect(mapped, page_len, PROT_READ), Ok(()));
    assert_eq!(sys_munmap(mapped, page_len), Ok(()));
}

#[test]
fn syscall_openat_nonexistent_path_returns_enoent() {
    assert_eq!(
        sys_openat(
            FileDescriptor::AT_FDCWD,
            b"/nonexistent_win64_test_path\0",
            O_RDONLY,
            0
        ),
        Err(Errno::ENOENT)
    );
}

#[test]
fn syscall_dup_creates_independent_descriptor() {
    let Ok(dup_fd) = sys_dup(FileDescriptor::STANDARD_OUTPUT) else {
        panic!("expected dup(stdout) success");
    };
    assert_ne!(dup_fd.as_raw(), FileDescriptor::STANDARD_OUTPUT.as_raw());
    assert_eq!(sys_close(dup_fd), Ok(()));
}

#[test]
fn syscall_futex_wait_returns_eagain_on_mismatch_and_times_out() {
    let word = AtomicU32::new(7);
    assert_eq!(sys_futex_wait(&word, 99, None), Err(Errno::EAGAIN));
    assert_eq!(
        sys_futex_wait(&word, 7, Some(2_000_000)),
        Err(Errno::ETIMEDOUT)
    );
    assert_eq!(sys_futex_wake(&word, 1), Ok(0));
}

#[test]
fn syscall_sched_yield_and_realtime_clock_succeed() {
    assert_eq!(sys_sched_yield(), Ok(()));
    let now = match sys_clock_gettime_realtime_ns() {
        Ok(ns) => ns,
        Err(err) => panic!("expected realtime clock read: {err:?}"),
    };
    assert!(now > 1_700_000_000_000_000_000i128);
}

#[test]
fn syscall_pread64_and_pwrite64_read_write_at_offset_without_moving_cursor() {
    let path = b"/tmp/win64_m5_pread_pwrite_test.bin\0";
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path, 0);
    let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        path,
        O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
        0o600,
    ) else {
        panic!("openat temp file failed");
    };
    assert_eq!(sys_write(fd, b"abcdef"), Ok(6));
    assert_eq!(sys_lseek(fd, 1, SEEK_SET), Ok(1));
    assert_eq!(sys_pwrite64(fd, b"XY", 2), Ok(2));
    let mut out = [0u8; 6];
    assert_eq!(sys_pread64(fd, &mut out, 0), Ok(6));
    assert_eq!(&out, b"abXYef");
    // Cursor file wajib tetap berada di posisi 1.
    assert_eq!(sys_lseek(fd, 0, SEEK_CUR), Ok(1));
    let _ = sys_close(fd);
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path, 0);
}

#[test]
fn syscall_fcntl_sendmsg_recvmsg_scm_rights_and_peercred_round_trip() {
    let pid = sys_getpid();
    let mut dir = smallvec::SmallVec::<[u8; 128]>::new();
    dir.extend_from_slice(b"/tmp/win64_scm_test_");
    let mut digits = [0u8; 12];
    let mut n = pid;
    let mut pos = 0usize;
    if n == 0 {
        digits[0] = b'0';
        pos = 1;
    } else {
        while n > 0 {
            digits[pos] = b'0'.saturating_add((n % 10) as u8);
            n /= 10;
            pos += 1;
        }
    }
    while pos > 0 {
        pos -= 1;
        dir.push(digits[pos]);
    }
    let mut dir_nul = dir.clone();
    dir_nul.push(0);
    let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o700);
    let sock_file = b"scm.sock\0";

    let Ok(srv_fd) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
        panic!("server socket failed");
    };
    let Ok(cli_fd) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
        panic!("client socket failed");
    };
    let _ = crate::ipc::namespace::unlink_in_dir(&dir_nul, sock_file);
    assert_eq!(crate::ipc::namespace::bind_unix_socket_in_dir(&dir_nul, sock_file, srv_fd), Ok(()));
    assert_eq!(sys_listen(srv_fd, 2), Ok(()));
    assert_eq!(crate::ipc::namespace::connect_unix_socket_in_dir(&dir_nul, sock_file, cli_fd), Ok(()));
    // SAFETY: Argumen null valid untuk `accept4`.
    let Ok(acc_fd) = (unsafe {
        sys_accept4(srv_fd, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC)
    }) else {
        panic!("accept4 failed");
    };

    let Ok(cred) = sys_getsockopt_peercred(acc_fd) else {
        panic!("SO_PEERCRED failed");
    };
    assert_eq!(u32::try_from(cred.pid).ok(), Some(pid));

    let Ok(mem_fd) = sys_memfd_create(b"scm-mem\0", MFD_CLOEXEC) else {
        panic!("memfd_create failed");
    };
    assert_eq!(sys_ftruncate(mem_fd, 64), Ok(()));
    assert_eq!(sys_write(mem_fd, b"SCM-OK"), Ok(6));

    let fd_flags = sys_fcntl(mem_fd, F_GETFD, 0);
    assert_eq!(fd_flags, Ok(FD_CLOEXEC));
    assert_eq!(sys_fcntl(mem_fd, F_SETFD, 0), Ok(0));
    assert_eq!(sys_fcntl(mem_fd, F_GETFD, 0), Ok(0));

    let payload = [0xABu8; 4];
    let mut iov_tx = IoVecLayout {
        iov_base: payload.as_ptr().addr() as u64,
        iov_len: payload.len() as u64,
    };
    #[repr(C, align(8))]
    struct CMsgBuf {
        hdr: CMsgHdrLayout,
        fd_raw: i32,
        pad: i32,
    }
    let mut cmsg_tx = CMsgBuf {
        hdr: CMsgHdrLayout {
            cmsg_len: 20, // sizeof(cmsghdr)=16 + sizeof(int)=4
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        },
        fd_raw: mem_fd.as_raw(),
        pad: 0,
    };
    let msg_tx = MsgHdrLayout {
        msg_name: 0,
        msg_namelen: 0,
        padding0: 0,
        msg_iov: core::ptr::from_mut(&mut iov_tx).addr() as u64,
        msg_iovlen: 1,
        msg_control: core::ptr::from_mut(&mut cmsg_tx).addr() as u64,
        msg_controllen: 24,
        msg_flags: 0,
        padding1: 0,
    };
    // SAFETY: Seluruh buffer stack hidup selama `sys_sendmsg`.
    assert_eq!(unsafe { sys_sendmsg(cli_fd, &msg_tx, MSG_NOSIGNAL) }, Ok(4));

    let mut rx_payload = [0u8; 4];
    let mut iov_rx = IoVecLayout {
        iov_base: rx_payload.as_mut_ptr().addr() as u64,
        iov_len: rx_payload.len() as u64,
    };
    let mut cmsg_rx = CMsgBuf {
        hdr: CMsgHdrLayout {
            cmsg_len: 0,
            cmsg_level: 0,
            cmsg_type: 0,
        },
        fd_raw: -1,
        pad: 0,
    };
    let mut msg_rx = MsgHdrLayout {
        msg_name: 0,
        msg_namelen: 0,
        padding0: 0,
        msg_iov: core::ptr::from_mut(&mut iov_rx).addr() as u64,
        msg_iovlen: 1,
        msg_control: core::ptr::from_mut(&mut cmsg_rx).addr() as u64,
        msg_controllen: 24,
        msg_flags: 0,
        padding1: 0,
    };
    // SAFETY: Seluruh buffer stack writable dan hidup selama `sys_recvmsg`.
    assert_eq!(unsafe { sys_recvmsg(acc_fd, &mut msg_rx, 0) }, Ok(4));
    assert_eq!(rx_payload, [0xABu8; 4]);
    assert!(cmsg_rx.fd_raw >= 0);
    assert_ne!(cmsg_rx.fd_raw, mem_fd.as_raw());
    let recv_fd = FileDescriptor::from_raw(cmsg_rx.fd_raw);
    let mut text = [0u8; 6];
    assert_eq!(sys_pread64(recv_fd, &mut text, 0), Ok(6));
    assert_eq!(&text, b"SCM-OK");

    let _ = sys_close(recv_fd);
    let _ = sys_close(mem_fd);
    let _ = sys_close(acc_fd);
    let _ = sys_close(cli_fd);
    let _ = sys_close(srv_fd);
    let _ = crate::ipc::namespace::unlink_in_dir(&dir_nul, sock_file);
    let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &dir_nul, AT_REMOVEDIR);
}
