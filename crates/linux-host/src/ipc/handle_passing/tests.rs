// Copyright (c) budicuy by dolphin developer 2026
//! Unit test serialisasi handle warisan dan `SCM_RIGHTS` peer dup.

use super::{
    InheritedHandleKind, InheritedHandleSpec, IpcDupResponse, decode_dup_status_error,
    format_proc_socket_filename, handle_peer_dup_connection, parse_inherited_handles,
    plan_pre_exec_fd_remap, pull_handle_from_remote, push_handle_to_remote,
    recv_packet_with_optional_fd, send_packet_with_optional_fd, serialize_inherited_handles,
};
use crate::platform::syscall::{Errno, FileDescriptor};

#[test]
fn ipc_handle_passing_round_trips_specs_and_avoids_fd_collisions() {
    let specs = [
        InheritedHandleSpec {
            win32_handle: 0x0000_0004,
            kind: InheritedHandleKind::FileMapping,
            fd: FileDescriptor::from_raw(5),
            meta: 65536,
        },
        InheritedHandleSpec {
            win32_handle: 0x0001_0008,
            kind: InheritedHandleKind::NtSyncEvent,
            fd: FileDescriptor::from_raw(10),
            meta: 0,
        },
        InheritedHandleSpec {
            win32_handle: 0x0002_000C,
            kind: InheritedHandleKind::NamedPipe,
            fd: FileDescriptor::from_raw(11),
            meta: 1,
        },
        InheritedHandleSpec {
            win32_handle: 0x0000_0010,
            kind: InheritedHandleKind::File,
            fd: FileDescriptor::from_raw(12),
            meta: 0,
        },
    ];
    let encoded = serialize_inherited_handles(&specs);
    let decoded = parse_inherited_handles(&encoded);
    assert_eq!(decoded.as_slice(), &specs);

    // Input rusak wajib diabaikan tanpa panic.
    let garbage = parse_inherited_handles("bad,1:99:5:0,zzzz:1:5:0,4:1:5:0");
    assert_eq!(garbage.len(), 1);
    assert_eq!(garbage[0].win32_handle, 4);

    let (ntsync_target, remapped) =
        plan_pre_exec_fd_remap(FileDescriptor::from_raw(3), &specs);
    assert!(ntsync_target >= 10);
    let mut seen = smallvec::SmallVec::<[i32; 8]>::new();
    seen.push(ntsync_target);
    for item in &remapped {
        assert!(item.fd.as_raw() >= 10);
        assert!(!seen.contains(&item.fd.as_raw()));
        seen.push(item.fd.as_raw());
    }
}

#[test]
fn ipc_peer_dup_pushes_pulls_closes_source_and_rejects_bad_uid_or_payload() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let pid = crate::platform::syscall::sys_getpid();
    let mut root = smallvec::SmallVec::<[u8; 128]>::new();
    root.extend_from_slice(b"/tmp/win64_pdup_");
    let mut d = [0u8; 12];
    let mut n = pid;
    let mut p = 0usize;
    if n == 0 {
        d[0] = b'0';
        p = 1;
    } else {
        while n > 0 {
            d[p] = b'0'.saturating_add((n % 10) as u8);
            n /= 10;
            p += 1;
        }
    }
    while p > 0 {
        p -= 1;
        root.push(d[p]);
    }
    let prev_root = crate::ipc::namespace::active_ipc_root();
    crate::ipc::namespace::set_active_ipc_root(&root);
    if let Err(err) = crate::ipc::namespace::ensure_ipc_subdirs(&root) {
        panic!("ensure_ipc_subdirs failed: {err:?}");
    }
    let mut proc_dir = root.clone();
    proc_dir.extend_from_slice(b"/proc\0");
    let sock_file = format_proc_socket_filename(pid);
    let _ = crate::ipc::namespace::unlink_in_dir(&proc_dir, &sock_file);

    let Ok(srv_fd) = crate::platform::syscall::sys_socket(
        crate::platform::syscall::AF_UNIX,
        crate::platform::syscall::SOCK_SEQPACKET | crate::platform::syscall::SOCK_CLOEXEC,
        0,
    ) else {
        panic!("socket failed");
    };
    assert_eq!(
        crate::ipc::namespace::bind_unix_socket_in_dir(&proc_dir, &sock_file, srv_fd),
        Ok(())
    );
    assert_eq!(crate::platform::syscall::sys_listen(srv_fd, 4), Ok(()));

    // Uji push_handle_to_remote ke PID tidak ada -> Err tanpa crash/SIGPIPE.
    let Ok(dummy_mem) = crate::platform::syscall::sys_memfd_create(b"pdup-dummy\0", crate::platform::syscall::MFD_CLOEXEC) else {
        panic!("memfd failed");
    };
    assert_eq!(crate::platform::syscall::sys_ftruncate(dummy_mem, 64), Ok(()));
    assert_eq!(crate::platform::syscall::sys_write(dummy_mem, b"peer-data"), Ok(9));
    assert!(push_handle_to_remote(999_999, InheritedHandleKind::FileMapping, dummy_mem, 64, false).is_err());

    static SRV_FD_RAW: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(-1);
    static EXPECT_UID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    SRV_FD_RAW.store(srv_fd.as_raw(), core::sync::atomic::Ordering::Release);
    let my_uid = crate::platform::syscall::sys_socket(
        crate::platform::syscall::AF_UNIX,
        crate::platform::syscall::SOCK_SEQPACKET | crate::platform::syscall::SOCK_CLOEXEC,
        0,
    )
    .ok()
    .and_then(|tmp| {
        crate::ipc::namespace::connect_unix_socket_in_dir(&proc_dir, &sock_file, tmp).ok()?;
        let c = crate::platform::syscall::sys_getsockopt_peercred(tmp).ok().map(|u| u.uid);
        let _ = crate::platform::syscall::sys_close(tmp);
        c
    })
    .unwrap_or(0);
    // Drain probe connection.
    // SAFETY: Argumen null valid untuk `accept4`.
    if let Ok(probe_acc) = unsafe {
        crate::platform::syscall::sys_accept4(srv_fd, core::ptr::null_mut(), core::ptr::null_mut(), crate::platform::syscall::SOCK_CLOEXEC)
    } {
        let _ = crate::platform::syscall::sys_close(probe_acc);
    }
    EXPECT_UID.store(my_uid, core::sync::atomic::Ordering::Release);

    extern "win64" fn server_worker(_arg: *mut u8) -> u32 {
        let sfd = FileDescriptor::from_raw(SRV_FD_RAW.load(core::sync::atomic::Ordering::Acquire));
        for _ in 0..3 {
            // SAFETY: Argumen null valid untuk `accept4`.
            let Ok(conn) = (unsafe {
                crate::platform::syscall::sys_accept4(
                    sfd,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    crate::platform::syscall::SOCK_CLOEXEC,
                )
            }) else {
                break;
            };
            handle_peer_dup_connection(conn, EXPECT_UID.load(core::sync::atomic::Ordering::Acquire));
            let _ = crate::platform::syscall::sys_close(conn);
        }
        0
    }
    let th = crate::win32::kernel32::win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(server_worker),
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
    );
    assert_ne!(th, 0);

    let pushed = match push_handle_to_remote(pid, InheritedHandleKind::FileMapping, dummy_mem, 64, true) {
        Ok(h) => h,
        Err(err) => panic!("push_handle_to_remote failed: {err:?}"),
    };
    assert_ne!(pushed, 0);

    let (kind, pulled_fd, meta) = match pull_handle_from_remote(pid, pushed, true) {
        Ok(v) => v,
        Err(err) => panic!("pull_handle_from_remote failed: {err:?}"),
    };
    assert_eq!(kind, InheritedHandleKind::FileMapping);
    assert_eq!(meta, 64);
    let mut readback = [0u8; 9];
    assert_eq!(crate::platform::syscall::sys_pread64(pulled_fd, &mut readback, 0), Ok(9));
    assert_eq!(&readback, b"peer-data");
    let _ = crate::platform::syscall::sys_close(pulled_fd);

    // Pull kedua pada handle yang sama setelah close_source=true wajib gagal.
    assert!(pull_handle_from_remote(pid, pushed, false).is_err());

    let _ = crate::win32::kernel32::win64_wait_for_single_object(th, 2000);
    let _ = crate::win32::kernel32::win64_close_handle(th);

    // Uji penolakan UID berbeda tanpa panic/leak.
    if let Ok(bad_cli) = crate::platform::syscall::sys_socket(
        crate::platform::syscall::AF_UNIX,
        crate::platform::syscall::SOCK_SEQPACKET | crate::platform::syscall::SOCK_CLOEXEC,
        0,
    ) && crate::ipc::namespace::connect_unix_socket_in_dir(&proc_dir, &sock_file, bad_cli).is_ok()
        && let Ok(bad_acc) =
            // SAFETY: Argumen null valid untuk `accept4`.
            (unsafe {
                crate::platform::syscall::sys_accept4(
                    srv_fd,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    crate::platform::syscall::SOCK_CLOEXEC,
                )
            })
    {
        handle_peer_dup_connection(bad_acc, u32::MAX);
        let _ = crate::platform::syscall::sys_close(bad_acc);
        let _ = crate::platform::syscall::sys_close(bad_cli);
    }

    let _ = crate::platform::syscall::sys_close(dummy_mem);
    let _ = crate::platform::syscall::sys_close(srv_fd);
    let _ = crate::ipc::namespace::unlink_in_dir(&proc_dir, &sock_file);
    let mut pipes_dir = root.clone();
    pipes_dir.extend_from_slice(b"/pipes\0");
    let mut shm_dir = root.clone();
    shm_dir.extend_from_slice(b"/shm\0");
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, crate::platform::syscall::AT_REMOVEDIR);
    crate::ipc::namespace::set_active_ipc_root(&prev_root);
}

#[test]
fn ipc_peer_dup_rejects_excess_fds_truncated_payload_and_unknown_opcode() {
    use crate::platform::syscall::{
        AF_UNIX, CMsgHdrLayout, IoVecLayout, MFD_CLOEXEC, MSG_NOSIGNAL, MsgHdrLayout,
        SCM_RIGHTS, SOCK_CLOEXEC, SOCK_SEQPACKET, SOL_SOCKET, sys_accept4, sys_close,
        sys_listen, sys_memfd_create, sys_sendmsg, sys_socket,
    };

    assert_eq!(decode_dup_status_error(i32::MIN), Errno(i32::MAX));
    assert_eq!(decode_dup_status_error(-22), Errno(22));

    let pid = crate::platform::syscall::sys_getpid();
    let mut root = smallvec::SmallVec::<[u8; 128]>::new();
    root.extend_from_slice(b"/tmp/win64_pdup_neg_");
    let mut d = [0u8; 12];
    let mut n = pid;
    let mut p = 0usize;
    if n == 0 {
        d[0] = b'0';
        p = 1;
    } else {
        while n > 0 {
            d[p] = b'0'.saturating_add((n % 10) as u8);
            n /= 10;
            p += 1;
        }
    }
    while p > 0 {
        p -= 1;
        root.push(d[p]);
    }
    let _ = crate::ipc::namespace::ensure_ipc_subdirs(&root);
    let mut proc_dir = root.clone();
    proc_dir.extend_from_slice(b"/proc\0");
    let sock_file = format_proc_socket_filename(pid);
    let _ = crate::ipc::namespace::unlink_in_dir(&proc_dir, &sock_file);
    let Ok(srv) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
        panic!("srv socket failed");
    };
    assert_eq!(crate::ipc::namespace::bind_unix_socket_in_dir(&proc_dir, &sock_file, srv), Ok(()));
    assert_eq!(sys_listen(srv, 4), Ok(()));
    let Ok(cli) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
        panic!("cli socket failed");
    };
    assert_eq!(crate::ipc::namespace::connect_unix_socket_in_dir(&proc_dir, &sock_file, cli), Ok(()));
    // SAFETY: Argumen null valid untuk `accept4`.
    let Ok(acc) = (unsafe { sys_accept4(srv, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC) }) else {
        panic!("accept4 failed");
    };
    let Ok(cred) = crate::platform::syscall::sys_getsockopt_peercred(acc) else {
        panic!("peercred failed");
    };

    // 1. Excess SCM_RIGHTS fds (2 fds in 1 PushHandle) must return Err(EINVAL).
    let Ok(m1) = sys_memfd_create(b"ex1\0", MFD_CLOEXEC) else {
        panic!("m1 failed");
    };
    let Ok(m2) = sys_memfd_create(b"ex2\0", MFD_CLOEXEC) else {
        panic!("m2 failed");
    };
    let payload = [0u8; 32];
    let mut iov = IoVecLayout {
        iov_base: u64::try_from(payload.as_ptr().addr()).unwrap_or(0),
        iov_len: 32,
    };
    #[repr(C, align(8))]
    struct TwoFds {
        hdr: CMsgHdrLayout,
        fds: [i32; 2],
    }
    let mut cmsg = TwoFds {
        hdr: CMsgHdrLayout {
            cmsg_len: 24,
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        },
        fds: [m1.as_raw(), m2.as_raw()],
    };
    let msg = MsgHdrLayout {
        msg_name: 0,
        msg_namelen: 0,
        padding0: 0,
        msg_iov: u64::try_from(core::ptr::from_mut(&mut iov).addr()).unwrap_or(0),
        msg_iovlen: 1,
        msg_control: u64::try_from(core::ptr::from_mut(&mut cmsg).addr()).unwrap_or(0),
        msg_controllen: 24,
        msg_flags: 0,
        padding1: 0,
    };
    // SAFETY: Stack buffers live during sendmsg.
    assert_eq!(unsafe { sys_sendmsg(cli, &msg, MSG_NOSIGNAL) }, Ok(32));
    let mut rx = [0u8; 32];
    assert_eq!(recv_packet_with_optional_fd(acc, &mut rx), Err(Errno::EINVAL));

    // 2. Unknown opcode (99) + truncated payload (<32) handled cleanly.
    let mut bad_req = [0u8; 32];
    bad_req[0] = 99;
    assert_eq!(send_packet_with_optional_fd(cli, &bad_req, Some(m1)), Ok(()));
    handle_peer_dup_connection(acc, cred.uid);
    let mut resp_rx = [0u8; 32];
    let Ok((rn, rfd)) = recv_packet_with_optional_fd(cli, &mut resp_rx) else {
        panic!("expected error response for unknown opcode");
    };
    assert_eq!(rn, 32);
    assert!(rfd.is_none());
    // SAFETY: `resp_rx` is 32 bytes.
    let resp = unsafe { resp_rx.as_ptr().cast::<IpcDupResponse>().read_unaligned() };
    assert_ne!(resp.status, 0);

    assert_eq!(send_packet_with_optional_fd(cli, &[1, 2, 3], None), Ok(()));
    handle_peer_dup_connection(acc, cred.uid);

    let _ = sys_close(m2);
    let _ = sys_close(m1);
    let _ = sys_close(acc);
    let _ = sys_close(cli);
    let _ = sys_close(srv);
    let _ = crate::ipc::namespace::unlink_in_dir(&proc_dir, &sock_file);
    let mut pipes_dir = root.clone();
    pipes_dir.extend_from_slice(b"/pipes\0");
    let mut shm_dir = root.clone();
    shm_dir.extend_from_slice(b"/shm\0");
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, crate::platform::syscall::AT_REMOVEDIR);
}

#[test]
fn connect_peer_proc_socket_waits_for_delayed_listener() {
    extern crate alloc;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::fmt::Write as _;
    use crate::platform::syscall::{
        AF_UNIX, SOCK_CLOEXEC, SOCK_SEQPACKET, sys_accept4, sys_close, sys_getpid, sys_listen,
        sys_nanosleep, sys_socket,
    };

    struct DelayedCtx {
        proc_dir: Vec<u8>,
        sock_file: smallvec::SmallVec<[u8; 32]>,
    }

    extern "win64" fn delayed_server(param: *mut u8) -> u32 {
        // SAFETY: Ownership `DelayedCtx` ditransfer dari thread utama.
        let ctx = unsafe { Box::from_raw(param.cast::<DelayedCtx>()) };
        let _ = sys_nanosleep(25_000_000);
        if let Ok(srv) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) {
            if crate::ipc::namespace::bind_unix_socket_in_dir(
                &ctx.proc_dir,
                &ctx.sock_file,
                srv,
            )
            .is_ok()
                && sys_listen(srv, 4).is_ok()
            {
                // SAFETY: null args permitted by Linux accept4.
                if let Ok(fd) = unsafe {
                    sys_accept4(srv, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC)
                } {
                    let _ = sys_close(fd);
                }
            }
            let _ = sys_close(srv);
        }
        0
    }

    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let pid = sys_getpid();
    let mut root_s = alloc::string::String::new();
    let _ = write!(root_s, "/tmp/w64_peer_wait_{pid}");
    let root = root_s.into_bytes();
    assert_eq!(crate::ipc::namespace::ensure_ipc_subdirs(&root), Ok(()));
    let mut proc_dir = root.clone();
    proc_dir.extend_from_slice(b"/proc\0");
    let sock_file = format_proc_socket_filename(pid);
    let _ = crate::ipc::namespace::unlink_in_dir(&proc_dir, &sock_file);

    let raw_ctx = Box::into_raw(Box::new(DelayedCtx {
        proc_dir: proc_dir.clone(),
        sock_file: sock_file.clone(),
    }));
    let th = crate::win32::kernel32::win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(delayed_server),
        raw_ctx.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    assert_ne!(th, 0);

    let res = super::connect_peer_proc_socket_in_dir(&proc_dir, pid, 500);
    if let Ok(fd) = &res {
        let _ = sys_close(*fd);
    }
    let _ = crate::win32::kernel32::win64_wait_for_single_object(th, 2000);
    let _ = crate::win32::kernel32::win64_close_handle(th);

    let _ = crate::ipc::namespace::unlink_in_dir(&proc_dir, &sock_file);
    let mut pipes_dir = root.clone();
    pipes_dir.extend_from_slice(b"/pipes\0");
    let mut shm_dir = root.clone();
    shm_dir.extend_from_slice(b"/shm\0");
    let mut root_nul = root.clone();
    root_nul.push(0);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, crate::platform::syscall::AT_REMOVEDIR);
    let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, crate::platform::syscall::AT_REMOVEDIR);

    assert!(
        res.is_ok(),
        "connect_peer_proc_socket must wait for delayed child peer socket: {res:?}"
    );
}
