// Copyright (c) budicuy by dolphin developer 2026
//! Integration test lintas 2 proses OS nyata untuk Split-Plane IPC (Pipe/SHM & NTSync/SCM_RIGHTS).

use std::num::NonZeroUsize;
use std::os::unix::process::CommandExt;
use std::process::Command;

use linux_host::FileDescriptor;
use linux_host::ipc::handle_passing::{
    InheritedHandleKind, InheritedHandleSpec, IpcDupOpcode, IpcDupRequest, IpcDupResponse,
    format_proc_socket_filename, parse_inherited_handles, plan_pre_exec_fd_remap,
    serialize_inherited_handles,
};
use linux_host::ipc::namespace::{
    bind_unix_socket_in_dir, connect_unix_socket_in_dir, ensure_ipc_subdirs, format_pipe_filename,
    format_shm_filename, set_active_ipc_root,
};
use linux_host::platform::ntsync_device::LinuxNtSyncDevice;
use linux_host::platform::syscall::{
    AF_UNIX, CMsgHdrLayout, IoVecLayout, MFD_CLOEXEC, MSG_NOSIGNAL, MsgHdrLayout,
    O_CLOEXEC, O_CREAT, O_DIRECTORY, O_PATH, O_RDWR, PROT_READ, PROT_WRITE, SCM_RIGHTS,
    SOCK_CLOEXEC, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, sys_accept4, sys_close, sys_dup2,
    sys_ftruncate, sys_getsockopt_peercred, sys_listen, sys_memfd_create, sys_mmap, sys_munmap,
    sys_openat, sys_pread64, sys_pwrite64, sys_recvfrom, sys_recvmsg, sys_sendmsg, sys_sendto,
    sys_socket,
};
use windows_runtime::core::handle_table::{HandleEntry, HandleTable};
use windows_runtime::core::nt_types::{FileMappingId, Handle};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId, NtSyncWaitOutcome,
};

const MAP_SHARED_FLAG: i32 = 0x01;

fn write_all_sock(fd: FileDescriptor, bytes: &[u8]) {
    let mut off = 0usize;
    while off < bytes.len() {
        // SAFETY: `bytes[off..]` readable sepanjang `bytes.len() - off`.
        let Ok(n) = (unsafe {
            sys_sendto(
                fd,
                bytes.as_ptr().add(off),
                bytes.len() - off,
                MSG_NOSIGNAL,
                core::ptr::null(),
                0,
            )
        }) else {
            panic!("sys_sendto failed");
        };
        assert!(n > 0);
        off += n;
    }
}

fn read_exact_sock(fd: FileDescriptor, buf: &mut [u8]) {
    let mut off = 0usize;
    while off < buf.len() {
        // SAFETY: `buf[off..]` writable sepanjang `buf.len() - off`.
        let Ok(n) = (unsafe {
            sys_recvfrom(
                fd,
                buf.as_mut_ptr().add(off),
                buf.len() - off,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        }) else {
            panic!("sys_recvfrom failed");
        };
        assert!(n > 0, "unexpected EOF on IPC pipe");
        off += n;
    }
}

#[repr(C, align(8))]
struct CMsgFd {
    hdr: CMsgHdrLayout,
    fd_raw: i32,
    pad: i32,
}

fn send_dup_with_fd(sock: FileDescriptor, bytes: &[u8], fd_opt: Option<FileDescriptor>) {
    let mut iov = IoVecLayout {
        iov_base: u64::try_from(bytes.as_ptr().addr()).unwrap_or(0),
        iov_len: u64::try_from(bytes.len()).unwrap_or(0),
    };
    let mut cmsg = CMsgFd {
        hdr: CMsgHdrLayout {
            cmsg_len: 20,
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        },
        fd_raw: -1,
        pad: 0,
    };
    let (ctrl, ctrl_len) = if let Some(fd) = fd_opt {
        cmsg.fd_raw = fd.as_raw();
        (u64::try_from(core::ptr::from_mut(&mut cmsg).addr()).unwrap_or(0), 24)
    } else {
        (0, 0)
    };
    let msg = MsgHdrLayout {
        msg_name: 0,
        msg_namelen: 0,
        padding0: 0,
        msg_iov: u64::try_from(core::ptr::from_mut(&mut iov).addr()).unwrap_or(0),
        msg_iovlen: 1,
        msg_control: ctrl,
        msg_controllen: ctrl_len,
        msg_flags: 0,
        padding1: 0,
    };
    // SAFETY: Buffer stack hidup selama `sys_sendmsg`.
    assert_eq!(unsafe { sys_sendmsg(sock, &msg, MSG_NOSIGNAL) }, Ok(bytes.len()));
}

fn recv_dup_with_fd(sock: FileDescriptor, out: &mut [u8]) -> Option<FileDescriptor> {
    let mut iov = IoVecLayout {
        iov_base: u64::try_from(out.as_mut_ptr().addr()).unwrap_or(0),
        iov_len: u64::try_from(out.len()).unwrap_or(0),
    };
    let mut cmsg = CMsgFd {
        hdr: CMsgHdrLayout::default(),
        fd_raw: -1,
        pad: 0,
    };
    let mut msg = MsgHdrLayout {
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
    // SAFETY: Buffer stack writable selama `sys_recvmsg`.
    assert_eq!(unsafe { sys_recvmsg(sock, &mut msg, 0) }, Ok(out.len()));
    if msg.msg_controllen >= 20 && cmsg.hdr.cmsg_type == SCM_RIGHTS && cmsg.fd_raw >= 0 {
        Some(FileDescriptor::from_raw(cmsg.fd_raw))
    } else {
        None
    }
}

#[test]
fn multiprocess_ipc_child_entrypoint() {
    if std::env::var("WIN64_MP_ROLE").as_deref() != Ok("child") {
        return;
    }
    let ipc_root = match std::env::var("WIN64_IPC_ROOT") {
        Ok(v) => v,
        Err(err) => panic!("missing WIN64_IPC_ROOT: {err}"),
    };
    let pipe_name = match std::env::var("WIN64_MP_PIPE") {
        Ok(v) => v,
        Err(err) => panic!("missing WIN64_MP_PIPE: {err}"),
    };
    let shm_name = match std::env::var("WIN64_MP_SHM") {
        Ok(v) => v,
        Err(err) => panic!("missing WIN64_MP_SHM: {err}"),
    };
    let ntsync_fd_raw: i32 = match std::env::var("WIN64_NTSYNC_DEVICE_FD")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        Some(v) => v,
        None => panic!("missing WIN64_NTSYNC_DEVICE_FD"),
    };
    let inherited_raw = match std::env::var("WIN64_INHERITED_HANDLES") {
        Ok(v) => v,
        Err(err) => panic!("missing WIN64_INHERITED_HANDLES: {err}"),
    };
    let parent_pid: i32 = match std::env::var("WIN64_MP_PARENT_PID")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        Some(v) => v,
        None => panic!("missing WIN64_MP_PARENT_PID"),
    };
    let expected_ev_h: u64 = match std::env::var("WIN64_MP_EV_HANDLE")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        Some(v) => v,
        None => panic!("missing WIN64_MP_EV_HANDLE"),
    };
    let expected_mem_h: u64 = match std::env::var("WIN64_MP_MEM_HANDLE")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        Some(v) => v,
        None => panic!("missing WIN64_MP_MEM_HANDLE"),
    };

    set_active_ipc_root(ipc_root.as_bytes());

    // 1. Pipe/SHM: Connect to parent's Named Pipe & exchange ping/pong.
    let mut pipes_dir = format!("{ipc_root}/pipes").into_bytes();
    pipes_dir.push(0);
    let pipe_file = format_pipe_filename(&pipe_name);
    let Ok(cli_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
        panic!("child pipe socket failed");
    };
    assert_eq!(connect_unix_socket_in_dir(&pipes_dir, &pipe_file, cli_fd), Ok(()));
    let mut ping = [0u8; 4];
    read_exact_sock(cli_fd, &mut ping);
    assert_eq!(&ping, b"ping");
    write_all_sock(cli_fd, b"pong");

    // 1b. Pipe/SHM: Open Named Shared Memory, verify [1,2,3,4], write [9,8,7,6].
    let mut shm_dir = format!("{ipc_root}/shm").into_bytes();
    shm_dir.push(0);
    let shm_file = format_shm_filename(&shm_name);
    let Ok(dir_fd) = sys_openat(FileDescriptor::AT_FDCWD, &shm_dir, O_DIRECTORY | O_PATH | O_CLOEXEC, 0) else {
        panic!("child open shm dir failed");
    };
    let Ok(shm_fd) = sys_openat(dir_fd, &shm_file, O_RDWR | O_CLOEXEC, 0) else {
        panic!("child open shm file failed");
    };
    let _ = sys_close(dir_fd);
    let Some(page_len) = NonZeroUsize::new(4096) else {
        panic!("4096 non-zero");
    };
    let Ok(view) = sys_mmap(None, page_len, PROT_READ | PROT_WRITE, MAP_SHARED_FLAG, Some(shm_fd), 0) else {
        panic!("child mmap failed");
    };
    // SAFETY: `view` dipetakan `MAP_SHARED` sepanjang 4096 byte.
    unsafe {
        let mut got = [0u8; 4];
        core::ptr::copy_nonoverlapping(view.as_ptr(), got.as_mut_ptr(), 4);
        assert_eq!(got, [1, 2, 3, 4]);
        core::ptr::copy_nonoverlapping([9u8, 8, 7, 6].as_ptr(), view.as_ptr(), 4);
    }
    let _ = sys_munmap(view, page_len);
    let _ = sys_close(shm_fd);

    // 2. NTSync/SCM_RIGHTS: Adopt inherited /dev/ntsync fd + exact Win32 HANDLE values via HandleTable::insert_at.
    let _ntsync = LinuxNtSyncDevice::from_inherited_fd(FileDescriptor::from_raw(ntsync_fd_raw));
    let specs = parse_inherited_handles(&inherited_raw);
    assert_eq!(specs.len(), 2);
    let mut table = HandleTable::new();
    for spec in &specs {
        let entry = match spec.kind {
            InheritedHandleKind::NtSyncEvent => {
                HandleEntry::NtSyncEvent(NtSyncObjectId(u32::try_from(spec.fd.as_raw()).unwrap_or(0)))
            }
            InheritedHandleKind::FileMapping => {
                HandleEntry::FileMapping(FileMappingId(u32::try_from(spec.fd.as_raw()).unwrap_or(0)))
            }
            _ => panic!("unexpected kind {:?}", spec.kind),
        };
        assert!(table.insert_at(Handle(spec.win32_handle), entry, true));
    }
    let Some(HandleEntry::FileMapping(mem_id)) = table.get(Handle(expected_mem_h)) else {
        panic!("missing inherited FileMapping at exact HANDLE {expected_mem_h:#x}");
    };
    let inherited_mem_fd = FileDescriptor::from_raw(i32::try_from(mem_id.0).unwrap_or(-1));
    assert_eq!(sys_pwrite64(inherited_mem_fd, &[0xCA, 0xFE], 0), Ok(2));

    let Some(HandleEntry::NtSyncEvent(ev_obj)) = table.get(Handle(expected_ev_h)) else {
        panic!("missing inherited NtSyncEvent at exact HANDLE {expected_ev_h:#x}");
    };
    assert!(LinuxNtSyncDevice::set_event_raw(ev_obj).is_ok());

    // 3. NTSync/SCM_RIGHTS: Peer-to-peer SCM_RIGHTS + SO_PEERCRED verification on <ipc>/proc/<child_pid>.sock.
    let child_pid = std::process::id();
    let mut proc_dir = format!("{ipc_root}/proc").into_bytes();
    proc_dir.push(0);
    let proc_sock_file = format_proc_socket_filename(child_pid);
    let Ok(peer_srv) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
        panic!("child peer socket failed");
    };
    assert_eq!(bind_unix_socket_in_dir(&proc_dir, &proc_sock_file, peer_srv), Ok(()));
    assert_eq!(sys_listen(peer_srv, 2), Ok(()));
    write_all_sock(cli_fd, b"peer");
    // SAFETY: Argumen null valid untuk `accept4`.
    let Ok(acc) = (unsafe { sys_accept4(peer_srv, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC) }) else {
        panic!("child peer accept failed");
    };
    let Ok(cred) = sys_getsockopt_peercred(acc) else {
        panic!("child SO_PEERCRED failed");
    };
    assert_eq!(cred.pid, parent_pid);
    let mut req_buf = [0u8; 32];
    let Some(rx_mem_fd) = recv_dup_with_fd(acc, &mut req_buf) else {
        panic!("expected SCM_RIGHTS fd from parent");
    };
    // SAFETY: `req_buf` tepat 32 byte (`IpcDupRequest`).
    let req = unsafe { req_buf.as_ptr().cast::<IpcDupRequest>().read_unaligned() };
    assert_eq!(req.opcode, IpcDupOpcode::PushHandle as u32);
    assert_eq!(sys_pwrite64(rx_mem_fd, b"SCM2", 0), Ok(4));
    let resp = IpcDupResponse {
        status: 0,
        kind: req.kind,
        win32_handle: 0x0000_0044,
        meta: req.meta,
        pad: 0,
    };
    // SAFETY: `resp` struct POD 32 byte.
    let resp_bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(&resp).cast::<u8>(), 32)
    };
    send_dup_with_fd(acc, resp_bytes, Some(rx_mem_fd));
    let _ = sys_close(rx_mem_fd);
    let _ = sys_close(acc);
    let _ = sys_close(peer_srv);
    let _ = sys_close(cli_fd);
    let _ = MAP_SHARED_FLAG;
}

#[test]
fn multiprocess_ipc_pipe_shm_inherited_ntsync_and_remote_dup_succeed() {
    let pid = std::process::id();
    let ipc_root = format!("/tmp/win64_mp_ipc_{pid}");
    let _ = std::fs::remove_dir_all(&ipc_root);
    assert_eq!(ensure_ipc_subdirs(ipc_root.as_bytes()), Ok(()));
    set_active_ipc_root(ipc_root.as_bytes());

    let pipe_name = format!(r"\\.\pipe\mp-test-{pid}");
    let shm_name = format!(r"Local\mp-shm-{pid}");

    // Pipe/SHM setup: Named Pipe + Named SHM.
    let mut pipes_dir = format!("{ipc_root}/pipes").into_bytes();
    pipes_dir.push(0);
    let pipe_file = format_pipe_filename(&pipe_name);
    let Ok(pipe_srv) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
        panic!("parent pipe socket failed");
    };
    assert_eq!(bind_unix_socket_in_dir(&pipes_dir, &pipe_file, pipe_srv), Ok(()));
    assert_eq!(sys_listen(pipe_srv, 4), Ok(()));

    let mut shm_dir = format!("{ipc_root}/shm").into_bytes();
    shm_dir.push(0);
    let shm_file = format_shm_filename(&shm_name);
    let Ok(dir_fd) = sys_openat(FileDescriptor::AT_FDCWD, &shm_dir, O_DIRECTORY | O_PATH | O_CLOEXEC, 0) else {
        panic!("parent open shm dir failed");
    };
    let Ok(shm_fd) = sys_openat(dir_fd, &shm_file, O_RDWR | O_CREAT | O_CLOEXEC, 0o600) else {
        panic!("parent open shm file failed");
    };
    let _ = sys_close(dir_fd);
    assert_eq!(sys_ftruncate(shm_fd, 4096), Ok(()));
    let Some(page_len) = NonZeroUsize::new(4096) else {
        panic!("4096 non-zero");
    };
    let Ok(shm_view) = sys_mmap(None, page_len, PROT_READ | PROT_WRITE, MAP_SHARED_FLAG, Some(shm_fd), 0) else {
        panic!("parent mmap failed");
    };
    // SAFETY: `shm_view` dipetakan `MAP_SHARED` sepanjang 4096 byte.
    unsafe {
        core::ptr::copy_nonoverlapping([1u8, 2, 3, 4].as_ptr(), shm_view.as_ptr(), 4);
    }

    // NTSync/SCM_RIGHTS setup: Shared /dev/ntsync event + anonymous memfd at exact Win32 HANDLE numbers.
    let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
        panic!("expected /dev/ntsync");
    };
    let Ok(ev_obj) = ntsync.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled) else {
        panic!("create_event failed");
    };
    let Ok(anon_mem) = sys_memfd_create(b"mp-anon\0", MFD_CLOEXEC) else {
        panic!("memfd_create failed");
    };
    assert_eq!(sys_ftruncate(anon_mem, 4096), Ok(()));
    let ev_handle_val = 0x0001_0008u64;
    let mem_handle_val = 0x0002_000Cu64;
    let specs = [
        InheritedHandleSpec {
            win32_handle: ev_handle_val,
            kind: InheritedHandleKind::NtSyncEvent,
            fd: FileDescriptor::from_raw(i32::try_from(ev_obj.0).unwrap_or(0)),
            meta: 0,
        },
        InheritedHandleSpec {
            win32_handle: mem_handle_val,
            kind: InheritedHandleKind::FileMapping,
            fd: anon_mem,
            meta: 4096,
        },
    ];
    let (target_ntsync, remapped) = plan_pre_exec_fd_remap(ntsync.device_fd(), &specs);
    let mut pairs: Vec<(i32, i32)> = Vec::with_capacity(remapped.len() + 1);
    pairs.push((ntsync.device_fd().as_raw(), target_ntsync));
    for (src, dst) in specs.iter().zip(remapped.iter()) {
        pairs.push((src.fd.as_raw(), dst.fd.as_raw()));
    }

    let Ok(exe) = std::env::current_exe() else {
        panic!("current_exe failed");
    };
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "multiprocess_ipc_child_entrypoint", "--nocapture"])
        .env("WIN64_MP_ROLE", "child")
        .env("WIN64_IPC_ROOT", &ipc_root)
        .env("WIN64_MP_PIPE", &pipe_name)
        .env("WIN64_MP_SHM", &shm_name)
        .env("WIN64_MP_PARENT_PID", pid.to_string())
        .env("WIN64_NTSYNC_DEVICE_FD", target_ntsync.to_string())
        .env("WIN64_INHERITED_HANDLES", serialize_inherited_handles(&remapped))
        .env("WIN64_MP_EV_HANDLE", ev_handle_val.to_string())
        .env("WIN64_MP_MEM_HANDLE", mem_handle_val.to_string());
    // SAFETY: `pre_exec` hanya menjalankan raw `sys_dup2` (async-signal-safe, nol alokasi).
    unsafe {
        cmd.pre_exec(move || {
            for &(src, dst) in &pairs {
                if let Err(err) = sys_dup2(FileDescriptor::from_raw(src), FileDescriptor::from_raw(dst)) {
                    return Err(std::io::Error::from_raw_os_error(err.0));
                }
            }
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => panic!("failed to spawn child process: {err}"),
    };
    let child_pid = child.id();

    // SAFETY: Argumen null valid untuk `accept4`.
    let Ok(pipe_conn) = (unsafe { sys_accept4(pipe_srv, core::ptr::null_mut(), core::ptr::null_mut(), SOCK_CLOEXEC) }) else {
        panic!("parent pipe accept failed");
    };
    write_all_sock(pipe_conn, b"ping");
    let mut pong = [0u8; 4];
    read_exact_sock(pipe_conn, &mut pong);
    assert_eq!(&pong, b"pong");

    // Verifikasi event `/dev/ntsync` bersama disignal oleh child pada nomor HANDLE identik!
    assert_eq!(ntsync.wait_single(ev_obj, 3000), Ok(NtSyncWaitOutcome::Signaled));
    let mut anon_bytes = [0u8; 2];
    assert_eq!(sys_pread64(anon_mem, &mut anon_bytes, 0), Ok(2));
    assert_eq!(anon_bytes, [0xCA, 0xFE]);

    // Verifikasi modifikasi SHM bernama oleh child.
    let mut shm_got = [0u8; 4];
    // SAFETY: `shm_view` masih dipetakan `MAP_SHARED`.
    unsafe { core::ptr::copy_nonoverlapping(shm_view.as_ptr(), shm_got.as_mut_ptr(), 4) };
    assert_eq!(shm_got, [9, 8, 7, 6]);

    // Verifikasi peer-to-peer SCM_RIGHTS lintas 2 PID nyata.
    let mut ready = [0u8; 4];
    read_exact_sock(pipe_conn, &mut ready);
    assert_eq!(&ready, b"peer");
    let mut proc_dir = format!("{ipc_root}/proc").into_bytes();
    proc_dir.push(0);
    let proc_sock_file = format_proc_socket_filename(child_pid);
    let Ok(peer_cli) = sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) else {
        panic!("parent peer socket failed");
    };
    assert_eq!(connect_unix_socket_in_dir(&proc_dir, &proc_sock_file, peer_cli), Ok(()));
    let Ok(scm_mem) = sys_memfd_create(b"mp-scm\0", MFD_CLOEXEC) else {
        panic!("scm memfd failed");
    };
    assert_eq!(sys_ftruncate(scm_mem, 64), Ok(()));
    let req = IpcDupRequest {
        opcode: IpcDupOpcode::PushHandle as u32,
        flags: 0,
        win32_handle: 0,
        kind: InheritedHandleKind::FileMapping as u32,
        pad: 0,
        meta: 64,
    };
    // SAFETY: `req` struct POD 32 byte.
    let req_bytes = unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&req).cast::<u8>(), 32) };
    send_dup_with_fd(peer_cli, req_bytes, Some(scm_mem));
    let mut resp_buf = [0u8; 32];
    let Some(back_fd) = recv_dup_with_fd(peer_cli, &mut resp_buf) else {
        panic!("expected echoed SCM_RIGHTS fd from child");
    };
    let mut scm_check = [0u8; 4];
    assert_eq!(sys_pread64(back_fd, &mut scm_check, 0), Ok(4));
    assert_eq!(&scm_check, b"SCM2");
    let _ = sys_close(back_fd);
    let _ = sys_close(scm_mem);
    let _ = sys_close(peer_cli);

    let status = match child.wait() {
        Ok(s) => s,
        Err(err) => panic!("child wait failed: {err}"),
    };
    assert!(status.success(), "child exited with {status}");

    let _ = sys_close(pipe_conn);
    let _ = sys_close(pipe_srv);
    let _ = sys_munmap(shm_view, page_len);
    let _ = sys_close(shm_fd);
    let _ = sys_close(anon_mem);
    let _ = ntsync.close_object(ev_obj);
    let _ = std::fs::remove_dir_all(&ipc_root);
}
