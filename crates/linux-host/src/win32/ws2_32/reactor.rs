// Copyright (c) budicuy by dolphin developer 2026
//! Reactor OVERLAPPED async untuk `WSASend`, `WSARecv`, dan `WSAIoctl`.

use super::*;


pub(super) fn current_ntsync_device_fd() -> Option<i32> {
    with_active_runtime(|state| state.ntsync.device_fd().as_raw())
}

pub(super) fn resolve_event_obj(ev_handle: u64) -> Option<NtSyncObjectId> {
    let clean = ev_handle & !1u64;
    if clean == 0 {
        return None;
    }
    with_active_runtime(|state| match state.handles.get(windows_runtime::core::nt_types::Handle(clean)) {
        Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(id)) => Some(id),
        _ => None,
    })
    .flatten()
}

pub(super) fn encode_overlapped_wsa_error(wsa_err: i32) -> u64 {
    0xC000_0001u64 | (u64::from(u32::from_ne_bytes(wsa_err.to_ne_bytes())) << 32)
}

pub(super) fn decode_overlapped_wsa_error(internal: u64) -> i32 {
    let raw = u32::try_from(internal >> 32).unwrap_or(0);
    if raw == 0 {
        WSAECONNRESET
    } else {
        i32::from_ne_bytes(raw.to_ne_bytes())
    }
}

pub(super) fn complete_socket_overlapped_ok(
    sock: u64,
    ov_addr: usize,
    event_obj: Option<NtSyncObjectId>,
    bytes: u32,
) {
    if ov_addr != 0 {
        let ov_ptr = core::ptr::with_exposed_provenance_mut::<SocketOverlappedLayout>(ov_addr);
        // SAFETY: Pemanggil Win64 menjaga `OVERLAPPED` valid hingga penyelesaian I/O.
        let h_ev = unsafe {
            (*ov_ptr).internal = 0;
            (*ov_ptr).internal_high = u64::from(bytes);
            (*ov_ptr).h_event
        };
        if let Some(obj) = event_obj {
            let _ = LinuxNtSyncDevice::set_event_raw(obj);
        }
        if (h_ev & 1) == 0 {
            crate::win32::kernel32::notify_iocp_for_overlapped_io(
                sock,
                bytes,
                u64::try_from(ov_addr).unwrap_or(0),
            );
        }
    }
}

pub(super) fn complete_socket_overlapped_error(
    sock: u64,
    ov_addr: usize,
    event_obj: Option<NtSyncObjectId>,
    wsa_err: i32,
) {
    if ov_addr != 0 {
        let ov_ptr = core::ptr::with_exposed_provenance_mut::<SocketOverlappedLayout>(ov_addr);
        // SAFETY: Pemanggil Win64 menjaga `OVERLAPPED` valid hingga penyelesaian I/O.
        let h_ev = unsafe {
            (*ov_ptr).internal = encode_overlapped_wsa_error(wsa_err);
            (*ov_ptr).internal_high = 0;
            (*ov_ptr).h_event
        };
        if let Some(obj) = event_obj {
            let _ = LinuxNtSyncDevice::set_event_raw(obj);
        }
        if (h_ev & 1) == 0 {
            crate::win32::kernel32::notify_iocp_for_overlapped_io_error(
                sock,
                u64::try_from(ov_addr).unwrap_or(0),
                u32::try_from(wsa_err).unwrap_or(995),
            );
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum PendingSocketOp {
    Recv {
        buf_addr: usize,
        len: usize,
        flags: i32,
        from_addr: usize,
        from_len_addr: usize,
    },
    Send {
        buf_addr: usize,
        len: usize,
        flags: i32,
        to_addr: [u8; 28],
        to_len: u32,
    },
    Accept {
        accept_sock: u64,
        output_buf: usize,
        recv_data_len: u32,
        local_addr_len: u32,
        remote_addr_len: u32,
    },
}

#[derive(Clone, Copy)]
pub(super) struct PendingSocketIo {
    pub(super) owner_device_fd: i32,
    pub(super) sock: u64,
    pub(super) fd: i32,
    pub(super) ov_addr: usize,
    pub(super) event_obj: Option<NtSyncObjectId>,
    pub(super) op: PendingSocketOp,
}

pub(super) struct SocketReactorHandle {
    pub(super) owner_device_fd: i32,
    pub(super) wake_fd: FileDescriptor,
    pub(super) stop: Arc<AtomicBool>,
}

pub(super) struct SocketReactorWorkerArgs {
    pub(super) owner_device_fd: i32,
    pub(super) wake_fd: FileDescriptor,
    pub(super) stop: Arc<AtomicBool>,
}

pub(super) static SOCKET_REACTOR_IO_LOCK: FutexLock<()> = FutexLock::new(());
pub(super) static PENDING_SOCKET_IO: FutexLock<Vec<PendingSocketIo>> = FutexLock::new(Vec::new());
pub(super) static SOCKET_REACTORS: FutexLock<Vec<SocketReactorHandle>> = FutexLock::new(Vec::new());

pub(super) fn signal_reactor_eventfd(fd: FileDescriptor) {
    let one: [u8; 8] = 1u64.to_ne_bytes();
    let _ = sys_write(fd, &one);
}

pub(super) fn drain_reactor_eventfd(fd: FileDescriptor) {
    let mut buf = [0u8; 8];
    let _ = sys_read(fd, &mut buf);
}

pub(super) fn wake_all_socket_reactors() {
    let fds: SmallVec<[FileDescriptor; 4]> = {
        let guard = SOCKET_REACTORS.lock();
        guard
            .iter()
            .filter(|r| !r.stop.load(Ordering::Acquire))
            .map(|r| r.wake_fd)
            .collect()
    };
    for fd in fds {
        signal_reactor_eventfd(fd);
    }
}

pub(super) fn drain_pending_socket_io_for_fd(fd: i32) -> SmallVec<[PendingSocketIo; 4]> {
    let mut out = SmallVec::new();
    let mut guard = PENDING_SOCKET_IO.lock();
    let mut i = 0usize;
    while i < guard.len() {
        if guard[i].fd == fd {
            out.push(guard.swap_remove(i));
        } else {
            i = i.saturating_add(1);
        }
    }
    out
}

/// cancel_pending_socket_io - Membatalkan operasi `OVERLAPPED` socket yang tertunda (`CancelIo`/`CancelIoEx`).
pub(crate) fn cancel_pending_socket_io(
    sock: u64,
    lp_overlapped: *const crate::win32::kernel32::OverlappedLayout,
) -> usize {
    let target_ov = if lp_overlapped.is_null() {
        0usize
    } else {
        lp_overlapped.addr()
    };
    let mut cancelled = SmallVec::<[PendingSocketIo; 4]>::new();
    {
        let mut guard = PENDING_SOCKET_IO.lock();
        let mut i = 0usize;
        while i < guard.len() {
            let matches_sock = guard[i].sock == sock;
            let matches_ov = target_ov == 0 || guard[i].ov_addr == target_ov;
            if matches_sock && matches_ov {
                cancelled.push(guard.swap_remove(i));
            } else {
                i = i.saturating_add(1);
            }
        }
    }
    let count = cancelled.len();
    for item in &cancelled {
        complete_socket_overlapped_error(
            item.sock,
            item.ov_addr,
            item.event_obj,
            WSA_OPERATION_ABORTED,
        );
    }
    if count > 0 {
        wake_all_socket_reactors();
    }
    count
}

pub(super) fn translate_linux_sockaddr_to_win(addr: *mut u8, addr_len: u32) {
    if addr.is_null() || addr_len < 2 {
        return;
    }
    // SAFETY: `addr` non-null writable minimal 2 byte (`sa_family`).
    unsafe {
        let fam = u16::from_le_bytes([addr.read(), addr.add(1).read()]);
        if fam == AF_INET6 {
            let win_v6 = 23u16.to_le_bytes();
            addr.write(win_v6[0]);
            addr.add(1).write(win_v6[1]);
        }
    }
}

pub(super) fn ensure_socket_reactor_started(owner_device_fd: i32) {
    {
        let reactors = SOCKET_REACTORS.lock();
        if let Some(existing) = reactors
            .iter()
            .find(|r| r.owner_device_fd == owner_device_fd && !r.stop.load(Ordering::Acquire))
        {
            signal_reactor_eventfd(existing.wake_fd);
            return;
        }
    }
    let Ok(wake_fd) = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC) else {
        return;
    };
    let stop = Arc::new(AtomicBool::new(false));
    let worker_args = Box::into_raw(Box::new(SocketReactorWorkerArgs {
        owner_device_fd,
        wake_fd,
        stop: Arc::clone(&stop),
    }));
    {
        let mut reactors = SOCKET_REACTORS.lock();
        if let Some(existing) = reactors
            .iter()
            .find(|r| r.owner_device_fd == owner_device_fd && !r.stop.load(Ordering::Acquire))
        {
            let existing_wake = existing.wake_fd;
            drop(reactors);
            // SAFETY: Thread belum diluncurkan sehingga ownership `worker_args` kembali ke sini.
            let _ = unsafe { Box::from_raw(worker_args) };
            let _ = sys_close(wake_fd);
            signal_reactor_eventfd(existing_wake);
            return;
        }
        reactors.push(SocketReactorHandle {
            owner_device_fd,
            wake_fd,
            stop: Arc::clone(&stop),
        });
    }
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(socket_reactor_worker),
        worker_args.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        SOCKET_REACTORS.lock().retain(|r| r.wake_fd.as_raw() != wake_fd.as_raw());
        // SAFETY: Thread gagal dibuat sehingga ownership `worker_args` kembali ke sini.
        let _ = unsafe { Box::from_raw(worker_args) };
        let _ = sys_close(wake_fd);
        return;
    }
    let _ = win64_close_handle(th);
    signal_reactor_eventfd(wake_fd);
}

pub(super) extern "win64" fn socket_reactor_worker(raw: *mut u8) -> u32 {
    // SAFETY: `raw` berasal dari `Box::into_raw(Box::new(SocketReactorWorkerArgs { ... }))`.
    let args = unsafe { Box::from_raw(raw.cast::<SocketReactorWorkerArgs>()) };
    let mut pollfds: Vec<PollFdLayout> = Vec::new();
    let mut to_signal: SmallVec<[NtSyncObjectId; 8]> = SmallVec::new();
    type CompletedSocketIo = (u64, usize, Option<NtSyncObjectId>, Result<u32, i32>);
    let mut done_io: SmallVec<[CompletedSocketIo; 8]> = SmallVec::new();

    while !args.stop.load(Ordering::Acquire) {
        pollfds.clear();
        pollfds.push(PollFdLayout {
            fd: args.wake_fd.as_raw(),
            events: POLLIN,
            revents: 0,
        });
        let ev_count: usize;
        {
            let bindings = EVENT_SELECT_TABLE.lock();
            for b in bindings.iter() {
                if b.owner_device_fd != args.owner_device_fd || b.signaled {
                    continue;
                }
                let Some(snap) = snapshot_socket_meta(b.fd) else {
                    continue;
                };
                if snap.proto == SocketProtocol::StreamTcp && !snap.connect_started && !snap.listening {
                    continue;
                }
                let mut ev = 0i16;
                if (b.network_events & (FD_READ | FD_ACCEPT)) != 0 {
                    ev |= POLLIN;
                }
                if ((b.network_events & FD_WRITE) != 0 && (snap.connected || snap.proto != SocketProtocol::StreamTcp))
                    || ((b.network_events & FD_CONNECT) != 0
                        && !b.connect_reported
                        && snap.connect_started)
                {
                    ev |= POLLOUT;
                }
                if ev != 0 || ((b.network_events & FD_CLOSE) != 0 && (snap.connected || snap.proto != SocketProtocol::StreamTcp)) {
                    pollfds.push(PollFdLayout { fd: b.fd, events: ev, revents: 0 });
                }
            }
            ev_count = pollfds.len().saturating_sub(1);
        }
        {
            let pending = PENDING_SOCKET_IO.lock();
            for item in pending.iter() {
                if item.owner_device_fd != args.owner_device_fd {
                    continue;
                }
                let ev = match item.op {
                    PendingSocketOp::Recv { .. } | PendingSocketOp::Accept { .. } => POLLIN,
                    PendingSocketOp::Send { .. } => POLLOUT,
                };
                pollfds.push(PollFdLayout { fd: item.fd, events: ev, revents: 0 });
            }
        }

        match sys_poll(&mut pollfds, -1) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(_) => break,
        }
        if (pollfds[0].revents & POLLIN) != 0 {
            drain_reactor_eventfd(args.wake_fd);
        }
        if args.stop.load(Ordering::Acquire) {
            break;
        }

        to_signal.clear();
        if ev_count > 0 {
            let mut bindings = EVENT_SELECT_TABLE.lock();
            for pfd in &pollfds[1..=ev_count] {
                if pfd.revents == 0 {
                    continue;
                }
                if (pfd.revents & POLLNVAL) != 0 {
                    bindings.retain(|b| !(b.owner_device_fd == args.owner_device_fd && b.fd == pfd.fd));
                    continue;
                }
                for b in bindings.iter_mut() {
                    if b.owner_device_fd != args.owner_device_fd || b.fd != pfd.fd || b.signaled {
                        continue;
                    }
                    let rev = pfd.revents;
                    let is_conn = snapshot_socket_meta(b.fd)
                        .is_some_and(|s| s.connected || s.proto != SocketProtocol::StreamTcp);
                    let matched = ((rev & POLLIN) != 0
                        && (b.network_events & (FD_READ | FD_ACCEPT)) != 0)
                        || ((rev & POLLOUT) != 0 && (b.network_events & FD_WRITE) != 0 && is_conn)
                        || ((rev & (POLLOUT | POLLERR | POLLHUP)) != 0
                            && (b.network_events & FD_CONNECT) != 0
                            && !b.connect_reported
                            && is_socket_connect_started(b.fd))
                        || ((rev & (POLLHUP | POLLERR)) != 0 && (b.network_events & FD_CLOSE) != 0 && is_conn);
                    if matched {
                        b.signaled = true;
                        if let Some(obj) = b.event_obj {
                            to_signal.push(obj);
                        }
                    }
                }
            }
        }
        for obj in &to_signal {
            let _ = LinuxNtSyncDevice::set_event_raw(*obj);
        }

        done_io.clear();
        if pollfds.len() > 1 + ev_count {
            let _io_guard = SOCKET_REACTOR_IO_LOCK.lock();
            let mut pending = PENDING_SOCKET_IO.lock();
            let mut idx = 0usize;
            while idx < pending.len() {
                let item = pending[idx];
                if item.owner_device_fd != args.owner_device_fd {
                    idx = idx.saturating_add(1);
                    continue;
                }
                let ready = pollfds[1 + ev_count..]
                    .iter()
                    .any(|p| p.fd == item.fd && p.revents != 0);
                if !ready {
                    idx = idx.saturating_add(1);
                    continue;
                }
                let res = match item.op {
                    PendingSocketOp::Recv { buf_addr, len, flags, from_addr, from_len_addr } => {
                        let buf_ptr = core::ptr::with_exposed_provenance_mut::<u8>(buf_addr);
                        let src_ptr = if from_addr == 0 {
                            core::ptr::null_mut()
                        } else {
                            core::ptr::with_exposed_provenance_mut::<u8>(from_addr)
                        };
                        let src_len_ptr = if from_len_addr == 0 {
                            core::ptr::null_mut()
                        } else {
                            core::ptr::with_exposed_provenance_mut::<u32>(from_len_addr)
                        };
                        // SAFETY: Buffer pemanggil hidup selama `OVERLAPPED` aktif dan `SOCKET_REACTOR_IO_LOCK` dipegang.
                        let r = unsafe {
                            sys_recvfrom(
                                FileDescriptor::from_raw(item.fd),
                                buf_ptr,
                                len,
                                flags | MSG_DONTWAIT,
                                src_ptr,
                                src_len_ptr,
                            )
                        };
                        if r.is_ok() && !src_ptr.is_null() && !src_len_ptr.is_null() {
                            // SAFETY: `src_len_ptr` readable 4 byte.
                            let slen = unsafe { src_len_ptr.read() };
                            translate_linux_sockaddr_to_win(src_ptr, slen);
                        }
                        r
                    }
                    PendingSocketOp::Send { buf_addr, len, flags, to_addr, to_len } => {
                        let buf_ptr = core::ptr::with_exposed_provenance::<u8>(buf_addr);
                        let dst_ptr = if to_len == 0 {
                            core::ptr::null()
                        } else {
                            to_addr.as_ptr()
                        };
                        // SAFETY: Buffer pemanggil hidup selama `OVERLAPPED` aktif.
                        unsafe {
                            sys_sendto(
                                FileDescriptor::from_raw(item.fd),
                                buf_ptr,
                                len,
                                flags | MSG_NOSIGNAL | MSG_DONTWAIT,
                                dst_ptr,
                                to_len,
                            )
                        }
                    }
                    PendingSocketOp::Accept {
                        accept_sock,
                        output_buf,
                        recv_data_len,
                        local_addr_len,
                        remote_addr_len,
                    } => {
                        let mut peer_buf = [0u8; 28];
                        let mut peer_len = 28u32;
                        // SAFETY: `peer_buf` writable 28 byte.
                        match unsafe {
                            sys_accept4(
                                FileDescriptor::from_raw(item.fd),
                                peer_buf.as_mut_ptr(),
                                &mut peer_len,
                                SOCK_NONBLOCK | SOCK_CLOEXEC,
                            )
                        } {
                            Ok(new_fd) => {
                                translate_linux_sockaddr_to_win(peer_buf.as_mut_ptr(), peer_len);
                                if let Ok(acc_fd) = i32::try_from(accept_sock) {
                                    let _ = crate::platform::syscall::sys_dup2(
                                        new_fd,
                                        FileDescriptor::from_raw(acc_fd),
                                    );
                                    let _ = sys_close(new_fd);
                                    mark_socket_connected(acc_fd);
                                } else {
                                    let _ = sys_close(new_fd);
                                }
                                if output_buf != 0 {
                                    let base = core::ptr::with_exposed_provenance_mut::<u8>(output_buf);
                                    let r_off = usize::try_from(recv_data_len)
                                        .unwrap_or(0)
                                        .saturating_add(usize::try_from(local_addr_len).unwrap_or(0));
                                    let copy_len = usize::try_from(peer_len)
                                        .unwrap_or(0)
                                        .min(usize::try_from(remote_addr_len).unwrap_or(0));
                                    if copy_len > 0 {
                                        // SAFETY: `output_buf` valid sepanjang `recv_data_len + local_addr_len + remote_addr_len`.
                                        unsafe {
                                            core::ptr::copy_nonoverlapping(
                                                peer_buf.as_ptr(),
                                                base.add(r_off),
                                                copy_len,
                                            );
                                        }
                                    }
                                }
                                Ok(0)
                            }
                            Err(e) => Err(e),
                        }
                    }
                };
                match res {
                    Ok(n) => {
                        let _ = pending.swap_remove(idx);
                        done_io.push((
                            item.sock,
                            item.ov_addr,
                            item.event_obj,
                            Ok(u32::try_from(n).unwrap_or(u32::MAX)),
                        ));
                    }
                    Err(Errno::EAGAIN) | Err(Errno::EINTR) => {
                        idx = idx.saturating_add(1);
                    }
                    Err(err) => {
                        let _ = pending.swap_remove(idx);
                        done_io.push((
                            item.sock,
                            item.ov_addr,
                            item.event_obj,
                            Err(errno_to_wsa(err)),
                        ));
                    }
                }
            }
        }
        for &(sock, ov_addr, event_obj, res) in &done_io {
            match res {
                Ok(n) => complete_socket_overlapped_ok(sock, ov_addr, event_obj, n),
                Err(wsa_err) => complete_socket_overlapped_error(sock, ov_addr, event_obj, wsa_err),
            }
        }
    }

    let _ = sys_close(args.wake_fd);
    0
}

