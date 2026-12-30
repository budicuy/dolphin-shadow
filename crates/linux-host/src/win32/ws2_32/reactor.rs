// Copyright (c) budicuy by dolphin developer 2026
//! Reactor OVERLAPPED async untuk `WSASend`, `WSARecv`, dan `WSAIoctl`.

use super::*;
use super::socket::*;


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
            crate::win32::kernel32::notify_iocp_for_overlapped_io(
                sock,
                0,
                u64::try_from(ov_addr).unwrap_or(0),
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
    owner_device_fd: i32,
    wake_fd: FileDescriptor,
    stop: Arc<AtomicBool>,
}

pub(super) struct SocketReactorWorkerArgs {
    owner_device_fd: i32,
    wake_fd: FileDescriptor,
    stop: Arc<AtomicBool>,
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
                    PendingSocketOp::Recv { .. } => POLLIN,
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

/// shutdown_socket_reactors_for_device - Menghentikan reactor socket milik `device_fd` sebelum `reap_all()`.
///
/// # Parameters
/// - `device_fd`: File descriptor `/dev/ntsync` milik `RuntimeState` yang sedang di-drop.
pub(crate) fn shutdown_socket_reactors_for_device(device_fd: FileDescriptor) {
    let target_fd = device_fd.as_raw();
    {
        let _io_guard = SOCKET_REACTOR_IO_LOCK.lock();
        PENDING_SOCKET_IO
            .lock()
            .retain(|item| item.owner_device_fd != target_fd);
        EVENT_SELECT_TABLE
            .lock()
            .retain(|b| b.owner_device_fd != target_fd);
    }
    let stopped: Vec<SocketReactorHandle> = {
        let mut reactors = SOCKET_REACTORS.lock();
        let mut out = Vec::new();
        let mut idx = 0usize;
        while idx < reactors.len() {
            if reactors[idx].owner_device_fd == target_fd {
                out.push(reactors.swap_remove(idx));
            } else {
                idx = idx.saturating_add(1);
            }
        }
        out
    };
    for reactor in stopped {
        reactor.stop.store(true, Ordering::Release);
        signal_reactor_eventfd(reactor.wake_fd);
    }
}

pub(super) fn prepare_overlapped_start(ov: u64) -> (usize, Option<NtSyncObjectId>) {
    let ov_addr = usize::try_from(ov).unwrap_or(0);
    if ov_addr == 0 {
        return (0, None);
    }
    let ov_ptr = core::ptr::with_exposed_provenance_mut::<SocketOverlappedLayout>(ov_addr);
    // SAFETY: `ov_ptr` menunjuk `OVERLAPPED` 32 byte valid dari caller Win64.
    let h_event = unsafe {
        (*ov_ptr).internal = STATUS_PENDING_U64;
        (*ov_ptr).internal_high = 0;
        (*ov_ptr).h_event
    };
    let clean_ev = h_event & !1u64;
    if clean_ev != 0 {
        let _ = ws2_reset_event(clean_ev);
    }
    (ov_addr, resolve_event_obj(h_event))
}

pub(super) fn wsa_send_common(
    sock: u64,
    bufs: *const WsaBufLayout,
    count: u32,
    sent_out: *mut u32,
    flags: u32,
    to_ptr: *const u8,
    to_len: i32,
    ov: u64,
) -> i32 {
    if bufs.is_null() || count == 0 {
        ws2_set_last_error(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some((proto, peer_ip)) = lookup_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let has_payload = (0..usize::try_from(count).unwrap_or(0)).any(|idx| {
        // SAFETY: `bufs` non-null valid sepanjang `count` entri `WSABUF`.
        unsafe { (*bufs.add(idx)).len > 0 }
    });
    if has_payload && !is_system32_process() {
        if !to_ptr.is_null() && to_len > 0 {
            let ip_kind = classify_raw_sockaddr(to_ptr, to_len);
            if FIRST_REQUEST_GATE.should_block_send(
                BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
                proto,
                ip_kind,
            ) {
                ws2_set_last_error(WSAECONNREFUSED);
                return SOCKET_ERROR;
            }
        } else if FIRST_REQUEST_GATE.should_block_send(
            BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
            proto,
            peer_ip,
        ) {
            ws2_set_last_error(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    }
    let mut sa_buf = [0u8; 28];
    let (dst_ptr, dst_len) = if !to_ptr.is_null() && to_len > 0 {
        translate_win_sockaddr_to_linux(to_ptr, to_len, &mut sa_buf)
    } else {
        (core::ptr::null(), 0)
    };

    let flags_i32 = translate_win_msg_flags(i32::from_ne_bytes(flags.to_ne_bytes()));
    let n_bufs = usize::try_from(count).unwrap_or(0);
    if ov == 0 {
        let mut total = 0u32;
        for i in 0..n_bufs {
            // SAFETY: Pemanggil menjamin array `bufs` berisi `count` elemen.
            let b = unsafe { bufs.add(i).read() };
            let r = if dst_len > 0 {
                ws2_sendto(sock, b.buf.cast_const(), i32::try_from(b.len).unwrap_or(0), flags_i32, to_ptr, to_len)
            } else {
                ws2_send(sock, b.buf.cast_const(), i32::try_from(b.len).unwrap_or(0), flags_i32)
            };
            if r == SOCKET_ERROR {
                return SOCKET_ERROR;
            }
            total = total.saturating_add(u32::try_from(r.max(0)).unwrap_or(0));
        }
        if !sent_out.is_null() {
            // SAFETY: writable 4 byte.
            unsafe { sent_out.write(total) };
        }
        return 0;
    }

    let (ov_addr, event_obj) = prepare_overlapped_start(ov);
    let mut total_sent = 0u32;
    for i in 0..n_bufs {
        // SAFETY: Pemanggil menjamin array `bufs` berisi `count` elemen.
        let cur = unsafe { bufs.add(i).read() };
        let send_len = usize::try_from(cur.len).unwrap_or(0);
        // SAFETY: `cur.buf` valid sepanjang `send_len` byte.
        match unsafe {
            sys_sendto(
                FileDescriptor::from_raw(fd_i32),
                cur.buf.cast_const(),
                send_len,
                flags_i32 | MSG_NOSIGNAL | MSG_DONTWAIT,
                dst_ptr,
                dst_len,
            )
        } {
            Ok(n) => {
                total_sent = total_sent.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
                if n < send_len {
                    break;
                }
            }
            Err(Errno::EAGAIN) | Err(Errno::EINTR) => {
                if total_sent > 0 {
                    break;
                }
                if let Some(owner_device_fd) = current_ntsync_device_fd() {
                    let mut to_copy = [0u8; 28];
                    if !dst_ptr.is_null() && dst_len > 0 {
                        let n = usize::try_from(dst_len).unwrap_or(0).min(28);
                        // SAFETY: `dst_ptr` readable sepanjang `n` byte.
                        unsafe { core::ptr::copy_nonoverlapping(dst_ptr, to_copy.as_mut_ptr(), n) };
                    }
                    PENDING_SOCKET_IO.lock().push(PendingSocketIo {
                        owner_device_fd,
                        sock,
                        fd: fd_i32,
                        ov_addr,
                        event_obj,
                        op: PendingSocketOp::Send {
                            buf_addr: cur.buf.addr(),
                            len: send_len,
                            flags: flags_i32,
                            to_addr: to_copy,
                            to_len: dst_len.min(28),
                        },
                    });
                    ensure_socket_reactor_started(owner_device_fd);
                    ws2_set_last_error(WSA_IO_PENDING);
                    return SOCKET_ERROR;
                } else {
                    ws2_set_last_error(WSAEWOULDBLOCK);
                    return SOCKET_ERROR;
                }
            }
            Err(err) => {
                if total_sent > 0 {
                    break;
                }
                ws2_set_last_error(errno_to_wsa(err));
                return SOCKET_ERROR;
            }
        }
    }
    if !sent_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { sent_out.write(total_sent) };
    }
    complete_socket_overlapped_ok(sock, ov_addr, event_obj, total_sent);
    0
}

pub(super) fn wsa_recv_common(
    sock: u64,
    bufs: *mut WsaBufLayout,
    count: u32,
    recvd_out: *mut u32,
    flags_ptr: *mut u32,
    from_ptr: *mut u8,
    from_len_ptr: *mut i32,
    ov: u64,
) -> i32 {
    if bufs.is_null() || count == 0 {
        ws2_set_last_error(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if lookup_socket_meta(fd_i32).is_none() {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    let flags = if flags_ptr.is_null() {
        0i32
    } else {
        // SAFETY: readable 4 byte.
        translate_win_msg_flags(i32::from_ne_bytes(unsafe { flags_ptr.read() }.to_ne_bytes()))
    };
    let n_bufs = usize::try_from(count).unwrap_or(0);
    if ov == 0 {
        let mut total = 0u32;
        for i in 0..n_bufs {
            // SAFETY: Pemanggil menjamin array `bufs` berisi `count` elemen.
            let b = unsafe { bufs.add(i).read() };
            let r = if !from_ptr.is_null() && !from_len_ptr.is_null() {
                ws2_recvfrom(sock, b.buf, i32::try_from(b.len).unwrap_or(0), flags, from_ptr, from_len_ptr)
            } else {
                ws2_recv(sock, b.buf, i32::try_from(b.len).unwrap_or(0), flags)
            };
            if r == SOCKET_ERROR {
                if total > 0 {
                    break;
                }
                return SOCKET_ERROR;
            }
            total = total.saturating_add(u32::try_from(r.max(0)).unwrap_or(0));
            if usize::try_from(r.max(0)).unwrap_or(0) < usize::try_from(b.len).unwrap_or(0) {
                break;
            }
        }
        if !recvd_out.is_null() {
            // SAFETY: writable 4 byte.
            unsafe { recvd_out.write(total) };
        }
        return 0;
    }

    let (ov_addr, event_obj) = prepare_overlapped_start(ov);
    let src_len_u32 = from_len_ptr.cast::<u32>();
    let mut total_got = 0u32;
    for i in 0..n_bufs {
        // SAFETY: Pemanggil menjamin array `bufs` berisi `count` elemen.
        let b = unsafe { bufs.add(i).read() };
        let recv_len = usize::try_from(b.len).unwrap_or(0);
        // SAFETY: `b.buf` valid sepanjang `recv_len` byte.
        match unsafe {
            sys_recvfrom(
                FileDescriptor::from_raw(fd_i32),
                b.buf,
                recv_len,
                flags | MSG_DONTWAIT,
                from_ptr,
                src_len_u32,
            )
        } {
            Ok(n) => {
                if !from_ptr.is_null() && !src_len_u32.is_null() {
                    // SAFETY: `src_len_u32` readable 4 byte.
                    let slen = unsafe { src_len_u32.read() };
                    translate_linux_sockaddr_to_win(from_ptr, slen);
                }
                total_got = total_got.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
                if n < recv_len {
                    break;
                }
            }
            Err(Errno::EAGAIN) | Err(Errno::EINTR) => {
                if total_got > 0 {
                    break;
                }
                if let Some(owner_device_fd) = current_ntsync_device_fd() {
                    PENDING_SOCKET_IO.lock().push(PendingSocketIo {
                        owner_device_fd,
                        sock,
                        fd: fd_i32,
                        ov_addr,
                        event_obj,
                        op: PendingSocketOp::Recv {
                            buf_addr: b.buf.addr(),
                            len: recv_len,
                            flags,
                            from_addr: if from_ptr.is_null() { 0 } else { from_ptr.addr() },
                            from_len_addr: if from_len_ptr.is_null() { 0 } else { from_len_ptr.addr() },
                        },
                    });
                    ensure_socket_reactor_started(owner_device_fd);
                    ws2_set_last_error(WSA_IO_PENDING);
                    return SOCKET_ERROR;
                } else {
                    ws2_set_last_error(WSAEWOULDBLOCK);
                    return SOCKET_ERROR;
                }
            }
            Err(err) => {
                if total_got > 0 {
                    break;
                }
                ws2_set_last_error(errno_to_wsa(err));
                return SOCKET_ERROR;
            }
        }
    }
    if !recvd_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { recvd_out.write(total_got) };
    }
    complete_socket_overlapped_ok(sock, ov_addr, event_obj, total_got);
    0
}

pub(super) extern "win64" fn ws2_wsa_send(
    sock: u64,
    bufs: *const WsaBufLayout,
    count: u32,
    sent_out: *mut u32,
    flags: u32,
    ov: u64,
    _cb: u64,
) -> i32 {
    wsa_send_common(sock, bufs, count, sent_out, flags, core::ptr::null(), 0, ov)
}

pub(super) extern "win64" fn ws2_wsa_recv(
    sock: u64,
    bufs: *mut WsaBufLayout,
    count: u32,
    recvd_out: *mut u32,
    flags_ptr: *mut u32,
    ov: u64,
    _cb: u64,
) -> i32 {
    wsa_recv_common(
        sock,
        bufs,
        count,
        recvd_out,
        flags_ptr,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        ov,
    )
}

/// ws2_wsa_send_to - Implementasi `ws2_32.dll!WSASendTo` dengan dukungan `OVERLAPPED`.
pub(crate) extern "win64" fn ws2_wsa_send_to(
    sock: u64,
    bufs: *const WsaBufLayout,
    count: u32,
    sent_out: *mut u32,
    flags: u32,
    to_ptr: *const u8,
    to_len: i32,
    ov: u64,
    _cb: u64,
) -> i32 {
    wsa_send_common(sock, bufs, count, sent_out, flags, to_ptr, to_len, ov)
}

/// ws2_wsa_recv_from - Implementasi `ws2_32.dll!WSARecvFrom` dengan dukungan `OVERLAPPED`.
pub(crate) extern "win64" fn ws2_wsa_recv_from(
    sock: u64,
    bufs: *mut WsaBufLayout,
    count: u32,
    recvd_out: *mut u32,
    flags_ptr: *mut u32,
    from_ptr: *mut u8,
    from_len_ptr: *mut i32,
    ov: u64,
    _cb: u64,
) -> i32 {
    wsa_recv_common(sock, bufs, count, recvd_out, flags_ptr, from_ptr, from_len_ptr, ov)
}

/// ws2_get_overlapped_result - Implementasi `ws2_32.dll!WSAGetOverlappedResult`.
pub(crate) extern "win64" fn ws2_get_overlapped_result(
    _sock: u64,
    ov: u64,
    bytes_out: *mut u32,
    wait: i32,
    flags_out: *mut u32,
) -> i32 {
    if ov == 0 || bytes_out.is_null() {
        ws2_set_last_error(WSAEINVAL);
        return 0;
    }
    let ov_addr = usize::try_from(ov).unwrap_or(0);
    let ov_ptr = core::ptr::with_exposed_provenance::<SocketOverlappedLayout>(ov_addr);
    // SAFETY: `ov_ptr` menunjuk `OVERLAPPED` 32 byte valid dari caller Win64.
    let mut state = unsafe { core::ptr::read_unaligned(ov_ptr) };
    if state.internal == STATUS_PENDING_U64 {
        if wait == 0 {
            ws2_set_last_error(WSA_IO_INCOMPLETE);
            return 0;
        }
        let ev = state.h_event & !1u64;
        if ev != 0 {
            let _ = crate::win32::kernel32::win64_wait_for_single_object(ev, 5000);
        }
        // SAFETY: Baca ulang setelah menunggu event `OVERLAPPED`.
        state = unsafe { core::ptr::read_unaligned(ov_ptr) };
        if state.internal == STATUS_PENDING_U64 {
            ws2_set_last_error(WSA_IO_INCOMPLETE);
            return 0;
        }
    }
    if !flags_out.is_null() {
        // SAFETY: `flags_out` non-null writable 4 byte.
        unsafe { flags_out.write(0) };
    }
    if state.internal == 0 {
        // SAFETY: `bytes_out` non-null writable 4 byte.
        unsafe { bytes_out.write(u32::try_from(state.internal_high).unwrap_or(u32::MAX)) };
        1
    } else {
        ws2_set_last_error(decode_overlapped_wsa_error(state.internal));
        0
    }
}

pub(super) extern "win64" fn ws2_wsa_ioctl(
    sock: u64,
    control_code: u32,
    _in_buf: *const u8,
    _in_len: u32,
    out_buf: *mut u8,
    out_len: u32,
    bytes_returned: *mut u32,
    _ov: u64,
    _cb: u64,
) -> i32 {
    if !bytes_returned.is_null() {
        // SAFETY: `bytes_returned` non-null writable 4 byte.
        unsafe { bytes_returned.write(0) };
    }
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if lookup_socket_meta(fd_i32).is_none() {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    if control_code == SIO_GET_EXTENSION_FUNCTION_POINTER {
        if !out_buf.is_null() && out_len >= 8 {
            // SAFETY: `out_buf` writable minimal 8 byte.
            unsafe { core::ptr::write_bytes(out_buf, 0, 8) };
        }
        ws2_set_last_error(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }
    0
}

