// Copyright (c) budicuy by dolphin developer 2026
//! Operasi socket inti Winsock2 (`socket`, `bind`, `listen`, `accept`, `connect`, `send`/`recv`, `sockopt`, `ioctlsocket`).

use super::*;
use super::reactor::*;
use crate::win32::guest_mem;

pub(super) extern "win64" fn ws2_startup(_version: u16, data: *mut u8) -> i32 {
    if !data.is_null() {
        // SAFETY: `WSADATA` berukuran 408 byte di Win64.
        unsafe {
            guest_mem::zero_opt(data.cast::<[u8; 408]>());
            guest_mem::write_opt(data.cast::<u16>(), 0x0202u16);
            guest_mem::write_opt(data.add(2).cast::<u16>(), 0x0202u16);
        }
    }
    0
}

pub(super) extern "win64" fn ws2_cleanup() -> i32 {
    0
}

pub(super) extern "win64" fn ws2_get_last_error() -> i32 {
    if let Some(teb_err) = crate::win32::kernel32::try_get_current_last_error() {
        return i32::from_ne_bytes(teb_err.to_ne_bytes());
    }
    LAST_WSA_ERROR.load(Ordering::Acquire)
}

pub(super) extern "win64" fn ws2_set_last_error(code: i32) {
    crate::win32::kernel32::set_current_last_error(u32::from_ne_bytes(code.to_ne_bytes()));
    LAST_WSA_ERROR.store(code, Ordering::Release);
}

fn wait_socket_ready_deadline(
    fd: i32,
    cancel: &SocketCancelState,
    events: i16,
    deadline_ns: Option<u64>,
) -> Result<(), i32> {
    let cancel_raw = cancel.cancel_fd.as_raw();
    loop {
        if cancel.closed.load(Ordering::Acquire) {
            return Err(WSAEINTR);
        }
        let timeout_ms = match deadline_ns {
            None => -1i32,
            Some(dl) => {
                let now = sys_clock_gettime_monotonic_ns().unwrap_or(0);
                if now >= dl {
                    return Err(WSAETIMEDOUT);
                }
                let rem_ms = dl.saturating_sub(now).div_ceil(1_000_000);
                i32::try_from(rem_ms.min(u64::from(i32::MAX.cast_unsigned())))
                    .unwrap_or(i32::MAX)
            }
        };
        let mut pfds = [
            PollFdLayout {
                fd,
                events,
                revents: 0,
            },
            PollFdLayout {
                fd: cancel_raw,
                events: POLLIN,
                revents: 0,
            },
        ];
        let slice = if cancel_raw >= 0 {
            &mut pfds[..]
        } else {
            &mut pfds[..1]
        };
        match sys_poll(slice, timeout_ms) {
            Ok(0) => {
                if deadline_ns.is_some() {
                    return Err(WSAETIMEDOUT);
                }
            }
            Ok(_) => {
                if cancel.closed.load(Ordering::Acquire) {
                    return Err(WSAEINTR);
                }
                if cancel_raw >= 0 && (pfds[1].revents & POLLIN) != 0 {
                    return Err(WSAEINTR);
                }
                if (pfds[0].revents & POLLNVAL) != 0 {
                    return Err(WSAENOTSOCK);
                }
                if pfds[0].revents != 0 {
                    return Ok(());
                }
            }
            Err(Errno::EINTR) => continue,
            Err(err) => return Err(errno_to_wsa(err)),
        }
    }
}

fn timeout_deadline(timeout_ms: u32) -> Option<u64> {
    if timeout_ms == 0 {
        return None;
    }
    let now = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    Some(now.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000)))
}

pub(super) extern "win64" fn ws2_socket(af: i32, sock_type: i32, protocol: i32) -> u64 {
    let linux_af = if af == 23 { 10 } else { af };
    let res = match sys_socket(linux_af, sock_type | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol) {
        Ok(fd) => {
            record_socket(fd.as_raw(), sock_type);
            u64::try_from(fd.as_raw()).unwrap_or(INVALID_SOCKET)
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            INVALID_SOCKET
        }
    };
    trace_named_call("ws2_32.dll", "socket", res);
    res
}

pub(super) extern "win64" fn ws2_socket_w(
    af: i32,
    sock_type: i32,
    protocol: i32,
    _info: u64,
    _group: u32,
    _flags: u32,
) -> u64 {
    ws2_socket(af, sock_type, protocol)
}

pub(super) extern "win64" fn ws2_closesocket(sock: u64) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let _io_guard = SOCKET_REACTOR_IO_LOCK.lock();
    let cancelled = drain_pending_socket_io_for_fd(fd_i32);
    let removed_meta = take_socket_meta(fd_i32);
    EVENT_SELECT_TABLE.lock().retain(|b| b.fd != fd_i32);
    if let Some(meta) = &removed_meta {
        meta.cancel.closed.store(true, Ordering::Release);
        if meta.cancel.cancel_fd.as_raw() >= 0 {
            signal_reactor_eventfd(meta.cancel.cancel_fd);
        }
    }
    let _ = sys_shutdown(FileDescriptor::from_raw(fd_i32), SHUT_RDWR);
    let close_res = sys_close(FileDescriptor::from_raw(fd_i32));
    drop(_io_guard);
    for item in &cancelled {
        complete_socket_overlapped_error(item.sock, item.ov_addr, item.event_obj, WSA_OPERATION_ABORTED);
    }
    crate::win32::kernel32::clear_iocp_assoc(sock);
    wake_all_socket_reactors();
    let res = match close_res {
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    };
    trace_named_call("ws2_32.dll", "closesocket", u64::from(res.cast_unsigned()));
    res
}

pub(super) extern "win64" fn ws2_bind(sock: u64, addr: *const u8, addr_len: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let mut sa_buf = [0u8; 28];
    let (linux_addr, len_u32) = translate_win_sockaddr_to_linux(addr, addr_len, &mut sa_buf);
    // SAFETY: Pemanggil Win64 menjamin `linux_addr` valid sepanjang `len_u32` byte.
    match unsafe { sys_bind(FileDescriptor::from_raw(fd_i32), linux_addr, len_u32) } {
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_listen(sock: u64, backlog: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    match sys_listen(FileDescriptor::from_raw(fd_i32), backlog) {
        Ok(()) => {
            mark_socket_listening(fd_i32);
            wake_all_socket_reactors();
            0
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_accept(sock: u64, addr: *mut u8, addr_len: *mut i32) -> u64 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return INVALID_SOCKET;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return INVALID_SOCKET;
    };
    let deadline = if snap.nonblocking {
        None
    } else {
        timeout_deadline(snap.rcvtimeo_ms)
    };
    // SAFETY: `addr_len` dicek null oleh `guest_mem::read_opt`.
    let mut len_u32 = u32::try_from(unsafe { guest_mem::read_opt(addr_len) }.unwrap_or(0).max(0)).unwrap_or(0);
    let len_ptr = if addr_len.is_null() {
        core::ptr::null_mut()
    } else {
        core::ptr::from_mut(&mut len_u32)
    };
    loop {
        // SAFETY: `addr`/`len_ptr` null atau valid writable.
        match unsafe {
            sys_accept4(
                FileDescriptor::from_raw(fd_i32),
                addr,
                len_ptr,
                SOCK_NONBLOCK | SOCK_CLOEXEC,
            )
        } {
            Ok(new_fd) => {
                translate_linux_sockaddr_to_win(addr, len_u32);
                // SAFETY: `addr_len` dicek null oleh `guest_mem::write_opt`.
                unsafe { guest_mem::write_opt(addr_len, i32::try_from(len_u32).unwrap_or(0)) };
                record_socket(new_fd.as_raw(), SOCK_STREAM);
                mark_socket_connected(new_fd.as_raw());
                let mut peer_buf = [0u8; 28];
                let mut peer_len = 28u32;
                // SAFETY: `peer_buf` writable sepanjang 28 byte.
                let peer_ip = if unsafe { sys_getpeername(new_fd, peer_buf.as_mut_ptr(), &mut peer_len) }.is_ok() {
                    classify_raw_sockaddr(peer_buf.as_ptr(), i32::try_from(peer_len).unwrap_or(0))
                } else {
                    IpKind::NonLoopback
                };
                update_socket_peer(new_fd.as_raw(), peer_ip);
                return u64::try_from(new_fd.as_raw()).unwrap_or(INVALID_SOCKET);
            }
            Err(Errno(11)) if !snap.nonblocking => {
                if let Err(wsa) = wait_socket_ready_deadline(fd_i32, &snap.cancel, POLLIN, deadline) {
                    ws2_set_last_error(wsa);
                    return INVALID_SOCKET;
                }
            }
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                return INVALID_SOCKET;
            }
        }
    }
}

pub(super) extern "win64" fn ws2_wsa_accept(
    sock: u64,
    addr: *mut u8,
    addr_len: *mut i32,
    _cond: u64,
    _data: u64,
) -> u64 {
    ws2_accept(sock, addr, addr_len)
}

pub(super) extern "win64" fn ws2_wsa_connect(
    sock: u64,
    addr: *const u8,
    addr_len: i32,
    _caller_data: u64,
    _callee_data: u64,
    _sqos: u64,
    _gqos: u64,
) -> i32 {
    ws2_connect(sock, addr, addr_len)
}

pub(super) extern "win64" fn ws2_connect(sock: u64, addr: *const u8, addr_len: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let ip_kind = classify_raw_sockaddr(addr, addr_len);
    update_socket_peer(fd_i32, ip_kind);
    if !is_system32_process()
        && FIRST_REQUEST_GATE.should_block_connect(
            BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
            snap.proto,
            ip_kind,
        )
    {
        ws2_set_last_error(WSAECONNREFUSED);
        trace_named_call("ws2_32.dll", "connect", u64::from(SOCKET_ERROR.cast_unsigned()));
        return SOCKET_ERROR;
    }
    let mut sa_buf = [0u8; 28];
    let (linux_addr, len_u32) = translate_win_sockaddr_to_linux(addr, addr_len, &mut sa_buf);
    // SAFETY: `linux_addr` valid sepanjang `len_u32` byte.
    let res = match unsafe { sys_connect(FileDescriptor::from_raw(fd_i32), linux_addr, len_u32) } {
        Ok(()) => {
            mark_socket_connected(fd_i32);
            wake_all_socket_reactors();
            0
        }
        Err(err) if err.0 == 115 && !snap.nonblocking => {
            mark_socket_connect_started(fd_i32);
            wake_all_socket_reactors();
            if let Err(wsa) = wait_socket_ready_deadline(fd_i32, &snap.cancel, POLLOUT, None) {
                ws2_set_last_error(wsa);
                SOCKET_ERROR
            } else {
                let mut so_err = 0i32;
                let mut opt_len = 4u32;
                // SAFETY: `so_err` dan `opt_len` writable 4 byte untuk `SOL_SOCKET/SO_ERROR`.
                let ok = unsafe {
                    sys_getsockopt(
                        FileDescriptor::from_raw(fd_i32),
                        1,
                        4,
                        core::ptr::from_mut(&mut so_err).cast::<u8>(),
                        &mut opt_len,
                    )
                };
                if ok.is_ok() && so_err == 0 {
                    mark_socket_connected(fd_i32);
                    0
                } else {
                    ws2_set_last_error(errno_to_wsa(Errno(if so_err != 0 { so_err } else { 111 })));
                    SOCKET_ERROR
                }
            }
        }
        Err(err) => {
            if err.0 == 115 || err.0 == 114 {
                mark_socket_connect_started(fd_i32);
                wake_all_socket_reactors();
            }
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    };
    trace_named_call("ws2_32.dll", "connect", u64::from(res.cast_unsigned()));
    res
}

pub(super) extern "win64" fn ws2_send(sock: u64, buf: *const u8, len: i32, flags: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if len > 0
        && !is_system32_process()
        && FIRST_REQUEST_GATE.should_block_send(
            BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
            snap.proto,
            snap.peer_ip,
        )
    {
        ws2_set_last_error(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    let linux_flags = translate_win_msg_flags(flags) | MSG_NOSIGNAL;
    let deadline = if snap.nonblocking {
        None
    } else {
        timeout_deadline(snap.sndtimeo_ms)
    };
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    loop {
        // SAFETY: `buf` readable sepanjang `n` byte; `MSG_NOSIGNAL` mencegah `SIGPIPE` mematikan proses.
        match unsafe {
            sys_sendto(
                FileDescriptor::from_raw(fd_i32),
                buf,
                n,
                linux_flags,
                core::ptr::null(),
                0,
            )
        } {
            Ok(sent) => return i32::try_from(sent).unwrap_or(0),
            Err(Errno(11)) if !snap.nonblocking => {
                if let Err(wsa) = wait_socket_ready_deadline(fd_i32, &snap.cancel, POLLOUT, deadline) {
                    ws2_set_last_error(wsa);
                    return SOCKET_ERROR;
                }
            }
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                return SOCKET_ERROR;
            }
        }
    }
}

pub(super) extern "win64" fn ws2_sendto(
    sock: u64,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const u8,
    to_len: i32,
) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let target_ip = if !to.is_null() && to_len >= 2 {
        classify_raw_sockaddr(to, to_len)
    } else {
        snap.peer_ip
    };
    if len > 0
        && !is_system32_process()
        && FIRST_REQUEST_GATE.should_block_send(
            BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
            snap.proto,
            target_ip,
        )
    {
        ws2_set_last_error(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    let linux_flags = translate_win_msg_flags(flags) | MSG_NOSIGNAL;
    let deadline = if snap.nonblocking {
        None
    } else {
        timeout_deadline(snap.sndtimeo_ms)
    };
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    let mut sa_buf = [0u8; 28];
    let (linux_to, alen) = translate_win_sockaddr_to_linux(to, to_len, &mut sa_buf);
    loop {
        // SAFETY: Pemanggil Win64 menjamin validitas `buf` dan `linux_to`; `MSG_NOSIGNAL` mencegah `SIGPIPE`.
        match unsafe {
            sys_sendto(
                FileDescriptor::from_raw(fd_i32),
                buf,
                n,
                linux_flags,
                linux_to,
                alen,
            )
        } {
            Ok(sent) => return i32::try_from(sent).unwrap_or(0),
            Err(Errno(11)) if !snap.nonblocking => {
                if let Err(wsa) = wait_socket_ready_deadline(fd_i32, &snap.cancel, POLLOUT, deadline) {
                    ws2_set_last_error(wsa);
                    return SOCKET_ERROR;
                }
            }
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                return SOCKET_ERROR;
            }
        }
    }
}

pub(super) extern "win64" fn ws2_recv(sock: u64, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let wait_all = !snap.nonblocking
        && snap.proto == SocketProtocol::StreamTcp
        && (flags & WIN_MSG_WAITALL) != 0;
    let linux_flags = translate_win_msg_flags(flags) & !LINUX_MSG_WAITALL;
    let deadline = if snap.nonblocking {
        None
    } else {
        timeout_deadline(snap.rcvtimeo_ms)
    };
    let total_target = usize::try_from(len.max(0)).unwrap_or(0);
    let mut got = 0usize;
    loop {
        let rem = total_target.saturating_sub(got);
        // SAFETY: `buf.add(got)` writable sepanjang `rem` byte.
        let r = unsafe {
            sys_recvfrom(
                FileDescriptor::from_raw(fd_i32),
                buf.add(got),
                rem,
                linux_flags,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        match r {
            Ok(0) => return i32::try_from(got).unwrap_or(0),
            Ok(read) => {
                got = got.saturating_add(read);
                if !wait_all || got >= total_target {
                    return i32::try_from(got).unwrap_or(0);
                }
            }
            Err(Errno(11)) if !snap.nonblocking => {
                if let Err(wsa) = wait_socket_ready_deadline(fd_i32, &snap.cancel, POLLIN, deadline) {
                    if got > 0 {
                        return i32::try_from(got).unwrap_or(0);
                    }
                    ws2_set_last_error(wsa);
                    return SOCKET_ERROR;
                }
            }
            Err(err) => {
                if got > 0 {
                    return i32::try_from(got).unwrap_or(0);
                }
                ws2_set_last_error(errno_to_wsa(err));
                return SOCKET_ERROR;
            }
        }
    }
}

pub(super) extern "win64" fn ws2_recvfrom(
    sock: u64,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut u8,
    from_len: *mut i32,
) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let linux_flags = translate_win_msg_flags(flags) & !LINUX_MSG_WAITALL;
    let deadline = if snap.nonblocking {
        None
    } else {
        timeout_deadline(snap.rcvtimeo_ms)
    };
    // SAFETY: `from_len` dicek null oleh `guest_mem::read_opt`.
    let mut len_u32 = u32::try_from(unsafe { guest_mem::read_opt(from_len) }.unwrap_or(0).max(0)).unwrap_or(0);
    let len_ptr = if from_len.is_null() {
        core::ptr::null_mut()
    } else {
        core::ptr::from_mut(&mut len_u32)
    };
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    loop {
        // SAFETY: `buf`, `from`, dan `len_ptr` valid.
        match unsafe {
            sys_recvfrom(FileDescriptor::from_raw(fd_i32), buf, n, linux_flags, from, len_ptr)
        } {
            Ok(read) => {
                translate_linux_sockaddr_to_win(from, len_u32);
                // SAFETY: `from_len` dicek null oleh `guest_mem::write_opt`.
                unsafe { guest_mem::write_opt(from_len, i32::try_from(len_u32).unwrap_or(0)) };
                return i32::try_from(read).unwrap_or(0);
            }
            Err(Errno(11)) if !snap.nonblocking => {
                if let Err(wsa) = wait_socket_ready_deadline(fd_i32, &snap.cancel, POLLIN, deadline) {
                    ws2_set_last_error(wsa);
                    return SOCKET_ERROR;
                }
            }
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                return SOCKET_ERROR;
            }
        }
    }
}

pub(super) extern "win64" fn ws2_shutdown(sock: u64, how: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        return SOCKET_ERROR;
    };
    match sys_shutdown(FileDescriptor::from_raw(fd_i32), how) {
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_getsockname(sock: u64, addr: *mut u8, addr_len: *mut i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        return SOCKET_ERROR;
    };
    if addr_len.is_null() {
        return SOCKET_ERROR;
    }
    // SAFETY: `addr_len` readable/writable 4 byte.
    let mut len_u32 = u32::try_from(unsafe { guest_mem::read_opt(addr_len) }.unwrap_or(0).max(0)).unwrap_or(0);
    // SAFETY: `addr` valid sepanjang `len_u32` byte.
    match unsafe { sys_getsockname(FileDescriptor::from_raw(fd_i32), addr, &mut len_u32) } {
        Ok(()) => {
            translate_linux_sockaddr_to_win(addr, len_u32);
            // SAFETY: `addr_len` writable 4 byte.
            unsafe { guest_mem::write_opt(addr_len, i32::try_from(len_u32).unwrap_or(0)) };
            0
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_getpeername(sock: u64, addr: *mut u8, addr_len: *mut i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        return SOCKET_ERROR;
    };
    if addr_len.is_null() {
        return SOCKET_ERROR;
    }
    // SAFETY: `addr_len` readable/writable 4 byte.
    let mut len_u32 = u32::try_from(unsafe { guest_mem::read_opt(addr_len) }.unwrap_or(0).max(0)).unwrap_or(0);
    // SAFETY: `addr` valid.
    match unsafe { sys_getpeername(FileDescriptor::from_raw(fd_i32), addr, &mut len_u32) } {
        Ok(()) => {
            translate_linux_sockaddr_to_win(addr, len_u32);
            // SAFETY: `addr_len` writable 4 byte.
            unsafe { guest_mem::write_opt(addr_len, i32::try_from(len_u32).unwrap_or(0)) };
            0
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_setsockopt(
    sock: u64,
    level: i32,
    optname: i32,
    optval: *const u8,
    optlen: i32,
) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        return SOCKET_ERROR;
    };
    let (linux_level, linux_opt) = map_sockopt_to_linux(level, optname);
    // `SO_DONTLINGER` (`!0x0080 == -129`) memetakan ke Linux `SO_LINGER (13)` dengan `l_onoff = 0`.
    if level == 0xFFFF && optname == !0x0080i32 {
        if optval.is_null() || optlen < 4 {
            ws2_set_last_error(10014);
            return SOCKET_ERROR;
        }
        // SAFETY: `optval` valid 4 byte.
        let dont_linger = unsafe { guest_mem::read_opt(optval.cast::<i32>()) }.unwrap_or(0) != 0;
        let lin_linger: [i32; 2] = [i32::from(!dont_linger), 0];
        // SAFETY: `lin_linger` berukuran 8 byte (`struct linger` Linux).
        return match unsafe {
            sys_setsockopt(
                FileDescriptor::from_raw(fd_i32),
                1,
                13,
                lin_linger.as_ptr().cast::<u8>(),
                8,
            )
        } {
            Ok(()) => 0,
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                SOCKET_ERROR
            }
        };
    }
    // `SO_LINGER (0x0080)`: Windows memakai `{ u16, u16 }` (4B), Linux memakai `{ i32, i32 }` (8B).
    if level == 0xFFFF && optname == 0x0080 {
        if optval.is_null() || optlen < 4 {
            ws2_set_last_error(10014);
            return SOCKET_ERROR;
        }
        // SAFETY: `optval` valid 4 byte.
        let onoff = unsafe { guest_mem::read_opt(optval.cast::<u16>()) }.unwrap_or(0);
        // SAFETY: `optval + 2` valid 2 byte.
        let linger = unsafe { guest_mem::read_opt(optval.add(2).cast::<u16>()) }.unwrap_or(0);
        let lin_linger: [i32; 2] = [i32::from(onoff), i32::from(linger)];
        // SAFETY: `lin_linger` berukuran 8 byte.
        return match unsafe {
            sys_setsockopt(
                FileDescriptor::from_raw(fd_i32),
                1,
                13,
                lin_linger.as_ptr().cast::<u8>(),
                8,
            )
        } {
            Ok(()) => 0,
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                SOCKET_ERROR
            }
        };
    }
    // Pada Windows, `SO_SNDTIMEO (0x1005)` & `SO_RCVTIMEO (0x1006)` menerima DWORD milidetik (4 byte),
    // sedangkan kernel Linux mengharapkan `struct timeval` 16 byte (`tv_sec`, `tv_usec`).
    if level == 0xFFFF && (optname == 0x1005 || optname == 0x1006) {
        if optval.is_null() || optlen < 4 {
            ws2_set_last_error(10014); // WSAEFAULT
            return SOCKET_ERROR;
        }
        // SAFETY: `optval` diverifikasi non-null dan `optlen >= 4`.
        let ms = unsafe { guest_mem::read_opt(optval.cast::<u32>()) }.unwrap_or(0);
        set_socket_timeout(fd_i32, optname == 0x1006, ms);
        let tv = LinuxTimeValLayout {
            tv_sec: i64::from(ms / 1000),
            tv_usec: i64::from((ms % 1000).saturating_mul(1000)),
        };
        // SAFETY: `tv` berukuran tepat 16 byte sesuai ABI `struct timeval` Linux x86-64.
        return match unsafe {
            sys_setsockopt(
                FileDescriptor::from_raw(fd_i32),
                linux_level,
                linux_opt,
                core::ptr::from_ref(&tv).cast::<u8>(),
                16,
            )
        } {
            Ok(()) => 0,
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                SOCKET_ERROR
            }
        };
    }
    let len_u32 = u32::try_from(optlen.max(0)).unwrap_or(0);
    // SAFETY: `optval` valid sepanjang `len_u32`.
    match unsafe { sys_setsockopt(FileDescriptor::from_raw(fd_i32), linux_level, linux_opt, optval, len_u32) }
    {
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_getsockopt(
    sock: u64,
    level: i32,
    optname: i32,
    optval: *mut u8,
    optlen: *mut i32,
) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        return SOCKET_ERROR;
    };
    if optlen.is_null() {
        return SOCKET_ERROR;
    }
    if level == 0xFFFF && (optname == 0x0080 || optname == !0x0080i32) {
        // SAFETY: `optlen` non-null readable 4 byte.
        let cap = unsafe { guest_mem::read_opt(optlen) }.unwrap_or(0);
        if optval.is_null() || cap < 4 {
            ws2_set_last_error(10014); // WSAEFAULT
            return SOCKET_ERROR;
        }
        let mut lin_linger = [0i32; 2];
        let mut lin_len = 8u32;
        // SAFETY: `lin_linger` berukuran 8 byte (`struct linger` Linux).
        return match unsafe {
            sys_getsockopt(
                FileDescriptor::from_raw(fd_i32),
                1,
                13,
                lin_linger.as_mut_ptr().cast::<u8>(),
                &mut lin_len,
            )
        } {
            Ok(()) => {
                // SAFETY: `optval` dan `optlen` non-null writable 4 byte.
                unsafe {
                    if optname == 0x0080 {
                        let onoff = u16::try_from(lin_linger[0].max(0)).unwrap_or(u16::MAX);
                        let linger = u16::try_from(lin_linger[1].max(0)).unwrap_or(u16::MAX);
                        guest_mem::write_opt(optval.cast::<u16>(), onoff);
                        guest_mem::write_opt(optval.add(2).cast::<u16>(), linger);
                    } else {
                        let dont_linger = i32::from(lin_linger[0] == 0);
                        guest_mem::write_opt(optval.cast::<i32>(), dont_linger);
                    }
                    guest_mem::write_opt(optlen, 4i32);
                }
                0
            }
            Err(err) => {
                ws2_set_last_error(errno_to_wsa(err));
                SOCKET_ERROR
            }
        };
    }
    if level == 0xFFFF && (optname == 0x1005 || optname == 0x1006) {
        // SAFETY: `optlen` non-null readable 4 byte.
        let cap = unsafe { guest_mem::read_opt(optlen) }.unwrap_or(0);
        if optval.is_null() || cap < 4 {
            ws2_set_last_error(10014); // WSAEFAULT
            return SOCKET_ERROR;
        }
        let Some(ms) = get_socket_timeout(fd_i32, optname == 0x1006) else {
            ws2_set_last_error(WSAENOTSOCK);
            return SOCKET_ERROR;
        };
        // SAFETY: `optval` dan `optlen` writable 4 byte.
        unsafe {
            guest_mem::write_opt(optval.cast::<u32>(), ms);
            guest_mem::write_opt(optlen, 4i32);
        }
        return 0;
    }
    let (linux_level, linux_opt) = map_sockopt_to_linux(level, optname);
    // SAFETY: `optlen` readable/writable 4 byte.
    let mut len_u32 = u32::try_from(unsafe { guest_mem::read_opt(optlen) }.unwrap_or(0).max(0)).unwrap_or(0);
    // SAFETY: `optval` valid.
    match unsafe {
        sys_getsockopt(
            FileDescriptor::from_raw(fd_i32),
            linux_level,
            linux_opt,
            optval,
            &mut len_u32,
        )
    } {
        Ok(()) => {
            // Terjemahkan errno Linux mentah dari `SO_ERROR (0x1007)` menjadi kode error WSA.
            if level == 0xFFFF && optname == 0x1007 && !optval.is_null() && len_u32 >= 4 {
                // SAFETY: `optval` non-null dan `len_u32 >= 4`.
                let raw_err = unsafe { guest_mem::read_opt(optval.cast::<i32>()) }.unwrap_or(0);
                if raw_err != 0 {
                    let wsa_err = errno_to_wsa(Errno(raw_err));
                    // SAFETY: `optval` non-null writable 4 byte.
                    unsafe { guest_mem::write_opt(optval.cast::<i32>(), wsa_err) };
                }
            }
            // SAFETY: `optlen` writable 4 byte.
            unsafe { guest_mem::write_opt(optlen, i32::try_from(len_u32).unwrap_or(0)) };
            0
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}


pub(super) extern "win64" fn ws2_ioctlsocket(sock: u64, cmd: u32, argp: *mut u32) -> i32 {
    if argp.is_null() {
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
    let linux_req = match cmd {
        WIN32_FIONBIO => {
            // SAFETY: `argp` sudah diverifikasi non-null readable 4 byte.
            let nonblock = unsafe { guest_mem::read_opt(argp) }.unwrap_or(0) != 0;
            if !nonblock && get_socket_event_mask(fd_i32) != 0 {
                ws2_set_last_error(WSAEINVAL);
                return SOCKET_ERROR;
            }
            set_socket_nonblocking(fd_i32, nonblock);
            return 0;
        }
        WIN32_FIONREAD => LINUX_FIONREAD,
        _ => {
            ws2_set_last_error(WSAEINVAL);
            return SOCKET_ERROR;
        }
    };
    match sys_ioctl(FileDescriptor::from_raw(fd_i32), linux_req, argp.cast::<u8>()) {
        Ok(_) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

