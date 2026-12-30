// Copyright (c) budicuy by dolphin developer 2026
//! Operasi socket inti Winsock2 (`socket`, `bind`, `listen`, `accept`, `connect`, `send`/`recv`, `sockopt`, `ioctlsocket`).

use super::*;
use super::reactor::*;

pub(super) extern "win64" fn ws2_startup(_version: u16, data: *mut u8) -> i32 {
    if !data.is_null() {
        // SAFETY: `WSADATA` berukuran 408 byte di Win64.
        unsafe {
            core::ptr::write_bytes(data, 0, 408);
            data.cast::<u16>().write_unaligned(0x0202);
            data.add(2).cast::<u16>().write_unaligned(0x0202);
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

pub(super) extern "win64" fn ws2_socket(af: i32, sock_type: i32, protocol: i32) -> u64 {
    let linux_af = if af == 23 { 10 } else { af };
    match sys_socket(linux_af, sock_type | SOCK_CLOEXEC, protocol) {
        Ok(fd) => {
            record_socket(fd.as_raw(), sock_type);
            u64::try_from(fd.as_raw()).unwrap_or(INVALID_SOCKET)
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            INVALID_SOCKET
        }
    }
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
    SOCKET_TABLE.lock().retain(|m| m.fd != fd_i32);
    EVENT_SELECT_TABLE.lock().retain(|b| b.fd != fd_i32);
    crate::win32::kernel32::clear_iocp_assoc(sock);
    let close_res = sys_close(FileDescriptor::from_raw(fd_i32));
    drop(_io_guard);
    for item in &cancelled {
        complete_socket_overlapped_error(item.sock, item.ov_addr, item.event_obj, WSA_OPERATION_ABORTED);
    }
    wake_all_socket_reactors();
    match close_res {
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_bind(sock: u64, addr: *const u8, addr_len: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let len_u32 = u32::try_from(addr_len.max(0)).unwrap_or(0);
    // SAFETY: Pemanggil Win64 menjamin `addr` valid sepanjang `len_u32` byte.
    match unsafe { sys_bind(FileDescriptor::from_raw(fd_i32), addr, len_u32) } {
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
        Ok(()) => 0,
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
    let mut len_u32 = if addr_len.is_null() {
        0u32
    } else {
        // SAFETY: `addr_len` non-null readable 4 byte.
        u32::try_from(unsafe { addr_len.read() }.max(0)).unwrap_or(0)
    };
    let len_ptr = if addr_len.is_null() {
        core::ptr::null_mut()
    } else {
        core::ptr::from_mut(&mut len_u32)
    };
    // SAFETY: `addr`/`len_ptr` null atau valid writable.
    match unsafe { sys_accept4(FileDescriptor::from_raw(fd_i32), addr, len_ptr, SOCK_CLOEXEC) } {
        Ok(new_fd) => {
            if !addr_len.is_null() {
                // SAFETY: `addr_len` non-null writable 4 byte.
                unsafe { addr_len.write(i32::try_from(len_u32).unwrap_or(0)) };
            }
            record_socket(new_fd.as_raw(), SOCK_STREAM);
            let mut peer_buf = [0u8; 28];
            let mut peer_len = 28u32;
            // SAFETY: `peer_buf` writable sepanjang 28 byte.
            let peer_ip = if unsafe { sys_getpeername(new_fd, peer_buf.as_mut_ptr(), &mut peer_len) }.is_ok() {
                classify_raw_sockaddr(peer_buf.as_ptr(), i32::try_from(peer_len).unwrap_or(0))
            } else {
                IpKind::NonLoopback
            };
            update_socket_peer(new_fd.as_raw(), peer_ip);
            u64::try_from(new_fd.as_raw()).unwrap_or(INVALID_SOCKET)
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            INVALID_SOCKET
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

pub(super) extern "win64" fn ws2_connect(sock: u64, addr: *const u8, addr_len: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some((proto, _)) = lookup_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let ip_kind = classify_raw_sockaddr(addr, addr_len);
    update_socket_peer(fd_i32, ip_kind);
    if FIRST_REQUEST_GATE.should_block_connect(
        BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
        proto,
        ip_kind,
    ) {
        ws2_set_last_error(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    let mut sa_buf = [0u8; 28];
    let (linux_addr, len_u32) = translate_win_sockaddr_to_linux(addr, addr_len, &mut sa_buf);
    // SAFETY: `linux_addr` valid sepanjang `len_u32` byte.
    match unsafe { sys_connect(FileDescriptor::from_raw(fd_i32), linux_addr, len_u32) } {
        Ok(()) => {
            mark_socket_connect_started(fd_i32);
            wake_all_socket_reactors();
            0
        }
        Err(err) => {
            if err.0 == 115 || err.0 == 114 {
                mark_socket_connect_started(fd_i32);
                wake_all_socket_reactors();
            }
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_send(sock: u64, buf: *const u8, len: i32, flags: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some((proto, peer_ip)) = lookup_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if FIRST_REQUEST_GATE.should_block_send(
        BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
        proto,
        peer_ip,
    ) {
        ws2_set_last_error(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    // SAFETY: `buf` readable sepanjang `n` byte; `MSG_NOSIGNAL` mencegah `SIGPIPE` mematikan proses.
    match unsafe {
        sys_sendto(
            FileDescriptor::from_raw(fd_i32),
            buf,
            n,
            flags | MSG_NOSIGNAL,
            core::ptr::null(),
            0,
        )
    } {
        Ok(sent) => i32::try_from(sent).unwrap_or(0),
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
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
    let Some((proto, peer_ip)) = lookup_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let target_ip = if !to.is_null() && to_len >= 2 {
        classify_raw_sockaddr(to, to_len)
    } else {
        peer_ip
    };
    if FIRST_REQUEST_GATE.should_block_send(
        BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire),
        proto,
        target_ip,
    ) {
        ws2_set_last_error(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    let mut sa_buf = [0u8; 28];
    let (linux_to, alen) = translate_win_sockaddr_to_linux(to, to_len, &mut sa_buf);
    // SAFETY: Pemanggil Win64 menjamin validitas `buf` dan `linux_to`; `MSG_NOSIGNAL` mencegah `SIGPIPE`.
    match unsafe {
        sys_sendto(
            FileDescriptor::from_raw(fd_i32),
            buf,
            n,
            flags | MSG_NOSIGNAL,
            linux_to,
            alen,
        )
    } {
        Ok(sent) => i32::try_from(sent).unwrap_or(0),
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_recv(sock: u64, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    // SAFETY: `buf` writable sepanjang `n` byte.
    match unsafe {
        sys_recvfrom(
            FileDescriptor::from_raw(fd_i32),
            buf,
            n,
            flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    } {
        Ok(read) => i32::try_from(read).unwrap_or(0),
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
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
    let mut len_u32 = if from_len.is_null() {
        0u32
    } else {
        // SAFETY: `from_len` non-null readable 4 byte.
        u32::try_from(unsafe { from_len.read() }.max(0)).unwrap_or(0)
    };
    let len_ptr = if from_len.is_null() {
        core::ptr::null_mut()
    } else {
        core::ptr::from_mut(&mut len_u32)
    };
    let n = usize::try_from(len.max(0)).unwrap_or(0);
    // SAFETY: `buf`, `from`, dan `len_ptr` valid.
    match unsafe { sys_recvfrom(FileDescriptor::from_raw(fd_i32), buf, n, flags, from, len_ptr) } {
        Ok(read) => {
            if !from_len.is_null() {
                // SAFETY: `from_len` non-null writable 4 byte.
                unsafe { from_len.write(i32::try_from(len_u32).unwrap_or(0)) };
            }
            i32::try_from(read).unwrap_or(0)
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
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
    let mut len_u32 = u32::try_from(unsafe { addr_len.read() }.max(0)).unwrap_or(0);
    // SAFETY: `addr` valid sepanjang `len_u32` byte.
    match unsafe { sys_getsockname(FileDescriptor::from_raw(fd_i32), addr, &mut len_u32) } {
        Ok(()) => {
            // SAFETY: `addr_len` writable 4 byte.
            unsafe { addr_len.write(i32::try_from(len_u32).unwrap_or(0)) };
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
    let mut len_u32 = u32::try_from(unsafe { addr_len.read() }.max(0)).unwrap_or(0);
    // SAFETY: `addr` valid.
    match unsafe { sys_getpeername(FileDescriptor::from_raw(fd_i32), addr, &mut len_u32) } {
        Ok(()) => {
            // SAFETY: `addr_len` writable 4 byte.
            unsafe { addr_len.write(i32::try_from(len_u32).unwrap_or(0)) };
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
    // Pada Windows, `SO_SNDTIMEO (0x1005)` & `SO_RCVTIMEO (0x1006)` menerima DWORD milidetik (4 byte),
    // sedangkan kernel Linux mengharapkan `struct timeval` 16 byte (`tv_sec`, `tv_usec`).
    if level == 0xFFFF && (optname == 0x1005 || optname == 0x1006) {
        if optval.is_null() || optlen < 4 {
            ws2_set_last_error(10014); // WSAEFAULT
            return SOCKET_ERROR;
        }
        // SAFETY: `optval` diverifikasi non-null dan `optlen >= 4`.
        let ms = unsafe { optval.cast::<u32>().read_unaligned() };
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
    let (linux_level, linux_opt) = map_sockopt_to_linux(level, optname);
    // SAFETY: `optlen` readable/writable 4 byte.
    let mut len_u32 = u32::try_from(unsafe { optlen.read() }.max(0)).unwrap_or(0);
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
                let raw_err = unsafe { optval.cast::<i32>().read_unaligned() };
                if raw_err != 0 {
                    let wsa_err = errno_to_wsa(Errno(raw_err));
                    // SAFETY: `optval` non-null writable 4 byte.
                    unsafe { optval.cast::<i32>().write_unaligned(wsa_err) };
                }
            }
            // SAFETY: `optlen` writable 4 byte.
            unsafe { optlen.write(i32::try_from(len_u32).unwrap_or(0)) };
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
        WIN32_FIONBIO => LINUX_FIONBIO,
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

