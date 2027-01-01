// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi subsistem `mswsock.dll` (`AcceptEx`, `GetAcceptExSockaddrs`, `TransmitFile`, `WSARecvEx`, dan paritas ekspor Wine).

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::net_crypto::net_types::{SOCKET_ERROR, WSAEINVAL, WSAENOTSOCK};

use super::reactor;
use super::{
    FileDescriptor, STATUS_PENDING_U64, WSA_IO_PENDING, sys_read, sys_recvfrom, sys_sendto,
    with_active_runtime, ws2_set_last_error,
};

/// Daftar lengkap ekspor `mswsock.dll` sesuai paritas `dlls/mswsock/mswsock.spec` Wine.
pub const MSWSOCK_EXPORTS: &[&str] = &[
    "AcceptEx",
    "EnumProtocolsA",
    "EnumProtocolsW",
    "GetAcceptExSockaddrs",
    "GetAddressByNameA",
    "GetAddressByNameW",
    "GetNameByTypeA",
    "GetNameByTypeW",
    "GetServiceA",
    "GetServiceW",
    "GetTypeByNameA",
    "GetTypeByNameW",
    "MigrateWinsockConfiguration",
    "NPLoadNameSpaces",
    "NSPStartup",
    "ServiceMain",
    "SetServiceA",
    "SetServiceW",
    "StartWsdpService",
    "StopWsdpService",
    "SvchostPushServiceGlobals",
    "TransmitFile",
    "WSARecvEx",
    "WSPStartup",
    "dn_expand",
    "getnetbyname",
    "inet_network",
    "rcmd",
    "rexec",
    "rresvport",
    "s_perror",
    "sethostname",
];

#[repr(C)]
struct TransmitFileBuffers {
    head: *const u8,
    head_length: u32,
    _pad0: u32,
    tail: *const u8,
    tail_length: u32,
    _pad1: u32,
}

extern "win64" fn mswsock_accept_ex(
    listen_sock: u64,
    accept_sock: u64,
    output_buf: *mut u8,
    recv_data_len: u32,
    local_addr_len: u32,
    remote_addr_len: u32,
    bytes_received: *mut u32,
    overlapped: *mut crate::win32::kernel32::OverlappedLayout,
) -> i32 {
    if !bytes_received.is_null() {
        // SAFETY: `bytes_received` pointer valid bila non-null.
        unsafe { bytes_received.write_unaligned(0) };
    }
    let Ok(listen_fd) = i32::try_from(listen_sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return 0;
    };
    if !overlapped.is_null() {
        // SAFETY: `overlapped` pointer `OVERLAPPED` 32 byte valid bila non-null.
        let h_ev = unsafe {
            (*overlapped).internal = STATUS_PENDING_U64;
            (*overlapped).internal_high = 0;
            (*overlapped).h_event
        };
        let event_obj = reactor::resolve_event_obj(h_ev);
        if let Some(owner_device_fd) = reactor::current_ntsync_device_fd() {
            reactor::PENDING_SOCKET_IO.lock().push(reactor::PendingSocketIo {
                owner_device_fd,
                sock: listen_sock,
                fd: listen_fd,
                ov_addr: overlapped.addr(),
                event_obj,
                op: reactor::PendingSocketOp::Accept {
                    accept_sock,
                    output_buf: output_buf.addr(),
                    recv_data_len,
                    local_addr_len,
                    remote_addr_len,
                },
            });
            reactor::ensure_socket_reactor_started(owner_device_fd);
        }
        ws2_set_last_error(WSA_IO_PENDING);
        crate::win32::kernel32::set_current_last_error(
            u32::try_from(WSA_IO_PENDING).unwrap_or(997),
        );
        return 0;
    }
    ws2_set_last_error(WSAEINVAL);
    0
}

extern "win64" fn mswsock_get_accept_ex_sockaddrs(
    output_buf: *mut u8,
    recv_data_len: u32,
    local_addr_len: u32,
    remote_addr_len: u32,
    local_sockaddr: *mut *mut u8,
    local_sockaddr_len: *mut i32,
    remote_sockaddr: *mut *mut u8,
    remote_sockaddr_len: *mut i32,
) {
    let base = if output_buf.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: Offset berada di dalam buffer `AcceptEx` yang disediakan pemanggil.
        unsafe { output_buf.add(usize::try_from(recv_data_len).unwrap_or(0)) }
    };
    let remote = if base.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: Offset alamat remote mengikuti slot alamat lokal.
        unsafe { base.add(usize::try_from(local_addr_len).unwrap_or(0)) }
    };
    if !local_sockaddr.is_null() {
        // SAFETY: `local_sockaddr` non-null dan writable.
        unsafe { local_sockaddr.write_unaligned(base) };
    }
    if !local_sockaddr_len.is_null() {
        // SAFETY: `local_sockaddr_len` non-null dan writable.
        unsafe {
            local_sockaddr_len.write_unaligned(i32::try_from(local_addr_len.min(16)).unwrap_or(16));
        }
    }
    if !remote_sockaddr.is_null() {
        // SAFETY: `remote_sockaddr` non-null dan writable.
        unsafe { remote_sockaddr.write_unaligned(remote) };
    }
    if !remote_sockaddr_len.is_null() {
        // SAFETY: `remote_sockaddr_len` non-null dan writable.
        unsafe {
            remote_sockaddr_len
                .write_unaligned(i32::try_from(remote_addr_len.min(16)).unwrap_or(16));
        }
    }
}

fn send_all_fd(sock_fd: i32, data: &[u8]) -> Result<usize, ()> {
    let fd = FileDescriptor::from_raw(sock_fd);
    let mut off = 0usize;
    while off < data.len() {
        let slice = &data[off..];
        // SAFETY: `slice.as_ptr()` valid sepanjang `slice.len()`, `dest` null untuk socket terkoneksi.
        match unsafe { sys_sendto(fd, slice.as_ptr(), slice.len(), 0, core::ptr::null(), 0) } {
            Ok(0) => return Err(()),
            Ok(n) => off += n,
            Err(_) => return Err(()),
        }
    }
    Ok(off)
}

extern "win64" fn mswsock_transmit_file(
    sock: u64,
    h_file: u64,
    n_bytes_to_write: u32,
    _n_bytes_per_send: u32,
    overlapped: *mut crate::win32::kernel32::OverlappedLayout,
    buffers: *const TransmitFileBuffers,
    _flags: u32,
) -> i32 {
    let Ok(sock_fd) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return 0;
    };
    let mut total = 0usize;
    if !buffers.is_null() {
        // SAFETY: `buffers` adalah `LPTRANSMIT_FILE_BUFFERS` valid.
        let hdr = unsafe { buffers.read_unaligned() };
        if !hdr.head.is_null() && hdr.head_length > 0 {
            let len = usize::try_from(hdr.head_length).unwrap_or(0);
            // SAFETY: `hdr.head` valid sepanjang `hdr.head_length`.
            let slice = unsafe { core::slice::from_raw_parts(hdr.head, len) };
            let Ok(sent) = send_all_fd(sock_fd, slice) else {
                return 0;
            };
            total += sent;
        }
    }
    if h_file != 0 && h_file != u64::MAX {
        let host_fd = with_active_runtime(|state| {
            state
                .handles
                .get(windows_runtime::core::nt_types::Handle(h_file))
                .and_then(|obj| match obj {
                    windows_runtime::core::handle_table::HandleEntry::File(raw_fd) => {
                        Some(FileDescriptor::from_raw(raw_fd.0))
                    }
                    _ => None,
                })
        })
        .flatten();
        if let Some(fd) = host_fd {
            let mut rem = if n_bytes_to_write == 0 {
                usize::MAX
            } else {
                usize::try_from(n_bytes_to_write).unwrap_or(0)
            };
            let mut chunk = [0u8; 4096];
            while rem > 0 {
                let want = rem.min(chunk.len());
                match sys_read(fd, &mut chunk[..want]) {
                    Ok(0) => break,
                    Ok(n) => {
                        let Ok(sent) = send_all_fd(sock_fd, &chunk[..n]) else {
                            return 0;
                        };
                        total += sent;
                        if rem != usize::MAX {
                            rem = rem.saturating_sub(n);
                        }
                    }
                    Err(_) => return 0,
                }
            }
        }
    }
    if !buffers.is_null() {
        // SAFETY: `buffers` adalah `LPTRANSMIT_FILE_BUFFERS` valid.
        let hdr = unsafe { buffers.read_unaligned() };
        if !hdr.tail.is_null() && hdr.tail_length > 0 {
            let len = usize::try_from(hdr.tail_length).unwrap_or(0);
            // SAFETY: `hdr.tail` valid sepanjang `hdr.tail_length`.
            let slice = unsafe { core::slice::from_raw_parts(hdr.tail, len) };
            let Ok(sent) = send_all_fd(sock_fd, slice) else {
                return 0;
            };
            total += sent;
        }
    }
    if !overlapped.is_null() {
        // SAFETY: `overlapped` valid 32 byte.
        let h_ev = unsafe {
            (*overlapped).internal = 0;
            (*overlapped).internal_high = u64::try_from(total).unwrap_or(0);
            (*overlapped).h_event
        };
        if h_ev != 0 {
            let _ = crate::win32::kernel32::win64_set_event(h_ev);
        }
    }
    1
}

extern "win64" fn mswsock_wsa_recv_ex(
    sock: u64,
    buf: *mut u8,
    len: i32,
    flags: *mut i32,
) -> i32 {
    if buf.is_null() || len < 0 {
        ws2_set_last_error(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let Ok(fd) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let in_flags = if flags.is_null() {
        0
    } else {
        // SAFETY: `flags` pointer non-null valid.
        unsafe { flags.read_unaligned() }
    };
    let n = usize::try_from(len).unwrap_or(0);
    // SAFETY: `buf` writable sepanjang `n` byte; `src` dan `src_len` null untuk socket terkoneksi.
    match unsafe {
        sys_recvfrom(
            FileDescriptor::from_raw(fd),
            buf,
            n,
            in_flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    } {
        Ok(read_n) => {
            if !flags.is_null() {
                // SAFETY: `flags` pointer non-null valid.
                unsafe { flags.write_unaligned(0) };
            }
            i32::try_from(read_n).unwrap_or(SOCKET_ERROR)
        }
        Err(_) => {
            ws2_set_last_error(WSAEINVAL);
            SOCKET_ERROR
        }
    }
}

extern "win64" fn mswsock_ret_neg_one() -> i32 {
    ws2_set_last_error(WSAEINVAL);
    SOCKET_ERROR
}

extern "win64" fn mswsock_ret_zero() -> i32 {
    0
}

extern "win64" fn mswsock_ret_null() -> *const u8 {
    core::ptr::null()
}

extern "win64" fn mswsock_inet_network(cp: *const u8) -> u32 {
    if cp.is_null() {
        return u32::MAX;
    }
    let mut parts = [0u32; 4];
    let mut count = 0usize;
    let mut cur = 0u32;
    let mut has_digit = false;
    let mut i = 0usize;
    while i < 32 {
        // SAFETY: `cp` NUL-terminated ASCII string.
        let b = unsafe { cp.add(i).read() };
        if b == 0 {
            break;
        }
        if b.is_ascii_digit() {
            cur = cur.saturating_mul(10).saturating_add(u32::from(b - b'0'));
            has_digit = true;
        } else if b == b'.' && has_digit && count < 3 {
            parts[count] = cur & 0xFF;
            count += 1;
            cur = 0;
            has_digit = false;
        } else {
            return u32::MAX;
        }
        i += 1;
    }
    if !has_digit {
        return u32::MAX;
    }
    parts[count] = cur & 0xFF;
    count += 1;
    let mut val = 0u32;
    for &p in &parts[..count] {
        val = (val << 8) | p;
    }
    val
}

/// resolve_mswsock_symbol - Resolver simbol `mswsock.dll` (`AcceptEx`, `GetAcceptExSockaddrs`, `TransmitFile`, `WSARecvEx`, dll.).
pub fn resolve_mswsock_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "AcceptEx" => (mswsock_accept_ex as *const ()).addr(),
        "GetAcceptExSockaddrs" => (mswsock_get_accept_ex_sockaddrs as *const ()).addr(),
        "TransmitFile" => (mswsock_transmit_file as *const ()).addr(),
        "WSARecvEx" => (mswsock_wsa_recv_ex as *const ()).addr(),
        "inet_network" => (mswsock_inet_network as *const ()).addr(),
        "getnetbyname" => (mswsock_ret_null as *const ()).addr(),
        "EnumProtocolsA"
        | "EnumProtocolsW"
        | "GetAddressByNameA"
        | "GetAddressByNameW"
        | "GetNameByTypeA"
        | "GetNameByTypeW"
        | "GetServiceA"
        | "GetServiceW"
        | "GetTypeByNameA"
        | "GetTypeByNameW"
        | "SetServiceA"
        | "SetServiceW"
        | "dn_expand"
        | "rcmd"
        | "rexec"
        | "rresvport"
        | "sethostname" => (mswsock_ret_neg_one as *const ()).addr(),
        "MigrateWinsockConfiguration"
        | "NPLoadNameSpaces"
        | "NSPStartup"
        | "ServiceMain"
        | "StartWsdpService"
        | "StopWsdpService"
        | "SvchostPushServiceGlobals"
        | "WSPStartup"
        | "s_perror" => (mswsock_ret_zero as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
