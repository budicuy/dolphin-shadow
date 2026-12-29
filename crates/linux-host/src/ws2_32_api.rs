// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `ws2_32.dll` (53 simbol incl. 35 ordinal), hook `DnsResolver`, dan `BLOCK_FIRST_REQ=1` (2A).

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::net_types::{
    FirstRequestGate, IpKind, SOCKET_ERROR, SocketProtocol, WSAECONNREFUSED, WSAEINVAL,
    WSAENOTSOCK, WSAEWOULDBLOCK, classify_sockaddr_ipv4, classify_sockaddr_ipv6,
};
use windows_runtime::nt_types::{ModuleHandle, ThreadId};
use windows_runtime::ntsync::{EventResetMode, InitialEventState, NtSyncBackend};

use crate::define_traced_stub;
use crate::sync_primitives::FutexLock;
use crate::syscall::{
    Errno, FileDescriptor, PollFdLayout, sys_accept4, sys_bind, sys_close, sys_connect,
    sys_getpeername, sys_getsockname, sys_getsockopt, sys_listen, sys_poll, sys_recvfrom,
    sys_sendto, sys_setsockopt, sys_shutdown, sys_socket,
};
use crate::traced_stub::StubReturnKind;
use crate::win64_api::with_active_runtime;

/// Handle sintetis modul builtin `ws2_32.dll`.
pub const BUILTIN_WS2_32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000A);

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0x8_0000;
const INVALID_SOCKET: u64 = u64::MAX;

/// SockAddrIn - Layout ABI `sockaddr_in` (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrIn {
    /// Family (`AF_INET = 2`).
    pub sin_family: u16,
    /// Port network byte order.
    pub sin_port: u16,
    /// Alamat IPv4 4 byte.
    pub sin_addr: [u8; 4],
    /// Padding nol 8 byte.
    pub sin_zero: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<SockAddrIn>() == 16);

/// WsaBufLayout - Layout ABI `WSABUF` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WsaBufLayout {
    /// Panjang buffer dalam byte.
    pub len: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Pointer buffer data.
    pub buf: *mut u8,
}

const _: () = assert!(core::mem::size_of::<WsaBufLayout>() == 16);

/// DnsAddressRecord - Hasil resolusi satu alamat dari hook `DnsResolver`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsAddressRecord {
    /// Alamat IPv4 dan port network order.
    Ipv4 { addr: [u8; 4], port_be: u16 },
    /// Alamat IPv6 dan port network order.
    Ipv6 { addr: [u8; 16], port_be: u16 },
}

/// DnsResolver - Hook resolusi DNS opsional (diinjeksi `wayland-runner` via glibc `getaddrinfo`).
pub trait DnsResolver: Send + Sync {
    /// resolve - Menyelesaikan `(node, service)` menjadi daftar `DnsAddressRecord`.
    fn resolve(&self, node: &str, service: Option<&str>) -> Result<SmallVec<[DnsAddressRecord; 4]>, i32>;
}

struct SocketMeta {
    fd: i32,
    proto: SocketProtocol,
    peer_ip: IpKind,
}

static BLOCK_FIRST_REQ_ENABLED: AtomicBool = AtomicBool::new(false);
static FIRST_REQUEST_GATE: FirstRequestGate = FirstRequestGate::new();
static LAST_WSA_ERROR: AtomicI32 = AtomicI32::new(0);
static SOCKET_TABLE: FutexLock<Vec<SocketMeta>> = FutexLock::new(Vec::new());
static DNS_RESOLVER: FutexLock<Option<&'static dyn DnsResolver>> = FutexLock::new(None);
static STATIC_NTOA_BUF: FutexLock<[u8; 32]> = FutexLock::new([0u8; 32]);

/// set_block_first_req_enabled - Mengaktifkan/menonaktifkan flag opt-in `BLOCK_FIRST_REQ=1`.
pub fn set_block_first_req_enabled(enabled: bool) {
    BLOCK_FIRST_REQ_ENABLED.store(enabled, Ordering::Release);
}

/// reset_first_request_gate_for_test - Mengatur ulang state one-shot gate untuk unit test.
pub fn reset_first_request_gate_for_test() {
    FIRST_REQUEST_GATE.reset();
    LAST_WSA_ERROR.store(0, Ordering::Release);
}

/// set_dns_resolver - Memasang hook `DnsResolver` kustom (mis. glibc `getaddrinfo`).
pub fn set_dns_resolver(resolver: Option<&'static dyn DnsResolver>) {
    *DNS_RESOLVER.lock() = resolver;
}

fn errno_to_wsa(err: Errno) -> i32 {
    match err.0 {
        11 => WSAEWOULDBLOCK,
        22 => WSAEINVAL,
        88 => WSAENOTSOCK,
        111 => WSAECONNREFUSED,
        other => 10000 + other,
    }
}

fn classify_raw_sockaddr(addr: *const u8, addr_len: i32) -> IpKind {
    if addr.is_null() || addr_len < 2 {
        return IpKind::NonLoopback;
    }
    // SAFETY: `addr_len >= 2` sudah dicek.
    let family = u16::from_le_bytes(unsafe { [addr.read(), addr.add(1).read()] });
    if family == AF_INET && addr_len >= 8 {
        // SAFETY: `addr_len >= 8`.
        let ip = unsafe { [addr.add(4).read(), addr.add(5).read(), addr.add(6).read(), addr.add(7).read()] };
        classify_sockaddr_ipv4(ip)
    } else if (family == AF_INET6 || family == 23) && addr_len >= 24 {
        let mut ip6 = [0u8; 16];
        for (i, slot) in ip6.iter_mut().enumerate() {
            // SAFETY: `8 + i < 24 <= addr_len`.
            *slot = unsafe { addr.add(8 + i).read() };
        }
        classify_sockaddr_ipv6(ip6)
    } else {
        IpKind::NonLoopback
    }
}

fn record_socket(fd: i32, sock_type: i32) {
    let proto = match sock_type & 0xF {
        SOCK_STREAM => SocketProtocol::StreamTcp,
        SOCK_DGRAM => SocketProtocol::DatagramUdp,
        _ => SocketProtocol::Other,
    };
    let mut tbl = SOCKET_TABLE.lock();
    tbl.retain(|m| m.fd != fd);
    tbl.push(SocketMeta {
        fd,
        proto,
        peer_ip: IpKind::NonLoopback,
    });
}

fn update_socket_peer(fd: i32, ip: IpKind) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(meta) = tbl.iter_mut().find(|m| m.fd == fd) {
        meta.peer_ip = ip;
    }
}

fn lookup_socket_meta(fd: i32) -> Option<(SocketProtocol, IpKind)> {
    let tbl = SOCKET_TABLE.lock();
    tbl.iter()
        .find(|m| m.fd == fd)
        .map(|m| (m.proto, m.peer_ip))
}

fn translate_win_sockaddr_to_linux(addr: *const u8, addr_len: i32, out: &mut [u8; 28]) -> (*const u8, u32) {
    let len_u32 = u32::try_from(addr_len.max(0)).unwrap_or(0);
    if addr.is_null() || addr_len < 2 {
        return (addr, len_u32);
    }
    // SAFETY: `addr_len >= 2` sudah dicek.
    let family = u16::from_le_bytes(unsafe { [addr.read(), addr.add(1).read()] });
    if family == 23 && addr_len >= 28 {
        // SAFETY: `addr` readable 28 byte (`sockaddr_in6`).
        unsafe { core::ptr::copy_nonoverlapping(addr, out.as_mut_ptr(), 28) };
        out[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
        return (out.as_ptr(), 28);
    }
    (addr, len_u32)
}

fn map_sockopt_to_linux(level: i32, optname: i32) -> (i32, i32) {
    if level == 0xFFFF {
        let mapped = match optname {
            0x0004 => 2,  // SO_REUSEADDR
            0x0008 => 9,  // SO_KEEPALIVE
            0x0020 => 6,  // SO_BROADCAST
            0x1001 => 7,  // SO_SNDBUF
            0x1002 => 8,  // SO_RCVBUF
            0x1005 => 21, // SO_SNDTIMEO
            0x1006 => 20, // SO_RCVTIMEO
            0x1007 => 4,  // SO_ERROR
            0x1008 => 3,  // SO_TYPE
            other => other,
        };
        (1, mapped) // SOL_SOCKET = 1 di Linux
    } else {
        (level, optname)
    }
}

extern "win64" fn ws2_startup(_version: u16, data: *mut u8) -> i32 {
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

extern "win64" fn ws2_cleanup() -> i32 {
    0
}

extern "win64" fn ws2_get_last_error() -> i32 {
    LAST_WSA_ERROR.load(Ordering::Acquire)
}

extern "win64" fn ws2_set_last_error(code: i32) {
    LAST_WSA_ERROR.store(code, Ordering::Release);
}

extern "win64" fn ws2_socket(af: i32, sock_type: i32, protocol: i32) -> u64 {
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

extern "win64" fn ws2_socket_w(
    af: i32,
    sock_type: i32,
    protocol: i32,
    _info: u64,
    _group: u32,
    _flags: u32,
) -> u64 {
    ws2_socket(af, sock_type, protocol)
}

extern "win64" fn ws2_closesocket(sock: u64) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    SOCKET_TABLE.lock().retain(|m| m.fd != fd_i32);
    match sys_close(FileDescriptor::from_raw(fd_i32)) {
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

extern "win64" fn ws2_bind(sock: u64, addr: *const u8, addr_len: i32) -> i32 {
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

extern "win64" fn ws2_listen(sock: u64, backlog: i32) -> i32 {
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

extern "win64" fn ws2_accept(sock: u64, addr: *mut u8, addr_len: *mut i32) -> u64 {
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

extern "win64" fn ws2_wsa_accept(
    sock: u64,
    addr: *mut u8,
    addr_len: *mut i32,
    _cond: u64,
    _data: u64,
) -> u64 {
    ws2_accept(sock, addr, addr_len)
}

extern "win64" fn ws2_connect(sock: u64, addr: *const u8, addr_len: i32) -> i32 {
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
        Ok(()) => 0,
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

extern "win64" fn ws2_send(sock: u64, buf: *const u8, len: i32, flags: i32) -> i32 {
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
    // SAFETY: `buf` readable sepanjang `n` byte.
    match unsafe { sys_sendto(FileDescriptor::from_raw(fd_i32), buf, n, flags, core::ptr::null(), 0) }
    {
        Ok(sent) => i32::try_from(sent).unwrap_or(0),
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

extern "win64" fn ws2_sendto(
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
    // SAFETY: Pemanggil Win64 menjamin validitas `buf` dan `linux_to`.
    match unsafe { sys_sendto(FileDescriptor::from_raw(fd_i32), buf, n, flags, linux_to, alen) } {
        Ok(sent) => i32::try_from(sent).unwrap_or(0),
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

extern "win64" fn ws2_recv(sock: u64, buf: *mut u8, len: i32, flags: i32) -> i32 {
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

extern "win64" fn ws2_recvfrom(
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

extern "win64" fn ws2_wsa_send(
    sock: u64,
    bufs: *const WsaBufLayout,
    count: u32,
    sent_out: *mut u32,
    flags: u32,
    _ov: u64,
    _cb: u64,
) -> i32 {
    if bufs.is_null() || count == 0 {
        return SOCKET_ERROR;
    }
    let mut total = 0u32;
    for i in 0..usize::try_from(count).unwrap_or(0) {
        // SAFETY: Pemanggil menjamin array `bufs` berisi `count` elemen.
        let b = unsafe { bufs.add(i).read() };
        let r = ws2_send(
            sock,
            b.buf.cast_const(),
            i32::try_from(b.len).unwrap_or(0),
            i32::from_ne_bytes(flags.to_ne_bytes()),
        );
        if r == SOCKET_ERROR {
            return SOCKET_ERROR;
        }
        total = total.saturating_add(u32::try_from(r.max(0)).unwrap_or(0));
    }
    if !sent_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { sent_out.write(total) };
    }
    0
}

extern "win64" fn ws2_wsa_recv(
    sock: u64,
    bufs: *mut WsaBufLayout,
    count: u32,
    recvd_out: *mut u32,
    flags_ptr: *mut u32,
    _ov: u64,
    _cb: u64,
) -> i32 {
    if bufs.is_null() || count == 0 {
        return SOCKET_ERROR;
    }
    let flags = if flags_ptr.is_null() {
        0i32
    } else {
        // SAFETY: readable 4 byte.
        i32::from_ne_bytes(unsafe { flags_ptr.read() }.to_ne_bytes())
    };
    // SAFETY: `count >= 1`.
    let b = unsafe { bufs.read() };
    let r = ws2_recv(sock, b.buf, i32::try_from(b.len).unwrap_or(0), flags);
    if r == SOCKET_ERROR {
        return SOCKET_ERROR;
    }
    if !recvd_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { recvd_out.write(u32::try_from(r.max(0)).unwrap_or(0)) };
    }
    0
}

extern "win64" fn ws2_shutdown(sock: u64, how: i32) -> i32 {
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

extern "win64" fn ws2_getsockname(sock: u64, addr: *mut u8, addr_len: *mut i32) -> i32 {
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

extern "win64" fn ws2_getpeername(sock: u64, addr: *mut u8, addr_len: *mut i32) -> i32 {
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

extern "win64" fn ws2_setsockopt(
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

extern "win64" fn ws2_getsockopt(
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

extern "win64" fn ws2_htonl(v: u32) -> u32 {
    v.to_be()
}
extern "win64" fn ws2_htons(v: u16) -> u16 {
    v.to_be()
}
extern "win64" fn ws2_ntohl(v: u32) -> u32 {
    u32::from_be(v)
}
extern "win64" fn ws2_ntohs(v: u16) -> u16 {
    u16::from_be(v)
}

extern "win64" fn ws2_inet_addr(cp: *const u8) -> u32 {
    if cp.is_null() {
        return u32::MAX;
    }
    let mut buf = SmallVec::<[u8; 32]>::new();
    for i in 0..31 {
        // SAFETY: String C null-terminated.
        let b = unsafe { cp.add(i).read() };
        if b == 0 {
            break;
        }
        buf.push(b);
    }
    let Ok(s) = core::str::from_utf8(&buf) else {
        return u32::MAX;
    };
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 {
            return u32::MAX;
        }
        let Ok(v) = part.parse::<u8>() else {
            return u32::MAX;
        };
        octets[count] = v;
        count += 1;
    }
    if count != 4 {
        return u32::MAX;
    }
    u32::from_ne_bytes(octets)
}

extern "win64" fn ws2_inet_ntoa(addr_ne: u32) -> *const u8 {
    let oct = addr_ne.to_ne_bytes();
    let mut tmp = SmallVec::<[u8; 32]>::new();
    let _ = core::fmt::Write::write_fmt(
        &mut FmtBuf(&mut tmp),
        format_args!("{}.{}.{}.{}\0", oct[0], oct[1], oct[2], oct[3]),
    );
    let mut guard = STATIC_NTOA_BUF.lock();
    let n = tmp.len().min(guard.len());
    guard[..n].copy_from_slice(&tmp[..n]);
    guard.as_ptr()
}

struct FmtBuf<'a>(&'a mut SmallVec<[u8; 32]>);
impl core::fmt::Write for FmtBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

extern "win64" fn ws2_gethostname(name: *mut u8, len: i32) -> i32 {
    if name.is_null() || len <= 0 {
        return SOCKET_ERROR;
    }
    let src = b"linuxhost\0";
    let cap = usize::try_from(len).unwrap_or(0);
    if cap < src.len() {
        return SOCKET_ERROR;
    }
    // SAFETY: `cap >= src.len()`.
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), name, src.len()) };
    0
}

extern "win64" fn ws2_wsa_poll(fds: *mut PollFdLayout, count: u32, timeout_ms: i32) -> i32 {
    if fds.is_null() || count == 0 {
        return 0;
    }
    let n = usize::try_from(count).unwrap_or(0);
    // SAFETY: Pemanggil Win64 menjamin `fds` writable `n` elemen.
    let slice = unsafe { core::slice::from_raw_parts_mut(fds, n) };
    match sys_poll(slice, timeout_ms) {
        Ok(ready) => i32::try_from(ready).unwrap_or(0),
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

extern "win64" fn ws2_create_event() -> u64 {
    with_active_runtime(|state| {
        let obj = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        state
            .handles
            .insert(windows_runtime::handle_table::HandleEntry::NtSyncEvent(obj))
            .map(|h| h.0)
    })
    .flatten()
    .unwrap_or(0)
}

extern "win64" fn ws2_close_event(ev: u64) -> i32 {
    with_active_runtime(|state| {
        let (ok, _) = state.close_handle_inner(windows_runtime::nt_types::Handle(ev));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn ws2_reset_event(ev: u64) -> i32 {
    with_active_runtime(|state| match state.handles.get(windows_runtime::nt_types::Handle(ev)) {
        Some(windows_runtime::handle_table::HandleEntry::NtSyncEvent(id)) => {
            i32::from(state.ntsync.reset_event(id).is_ok())
        }
        _ => 0,
    })
    .unwrap_or(0)
}

extern "win64" fn ws2_getaddrinfo(
    node: *const u8,
    service: *const u8,
    _hints: u64,
    res_out: *mut *mut u8,
) -> i32 {
    if res_out.is_null() {
        return WSAEINVAL;
    }
    let read_c = |p: *const u8| -> SmallVec<[u8; 128]> {
        let mut out = SmallVec::new();
        if !p.is_null() {
            for i in 0..255 {
                // SAFETY: String C null-terminated.
                let b = unsafe { p.add(i).read() };
                if b == 0 {
                    break;
                }
                out.push(b);
            }
        }
        out
    };
    let node_b = read_c(node);
    let svc_b = read_c(service);
    let node_s = core::str::from_utf8(&node_b).unwrap_or("");
    let svc_s = if svc_b.is_empty() {
        None
    } else {
        core::str::from_utf8(&svc_b).ok()
    };
    let resolver_opt = *DNS_RESOLVER.lock();
    let Some(resolver) = resolver_opt else {
        return 11001; // WSAHOST_NOT_FOUND
    };
    let Ok(addrs) = resolver.resolve(node_s, svc_s) else {
        return 11001;
    };
    let Some(chosen) = addrs
        .iter()
        .find(|r| matches!(r, DnsAddressRecord::Ipv4 { .. }))
        .or_else(|| addrs.first())
    else {
        return 11001;
    };
    // Alokasikan satu struct `ADDRINFOA` (48 byte) + `sockaddr_in`/`sockaddr_in6` (maks 28 byte).
    let block = crate::win64_api::win64_heap_alloc(
        windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        8,
        80,
    );
    if block.is_null() {
        return 8;
    }
    let (family, sock_addr_ptr, sock_len) = match *chosen {
        DnsAddressRecord::Ipv4 { addr, port_be } => {
            let sa = SockAddrIn {
                sin_family: AF_INET,
                sin_port: port_be,
                sin_addr: addr,
                sin_zero: [0; 8],
            };
            // SAFETY: `block` memiliki kapasitas 80 byte; sockaddr berada di offset 48.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    core::ptr::from_ref(&sa).cast::<u8>(),
                    block.add(48),
                    16,
                );
                (2i32, block.add(48), 16u64)
            }
        }
        DnsAddressRecord::Ipv6 { addr, port_be } => {
            // SAFETY: `block` memiliki kapasitas 80 byte (`48 + 28 = 76 <= 80`).
            unsafe {
                let sa6 = block.add(48);
                sa6.cast::<u16>().write_unaligned(23); // AF_INET6 Windows
                sa6.add(2).cast::<u16>().write_unaligned(port_be);
                core::ptr::copy_nonoverlapping(addr.as_ptr(), sa6.add(8), 16);
                (23i32, sa6, 28u64)
            }
        }
    };
    // SAFETY: Tata letak `ADDRINFOA` x64: family@4, socktype@8, proto@12, addrlen@16, addr@32, next@40.
    unsafe {
        block.add(4).cast::<i32>().write_unaligned(family);
        block.add(8).cast::<i32>().write_unaligned(SOCK_STREAM);
        block.add(12).cast::<i32>().write_unaligned(6);
        block.add(16).cast::<u64>().write_unaligned(sock_len);
        block.add(32).cast::<*mut u8>().write_unaligned(sock_addr_ptr);
        res_out.write(block);
    }
    let _ = ThreadId(0);
    0
}

extern "win64" fn ws2_freeaddrinfo(ai: *mut u8) {
    if !ai.is_null() {
        // SAFETY: `ai` berasal dari `getaddrinfo` (`win64_heap_alloc`).
        let _ = unsafe {
            crate::win64_api::win64_heap_free(
                windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
                0,
                ai,
            )
        };
    }
}

define_traced_stub!(ws2_stub_ioctlsocket, "ws2_32.dll", "ioctlsocket", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_select, "ws2_32.dll", "select", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_wsa_ioctl, "ws2_32.dll", "WSAIoctl", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_event_select, "ws2_32.dll", "WSAEventSelect", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_enum_events, "ws2_32.dll", "WSAEnumNetworkEvents", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_send_disc, "ws2_32.dll", "WSASendDisconnect", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_wait_events, "ws2_32.dll", "WSAWaitForMultipleEvents", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getnameinfo, "ws2_32.dll", "getnameinfo", StubReturnKind::Win32Error(10022));
define_traced_stub!(ws2_stub_inet_ntop, "ws2_32.dll", "inet_ntop", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_inet_pton, "ws2_32.dll", "inet_pton", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_gethostbyaddr, "ws2_32.dll", "gethostbyaddr", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_gethostbyname, "ws2_32.dll", "gethostbyname", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getservbyname, "ws2_32.dll", "getservbyname", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getservbyport, "ws2_32.dll", "getservbyport", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_async_host, "ws2_32.dll", "WSAAsyncGetHostByName", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_cancel_async, "ws2_32.dll", "WSACancelAsyncRequest", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_fd_isset, "ws2_32.dll", "__WSAFDIsSet", StubReturnKind::Zero);

/// resolve_ws2_32_symbol - Resolver modul builtin `ws2_32.dll` (18 nama + 35 ordinal).
pub fn resolve_ws2_32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name(name) => match name {
            "WSAAccept" => (ws2_wsa_accept as *const ()).addr(),
            "WSACloseEvent" => (ws2_close_event as *const ()).addr(),
            "WSACreateEvent" => (ws2_create_event as *const ()).addr(),
            "WSAEnumNetworkEvents" => (ws2_stub_enum_events as *const ()).addr(),
            "WSAEventSelect" => (ws2_stub_event_select as *const ()).addr(),
            "WSAIoctl" => (ws2_stub_wsa_ioctl as *const ()).addr(),
            "WSAPoll" => (ws2_wsa_poll as *const ()).addr(),
            "WSARecv" => (ws2_wsa_recv as *const ()).addr(),
            "WSAResetEvent" => (ws2_reset_event as *const ()).addr(),
            "WSASend" => (ws2_wsa_send as *const ()).addr(),
            "WSASendDisconnect" => (ws2_stub_send_disc as *const ()).addr(),
            "WSASocketW" => (ws2_socket_w as *const ()).addr(),
            "WSAWaitForMultipleEvents" => (ws2_stub_wait_events as *const ()).addr(),
            "freeaddrinfo" => (ws2_freeaddrinfo as *const ()).addr(),
            "getaddrinfo" => (ws2_getaddrinfo as *const ()).addr(),
            "getnameinfo" => (ws2_stub_getnameinfo as *const ()).addr(),
            "inet_ntop" => (ws2_stub_inet_ntop as *const ()).addr(),
            "inet_pton" => (ws2_stub_inet_pton as *const ()).addr(),
            _ => {
                return crate::os_wave5a::resolve_ws2_32_wave5a_symbol(name)
                    .or_else(|| crate::cef_os_wave5b::resolve_ws2_32_wave5b_symbol(name));
            }
        },
        SymbolLookup::Ordinal(ord) => match ord {
            1 => (ws2_accept as *const ()).addr(),
            2 => (ws2_bind as *const ()).addr(),
            3 => (ws2_closesocket as *const ()).addr(),
            4 => (ws2_connect as *const ()).addr(),
            5 => (ws2_getpeername as *const ()).addr(),
            6 => (ws2_getsockname as *const ()).addr(),
            7 => (ws2_getsockopt as *const ()).addr(),
            8 => (ws2_htonl as *const ()).addr(),
            9 => (ws2_htons as *const ()).addr(),
            10 => (ws2_stub_ioctlsocket as *const ()).addr(),
            11 => (ws2_inet_addr as *const ()).addr(),
            12 => (ws2_inet_ntoa as *const ()).addr(),
            13 => (ws2_listen as *const ()).addr(),
            14 => (ws2_ntohl as *const ()).addr(),
            15 => (ws2_ntohs as *const ()).addr(),
            16 => (ws2_recv as *const ()).addr(),
            17 => (ws2_recvfrom as *const ()).addr(),
            18 => (ws2_stub_select as *const ()).addr(),
            19 => (ws2_send as *const ()).addr(),
            20 => (ws2_sendto as *const ()).addr(),
            21 => (ws2_setsockopt as *const ()).addr(),
            22 => (ws2_shutdown as *const ()).addr(),
            23 => (ws2_socket as *const ()).addr(),
            51 => (ws2_stub_gethostbyaddr as *const ()).addr(),
            52 => (ws2_stub_gethostbyname as *const ()).addr(),
            55 => (ws2_stub_getservbyname as *const ()).addr(),
            56 => (ws2_stub_getservbyport as *const ()).addr(),
            57 => (ws2_gethostname as *const ()).addr(),
            103 => (ws2_stub_async_host as *const ()).addr(),
            108 => (ws2_stub_cancel_async as *const ()).addr(),
            111 => (ws2_get_last_error as *const ()).addr(),
            112 => (ws2_set_last_error as *const ()).addr(),
            115 => (ws2_startup as *const ()).addr(),
            116 => (ws2_cleanup as *const ()).addr(),
            151 => (ws2_stub_fd_isset as *const ()).addr(),
            _ => return None,
        },
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;

    use super::*;

    static WS2_TEST_LOCK: FutexLock<()> = FutexLock::new(());

    #[test]
    fn ws2_32_resolves_all_wave_three_b_names_and_thirty_five_ordinals() {
        let registry = SymbolRegistry::wave_three_b();
        let mut named = 0usize;
        for entry in registry.entries() {
            if entry.library == "ws2_32.dll" {
                assert!(
                    resolve_ws2_32_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing ws2_32.dll!{}",
                    entry.name
                );
                named += 1;
            }
        }
        assert_eq!(named, 18);
        let mut ords = 0usize;
        for ord in registry.ordinal_entries() {
            if ord.library == "ws2_32.dll" {
                assert!(
                    resolve_ws2_32_symbol(SymbolLookup::Ordinal(ord.ordinal)).is_some(),
                    "missing ws2_32.dll!#{}",
                    ord.ordinal
                );
                ords += 1;
            }
        }
        assert_eq!(ords, 35);
    }

    #[test]
    fn ws2_32_block_first_req_skips_loopback_tcp_and_blocks_first_non_loopback_once() {
        let _guard = WS2_TEST_LOCK.lock();
        set_block_first_req_enabled(true);
        reset_first_request_gate_for_test();

        let listener = ws2_socket(2, 1, 6);
        assert_ne!(listener, u64::MAX);
        let mut bind_addr = SockAddrIn {
            sin_family: 2,
            sin_port: 0,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        assert_eq!(
            ws2_bind(listener, core::ptr::from_ref(&bind_addr).cast(), 16),
            0
        );
        let mut name_len = 16i32;
        assert_eq!(
            ws2_getsockname(
                listener,
                core::ptr::from_mut(&mut bind_addr).cast(),
                &mut name_len
            ),
            0
        );
        assert_eq!(ws2_listen(listener, 4), 0);

        let client = ws2_socket(2, 1, 6);
        assert_ne!(client, u64::MAX);
        assert_eq!(
            ws2_connect(client, core::ptr::from_ref(&bind_addr).cast(), 16),
            0
        );
        let accepted = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());
        assert_ne!(accepted, u64::MAX);
        assert_eq!(ws2_send(client, b"hi".as_ptr(), 2, 0), 2);
        let mut rbuf = [0u8; 4];
        assert_eq!(ws2_recv(accepted, rbuf.as_mut_ptr(), 4, 0), 2);
        assert_eq!(&rbuf[..2], b"hi");
        let _ = ws2_closesocket(accepted);
        let _ = ws2_closesocket(client);
        let _ = ws2_closesocket(listener);

        let ext = ws2_socket(2, 1, 6);
        let ext_addr = SockAddrIn {
            sin_family: 2,
            sin_port: 443u16.to_be(),
            sin_addr: [192, 0, 2, 1],
            sin_zero: [0; 8],
        };
        assert_eq!(
            ws2_connect(ext, core::ptr::from_ref(&ext_addr).cast(), 16),
            -1
        );
        assert_eq!(ws2_get_last_error(), 10061);
        assert_eq!(ws2_send(ext, b"x".as_ptr(), 1, 0), -1);
        assert_eq!(ws2_get_last_error(), 10061);
        let _ = ws2_closesocket(ext);
        set_block_first_req_enabled(false);
        reset_first_request_gate_for_test();
    }

    #[test]
    fn ws2_32_accepted_loopback_send_and_invalid_fd_preserve_first_req_gate() {
        let _guard = WS2_TEST_LOCK.lock();
        set_block_first_req_enabled(true);
        reset_first_request_gate_for_test();

        // send() pada fd tidak valid harus gagal WSAENOTSOCK tanpa menghabiskan gate.
        assert_eq!(ws2_send(999_999, b"x".as_ptr(), 1, 0), -1);
        assert_eq!(ws2_get_last_error(), WSAENOTSOCK);

        let listener = ws2_socket(2, 1, 6);
        let mut bind_addr = SockAddrIn {
            sin_family: 2,
            sin_port: 0,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        assert_eq!(ws2_bind(listener, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
        let mut name_len = 16i32;
        assert_eq!(ws2_getsockname(listener, core::ptr::from_mut(&mut bind_addr).cast(), &mut name_len), 0);
        assert_eq!(ws2_listen(listener, 4), 0);
        let client = ws2_socket(2, 1, 6);
        assert_eq!(ws2_connect(client, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
        let accepted = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());
        // send() dari sisi accepted loopback tidak boleh mengonsumsi gate!
        assert_eq!(ws2_send(accepted, b"ok".as_ptr(), 2, 0), 2);
        let mut rbuf = [0u8; 4];
        assert_eq!(ws2_recv(client, rbuf.as_mut_ptr(), 4, 0), 2);
        assert_eq!(&rbuf[..2], b"ok");
        let _ = ws2_closesocket(accepted);
        let _ = ws2_closesocket(client);
        let _ = ws2_closesocket(listener);

        // Pastikan gate TCP non-loopback masih utuh!
        let ext = ws2_socket(2, 1, 6);
        let ext_addr = SockAddrIn {
            sin_family: 2,
            sin_port: 443u16.to_be(),
            sin_addr: [192, 0, 2, 1],
            sin_zero: [0; 8],
        };
        assert_eq!(ws2_connect(ext, core::ptr::from_ref(&ext_addr).cast(), 16), -1);
        assert_eq!(ws2_get_last_error(), 10061);
        let _ = ws2_closesocket(ext);
        set_block_first_req_enabled(false);
        reset_first_request_gate_for_test();
    }
}
