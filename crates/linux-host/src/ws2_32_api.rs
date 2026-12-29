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
    sys_getpeername, sys_getsockname, sys_getsockopt, sys_ioctl, sys_listen, sys_poll, sys_recvfrom,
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

/// WsaPollFdLayout - Layout ABI `WSAPOLLFD` Windows x64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsaPollFdLayout {
    /// Handle socket Win64 (`SOCKET` = 64-bit).
    pub fd: u64,
    /// Bitmask event Winsock2 (`POLLRDNORM=0x0100`, `POLLWRNORM=0x0010`, dll.).
    pub events: i16,
    /// Bitmask hasil event Winsock2 (`POLLERR=0x0001`, `POLLHUP=0x0002`, `POLLNVAL=0x0004`, dll.).
    pub revents: i16,
    /// Padding penyelarasan 4-byte agar ukuran tepat 16 byte.
    pub padding0: u32,
}

const _: () = assert!(core::mem::size_of::<WsaPollFdLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(WsaPollFdLayout, events) == 8);
const _: () = assert!(core::mem::offset_of!(WsaPollFdLayout, revents) == 10);

/// LinuxTimeValLayout - Layout ABI `struct timeval` Linux x86-64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxTimeValLayout {
    tv_sec: i64,
    tv_usec: i64,
}

const _: () = assert!(core::mem::size_of::<LinuxTimeValLayout>() == 16);

const MSG_NOSIGNAL: i32 = 0x4000;
const WIN_POLLERR: i16 = 0x0001;
const WIN_POLLHUP: i16 = 0x0002;
const WIN_POLLNVAL: i16 = 0x0004;
const WIN_POLLWRNORM: i16 = 0x0010;
const WIN_POLLRDNORM: i16 = 0x0100;
const WIN_POLLRDBAND: i16 = 0x0200;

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
        4 => 10004,            // EINTR -> WSAEINTR
        9 => 10009,            // EBADF -> WSAEBADF
        11 | 115 => WSAEWOULDBLOCK, // EAGAIN/EWOULDBLOCK/EINPROGRESS -> WSAEWOULDBLOCK
        13 => 10013,           // EACCES -> WSAEACCES
        14 => 10014,           // EFAULT -> WSAEFAULT
        22 => WSAEINVAL,       // EINVAL -> WSAEINVAL
        24 => 10024,           // EMFILE -> WSAEMFILE
        32 | 104 => 10054,     // EPIPE/ECONNRESET -> WSAECONNRESET
        88 => WSAENOTSOCK,     // ENOTSOCK -> WSAENOTSOCK
        90 => 10040,           // EMSGSIZE -> WSAEMSGSIZE
        92 => 10042,           // ENOPROTOOPT -> WSAENOPROTOOPT
        95 => 10045,           // EOPNOTSUPP -> WSAEOPNOTSUPP
        97 => 10047,           // EAFNOSUPPORT -> WSAEAFNOSUPPORT
        98 => 10048,           // EADDRINUSE -> WSAEADDRINUSE
        99 => 10049,           // EADDRNOTAVAIL -> WSAEADDRNOTAVAIL
        100 => 10050,          // ENETDOWN -> WSAENETDOWN
        101 => 10051,          // ENETUNREACH -> WSAENETUNREACH
        103 => 10053,          // ECONNABORTED -> WSAECONNABORTED
        105 => 10055,          // ENOBUFS -> WSAENOBUFS
        106 => 10056,          // EISCONN -> WSAEISCONN
        107 => 10057,          // ENOTCONN -> WSAENOTCONN
        110 => 10060,          // ETIMEDOUT -> WSAETIMEDOUT
        111 => WSAECONNREFUSED, // ECONNREFUSED -> WSAECONNREFUSED
        113 => 10065,          // EHOSTUNREACH -> WSAEHOSTUNREACH
        114 => 10037,          // EALREADY -> WSAEALREADY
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
    if let Some(teb_err) = crate::win64_api::try_get_current_last_error() {
        return i32::from_ne_bytes(teb_err.to_ne_bytes());
    }
    LAST_WSA_ERROR.load(Ordering::Acquire)
}

extern "win64" fn ws2_set_last_error(code: i32) {
    crate::win64_api::set_current_last_error(u32::from_ne_bytes(code.to_ne_bytes()));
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
    EVENT_SELECT_TABLE.lock().retain(|b| b.fd != fd_i32);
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

extern "win64" fn ws2_wsa_poll(fds: *mut WsaPollFdLayout, count: u32, timeout_ms: i32) -> i32 {
    if fds.is_null() || count == 0 {
        return 0;
    }
    let n = usize::try_from(count).unwrap_or(0);
    // SAFETY: Pemanggil Win64 menjamin `fds` valid sepanjang `n` elemen `WSAPOLLFD` 16-byte.
    let win_slice = unsafe { core::slice::from_raw_parts_mut(fds, n) };
    let mut linux_fds = SmallVec::<[PollFdLayout; 32]>::with_capacity(n);
    for w in win_slice.iter() {
        let fd = i32::try_from(w.fd).unwrap_or(-1);
        let mut ev = 0i16;
        if (w.events & (WIN_POLLRDNORM | WIN_POLLRDBAND)) != 0 {
            ev |= POLLIN;
        }
        if (w.events & WIN_POLLWRNORM) != 0 {
            ev |= POLLOUT;
        }
        linux_fds.push(PollFdLayout {
            fd,
            events: ev,
            revents: 0,
        });
    }
    match sys_poll(&mut linux_fds, timeout_ms) {
        Ok(ready) => {
            for (win_item, lin_item) in win_slice.iter_mut().zip(linux_fds.iter()) {
                let mut rev = 0i16;
                if (lin_item.revents & POLLIN) != 0 {
                    rev |= WIN_POLLRDNORM;
                }
                if (lin_item.revents & POLLOUT) != 0 {
                    rev |= WIN_POLLWRNORM;
                }
                if (lin_item.revents & POLLERR) != 0 {
                    rev |= WIN_POLLERR;
                }
                if (lin_item.revents & POLLHUP) != 0 {
                    rev |= WIN_POLLHUP;
                }
                if (lin_item.revents & POLLNVAL) != 0 {
                    rev |= WIN_POLLNVAL;
                }
                win_item.revents = rev;
            }
            i32::try_from(ready).unwrap_or(0)
        }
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
    EVENT_SELECT_TABLE
        .lock()
        .retain(|b| b.event_handle != ev);
    with_active_runtime(|state| {
        let (ok, _, _) = state.close_handle_inner(windows_runtime::nt_types::Handle(ev));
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
    let chosen = if node_s.is_empty()
        || node_s.eq_ignore_ascii_case("localhost")
        || node_s.eq_ignore_ascii_case("linuxhost")
    {
        let port = match svc_s {
            Some(s) if s.eq_ignore_ascii_case("http") => 80,
            Some(s) if s.eq_ignore_ascii_case("https") => 443,
            Some(s) => s.parse::<u16>().unwrap_or(0),
            None => 0,
        };
        DnsAddressRecord::Ipv4 {
            addr: [127, 0, 0, 1],
            port_be: port.to_be(),
        }
    } else {
        let resolver_opt = *DNS_RESOLVER.lock();
        let Some(resolver) = resolver_opt else {
            return 11001; // WSAHOST_NOT_FOUND
        };
        let Ok(addrs) = resolver.resolve(node_s, svc_s) else {
            return 11001;
        };
        let Some(first) = addrs
            .iter()
            .find(|r| matches!(r, DnsAddressRecord::Ipv4 { .. }))
            .or_else(|| addrs.first())
        else {
            return 11001;
        };
        *first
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
    let (family, sock_addr_ptr, sock_len) = match chosen {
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

const WIN32_AF_INET6: i32 = 23;
const WIN32_FIONBIO: u32 = 0x8004_667E;
const WIN32_FIONREAD: u32 = 0x4004_667F;
const LINUX_FIONBIO: u64 = 0x5421;
const LINUX_FIONREAD: u64 = 0x541B;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const FD_READ: i32 = 0x01;
const FD_WRITE: i32 = 0x02;
const FD_CONNECT: i32 = 0x10;
const FD_CLOSE: i32 = 0x20;
const WSA_WAIT_TIMEOUT: u32 = 258;
const WSA_WAIT_FAILED: u32 = u32::MAX;
const WSA_INFINITE: u32 = u32::MAX;
const FD_SET_MAX: usize = 64;

#[derive(Clone, Copy)]
struct EventSelectBinding {
    event_handle: u64,
    fd: i32,
    network_events: i32,
    connect_reported: bool,
}

static EVENT_SELECT_TABLE: FutexLock<Vec<EventSelectBinding>> = FutexLock::new(Vec::new());

extern "win64" fn ws2_ioctlsocket(sock: u64, cmd: u32, argp: *mut u32) -> i32 {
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

extern "win64" fn ws2_inet_pton(af: i32, src: *const u8, dst: *mut u8) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let mut buf = SmallVec::<[u8; 64]>::new();
    for i in 0..63 {
        // SAFETY: `src` adalah string C null-terminated.
        let b = unsafe { src.add(i).read_unaligned() };
        if b == 0 {
            break;
        }
        buf.push(b);
    }
    let Ok(text) = core::str::from_utf8(&buf) else {
        return 0;
    };
    match af {
        2 => {
            let Ok(ip) = text.parse::<core::net::Ipv4Addr>() else {
                return 0;
            };
            let octets = ip.octets();
            // SAFETY: `dst` writable 4 byte untuk `AF_INET`.
            unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), dst, 4) };
            1
        }
        WIN32_AF_INET6 | 10 => {
            let Ok(ip) = text.parse::<core::net::Ipv6Addr>() else {
                return 0;
            };
            let octets = ip.octets();
            // SAFETY: `dst` writable 16 byte untuk `AF_INET6`.
            unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), dst, 16) };
            1
        }
        _ => {
            ws2_set_last_error(10047); // WSAEAFNOSUPPORT
            -1
        }
    }
}

fn read_fd_set(ptr: *const u8, out: &mut SmallVec<[u64; 64]>) {
    out.clear();
    if ptr.is_null() {
        return;
    }
    // SAFETY: Tata letak `fd_set` Win64: `fd_count: u32` @0, `fd_array: [u64; 64]` @8.
    let count = unsafe { ptr.cast::<u32>().read_unaligned() };
    let n = usize::try_from(count).unwrap_or(0).min(FD_SET_MAX);
    for i in 0..n {
        // SAFETY: `i < n <= 64` di dalam `fd_array`.
        let sock = unsafe { ptr.add(8 + i * 8).cast::<u64>().read_unaligned() };
        out.push(sock);
    }
}

fn write_fd_set(ptr: *mut u8, socks: &[u64]) {
    if ptr.is_null() {
        return;
    }
    let n = socks.len().min(FD_SET_MAX);
    let count_u32 = u32::try_from(n).unwrap_or(0);
    // SAFETY: Tata letak `fd_set` Win64: `fd_count: u32` @0, `fd_array: [u64; 64]` @8.
    unsafe {
        ptr.cast::<u32>().write_unaligned(count_u32);
        for (i, &sock) in socks.iter().take(n).enumerate() {
            ptr.add(8 + i * 8).cast::<u64>().write_unaligned(sock);
        }
    }
}

extern "win64" fn ws2_fd_isset(sock: u64, set_ptr: *const u8) -> i32 {
    let mut socks = SmallVec::<[u64; 64]>::new();
    read_fd_set(set_ptr, &mut socks);
    i32::from(socks.contains(&sock))
}

extern "win64" fn ws2_select(
    _nfds: i32,
    read_ptr: *mut u8,
    write_ptr: *mut u8,
    except_ptr: *mut u8,
    timeout_ptr: *const u8,
) -> i32 {
    let mut reads = SmallVec::<[u64; 64]>::new();
    let mut writes = SmallVec::<[u64; 64]>::new();
    let mut excepts = SmallVec::<[u64; 64]>::new();
    read_fd_set(read_ptr, &mut reads);
    read_fd_set(write_ptr, &mut writes);
    read_fd_set(except_ptr, &mut excepts);

    let timeout_ms = if timeout_ptr.is_null() {
        -1i32
    } else {
        // SAFETY: `timeval` Win64 berisi `tv_sec: i32` @0, `tv_usec: i32` @4.
        let (sec, usec) = unsafe {
            (
                timeout_ptr.cast::<i32>().read_unaligned(),
                timeout_ptr.add(4).cast::<i32>().read_unaligned(),
            )
        };
        let ms = i64::from(sec.max(0))
            .saturating_mul(1000)
            .saturating_add(i64::from(usec.max(0)) / 1000);
        i32::try_from(ms.min(i64::from(i32::MAX))).unwrap_or(i32::MAX)
    };

    let mut pfds = SmallVec::<[PollFdLayout; 64]>::new();
    let mut add_fd = |sock: u64, ev: i16| {
        let Ok(fd) = i32::try_from(sock) else {
            return;
        };
        if let Some(existing) = pfds.iter_mut().find(|p| p.fd == fd) {
            existing.events |= ev;
        } else {
            pfds.push(PollFdLayout {
                fd,
                events: ev,
                revents: 0,
            });
        }
    };
    for &s in &reads {
        add_fd(s, POLLIN);
    }
    for &s in &writes {
        add_fd(s, POLLOUT);
    }
    for &s in &excepts {
        add_fd(s, POLLERR | POLLHUP);
    }
    if pfds.is_empty() {
        if timeout_ms > 0 {
            let _ = crate::syscall::sys_nanosleep(u64::try_from(timeout_ms).unwrap_or(0).saturating_mul(1_000_000));
        }
        return 0;
    }
    match sys_poll(&mut pfds, timeout_ms) {
        Ok(0) => {
            write_fd_set(read_ptr, &[]);
            write_fd_set(write_ptr, &[]);
            write_fd_set(except_ptr, &[]);
            0
        }
        Ok(_) => {
            if pfds.iter().any(|p| (p.revents & POLLNVAL) != 0) {
                ws2_set_last_error(WSAENOTSOCK);
                return SOCKET_ERROR;
            }
            let mut r_out = SmallVec::<[u64; 64]>::new();
            let mut w_out = SmallVec::<[u64; 64]>::new();
            let mut e_out = SmallVec::<[u64; 64]>::new();
            for &s in &reads {
                if let Ok(fd) = i32::try_from(s)
                    && pfds
                        .iter()
                        .any(|p| p.fd == fd && (p.revents & (POLLIN | POLLHUP)) != 0 && (p.revents & POLLERR) == 0)
                {
                    r_out.push(s);
                }
            }
            for &s in &writes {
                if let Ok(fd) = i32::try_from(s)
                    && pfds
                        .iter()
                        .any(|p| p.fd == fd && (p.revents & POLLOUT) != 0 && (p.revents & POLLERR) == 0)
                {
                    w_out.push(s);
                }
            }
            for &s in &excepts {
                if let Ok(fd) = i32::try_from(s)
                    && pfds
                        .iter()
                        .any(|p| p.fd == fd && (p.revents & POLLERR) != 0)
                {
                    e_out.push(s);
                }
            }
            let total = r_out.len().saturating_add(w_out.len()).saturating_add(e_out.len());
            write_fd_set(read_ptr, &r_out);
            write_fd_set(write_ptr, &w_out);
            write_fd_set(except_ptr, &e_out);
            i32::try_from(total).unwrap_or(0)
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

extern "win64" fn ws2_event_select(sock: u64, event_handle: u64, network_events: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if lookup_socket_meta(fd_i32).is_none() {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    let mut nonblock = u32::from(event_handle != 0 && network_events != 0);
    if let Err(err) = sys_ioctl(
        FileDescriptor::from_raw(fd_i32),
        LINUX_FIONBIO,
        core::ptr::from_mut(&mut nonblock).cast::<u8>(),
    ) {
        ws2_set_last_error(errno_to_wsa(err));
        return SOCKET_ERROR;
    }
    let mut table = EVENT_SELECT_TABLE.lock();
    table.retain(|b| b.fd != fd_i32);
    if event_handle != 0 && network_events != 0 {
        table.push(EventSelectBinding {
            event_handle,
            fd: fd_i32,
            network_events,
            connect_reported: false,
        });
    }
    0
}

extern "win64" fn ws2_enum_network_events(
    sock: u64,
    event_handle: u64,
    out_ptr: *mut u8,
) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if lookup_socket_meta(fd_i32).is_none() {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    if out_ptr.is_null() {
        ws2_set_last_error(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut pfd = [PollFdLayout {
        fd: fd_i32,
        events: POLLIN | POLLOUT | POLLERR | POLLHUP,
        revents: 0,
    }];
    if let Err(err) = sys_poll(&mut pfd, 0) {
        ws2_set_last_error(errno_to_wsa(err));
        return SOCKET_ERROR;
    }
    let rev = pfd[0].revents;
    let (mask, should_report_connect) = {
        let mut table = EVENT_SELECT_TABLE.lock();
        if let Some(b) = table
            .iter_mut()
            .find(|b| b.fd == fd_i32 && (event_handle == 0 || b.event_handle == event_handle))
        {
            let report_conn = (rev & (POLLOUT | POLLERR)) != 0
                && (b.network_events & FD_CONNECT) != 0
                && !b.connect_reported;
            if report_conn {
                b.connect_reported = true;
            }
            (b.network_events, report_conn)
        } else {
            (FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE, false)
        }
    };
    let mut so_err_wsa = 0i32;
    if (rev & POLLERR) != 0 {
        let mut so_err: i32 = 0;
        let mut opt_len: u32 = 4;
        // SAFETY: `so_err` dan `opt_len` valid writable 4 byte untuk `SOL_SOCKET/SO_ERROR`.
        if unsafe {
            sys_getsockopt(
                FileDescriptor::from_raw(fd_i32),
                1,
                4,
                core::ptr::from_mut(&mut so_err).cast::<u8>(),
                &mut opt_len,
            )
        }
        .is_ok()
            && so_err != 0
        {
            so_err_wsa = errno_to_wsa(Errno(so_err));
        }
    }
    let mut fired = 0i32;
    let mut err_codes = [0i32; 10];
    if (rev & POLLIN) != 0 && (mask & FD_READ) != 0 {
        fired |= FD_READ;
        if so_err_wsa != 0 {
            err_codes[0] = so_err_wsa;
        }
    }
    if (rev & POLLOUT) != 0 && (mask & FD_WRITE) != 0 && (rev & POLLERR) == 0 {
        fired |= FD_WRITE;
    }
    if should_report_connect {
        fired |= FD_CONNECT;
        if so_err_wsa != 0 {
            err_codes[4] = so_err_wsa;
        }
    }
    if (rev & (POLLHUP | POLLERR)) != 0 && (mask & FD_CLOSE) != 0 {
        fired |= FD_CLOSE;
        if so_err_wsa != 0 {
            err_codes[5] = so_err_wsa;
        }
    }
    // SAFETY: `WSANETWORKEVENTS` berukuran 44 byte (`lNetworkEvents: i32` + `iErrorCode: [i32; 10]`).
    unsafe {
        out_ptr.cast::<i32>().write_unaligned(fired);
        for (i, &code) in err_codes.iter().enumerate() {
            out_ptr.add(4 + i * 4).cast::<i32>().write_unaligned(code);
        }
    }
    if event_handle != 0 {
        let _ = ws2_reset_event(event_handle);
    }
    0
}

fn check_ntsync_event_signaled(ev_handle: u64) -> Option<bool> {
    let (device_fd, obj_id) = with_active_runtime(|state| {
        match state.handles.get(windows_runtime::nt_types::Handle(ev_handle)) {
            Some(windows_runtime::handle_table::HandleEntry::NtSyncEvent(id)) => {
                Some((state.ntsync.device_fd(), id))
            }
            _ => None,
        }
    })
    .flatten()?;
    match crate::ntsync_device::LinuxNtSyncDevice::wait_single_raw(device_fd, obj_id, 0) {
        Ok(windows_runtime::ntsync::NtSyncWaitOutcome::Signaled) => Some(true),
        Ok(windows_runtime::ntsync::NtSyncWaitOutcome::TimedOut) => Some(false),
        Err(_) => Some(false),
    }
}

extern "win64" fn ws2_wait_for_multiple_events(
    count: u32,
    events_ptr: *const u64,
    wait_all: i32,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    let n = usize::try_from(count).unwrap_or(0).min(64);
    if n > 0 && events_ptr.is_null() {
        ws2_set_last_error(WSAEINVAL);
        return WSA_WAIT_FAILED;
    }
    let mut handles = SmallVec::<[u64; 64]>::new();
    for i in 0..n {
        // SAFETY: `events_ptr` non-null dan valid `n` handle `u64`.
        handles.push(unsafe { events_ptr.add(i).read_unaligned() });
    }
    let start_ns = crate::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
    let infinite = timeout_ms == WSA_INFINITE;
    let deadline_ns = if infinite {
        u64::MAX
    } else {
        start_ns.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000))
    };

    loop {
        let mut pfds = SmallVec::<[PollFdLayout; 32]>::new();
        let mut pfd_event_idx = SmallVec::<[usize; 32]>::new();
        let mut ready = [false; 64];
        {
            let bindings = EVENT_SELECT_TABLE.lock();
            for (i, &h) in handles.iter().enumerate() {
                if check_ntsync_event_signaled(h) == Some(true) {
                    ready[i] = true;
                }
                for b in bindings.iter().filter(|b| b.event_handle == h) {
                    let mut ev = POLLERR | POLLHUP;
                    if (b.network_events & FD_READ) != 0 {
                        ev |= POLLIN;
                    }
                    if (b.network_events & (FD_WRITE | FD_CONNECT)) != 0 {
                        ev |= POLLOUT;
                    }
                    pfds.push(PollFdLayout {
                        fd: b.fd,
                        events: ev,
                        revents: 0,
                    });
                    pfd_event_idx.push(i);
                }
            }
        }
        if !pfds.is_empty() {
            match sys_poll(&mut pfds, 0) {
                Ok(_) => {
                    for (pos, p) in pfds.iter().enumerate() {
                        if (p.revents & POLLNVAL) != 0 {
                            ws2_set_last_error(WSAENOTSOCK);
                            return WSA_WAIT_FAILED;
                        }
                        if p.revents != 0 {
                            ready[pfd_event_idx[pos]] = true;
                        }
                    }
                }
                Err(err) => {
                    ws2_set_last_error(errno_to_wsa(err));
                    return WSA_WAIT_FAILED;
                }
            }
        }
        if n > 0 {
            if wait_all != 0 {
                if ready[..n].iter().all(|&r| r) {
                    return 0;
                }
            } else if let Some(idx) = ready[..n].iter().position(|&r| r) {
                return u32::try_from(idx).unwrap_or(0);
            }
        }
        let now_ns = crate::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
        if !infinite && now_ns >= deadline_ns {
            return WSA_WAIT_TIMEOUT;
        }
        let sleep_ms = if infinite {
            20u64
        } else {
            let rem_ns = deadline_ns.saturating_sub(now_ns);
            (rem_ns / 1_000_000).clamp(1, 20)
        };
        if !pfds.is_empty() && wait_all == 0 {
            match sys_poll(&mut pfds, i32::try_from(sleep_ms).unwrap_or(20)) {
                Ok(cnt) if cnt > 0 => {
                    if let Some(pos) = pfds.iter().position(|p| p.revents != 0) {
                        if (pfds[pos].revents & POLLNVAL) != 0 {
                            ws2_set_last_error(WSAENOTSOCK);
                            return WSA_WAIT_FAILED;
                        }
                        return u32::try_from(pfd_event_idx[pos]).unwrap_or(0);
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    ws2_set_last_error(errno_to_wsa(err));
                    return WSA_WAIT_FAILED;
                }
            }
        } else {
            let _ = crate::syscall::sys_nanosleep(sleep_ms.saturating_mul(1_000_000));
        }
    }
}

/// HostEntLayout - Layout ABI `HOSTENT` Windows x64 (32 byte fixed-width).
#[repr(C)]
struct HostEntLayout {
    h_name: *mut u8,
    h_aliases: *mut *mut u8,
    h_addrtype: i16,
    h_length: i16,
    padding0: u32,
    h_addr_list: *mut *mut u8,
}

const _: () = assert!(core::mem::size_of::<HostEntLayout>() == 32);

struct StaticHostEntBuf {
    hostent: HostEntLayout,
    name: [u8; 256],
    addr: [u8; 4],
    aliases: [*mut u8; 1],
    addr_list: [*mut u8; 2],
}

impl StaticHostEntBuf {
    fn new_zeroed() -> Self {
        Self {
            hostent: HostEntLayout {
                h_name: core::ptr::null_mut(),
                h_aliases: core::ptr::null_mut(),
                h_addrtype: 2,
                h_length: 4,
                padding0: 0,
                h_addr_list: core::ptr::null_mut(),
            },
            name: [0; 256],
            addr: [0; 4],
            aliases: [core::ptr::null_mut()],
            addr_list: [core::ptr::null_mut(); 2],
        }
    }
}

// SAFETY: Setiap entri `Box<StaticHostEntBuf>` di `HOSTENT_BY_TID` memiliki alamat heap stabil
// dan hanya dibaca/dimodifikasi secara eksklusif oleh thread pemilik TID-nya sendiri.
unsafe impl Send for StaticHostEntBuf {}

static HOSTENT_BY_TID: FutexLock<Vec<(u32, alloc::boxed::Box<StaticHostEntBuf>)>> =
    FutexLock::new(Vec::new());

fn current_thread_hostent_ptr() -> *mut StaticHostEntBuf {
    let tid = crate::syscall::sys_gettid();
    let mut table = HOSTENT_BY_TID.lock();
    if let Some((_, boxed)) = table.iter_mut().find(|(entry_tid, _)| *entry_tid == tid) {
        return core::ptr::from_mut(boxed.as_mut());
    }
    let mut boxed = alloc::boxed::Box::new(StaticHostEntBuf::new_zeroed());
    let ptr = core::ptr::from_mut(boxed.as_mut());
    table.push((tid, boxed));
    ptr
}

extern "win64" fn ws2_inet_ntop(af: i32, src: *const u8, dst: *mut u8, size: u64) -> *const u8 {
    if src.is_null() || dst.is_null() || size == 0 {
        ws2_set_last_error(WSAEINVAL);
        return core::ptr::null();
    }
    let cap = usize::try_from(size).unwrap_or(0);
    let mut tmp = SmallVec::<[u8; 64]>::new();
    match af {
        2 => {
            // SAFETY: `src` valid 4 byte untuk `AF_INET`.
            let o = unsafe { [src.read(), src.add(1).read(), src.add(2).read(), src.add(3).read()] };
            let _ = core::fmt::Write::write_fmt(
                &mut StackSmallBuf(&mut tmp),
                format_args!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
            );
        }
        WIN32_AF_INET6 | 10 => {
            let mut octets = [0u8; 16];
            for (idx, slot) in octets.iter_mut().enumerate() {
                // SAFETY: `src` valid 16 byte untuk `AF_INET6`.
                *slot = unsafe { src.add(idx).read() };
            }
            let ip6 = core::net::Ipv6Addr::from(octets);
            let _ = core::fmt::Write::write_fmt(&mut StackSmallBuf(&mut tmp), format_args!("{ip6}"));
        }
        _ => {
            ws2_set_last_error(10047); // WSAEAFNOSUPPORT
            return core::ptr::null();
        }
    }
    if tmp.len().saturating_add(1) > cap {
        ws2_set_last_error(WSAEINVAL);
        return core::ptr::null();
    }
    // SAFETY: `tmp.len() + 1 <= cap` menjamin `dst` writable.
    unsafe {
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), dst, tmp.len());
        dst.add(tmp.len()).write(0);
    }
    dst.cast_const()
}

struct StackSmallBuf<'a>(&'a mut SmallVec<[u8; 64]>);
impl core::fmt::Write for StackSmallBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

extern "win64" fn ws2_getnameinfo(
    sa: *const u8,
    sa_len: i32,
    host: *mut u8,
    host_len: u32,
    serv: *mut u8,
    serv_len: u32,
    _flags: i32,
) -> i32 {
    if sa.is_null() || sa_len < 16 {
        return WSAEINVAL;
    }
    // SAFETY: `sa_len >= 16` menjamin 2 byte `sin_family` dapat dibaca.
    let family = u16::from_le_bytes(unsafe { [sa.read(), sa.add(1).read()] });
    // SAFETY: `sa_len >= 16` menjamin 2 byte `sin_port` di offset +2..+4 dapat dibaca.
    let port_be = u16::from_ne_bytes(unsafe { [sa.add(2).read(), sa.add(3).read()] });
    let port = u16::from_be(port_be);
    if !host.is_null() && host_len > 0 {
        let ok = match family {
            AF_INET => {
                // SAFETY: `sa_len >= 16` menjamin offset +4..+8 valid.
                !ws2_inet_ntop(2, unsafe { sa.add(4) }, host, u64::from(host_len)).is_null()
            }
            23 | AF_INET6 if sa_len >= 28 => {
                // SAFETY: `sa_len >= 28` menjamin offset +8..+24 valid.
                !ws2_inet_ntop(23, unsafe { sa.add(8) }, host, u64::from(host_len)).is_null()
            }
            _ => false,
        };
        if !ok {
            return WSAEINVAL;
        }
    }
    if !serv.is_null() && serv_len > 0 {
        let mut tmp = SmallVec::<[u8; 64]>::new();
        let _ = core::fmt::Write::write_fmt(&mut StackSmallBuf(&mut tmp), format_args!("{port}"));
        let cap = usize::try_from(serv_len).unwrap_or(0);
        if tmp.len().saturating_add(1) > cap {
            return WSAEINVAL;
        }
        // SAFETY: `tmp.len() + 1 <= cap` menjamin `serv` writable.
        unsafe {
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), serv, tmp.len());
            serv.add(tmp.len()).write(0);
        }
    }
    0
}

extern "win64" fn ws2_gethostbyname(name: *const u8) -> *mut u8 {
    if name.is_null() {
        ws2_set_last_error(11001);
        return core::ptr::null_mut();
    }
    let mut name_buf = SmallVec::<[u8; 128]>::new();
    for idx in 0..255usize {
        // SAFETY: `name` adalah string C null-terminated.
        let b = unsafe { name.add(idx).read() };
        if b == 0 {
            break;
        }
        name_buf.push(b);
    }
    let Ok(name_str) = core::str::from_utf8(&name_buf) else {
        ws2_set_last_error(11001);
        return core::ptr::null_mut();
    };
    let ipv4: [u8; 4] = if let Ok(parsed) = name_str.parse::<core::net::Ipv4Addr>() {
        parsed.octets()
    } else if let Some(resolver) = *DNS_RESOLVER.lock() {
        let Ok(records) = resolver.resolve(name_str, None) else {
            ws2_set_last_error(11001);
            return core::ptr::null_mut();
        };
        let Some(found) = records.iter().find_map(|r| match *r {
            DnsAddressRecord::Ipv4 { addr, .. } => Some(addr),
            DnsAddressRecord::Ipv6 { .. } => None,
        }) else {
            ws2_set_last_error(11001);
            return core::ptr::null_mut();
        };
        found
    } else {
        ws2_set_last_error(11001);
        return core::ptr::null_mut();
    };

    let buf_ptr = current_thread_hostent_ptr();
    // SAFETY: `buf_ptr` menunjuk `Box<StaticHostEntBuf>` heap-pinned milik eksklusif TID thread ini;
    // thread lain tidak pernah membaca/menulis slot TID ini dan vektor hanya memindahkan `Box`, bukan isinya.
    let slot = unsafe { &mut *buf_ptr };
    let copy_n = name_buf.len().min(slot.name.len().saturating_sub(1));
    slot.name[..copy_n].copy_from_slice(&name_buf[..copy_n]);
    slot.name[copy_n] = 0;
    slot.addr = ipv4;
    let name_ptr = slot.name.as_mut_ptr();
    let addr_ptr = slot.addr.as_mut_ptr();
    slot.aliases[0] = core::ptr::null_mut();
    slot.addr_list[0] = addr_ptr;
    slot.addr_list[1] = core::ptr::null_mut();
    let aliases_ptr = slot.aliases.as_mut_ptr();
    let addr_list_ptr = slot.addr_list.as_mut_ptr();
    slot.hostent = HostEntLayout {
        h_name: name_ptr,
        h_aliases: aliases_ptr,
        h_addrtype: 2,
        h_length: 4,
        padding0: 0,
        h_addr_list: addr_list_ptr,
    };
    core::ptr::from_mut(&mut slot.hostent).cast::<u8>()
}

define_traced_stub!(ws2_stub_wsa_ioctl, "ws2_32.dll", "WSAIoctl", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_send_disc, "ws2_32.dll", "WSASendDisconnect", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_gethostbyaddr, "ws2_32.dll", "gethostbyaddr", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getservbyname, "ws2_32.dll", "getservbyname", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getservbyport, "ws2_32.dll", "getservbyport", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_async_host, "ws2_32.dll", "WSAAsyncGetHostByName", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_cancel_async, "ws2_32.dll", "WSACancelAsyncRequest", StubReturnKind::Zero);

/// resolve_ws2_32_symbol - Resolver modul builtin `ws2_32.dll` (18 nama + 35 ordinal).
pub fn resolve_ws2_32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name(name) => match name {
            "WSAAccept" => (ws2_wsa_accept as *const ()).addr(),
            "WSACloseEvent" => (ws2_close_event as *const ()).addr(),
            "WSACreateEvent" => (ws2_create_event as *const ()).addr(),
            "WSAEnumNetworkEvents" => (ws2_enum_network_events as *const ()).addr(),
            "WSAEventSelect" => (ws2_event_select as *const ()).addr(),
            "WSAIoctl" => (ws2_stub_wsa_ioctl as *const ()).addr(),
            "WSAPoll" => (ws2_wsa_poll as *const ()).addr(),
            "WSARecv" => (ws2_wsa_recv as *const ()).addr(),
            "WSAResetEvent" => (ws2_reset_event as *const ()).addr(),
            "WSASend" => (ws2_wsa_send as *const ()).addr(),
            "WSASendDisconnect" => (ws2_stub_send_disc as *const ()).addr(),
            "WSASocketW" => (ws2_socket_w as *const ()).addr(),
            "WSAWaitForMultipleEvents" => (ws2_wait_for_multiple_events as *const ()).addr(),
            "freeaddrinfo" => (ws2_freeaddrinfo as *const ()).addr(),
            "getaddrinfo" => (ws2_getaddrinfo as *const ()).addr(),
            "gethostbyname" => (ws2_gethostbyname as *const ()).addr(),
            "getnameinfo" => (ws2_getnameinfo as *const ()).addr(),
            "inet_ntop" => (ws2_inet_ntop as *const ()).addr(),
            "inet_pton" => (ws2_inet_pton as *const ()).addr(),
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
            10 => (ws2_ioctlsocket as *const ()).addr(),
            11 => (ws2_inet_addr as *const ()).addr(),
            12 => (ws2_inet_ntoa as *const ()).addr(),
            13 => (ws2_listen as *const ()).addr(),
            14 => (ws2_ntohl as *const ()).addr(),
            15 => (ws2_ntohs as *const ()).addr(),
            16 => (ws2_recv as *const ()).addr(),
            17 => (ws2_recvfrom as *const ()).addr(),
            18 => (ws2_select as *const ()).addr(),
            19 => (ws2_send as *const ()).addr(),
            20 => (ws2_sendto as *const ()).addr(),
            21 => (ws2_setsockopt as *const ()).addr(),
            22 => (ws2_shutdown as *const ()).addr(),
            23 => (ws2_socket as *const ()).addr(),
            51 => (ws2_stub_gethostbyaddr as *const ()).addr(),
            52 => (ws2_gethostbyname as *const ()).addr(),
            55 => (ws2_stub_getservbyname as *const ()).addr(),
            56 => (ws2_stub_getservbyport as *const ()).addr(),
            57 => (ws2_gethostname as *const ()).addr(),
            103 => (ws2_stub_async_host as *const ()).addr(),
            108 => (ws2_stub_cancel_async as *const ()).addr(),
            111 => (ws2_get_last_error as *const ()).addr(),
            112 => (ws2_set_last_error as *const ()).addr(),
            115 => (ws2_startup as *const ()).addr(),
            116 => (ws2_cleanup as *const ()).addr(),
            151 => (ws2_fd_isset as *const ()).addr(),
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

    #[test]
    fn ws2_32_inet_pton_ioctlsocket_select_and_fd_isset_behave_accurately() {
        let Some(inet_pton_va) = resolve_ws2_32_symbol(SymbolLookup::Name("inet_pton")) else {
            panic!("missing inet_pton");
        };
        let Some(ioctl_va) = resolve_ws2_32_symbol(SymbolLookup::Ordinal(10)) else {
            panic!("missing ioctlsocket");
        };
        let Some(select_va) = resolve_ws2_32_symbol(SymbolLookup::Ordinal(18)) else {
            panic!("missing select");
        };
        let Some(isset_va) = resolve_ws2_32_symbol(SymbolLookup::Ordinal(151)) else {
            panic!("missing __WSAFDIsSet");
        };
        let Some(wait_va) = resolve_ws2_32_symbol(SymbolLookup::Name("WSAWaitForMultipleEvents")) else {
            panic!("missing WSAWaitForMultipleEvents");
        };
        let to_ptr = |va: VirtualAddress| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Memanggil handler `extern "win64"` ws2_32 yang diresolusi lewat tabel.
        unsafe {
            let inet_pton_fn: extern "win64" fn(i32, *const u8, *mut u8) -> i32 =
                core::mem::transmute(to_ptr(inet_pton_va));
            let ioctl_fn: extern "win64" fn(u64, u32, *mut u32) -> i32 =
                core::mem::transmute(to_ptr(ioctl_va));
            let select_fn: extern "win64" fn(i32, *mut u8, *mut u8, *mut u8, *const u8) -> i32 =
                core::mem::transmute(to_ptr(select_va));
            let isset_fn: extern "win64" fn(u64, *const u8) -> i32 =
                core::mem::transmute(to_ptr(isset_va));
            let wait_fn: extern "win64" fn(u32, *const u64, i32, u32, i32) -> u32 =
                core::mem::transmute(to_ptr(wait_va));

            let mut v4 = [0u8; 4];
            assert_eq!(inet_pton_fn(2, c"127.0.0.1".as_ptr().cast(), v4.as_mut_ptr()), 1);
            assert_eq!(v4, [127, 0, 0, 1]);
            assert_eq!(inet_pton_fn(2, c"not-an-ip".as_ptr().cast(), v4.as_mut_ptr()), 0);
            let mut v6 = [0u8; 16];
            assert_eq!(inet_pton_fn(23, c"::1".as_ptr().cast(), v6.as_mut_ptr()), 1);
            assert_eq!(v6[15], 1);

            let sock = ws2_socket(2, 1, 6);
            assert_ne!(sock, INVALID_SOCKET);
            let bind_addr = SockAddrIn {
                sin_family: 2,
                sin_port: 0,
                sin_addr: [127, 0, 0, 1],
                sin_zero: [0; 8],
            };
            assert_eq!(ws2_bind(sock, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
            assert_eq!(ws2_listen(sock, 1), 0);
            let mut nonblock = 1u32;
            assert_eq!(ioctl_fn(sock, 0x8004_667E, &mut nonblock), 0);

            // Build Win32 fd_set with count=1, fd_array[0]=sock
            let mut fdset = [0u8; 8 + 64 * 8];
            fdset[..4].copy_from_slice(&1u32.to_le_bytes());
            fdset[8..16].copy_from_slice(&sock.to_le_bytes());
            assert_eq!(isset_fn(sock, fdset.as_ptr()), 1);
            assert_eq!(isset_fn(sock + 100, fdset.as_ptr()), 0);

            // timeout = {0, 0} on idle listening socket should return 0
            let tv = [0u8; 8];
            assert_eq!(
                select_fn(0, fdset.as_mut_ptr(), core::ptr::null_mut(), core::ptr::null_mut(), tv.as_ptr()),
                0
            );
            // WSAWaitForMultipleEvents with 0 handles + timeout=10ms should return WAIT_TIMEOUT (258), not 0!
            assert_eq!(wait_fn(0, core::ptr::null(), 0, 10, 0), 258);
            let _ = ws2_closesocket(sock);
        }
    }

    #[test]
    fn ws2_32_rejects_untracked_fd_in_ioctlsocket_event_select_and_enum() {
        let mut nonblock = 1u32;
        assert_eq!(ws2_ioctlsocket(1, WIN32_FIONBIO, &mut nonblock), SOCKET_ERROR);
        assert_eq!(ws2_get_last_error(), WSAENOTSOCK);
        assert_eq!(ws2_event_select(2, 0x123, FD_READ), SOCKET_ERROR);
        assert_eq!(ws2_get_last_error(), WSAENOTSOCK);
        let mut net_ev = [0u8; 44];
        assert_eq!(ws2_enum_network_events(999_999, 0, net_ev.as_mut_ptr()), SOCKET_ERROR);
        assert_eq!(ws2_get_last_error(), WSAENOTSOCK);
    }

    #[test]
    fn ws2_32_event_select_enum_network_events_and_close_event_lifecycle() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let listener = ws2_socket(2, 1, 6);
        let mut bind_addr = SockAddrIn {
            sin_family: 2,
            sin_port: 0,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        assert_eq!(ws2_bind(listener, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
        let mut name_len = 16i32;
        assert_eq!(
            ws2_getsockname(listener, core::ptr::from_mut(&mut bind_addr).cast(), &mut name_len),
            0
        );
        assert_eq!(ws2_listen(listener, 4), 0);
        let client = ws2_socket(2, 1, 6);
        assert_eq!(ws2_connect(client, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
        let accepted = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());

        let ev = ws2_create_event();
        assert_ne!(ev, 0);
        assert_eq!(ws2_event_select(client, ev, FD_CONNECT | FD_WRITE | FD_READ), 0);

        let mut net_ev = [0u8; 44];
        assert_eq!(ws2_enum_network_events(client, ev, net_ev.as_mut_ptr()), 0);
        let first_events = i32::from_le_bytes([net_ev[0], net_ev[1], net_ev[2], net_ev[3]]);
        assert_ne!(first_events & FD_CONNECT, 0, "expected FD_CONNECT on first enum");
        assert_ne!(first_events & FD_WRITE, 0, "expected FD_WRITE on connected socket");

        // Second enum must NOT fire duplicate FD_CONNECT!
        assert_eq!(ws2_enum_network_events(client, ev, net_ev.as_mut_ptr()), 0);
        let second_events = i32::from_le_bytes([net_ev[0], net_ev[1], net_ev[2], net_ev[3]]);
        assert_eq!(second_events & FD_CONNECT, 0, "FD_CONNECT must be edge-triggered once");

        // Closing the event must remove its binding from EVENT_SELECT_TABLE
        assert_eq!(ws2_close_event(ev), 1);
        assert!(
            !EVENT_SELECT_TABLE.lock().iter().any(|b| b.event_handle == ev),
            "ws2_close_event must drop stale event bindings"
        );

        let _ = ws2_closesocket(accepted);
        let _ = ws2_closesocket(client);
        let _ = ws2_closesocket(listener);
    }

    #[test]
    fn ws2_32_wait_for_multiple_events_wakes_on_ntsync_event_and_honors_wait_all() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let ev1 = ws2_create_event();
        let ev2 = ws2_create_event();
        assert_ne!(ev1, 0);
        assert_ne!(ev2, 0);
        let handles = [ev1, ev2];
        assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 0, 10, 0), WSA_WAIT_TIMEOUT);

        // Signal ev2 via NTSync
        let _ = with_active_runtime(|st| {
            if let Some(windows_runtime::handle_table::HandleEntry::NtSyncEvent(id)) =
                st.handles.get(windows_runtime::nt_types::Handle(ev2))
            {
                let _ = st.ntsync.set_event(id);
            }
        });
        assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 0, 50, 0), 1);
        // wait_all = 1 with only ev2 signaled must timeout
        assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 1, 20, 0), WSA_WAIT_TIMEOUT);
        // Signal ev1 too -> wait_all = 1 returns 0
        let _ = with_active_runtime(|st| {
            if let Some(windows_runtime::handle_table::HandleEntry::NtSyncEvent(id)) =
                st.handles.get(windows_runtime::nt_types::Handle(ev1))
            {
                let _ = st.ntsync.set_event(id);
            }
        });
        assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 1, 50, 0), 0);

        assert_eq!(ws2_close_event(ev1), 1);
        assert_eq!(ws2_close_event(ev2), 1);
    }

    #[test]
    fn ws2_32_select_reports_wsaenotsock_for_closed_fd() {
        let sock = ws2_socket(2, 1, 6);
        assert_ne!(sock, INVALID_SOCKET);
        assert_eq!(ws2_closesocket(sock), 0);
        let mut fdset = [0u8; 8 + 64 * 8];
        fdset[..4].copy_from_slice(&1u32.to_le_bytes());
        fdset[8..16].copy_from_slice(&sock.to_le_bytes());
        let tv = [0u8; 8];
        assert_eq!(
            ws2_select(0, fdset.as_mut_ptr(), core::ptr::null_mut(), core::ptr::null_mut(), tv.as_ptr()),
            SOCKET_ERROR
        );
        assert_eq!(ws2_get_last_error(), WSAENOTSOCK);
    }

    #[test]
    fn ws2_32_poll_16byte_layout_sockopt_timeval_errno_and_inet_ntop_getnameinfo_work() {
        let _guard = WS2_TEST_LOCK.lock();
        set_block_first_req_enabled(false);

        // 1. Pemetaan errno Linux -> WSA lengkap (EINPROGRESS->WSAEWOULDBLOCK, ECONNRESET, ETIMEDOUT, ECONNREFUSED).
        assert_eq!(errno_to_wsa(Errno(115)), WSAEWOULDBLOCK);
        assert_eq!(errno_to_wsa(Errno(104)), 10054);
        assert_eq!(errno_to_wsa(Errno(110)), 10060);
        assert_eq!(errno_to_wsa(Errno(111)), WSAECONNREFUSED);

        // 2. setsockopt SO_RCVTIMEO / SO_SNDTIMEO (DWORD ms -> struct timeval 16 byte) + getsockopt SO_ERROR.
        let listener = ws2_socket(2, 1, 6);
        assert_ne!(listener, INVALID_SOCKET);
        let timeout_ms: u32 = 250;
        assert_eq!(
            ws2_setsockopt(
                listener,
                0xFFFF,
                0x1006, // SO_RCVTIMEO
                core::ptr::from_ref(&timeout_ms).cast::<u8>(),
                4
            ),
            0
        );
        let mut so_err: i32 = 99;
        let mut opt_len: i32 = 4;
        assert_eq!(
            ws2_getsockopt(
                listener,
                0xFFFF,
                0x1007, // SO_ERROR
                core::ptr::from_mut(&mut so_err).cast::<u8>(),
                &mut opt_len
            ),
            0
        );
        assert_eq!(so_err, 0);

        // 3. WSAPoll dengan struct WSAPOLLFD 16-byte & bitmask Windows (POLLWRNORM = 0x0010).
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

        let mut pfd = WsaPollFdLayout {
            fd: client,
            events: 0x0010, // POLLWRNORM (Windows)
            revents: 0,
            padding0: 0,
        };
        assert_eq!(ws2_wsa_poll(&mut pfd, 1, 100), 1);
        assert_ne!(pfd.revents & 0x0010, 0, "expected Windows POLLWRNORM in revents");

        // 4. inet_ntop, getnameinfo, gethostbyname.
        let mut ip_str = [0u8; 64];
        let ipv4 = [127u8, 0, 0, 1];
        assert!(!ws2_inet_ntop(2, ipv4.as_ptr(), ip_str.as_mut_ptr(), 64).is_null());
        assert_eq!(&ip_str[..10], b"127.0.0.1\0");

        let mut host_out = [0u8; 64];
        let mut serv_out = [0u8; 16];
        let sa = SockAddrIn {
            sin_family: 2,
            sin_port: 443u16.to_be(),
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        assert_eq!(
            ws2_getnameinfo(
                core::ptr::from_ref(&sa).cast::<u8>(),
                16,
                host_out.as_mut_ptr(),
                64,
                serv_out.as_mut_ptr(),
                16,
                0x0A, // NI_NUMERICHOST | NI_NUMERICSERV
            ),
            0
        );
        assert_eq!(&host_out[..10], b"127.0.0.1\0");
        assert_eq!(&serv_out[..4], b"443\0");

        let he = ws2_gethostbyname(c"127.0.0.1".as_ptr().cast::<u8>());
        assert!(!he.is_null());

        // SO_SNDTIMEO dengan optlen < 4 wajib gagal dengan WSAEFAULT (10014).
        let short_opt: [u8; 2] = [0x10, 0x00];
        assert_eq!(ws2_setsockopt(listener, 0xFFFF, 0x1005, short_opt.as_ptr(), 2), SOCKET_ERROR);
        assert_eq!(ws2_get_last_error(), 10014);

        // gethostbyname harus menggunakan buffer terpisah per thread (bebas data race lintas thread).
        let main_he_addr = he.addr();
        let peer_he_addr = core::sync::atomic::AtomicUsize::new(0);
        extern "win64" fn hostent_worker(arg: *mut u8) -> u32 {
            let p = ws2_gethostbyname(c"127.0.0.2".as_ptr().cast::<u8>());
            // SAFETY: `arg` menunjuk `AtomicUsize` valid pada stack caller yang menunggu selesai.
            unsafe {
                (*arg.cast::<core::sync::atomic::AtomicUsize>())
                    .store(p.addr(), core::sync::atomic::Ordering::Release);
            }
            0
        }
        // Gunakan `ActiveRuntimeGuard` kecil untuk menjalankan satu worker OS via `win64_create_thread`.
        {
            let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
            let state = crate::win64_api::tests::make_test_state_for_sibling();
            let lock = crate::sync_primitives::FutexLock::new(state);
            let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);
            let th = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(hostent_worker),
                core::ptr::from_ref(&peer_he_addr).cast::<u8>().cast_mut(),
                0,
                core::ptr::null_mut(),
            );
            assert_ne!(th, 0);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th, 5000), 0);
            let _ = crate::win64_api::win64_close_handle(th);
        }
        let other_addr = peer_he_addr.load(core::sync::atomic::Ordering::Acquire);
        assert_ne!(other_addr, 0);
        assert_ne!(
            main_he_addr, other_addr,
            "gethostbyname must return distinct per-thread HOSTENT pointers"
        );

        let _ = ws2_closesocket(accepted);
        let _ = ws2_closesocket(client);
        let _ = ws2_closesocket(listener);
    }

    #[test]
    fn ws2_getaddrinfo_resolves_empty_and_linuxhost_to_loopback() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        for node in [
            c"".as_ptr().cast::<u8>(),
            c"linuxhost".as_ptr().cast::<u8>(),
            core::ptr::null(),
        ] {
            let mut ai: *mut u8 = core::ptr::null_mut();
            let rc = ws2_getaddrinfo(node, c"443".as_ptr().cast::<u8>(), 0, &mut ai);
            assert_eq!(rc, 0, "loopback host lookup must succeed");
            assert!(!ai.is_null());
            // SAFETY: `ws2_getaddrinfo` mengalokasikan `ADDRINFOA` 48 byte + `SockAddrIn` 16 byte.
            unsafe {
                let family = ai.add(4).cast::<i32>().read_unaligned();
                let addrlen = ai.add(16).cast::<u64>().read_unaligned();
                let sa_ptr = ai.add(32).cast::<*const SockAddrIn>().read_unaligned();
                assert_eq!(family, 2);
                assert_eq!(addrlen, 16);
                assert!(!sa_ptr.is_null());
                let sa = sa_ptr.read_unaligned();
                assert_eq!(sa.sin_family, AF_INET);
                assert_eq!(sa.sin_port, 443u16.to_be());
                assert_eq!(sa.sin_addr, [127, 0, 0, 1]);
            }
            ws2_freeaddrinfo(ai);
        }
    }
}
