// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi Winsock2 (`ws2_32.dll`): socket BSD/non-blocking, reactor OVERLAPPED, polling event, dan DNS.

mod dns;
mod events;
mod reactor;
mod socket;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_afd;

use dns::*;
use events::*;
use reactor::*;
use socket::*;
pub(crate) use reactor::{shutdown_socket_reactors_for_device, ws2_get_overlapped_result, ws2_wsa_recv_from, ws2_wsa_send_to};

extern crate alloc;

pub(super) use alloc::boxed::Box;
pub(super) use alloc::sync::Arc;
pub(super) use alloc::vec::Vec;
pub(super) use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
pub(super) use portable_executable::{SymbolLookup, VirtualAddress};
pub(super) use smallvec::SmallVec;
pub(super) use windows_runtime::net_crypto::net_types::{
    FirstRequestGate, IpKind, SOCKET_ERROR, SocketProtocol, WSAECONNREFUSED, WSAEINVAL,
    WSAENOTSOCK, WSAEWOULDBLOCK, classify_sockaddr_ipv4, classify_sockaddr_ipv6,
};
pub(super) use windows_runtime::core::nt_types::ThreadId;
pub(super) use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId};

pub(super) use crate::define_traced_stub;
pub(super) use crate::platform::ntsync_device::LinuxNtSyncDevice;
pub(super) use crate::runtime::state::trace_named_call;
pub(super) use crate::runtime::sync_primitives::FutexLock;
pub(super) use crate::runtime::thread::active_peb_image_path_utf16;
pub(super) use crate::platform::syscall::{
    EFD_CLOEXEC, EFD_NONBLOCK, Errno, FileDescriptor, PollFdLayout, SHUT_RDWR, SOCK_NONBLOCK,
    sys_accept4, sys_bind, sys_clock_gettime_monotonic_ns, sys_close, sys_connect, sys_eventfd2,
    sys_getpeername, sys_getsockname, sys_getsockopt, sys_ioctl, sys_listen, sys_poll, sys_read,
    sys_recvfrom, sys_sendto, sys_setsockopt, sys_shutdown, sys_socket, sys_write,
};
pub(super) use crate::runtime::traced_stub::StubReturnKind;
pub(super) use crate::win32::kernel32::{win64_close_handle, win64_create_thread, with_active_runtime};

/// Handle sintetis modul builtin `ws2_32.dll`.
pub use crate::win32::handles::BUILTIN_WS2_32_HANDLE;

pub(super) const AF_INET: u16 = 2;
pub(super) const AF_INET6: u16 = 10;
pub(super) const SOCK_STREAM: i32 = 1;
pub(super) const SOCK_DGRAM: i32 = 2;
pub(super) const SOCK_CLOEXEC: i32 = 0x8_0000;
pub(super) const INVALID_SOCKET: u64 = u64::MAX;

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
pub(super) struct LinuxTimeValLayout {
    pub(super) tv_sec: i64,
    pub(super) tv_usec: i64,
}

const _: () = assert!(core::mem::size_of::<LinuxTimeValLayout>() == 16);

pub(super) const MSG_DONTWAIT: i32 = 0x0040;
pub(super) const MSG_NOSIGNAL: i32 = 0x4000;
pub(super) const WIN_MSG_WAITALL: i32 = 0x0008;
pub(super) const LINUX_MSG_WAITALL: i32 = 0x0100;
pub(super) const WSAEINTR: i32 = 10004;
pub(super) const WSAETIMEDOUT: i32 = 10060;
pub(super) const WSA_OPERATION_ABORTED: i32 = 995;
pub(super) const WSA_IO_INCOMPLETE: i32 = 996;
pub(super) const WSA_IO_PENDING: i32 = 997;
pub(super) const WSAEOPNOTSUPP: i32 = 10045;
pub(super) const WSAECONNRESET: i32 = 10054;
pub(super) const STATUS_PENDING_U64: u64 = 0x0000_0103;
pub(super) const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
pub(super) const FD_ACCEPT: i32 = 0x08;

/// translate_win_msg_flags - Menerjemahkan bitmask `MSG_*` Winsock2 ke flag Linux (`MSG_WAITALL: 0x8 -> 0x100`).
pub(super) fn translate_win_msg_flags(flags: i32) -> i32 {
    const KNOWN_SAME: i32 = 0x0001 | 0x0002 | 0x0004 | MSG_DONTWAIT | MSG_NOSIGNAL;
    let mut out = flags & KNOWN_SAME;
    if (flags & WIN_MSG_WAITALL) != 0 {
        out |= LINUX_MSG_WAITALL;
    }
    out
}

/// is_system32_process - Memeriksa apakah proses aktif berjalan dari `C:\windows\system32\`.
///
/// # Returns
/// `true` jika `PEB->ProcessParameters->ImagePathName` diawali `C:\windows\system32\` (ASCII case-insensitive).
pub fn is_system32_process() -> bool {
    const PREFIX: &[u8] = b"c:\\windows\\system32\\";
    let Some(image_path) = active_peb_image_path_utf16() else {
        return false;
    };
    if image_path.len() < PREFIX.len() {
        return false;
    }
    PREFIX.iter().enumerate().all(|(idx, &expected)| {
        let ch = image_path[idx];
        let norm = if ch == u16::from(b'/') {
            b'\\'
        } else if ch <= 0x7F {
            u8::try_from(ch).unwrap_or(0).to_ascii_lowercase()
        } else {
            return false;
        };
        norm == expected
    })
}

/// SocketOverlappedLayout - Layout ABI `OVERLAPPED` Windows x64 (32 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SocketOverlappedLayout {
    pub(super) internal: u64,
    pub(super) internal_high: u64,
    pub(super) offset_low: u32,
    pub(super) offset_high: u32,
    pub(super) h_event: u64,
}
const _: () = assert!(core::mem::size_of::<SocketOverlappedLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(SocketOverlappedLayout, h_event) == 24);
pub(super) const WIN_POLLERR: i16 = 0x0001;
pub(super) const WIN_POLLHUP: i16 = 0x0002;
pub(super) const WIN_POLLNVAL: i16 = 0x0004;
pub(super) const WIN_POLLWRNORM: i16 = 0x0010;
pub(super) const WIN_POLLRDNORM: i16 = 0x0100;
pub(super) const WIN_POLLRDBAND: i16 = 0x0200;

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

pub(super) struct SocketCancelState {
    pub(super) closed: AtomicBool,
    pub(super) cancel_fd: FileDescriptor,
}

impl Drop for SocketCancelState {
    fn drop(&mut self) {
        if self.cancel_fd.as_raw() >= 0 {
            let _ = sys_close(self.cancel_fd);
        }
    }
}

pub(super) struct SocketMeta {
    pub(super) fd: i32,
    pub(super) proto: SocketProtocol,
    pub(super) peer_ip: IpKind,
    pub(super) connect_started: bool,
    pub(super) connected: bool,
    pub(super) listening: bool,
    pub(super) nonblocking: bool,
    pub(super) event_mask: i32,
    pub(super) rcvtimeo_ms: u32,
    pub(super) sndtimeo_ms: u32,
    pub(super) cancel: Arc<SocketCancelState>,
}

pub(super) static BLOCK_FIRST_REQ_ENABLED: AtomicBool = AtomicBool::new(false);
pub(super) static FIRST_REQUEST_GATE: FirstRequestGate = FirstRequestGate::new();
pub(super) static LAST_WSA_ERROR: AtomicI32 = AtomicI32::new(0);
pub(super) static SOCKET_TABLE: FutexLock<Vec<SocketMeta>> = FutexLock::new(Vec::new());
pub(super) static DNS_RESOLVER: FutexLock<Option<&'static dyn DnsResolver>> = FutexLock::new(None);
pub(super) static STATIC_NTOA_BUF: FutexLock<[u8; 32]> = FutexLock::new([0u8; 32]);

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

pub(super) fn errno_to_wsa(err: Errno) -> i32 {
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

pub(super) fn classify_raw_sockaddr(addr: *const u8, addr_len: i32) -> IpKind {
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

pub(super) fn record_socket(fd: i32, sock_type: i32) {
    let proto = match sock_type & 0xF {
        SOCK_STREAM => SocketProtocol::StreamTcp,
        SOCK_DGRAM => SocketProtocol::DatagramUdp,
        _ => SocketProtocol::Other,
    };
    let cancel_fd = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC)
        .unwrap_or_else(|_| FileDescriptor::from_raw(-1));
    let cancel = Arc::new(SocketCancelState {
        closed: AtomicBool::new(false),
        cancel_fd,
    });
    let mut tbl = SOCKET_TABLE.lock();
    tbl.retain(|m| m.fd != fd);
    tbl.push(SocketMeta {
        fd,
        proto,
        peer_ip: IpKind::NonLoopback,
        connect_started: false,
        connected: false,
        listening: false,
        nonblocking: false,
        event_mask: 0,
        rcvtimeo_ms: 0,
        sndtimeo_ms: 0,
        cancel,
    });
}

pub(super) fn take_socket_meta(fd: i32) -> Option<SocketMeta> {
    let mut tbl = SOCKET_TABLE.lock();
    let idx = tbl.iter().position(|m| m.fd == fd)?;
    Some(tbl.swap_remove(idx))
}

pub(super) fn set_socket_nonblocking(fd: i32, nonblocking: bool) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(m) = tbl.iter_mut().find(|m| m.fd == fd) {
        m.nonblocking = nonblocking;
    }
}

pub(super) fn set_socket_event_mask(fd: i32, mask: i32) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(m) = tbl.iter_mut().find(|m| m.fd == fd) {
        m.event_mask = mask;
    }
}

pub(super) fn get_socket_event_mask(fd: i32) -> i32 {
    SOCKET_TABLE
        .lock()
        .iter()
        .find(|m| m.fd == fd)
        .map_or(0, |m| m.event_mask)
}

pub(super) fn set_socket_timeout(fd: i32, is_recv: bool, ms: u32) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(m) = tbl.iter_mut().find(|m| m.fd == fd) {
        if is_recv {
            m.rcvtimeo_ms = ms;
        } else {
            m.sndtimeo_ms = ms;
        }
    }
}

pub(super) fn get_socket_timeout(fd: i32, is_recv: bool) -> Option<u32> {
    let tbl = SOCKET_TABLE.lock();
    tbl.iter()
        .find(|m| m.fd == fd)
        .map(|m| if is_recv { m.rcvtimeo_ms } else { m.sndtimeo_ms })
}

pub(super) struct SocketSnapshot {
    pub(super) proto: SocketProtocol,
    pub(super) peer_ip: IpKind,
    pub(super) connect_started: bool,
    pub(super) connected: bool,
    pub(super) listening: bool,
    pub(super) nonblocking: bool,
    pub(super) rcvtimeo_ms: u32,
    pub(super) sndtimeo_ms: u32,
    pub(super) cancel: Arc<SocketCancelState>,
}

pub(super) fn snapshot_socket_meta(fd: i32) -> Option<SocketSnapshot> {
    let tbl = SOCKET_TABLE.lock();
    tbl.iter().find(|m| m.fd == fd).map(|m| SocketSnapshot {
        proto: m.proto,
        peer_ip: m.peer_ip,
        connect_started: m.connect_started,
        connected: m.connected,
        listening: m.listening,
        nonblocking: m.nonblocking,
        rcvtimeo_ms: m.rcvtimeo_ms,
        sndtimeo_ms: m.sndtimeo_ms,
        cancel: Arc::clone(&m.cancel),
    })
}

pub(super) fn mark_socket_connect_started(fd: i32) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(m) = tbl.iter_mut().find(|m| m.fd == fd) {
        m.connect_started = true;
    }
}

pub(super) fn mark_socket_connected(fd: i32) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(m) = tbl.iter_mut().find(|m| m.fd == fd) {
        m.connect_started = true;
        m.connected = true;
    }
}

pub(super) fn mark_socket_listening(fd: i32) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(m) = tbl.iter_mut().find(|m| m.fd == fd) {
        m.listening = true;
    }
}

pub(super) fn is_socket_connect_started(fd: i32) -> bool {
    let tbl = SOCKET_TABLE.lock();
    tbl.iter().find(|m| m.fd == fd).is_some_and(|m| m.connect_started)
}

pub(super) fn update_socket_peer(fd: i32, ip: IpKind) {
    let mut tbl = SOCKET_TABLE.lock();
    if let Some(meta) = tbl.iter_mut().find(|m| m.fd == fd) {
        meta.peer_ip = ip;
    }
}

pub(super) fn lookup_socket_meta(fd: i32) -> Option<(SocketProtocol, IpKind)> {
    let tbl = SOCKET_TABLE.lock();
    tbl.iter()
        .find(|m| m.fd == fd)
        .map(|m| (m.proto, m.peer_ip))
}

pub(super) fn translate_win_sockaddr_to_linux(addr: *const u8, addr_len: i32, out: &mut [u8; 28]) -> (*const u8, u32) {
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

pub(super) fn map_sockopt_to_linux(level: i32, optname: i32) -> (i32, i32) {
    match level {
        0xFFFF => {
            let mapped = match optname {
                0x0004 => 2,  // SO_REUSEADDR
                0x0008 => 9,  // SO_KEEPALIVE
                0x0020 => 6,  // SO_BROADCAST
                0x0080 => 13, // SO_LINGER
                0x1001 => 7,  // SO_SNDBUF
                0x1002 => 8,  // SO_RCVBUF
                0x1005 => 21, // SO_SNDTIMEO
                0x1006 => 20, // SO_RCVTIMEO
                0x1007 => 4,  // SO_ERROR
                0x1008 => 3,  // SO_TYPE
                other => other,
            };
            (1, mapped) // SOL_SOCKET = 1 di Linux
        }
        41 => {
            let mapped = match optname {
                27 => 26, // IPV6_V6ONLY
                other => other,
            };
            (41, mapped)
        }
        6 => {
            let mapped = match optname {
                1 => 1,  // TCP_NODELAY
                3 => 4,  // TCP_KEEPIDLE
                16 => 6, // TCP_KEEPCNT
                17 => 5, // TCP_KEEPINTVL
                other => other,
            };
            (6, mapped)
        }
        0 => {
            let mapped = match optname {
                3 => 1,   // IP_TOS
                4 => 2,   // IP_TTL
                10 => 33, // IP_MULTICAST_TTL
                11 => 34, // IP_MULTICAST_LOOP
                other => other,
            };
            (0, mapped)
        }
        _ => (level, optname),
    }
}


pub(super) const LINUX_FIONREAD: u64 = 0x541B;
pub(super) const POLLIN: i16 = 0x0001;
pub(super) const POLLOUT: i16 = 0x0004;
pub(super) const POLLERR: i16 = 0x0008;
pub(super) const POLLHUP: i16 = 0x0010;
pub(super) const POLLNVAL: i16 = 0x0020;
pub(super) const FD_READ: i32 = 0x01;
pub(super) const FD_WRITE: i32 = 0x02;
pub(super) const FD_CONNECT: i32 = 0x10;
pub(super) const FD_CLOSE: i32 = 0x20;
pub(super) const WSA_WAIT_TIMEOUT: u32 = 258;
pub(super) const WSA_WAIT_FAILED: u32 = u32::MAX;
pub(super) const WSA_INFINITE: u32 = u32::MAX;
pub(super) const FD_SET_MAX: usize = 64;

#[derive(Clone, Copy)]
pub(super) struct EventSelectBinding {
    pub(super) owner_device_fd: i32,
    pub(super) event_handle: u64,
    pub(super) event_obj: Option<NtSyncObjectId>,
    pub(super) fd: i32,
    pub(super) network_events: i32,
    pub(super) connect_reported: bool,
    pub(super) signaled: bool,
}

pub(super) static EVENT_SELECT_TABLE: FutexLock<Vec<EventSelectBinding>> = FutexLock::new(Vec::new());

define_traced_stub!(ws2_stub_send_disc, "ws2_32.dll", "WSASendDisconnect", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_gethostbyaddr, "ws2_32.dll", "gethostbyaddr", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getservbyname, "ws2_32.dll", "getservbyname", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_getservbyport, "ws2_32.dll", "getservbyport", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_async_host, "ws2_32.dll", "WSAAsyncGetHostByName", StubReturnKind::Zero);
define_traced_stub!(ws2_stub_cancel_async, "ws2_32.dll", "WSACancelAsyncRequest", StubReturnKind::Zero);


/// resolve_ws2_32_symbol - Resolver modul builtin `ws2_32.dll` (nama + 35 ordinal BSD).
pub fn resolve_ws2_32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name(name) => match name {
            "accept" => (ws2_accept as *const ()).addr(),
            "bind" => (ws2_bind as *const ()).addr(),
            "closesocket" => (ws2_closesocket as *const ()).addr(),
            "connect" => (ws2_connect as *const ()).addr(),
            "getpeername" => (ws2_getpeername as *const ()).addr(),
            "getsockname" => (ws2_getsockname as *const ()).addr(),
            "getsockopt" => (ws2_getsockopt as *const ()).addr(),
            "htonl" => (ws2_htonl as *const ()).addr(),
            "htons" => (ws2_htons as *const ()).addr(),
            "ioctlsocket" => (ws2_ioctlsocket as *const ()).addr(),
            "inet_addr" => (ws2_inet_addr as *const ()).addr(),
            "inet_ntoa" => (ws2_inet_ntoa as *const ()).addr(),
            "listen" => (ws2_listen as *const ()).addr(),
            "ntohl" => (ws2_ntohl as *const ()).addr(),
            "ntohs" => (ws2_ntohs as *const ()).addr(),
            "recv" => (ws2_recv as *const ()).addr(),
            "recvfrom" => (ws2_recvfrom as *const ()).addr(),
            "select" => (ws2_select as *const ()).addr(),
            "send" => (ws2_send as *const ()).addr(),
            "sendto" => (ws2_sendto as *const ()).addr(),
            "setsockopt" => (ws2_setsockopt as *const ()).addr(),
            "shutdown" => (ws2_shutdown as *const ()).addr(),
            "socket" => (ws2_socket as *const ()).addr(),
            "gethostbyaddr" => (ws2_stub_gethostbyaddr as *const ()).addr(),
            "gethostbyname" => (ws2_gethostbyname as *const ()).addr(),
            "getprotobyname" => (ws2_getprotobyname as *const ()).addr(),
            "getservbyname" => (ws2_stub_getservbyname as *const ()).addr(),
            "getservbyport" => (ws2_stub_getservbyport as *const ()).addr(),
            "gethostname" => (ws2_gethostname as *const ()).addr(),
            "WSAAsyncGetHostByName" => (ws2_stub_async_host as *const ()).addr(),
            "WSACancelAsyncRequest" => (ws2_stub_cancel_async as *const ()).addr(),
            "WSAGetLastError" => (ws2_get_last_error as *const ()).addr(),
            "WSASetLastError" => (ws2_set_last_error as *const ()).addr(),
            "WSAStartup" => (ws2_startup as *const ()).addr(),
            "WSACleanup" => (ws2_cleanup as *const ()).addr(),
            "__WSAFDIsSet" => (ws2_fd_isset as *const ()).addr(),
            "WSAAccept" => (ws2_wsa_accept as *const ()).addr(),
            "WSACloseEvent" => (ws2_close_event as *const ()).addr(),
            "WSAConnect" => (ws2_wsa_connect as *const ()).addr(),
            "WSACreateEvent" => (ws2_create_event as *const ()).addr(),
            "WSAEnumNetworkEvents" => (ws2_enum_network_events as *const ()).addr(),
            "WSAEventSelect" => (ws2_event_select as *const ()).addr(),
            "WSAIoctl" => (ws2_wsa_ioctl as *const ()).addr(),
            "WSAPoll" => (ws2_wsa_poll as *const ()).addr(),
            "WSARecv" => (ws2_wsa_recv as *const ()).addr(),
            "WSAResetEvent" => (ws2_reset_event as *const ()).addr(),
            "WSASend" => (ws2_wsa_send as *const ()).addr(),
            "WSASendDisconnect" => (ws2_stub_send_disc as *const ()).addr(),
            "WSASocketW" => (ws2_socket_w as *const ()).addr(),
            "WSASocketA" => (ws2_wsa_socket_a as *const ()).addr(),
            "WSAWaitForMultipleEvents" => (ws2_wait_for_multiple_events as *const ()).addr(),
            "freeaddrinfo" => (ws2_freeaddrinfo as *const ()).addr(),
            "getaddrinfo" => (ws2_getaddrinfo as *const ()).addr(),
            "getnameinfo" => (ws2_getnameinfo as *const ()).addr(),
            "inet_ntop" => (ws2_inet_ntop as *const ()).addr(),
            "inet_pton" => (ws2_inet_pton as *const ()).addr(),
            _ => {
                return crate::win32::kernel32::ext_a::resolve_ws2_32_compat_symbol(name)
                    .or_else(|| resolve_ws2_32_ext_symbol(name));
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
            53 => (ws2_getprotobyname as *const ()).addr(),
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



extern "win64" fn ws2_wsa_set_event(event: u64) -> i32 {
    crate::win32::kernel32::win64_set_event(event)
}

/// ProtoEntLayout - Representasi ABI `struct protoent` Windows x64 (24 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProtoEntLayout {
    /// Nama resmi protokol null-terminated ASCII.
    pub p_name: *const u8,
    /// Array pointer alias null-terminated.
    pub p_aliases: *const *const u8,
    /// Nomor protokol IANA (`IP=0`, `ICMP=1`, `TCP=6`, `UDP=17`).
    pub p_proto: i16,
    /// Padding penyelarasan 8-byte.
    pub _pad: [u16; 3],
}

const _: () = assert!(core::mem::size_of::<ProtoEntLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(ProtoEntLayout, p_aliases) == 8);
const _: () = assert!(core::mem::offset_of!(ProtoEntLayout, p_proto) == 16);

#[repr(transparent)]
struct StaticProtoEnt(ProtoEntLayout);
// SAFETY: Seluruh pointer di dalam `StaticProtoEnt` menunjuk string/array statis immutable.
unsafe impl Sync for StaticProtoEnt {}

#[repr(transparent)]
struct StaticAliasList([*const u8; 1]);
// SAFETY: Daftar alias hanya berisi pointer null statis immutable.
unsafe impl Sync for StaticAliasList {}

static EMPTY_ALIASES: StaticAliasList = StaticAliasList([core::ptr::null()]);
static PROTO_IP: StaticProtoEnt = StaticProtoEnt(ProtoEntLayout {
    p_name: c"ip".as_ptr().cast::<u8>(),
    p_aliases: EMPTY_ALIASES.0.as_ptr(),
    p_proto: 0,
    _pad: [0; 3],
});
static PROTO_ICMP: StaticProtoEnt = StaticProtoEnt(ProtoEntLayout {
    p_name: c"icmp".as_ptr().cast::<u8>(),
    p_aliases: EMPTY_ALIASES.0.as_ptr(),
    p_proto: 1,
    _pad: [0; 3],
});
static PROTO_TCP: StaticProtoEnt = StaticProtoEnt(ProtoEntLayout {
    p_name: c"tcp".as_ptr().cast::<u8>(),
    p_aliases: EMPTY_ALIASES.0.as_ptr(),
    p_proto: 6,
    _pad: [0; 3],
});
static PROTO_UDP: StaticProtoEnt = StaticProtoEnt(ProtoEntLayout {
    p_name: c"udp".as_ptr().cast::<u8>(),
    p_aliases: EMPTY_ALIASES.0.as_ptr(),
    p_proto: 17,
    _pad: [0; 3],
});

/// ws2_getprotobyname - Implementasi ordinal `#53` (`getprotobyname`) berbasis tabel statis immutable.
pub(super) extern "win64" fn ws2_getprotobyname(name: *const u8) -> *const ProtoEntLayout {
    if name.is_null() {
        LAST_WSA_ERROR.store(11001, Ordering::Release); // WSAHOST_NOT_FOUND
        return core::ptr::null();
    }
    let mut buf = [0u8; 16];
    let mut len = 0usize;
    while len < buf.len() {
        // SAFETY: Membaca string ASCII null-terminated dari `name` (dibatasi 16 byte).
        let b = unsafe { name.add(len).read_unaligned() };
        if b == 0 {
            break;
        }
        buf[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let entry = match &buf[..len] {
        b"ip" => &PROTO_IP.0,
        b"icmp" => &PROTO_ICMP.0,
        b"tcp" => &PROTO_TCP.0,
        b"udp" => &PROTO_UDP.0,
        _ => {
            LAST_WSA_ERROR.store(11001, Ordering::Release); // WSAHOST_NOT_FOUND
            return core::ptr::null();
        }
    };
    core::ptr::from_ref(entry)
}

/// ws2_wsa_socket_a - Wrapper ANSI `WSASocketA` yang mendelegasikan pembuatan socket ke `ws2_socket_w`.
pub(super) extern "win64" fn ws2_wsa_socket_a(
    af: i32,
    sock_type: i32,
    protocol: i32,
    _protocol_info: *const u8,
    group: u32,
    flags: u32,
) -> u64 {
    ws2_socket_w(af, sock_type, protocol, 0, group, flags)
}

// --- `ws2_32.dll` (+9 bernama, +0 ordinal) ---
define_traced_stub!(ws2_ext_088, "ws2_32.dll", "WSADuplicateSocketW", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_089, "ws2_32.dll", "WSAEnumNameSpaceProvidersW", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_090, "ws2_32.dll", "WSALookupServiceBeginW", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_091, "ws2_32.dll", "WSALookupServiceEnd", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_092, "ws2_32.dll", "WSALookupServiceNextW", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_093, "ws2_32.dll", "WSASetServiceW", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_094, "ws2_32.dll", "WSCEnumProtocols", StubReturnKind::SocketError(120u32));
define_traced_stub!(ws2_ext_095, "ws2_32.dll", "WSCGetProviderPath", StubReturnKind::SocketError(120u32));

/// resolve_ws2_32_ext_symbol - Resolver perluasan `ws2_32.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `ws2_32.dll`.
pub fn resolve_ws2_32_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "WSADuplicateSocketW" => (ws2_ext_088 as *const ()).addr(),
        "WSAEnumNameSpaceProvidersW" => (ws2_ext_089 as *const ()).addr(),
        "WSALookupServiceBeginW" => (ws2_ext_090 as *const ()).addr(),
        "WSALookupServiceEnd" => (ws2_ext_091 as *const ()).addr(),
        "WSALookupServiceNextW" => (ws2_ext_092 as *const ()).addr(),
        "WSASetEvent" => (ws2_wsa_set_event as *const ()).addr(),
        "WSASetServiceW" => (ws2_ext_093 as *const ()).addr(),
        "WSCEnumProtocols" => (ws2_ext_094 as *const ()).addr(),
        "WSCGetProviderPath" => (ws2_ext_095 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

