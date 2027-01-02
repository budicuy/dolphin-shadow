// Copyright (c) budicuy by dolphin developer 2026
//! Layout ABI `#[repr(C)]`, konstanta protokol/error Winsock2, dan helper translasi alamat/flag murni.

use super::*;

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
pub(super) const WIN_POLLERR: i16 = 0x0001;
pub(super) const WIN_POLLHUP: i16 = 0x0002;
pub(super) const WIN_POLLNVAL: i16 = 0x0004;
pub(super) const WIN_POLLWRNORM: i16 = 0x0010;
pub(super) const WIN_POLLRDNORM: i16 = 0x0100;
pub(super) const WIN_POLLRDBAND: i16 = 0x0200;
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

/// translate_win_msg_flags - Menerjemahkan bitmask `MSG_*` Winsock2 ke flag Linux (`MSG_WAITALL: 0x8 -> 0x100`).
pub(super) fn translate_win_msg_flags(flags: i32) -> i32 {
    const KNOWN_SAME: i32 = 0x0001 | 0x0002 | 0x0004 | MSG_DONTWAIT | MSG_NOSIGNAL;
    let mut out = flags & KNOWN_SAME;
    if (flags & WIN_MSG_WAITALL) != 0 {
        out |= LINUX_MSG_WAITALL;
    }
    out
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
        let ip = unsafe {
            [
                addr.add(4).read(),
                addr.add(5).read(),
                addr.add(6).read(),
                addr.add(7).read(),
            ]
        };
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

pub(super) fn translate_win_sockaddr_to_linux(
    addr: *const u8,
    addr_len: i32,
    out: &mut [u8; 28],
) -> (*const u8, u32) {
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

fn fmt_decimal_u16(mut v: u16, out: &mut [u8], pos: &mut usize) {
    let mut tmp = [0u8; 5];
    let mut len = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while v > 0 && len < 5 {
            tmp[len] = b'0' + u8::try_from(v % 10).unwrap_or(0);
            v /= 10;
            len += 1;
        }
    }
    for i in (0..len).rev() {
        if *pos < out.len() {
            out[*pos] = tmp[i];
            *pos += 1;
        }
    }
}

pub(super) extern "win64" fn ws2_wsa_address_to_string_a(
    addr: *const u8,
    addr_len: u32,
    _proto_info: *const u8,
    out_buf: *mut u8,
    out_len: *mut u32,
) -> i32 {
    if addr.is_null() || out_len.is_null() || addr_len < 8 {
        ws2_set_last_error(10022); // WSAEINVAL
        return -1;
    }
    // SAFETY: `addr` diverifikasi minimal 8 byte.
    let family = unsafe { u16::from_le_bytes([addr.read(), addr.add(1).read()]) };
    let mut formatted = [0u8; 64];
    let mut pos = 0usize;
    if family == AF_INET {
        // SAFETY: `addr_len >= 8`.
        let port = unsafe { u16::from_be_bytes([addr.add(2).read(), addr.add(3).read()]) };
        // SAFETY: `addr_len >= 8` sudah diverifikasi sehingga offset 4..8 berada di dalam `sockaddr_in`.
        let b = unsafe {
            [
                addr.add(4).read(),
                addr.add(5).read(),
                addr.add(6).read(),
                addr.add(7).read(),
            ]
        };
        for (idx, &oct) in b.iter().enumerate() {
            if idx > 0 && pos < formatted.len() {
                formatted[pos] = b'.';
                pos += 1;
            }
            fmt_decimal_u16(u16::from(oct), &mut formatted, &mut pos);
        }
        if port != 0 && pos < formatted.len() {
            formatted[pos] = b':';
            pos += 1;
            fmt_decimal_u16(port, &mut formatted, &mut pos);
        }
    } else if (family == AF_INET6 || family == 23) && addr_len >= 24 {
        let mut v4_mapped = true;
        for i in 0..10usize {
            // SAFETY: `addr_len >= 24` -> offset `8 + i < 18`.
            if unsafe { addr.add(8 + i).read() } != 0 {
                v4_mapped = false;
                break;
            }
        }
        // SAFETY: `addr_len >= 24`.
        let port = unsafe { u16::from_be_bytes([addr.add(2).read(), addr.add(3).read()]) };
        if v4_mapped
            // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
            && unsafe { addr.add(18).read() == 0xFF && addr.add(19).read() == 0xFF }
        {
            formatted[pos] = b':';
            pos += 1;
            formatted[pos] = b':';
            pos += 1;
            for b in b"ffff:" {
                formatted[pos] = *b;
                pos += 1;
            }
            for i in 0..4usize {
                if i > 0 {
                    formatted[pos] = b'.';
                    pos += 1;
                }
                // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                let oct = unsafe { addr.add(20 + i).read() };
                fmt_decimal_u16(u16::from(oct), &mut formatted, &mut pos);
            }
        } else {
            let hex = b"0123456789abcdef";
            if port != 0 {
                formatted[pos] = b'[';
                pos += 1;
            }
            for grp in 0..8usize {
                if grp > 0 {
                    formatted[pos] = b':';
                    pos += 1;
                }
                // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                let hi = unsafe { addr.add(8 + grp * 2).read() };
                // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                let lo = unsafe { addr.add(9 + grp * 2).read() };
                let val = u16::from_be_bytes([hi, lo]);
                let mut started = false;
                for shift in [12, 8, 4, 0] {
                    let nib = usize::from((val >> shift) & 0xF);
                    if nib != 0 || started || shift == 0 {
                        started = true;
                        if pos < formatted.len() {
                            formatted[pos] = hex[nib];
                            pos += 1;
                        }
                    }
                }
            }
            if port != 0 && pos < formatted.len() {
                formatted[pos] = b']';
                pos += 1;
                formatted[pos] = b':';
                pos += 1;
                fmt_decimal_u16(port, &mut formatted, &mut pos);
            }
        }
    } else {
        ws2_set_last_error(10047); // WSAEAFNOSUPPORT
        return -1;
    }
    let needed = u32::try_from(pos + 1).unwrap_or(u32::MAX);
    // SAFETY: `out_len` diverifikasi non-null.
    let provided = unsafe { out_len.read_unaligned() };
    // SAFETY: `out_len` diverifikasi non-null writable 4 byte.
    unsafe { out_len.write_unaligned(needed) };
    if out_buf.is_null() || provided < needed {
        ws2_set_last_error(10014); // WSAEFAULT
        return -1;
    }
    // SAFETY: `provided >= pos + 1`.
    unsafe {
        core::ptr::copy_nonoverlapping(formatted.as_ptr(), out_buf, pos);
        out_buf.add(pos).write(0);
    }
    ws2_set_last_error(0);
    0
}

pub(super) extern "win64" fn ws2_wsa_string_to_address_a(
    addr_str: *const u8,
    family: i32,
    _proto_info: *const u8,
    addr_out: *mut u8,
    addr_len: *mut i32,
) -> i32 {
    if addr_str.is_null() || addr_out.is_null() || addr_len.is_null() {
        ws2_set_last_error(10022);
        return -1;
    }
    if family != i32::from(AF_INET) {
        ws2_set_last_error(10047);
        return -1;
    }
    // SAFETY: `addr_len` non-null.
    let provided = unsafe { addr_len.read_unaligned() };
    if provided < 16 {
        // SAFETY: `addr_len` non-null writable.
        unsafe { addr_len.write_unaligned(16) };
        ws2_set_last_error(10014);
        return -1;
    }
    let mut bytes = [0u8; 64];
    let mut n = 0usize;
    while n < bytes.len() {
        // SAFETY: membaca C-string hingga NUL.
        let b = unsafe { addr_str.add(n).read() };
        if b == 0 {
            break;
        }
        bytes[n] = b;
        n += 1;
    }
    let Ok(s) = core::str::from_utf8(&bytes[..n]) else {
        ws2_set_last_error(10022);
        return -1;
    };
    let (ip_part, port) = match s.split_once(':') {
        Some((ip, p)) => (ip, p.parse::<u16>().unwrap_or(0)),
        None => (s, 0u16),
    };
    let mut octs = [0u8; 4];
    let mut count = 0usize;
    for part in ip_part.split('.') {
        if count >= 4 {
            ws2_set_last_error(10022);
            return -1;
        }
        let Ok(v) = part.parse::<u8>() else {
            ws2_set_last_error(10022);
            return -1;
        };
        octs[count] = v;
        count += 1;
    }
    if count != 4 {
        ws2_set_last_error(10022);
        return -1;
    }
    // SAFETY: `provided >= 16`.
    unsafe {
        core::ptr::write_bytes(addr_out, 0, 16);
        let fam_bytes = AF_INET.to_le_bytes();
        addr_out.write(fam_bytes[0]);
        addr_out.add(1).write(fam_bytes[1]);
        let port_bytes = port.to_be_bytes();
        addr_out.add(2).write(port_bytes[0]);
        addr_out.add(3).write(port_bytes[1]);
        core::ptr::copy_nonoverlapping(octs.as_ptr(), addr_out.add(4), 4);
        addr_len.write_unaligned(16);
    }
    ws2_set_last_error(0);
    0
}

pub(super) extern "win64" fn ws2_inet_ntop_w(
    family: i32,
    p_addr: *const u8,
    dst: *mut u16,
    dst_size: usize,
) -> *const u16 {
    if dst.is_null() || dst_size == 0 {
        return core::ptr::null();
    }
    let mut ascii = [0u8; 64];
    let p = ws2_inet_ntop(
        family,
        p_addr,
        ascii.as_mut_ptr(),
        u64::try_from(ascii.len()).unwrap_or(64),
    );
    if p.is_null() {
        return core::ptr::null();
    }
    let mut i = 0usize;
    while i + 1 < dst_size && i < ascii.len() && ascii[i] != 0 {
        // SAFETY: `i < dst_size`.
        unsafe { dst.add(i).write_unaligned(u16::from(ascii[i])) };
        i += 1;
    }
    // SAFETY: `i < dst_size`.
    unsafe { dst.add(i).write_unaligned(0) };
    dst.cast_const()
}
