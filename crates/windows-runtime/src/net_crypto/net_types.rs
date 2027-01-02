// Copyright (c) budicuy by dolphin developer 2026
//! Tipe jaringan Miri-pure, klasifikasi loopback/non-loopback, dan gerbang `BLOCK_FIRST_REQ`.

use core::sync::atomic::{AtomicBool, Ordering};

/// Kode error WinSock `WSAECONNREFUSED` (`10061`).
pub const WSAECONNREFUSED: i32 = 10061;
/// Kode error WinSock `WSAEWOULDBLOCK` (`10035`).
pub const WSAEWOULDBLOCK: i32 = 10035;
/// Kode error WinSock `WSAEINVAL` (`10022`).
pub const WSAEINVAL: i32 = 10022;
/// Kode error WinSock `WSAENOTSOCK` (`10038`).
pub const WSAENOTSOCK: i32 = 10038;
/// Nilai kembalian kegagalan WinSock (`SOCKET_ERROR = -1`).
pub const SOCKET_ERROR: i32 = -1;

/// IpKind - Klasifikasi alamat tujuan untuk aturan opt-in `BLOCK_FIRST_REQ=1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpKind {
    /// Alamat loopback (`127.0.0.0/8`, `::1`, atau IPv4-mapped `::ffff:127.0.0.0/104`).
    Loopback,
    /// Alamat di luar loopback.
    NonLoopback,
}

/// SocketProtocol - Jenis transport socket untuk memisahkan TCP vs UDP/DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketProtocol {
    /// Socket aliran TCP (`SOCK_STREAM`).
    StreamTcp,
    /// Socket datagram UDP (`SOCK_DGRAM`).
    DatagramUdp,
    /// Protokol lain (mis. raw socket).
    Other,
}

/// classify_sockaddr_ipv4 - Mengklasifikasikan alamat IPv4 4-byte sebagai loopback atau bukan.
pub const fn classify_sockaddr_ipv4(octets: [u8; 4]) -> IpKind {
    if octets[0] == 127 {
        IpKind::Loopback
    } else {
        IpKind::NonLoopback
    }
}

/// classify_sockaddr_ipv6 - Mengklasifikasikan alamat IPv6 16-byte (termasuk `::ffff:127.x.x.x`).
pub const fn classify_sockaddr_ipv6(bytes: [u8; 16]) -> IpKind {
    let is_loopback_v6 = bytes[0] == 0
        && bytes[1] == 0
        && bytes[2] == 0
        && bytes[3] == 0
        && bytes[4] == 0
        && bytes[5] == 0
        && bytes[6] == 0
        && bytes[7] == 0
        && bytes[8] == 0
        && bytes[9] == 0
        && bytes[10] == 0
        && bytes[11] == 0
        && bytes[12] == 0
        && bytes[13] == 0
        && bytes[14] == 0
        && bytes[15] == 1;
    let is_v4_mapped_loopback = bytes[0] == 0
        && bytes[1] == 0
        && bytes[2] == 0
        && bytes[3] == 0
        && bytes[4] == 0
        && bytes[5] == 0
        && bytes[6] == 0
        && bytes[7] == 0
        && bytes[8] == 0
        && bytes[9] == 0
        && bytes[10] == 0xFF
        && bytes[11] == 0xFF
        && bytes[12] == 127;
    if is_loopback_v6 || is_v4_mapped_loopback {
        IpKind::Loopback
    } else {
        IpKind::NonLoopback
    }
}

/// FirstRequestGate - Gerbang atomik satu kali untuk flag opt-in `BLOCK_FIRST_REQ=1` (keputusan 2A).
pub struct FirstRequestGate {
    connect_blocked: AtomicBool,
    send_blocked: AtomicBool,
}

impl Default for FirstRequestGate {
    fn default() -> Self {
        Self::new()
    }
}

impl FirstRequestGate {
    /// new - Membuat gerbang dengan kedua slot belum terpakai.
    pub const fn new() -> Self {
        Self {
            connect_blocked: AtomicBool::new(false),
            send_blocked: AtomicBool::new(false),
        }
    }

    /// reset - Mengatur ulang kedua flag (untuk isolasi unit test).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn reset(&self) {
        self.connect_blocked.store(false, Ordering::Release);
        self.send_blocked.store(false, Ordering::Release);
    }

    /// is_connect_blocked - Mengembalikan `true` bila blokir `connect` satu kali sudah terpakai.
    pub fn is_connect_blocked(&self) -> bool {
        self.connect_blocked.load(Ordering::Acquire)
    }

    /// should_block_connect - Memeriksa apakah panggilan `connect`/`WSAConnect` ini wajib ditolak.
    pub fn should_block_connect(&self, enabled: bool, proto: SocketProtocol, ip: IpKind) -> bool {
        if !enabled || proto != SocketProtocol::StreamTcp || ip != IpKind::NonLoopback {
            return false;
        }
        !self.connect_blocked.swap(true, Ordering::AcqRel)
    }

    /// should_block_send - Memeriksa apakah panggilan `send`/`WSASend` ini wajib ditolak.
    pub fn should_block_send(&self, enabled: bool, proto: SocketProtocol, ip: IpKind) -> bool {
        if !enabled || proto != SocketProtocol::StreamTcp || ip != IpKind::NonLoopback {
            return false;
        }
        !self.send_blocked.swap(true, Ordering::AcqRel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_request_gate_ignores_loopback_and_udp_then_blocks_non_loopback_tcp_once() {
        assert_eq!(classify_sockaddr_ipv4([127, 0, 0, 1]), IpKind::Loopback);
        assert_eq!(classify_sockaddr_ipv4([127, 5, 6, 7]), IpKind::Loopback);
        assert_eq!(classify_sockaddr_ipv4([192, 0, 2, 1]), IpKind::NonLoopback);
        assert_eq!(
            classify_sockaddr_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            IpKind::Loopback
        );
        assert_eq!(
            classify_sockaddr_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]),
            IpKind::Loopback
        );
        assert_eq!(
            classify_sockaddr_ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            IpKind::NonLoopback
        );

        let gate = FirstRequestGate::new();
        assert!(!gate.should_block_connect(false, SocketProtocol::StreamTcp, IpKind::NonLoopback));
        assert!(!gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::Loopback));
        assert!(!gate.should_block_connect(true, SocketProtocol::DatagramUdp, IpKind::NonLoopback));
        assert!(gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
        assert!(!gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));

        assert!(!gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::Loopback));
        assert!(!gate.should_block_send(true, SocketProtocol::DatagramUdp, IpKind::NonLoopback));
        assert!(gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
        assert!(!gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));

        assert!(gate.is_connect_blocked());
        gate.reset();
        assert!(!gate.is_connect_blocked());
        assert!(gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
        assert!(gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
    }
}
