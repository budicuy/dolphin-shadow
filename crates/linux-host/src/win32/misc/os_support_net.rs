// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `iphlpapi.dll` dan `wldap32.dll` (adapter jaringan & DNS host).

use super::os_support::SockAddrInLayout;
use crate::define_stub_resolver;
use crate::debug::stub_log::StubReturnKind;

/// IpAdapterUnicastAddressLayout - Layout ABI `IP_ADAPTER_UNICAST_ADDRESS_LH` Win64 (64 byte).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct IpAdapterUnicastAddressLayout {
    length: u32,
    flags: u32,
    next: u64,
    // `SOCKET_ADDRESS` Win64 berukuran 16 byte (`align(8)`): `lpSockaddr` (8B) + `iSockaddrLength` (4B) + 4B padding.
    sockaddr_ptr: u64,
    sockaddr_len: i32,
    address_pad: u32,
    pub(crate) prefix_origin: u32,
    suffix_origin: u32,
    dad_state: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    pub(crate) on_link_prefix_length: u8,
    padding0: [u8; 7],
}

const _: () = assert!(core::mem::size_of::<IpAdapterUnicastAddressLayout>() == 64);
const _: () = assert!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, sockaddr_ptr) == 0x10);
const _: () = assert!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, prefix_origin) == 0x20);
const _: () =
    assert!(core::mem::offset_of!(IpAdapterUnicastAddressLayout, on_link_prefix_length) == 0x38);

fn parse_ipv4_octets(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.trim().split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn read_system_dns_ipv4() -> [u8; 4] {
    let Ok(fd) = crate::platform::syscall::sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        b"/etc/resolv.conf\0",
        crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
        0,
    ) else {
        return [127, 0, 0, 1];
    };
    let mut buf = [0u8; 512];
    let n = crate::platform::syscall::sys_read(fd, &mut buf).unwrap_or(0);
    let _ = crate::platform::syscall::sys_close(fd);
    if let Ok(text) = core::str::from_utf8(&buf[..n]) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(ip) = parse_ipv4_octets(rest)
            {
                return ip;
            }
        }
    }
    [127, 0, 0, 1]
}

extern "win64" fn iphlpapi_get_adapters_addresses(
    _family: u32,
    _flags: u32,
    _reserved: u64,
    adapter_addresses: *mut u8,
    size_pointer: *mut u32,
) -> u32 {
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const ADAPTER_HDR_SIZE: usize = 448;
    const UNICAST_OFF: usize = ADAPTER_HDR_SIZE;
    const SOCKADDR_OFF: usize = UNICAST_OFF + core::mem::size_of::<IpAdapterUnicastAddressLayout>();
    const NAME_OFF: usize = SOCKADDR_OFF + core::mem::size_of::<SockAddrInLayout>();
    const FRIENDLY_OFF: usize = NAME_OFF + 16;
    const DNS_OFF: usize = FRIENDLY_OFF + 32;
    const DNS_SOCKADDR_OFF: usize = DNS_OFF + 32;
    const DNS_SUFFIX_OFF: usize = DNS_SOCKADDR_OFF + core::mem::size_of::<SockAddrInLayout>();
    const TOTAL_NEEDED: usize = DNS_SUFFIX_OFF + 4;

    if size_pointer.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let needed_u32 = u32::try_from(TOTAL_NEEDED).unwrap_or(576);
    // SAFETY: `size_pointer` diverifikasi non-null dan readable 4 byte.
    let cap = unsafe { size_pointer.read_unaligned() };
    if adapter_addresses.is_null() || cap < needed_u32 {
        // SAFETY: `size_pointer` diverifikasi non-null dan writable 4 byte.
        unsafe { size_pointer.write_unaligned(needed_u32) };
        return ERROR_BUFFER_OVERFLOW;
    }
    let base_addr = u64::try_from(adapter_addresses.addr()).unwrap_or(0);
    let unicast_addr = base_addr.saturating_add(u64::try_from(UNICAST_OFF).unwrap_or(448));
    let sockaddr_addr = base_addr.saturating_add(u64::try_from(SOCKADDR_OFF).unwrap_or(512));
    let name_addr = base_addr.saturating_add(u64::try_from(NAME_OFF).unwrap_or(528));
    let friendly_addr = base_addr.saturating_add(u64::try_from(FRIENDLY_OFF).unwrap_or(544));
    let dns_addr = base_addr.saturating_add(u64::try_from(DNS_OFF).unwrap_or(576));
    let dns_sockaddr_addr = base_addr.saturating_add(u64::try_from(DNS_SOCKADDR_OFF).unwrap_or(608));
    let dns_suffix_addr = base_addr.saturating_add(u64::try_from(DNS_SUFFIX_OFF).unwrap_or(624));

    // SAFETY: `cap >= TOTAL_NEEDED` menjamin `adapter_addresses` writable sepanjang `TOTAL_NEEDED` byte.
    unsafe {
        core::ptr::write_bytes(adapter_addresses, 0, TOTAL_NEEDED);
        // `IP_ADAPTER_ADDRESSES_LH` field ABI x64:
        // +0x00 Length = 448, +0x04 IfIndex = 1, +0x10 AdapterName, +0x18 FirstUnicastAddress,
        // +0x40 Description, +0x48 FriendlyName, +0x50 PhysicalAddress[6], +0x58 PhysicalAddressLength = 6,
        // +0x60 Mtu = 1500, +0x64 IfType = 6 (Ethernet), +0x68 OperStatus = 1 (IfOperStatusUp),
        // juga tulis +0x64/+0x68 dengan tepat:
        // Verifikasi offset standar Windows x64 `IP_ADAPTER_ADDRESSES_LH`:
        // +0x00 Length(4), +0x04 IfIndex(4), +0x08 Next(8), +0x10 AdapterName(8), +0x18 FirstUnicastAddress(8),
        // +0x20 FirstAnycast(8), +0x28 FirstMulticast(8), +0x30 FirstDnsServer(8), +0x38 DnsSuffix(8),
        // +0x40 Description(8), +0x48 FriendlyName(8), +0x50 PhysicalAddress[8], +0x58 PhysicalAddressLength(4),
        // +0x5C Flags(4), +0x60 Mtu(4), +0x64 OperStatus? (IfType=+0x64, OperStatus=+0x68; beberapa SDK memetakan +0x64=IfType/OperStatus).
        adapter_addresses
            .cast::<u32>()
            .write_unaligned(u32::try_from(ADAPTER_HDR_SIZE).unwrap_or(448));
        adapter_addresses.add(4).cast::<u32>().write_unaligned(1); // IfIndex
        adapter_addresses.add(16).cast::<u64>().write_unaligned(name_addr); // AdapterName
        adapter_addresses.add(24).cast::<u64>().write_unaligned(unicast_addr); // FirstUnicastAddress
        adapter_addresses.add(48).cast::<u64>().write_unaligned(dns_addr); // FirstDnsServerAddress
        adapter_addresses.add(56).cast::<u64>().write_unaligned(dns_suffix_addr); // DnsSuffix (L"")
        adapter_addresses.add(64).cast::<u64>().write_unaligned(friendly_addr); // Description
        adapter_addresses.add(72).cast::<u64>().write_unaligned(friendly_addr); // FriendlyName
        let mac: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        core::ptr::copy_nonoverlapping(mac.as_ptr(), adapter_addresses.add(80), mac.len());
        adapter_addresses.add(88).cast::<u32>().write_unaligned(6); // PhysicalAddressLength
        adapter_addresses.add(96).cast::<u32>().write_unaligned(1500); // Mtu
        adapter_addresses.add(100).cast::<u32>().write_unaligned(6); // IfType = IF_TYPE_ETHERNET_CSMACD
        adapter_addresses.add(104).cast::<u32>().write_unaligned(1); // OperStatus = IfOperStatusUp

        let unicast = IpAdapterUnicastAddressLayout {
            length: u32::try_from(core::mem::size_of::<IpAdapterUnicastAddressLayout>()).unwrap_or(64),
            flags: 0,
            next: 0,
            sockaddr_ptr: sockaddr_addr,
            sockaddr_len: 16,
            address_pad: 0,
            prefix_origin: 1,
            suffix_origin: 1,
            dad_state: 4, // IpDadStatePreferred
            valid_lifetime: 0xFFFF_FFFF,
            preferred_lifetime: 0xFFFF_FFFF,
            lease_lifetime: 0xFFFF_FFFF,
            on_link_prefix_length: 8,
            padding0: [0; 7],
        };
        adapter_addresses
            .add(UNICAST_OFF)
            .cast::<IpAdapterUnicastAddressLayout>()
            .write_unaligned(unicast);

        let sockaddr = SockAddrInLayout {
            sin_family: 2, // AF_INET
            sin_port: 0,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        adapter_addresses
            .add(SOCKADDR_OFF)
            .cast::<SockAddrInLayout>()
            .write_unaligned(sockaddr);

        // `IP_ADAPTER_DNS_SERVER_ADDRESS_XP` (32 byte): Length(4), Reserved(4), Next(8), lpSockaddr(8), iSockaddrLength(4), Pad(4).
        adapter_addresses.add(DNS_OFF).cast::<u32>().write_unaligned(32);
        adapter_addresses
            .add(DNS_OFF + 16)
            .cast::<u64>()
            .write_unaligned(dns_sockaddr_addr);
        adapter_addresses
            .add(DNS_OFF + 24)
            .cast::<i32>()
            .write_unaligned(16);
        let dns_sockaddr = SockAddrInLayout {
            sin_family: 2, // AF_INET
            sin_port: 0,
            sin_addr: read_system_dns_ipv4(),
            sin_zero: [0; 8],
        };
        adapter_addresses
            .add(DNS_SOCKADDR_OFF)
            .cast::<SockAddrInLayout>()
            .write_unaligned(dns_sockaddr);

        let name_bytes = b"eth0\0";
        core::ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            adapter_addresses.add(NAME_OFF),
            name_bytes.len(),
        );
        let friendly_w: [u16; 9] = [
            u16::from(b'E'),
            u16::from(b't'),
            u16::from(b'h'),
            u16::from(b'e'),
            u16::from(b'r'),
            u16::from(b'n'),
            u16::from(b'e'),
            u16::from(b't'),
            0,
        ];
        for (idx, &ch) in friendly_w.iter().enumerate() {
            adapter_addresses
                .add(FRIENDLY_OFF + idx * 2)
                .cast::<u16>()
                .write_unaligned(ch);
        }
        size_pointer.write_unaligned(needed_u32);
    }
    0 // ERROR_SUCCESS
}

define_stub_resolver! {
    /// resolve_iphlpapi_symbol - Resolver modul builtin `iphlpapi.dll`.
    pub fn resolve_iphlpapi_symbol(lookup: SymbolLookup) for "iphlpapi.dll" {
        custom {
            "GetAdaptersAddresses" => iphlpapi_get_adapters_addresses,
            "IcmpSendEcho2" => iphlp_stub_icmp_send,
        }
        traced {
            "GetAdaptersInfo" => iphlp_stub_info => StubReturnKind::Win32Error(232),
            "GetExtendedTcpTable" => iphlp_stub_tcp => StubReturnKind::Win32Error(120),
            "GetExtendedUdpTable" => iphlp_stub_udp => StubReturnKind::Win32Error(120),
            "GetIfEntry" => iphlp_stub_if_entry => StubReturnKind::Win32Error(120),
            "GetIfTable" => iphlp_stub_if_tbl => StubReturnKind::Win32Error(232),
            "GetInterfaceInfo" => iphlp_stub_iface_info => StubReturnKind::Win32Error(232),
            "GetIpAddrTable" => iphlp_stub_ip_addr => StubReturnKind::Win32Error(232),
            "GetIpForwardTable" => iphlp_stub_ip_fwd => StubReturnKind::Win32Error(232),
            "GetNetworkParams" => iphlp_stub_net_params => StubReturnKind::Win32Error(232),
            "IcmpCloseHandle" => iphlp_stub_icmp_close => StubReturnKind::One,
            "IcmpCreateFile" => iphlp_stub_icmp_create => StubReturnKind::Zero,
            "IcmpSendEcho" => iphlp_stub_icmp_send => StubReturnKind::Zero,
            "SendARP" => iphlp_stub_send_arp => StubReturnKind::Win32Error(120),
        }
        fallback { resolve_iphlpapi_ext_symbol }
    }
}

define_stub_resolver! {
    /// resolve_wldap32_symbol - Resolver modul builtin `wldap32.dll` (29 ordinal terinstrumentasi).
    pub fn resolve_wldap32_symbol(lookup: SymbolLookup) for "wldap32.dll" {
        ordinal {
            14 => ldap_ord_14 => StubReturnKind::Zero,
            22 => ldap_ord_22 => StubReturnKind::Zero,
            26 => ldap_ord_26 => StubReturnKind::Zero,
            27 => ldap_ord_27 => StubReturnKind::Zero,
            30 => ldap_ord_30 => StubReturnKind::Zero,
            32 => ldap_ord_32 => StubReturnKind::Zero,
            33 => ldap_ord_33 => StubReturnKind::Zero,
            35 => ldap_ord_35 => StubReturnKind::Zero,
            41 => ldap_ord_41 => StubReturnKind::Zero,
            45 => ldap_ord_45 => StubReturnKind::Zero,
            46 => ldap_ord_46 => StubReturnKind::Zero,
            50 => ldap_ord_50 => StubReturnKind::Zero,
            60 => ldap_ord_60 => StubReturnKind::Zero,
            79 => ldap_ord_79 => StubReturnKind::Zero,
            117 => ldap_ord_117 => StubReturnKind::Zero,
            127 => ldap_ord_127 => StubReturnKind::Zero,
            133 => ldap_ord_133 => StubReturnKind::Zero,
            142 => ldap_ord_142 => StubReturnKind::Zero,
            143 => ldap_ord_143 => StubReturnKind::Zero,
            145 => ldap_ord_145 => StubReturnKind::Zero,
            147 => ldap_ord_147 => StubReturnKind::Zero,
            167 => ldap_ord_167 => StubReturnKind::Zero,
            200 => ldap_ord_200 => StubReturnKind::Zero,
            208 => ldap_ord_208 => StubReturnKind::Zero,
            211 => ldap_ord_211 => StubReturnKind::Zero,
            216 => ldap_ord_216 => StubReturnKind::Zero,
            217 => ldap_ord_217 => StubReturnKind::Zero,
            219 => ldap_ord_219 => StubReturnKind::Zero,
            301 => ldap_ord_301 => StubReturnKind::Zero,
        }
    }
}

define_stub_resolver! {
    /// resolve_iphlpapi_ext_symbol - Resolver perluasan `iphlpapi.dll` tambahan.
    pub fn resolve_iphlpapi_ext_symbol(name: &str) -> VirtualAddress for "iphlpapi.dll" {
        traced {
            "CancelIPChangeNotify" => iphlpapi_ext_110 => StubReturnKind::Hresult(120u32),
            "FreeMibTable" => iphlpapi_ext_111 => StubReturnKind::Hresult(120u32),
            "GetIfTable2" => iphlpapi_ext_112 => StubReturnKind::Hresult(120u32),
            "IpReleaseAddress" => iphlpapi_ext_113 => StubReturnKind::Hresult(120u32),
            "IpRenewAddress" => iphlpapi_ext_114 => StubReturnKind::Hresult(120u32),
            "NotifyAddrChange" => iphlpapi_ext_115 => StubReturnKind::Hresult(120u32),
        }
    }
}

