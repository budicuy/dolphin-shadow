// Copyright (c) budicuy by dolphin developer 2026
//! DLL pendukung OS: `version`, `setupapi` (base), `normaliz`, `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi`, `wldap32`.

use crate::win32::advapi32::registry_store::*;
pub use crate::win32::handles::{
    BUILTIN_DBGHELP_HANDLE, BUILTIN_IPHLPAPI_HANDLE, BUILTIN_NORMALIZ_HANDLE,
    BUILTIN_POWRPROF_HANDLE, BUILTIN_WLANAPI_HANDLE, BUILTIN_WLDAP32_HANDLE,
};

// --- `version.dll` (+3) & `setupapi.dll` (+6) ---

define_traced_stub!(ver_stub_size_w, "version.dll", "GetFileVersionInfoSizeW", StubReturnKind::Zero);
define_traced_stub!(ver_stub_info_w, "version.dll", "GetFileVersionInfoW", StubReturnKind::Zero);
define_traced_stub!(ver_stub_query_w, "version.dll", "VerQueryValueW", StubReturnKind::Zero);

/// resolve_version_ext_symbol - Resolver tambahan `version.dll` Wave 3A.
pub fn resolve_version_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetFileVersionInfoSizeW" => (ver_stub_size_w as *const ()).addr(),
        "GetFileVersionInfoW" => (ver_stub_info_w as *const ()).addr(),
        "VerQueryValueW" => (ver_stub_query_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

extern "win64" fn setupapi_destroy_list(_list: u64) -> i32 {
    1
}

define_traced_stub!(setup_stub_enum_info, "setupapi.dll", "SetupDiEnumDeviceInfo", StubReturnKind::Win32Error(259));
extern "win64" fn setup_stub_class_a(
    _class_guid: u64,
    _enumerator: u64,
    _hwnd_parent: u64,
    _flags: u32,
) -> u64 {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = crate::runtime::traced_stub::log_traced_stub_once(
        "setupapi.dll",
        "SetupDiGetClassDevsA",
        u64::MAX,
        &SEEN,
    );
    u64::MAX
}
define_traced_stub!(setup_stub_inst_id_a, "setupapi.dll", "SetupDiGetDeviceInstanceIdA", StubReturnKind::Win32Error(122));
define_traced_stub!(setup_stub_inst_id_w, "setupapi.dll", "SetupDiGetDeviceInstanceIdW", StubReturnKind::Win32Error(122));
define_traced_stub!(setup_stub_prop_a, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyA", StubReturnKind::Win32Error(13));
define_traced_stub!(setup_stub_prop_w, "setupapi.dll", "SetupDiGetDeviceRegistryPropertyW", StubReturnKind::Win32Error(13));

/// resolve_setupapi_ext_symbol - Resolver tambahan `setupapi.dll` Wave 3A.
pub fn resolve_setupapi_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "SetupDiDestroyDeviceInfoList" => (setupapi_destroy_list as *const ()).addr(),
        "SetupDiEnumDeviceInfo" => (setup_stub_enum_info as *const ()).addr(),
        "SetupDiGetClassDevsA" => (setup_stub_class_a as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdA" => (setup_stub_inst_id_a as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdW" => (setup_stub_inst_id_w as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyA" => (setup_stub_prop_a as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyW" => (setup_stub_prop_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `normaliz.dll` (2) ---

extern "win64" fn normaliz_idn_copy(
    _flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
) -> i32 {
    if src.is_null() {
        return 0;
    }
    let mut len = 0usize;
    if cch_src < 0 {
        while len < 512 {
            // SAFETY: String UTF-16LE null-terminated.
            if unsafe { src.add(len).read_unaligned() } == 0 {
                break;
            }
            len += 1;
        }
        len += 1;
    } else {
        len = usize::try_from(cch_src).unwrap_or(0);
    }
    let needed = i32::try_from(len).unwrap_or(0);
    if dst.is_null() || cch_dst == 0 {
        return needed;
    }
    let n = len.min(usize::try_from(cch_dst.max(0)).unwrap_or(0));
    for i in 0..n {
        // SAFETY: `i < n <= cch_dst`.
        unsafe { dst.add(i).write_unaligned(src.add(i).read_unaligned()) };
    }
    i32::try_from(n).unwrap_or(0)
}

/// resolve_normaliz_symbol - Resolver modul builtin `normaliz.dll`.
pub fn resolve_normaliz_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("IdnToAscii" | "IdnToUnicode") = lookup else {
        return None;
    };
    let addr = (normaliz_idn_copy as *const ()).addr();
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- Stub dingin terinstrumentasi: `dbghelp`, `powrprof`, `wlanapi`, `iphlpapi`, `wldap32` ---

define_traced_stub!(dbg_stub_minidump, "dbghelp.dll", "MiniDumpWriteDump", StubReturnKind::Zero);
/// resolve_dbghelp_symbol - Resolver modul builtin `dbghelp.dll`.
pub fn resolve_dbghelp_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if name == "MiniDumpWriteDump" {
        return Some(VirtualAddress::new(u64::try_from((dbg_stub_minidump as *const ()).addr()).ok()?));
    }
    crate::win32::kernel32::ext_a::resolve_dbghelp_compat_symbol(name)
        .or_else(|| resolve_dbghelp_ext_symbol(name))
}

define_traced_stub!(pwr_stub_call, "powrprof.dll", "CallNtPowerInformation", StubReturnKind::NtStatus(0xC000_0002));
/// resolve_powrprof_symbol - Resolver modul builtin `powrprof.dll`.
pub fn resolve_powrprof_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name("CallNtPowerInformation") = lookup else {
        return None;
    };
    Some(VirtualAddress::new(u64::try_from((pwr_stub_call as *const ()).addr()).ok()?))
}

define_traced_stub!(wlan_stub_close, "wlanapi.dll", "WlanCloseHandle", StubReturnKind::Zero);
define_traced_stub!(wlan_stub_enum, "wlanapi.dll", "WlanEnumInterfaces", StubReturnKind::Win32Error(120));
define_traced_stub!(wlan_stub_free, "wlanapi.dll", "WlanFreeMemory", StubReturnKind::Zero);
define_traced_stub!(wlan_stub_avail, "wlanapi.dll", "WlanGetAvailableNetworkList", StubReturnKind::Win32Error(120));
define_traced_stub!(wlan_stub_bss, "wlanapi.dll", "WlanGetNetworkBssList", StubReturnKind::Win32Error(120));
define_traced_stub!(wlan_stub_open, "wlanapi.dll", "WlanOpenHandle", StubReturnKind::Win32Error(120));

/// resolve_wlanapi_symbol - Resolver modul builtin `wlanapi.dll`.
pub fn resolve_wlanapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "WlanCloseHandle" => (wlan_stub_close as *const ()).addr(),
        "WlanEnumInterfaces" => (wlan_stub_enum as *const ()).addr(),
        "WlanFreeMemory" => (wlan_stub_free as *const ()).addr(),
        "WlanGetAvailableNetworkList" => (wlan_stub_avail as *const ()).addr(),
        "WlanGetNetworkBssList" => (wlan_stub_bss as *const ()).addr(),
        "WlanOpenHandle" => (wlan_stub_open as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// SockAddrInLayout - Layout ABI `SOCKADDR_IN` IPv4 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrInLayout {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<SockAddrInLayout>() == 16);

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

define_traced_stub!(iphlp_stub_info, "iphlpapi.dll", "GetAdaptersInfo", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_tcp, "iphlpapi.dll", "GetExtendedTcpTable", StubReturnKind::Win32Error(120));
define_traced_stub!(iphlp_stub_udp, "iphlpapi.dll", "GetExtendedUdpTable", StubReturnKind::Win32Error(120));
define_traced_stub!(iphlp_stub_if_entry, "iphlpapi.dll", "GetIfEntry", StubReturnKind::Win32Error(120));
define_traced_stub!(iphlp_stub_if_tbl, "iphlpapi.dll", "GetIfTable", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_iface_info, "iphlpapi.dll", "GetInterfaceInfo", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_ip_addr, "iphlpapi.dll", "GetIpAddrTable", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_ip_fwd, "iphlpapi.dll", "GetIpForwardTable", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_net_params, "iphlpapi.dll", "GetNetworkParams", StubReturnKind::Win32Error(232));
define_traced_stub!(iphlp_stub_icmp_close, "iphlpapi.dll", "IcmpCloseHandle", StubReturnKind::One);
define_traced_stub!(iphlp_stub_icmp_create, "iphlpapi.dll", "IcmpCreateFile", StubReturnKind::Zero);
define_traced_stub!(iphlp_stub_icmp_send, "iphlpapi.dll", "IcmpSendEcho", StubReturnKind::Zero);
define_traced_stub!(iphlp_stub_send_arp, "iphlpapi.dll", "SendARP", StubReturnKind::Win32Error(120));

/// resolve_iphlpapi_symbol - Resolver modul builtin `iphlpapi.dll`.
pub fn resolve_iphlpapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "GetAdaptersAddresses" => (iphlpapi_get_adapters_addresses as *const ()).addr(),
        "GetAdaptersInfo" => (iphlp_stub_info as *const ()).addr(),
        "GetExtendedTcpTable" => (iphlp_stub_tcp as *const ()).addr(),
        "GetExtendedUdpTable" => (iphlp_stub_udp as *const ()).addr(),
        "GetIfEntry" => (iphlp_stub_if_entry as *const ()).addr(),
        "GetIfTable" => (iphlp_stub_if_tbl as *const ()).addr(),
        "GetInterfaceInfo" => (iphlp_stub_iface_info as *const ()).addr(),
        "GetIpAddrTable" => (iphlp_stub_ip_addr as *const ()).addr(),
        "GetIpForwardTable" => (iphlp_stub_ip_fwd as *const ()).addr(),
        "GetNetworkParams" => (iphlp_stub_net_params as *const ()).addr(),
        "IcmpCloseHandle" => (iphlp_stub_icmp_close as *const ()).addr(),
        "IcmpCreateFile" => (iphlp_stub_icmp_create as *const ()).addr(),
        "IcmpSendEcho" => (iphlp_stub_icmp_send as *const ()).addr(),
        "SendARP" => (iphlp_stub_send_arp as *const ()).addr(),
        _ => return resolve_iphlpapi_ext_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

define_traced_stub!(ldap_ord_14, "wldap32.dll", "#14", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_26, "wldap32.dll", "#26", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_27, "wldap32.dll", "#27", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_41, "wldap32.dll", "#41", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_46, "wldap32.dll", "#46", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_79, "wldap32.dll", "#79", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_117, "wldap32.dll", "#117", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_127, "wldap32.dll", "#127", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_133, "wldap32.dll", "#133", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_142, "wldap32.dll", "#142", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_145, "wldap32.dll", "#145", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_147, "wldap32.dll", "#147", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_167, "wldap32.dll", "#167", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_208, "wldap32.dll", "#208", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_216, "wldap32.dll", "#216", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_22, "wldap32.dll", "#22", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_30, "wldap32.dll", "#30", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_32, "wldap32.dll", "#32", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_33, "wldap32.dll", "#33", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_35, "wldap32.dll", "#35", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_45, "wldap32.dll", "#45", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_50, "wldap32.dll", "#50", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_60, "wldap32.dll", "#60", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_143, "wldap32.dll", "#143", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_200, "wldap32.dll", "#200", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_211, "wldap32.dll", "#211", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_217, "wldap32.dll", "#217", StubReturnKind::Zero);
define_traced_stub!(ldap_ord_301, "wldap32.dll", "#301", StubReturnKind::Zero);

/// resolve_wldap32_symbol - Resolver modul builtin `wldap32.dll` (28 ordinal terinstrumentasi).
pub fn resolve_wldap32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Ordinal(ord) = lookup else {
        return None;
    };
    let addr = match ord {
        14 => (ldap_ord_14 as *const ()).addr(),
        22 => (ldap_ord_22 as *const ()).addr(),
        26 => (ldap_ord_26 as *const ()).addr(),
        27 => (ldap_ord_27 as *const ()).addr(),
        30 => (ldap_ord_30 as *const ()).addr(),
        32 => (ldap_ord_32 as *const ()).addr(),
        33 => (ldap_ord_33 as *const ()).addr(),
        35 => (ldap_ord_35 as *const ()).addr(),
        41 => (ldap_ord_41 as *const ()).addr(),
        45 => (ldap_ord_45 as *const ()).addr(),
        46 => (ldap_ord_46 as *const ()).addr(),
        50 => (ldap_ord_50 as *const ()).addr(),
        60 => (ldap_ord_60 as *const ()).addr(),
        79 => (ldap_ord_79 as *const ()).addr(),
        117 => (ldap_ord_117 as *const ()).addr(),
        127 => (ldap_ord_127 as *const ()).addr(),
        133 => (ldap_ord_133 as *const ()).addr(),
        142 => (ldap_ord_142 as *const ()).addr(),
        143 => (ldap_ord_143 as *const ()).addr(),
        145 => (ldap_ord_145 as *const ()).addr(),
        147 => (ldap_ord_147 as *const ()).addr(),
        167 => (ldap_ord_167 as *const ()).addr(),
        200 => (ldap_ord_200 as *const ()).addr(),
        208 => (ldap_ord_208 as *const ()).addr(),
        211 => (ldap_ord_211 as *const ()).addr(),
        216 => (ldap_ord_216 as *const ()).addr(),
        217 => (ldap_ord_217 as *const ()).addr(),
        301 => (ldap_ord_301 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}



// --- `iphlpapi.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(iphlpapi_ext_110, "iphlpapi.dll", "CancelIPChangeNotify", StubReturnKind::Hresult(120u32));
define_traced_stub!(iphlpapi_ext_111, "iphlpapi.dll", "FreeMibTable", StubReturnKind::Hresult(120u32));
define_traced_stub!(iphlpapi_ext_112, "iphlpapi.dll", "GetIfTable2", StubReturnKind::Hresult(120u32));
define_traced_stub!(iphlpapi_ext_113, "iphlpapi.dll", "IpReleaseAddress", StubReturnKind::Hresult(120u32));
define_traced_stub!(iphlpapi_ext_114, "iphlpapi.dll", "IpRenewAddress", StubReturnKind::Hresult(120u32));
define_traced_stub!(iphlpapi_ext_115, "iphlpapi.dll", "NotifyAddrChange", StubReturnKind::Hresult(120u32));

/// resolve_iphlpapi_ext_symbol - Resolver perluasan `iphlpapi.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `iphlpapi.dll`.
pub fn resolve_iphlpapi_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CancelIPChangeNotify" => (iphlpapi_ext_110 as *const ()).addr(),
        "FreeMibTable" => (iphlpapi_ext_111 as *const ()).addr(),
        "GetIfTable2" => (iphlpapi_ext_112 as *const ()).addr(),
        "IpReleaseAddress" => (iphlpapi_ext_113 as *const ()).addr(),
        "IpRenewAddress" => (iphlpapi_ext_114 as *const ()).addr(),
        "NotifyAddrChange" => (iphlpapi_ext_115 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- `dbghelp.dll` (+3 bernama, +0 ordinal) ---
define_traced_stub!(dbghelp_ext_130, "dbghelp.dll", "StackWalk64", StubReturnKind::Zero);
define_traced_stub!(dbghelp_ext_131, "dbghelp.dll", "SymFunctionTableAccess64", StubReturnKind::Zero);
define_traced_stub!(dbghelp_ext_132, "dbghelp.dll", "SymGetModuleBase64", StubReturnKind::Zero);

/// resolve_dbghelp_ext_symbol - Resolver perluasan `dbghelp.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `dbghelp.dll`.
pub fn resolve_dbghelp_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "StackWalk64" => (dbghelp_ext_130 as *const ()).addr(),
        "SymFunctionTableAccess64" => (dbghelp_ext_131 as *const ()).addr(),
        "SymGetModuleBase64" => (dbghelp_ext_132 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

