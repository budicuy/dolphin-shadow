// Copyright (c) budicuy by dolphin developer 2026
//! Resolusi DNS (`getaddrinfo`/`getnameinfo`/`gethostbyname`) dan konversi alamat IPv4/IPv6.

use super::*;
use super::socket::*;

pub(super) extern "win64" fn ws2_htonl(v: u32) -> u32 {
    v.to_be()
}
pub(super) extern "win64" fn ws2_htons(v: u16) -> u16 {
    v.to_be()
}
pub(super) extern "win64" fn ws2_ntohl(v: u32) -> u32 {
    u32::from_be(v)
}
pub(super) extern "win64" fn ws2_ntohs(v: u16) -> u16 {
    u16::from_be(v)
}

pub(super) extern "win64" fn ws2_inet_addr(cp: *const u8) -> u32 {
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

pub(super) extern "win64" fn ws2_inet_ntoa(addr_ne: u32) -> *const u8 {
    let oct = addr_ne.to_ne_bytes();
    let mut tmp = windows_runtime::core::fmt_buf::StackBytes::<32>::new();
    let _ = core::fmt::Write::write_fmt(
        &mut tmp,
        format_args!("{}.{}.{}.{}\0", oct[0], oct[1], oct[2], oct[3]),
    );
    let mut guard = STATIC_NTOA_BUF.lock();
    let n = tmp.len().min(guard.len());
    guard[..n].copy_from_slice(&tmp.as_bytes()[..n]);
    guard.as_ptr()
}

pub(super) extern "win64" fn ws2_gethostname(name: *mut u8, len: i32) -> i32 {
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


pub(super) extern "win64" fn ws2_getaddrinfo(
    node: *const u8,
    service: *const u8,
    hints: u64,
    res_out: *mut *mut u8,
) -> i32 {
    if res_out.is_null() {
        return WSAEINVAL;
    }
    // Baca hints `ADDRINFOA` bila diberikan (ai_family@4, ai_socktype@8, ai_protocol@12).
    let (hint_family, hint_socktype, hint_proto) = if hints != 0 {
        let hp = core::ptr::with_exposed_provenance::<u8>(usize::try_from(hints).unwrap_or(0));
        // SAFETY: Pemanggil Win64 menjamin `hints` menunjuk `ADDRINFOA` minimal 16 byte.
        unsafe {
            (
                hp.add(4).cast::<i32>().read_unaligned(),
                hp.add(8).cast::<i32>().read_unaligned(),
                hp.add(12).cast::<i32>().read_unaligned(),
            )
        }
    } else {
        (0, 0, 0)
    };
    let out_socktype = if hint_socktype != 0 { hint_socktype } else { SOCK_STREAM };
    let out_proto = if hint_proto != 0 {
        hint_proto
    } else if out_socktype == SOCK_DGRAM {
        17
    } else {
        6
    };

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
    let mut records = SmallVec::<[DnsAddressRecord; 8]>::new();
    if node_s.is_empty()
        || node_s.eq_ignore_ascii_case("localhost")
        || node_s.eq_ignore_ascii_case("linuxhost")
    {
        let port = match svc_s {
            Some(s) if s.eq_ignore_ascii_case("http") => 80,
            Some(s) if s.eq_ignore_ascii_case("https") => 443,
            Some(s) => s.parse::<u16>().unwrap_or(0),
            None => 0,
        };
        if hint_family == 23 || hint_family == i32::from(AF_INET6) {
            let mut v6 = [0u8; 16];
            v6[15] = 1;
            records.push(DnsAddressRecord::Ipv6 { addr: v6, port_be: port.to_be() });
        } else {
            records.push(DnsAddressRecord::Ipv4 {
                addr: [127, 0, 0, 1],
                port_be: port.to_be(),
            });
        }
    } else {
        let resolver_opt = *DNS_RESOLVER.lock();
        let Some(resolver) = resolver_opt else {
            return 11001; // WSAHOST_NOT_FOUND
        };
        let Ok(addrs) = resolver.resolve(node_s, svc_s) else {
            return 11001;
        };
        for rec in addrs {
            let family_match = matches!(
                (hint_family, rec),
                (0, _) | (2, DnsAddressRecord::Ipv4 { .. }) | (23 | 10, DnsAddressRecord::Ipv6 { .. })
            );
            if family_match {
                records.push(rec);
            }
        }
        if records.is_empty() {
            return 11001;
        }
        if BLOCK_FIRST_REQ_ENABLED.load(Ordering::Acquire)
            && !is_system32_process()
            && !FIRST_REQUEST_GATE.is_connect_blocked()
            && records.len() > 1
        {
            if let Some(first_v4) = records
                .iter()
                .copied()
                .find(|r| matches!(r, DnsAddressRecord::Ipv4 { .. }))
            {
                records.clear();
                records.push(first_v4);
            } else {
                records.truncate(1);
            }
        }
    }

    let mut head: *mut u8 = core::ptr::null_mut();
    let mut prev: *mut u8 = core::ptr::null_mut();
    for chosen in records {
        // Alokasikan satu struct `ADDRINFOA` (48 byte) + `sockaddr_in`/`sockaddr_in6` (maks 28 byte).
        let block = crate::win32::kernel32::win64_heap_alloc(
            windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            8,
            80,
        );
        if block.is_null() {
            ws2_freeaddrinfo(head);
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
            block.add(8).cast::<i32>().write_unaligned(out_socktype);
            block.add(12).cast::<i32>().write_unaligned(out_proto);
            block.add(16).cast::<u64>().write_unaligned(sock_len);
            block.add(32).cast::<*mut u8>().write_unaligned(sock_addr_ptr);
            block.add(40).cast::<*mut u8>().write_unaligned(core::ptr::null_mut());
            if prev.is_null() {
                head = block;
            } else {
                prev.add(40).cast::<*mut u8>().write_unaligned(block);
            }
        }
        prev = block;
    }
    // SAFETY: `res_out` sudah dicek non-null.
    unsafe { res_out.write(head) };
    let _ = ThreadId(0);
    0
}

pub(super) extern "win64" fn ws2_freeaddrinfo(ai: *mut u8) {
    let mut cur = ai;
    while !cur.is_null() {
        // SAFETY: `cur` berasal dari `getaddrinfo` (`win64_heap_alloc`); `ai_next` berada di offset 40.
        let next = unsafe { cur.add(40).cast::<*mut u8>().read_unaligned() };
        // SAFETY: Melepas satu node `ADDRINFOA` yang dialokasikan oleh `win64_heap_alloc`.
        let _ = unsafe {
            crate::win32::kernel32::win64_heap_free(
                windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
                0,
                cur,
            )
        };
        cur = next;
    }
}

const WIN32_AF_INET6: i32 = 23;
pub(super) const WIN32_FIONBIO: u32 = 0x8004_667E;
pub(super) const WIN32_FIONREAD: u32 = 0x4004_667F;


pub(super) extern "win64" fn ws2_inet_pton(af: i32, src: *const u8, dst: *mut u8) -> i32 {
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

pub(super) fn read_fd_set(ptr: *const u8, out: &mut SmallVec<[u64; 64]>) {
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

pub(super) fn write_fd_set(ptr: *mut u8, socks: &[u64]) {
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


pub(super) extern "win64" fn ws2_inet_ntop(af: i32, src: *const u8, dst: *mut u8, size: u64) -> *const u8 {
    if src.is_null() || dst.is_null() || size == 0 {
        ws2_set_last_error(WSAEINVAL);
        return core::ptr::null();
    }
    let cap = usize::try_from(size).unwrap_or(0);
    let mut tmp = windows_runtime::core::fmt_buf::StackBytes::<64>::new();
    match af {
        2 => {
            // SAFETY: `src` valid 4 byte untuk `AF_INET`.
            let o = unsafe { [src.read(), src.add(1).read(), src.add(2).read(), src.add(3).read()] };
            let _ = core::fmt::Write::write_fmt(
                &mut tmp,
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
            let _ = core::fmt::Write::write_fmt(&mut tmp, format_args!("{ip6}"));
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
        core::ptr::copy_nonoverlapping(tmp.as_bytes().as_ptr(), dst, tmp.len());
        dst.add(tmp.len()).write(0);
    }
    dst.cast_const()
}

pub(super) extern "win64" fn ws2_getnameinfo(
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
        let mut tmp = windows_runtime::core::fmt_buf::StackBytes::<64>::new();
        let _ = core::fmt::Write::write_fmt(&mut tmp, format_args!("{port}"));
        let cap = usize::try_from(serv_len).unwrap_or(0);
        if tmp.len().saturating_add(1) > cap {
            return WSAEINVAL;
        }
        // SAFETY: `tmp.len() + 1 <= cap` menjamin `serv` writable.
        unsafe {
            core::ptr::copy_nonoverlapping(tmp.as_bytes().as_ptr(), serv, tmp.len());
            serv.add(tmp.len()).write(0);
        }
    }
    0
}

pub(super) extern "win64" fn ws2_gethostbyname(name: *const u8) -> *mut u8 {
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

struct HostEntRawPtr(core::ptr::NonNull<StaticHostEntBuf>);

// SAFETY: Setiap entri `NonNull<StaticHostEntBuf>` dari `Box::into_raw` memiliki alamat heap stabil
// dan hanya dibaca/dimodifikasi secara eksklusif oleh thread pemilik TID-nya sendiri.
unsafe impl Send for HostEntRawPtr {}

static HOSTENT_FALLBACK_BY_TID: FutexLock<Vec<(u32, HostEntRawPtr)>> = FutexLock::new(Vec::new());

/// cleanup_thread_hostent - Membebaskan `StaticHostEntBuf` milik `ThreadContext` saat thread berakhir.
///
/// # Parameters
/// - `ptr`: Pointer host-private yang dialokasikan lewat `Box::into_raw(Box<StaticHostEntBuf>)`.
///
/// # Context
/// Dipanggil eksklusif dari `ThreadContext::drop` sehingga tidak ada leak per-thread.
pub(crate) fn cleanup_thread_hostent(ptr: core::ptr::NonNull<u8>) {
    // SAFETY: `ptr` dialokasikan via `Box::into_raw(Box<StaticHostEntBuf>)` dan dimiliki tunggal oleh thread ini.
    unsafe { drop(alloc::boxed::Box::from_raw(ptr.cast::<StaticHostEntBuf>().as_ptr())) };
}

fn current_thread_hostent_ptr() -> *mut StaticHostEntBuf {
    // Jalur utama: simpan di `ThreadContext` aktif agar otomatis dibebaskan saat thread keluar.
    // SAFETY: `current_thread_context` mengembalikan `None` bila `GS` belum terpasang.
    if let Some(ctx_ptr) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() } {
        // SAFETY: `ctx_ptr` eksklusif milik thread aktif.
        if let Some(existing) = unsafe { (*ctx_ptr).hostent_buf_ptr() } {
            return existing.cast::<StaticHostEntBuf>().as_ptr();
        }
        let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(StaticHostEntBuf::new_zeroed()));
        if let Some(nn) = core::ptr::NonNull::new(raw.cast::<u8>()) {
            // SAFETY: `ctx_ptr` eksklusif milik thread aktif.
            unsafe { (*ctx_ptr).set_hostent_buf_ptr(Some(nn)) };
        }
        return raw;
    }
    // Jalur fallback (unit test tanpa `GS`): simpan `NonNull` hasil `Box::into_raw` agar pencarian
    // tidak pernah membentuk `&mut Box` lintas thread (bebas Stacked Borrows aliasing UB).
    let tid = crate::platform::syscall::sys_gettid();
    let mut table = HOSTENT_FALLBACK_BY_TID.lock();
    if let Some((_, entry)) = table.iter().find(|(entry_tid, _)| *entry_tid == tid) {
        return entry.0.as_ptr();
    }
    let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(StaticHostEntBuf::new_zeroed()));
    if let Some(nn) = core::ptr::NonNull::new(raw) {
        table.push((tid, HostEntRawPtr(nn)));
    }
    raw
}

