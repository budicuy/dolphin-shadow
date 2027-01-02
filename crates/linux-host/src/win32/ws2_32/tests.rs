// Copyright (c) budicuy by dolphin developer 2026
//! Unit test Winsock2 (`ws2_32.dll`).

use crate::win32::kernel32::{win64_close_handle, win64_create_thread};
use portable_executable::SymbolLookup;
use windows_runtime::symbols::SymbolRegistry;

use super::*;
use super::dns::*;
use super::events::*;
use super::reactor_io::*;
use super::socket::*;

static WS2_TEST_LOCK: FutexLock<()> = FutexLock::new(());

#[test]
fn ws2_32_resolves_all_names_and_thirty_five_ordinals() {
    let registry = SymbolRegistry::net_media();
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
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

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
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let ev1 = ws2_create_event();
    let ev2 = ws2_create_event();
    assert_ne!(ev1, 0);
    assert_ne!(ev2, 0);
    let handles = [ev1, ev2];
    assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 0, 10, 0), WSA_WAIT_TIMEOUT);

    // Signal ev2 via NTSync
    let _ = with_active_runtime(|st| {
        if let Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(id)) =
            st.handles.get(windows_runtime::core::nt_types::Handle(ev2))
        {
            let _ = st.ntsync.set_event(id);
        }
    });
    assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 0, 50, 0), 1);
    // wait_all = 1 with only ev2 signaled must timeout
    assert_eq!(ws2_wait_for_multiple_events(2, handles.as_ptr(), 1, 20, 0), WSA_WAIT_TIMEOUT);
    // Signal ev1 too -> wait_all = 1 returns 0
    let _ = with_active_runtime(|st| {
        if let Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(id)) =
            st.handles.get(windows_runtime::core::nt_types::Handle(ev1))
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
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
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
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
        let th = crate::win32::kernel32::win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(hostent_worker),
            core::ptr::from_ref(&peer_he_addr).cast::<u8>().cast_mut(),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(th, 0);
        assert_eq!(crate::win32::kernel32::win64_wait_for_single_object(th, 5000), 0);
        let _ = crate::win32::kernel32::win64_close_handle(th);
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
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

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

#[repr(C)]
#[derive(Clone, Copy)]
struct TestOverlapped {
    internal: u64,
    internal_high: u64,
    offset_low: u32,
    offset_high: u32,
    h_event: u64,
}

#[test]
fn ws2_event_select_reactor_signals_ntsync_event_on_connect_and_read() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let _guard_ws = WS2_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let listener = ws2_socket(2, 1, 6);
    assert_ne!(listener, u64::MAX);
    let bind_addr = SockAddrIn {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: [127, 0, 0, 1],
        sin_zero: [0; 8],
    };
    assert_eq!(ws2_bind(listener, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
    assert_eq!(ws2_listen(listener, 4), 0);
    let mut actual_addr = SockAddrIn {
        sin_family: 0,
        sin_port: 0,
        sin_addr: [0; 4],
        sin_zero: [0; 8],
    };
    let mut addr_len = 16i32;
    assert_eq!(
        ws2_getsockname(listener, core::ptr::from_mut(&mut actual_addr).cast(), &mut addr_len),
        0
    );

    let client = ws2_socket_w(2, 1, 6, 0, 0, 1);
    assert_ne!(client, u64::MAX);
    let ev = ws2_create_event();
    assert_ne!(ev, 0);
    assert_eq!(ws2_event_select(client, ev, FD_CONNECT | FD_READ), 0);

    let rc = ws2_connect(client, core::ptr::from_ref(&actual_addr).cast(), 16);
    if rc == SOCKET_ERROR {
        assert_eq!(ws2_get_last_error(), WSAEWOULDBLOCK);
    }
    // Reactor must signal the NTSync event directly so RegisterWaitForSingleObject wakes!
    assert_eq!(
        crate::win32::kernel32::win64_wait_for_single_object(ev, 1500),
        0,
        "WSAEventSelect reactor harus menyinyalkan NTSync event pada FD_CONNECT"
    );
    let mut net_ev = [0u8; 44];
    assert_eq!(ws2_enum_network_events(client, ev, net_ev.as_mut_ptr()), 0);
    let events = i32::from_le_bytes([net_ev[0], net_ev[1], net_ev[2], net_ev[3]]);
    assert_ne!(events & FD_CONNECT, 0);

    let accepted = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());
    assert_ne!(accepted, u64::MAX);
    let msg = b"ping";
    assert_eq!(ws2_send(accepted, msg.as_ptr(), 4, 0), 4);
    assert_eq!(
        crate::win32::kernel32::win64_wait_for_single_object(ev, 1500),
        0,
        "WSAEventSelect reactor harus menyinyalkan NTSync event pada FD_READ"
    );

    let _ = ws2_close_event(ev);
    let _ = ws2_closesocket(accepted);
    let _ = ws2_closesocket(client);
    let _ = ws2_closesocket(listener);
}

#[test]
fn ws2_overlapped_recv_and_get_overlapped_result_complete_async() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let _guard_ws = WS2_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let Some(get_ov_va) = resolve_ws2_32_symbol(SymbolLookup::Name("WSAGetOverlappedResult"))
    else {
        panic!("missing WSAGetOverlappedResult");
    };
    // SAFETY: Alamat berasal dari `resolve_ws2_32_symbol` ber-ABI `extern "win64"`.
    let get_ov_result: extern "win64" fn(u64, u64, *mut u32, i32, *mut u32) -> i32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(get_ov_va.as_u64()).unwrap_or(0),
        ))
    };

    let listener = ws2_socket(2, 1, 6);
    let bind_addr = SockAddrIn {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: [127, 0, 0, 1],
        sin_zero: [0; 8],
    };
    assert_eq!(ws2_bind(listener, core::ptr::from_ref(&bind_addr).cast(), 16), 0);
    assert_eq!(ws2_listen(listener, 4), 0);
    let mut actual_addr = SockAddrIn {
        sin_family: 0,
        sin_port: 0,
        sin_addr: [0; 4],
        sin_zero: [0; 8],
    };
    let mut addr_len = 16i32;
    assert_eq!(
        ws2_getsockname(listener, core::ptr::from_mut(&mut actual_addr).cast(), &mut addr_len),
        0
    );

    let client = ws2_socket_w(2, 1, 6, 0, 0, 1);
    assert_eq!(ws2_connect(client, core::ptr::from_ref(&actual_addr).cast(), 16), 0);
    let accepted = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());
    assert_ne!(accepted, u64::MAX);

    let ev = ws2_create_event();
    let mut ov = TestOverlapped {
        internal: 0,
        internal_high: 0,
        offset_low: 0,
        offset_high: 0,
        h_event: ev,
    };
    let mut rx_buf = [0u8; 32];
    let mut wsa_buf = WsaBufLayout { len: 32, padding0: 0, buf: rx_buf.as_mut_ptr() };
    let mut recvd = 0u32;
    let mut flags = 0u32;
    let ov_addr = u64::try_from(core::ptr::from_mut(&mut ov).addr()).unwrap_or(0);
    let r = ws2_wsa_recv(client, &mut wsa_buf, 1, &mut recvd, &mut flags, ov_addr, 0);
    assert_eq!(r, SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), 997, "OVERLAPPED WSARecv harus WSA_IO_PENDING (997)");

    let payload = b"hello-async";
    assert_eq!(ws2_send(accepted, payload.as_ptr(), 11, 0), 11);
    assert_eq!(
        crate::win32::kernel32::win64_wait_for_single_object(ev, 1500),
        0,
        "OVERLAPPED hEvent harus tersinyal setelah data tiba"
    );
    let mut xfer = 0u32;
    let mut out_flags = 0u32;
    assert_eq!(get_ov_result(client, ov_addr, &mut xfer, 0, &mut out_flags), 1);
    assert_eq!(xfer, 11);
    assert_eq!(&rx_buf[..11], payload);

    let _ = ws2_close_event(ev);
    let _ = ws2_closesocket(accepted);
    let _ = ws2_closesocket(client);
    let _ = ws2_closesocket(listener);
}

#[test]
fn ws2_ioctl_rejects_extension_function_pointer_cleanly() {
    let Some(va) = resolve_ws2_32_symbol(SymbolLookup::Name("WSAIoctl")) else {
        panic!("missing WSAIoctl");
    };
    // SAFETY: Alamat berasal dari `resolve_ws2_32_symbol` ber-ABI `extern "win64"`.
    let wsa_ioctl: extern "win64" fn(
        u64,
        u32,
        *const u8,
        u32,
        *mut u8,
        u32,
        *mut u32,
        u64,
        u64,
    ) -> i32 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        ))
    };
    let sock = ws2_socket(2, 1, 6);
    let guid = [0u8; 16];
    let mut fn_ptr = 0xDEAD_BEEFu64;
    let mut out_len = 99u32;
    let rc = wsa_ioctl(
        sock,
        0xC800_0006, // SIO_GET_EXTENSION_FUNCTION_POINTER
        guid.as_ptr(),
        16,
        core::ptr::from_mut(&mut fn_ptr).cast(),
        8,
        &mut out_len,
        0,
        0,
    );
    assert_eq!(rc, SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), 10045);
    assert_eq!(out_len, 0);
    let _ = ws2_closesocket(sock);
}

#[test]
fn ws2_32_getprotobyname_ordinal_53_resolves_known_protocols_and_rejects_unknown() {
    let Some(va) = resolve_ws2_32_symbol(SymbolLookup::Ordinal(53)) else {
        panic!("missing ws2_32.dll!#53 (getprotobyname)");
    };
    // SAFETY: Alamat berasal dari `resolve_ws2_32_symbol` ber-ABI `extern "win64"`.
    let getprotobyname: extern "win64" fn(*const u8) -> *const ProtoEntLayout = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        ))
    };
    for (name, expected_proto) in [
        (b"tcp\0".as_slice(), 6i16),
        (b"UDP\0".as_slice(), 17i16),
        (b"icmp\0".as_slice(), 1i16),
        (b"ip\0".as_slice(), 0i16),
    ] {
        let ptr = getprotobyname(name.as_ptr());
        assert!(!ptr.is_null());
        // SAFETY: `getprotobyname` mengembalikan pointer statis `ProtoEntLayout` valid.
        let proto = unsafe { (*ptr).p_proto };
        assert_eq!(proto, expected_proto);
    }
    assert!(getprotobyname(c"unknown".as_ptr().cast::<u8>()).is_null());
    assert!(getprotobyname(core::ptr::null()).is_null());
}

#[test]
fn ws2_32_wsa_socket_a_delegates_and_closes_cleanly() {
    let Some(va) = resolve_ws2_32_symbol(SymbolLookup::Name("WSASocketA")) else {
        panic!("missing ws2_32.dll!WSASocketA");
    };
    // SAFETY: Alamat berasal dari `resolve_ws2_32_symbol` ber-ABI `extern "win64"`.
    let wsa_socket_a: extern "win64" fn(i32, i32, i32, *const u8, u32, u32) -> u64 = unsafe {
        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
            usize::try_from(va.as_u64()).unwrap_or(0),
        ))
    };
    let sock = wsa_socket_a(2, 1, 6, core::ptr::null(), 0, 0);
    assert_ne!(sock, INVALID_SOCKET);
    assert_eq!(ws2_closesocket(sock), 0);
    assert_eq!(
        wsa_socket_a(-1, 1, 6, core::ptr::null(), 0, 0),
        INVALID_SOCKET
    );
}

#[test]
fn ws2_32_resolves_all_35_bsd_symbols_by_both_name_and_ordinal() {
    let pairs: &[(&str, u16)] = &[
        ("accept", 1),
        ("bind", 2),
        ("closesocket", 3),
        ("connect", 4),
        ("getpeername", 5),
        ("getsockname", 6),
        ("getsockopt", 7),
        ("htonl", 8),
        ("htons", 9),
        ("ioctlsocket", 10),
        ("inet_addr", 11),
        ("inet_ntoa", 12),
        ("listen", 13),
        ("ntohl", 14),
        ("ntohs", 15),
        ("recv", 16),
        ("recvfrom", 17),
        ("select", 18),
        ("send", 19),
        ("sendto", 20),
        ("setsockopt", 21),
        ("shutdown", 22),
        ("socket", 23),
        ("gethostbyaddr", 51),
        ("gethostbyname", 52),
        ("getprotobyname", 53),
        ("getservbyname", 55),
        ("getservbyport", 56),
        ("gethostname", 57),
        ("WSAAsyncGetHostByName", 103),
        ("WSACancelAsyncRequest", 108),
        ("WSAGetLastError", 111),
        ("WSASetLastError", 112),
        ("WSAStartup", 115),
        ("WSACleanup", 116),
        ("__WSAFDIsSet", 151),
    ];
    for &(name, ord) in pairs {
        let by_name = resolve_ws2_32_symbol(SymbolLookup::Name(name));
        let by_ord = resolve_ws2_32_symbol(SymbolLookup::Ordinal(ord));
        assert!(by_name.is_some(), "missing ws2_32 name export: {name}");
        assert_eq!(by_name, by_ord, "mismatch between {name} and #{ord}");
    }
    assert!(resolve_ws2_32_symbol(SymbolLookup::Name("WSAConnect")).is_some());
}

#[test]
fn ws2_32_blocking_recv_timeout_returns_wsaetimedout_and_getsockopt_roundtrips() {
    let _guard = WS2_TEST_LOCK.lock();
    set_block_first_req_enabled(false);

    let listener = ws2_socket(2, 1, 6);
    assert_ne!(listener, INVALID_SOCKET);
    let mut bind_addr = SockAddrIn {
        sin_family: AF_INET,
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
    assert_ne!(accepted, INVALID_SOCKET);

    let rcvtimeo_ms: u32 = 80;
    assert_eq!(
        ws2_setsockopt(
            client,
            0xFFFF,
            0x1006, // SO_RCVTIMEO
            core::ptr::from_ref(&rcvtimeo_ms).cast::<u8>(),
            4,
        ),
        0
    );
    let mut got_ms: u32 = 0;
    let mut got_len: i32 = 4;
    assert_eq!(
        ws2_getsockopt(
            client,
            0xFFFF,
            0x1006,
            core::ptr::from_mut(&mut got_ms).cast::<u8>(),
            &mut got_len,
        ),
        0
    );
    assert_eq!(got_len, 4);
    assert_eq!(got_ms, 80, "getsockopt(SO_RCVTIMEO) must round-trip DWORD ms");

    let mut rbuf = [0u8; 16];
    let rc = ws2_recv(client, rbuf.as_mut_ptr(), 16, 0);
    assert_eq!(rc, SOCKET_ERROR);
    assert_eq!(
        ws2_get_last_error(),
        10060,
        "blocking recv timeout must return WSAETIMEDOUT (10060), not WSAEWOULDBLOCK (10035)"
    );

    let _ = ws2_closesocket(accepted);
    let _ = ws2_closesocket(client);
    let _ = ws2_closesocket(listener);
}

#[test]
fn ws2_32_closesocket_wakes_blocked_recv_on_another_thread() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let _guard = WS2_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = FutexLock::new(state);
    let _rt = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let listener = ws2_socket(2, 1, 6);
    let mut bind_addr = SockAddrIn {
        sin_family: AF_INET,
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
    assert_ne!(accepted, INVALID_SOCKET);

    struct RecvJob {
        sock: u64,
        started: AtomicBool,
        result: AtomicI32,
    }
    extern "win64" fn recv_worker(raw: *mut u8) -> u32 {
        // SAFETY: `raw` menunjuk `RecvJob` di stack thread utama yang menunggu `win64_wait_for_single_object`.
        let job = unsafe { &*raw.cast::<RecvJob>() };
        job.started.store(true, Ordering::Release);
        let mut buf = [0u8; 32];
        let rc = ws2_recv(job.sock, buf.as_mut_ptr(), 32, 0);
        job.result.store(rc, Ordering::Release);
        0
    }

    let job = RecvJob {
        sock: client,
        started: AtomicBool::new(false),
        result: AtomicI32::new(999),
    };
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(recv_worker),
        core::ptr::from_ref(&job).cast_mut().cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    assert_ne!(th, 0);
    while !job.started.load(Ordering::Acquire) {
        let _ = crate::platform::syscall::sys_nanosleep(1_000_000);
    }
    let _ = crate::platform::syscall::sys_nanosleep(40_000_000);
    let close_ns = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
    let _ = ws2_closesocket(client);
    let wait_rc = crate::win32::kernel32::win64_wait_for_single_object(th, 500);
    let done_ns = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
    let _ = win64_close_handle(th);

    assert_eq!(wait_rc, 0, "closesocket must wake blocked recv within 500 ms");
    assert!(
        done_ns.saturating_sub(close_ns) < 500_000_000,
        "wakeup elapsed must be < 500 ms"
    );
    assert_eq!(job.result.load(Ordering::Acquire), SOCKET_ERROR);

    let _ = ws2_closesocket(accepted);
    let _ = ws2_closesocket(listener);
}

#[test]
fn ws2_32_translates_msg_waitall_ipv6_v6only_overlapped_multi_wsabuf_and_multi_ip_dns() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let _guard = WS2_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = FutexLock::new(state);
    let _rt = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    assert_eq!(translate_win_msg_flags(0x8), 0x100);
    assert_eq!(translate_win_msg_flags(0x8008), 0x100); // MSG_PARTIAL masked out
    assert_eq!(map_sockopt_to_linux(41, 27), (41, 26));
    assert_eq!(map_sockopt_to_linux(6, 3), (6, 4)); // TCP_KEEPIDLE
    assert_eq!(map_sockopt_to_linux(6, 16), (6, 6)); // TCP_KEEPCNT
    assert_eq!(map_sockopt_to_linux(6, 17), (6, 5)); // TCP_KEEPINTVL
    assert_eq!(map_sockopt_to_linux(0xFFFF, 0x0080), (1, 13));

    // Multi-WSABUF overlapped WSASend
    let listener = ws2_socket(2, 1, 6);
    let mut bind_addr = SockAddrIn {
        sin_family: AF_INET,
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

    let p1 = b"hello-";
    let p2 = b"world!";
    let bufs = [
        WsaBufLayout { len: 6, padding0: 0, buf: p1.as_ptr().cast_mut() },
        WsaBufLayout { len: 6, padding0: 0, buf: p2.as_ptr().cast_mut() },
    ];
    let ev = ws2_create_event();
    let mut ov = TestOverlapped { internal: 0, internal_high: 0, offset_low: 0, offset_high: 0, h_event: ev };
    let mut sent = 0u32;
    let ov_addr = u64::try_from(core::ptr::from_mut(&mut ov).addr()).unwrap_or(0);
    assert_eq!(ws2_wsa_send(client, bufs.as_ptr(), 2, &mut sent, 0, ov_addr, 0), 0);
    assert_eq!(sent, 12, "overlapped WSASend must send all bytes from both WSABUFs");
    let mut rx = [0u8; 16];
    assert_eq!(ws2_recv(accepted, rx.as_mut_ptr(), 12, 0x8), 12);
    assert_eq!(&rx[..12], b"hello-world!");
    let _ = ws2_close_event(ev);
    let _ = ws2_closesocket(accepted);
    let _ = ws2_closesocket(client);
    let _ = ws2_closesocket(listener);

    // Multi-IP DNS linked list
    struct MultiIpResolver;
    impl DnsResolver for MultiIpResolver {
        fn resolve(&self, _node: &str, _service: Option<&str>) -> Result<SmallVec<[DnsAddressRecord; 4]>, i32> {
            let mut out = SmallVec::new();
            out.push(DnsAddressRecord::Ipv4 { addr: [192, 0, 2, 1], port_be: 443u16.to_be() });
            out.push(DnsAddressRecord::Ipv4 { addr: [192, 0, 2, 2], port_be: 443u16.to_be() });
            out.push(DnsAddressRecord::Ipv6 { addr: [0; 16], port_be: 443u16.to_be() });
            Ok(out)
        }
    }
    static MULTI_RES: MultiIpResolver = MultiIpResolver;
    set_dns_resolver(Some(&MULTI_RES));
    let mut head: *mut u8 = core::ptr::null_mut();
    let rc = ws2_getaddrinfo(c"multi.example".as_ptr().cast(), c"443".as_ptr().cast(), 0, &mut head);
    set_dns_resolver(None);
    assert_eq!(rc, 0);
    let mut count = 0usize;
    let mut cur = head;
    while !cur.is_null() {
        count += 1;
        // SAFETY: `ADDRINFOA.ai_next` di offset 40.
        cur = unsafe { cur.add(40).cast::<*mut u8>().read_unaligned() };
    }
    assert_eq!(count, 3, "getaddrinfo must return full ai_next chain of 3 addresses");
    ws2_freeaddrinfo(head);
}

#[test]
fn ws2_32_block_first_req_skips_system32_process() {
    let _guard = WS2_TEST_LOCK.lock();
    let Ok(peb) = crate::runtime::thread::ProcessPeb::allocate(0x1_4000_0000, 4) else {
        panic!("failed to allocate ProcessPeb");
    };
    peb.populate_process_parameters(
        "C:\\windows\\system32\\helper.exe",
        "\"C:\\windows\\system32\\helper.exe\"",
        "C:\\windows\\system32\\",
        "helper",
        &[0u16, 0u16],
        [0, 0, 0],
    );
    let _peb_guard = crate::runtime::thread::ActiveProcessPebGuard::install(&peb);
    assert!(is_system32_process());

    set_block_first_req_enabled(true);
    reset_first_request_gate_for_test();
    let ext = ws2_socket(2, 1, 6);
    let mut nonblock = 1u32;
    assert_eq!(ws2_ioctlsocket(ext, WIN32_FIONBIO, &mut nonblock), 0);
    let ext_addr = SockAddrIn {
        sin_family: AF_INET,
        sin_port: 443u16.to_be(),
        sin_addr: [192, 0, 2, 1],
        sin_zero: [0; 8],
    };
    let rc = ws2_connect(ext, core::ptr::from_ref(&ext_addr).cast(), 16);
    if rc == SOCKET_ERROR {
        assert_ne!(
            ws2_get_last_error(),
            WSAECONNREFUSED,
            "system32 process must skip BLOCK_FIRST_REQ gate"
        );
    }
    let _ = ws2_closesocket(ext);
    set_block_first_req_enabled(false);
    reset_first_request_gate_for_test();
}
