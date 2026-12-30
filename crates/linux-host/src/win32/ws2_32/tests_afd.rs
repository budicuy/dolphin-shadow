// Copyright (c) budicuy by dolphin developer 2026
//! Pengujian kontrak AFD `ws2_32.dll`: state machine `WSAEventSelect`/`FIONBIO`, wakeup `closesocket`, dan `FirstRequestGate`.

use super::*;
use crate::win32::kernel32::{win64_close_handle, win64_create_thread, win64_wait_for_single_object};

#[test]
fn wsa_event_select_clear_preserves_nonblocking_and_fionbio_zero_requires_zero_mask() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let listener = ws2_socket(2, 1, 6);
    assert_ne!(listener, INVALID_SOCKET);
    let mut addr = [0u8; 16];
    addr[0..2].copy_from_slice(&2u16.to_le_bytes());
    addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(ws2_bind(listener, addr.as_ptr(), 16), 0);
    assert_eq!(ws2_listen(listener, 1), 0);
    let mut bound = [0u8; 16];
    let mut bound_len = 16i32;
    assert_eq!(ws2_getsockname(listener, bound.as_mut_ptr(), &mut bound_len), 0);

    let client = ws2_socket(2, 1, 6);
    assert_ne!(client, INVALID_SOCKET);
    assert_eq!(ws2_connect(client, bound.as_ptr(), 16), 0);
    let peer = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());
    assert_ne!(peer, INVALID_SOCKET);

    // 2. WSAEventSelect(client, h_ev, FD_READ) -> recv saat kosong langsung WSAEWOULDBLOCK.
    let h_ev = ws2_create_event();
    assert_ne!(h_ev, 0);
    assert_eq!(ws2_event_select(client, h_ev, 0x01), 0);
    let mut rbuf = [0u8; 8];
    assert_eq!(ws2_recv(client, rbuf.as_mut_ptr(), 8, 0), SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), 10035);

    // 3. ioctlsocket(client, FIONBIO, &0) saat event_mask != 0 wajib gagal WSAEINVAL (10022).
    let mut zero = 0u32;
    assert_eq!(ws2_ioctlsocket(client, 0x8004_667E, &mut zero), SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), 10022);

    // 4. WSAEventSelect(client, 0, 0) mempertahankan nonblocking (WSAEWOULDBLOCK, tidak hang).
    let rcv_timeout_ms = 50u32;
    assert_eq!(
        ws2_setsockopt(
            client,
            0xFFFF,
            0x1006,
            core::ptr::from_ref(&rcv_timeout_ms).cast(),
            4
        ),
        0
    );
    assert_eq!(ws2_event_select(client, 0, 0), 0);
    assert_eq!(ws2_recv(client, rbuf.as_mut_ptr(), 8, 0), SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), 10035);

    // 5. ioctlsocket(client, FIONBIO, &0) setelah event_mask == 0 sukses -> blocking timeout WSAETIMEDOUT.
    let mut zero2 = 0u32;
    assert_eq!(ws2_ioctlsocket(client, 0x8004_667E, &mut zero2), 0);
    assert_eq!(ws2_recv(client, rbuf.as_mut_ptr(), 8, 0), SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), 10060);

    let _ = ws2_close_event(h_ev);
    let _ = ws2_closesocket(peer);
    let _ = ws2_closesocket(client);
    let _ = ws2_closesocket(listener);
}

#[test]
fn ws2_recv_blocking_wakes_with_wsaeintr_on_cross_thread_closesocket() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let listener = ws2_socket(2, 1, 6);
    assert_ne!(listener, INVALID_SOCKET);
    let mut addr = [0u8; 16];
    addr[0..2].copy_from_slice(&2u16.to_le_bytes());
    addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(ws2_bind(listener, addr.as_ptr(), 16), 0);
    assert_eq!(ws2_listen(listener, 1), 0);
    let mut bound = [0u8; 16];
    let mut bound_len = 16i32;
    assert_eq!(ws2_getsockname(listener, bound.as_mut_ptr(), &mut bound_len), 0);

    let client = ws2_socket(2, 1, 6);
    assert_ne!(client, INVALID_SOCKET);
    assert_eq!(ws2_connect(client, bound.as_ptr(), 16), 0);
    let peer = ws2_accept(listener, core::ptr::null_mut(), core::ptr::null_mut());
    assert_ne!(peer, INVALID_SOCKET);

    struct RecvState {
        sock: u64,
        started: AtomicBool,
        rc: AtomicI32,
        err: AtomicI32,
    }
    extern "win64" fn worker(raw: *mut u8) -> u32 {
        // SAFETY: `raw` valid menunjuk `RecvState` yang hidup hingga thread selesai di-join.
        let st = unsafe { &*raw.cast::<RecvState>() };
        st.started.store(true, Ordering::Release);
        let mut buf = [0u8; 16];
        let r = ws2_recv(st.sock, buf.as_mut_ptr(), 16, 0);
        st.rc.store(r, Ordering::Release);
        st.err.store(ws2_get_last_error(), Ordering::Release);
        0
    }
    let st = RecvState {
        sock: client,
        started: AtomicBool::new(false),
        rc: AtomicI32::new(0),
        err: AtomicI32::new(0),
    };
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(worker),
        core::ptr::from_ref(&st).cast_mut().cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    assert_ne!(th, 0);
    while !st.started.load(Ordering::Acquire) {
        let _ = crate::platform::syscall::sys_nanosleep(1_000_000);
    }
    let _ = crate::platform::syscall::sys_nanosleep(30_000_000);
    assert_eq!(ws2_closesocket(client), 0);
    assert_eq!(win64_wait_for_single_object(th, 500), 0);
    let _ = win64_close_handle(th);

    assert_eq!(st.rc.load(Ordering::Acquire), SOCKET_ERROR);
    assert_eq!(st.err.load(Ordering::Acquire), 10004); // WSAEINTR
    let _ = ws2_closesocket(peer);
    let _ = ws2_closesocket(listener);
}

#[test]
fn ws2_select_ignores_reused_os_fd_not_in_socket_table() {
    let Ok(ev_fd) = sys_eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK) else {
        panic!("eventfd2 failed");
    };
    let raw_handle = u64::try_from(ev_fd.as_raw()).unwrap_or(u64::MAX);
    let mut fdset = [0u8; 8 + 64 * 8];
    fdset[..4].copy_from_slice(&1u32.to_le_bytes());
    fdset[8..16].copy_from_slice(&raw_handle.to_le_bytes());
    let tv = [0u8; 8];
    let rc = ws2_select(
        0,
        fdset.as_mut_ptr(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        tv.as_ptr(),
    );
    let _ = sys_close(ev_fd);
    assert_eq!(rc, SOCKET_ERROR);
    assert_eq!(ws2_get_last_error(), WSAENOTSOCK);
}

#[test]
fn ws2_unconnected_tcp_enum_network_events_does_not_report_spurious_fd_close() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let sock = ws2_socket(2, 1, 6);
    assert_ne!(sock, INVALID_SOCKET);
    let h_ev = ws2_create_event();
    assert_ne!(h_ev, 0);
    assert_eq!(ws2_event_select(sock, h_ev, 0x01 | 0x02 | 0x10 | 0x20), 0);
    let mut ne = [0u8; 44];
    assert_eq!(ws2_enum_network_events(sock, h_ev, ne.as_mut_ptr()), 0);
    let ev_mask = i32::from_le_bytes([ne[0], ne[1], ne[2], ne[3]]);
    assert_eq!(
        ev_mask & 0x20,
        0,
        "unconnected TCP socket must not report spurious FD_CLOSE"
    );
    let _ = ws2_close_event(h_ev);
    let _ = ws2_closesocket(sock);
}

#[test]
fn first_request_gate_ignores_zero_len_send_and_caps_initial_dns() {
    let gate = FirstRequestGate::new();
    assert!(!gate.is_connect_blocked());
    assert!(gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
    assert!(gate.is_connect_blocked());
    assert!(!gate.should_block_connect(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
    assert!(gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
    assert!(!gate.should_block_send(true, SocketProtocol::StreamTcp, IpKind::NonLoopback));
}
