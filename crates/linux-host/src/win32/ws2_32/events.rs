// Copyright (c) budicuy by dolphin developer 2026
//! Polling event Winsock2 (`select`, `WSAPoll`, `WSAEventSelect`, `WSAEnumNetworkEvents`, `WSAWaitForMultipleEvents`).

use super::*;
use super::reactor::*;
use super::socket::*;

pub(super) extern "win64" fn ws2_wsa_poll(fds: *mut WsaPollFdLayout, count: u32, timeout_ms: i32) -> i32 {
    if fds.is_null() || count == 0 {
        return 0;
    }
    let n = usize::try_from(count).unwrap_or(0);
    let mut win_items = SmallVec::<[WsaPollFdLayout; 32]>::with_capacity(n);
    let mut linux_fds = SmallVec::<[PollFdLayout; 32]>::with_capacity(n);
    for idx in 0..n {
        // SAFETY: Pemanggil Win64 menjamin `fds` readable sepanjang `n` elemen `WSAPOLLFD` (bisa unaligned).
        let Some(w) = (unsafe { crate::win32::guest_mem::read_opt(fds.add(idx)) }) else {
            ws2_set_last_error(WSAEINVAL);
            return SOCKET_ERROR;
        };
        let fd = i32::try_from(w.fd).unwrap_or(-1);
        let mut ev = 0i16;
        if (w.events & (WIN_POLLRDNORM | WIN_POLLRDBAND)) != 0 {
            ev |= POLLIN;
        }
        if (w.events & WIN_POLLWRNORM) != 0 {
            ev |= POLLOUT;
        }
        win_items.push(w);
        linux_fds.push(PollFdLayout {
            fd,
            events: ev,
            revents: 0,
        });
    }
    match sys_poll(&mut linux_fds, timeout_ms) {
        Ok(ready) => {
            for (idx, (win_item, lin_item)) in win_items.iter_mut().zip(linux_fds.iter()).enumerate() {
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
                // SAFETY: `idx < n` dan `fds` writable sepanjang `n` elemen `WSAPOLLFD` (bisa unaligned).
                unsafe { crate::win32::guest_mem::write_opt(fds.add(idx), *win_item) };
            }
            i32::try_from(ready).unwrap_or(0)
        }
        Err(err) => {
            ws2_set_last_error(errno_to_wsa(err));
            SOCKET_ERROR
        }
    }
}

pub(super) extern "win64" fn ws2_create_event() -> u64 {
    with_active_runtime(|state| {
        let obj = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(obj))
            .map(|h| h.0)
    })
    .flatten()
    .unwrap_or(0)
}

pub(super) extern "win64" fn ws2_close_event(ev: u64) -> i32 {
    EVENT_SELECT_TABLE
        .lock()
        .retain(|b| b.event_handle != ev);
    with_active_runtime(|state| {
        state.close_handle_inner(windows_runtime::core::nt_types::Handle(ev)).ok
    })
    .unwrap_or(0)
}

pub(super) extern "win64" fn ws2_reset_event(ev: u64) -> i32 {
    let ok = with_active_runtime(|state| match state.handles.get(windows_runtime::core::nt_types::Handle(ev)) {
        Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(id)) => {
            i32::from(state.ntsync.reset_event(id).is_ok())
        }
        _ => 0,
    })
    .unwrap_or(0);
    if ok != 0 {
        let mut wake = false;
        let mut table = EVENT_SELECT_TABLE.lock();
        for b in table.iter_mut() {
            if b.event_handle == ev && b.signaled {
                b.signaled = false;
                wake = true;
            }
        }
        drop(table);
        if wake {
            wake_all_socket_reactors();
        }
    }
    ok
}


pub(super) extern "win64" fn ws2_fd_isset(sock: u64, set_ptr: *const u8) -> i32 {
    let mut socks = SmallVec::<[u64; 64]>::new();
    read_fd_set(set_ptr, &mut socks);
    i32::from(socks.contains(&sock))
}

pub(super) extern "win64" fn ws2_select(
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
    let mut invalid_sock = false;
    let mut add_fd = |sock: u64, ev: i16| {
        let Ok(fd) = i32::try_from(sock) else {
            invalid_sock = true;
            return;
        };
        if lookup_socket_meta(fd).is_none() {
            invalid_sock = true;
            return;
        }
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
    if invalid_sock {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    if pfds.is_empty() {
        if timeout_ms > 0 {
            let _ = crate::platform::syscall::sys_nanosleep(u64::try_from(timeout_ms).unwrap_or(0).saturating_mul(1_000_000));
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

pub(super) extern "win64" fn ws2_event_select(sock: u64, event_handle: u64, network_events: i32) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if lookup_socket_meta(fd_i32).is_none() {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    // Kontrak Wine server/sock.c:3112: WSAEventSelect SELALU menyetel nonblocking = true,
    // termasuk saat (NULL, 0). Hanya ioctlsocket(FIONBIO, 0) saat event_mask == 0 yang mengembalikannya.
    set_socket_nonblocking(fd_i32, true);
    set_socket_event_mask(fd_i32, if event_handle != 0 { network_events } else { 0 });
    let owner_device_fd = current_ntsync_device_fd().unwrap_or(-1);
    let event_obj = if event_handle != 0 { resolve_event_obj(event_handle) } else { None };
    let mut table = EVENT_SELECT_TABLE.lock();
    table.retain(|b| b.fd != fd_i32);
    if event_handle != 0 && network_events != 0 {
        table.push(EventSelectBinding {
            owner_device_fd,
            event_handle,
            event_obj,
            fd: fd_i32,
            network_events,
            connect_reported: false,
            signaled: false,
        });
    }
    drop(table);
    if event_handle != 0 && network_events != 0 && owner_device_fd >= 0 {
        ensure_socket_reactor_started(owner_device_fd);
    }
    0
}

pub(super) extern "win64" fn ws2_enum_network_events(
    sock: u64,
    event_handle: u64,
    out_ptr: *mut u8,
) -> i32 {
    let Ok(fd_i32) = i32::try_from(sock) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    let Some(snap) = snapshot_socket_meta(fd_i32) else {
        ws2_set_last_error(WSAENOTSOCK);
        return SOCKET_ERROR;
    };
    if out_ptr.is_null() {
        ws2_set_last_error(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let unconnected_tcp = snap.proto == SocketProtocol::StreamTcp && !snap.connect_started && !snap.listening;
    if unconnected_tcp {
        // Pada Linux, socket TCP yang belum `connect`/`listen` mengembalikan `POLLOUT|POLLHUP`.
        // SAFETY: `WSANETWORKEVENTS` berukuran 44 byte.
        unsafe { core::ptr::write_bytes(out_ptr, 0, 44) };
        if event_handle != 0 {
            let _ = ws2_reset_event(event_handle);
        }
        return 0;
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
            let report_conn = (rev & (POLLOUT | POLLERR | POLLHUP)) != 0
                && (b.network_events & FD_CONNECT) != 0
                && !b.connect_reported
                && snap.connect_started;
            if report_conn {
                b.connect_reported = true;
            }
            b.signaled = false;
            (b.network_events, report_conn)
        } else {
            (FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE, false)
        }
    };
    let mut so_err_wsa = 0i32;
    if (rev & (POLLERR | POLLHUP)) != 0 || should_report_connect {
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
    if should_report_connect && so_err_wsa == 0 {
        mark_socket_connected(fd_i32);
    }
    let is_connected = snap.connected || (should_report_connect && so_err_wsa == 0);
    let mut fired = 0i32;
    let mut err_codes = [0i32; 10];
    if (rev & POLLIN) != 0 && (mask & FD_ACCEPT) != 0 && snap.listening {
        fired |= FD_ACCEPT;
        if so_err_wsa != 0 {
            err_codes[3] = so_err_wsa;
        }
    }
    if (rev & POLLIN) != 0 && (mask & FD_READ) != 0 && (is_connected || snap.proto != SocketProtocol::StreamTcp) {
        fired |= FD_READ;
        if so_err_wsa != 0 {
            err_codes[0] = so_err_wsa;
        }
    }
    if (rev & POLLOUT) != 0 && (mask & FD_WRITE) != 0 && (rev & POLLERR) == 0 && so_err_wsa == 0 && (is_connected || snap.proto != SocketProtocol::StreamTcp) {
        fired |= FD_WRITE;
    }
    if should_report_connect {
        fired |= FD_CONNECT;
        if so_err_wsa != 0 {
            err_codes[4] = so_err_wsa;
        }
    }
    if (rev & (POLLHUP | POLLERR)) != 0 && (mask & FD_CLOSE) != 0 && !should_report_connect && (is_connected || snap.proto != SocketProtocol::StreamTcp) {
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
    wake_all_socket_reactors();
    0
}

fn check_ntsync_event_signaled(ev_handle: u64) -> Option<bool> {
    let (device_fd, obj_id) = with_active_runtime(|state| {
        match state.handles.get(windows_runtime::core::nt_types::Handle(ev_handle)) {
            Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(id)) => {
                Some((state.ntsync.device_fd(), id))
            }
            _ => None,
        }
    })
    .flatten()?;
    match crate::platform::ntsync_device::LinuxNtSyncDevice::wait_single_raw(device_fd, obj_id, 0) {
        Ok(windows_runtime::sync::ntsync::NtSyncWaitOutcome::Signaled) => Some(true),
        Ok(windows_runtime::sync::ntsync::NtSyncWaitOutcome::TimedOut) => Some(false),
        Err(_) => Some(false),
    }
}

pub(super) extern "win64" fn ws2_wait_for_multiple_events(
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
    let start_ns = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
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
                    let Some(snap) = snapshot_socket_meta(b.fd) else {
                        continue;
                    };
                    if snap.proto == SocketProtocol::StreamTcp
                        && !snap.connect_started
                        && !snap.listening
                    {
                        continue;
                    }
                    let mut ev = 0i16;
                    if (b.network_events & (FD_READ | FD_ACCEPT)) != 0 {
                        ev |= POLLIN;
                    }
                    if ((b.network_events & FD_WRITE) != 0
                        && (snap.connected || snap.proto != SocketProtocol::StreamTcp))
                        || ((b.network_events & FD_CONNECT) != 0
                            && !b.connect_reported
                            && snap.connect_started)
                    {
                        ev |= POLLOUT;
                    }
                    if (b.network_events & FD_CLOSE) != 0
                        && (snap.connected || snap.proto != SocketProtocol::StreamTcp)
                    {
                        ev |= POLLERR | POLLHUP;
                    }
                    if ev != 0 {
                        pfds.push(PollFdLayout {
                            fd: b.fd,
                            events: ev,
                            revents: 0,
                        });
                        pfd_event_idx.push(i);
                    }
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
        let now_ns = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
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
            let _ = crate::platform::syscall::sys_nanosleep(sleep_ms.saturating_mul(1_000_000));
        }
    }
}

