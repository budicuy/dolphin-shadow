// Copyright (c) budicuy by dolphin developer 2026
//! Operasi I/O Named Pipe AF_UNIX: connect, disconnect, read, write, peek, wait, release, dan cancel per-device.

use super::reactor::*;
use super::*;

pub(crate) extern "win64" fn k32_connect_named_pipe(h_pipe: u64, lp_overlapped: *mut OverlappedLayout) -> i32 {
    let Some(pipe) = lookup_pipe_by_handle(h_pipe) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    };
    // Bersihkan handle worker accept sebelumnya bila ada.
    if let Some(prev_th) = pipe.active_accept_thread.lock().take() {
        let _ = crate::win32::kernel32::win64_wait_for_single_object(prev_th, 1000);
        let _ = crate::win32::kernel32::win64_close_handle(prev_th);
    }
    if pipe.connected_fd.lock().is_some() {
        if !lp_overlapped.is_null() {
            complete_overlapped_io(h_pipe, lp_overlapped, 0);
        }
        set_last_error_code(ERROR_PIPE_CONNECTED);
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    }
    if let Some(lfd) = pipe.listener_fd
        && let Some(client_fd) = try_accept_prequeued(lfd)
    {
        *pipe.connected_fd.lock() = Some(Arc::new(OwnedSocketFd(client_fd)));
        if !lp_overlapped.is_null() {
            complete_overlapped_io(h_pipe, lp_overlapped, 0);
        }
        set_last_error_code(ERROR_PIPE_CONNECTED);
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    }
    if !lp_overlapped.is_null() {
        // SAFETY: `lp_overlapped` diverifikasi non-null writable 32 byte.
        unsafe {
            (*lp_overlapped).internal = STATUS_PENDING;
            (*lp_overlapped).internal_high = 0;
        }
        let _ = LinuxNtSyncDevice::reset_event_raw(pipe.io_done_event);
        let pending = Box::into_raw(Box::new(PendingAccept {
            pipe: Arc::clone(&pipe),
            h_pipe,
            overlapped: SendOverlappedPtr(lp_overlapped),
        }));
        let th = win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(async_accept_worker),
            pending.cast::<u8>(),
            0,
            core::ptr::null_mut(),
        );
        if th == 0 {
            // SAFETY: Thread gagal dibuat, sehingga ownership `pending` kembali ke sini.
            let _ = unsafe { Box::from_raw(pending) };
            let _ = LinuxNtSyncDevice::set_event_raw(pipe.io_done_event);
            set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            return 0;
        }
        *pipe.active_accept_thread.lock() = Some(th);
        set_last_error_code(ERROR_IO_PENDING);
        let sock_label = core::str::from_utf8(
            pipe.pipe_file_nul
                .strip_suffix(&[0])
                .unwrap_or(&pipe.pipe_file_nul),
        )
        .unwrap_or("?");
        log_pipe_event("connect", sock_label, pipe.is_message_mode, "pending");
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    }
    let sock_label = core::str::from_utf8(
        pipe.pipe_file_nul
            .strip_suffix(&[0])
            .unwrap_or(&pipe.pipe_file_nul),
    )
    .unwrap_or("?");
    match wait_and_accept_connection(&pipe) {
        Ok(client_fd) => {
            *pipe.connected_fd.lock() = Some(Arc::new(OwnedSocketFd(client_fd)));
            set_last_error_code(Win32Error::ERROR_SUCCESS.0);
            log_pipe_event("connect", sock_label, pipe.is_message_mode, "ok");
            trace_named_call("kernel32.dll", "ConnectNamedPipe", 1);
            1
        }
        Err(err) => {
            set_last_error_code(err);
            log_pipe_event("connect", sock_label, pipe.is_message_mode, "err");
            trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
            0
        }
    }
}

/// read_named_pipe - Membaca data dari `HandleEntry::NamedPipe` berbasis `AF_UNIX`.
///
/// Mendukung baca sinkron (`overlapped.is_null()`) dan asinkron `OVERLAPPED` berbasis
/// reactor `poll` bersama yang mengirim penyelesaian ke event & IOCP tanpa memblokir IO thread.
///
/// # Parameters
/// - `h_pipe`: Handle Win32 named pipe untuk notifikasi IOCP pada mode `OVERLAPPED`.
/// - `id`: `NamedPipeId` objek pipe.
/// - `buf`: Buffer tujuan yang writable sepanjang `len` byte.
/// - `len`: Kapasitas baca dalam byte.
/// - `read_out`: Output jumlah byte yang berhasil dibaca.
/// - `overlapped`: Metadata `OVERLAPPED` opsional (null = sinkron, non-null = asinkron).
///
/// # Returns
/// `1` bila berhasil membaca langsung, `0` bila tertunda (`ERROR_IO_PENDING`) atau error/EOF.
///
/// # Context
/// Dipanggil dari `win64_read_file`.
pub(crate) fn read_named_pipe(
    h_pipe: u64,
    id: NamedPipeId,
    buf: *mut u8,
    len: u32,
    read_out: *mut u32,
    overlapped: *mut OverlappedLayout,
) -> i32 {
    let Some(pipe) = lookup_pipe_by_id(id) else {
        if !read_out.is_null() {
            // SAFETY: Pemanggil menjamin `read_out` writable.
            unsafe { read_out.write(0) };
        }
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let Some(sock) = pipe.connected_fd.lock().clone() else {
        if !read_out.is_null() {
            // SAFETY: Pemanggil menjamin `read_out` writable.
            unsafe { read_out.write(0) };
        }
        set_last_error_code(ERROR_BROKEN_PIPE);
        return 0;
    };
    let fd = sock.fd();
    let want = usize::try_from(len).unwrap_or(0);

    if !overlapped.is_null() {
        if pipe.closed.load(Ordering::Acquire) {
            if !read_out.is_null() {
                // SAFETY: Pemanggil menjamin `read_out` writable.
                unsafe { read_out.write(0) };
            }
            set_last_error_code(ERROR_BROKEN_PIPE);
            return 0;
        }
        // Coba baca non-blocking terlebih dahulu bila data sudah tersedia di buffer socket.
        // SAFETY: Pemanggil menjamin `buf` writable sepanjang `want` byte.
        match unsafe {
            sys_recvfrom(
                fd,
                buf,
                want,
                MSG_DONTWAIT,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        } {
            Ok(0)
            | Err(Errno::ECONNRESET)
            | Err(Errno::ENOTCONN)
            | Err(Errno::EPIPE) => {
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
            Ok(n) => {
                let count = u32::try_from(n).unwrap_or(len);
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(count) };
                }
                complete_overlapped_io(h_pipe, overlapped, count);
                let _ = LinuxNtSyncDevice::set_event_raw(pipe.io_done_event);
                set_last_error_code(Win32Error::ERROR_SUCCESS.0);
                return 1;
            }
            Err(Errno::EAGAIN) | Err(Errno::EINTR) => {
                // SAFETY: `overlapped` non-null writable 32 byte sesuai kontrak Win32.
                let h_event = unsafe {
                    (*overlapped).internal = STATUS_PENDING;
                    (*overlapped).internal_high = 0;
                    (*overlapped).h_event
                };
                let clean_event = h_event & !1u64;
                if clean_event != 0 {
                    let _ = win64_reset_event(clean_event);
                }
                let _ = LinuxNtSyncDevice::reset_event_raw(pipe.io_done_event);
                let owner_dev = pipe.owner_device_fd;
                let Some(wake_fd) = ensure_pipe_reactor_started(owner_dev) else {
                    set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                    return 0;
                };
                PENDING_PIPE_READS.lock().push(PendingPipeRead {
                    pipe,
                    sock,
                    h_pipe,
                    buf_addr: buf.addr(),
                    len,
                    overlapped_addr: overlapped.addr(),
                });
                signal_cancel_eventfd(wake_fd);
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_IO_PENDING);
                return 0;
            }
            Err(_) => {
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
        }
    }

    pipe.active_waiters.fetch_add(1, Ordering::AcqRel);
    let _waiter_guard = WaiterGuard(&pipe);
    loop {
        if pipe.closed.load(Ordering::Acquire) {
            if !read_out.is_null() {
                // SAFETY: Pemanggil menjamin `read_out` writable.
                unsafe { read_out.write(0) };
            }
            set_last_error_code(ERROR_BROKEN_PIPE);
            return 0;
        }
        let mut fds = [
            PollFdLayout {
                fd: fd.as_raw(),
                events: POLLIN,
                revents: 0,
            },
            PollFdLayout {
                fd: pipe.cancel_eventfd.as_raw(),
                events: POLLIN,
                revents: 0,
            },
        ];
        match sys_poll(&mut fds, -1) {
            Ok(_) => {
                if (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) != 0
                    || pipe.closed.load(Ordering::Acquire)
                {
                    if !read_out.is_null() {
                        // SAFETY: Pemanggil menjamin `read_out` writable.
                        unsafe { read_out.write(0) };
                    }
                    set_last_error_code(ERROR_BROKEN_PIPE);
                    return 0;
                }
                if (fds[0].revents & (POLLIN | POLLERR | POLLHUP)) == 0 {
                    continue;
                }
            }
            Err(Errno::EINTR) => continue,
            Err(_) => {
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
        }
        // SAFETY: Pemanggil menjamin `buf` writable sepanjang `want` byte.
        match unsafe {
            sys_recvfrom(
                fd,
                buf,
                want,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        } {
            Ok(0) => {
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
            Ok(n) => {
                let count = u32::try_from(n).unwrap_or(len);
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(count) };
                }
                set_last_error_code(Win32Error::ERROR_SUCCESS.0);
                return 1;
            }
            Err(Errno::EINTR) => continue,
            Err(Errno::ECONNRESET) | Err(Errno::ENOTCONN) | Err(Errno::EPIPE) => {
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
            Err(_) => {
                if !read_out.is_null() {
                    // SAFETY: Pemanggil menjamin `read_out` writable.
                    unsafe { read_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
        }
    }
}

/// write_named_pipe - Menulis data ke `HandleEntry::NamedPipe` dengan `MSG_NOSIGNAL`.
///
/// # Parameters
/// - `id`: `NamedPipeId` objek pipe.
/// - `buf`: Buffer sumber sepanjang `len` byte.
/// - `len`: Jumlah byte yang ditulis.
/// - `written_out`: Output jumlah byte terkirim.
/// - `_overlapped`: Metadata `OVERLAPPED` opsional (penyelesaian dilakukan oleh pemanggil).
///
/// # Returns
/// `1` bila berhasil mengirim, `0` bila peer tutup (`ERROR_BROKEN_PIPE = 109`).
///
/// # Context
/// Dipanggil dari `win64_write_file`.
pub(crate) fn write_named_pipe(
    id: NamedPipeId,
    buf: *const u8,
    len: u32,
    written_out: *mut u32,
    _overlapped: *mut OverlappedLayout,
) -> i32 {
    let Some(pipe) = lookup_pipe_by_id(id) else {
        if !written_out.is_null() {
            // SAFETY: Pemanggil menjamin `written_out` writable.
            unsafe { written_out.write(0) };
        }
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let Some(sock) = pipe.connected_fd.lock().clone() else {
        if !written_out.is_null() {
            // SAFETY: Pemanggil menjamin `written_out` writable.
            unsafe { written_out.write(0) };
        }
        set_last_error_code(ERROR_BROKEN_PIPE);
        return 0;
    };
    let fd = sock.fd();
    let send_len = usize::try_from(len).unwrap_or(0);
    let mut total_sent = 0usize;
    loop {
        let remaining = send_len.saturating_sub(total_sent);
        // SAFETY: Pemanggil menjamin `buf` readable sepanjang `send_len` byte.
        match unsafe {
            sys_sendto(
                fd,
                buf.add(total_sent),
                remaining,
                MSG_NOSIGNAL,
                core::ptr::null(),
                0,
            )
        } {
            Ok(n) => {
                total_sent = total_sent.saturating_add(n);
                if pipe.is_message_mode || total_sent >= send_len || n == 0 {
                    let count = u32::try_from(total_sent).unwrap_or(len);
                    if !written_out.is_null() {
                        // SAFETY: Pemanggil menjamin `written_out` writable.
                        unsafe { written_out.write(count) };
                    }
                    set_last_error_code(Win32Error::ERROR_SUCCESS.0);
                    return 1;
                }
            }
            Err(Errno::EINTR) => continue,
            Err(_) => {
                if !written_out.is_null() {
                    // SAFETY: Pemanggil menjamin `written_out` writable.
                    unsafe { written_out.write(0) };
                }
                set_last_error_code(ERROR_BROKEN_PIPE);
                return 0;
            }
        }
    }
}

/// waitable_event_for_named_pipe - Mengambil `NtSyncObjectId` manual-reset milik pipe untuk `WaitFor*`.
///
/// # Parameters
/// - `id`: `NamedPipeId` objek pipe.
///
/// # Returns
/// `Some(NtSyncObjectId)` bila pipe masih aktif.
pub(crate) fn waitable_event_for_named_pipe(id: NamedPipeId) -> Option<NtSyncObjectId> {
    lookup_pipe_by_id(id).map(|p| p.io_done_event)
}

/// release_named_pipe - Menutup instance pipe, membangunkan `ConnectNamedPipe`, dan melepas record.
///
/// # Parameters
/// - `id`: `NamedPipeId` objek pipe yang ditutup dari `HandleTable`.
pub(crate) fn release_named_pipe(id: NamedPipeId) {
    let removed = {
        let mut guard = NAMED_PIPES.lock();
        guard
            .iter()
            .position(|r| r.id == id)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(pipe) = removed {
        pipe.closed.store(true, Ordering::Release);
        signal_cancel_eventfd(pipe.cancel_eventfd);
        // Batalkan & selesaikan seluruh ReadFile OVERLAPPED tertunda sebelum melepas fd.
        {
            let _io_guard = REACTOR_IO_LOCK.lock();
            let mut completed: SmallVec<[CompletedPipeRead; 8]> = SmallVec::new();
            {
                let mut pending = PENDING_PIPE_READS.lock();
                let mut idx = 0usize;
                while idx < pending.len() {
                    if pending[idx].pipe.id == pipe.id {
                        let item = pending.swap_remove(idx);
                        completed.push(CompletedPipeRead {
                            h_pipe: item.h_pipe,
                            overlapped_addr: item.overlapped_addr,
                            io_done_event: item.pipe.io_done_event,
                            result: Err(STATUS_CANCELLED),
                        });
                    } else {
                        idx = idx.saturating_add(1);
                    }
                }
            }
            finish_completed_pipe_reads(&completed);
        }
        wake_pipe_reactor(pipe.owner_device_fd);
        // Lepas referensi `Arc<OwnedSocketFd>` lokal tanpa memanggil `shutdown(SHUT_RDWR)`,
        // karena `shutdown()` merusak deskripsi socket kernel milik salinan `dup()` / proses anak.
        let _ = pipe.connected_fd.lock().take();
        // Tunggu worker `async_accept_worker` selesai menulis `OVERLAPPED` sebelum `CloseHandle` kembali.
        if let Some(th) = pipe.active_accept_thread.lock().take() {
            let _ = crate::win32::kernel32::win64_wait_for_single_object(th, 1000);
            let _ = crate::win32::kernel32::win64_close_handle(th);
        }
        let _ = LinuxNtSyncDevice::set_event_raw(pipe.io_done_event);
    }
}

/// k32_wait_named_pipe_w - Menunggu hingga endpoint named pipe `AF_UNIX` tersedia di direktori IPC.
///
/// # Parameters
/// - `name`: Nama pipe UTF-16 berakhiran NUL.
/// - `timeout_ms`: Batas waktu tunggu dalam milidetik (`0` = default 50 ms).
///
/// # Returns
/// `1` bila socket pipe tersedia, `0` bila timeout atau tidak ditemukan.
pub(crate) extern "win64" fn k32_wait_named_pipe_w(name: *const u16, timeout_ms: u32) -> i32 {
    let Some(name_bytes) = read_wide_pipe_name(name) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(name_str) = core::str::from_utf8(&name_bytes) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let pipes_dir = resolve_pipes_dir_nul();
    let pipe_file = crate::ipc::namespace::format_pipe_filename(name_str);
    let effective_ms = if timeout_ms == 0 {
        50
    } else if timeout_ms == u32::MAX {
        5000
    } else {
        timeout_ms.min(5000)
    };
    let start_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    let deadline_ns = start_ns.saturating_add(u64::from(effective_ms).saturating_mul(1_000_000));
    loop {
        if let Ok(dir_fd) = sys_openat(
            FileDescriptor::AT_FDCWD,
            &pipes_dir,
            O_DIRECTORY | O_PATH | O_CLOEXEC,
            0,
        ) {
            let exists = sys_openat(dir_fd, &pipe_file, O_PATH | O_CLOEXEC, 0).map(|fd| {
                let _ = sys_close(fd);
            });
            let _ = sys_close(dir_fd);
            if exists.is_ok() {
                set_last_error_code(Win32Error::ERROR_SUCCESS.0);
                trace_named_call("kernel32.dll", "WaitNamedPipeW", 1);
                return 1;
            }
        }
        if sys_clock_gettime_monotonic_ns().unwrap_or(deadline_ns) >= deadline_ns {
            set_last_error_code(ERROR_FILE_NOT_FOUND);
            trace_named_call("kernel32.dll", "WaitNamedPipeW", 0);
            return 0;
        }
        let _ = sys_poll(&mut [], 5);
    }
}

/// k32_peek_named_pipe - Mengintip data pada named pipe tanpa mengonsumsi byte dari socket.
///
/// # Parameters
/// - `h_pipe`: Handle pipe aktif.
/// - `buffer`: Buffer output opsional.
/// - `buffer_size`: Ukuran `buffer`.
/// - `bytes_read`: Output jumlah byte yang disalin ke `buffer`.
/// - `total_bytes_avail`: Output jumlah byte tersedia di antrean.
/// - `bytes_left_this_msg`: Output sisa byte pada pesan saat ini.
///
/// # Returns
/// `1` bila berhasil (termasuk saat 0 byte tersedia), `0` bila handle invalid atau peer tutup.
pub(crate) extern "win64" fn k32_peek_named_pipe(
    h_pipe: u64,
    buffer: *mut u8,
    buffer_size: u32,
    bytes_read: *mut u32,
    total_bytes_avail: *mut u32,
    bytes_left_this_msg: *mut u32,
) -> i32 {
    let Some(pipe) = lookup_pipe_by_handle(h_pipe) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let Some(sock) = pipe.connected_fd.lock().clone() else {
        set_last_error_code(ERROR_BROKEN_PIPE);
        return 0;
    };
    let fd = sock.fd();
    let mut scratch = [0u8; 4096];
    let (peek_ptr, peek_len) = if !buffer.is_null() && buffer_size > 0 {
        (buffer, usize::try_from(buffer_size).unwrap_or(0))
    } else {
        (scratch.as_mut_ptr(), scratch.len())
    };
    let peek_flags = if pipe.is_message_mode {
        MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC
    } else {
        MSG_PEEK | MSG_DONTWAIT
    };
    // SAFETY: `peek_ptr` writable sepanjang `peek_len` byte.
    let res = unsafe {
        sys_recvfrom(
            fd,
            peek_ptr,
            peek_len,
            peek_flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    match res {
        Ok(0) => {
            set_last_error_code(ERROR_BROKEN_PIPE);
            0
        }
        Ok(n) => {
            let mut avail = u32::try_from(n).unwrap_or(u32::MAX);
            if !pipe.is_message_mode
                && let Ok(fionread) = sys_ioctl_fionread(fd)
            {
                avail = avail.max(fionread);
            }
            if !bytes_read.is_null() {
                let copied = if !buffer.is_null() && buffer_size > 0 {
                    u32::try_from(n).unwrap_or(buffer_size).min(buffer_size)
                } else {
                    0
                };
                // SAFETY: Pemanggil menjamin `bytes_read` writable.
                unsafe { bytes_read.write(copied) };
            }
            if !total_bytes_avail.is_null() {
                // SAFETY: Pemanggil menjamin `total_bytes_avail` writable.
                unsafe { total_bytes_avail.write(avail) };
            }
            if !bytes_left_this_msg.is_null() {
                // SAFETY: Pemanggil menjamin `bytes_left_this_msg` writable.
                unsafe { bytes_left_this_msg.write(avail) };
            }
            set_last_error_code(Win32Error::ERROR_SUCCESS.0);
            1
        }
        Err(Errno::EAGAIN) => {
            if !bytes_read.is_null() {
                // SAFETY: Pemanggil menjamin `bytes_read` writable.
                unsafe { bytes_read.write(0) };
            }
            if !total_bytes_avail.is_null() {
                // SAFETY: Pemanggil menjamin `total_bytes_avail` writable.
                unsafe { total_bytes_avail.write(0) };
            }
            if !bytes_left_this_msg.is_null() {
                // SAFETY: Pemanggil menjamin `bytes_left_this_msg` writable.
                unsafe { bytes_left_this_msg.write(0) };
            }
            set_last_error_code(Win32Error::ERROR_SUCCESS.0);
            1
        }
        Err(_) => {
            set_last_error_code(ERROR_BROKEN_PIPE);
            0
        }
    }
}

/// k32_set_named_pipe_handle_state - Mengatur mode baca/tulis pada handle named pipe aktif.
///
/// # Parameters
/// - `h_pipe`: Handle named pipe yang harus valid.
/// - `_lp_mode`: Pointer opsional ke mode baru.
/// - `_lp_max_collection_count`: Pointer opsional batas agregasi.
/// - `_lp_collect_data_timeout`: Pointer opsional timeout agregasi.
///
/// # Returns
/// `1` bila handle pipe valid, `0` dengan `ERROR_INVALID_HANDLE` bila tidak.
pub(crate) extern "win64" fn k32_set_named_pipe_handle_state(
    h_pipe: u64,
    _lp_mode: *const u32,
    _lp_max_collection_count: *const u32,
    _lp_collect_data_timeout: *const u32,
) -> i32 {
    if lookup_pipe_by_handle(h_pipe).is_none() {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    }
    set_last_error_code(Win32Error::ERROR_SUCCESS.0);
    1
}

pub(crate) extern "win64" fn k32_disconnect_named_pipe(h_pipe: u64) -> i32 {
    let Some(pipe) = lookup_pipe_by_handle(h_pipe) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    if pipe.active_waiters.load(Ordering::Acquire) > 0 {
        signal_cancel_eventfd(pipe.cancel_eventfd);
    }
    if let Some(sock) = pipe.connected_fd.lock().take() {
        let _ = sys_shutdown(sock.fd(), SHUT_RDWR);
    }
    if let Some(th) = pipe.active_accept_thread.lock().take() {
        let _ = crate::win32::kernel32::win64_wait_for_single_object(th, 1000);
        let _ = crate::win32::kernel32::win64_close_handle(th);
    }
    let _ = LinuxNtSyncDevice::set_event_raw(pipe.io_done_event);
    1
}

/// cancel_named_pipes_for_device - Membangunkan thread `ConnectNamedPipe` milik runtime tertentu.
///
/// # Parameters
/// - `device_fd`: File descriptor `/dev/ntsync` milik `SharedRuntimeState` yang sedang shutdown.
///
/// # Context
/// Dipanggil sebelum `reap_all()` agar shutdown satu runtime tidak mengganggu runtime lain pada test paralel.
pub(crate) fn cancel_named_pipes_for_device(device_fd: FileDescriptor) {
    let target_fd = device_fd.as_raw();
    let mut cancelled: Vec<Arc<NamedPipeRecord>> = Vec::new();
    {
        let mut guard = NAMED_PIPES.lock();
        let mut idx = 0usize;
        while idx < guard.len() {
            if guard[idx].owner_device_fd == target_fd {
                cancelled.push(guard.swap_remove(idx));
            } else {
                idx = idx.saturating_add(1);
            }
        }
    }
    for pipe in cancelled {
        pipe.closed.store(true, Ordering::Release);
        signal_cancel_eventfd(pipe.cancel_eventfd);
        let _ = LinuxNtSyncDevice::set_event_raw(pipe.io_done_event);
    }
    // Hentikan reactor OVERLAPPED milik runtime ini agar `reap_all()` bersih tanpa hang.
    {
        let _io_guard = REACTOR_IO_LOCK.lock();
        PENDING_PIPE_READS
            .lock()
            .retain(|item| item.pipe.owner_device_fd != target_fd);
    }
    let stopped_reactors: Vec<PipeReactorHandle> = {
        let mut reactors = PIPE_REACTORS.lock();
        let mut out = Vec::new();
        let mut idx = 0usize;
        while idx < reactors.len() {
            if reactors[idx].owner_device_fd == target_fd {
                out.push(reactors.swap_remove(idx));
            } else {
                idx = idx.saturating_add(1);
            }
        }
        out
    };
    for reactor in stopped_reactors {
        reactor.stop.store(true, Ordering::Release);
        signal_cancel_eventfd(reactor.wake_fd);
    }
}
