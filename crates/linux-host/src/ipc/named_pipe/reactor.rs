// Copyright (c) budicuy by dolphin developer 2026
//! Reactor asinkron OVERLAPPED untuk pembacaan Named Pipe `AF_UNIX` dan `CancelIoEx`.

use super::*;


pub(super) const STATUS_CANCELLED: u64 = 0xC000_0120;
pub(super) const STATUS_PIPE_BROKEN: u64 = 0xC000_014B;
pub(super) const ERROR_NOT_FOUND: u32 = 1168;

pub(super) struct PendingPipeRead {
    pub(super) pipe: Arc<NamedPipeRecord>,
    pub(super) sock: Arc<OwnedSocketFd>,
    pub(super) h_pipe: u64,
    pub(super) buf_addr: usize,
    pub(super) len: u32,
    pub(super) overlapped_addr: usize,
}

pub(super) struct PipeReactorHandle {
    pub(super) owner_device_fd: i32,
    pub(super) wake_fd: FileDescriptor,
    pub(super) stop: Arc<AtomicBool>,
}

pub(super) struct PipeReactorWorkerArgs {
    owner_device_fd: i32,
    wake_fd: FileDescriptor,
    stop: Arc<AtomicBool>,
}

pub(super) struct CompletedPipeRead {
    pub(super) h_pipe: u64,
    pub(super) overlapped_addr: usize,
    pub(super) io_done_event: NtSyncObjectId,
    pub(super) result: Result<u32, u64>,
}

pub(super) static REACTOR_IO_LOCK: FutexLock<()> = FutexLock::new(());
pub(super) static PENDING_PIPE_READS: FutexLock<Vec<PendingPipeRead>> = FutexLock::new(Vec::new());
pub(super) static PIPE_REACTORS: FutexLock<Vec<PipeReactorHandle>> = FutexLock::new(Vec::new());

pub(super) fn wake_pipe_reactor(owner_device_fd: i32) {
    let wake_fd = {
        let guard = PIPE_REACTORS.lock();
        guard
            .iter()
            .find(|r| r.owner_device_fd == owner_device_fd && !r.stop.load(Ordering::Acquire))
            .map(|r| r.wake_fd)
    };
    if let Some(fd) = wake_fd {
        signal_cancel_eventfd(fd);
    }
}

pub(super) fn finish_completed_pipe_reads(completed: &[CompletedPipeRead]) {
    for item in completed {
        let ov_ptr = core::ptr::with_exposed_provenance_mut::<OverlappedLayout>(
            item.overlapped_addr,
        );
        match item.result {
            Ok(bytes) => complete_overlapped_io(item.h_pipe, ov_ptr, bytes),
            Err(status) => complete_overlapped_io_error(item.h_pipe, ov_ptr, status),
        }
        let _ = LinuxNtSyncDevice::set_event_raw(item.io_done_event);
    }
}

extern "win64" fn pipe_reactor_worker(raw: *mut u8) -> u32 {
    // SAFETY: `raw` dialokasikan via `Box::into_raw(Box::new(PipeReactorWorkerArgs { ... }))`.
    let args = unsafe { Box::from_raw(raw.cast::<PipeReactorWorkerArgs>()) };
    let mut pollfds: Vec<PollFdLayout> = Vec::new();
    let mut ready_fds: SmallVec<[i32; 16]> = SmallVec::new();
    let mut completed: SmallVec<[CompletedPipeRead; 8]> = SmallVec::new();

    while !args.stop.load(Ordering::Acquire) {
        pollfds.clear();
        pollfds.push(PollFdLayout {
            fd: args.wake_fd.as_raw(),
            events: POLLIN,
            revents: 0,
        });
        {
            let pending = PENDING_PIPE_READS.lock();
            for item in pending.iter() {
                if item.pipe.owner_device_fd == args.owner_device_fd {
                    pollfds.push(PollFdLayout {
                        fd: item.sock.fd().as_raw(),
                        events: POLLIN,
                        revents: 0,
                    });
                }
            }
        }
        match sys_poll(&mut pollfds, -1) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(_) => break,
        }
        if (pollfds[0].revents & POLLIN) != 0 {
            drain_cancel_eventfd(args.wake_fd);
        }
        if args.stop.load(Ordering::Acquire) {
            break;
        }

        ready_fds.clear();
        for pfd in pollfds.iter().skip(1) {
            if (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                ready_fds.push(pfd.fd);
            }
        }

        let _io_guard = REACTOR_IO_LOCK.lock();
        completed.clear();
        {
            let mut pending = PENDING_PIPE_READS.lock();
            let mut idx = 0usize;
            while idx < pending.len() {
                if pending[idx].pipe.owner_device_fd != args.owner_device_fd {
                    idx = idx.saturating_add(1);
                    continue;
                }
                if pending[idx].pipe.closed.load(Ordering::Acquire) {
                    let item = pending.swap_remove(idx);
                    completed.push(CompletedPipeRead {
                        h_pipe: item.h_pipe,
                        overlapped_addr: item.overlapped_addr,
                        io_done_event: item.pipe.io_done_event,
                        result: Err(STATUS_CANCELLED),
                    });
                    continue;
                }
                let sock_raw = pending[idx].sock.fd().as_raw();
                if !ready_fds.contains(&sock_raw) {
                    idx = idx.saturating_add(1);
                    continue;
                }
                let buf_ptr = core::ptr::with_exposed_provenance_mut::<u8>(pending[idx].buf_addr);
                let want = usize::try_from(pending[idx].len).unwrap_or(0);
                // SAFETY: `REACTOR_IO_LOCK` mencegah `CancelIo`/`CloseHandle` membebaskan buffer selama recv non-blocking.
                match unsafe {
                    sys_recvfrom(
                        pending[idx].sock.fd(),
                        buf_ptr,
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
                        let item = pending.swap_remove(idx);
                        completed.push(CompletedPipeRead {
                            h_pipe: item.h_pipe,
                            overlapped_addr: item.overlapped_addr,
                            io_done_event: item.pipe.io_done_event,
                            result: Err(STATUS_PIPE_BROKEN),
                        });
                    }
                    Ok(n) => {
                        let item = pending.swap_remove(idx);
                        let count = u32::try_from(n).unwrap_or(item.len);
                        completed.push(CompletedPipeRead {
                            h_pipe: item.h_pipe,
                            overlapped_addr: item.overlapped_addr,
                            io_done_event: item.pipe.io_done_event,
                            result: Ok(count),
                        });
                    }
                    Err(Errno::EAGAIN) | Err(Errno::EINTR) => {
                        idx = idx.saturating_add(1);
                    }
                    Err(_) => {
                        let item = pending.swap_remove(idx);
                        completed.push(CompletedPipeRead {
                            h_pipe: item.h_pipe,
                            overlapped_addr: item.overlapped_addr,
                            io_done_event: item.pipe.io_done_event,
                            result: Err(STATUS_PIPE_BROKEN),
                        });
                    }
                }
            }
        }
        finish_completed_pipe_reads(&completed);
    }

    let _ = sys_close(args.wake_fd);
    0
}

pub(super) fn ensure_pipe_reactor_started(owner_device_fd: i32) -> Option<FileDescriptor> {
    let mut reactors = PIPE_REACTORS.lock();
    if let Some(existing) = reactors
        .iter()
        .find(|r| r.owner_device_fd == owner_device_fd && !r.stop.load(Ordering::Acquire))
    {
        return Some(existing.wake_fd);
    }
    let wake_fd = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC).ok()?;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_args = Box::into_raw(Box::new(PipeReactorWorkerArgs {
        owner_device_fd,
        wake_fd,
        stop: Arc::clone(&stop),
    }));
    reactors.push(PipeReactorHandle {
        owner_device_fd,
        wake_fd,
        stop: Arc::clone(&stop),
    });
    drop(reactors);

    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(pipe_reactor_worker),
        worker_args.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        PIPE_REACTORS
            .lock()
            .retain(|r| r.wake_fd.as_raw() != wake_fd.as_raw());
        // SAFETY: Thread gagal dibuat sehingga ownership `worker_args` kembali ke sini.
        let _ = unsafe { Box::from_raw(worker_args) };
        let _ = sys_close(wake_fd);
        return None;
    }
    let _ = crate::win32::kernel32::win64_close_handle(th);
    Some(wake_fd)
}

/// cancel_named_pipe_io - Membatalkan operasi `ReadFile` `OVERLAPPED` tertunda pada named pipe.
///
/// # Parameters
/// - `h_pipe`: Handle named pipe Win32 target.
/// - `overlapped_opt`: Jika non-null, hanya membatalkan operasi dengan pointer `OVERLAPPED` yang cocok.
///
/// # Returns
/// `Some(cancelled_count)` jika `h_pipe` adalah named pipe valid, `None` bila bukan.
pub(crate) fn cancel_named_pipe_io(
    h_pipe: u64,
    overlapped_opt: *const OverlappedLayout,
) -> Option<usize> {
    let pipe = lookup_pipe_by_handle(h_pipe)?;
    let target_ov = if overlapped_opt.is_null() {
        None
    } else {
        Some(overlapped_opt.addr())
    };
    let _io_guard = REACTOR_IO_LOCK.lock();
    let mut completed: SmallVec<[CompletedPipeRead; 8]> = SmallVec::new();
    {
        let mut pending = PENDING_PIPE_READS.lock();
        let mut idx = 0usize;
        while idx < pending.len() {
            let matches_pipe = pending[idx].h_pipe == h_pipe || pending[idx].pipe.id == pipe.id;
            let matches_ov = target_ov.is_none_or(|addr| pending[idx].overlapped_addr == addr);
            if matches_pipe && matches_ov {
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
    let count = completed.len();
    finish_completed_pipe_reads(&completed);
    drop(_io_guard);
    if count > 0 {
        wake_pipe_reactor(pipe.owner_device_fd);
    }
    Some(count)
}

pub(crate) extern "win64" fn k32_cancel_io_ex(h_file: u64, lp_overlapped: *const OverlappedLayout) -> i32 {
    if let Some(cancelled) =
        // SAFETY: `lp_overlapped` hanya digunakan sebagai kunci alamat di dalam `cancel_hid_overlapped`.
        unsafe { crate::runtime::hid_hook::cancel_hid_overlapped(h_file, lp_overlapped) }
    {
        if cancelled > 0 {
            set_last_error_code(Win32Error::ERROR_SUCCESS.0);
            trace_named_call("kernel32.dll", "CancelIoEx", 1);
            return 1;
        }
        set_last_error_code(ERROR_NOT_FOUND);
        trace_named_call("kernel32.dll", "CancelIoEx", 0);
        return 0;
    }
    if let Some(cancelled) = cancel_named_pipe_io(h_file, lp_overlapped) {
        if cancelled > 0 {
            set_last_error_code(Win32Error::ERROR_SUCCESS.0);
            trace_named_call("kernel32.dll", "CancelIoEx", 1);
            return 1;
        }
        set_last_error_code(ERROR_NOT_FOUND);
        trace_named_call("kernel32.dll", "CancelIoEx", 0);
        return 0;
    }
    if crate::win32::ws2_32::cancel_pending_socket_io(h_file, lp_overlapped) > 0 {
        set_last_error_code(Win32Error::ERROR_SUCCESS.0);
        trace_named_call("kernel32.dll", "CancelIoEx", 1);
        return 1;
    }
    set_last_error_code(ERROR_NOT_FOUND);
    trace_named_call("kernel32.dll", "CancelIoEx", 0);
    0
}

