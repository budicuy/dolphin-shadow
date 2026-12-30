// Copyright (c) budicuy by dolphin developer 2026
//! Mesin Named Pipe AF_UNIX: tabel pipa, reactor OVERLAPPED async, `CancelIoEx`, dan pembuatan/pendaftaran pipa.

mod io;
mod reactor;
#[cfg(test)]
mod tests;

pub(crate) use io::{
    cancel_named_pipes_for_device, k32_connect_named_pipe, k32_disconnect_named_pipe,
    k32_peek_named_pipe, k32_set_named_pipe_handle_state, k32_wait_named_pipe_w,
    read_named_pipe, release_named_pipe, waitable_event_for_named_pipe, write_named_pipe,
};
pub(crate) use reactor::{cancel_named_pipe_io, k32_cancel_io_ex};

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{Handle, NamedPipeId, Win32Error};
use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId};

use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::platform::syscall::{
    AF_UNIX, EFD_CLOEXEC, EFD_NONBLOCK, Errno, FileDescriptor, MSG_DONTWAIT, MSG_NOSIGNAL,
    MSG_PEEK, MSG_TRUNC, O_CLOEXEC, O_DIRECTORY, O_PATH, POLLERR, POLLHUP, POLLIN, PollFdLayout,
    SHUT_RDWR, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM, sys_accept4,
    sys_clock_gettime_monotonic_ns, sys_close, sys_eventfd2, sys_getpid, sys_ioctl_fionread,
    sys_listen, sys_openat, sys_poll, sys_read, sys_recvfrom, sys_sendto, sys_shutdown, sys_socket,
    sys_write,
};
use crate::runtime::sync_primitives::FutexLock;
use crate::win32::kernel32::{
    OverlappedLayout, complete_overlapped_io, complete_overlapped_io_error, set_last_error_code,
    trace_named_call, win64_create_thread, win64_reset_event, win64_set_event, with_runtime,
};

pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;

// --- Implementasi hot-path `kernel32.dll` ---


pub(super) const INVALID_HANDLE_VALUE: u64 = u64::MAX;
pub(super) const STATUS_PENDING: u64 = 0x0000_0103;
pub(super) const ERROR_FILE_NOT_FOUND: u32 = 2;
pub(super) const ERROR_BROKEN_PIPE: u32 = 109;
pub(super) const ERROR_PIPE_BUSY: u32 = 231;
pub(super) const ERROR_PIPE_CONNECTED: u32 = 535;
pub(super) const ERROR_OPERATION_ABORTED: u32 = 995;
pub(super) const ERROR_IO_PENDING: u32 = 997;
pub(super) const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;

pub(super) struct OwnedSocketFd(FileDescriptor);

impl OwnedSocketFd {
    pub(super) fn fd(&self) -> FileDescriptor {
        self.0
    }
}

impl Drop for OwnedSocketFd {
    fn drop(&mut self) {
        let _ = sys_close(self.0);
    }
}

pub(super) struct NamedPipeRecord {
    pub(super) id: NamedPipeId,
    pub(super) listener_fd: Option<FileDescriptor>,
    pub(super) listener_ino: Option<u64>,
    pub(super) connected_fd: FutexLock<Option<Arc<OwnedSocketFd>>>,
    pub(super) cancel_eventfd: FileDescriptor,
    pub(super) io_done_event: NtSyncObjectId,
    pub(super) owner_device_fd: i32,
    pub(super) is_message_mode: bool,
    pub(super) pipe_dir_nul: SmallVec<[u8; 256]>,
    pub(super) pipe_file_nul: SmallVec<[u8; 32]>,
    pub(super) closed: AtomicBool,
    pub(super) active_waiters: AtomicU32,
    pub(super) active_accept_thread: FutexLock<Option<u64>>,
}

impl Drop for NamedPipeRecord {
    fn drop(&mut self) {
        let _ = self.connected_fd.lock().take();
        if let Some(lfd) = self.listener_fd.take() {
            let _ = sys_close(lfd);
            if let Some(ino) = self.listener_ino {
                let _ = crate::ipc::namespace::unlink_if_inode_matches(
                    &self.pipe_dir_nul,
                    &self.pipe_file_nul,
                    ino,
                );
            }
        }
        let _ = sys_close(self.cancel_eventfd);
        if let Ok(raw) = i32::try_from(self.io_done_event.0) {
            let _ = sys_close(FileDescriptor::from_raw(raw));
        }
    }
}

pub(super) struct SendOverlappedPtr(*mut OverlappedLayout);

// SAFETY: Pointer `OVERLAPPED` milik pemanggil dijamin tetap hidup hingga `async_accept_worker` selesai
// (dijamin oleh `release_named_pipe` yang menunggu `active_accept_thread` sebelum kembali).
unsafe impl Send for SendOverlappedPtr {}

pub(super) struct PendingAccept {
    pub(super) pipe: Arc<NamedPipeRecord>,
    pub(super) h_pipe: u64,
    pub(super) overlapped: SendOverlappedPtr,
}

pub(super) struct WaiterGuard<'a>(&'a NamedPipeRecord);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let prev = self.0.active_waiters.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && !self.0.closed.load(Ordering::Acquire) {
            drain_cancel_eventfd(self.0.cancel_eventfd);
        }
    }
}

static NEXT_NAMED_PIPE_ID: AtomicU32 = AtomicU32::new(1);
pub(super) static NAMED_PIPES: FutexLock<Vec<Arc<NamedPipeRecord>>> = FutexLock::new(Vec::new());
pub(super) fn resolve_pipes_dir_nul() -> SmallVec<[u8; 256]> {
    let mut root = crate::ipc::namespace::active_ipc_root();
    if root.is_empty() {
        root.extend_from_slice(b"/tmp/win64-ipc-");
        let mut digits = [0u8; 12];
        let mut n = sys_getpid();
        let mut pos = 0usize;
        if n == 0 {
            digits[0] = b'0';
            pos = 1;
        } else {
            while n > 0 {
                let d = (n % 10) as u8;
                digits[pos] = b'0'.saturating_add(d);
                n /= 10;
                pos += 1;
            }
        }
        while pos > 0 {
            pos -= 1;
            root.push(digits[pos]);
        }
    }
    let _ = crate::ipc::namespace::ensure_ipc_subdirs(&root);
    root.extend_from_slice(b"/pipes\0");
    root
}

pub(super) fn is_pipe_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 9 {
        return false;
    }
    let mut prefix = [0u8; 9];
    for (dst, &src) in prefix.iter_mut().zip(bytes[..9].iter()) {
        *dst = if src == b'/' {
            b'\\'
        } else {
            src.to_ascii_lowercase()
        };
    }
    &prefix == br"\\.\pipe\"
}

fn read_ansi_pipe_name(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::new();
    for idx in 0..4096usize {
        // SAFETY: `ptr` menunjuk string ANSI berakhiran NUL sesuai kontrak Win64.
        let ch = unsafe { ptr.add(idx).read() };
        if ch == 0 {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

pub(super) fn read_wide_pipe_name(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut units = SmallVec::<[u16; 128]>::new();
    for idx in 0..4096usize {
        // SAFETY: `ptr` menunjuk string UTF-16LE berakhiran NUL sesuai kontrak Win64.
        let ch = unsafe { ptr.add(idx).read() };
        if ch == 0 {
            return Some(windows_runtime::core::unicode::utf16le_to_utf8(&units));
        }
        units.push(ch);
    }
    None
}

pub(super) fn signal_cancel_eventfd(fd: FileDescriptor) {
    let one = 1u64.to_ne_bytes();
    let _ = sys_write(fd, &one);
}

pub(super) fn drain_cancel_eventfd(fd: FileDescriptor) {
    let mut buf = [0u8; 8];
    loop {
        match sys_read(fd, &mut buf) {
            Ok(0) | Err(Errno::EAGAIN) => break,
            Err(Errno::EINTR) => continue,
            _ => break,
        }
    }
}

pub(super) fn try_accept_prequeued(listener_fd: FileDescriptor) -> Option<FileDescriptor> {
    let mut fds = [PollFdLayout {
        fd: listener_fd.as_raw(),
        events: POLLIN,
        revents: 0,
    }];
    if !matches!(sys_poll(&mut fds, 0), Ok(n) if n > 0 && (fds[0].revents & POLLIN) != 0) {
        return None;
    }
    // SAFETY: `poll` melaporkan `POLLIN`, argumen null diizinkan oleh `accept4` Linux.
    unsafe {
        sys_accept4(
            listener_fd,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            SOCK_CLOEXEC,
        )
        .ok()
    }
}

fn probe_socket_is_stale(pipes_dir: &[u8], pipe_file: &[u8]) -> bool {
    let Ok(probe_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) else {
        return false;
    };
    let stale = matches!(
        crate::ipc::namespace::connect_unix_socket_in_dir(pipes_dir, pipe_file, probe_fd),
        Err(Errno::ECONNREFUSED)
    );
    let _ = sys_close(probe_fd);
    stale
}

pub(super) fn lookup_pipe_by_id(id: NamedPipeId) -> Option<Arc<NamedPipeRecord>> {
    NAMED_PIPES.lock().iter().find(|r| r.id == id).cloned()
}

pub(super) fn lookup_pipe_by_handle(h_pipe: u64) -> Option<Arc<NamedPipeRecord>> {
    let id = with_runtime(|state| match state.handles.get(Handle(h_pipe)) {
        Some(HandleEntry::NamedPipe(pid)) => Some(pid),
        _ => None,
    })
    .flatten()?;
    lookup_pipe_by_id(id)
}

pub(super) fn wait_and_accept_connection(pipe: &NamedPipeRecord) -> Result<FileDescriptor, u32> {
    let Some(listener_fd) = pipe.listener_fd else {
        return Err(ERROR_OPERATION_ABORTED);
    };
    pipe.active_waiters.fetch_add(1, Ordering::AcqRel);
    let _waiter_guard = WaiterGuard(pipe);
    loop {
        if pipe.closed.load(Ordering::Acquire) {
            return Err(ERROR_OPERATION_ABORTED);
        }
        let mut fds = [
            PollFdLayout {
                fd: listener_fd.as_raw(),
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
                    if !pipe.closed.load(Ordering::Acquire) {
                        drain_cancel_eventfd(pipe.cancel_eventfd);
                    }
                    return Err(ERROR_OPERATION_ABORTED);
                }
                if (fds[0].revents & (POLLERR | POLLHUP)) != 0 {
                    return Err(ERROR_OPERATION_ABORTED);
                }
                if (fds[0].revents & POLLIN) != 0 {
                    // SAFETY: Argumen null diizinkan oleh `accept4` Linux.
                    match unsafe {
                        sys_accept4(
                            listener_fd,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            SOCK_CLOEXEC,
                        )
                    } {
                        Ok(client_fd) => return Ok(client_fd),
                        Err(Errno::EINTR) | Err(Errno::EAGAIN) => continue,
                        Err(_) => return Err(ERROR_OPERATION_ABORTED),
                    }
                }
            }
            Err(Errno::EINTR) => continue,
            Err(_) => return Err(ERROR_OPERATION_ABORTED),
        }
    }
}

pub(super) extern "win64" fn async_accept_worker(raw: *mut u8) -> u32 {
    // SAFETY: `raw` dibuat lewat `Box::into_raw(Box::new(PendingAccept { ... }))` di `k32_connect_named_pipe`.
    let pending = unsafe { Box::from_raw(raw.cast::<PendingAccept>()) };
    let ov_ptr = pending.overlapped.0;
    match wait_and_accept_connection(&pending.pipe) {
        Ok(client_fd) => {
            *pending.pipe.connected_fd.lock() = Some(Arc::new(OwnedSocketFd(client_fd)));
            if !ov_ptr.is_null() {
                complete_overlapped_io(pending.h_pipe, ov_ptr, 0);
            }
        }
        Err(_) => {
            if !ov_ptr.is_null() {
                // SAFETY: `ov_ptr` adalah pointer `OVERLAPPED` milik pemanggil yang menunggu sinyal selesai.
                let h_event = unsafe {
                    (*ov_ptr).internal = 0xC000_0120; // STATUS_CANCELLED
                    (*ov_ptr).internal_high = 0;
                    (*ov_ptr).h_event
                };
                let clean = h_event & !1u64;
                if clean != 0 {
                    let _ = win64_set_event(clean);
                }
                if (h_event & 1u64) == 0 {
                    let ov_addr = u64::try_from(ov_ptr.addr()).unwrap_or(0);
                    crate::win32::kernel32::notify_iocp_for_overlapped_io(
                        pending.h_pipe,
                        0,
                        ov_addr,
                    );
                }
            }
        }
    }
    let _ = LinuxNtSyncDevice::set_event_raw(pending.pipe.io_done_event);
    0
}

pub(super) fn log_pipe_event(action: &str, name: &str, is_message_mode: bool, result: &str) {
    if !crate::win32::kernel32::is_loader_trace_enabled() {
        return;
    }
    let pid = crate::platform::syscall::sys_getpid();
    let mode = if is_message_mode { "msg" } else { "byte" };
    let mut buf = alloc::string::String::with_capacity(name.len().saturating_add(80));
    let _ = core::fmt::Write::write_fmt(
        &mut buf,
        format_args!("[PIPE pid={pid}] {action} name=\"{name}\" mode={mode} res={result}\n"),
    );
    let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, buf.as_bytes());
}

pub(super) fn create_named_pipe_inner(
    name_opt: Option<&str>,
    _open_mode: u32,
    pipe_mode: u32,
    inheritable: bool,
    api_name: &str,
) -> u64 {
    let Some(name) = name_opt.filter(|s| !s.is_empty()) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    };
    let mut is_message_mode = (pipe_mode & PIPE_TYPE_MESSAGE) != 0;
    let pipes_dir = resolve_pipes_dir_nul();
    let pipe_file = crate::ipc::namespace::format_pipe_filename(name);

    let sock_type = if is_message_mode {
        SOCK_SEQPACKET | SOCK_CLOEXEC
    } else {
        SOCK_STREAM | SOCK_CLOEXEC
    };
    let listener_fd = match sys_socket(AF_UNIX, sock_type, 0) {
        Ok(fd) => fd,
        Err(_) if is_message_mode => {
            is_message_mode = false;
            match sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) {
                Ok(fd) => fd,
                Err(_) => {
                    set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                    trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
                    return INVALID_HANDLE_VALUE;
                }
            }
        }
        Err(_) => {
            set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
            return INVALID_HANDLE_VALUE;
        }
    };
    let bind_res = crate::ipc::namespace::bind_unix_socket_in_dir(&pipes_dir, &pipe_file, listener_fd);
    let bound_ok = match bind_res {
        Ok(()) => true,
        Err(Errno::EADDRINUSE) => {
            if probe_socket_is_stale(&pipes_dir, &pipe_file) {
                let _ = crate::ipc::namespace::unlink_in_dir(&pipes_dir, &pipe_file);
                crate::ipc::namespace::bind_unix_socket_in_dir(&pipes_dir, &pipe_file, listener_fd)
                    .is_ok()
            } else {
                false
            }
        }
        Err(_) => false,
    };
    if !bound_ok || sys_listen(listener_fd, 8).is_err() {
        let _ = sys_close(listener_fd);
        set_last_error_code(ERROR_PIPE_BUSY);
        log_pipe_event("create", name, is_message_mode, "err_busy");
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    }
    let listener_ino = crate::ipc::namespace::stat_inode_in_dir(&pipes_dir, &pipe_file);
    let Ok(cancel_eventfd) = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC) else {
        let _ = sys_close(listener_fd);
        if let Some(ino) = listener_ino {
            let _ = crate::ipc::namespace::unlink_if_inode_matches(&pipes_dir, &pipe_file, ino);
        }
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    };
    let Some((io_done_event, owner_device_fd)) = with_runtime(|state| {
        let ev = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
            .ok()?;
        Some((ev, state.ntsync.device_fd().as_raw()))
    })
    .flatten() else {
        let _ = sys_close(cancel_eventfd);
        let _ = sys_close(listener_fd);
        if let Some(ino) = listener_ino {
            let _ = crate::ipc::namespace::unlink_if_inode_matches(&pipes_dir, &pipe_file, ino);
        }
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    };

    let pipe_id = NamedPipeId(NEXT_NAMED_PIPE_ID.fetch_add(1, Ordering::Relaxed).max(1));
    let record = Arc::new(NamedPipeRecord {
        id: pipe_id,
        listener_fd: Some(listener_fd),
        listener_ino,
        connected_fd: FutexLock::new(None),
        cancel_eventfd,
        io_done_event,
        owner_device_fd,
        is_message_mode,
        pipe_dir_nul: pipes_dir,
        pipe_file_nul: pipe_file,
        closed: AtomicBool::new(false),
        active_waiters: AtomicU32::new(0),
        active_accept_thread: FutexLock::new(None),
    });
    let inserted = with_runtime(|state| {
        state
            .handles
            .insert_with_inherit(HandleEntry::NamedPipe(pipe_id), inheritable)
    })
    .flatten()
    .map(|h| h.0);
    let Some(handle) = inserted else {
        drop(record);
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    };
    NAMED_PIPES.lock().push(record);
    set_last_error_code(Win32Error::ERROR_SUCCESS.0);
    log_pipe_event("create", name, is_message_mode, "ok");
    trace_named_call("kernel32.dll", api_name, handle);
    handle
}

pub(crate) extern "win64" fn k32_create_named_pipe_a(
    name: *const u8,
    open_mode: u32,
    pipe_mode: u32,
    _max_instances: u32,
    _out_buf_size: u32,
    _in_buf_size: u32,
    _default_timeout: u32,
    sec_attr: *const u8,
) -> u64 {
    let name_bytes = read_ansi_pipe_name(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let inheritable = crate::win32::kernel32::security_attributes_inheritable(sec_attr);
    create_named_pipe_inner(name_str, open_mode, pipe_mode, inheritable, "CreateNamedPipeA")
}

pub(crate) extern "win64" fn k32_create_named_pipe_w(
    name: *const u16,
    open_mode: u32,
    pipe_mode: u32,
    _max_instances: u32,
    _out_buf_size: u32,
    _in_buf_size: u32,
    _default_timeout: u32,
    sec_attr: *const u8,
) -> u64 {
    let name_bytes = read_wide_pipe_name(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let inheritable = crate::win32::kernel32::security_attributes_inheritable(sec_attr);
    create_named_pipe_inner(name_str, open_mode, pipe_mode, inheritable, "CreateNamedPipeW")
}

/// register_inherited_named_pipe - Mendaftarkan fd named pipe yang diwariskan dari induk/SCM_RIGHTS.
pub(crate) fn register_inherited_named_pipe(
    fd: FileDescriptor,
    is_message_mode: bool,
    owner_device_fd: i32,
) -> Option<NamedPipeId> {
    let cancel_eventfd = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC).ok()?;
    let io_done_event = with_runtime(|state| {
        state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
            .ok()
    })
    .flatten()?;
    let pipe_id = NamedPipeId(NEXT_NAMED_PIPE_ID.fetch_add(1, Ordering::Relaxed).max(1));
    NAMED_PIPES.lock().push(Arc::new(NamedPipeRecord {
        id: pipe_id,
        listener_fd: None,
        listener_ino: None,
        connected_fd: FutexLock::new(Some(Arc::new(OwnedSocketFd(fd)))),
        cancel_eventfd,
        io_done_event,
        owner_device_fd,
        is_message_mode,
        pipe_dir_nul: SmallVec::new(),
        pipe_file_nul: SmallVec::new(),
        closed: AtomicBool::new(false),
        active_waiters: AtomicU32::new(0),
        active_accept_thread: FutexLock::new(None),
    }));
    Some(pipe_id)
}

/// named_pipe_export_info - Mengekspor `(dup_fd, is_message_mode)` untuk pewarisan / `SCM_RIGHTS`.
pub(crate) fn named_pipe_export_info(id: NamedPipeId) -> Option<(FileDescriptor, bool)> {
    let pipe = lookup_pipe_by_id(id)?;
    let sock = pipe.connected_fd.lock().clone()?;
    let dup_fd = crate::platform::syscall::sys_dup(sock.fd()).ok()?;
    Some((dup_fd, pipe.is_message_mode))
}

/// open_named_pipe_client_with_inherit - Membuka sisi client named pipe dengan bendera pewarisan.
pub(crate) fn open_named_pipe_client_with_inherit(
    win_path: &str,
    _overlapped: bool,
    inheritable: bool,
) -> Option<u64> {
    if !is_pipe_path(win_path) {
        return None;
    }
    let pipes_dir = resolve_pipes_dir_nul();
    let pipe_file = crate::ipc::namespace::format_pipe_filename(win_path);

    let mut is_message_mode = true;
    let sock_fd = match sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) {
        Ok(fd) => {
            match crate::ipc::namespace::connect_unix_socket_in_dir(&pipes_dir, &pipe_file, fd) {
                Ok(()) => fd,
                Err(Errno::EPROTOTYPE) => {
                    let _ = sys_close(fd);
                    is_message_mode = false;
                    let Ok(stream_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
                        set_last_error_code(ERROR_FILE_NOT_FOUND);
                        return Some(INVALID_HANDLE_VALUE);
                    };
                    if let Err(err) = crate::ipc::namespace::connect_unix_socket_in_dir(
                        &pipes_dir,
                        &pipe_file,
                        stream_fd,
                    ) {
                        let _ = sys_close(stream_fd);
                        log_pipe_event("open", win_path, false, "err_stream_connect");
                        set_last_error_code(match err {
                            Errno::ENOENT | Errno::ECONNREFUSED => ERROR_FILE_NOT_FOUND,
                            _ => ERROR_PIPE_BUSY,
                        });
                        return Some(INVALID_HANDLE_VALUE);
                    }
                    stream_fd
                }
                Err(err) => {
                    let _ = sys_close(fd);
                    log_pipe_event("open", win_path, true, "err_connect");
                    set_last_error_code(match err {
                        Errno::ENOENT | Errno::ECONNREFUSED => ERROR_FILE_NOT_FOUND,
                        _ => ERROR_PIPE_BUSY,
                    });
                    return Some(INVALID_HANDLE_VALUE);
                }
            }
        }
        Err(_) => {
            is_message_mode = false;
            let Ok(stream_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
                set_last_error_code(ERROR_FILE_NOT_FOUND);
                return Some(INVALID_HANDLE_VALUE);
            };
            if let Err(err) =
                crate::ipc::namespace::connect_unix_socket_in_dir(&pipes_dir, &pipe_file, stream_fd)
            {
                let _ = sys_close(stream_fd);
                set_last_error_code(match err {
                    Errno::ENOENT | Errno::ECONNREFUSED => ERROR_FILE_NOT_FOUND,
                    _ => ERROR_PIPE_BUSY,
                });
                return Some(INVALID_HANDLE_VALUE);
            }
            stream_fd
        }
    };

    let Ok(cancel_eventfd) = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC) else {
        let _ = sys_close(sock_fd);
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return Some(INVALID_HANDLE_VALUE);
    };
    let Some((io_done_event, owner_device_fd)) = with_runtime(|state| {
        let ev = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
            .ok()?;
        Some((ev, state.ntsync.device_fd().as_raw()))
    })
    .flatten() else {
        let _ = sys_close(cancel_eventfd);
        let _ = sys_close(sock_fd);
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return Some(INVALID_HANDLE_VALUE);
    };

    let pipe_id = NamedPipeId(NEXT_NAMED_PIPE_ID.fetch_add(1, Ordering::Relaxed).max(1));
    let record = Arc::new(NamedPipeRecord {
        id: pipe_id,
        listener_fd: None,
        listener_ino: None,
        connected_fd: FutexLock::new(Some(Arc::new(OwnedSocketFd(sock_fd)))),
        cancel_eventfd,
        io_done_event,
        owner_device_fd,
        is_message_mode,
        pipe_dir_nul: pipes_dir,
        pipe_file_nul: pipe_file,
        closed: AtomicBool::new(false),
        active_waiters: AtomicU32::new(0),
        active_accept_thread: FutexLock::new(None),
    });
    let inserted = with_runtime(|state| {
        state
            .handles
            .insert_with_inherit(HandleEntry::NamedPipe(pipe_id), inheritable)
    })
    .flatten()
    .map(|h| h.0);
    let Some(handle) = inserted else {
        drop(record);
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return Some(INVALID_HANDLE_VALUE);
    };
    NAMED_PIPES.lock().push(record);
    set_last_error_code(Win32Error::ERROR_SUCCESS.0);
    log_pipe_event("open", win_path, is_message_mode, "ok");
    Some(handle)
}

