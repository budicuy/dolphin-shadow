// Copyright (c) budicuy by dolphin developer 2026
//! Perluasan 14 modul OS non-grafis Wave 5B kelompok Chromium/CEF (170 bernama + 5 ordinal).

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{Handle, NamedPipeId, Win32Error};
use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId};

use crate::define_traced_stub;
use crate::msvcrt_api::msvcrt_abort;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{
    AF_UNIX, EFD_CLOEXEC, EFD_NONBLOCK, Errno, FileDescriptor, MSG_DONTWAIT, MSG_NOSIGNAL,
    MSG_PEEK, MSG_TRUNC, O_CLOEXEC, O_DIRECTORY, O_PATH, POLLERR, POLLHUP, POLLIN, PollFdLayout,
    SHUT_RDWR, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM, sys_accept4,
    sys_clock_gettime_monotonic_ns, sys_close, sys_eventfd2, sys_getpid, sys_ioctl_fionread,
    sys_listen, sys_openat, sys_poll, sys_read, sys_recvfrom, sys_sendto, sys_shutdown, sys_socket,
    sys_write,
};
use crate::runtime::traced_stub::{StubReturnKind, log_traced_stub_once};
use crate::win64_api::{
    OverlappedLayout, complete_overlapped_io, complete_overlapped_io_error, set_last_error_code,
    trace_named_call, win64_create_thread, win64_reset_event, win64_set_event, win64_virtual_alloc,
    win64_virtual_free, with_runtime,
};

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MMSYSERR_NOTSUPPORTED: u64 = 8;
const E_NOTIMPL: u32 = 0x8000_4001;
const SEC_E_UNSUPPORTED_FUNCTION: u32 = 0x8009_0302;
const HIDP_STATUS_NOT_IMPLEMENTED: u32 = 0xC011_0001;
const CURRENT_PROCESS_PSEUDO_HANDLE: u64 = u64::MAX;

// --- Implementasi hot-path `kernel32.dll` ---

extern "win64" fn k32_lstrcmp_w(lhs: *const u16, rhs: *const u16) -> i32 {
    if lhs == rhs {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE dijamin berakhir `0u16`.
        let (a, b) = unsafe { (lhs.add(idx).read_unaligned(), rhs.add(idx).read_unaligned()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

extern "win64" fn k32_check_remote_debugger_present(_process: u64, present: *mut i32) -> i32 {
    if present.is_null() {
        return 0;
    }
    // SAFETY: `present` non-null dan writable 4 byte.
    unsafe { present.write(0) };
    1
}

extern "win64" fn k32_global_size(hmem: u64) -> u64 {
    if hmem == 0 {
        return 0;
    }
    let sz = crate::win64_api::win64_heap_size(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0,
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(hmem).unwrap_or(0)),
    );
    if sz == u64::MAX { 0 } else { sz }
}

extern "win64" fn k32_heap_lock(_heap: u64) -> i32 {
    1
}

extern "win64" fn k32_heap_unlock(_heap: u64) -> i32 {
    1
}

extern "win64" fn k32_get_system_default_lcid() -> u32 {
    0x0409
}

extern "win64" fn k32_get_user_default_lang_id() -> u16 {
    0x0409
}

extern "win64" fn k32_get_user_default_ui_language() -> u16 {
    0x0409
}

extern "win64" fn k32_locale_name_to_lcid(_name: *const u16, _flags: u32) -> u32 {
    0x0409
}

fn write_en_us_w(out: *mut u16, cap: i32) -> i32 {
    let text: [u16; 6] = [b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into(), 0];
    if out.is_null() || cap == 0 {
        return 6;
    }
    if cap < 6 {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `out` non-null dan writable minimal 6 unit `u16`.
    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), out, 6) };
    6
}

extern "win64" fn k32_lcid_to_locale_name(_lcid: u32, out: *mut u16, cap: i32, _flags: u32) -> i32 {
    write_en_us_w(out, cap)
}

extern "win64" fn k32_resolve_locale_name(_src: *const u16, out: *mut u16, cap: i32) -> i32 {
    write_en_us_w(out, cap)
}

extern "win64" fn k32_query_unbiased_interrupt_time(out: *mut u64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let ns = sys_clock_gettime_monotonic_ns().unwrap_or(100);
    // 1 tick = 100 ns sesuai kontrak Windows `QueryUnbiasedInterruptTime`.
    let ticks = (ns / 100).max(1);
    // SAFETY: `out` non-null dan writable 8 byte.
    unsafe { out.write(ticks) };
    1
}

extern "win64" fn k32_local_file_time_to_file_time(local_ft: *const u64, utc_ft: *mut u64) -> i32 {
    if local_ft.is_null() || utc_ft.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `FILETIME` non-null dan valid 8 byte.
    unsafe { utc_ft.write(local_ft.read_unaligned()) };
    1
}

extern "win64" fn k32_get_priority_class(_process: u64) -> u32 {
    0x0000_0020 // NORMAL_PRIORITY_CLASS
}

extern "win64" fn k32_set_priority_class(_process: u64, _priority: u32) -> i32 {
    1
}

extern "win64" fn k32_get_process_handle_count(_process: u64, count_out: *mut u32) -> i32 {
    if count_out.is_null() {
        return 0;
    }
    // SAFETY: `count_out` non-null dan writable 4 byte.
    unsafe { count_out.write(16) };
    1
}

extern "win64" fn k32_get_process_heaps(num_heaps: u32, heaps_out: *mut u64) -> u32 {
    if num_heaps > 0 && !heaps_out.is_null() {
        // SAFETY: `heaps_out` writable minimal 1 elemen `u64`.
        unsafe { heaps_out.write(windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0) };
    }
    1
}

extern "win64" fn k32_get_thread_priority_boost(_thread: u64, disable_out: *mut i32) -> i32 {
    if disable_out.is_null() {
        return 0;
    }
    // SAFETY: `disable_out` non-null dan writable 4 byte.
    unsafe { disable_out.write(0) };
    1
}

extern "win64" fn k32_set_thread_priority_boost(_thread: u64, _disable: i32) -> i32 {
    1
}

extern "win64" fn k32_get_thread_group_affinity(_thread: u64, affinity_out: *mut u8) -> i32 {
    if affinity_out.is_null() {
        return 0;
    }
    // SAFETY: `GROUP_AFFINITY` berukuran 16 byte (`Mask` 8 byte, `Group` 2 byte, `Reserved` 6 byte).
    unsafe {
        core::ptr::write_bytes(affinity_out, 0, 16);
        core::ptr::write_unaligned(affinity_out.cast::<u64>(), 1);
    }
    1
}

extern "win64" fn k32_free_console() -> i32 {
    1
}

extern "win64" fn k32_get_computer_name_ex_a(_kind: u32, buf: *mut u8, size_ptr: *mut u32) -> i32 {
    let name = b"WORKSTATION";
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` non-null dan valid 4 byte.
    let cap = unsafe { size_ptr.read() };
    let needed = u32::try_from(name.len()).unwrap_or(0);
    if buf.is_null() || cap <= needed {
        // SAFETY: Menulis kapasitas dibutuhkan termasuk NUL.
        unsafe { size_ptr.write(needed.saturating_add(1)) };
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `buf` writable minimal `name.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), buf, name.len());
        buf.add(name.len()).write(0);
        size_ptr.write(needed);
    }
    1
}

extern "win64" fn k32_remove_directory_a(_path: *const u8) -> i32 {
    set_last_error_code(ERROR_CALL_NOT_IMPLEMENTED);
    0
}

extern "win64" fn k32_virtual_alloc_ex(
    process: u64,
    address: *mut u8,
    size: u64,
    alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    if process != CURRENT_PROCESS_PSEUDO_HANDLE {
        set_last_error_code(ERROR_ACCESS_DENIED);
        return core::ptr::null_mut();
    }
    win64_virtual_alloc(address, size, alloc_type, protect)
}

extern "win64" fn k32_virtual_free_ex(
    process: u64,
    address: *mut u8,
    size: u64,
    free_type: u32,
) -> i32 {
    if process != CURRENT_PROCESS_PSEUDO_HANDLE {
        set_last_error_code(ERROR_ACCESS_DENIED);
        return 0;
    }
    win64_virtual_free(address, size, free_type)
}

extern "win64" fn k32_write_process_memory(
    process: u64,
    base_address: *mut u8,
    buffer: *const u8,
    size: u64,
    written_out: *mut u64,
) -> i32 {
    if process != CURRENT_PROCESS_PSEUDO_HANDLE {
        set_last_error_code(ERROR_ACCESS_DENIED);
        return 0;
    }
    if base_address.is_null() || buffer.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Ok(len_i) = isize::try_from(size) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(len) = usize::try_from(len_i) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if len > 0 {
        // SAFETY: Pemanggil `WriteProcessMemory` pada pseudo-handle aktif menjamin rentang valid.
        unsafe { core::ptr::copy(buffer, base_address, len) };
    }
    if !written_out.is_null() {
        // SAFETY: `written_out` non-null dan writable 8 byte.
        unsafe { written_out.write(size) };
    }
    1
}

extern "win64" fn k32_raise_fail_fast_exception(
    _record: *const u8,
    _context: *const u8,
    _flags: u32,
) -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("kernel32.dll", "RaiseFailFastException", 0, &SEEN);
    msvcrt_abort()
}

// --- Implementasi hot-path `shlwapi.dll`, `shell32.dll`, `ws2_32.dll` ---

extern "win64" fn shlwapi_path_find_extension_w(path: *const u16) -> *const u16 {
    if path.is_null() {
        return core::ptr::null();
    }
    let mut last_dot: Option<usize> = None;
    let mut end = 4096usize;
    for i in 0..4096usize {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let ch = unsafe { path.add(i).read_unaligned() };
        if ch == 0 {
            end = i;
            break;
        }
        if ch == u16::from(b'.') {
            last_dot = Some(i);
        } else if ch == u16::from(b'\\') || ch == u16::from(b'/') || ch == u16::from(b':') {
            last_dot = None;
        }
    }
    let off = last_dot.unwrap_or(end);
    // SAFETY: `off <= end` berada di dalam batas pencarian `path`.
    unsafe { path.add(off) }
}

extern "win64" fn shlwapi_path_remove_extension_w(path: *mut u16) {
    if path.is_null() {
        return;
    }
    let ext = shlwapi_path_find_extension_w(path);
    if !ext.is_null() {
        let off = ext.addr().saturating_sub(path.addr()) / 2;
        if off < 4096 {
            // SAFETY: `off` menunjuk titik ekstensi di dalam `path` yang writable.
            unsafe { path.add(off).write_unaligned(0) };
        }
    }
}

extern "win64" fn shell32_sh_get_special_folder_path_w(
    _hwnd: u64,
    out_buf: *mut u16,
    _csidl: i32,
    _create: i32,
) -> i32 {
    if out_buf.is_null() {
        return 0;
    }
    let fallback = windows_runtime::core::unicode::utf8_to_utf16le(r"C:\users\player\AppData\Local");
    // SAFETY: Kontrak `SHGetSpecialFolderPathW` menjamin buffer `MAX_PATH` (260 unit UTF-16).
    unsafe {
        core::ptr::copy_nonoverlapping(fallback.as_ptr(), out_buf, fallback.len());
        out_buf.add(fallback.len()).write(0);
    }
    1
}

extern "win64" fn sh32_ord_680() -> i32 {
    0 // IsUserAnAdmin -> FALSE
}

extern "win64" fn ws2_wsa_set_event(event: u64) -> i32 {
    win64_set_event(event)
}

const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const STATUS_PENDING: u64 = 0x0000_0103;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_IO_PENDING: u32 = 997;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;

struct OwnedSocketFd(FileDescriptor);

impl OwnedSocketFd {
    fn fd(&self) -> FileDescriptor {
        self.0
    }
}

impl Drop for OwnedSocketFd {
    fn drop(&mut self) {
        let _ = sys_close(self.0);
    }
}

struct NamedPipeRecord {
    id: NamedPipeId,
    listener_fd: Option<FileDescriptor>,
    listener_ino: Option<u64>,
    connected_fd: FutexLock<Option<Arc<OwnedSocketFd>>>,
    cancel_eventfd: FileDescriptor,
    io_done_event: NtSyncObjectId,
    owner_device_fd: i32,
    is_message_mode: bool,
    pipe_dir_nul: SmallVec<[u8; 256]>,
    pipe_file_nul: SmallVec<[u8; 32]>,
    closed: AtomicBool,
    active_waiters: AtomicU32,
    active_accept_thread: FutexLock<Option<u64>>,
}

impl Drop for NamedPipeRecord {
    fn drop(&mut self) {
        let _ = self.connected_fd.lock().take();
        if let Some(lfd) = self.listener_fd.take() {
            let _ = sys_close(lfd);
            if let Some(ino) = self.listener_ino {
                let _ = crate::ipc_namespace::unlink_if_inode_matches(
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

struct SendOverlappedPtr(*mut OverlappedLayout);

// SAFETY: Pointer `OVERLAPPED` milik pemanggil dijamin tetap hidup hingga `async_accept_worker` selesai
// (dijamin oleh `release_named_pipe` yang menunggu `active_accept_thread` sebelum kembali).
unsafe impl Send for SendOverlappedPtr {}

struct PendingAccept {
    pipe: Arc<NamedPipeRecord>,
    h_pipe: u64,
    overlapped: SendOverlappedPtr,
}

struct WaiterGuard<'a>(&'a NamedPipeRecord);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let prev = self.0.active_waiters.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && !self.0.closed.load(Ordering::Acquire) {
            drain_cancel_eventfd(self.0.cancel_eventfd);
        }
    }
}

static NEXT_NAMED_PIPE_ID: AtomicU32 = AtomicU32::new(1);
static NAMED_PIPES: FutexLock<Vec<Arc<NamedPipeRecord>>> = FutexLock::new(Vec::new());

const STATUS_CANCELLED: u64 = 0xC000_0120;
const STATUS_PIPE_BROKEN: u64 = 0xC000_014B;
const ERROR_NOT_FOUND: u32 = 1168;

struct PendingPipeRead {
    pipe: Arc<NamedPipeRecord>,
    sock: Arc<OwnedSocketFd>,
    h_pipe: u64,
    buf_addr: usize,
    len: u32,
    overlapped_addr: usize,
}

struct PipeReactorHandle {
    owner_device_fd: i32,
    wake_fd: FileDescriptor,
    stop: Arc<AtomicBool>,
}

struct PipeReactorWorkerArgs {
    owner_device_fd: i32,
    wake_fd: FileDescriptor,
    stop: Arc<AtomicBool>,
}

struct CompletedPipeRead {
    h_pipe: u64,
    overlapped_addr: usize,
    io_done_event: NtSyncObjectId,
    result: Result<u32, u64>,
}

static REACTOR_IO_LOCK: FutexLock<()> = FutexLock::new(());
static PENDING_PIPE_READS: FutexLock<Vec<PendingPipeRead>> = FutexLock::new(Vec::new());
static PIPE_REACTORS: FutexLock<Vec<PipeReactorHandle>> = FutexLock::new(Vec::new());

fn wake_pipe_reactor(owner_device_fd: i32) {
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

fn finish_completed_pipe_reads(completed: &[CompletedPipeRead]) {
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

fn ensure_pipe_reactor_started(owner_device_fd: i32) -> Option<FileDescriptor> {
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
    let _ = crate::win64_api::win64_close_handle(th);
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

extern "win64" fn k32_cancel_io_ex(h_file: u64, lp_overlapped: *const OverlappedLayout) -> i32 {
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
    set_last_error_code(ERROR_NOT_FOUND);
    trace_named_call("kernel32.dll", "CancelIoEx", 0);
    0
}

fn resolve_pipes_dir_nul() -> SmallVec<[u8; 256]> {
    let mut root = crate::ipc_namespace::active_ipc_root();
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
    let _ = crate::ipc_namespace::ensure_ipc_subdirs(&root);
    root.extend_from_slice(b"/pipes\0");
    root
}

fn is_pipe_path(path: &str) -> bool {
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

fn read_wide_pipe_name(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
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

fn signal_cancel_eventfd(fd: FileDescriptor) {
    let one = 1u64.to_ne_bytes();
    let _ = sys_write(fd, &one);
}

fn drain_cancel_eventfd(fd: FileDescriptor) {
    let mut buf = [0u8; 8];
    loop {
        match sys_read(fd, &mut buf) {
            Ok(0) | Err(Errno::EAGAIN) => break,
            Err(Errno::EINTR) => continue,
            _ => break,
        }
    }
}

fn try_accept_prequeued(listener_fd: FileDescriptor) -> Option<FileDescriptor> {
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
        crate::ipc_namespace::connect_unix_socket_in_dir(pipes_dir, pipe_file, probe_fd),
        Err(Errno::ECONNREFUSED)
    );
    let _ = sys_close(probe_fd);
    stale
}

fn lookup_pipe_by_id(id: NamedPipeId) -> Option<Arc<NamedPipeRecord>> {
    NAMED_PIPES.lock().iter().find(|r| r.id == id).cloned()
}

fn lookup_pipe_by_handle(h_pipe: u64) -> Option<Arc<NamedPipeRecord>> {
    let id = with_runtime(|state| match state.handles.get(Handle(h_pipe)) {
        Some(HandleEntry::NamedPipe(pid)) => Some(pid),
        _ => None,
    })
    .flatten()?;
    lookup_pipe_by_id(id)
}

fn wait_and_accept_connection(pipe: &NamedPipeRecord) -> Result<FileDescriptor, u32> {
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

extern "win64" fn async_accept_worker(raw: *mut u8) -> u32 {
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
                    crate::iocp_threadpool_api::notify_iocp_for_overlapped_io(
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

fn log_pipe_event(action: &str, name: &str, is_message_mode: bool, result: &str) {
    if !crate::win64_api::is_loader_trace_enabled() {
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

fn create_named_pipe_inner(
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
    let pipe_file = crate::ipc_namespace::format_pipe_filename(name);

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
    let bind_res = crate::ipc_namespace::bind_unix_socket_in_dir(&pipes_dir, &pipe_file, listener_fd);
    let bound_ok = match bind_res {
        Ok(()) => true,
        Err(Errno::EADDRINUSE) => {
            if probe_socket_is_stale(&pipes_dir, &pipe_file) {
                let _ = crate::ipc_namespace::unlink_in_dir(&pipes_dir, &pipe_file);
                crate::ipc_namespace::bind_unix_socket_in_dir(&pipes_dir, &pipe_file, listener_fd)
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
    let listener_ino = crate::ipc_namespace::stat_inode_in_dir(&pipes_dir, &pipe_file);
    let Ok(cancel_eventfd) = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC) else {
        let _ = sys_close(listener_fd);
        if let Some(ino) = listener_ino {
            let _ = crate::ipc_namespace::unlink_if_inode_matches(&pipes_dir, &pipe_file, ino);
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
            let _ = crate::ipc_namespace::unlink_if_inode_matches(&pipes_dir, &pipe_file, ino);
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

extern "win64" fn k32_create_named_pipe_a(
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
    let inheritable = crate::win64_api::security_attributes_inheritable(sec_attr);
    create_named_pipe_inner(name_str, open_mode, pipe_mode, inheritable, "CreateNamedPipeA")
}

extern "win64" fn k32_create_named_pipe_w(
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
    let inheritable = crate::win64_api::security_attributes_inheritable(sec_attr);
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
    let pipe_file = crate::ipc_namespace::format_pipe_filename(win_path);

    let mut is_message_mode = true;
    let sock_fd = match sys_socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) {
        Ok(fd) => {
            match crate::ipc_namespace::connect_unix_socket_in_dir(&pipes_dir, &pipe_file, fd) {
                Ok(()) => fd,
                Err(Errno::EPROTOTYPE) => {
                    let _ = sys_close(fd);
                    is_message_mode = false;
                    let Ok(stream_fd) = sys_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) else {
                        set_last_error_code(ERROR_FILE_NOT_FOUND);
                        return Some(INVALID_HANDLE_VALUE);
                    };
                    if let Err(err) = crate::ipc_namespace::connect_unix_socket_in_dir(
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
                crate::ipc_namespace::connect_unix_socket_in_dir(&pipes_dir, &pipe_file, stream_fd)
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

extern "win64" fn k32_connect_named_pipe(h_pipe: u64, lp_overlapped: *mut OverlappedLayout) -> i32 {
    let Some(pipe) = lookup_pipe_by_handle(h_pipe) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    };
    // Bersihkan handle worker accept sebelumnya bila ada.
    if let Some(prev_th) = pipe.active_accept_thread.lock().take() {
        let _ = crate::win64_api::win64_wait_for_single_object(prev_th, 1000);
        let _ = crate::win64_api::win64_close_handle(prev_th);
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
            let _ = crate::win64_api::win64_wait_for_single_object(th, 1000);
            let _ = crate::win64_api::win64_close_handle(th);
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
    let pipe_file = crate::ipc_namespace::format_pipe_filename(name_str);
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

extern "win64" fn k32_disconnect_named_pipe(h_pipe: u64) -> i32 {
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
        let _ = crate::win64_api::win64_wait_for_single_object(th, 1000);
        let _ = crate::win64_api::win64_close_handle(th);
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

// --- `kernel32.dll` (+78 bernama, +0 ordinal) ---
define_traced_stub!(os5b_kernel32_002, "kernel32.dll", "ClearCommError", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_004, "kernel32.dll", "CreateHardLinkW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_006, "kernel32.dll", "CreateMemoryResourceNotification", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_009, "kernel32.dll", "CreateRemoteThread", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_011, "kernel32.dll", "EnumSystemLocalesEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_012, "kernel32.dll", "EscapeCommFunction", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_013, "kernel32.dll", "FindCloseChangeNotification", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_014, "kernel32.dll", "FindFirstChangeNotificationW", StubReturnKind::Raw(INVALID_HANDLE_VALUE));
define_traced_stub!(os5b_kernel32_015, "kernel32.dll", "FindFirstVolumeW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_016, "kernel32.dll", "FindNextVolumeW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_017, "kernel32.dll", "FindVolumeClose", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_018, "kernel32.dll", "FoldStringW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_019, "kernel32.dll", "GetCommModemStatus", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_020, "kernel32.dll", "GetCommState", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_021, "kernel32.dll", "GetConsoleDisplayMode", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_022, "kernel32.dll", "GetCurrencyFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_023, "kernel32.dll", "GetDateFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_024, "kernel32.dll", "GetGeoInfoW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_025, "kernel32.dll", "GetNumberFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_026, "kernel32.dll", "GetShortPathNameW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_027, "kernel32.dll", "GetThreadPreferredUILanguages", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_028, "kernel32.dll", "GetTimeFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_029, "kernel32.dll", "GetUserGeoID", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_030, "kernel32.dll", "GetVolumeNameForVolumeMountPointW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_031, "kernel32.dll", "GetVolumePathNamesForVolumeNameW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_032, "kernel32.dll", "HeapWalk", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_033, "kernel32.dll", "K32EmptyWorkingSet", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_034, "kernel32.dll", "K32GetPerformanceInfo", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_035, "kernel32.dll", "K32QueryWorkingSetEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_037, "kernel32.dll", "PowerClearRequest", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_038, "kernel32.dll", "PowerCreateRequest", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_039, "kernel32.dll", "PowerSetRequest", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_040, "kernel32.dll", "PurgeComm", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_042, "kernel32.dll", "SetCommState", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_043, "kernel32.dll", "SetCommTimeouts", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_046, "kernel32.dll", "SetProcessShutdownParameters", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_048, "kernel32.dll", "TransactNamedPipe", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_049, "kernel32.dll", "Wow64GetThreadContext", StubReturnKind::Zero);

/// resolve_kernel32_wave5b_symbol - Resolver perluasan `kernel32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `kernel32.dll`.
/// k32_get_current_package_id - Melaporkan bahwa proses berjalan sebagai desktop Win32 non-MSIX.
///
/// # Parameters
/// - `buffer_len`: Pointer ukuran buffer keluaran (diisi `0` bila non-null).
/// - `_buffer`: Buffer keluaran yang tidak ditulis karena tidak ada paket MSIX.
///
/// # Returns
/// `APPMODEL_ERROR_NO_PACKAGE` (`15700`).
extern "win64" fn k32_get_current_package_id(buffer_len: *mut u32, _buffer: *mut u8) -> i32 {
    const APPMODEL_ERROR_NO_PACKAGE: i32 = 15_700;
    if !buffer_len.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `buffer_len` writable 4 byte bila non-null.
        unsafe { buffer_len.write(0) };
    }
    trace_named_call(
        "kernel32.dll",
        "GetCurrentPackageId",
        u64::try_from(APPMODEL_ERROR_NO_PACKAGE).unwrap_or(0),
    );
    APPMODEL_ERROR_NO_PACKAGE
}

/// k32_is_valid_locale_name - Memvalidasi string nama lokal UTF-16LE berformat BCP-47 dasar.
///
/// # Parameters
/// - `locale_name`: Pointer string UTF-16LE berakhiran NUL.
///
/// # Returns
/// `1` jika non-kosong, panjang <= 85 karakter, dan hanya berisi `[A-Za-z0-9-]`; selain itu `0`.
extern "win64" fn k32_is_valid_locale_name(locale_name: *const u16) -> i32 {
    const LOCALE_NAME_MAX_LENGTH: usize = 85;
    if locale_name.is_null() {
        trace_named_call("kernel32.dll", "IsValidLocaleName", 0);
        return 0;
    }
    let mut len = 0usize;
    let mut valid = true;
    loop {
        if len > LOCALE_NAME_MAX_LENGTH {
            valid = false;
            break;
        }
        // SAFETY: String UTF-16LE dibatasi NUL atau maksimum `LOCALE_NAME_MAX_LENGTH + 1` unit.
        let unit = unsafe { locale_name.add(len).read() };
        if unit == 0 {
            break;
        }
        let is_ascii_bcp47 = unit <= 0x7F
            && (u8::try_from(unit).is_ok_and(|b| b.is_ascii_alphanumeric() || b == b'-'));
        if !is_ascii_bcp47 {
            valid = false;
            break;
        }
        len = len.saturating_add(1);
    }
    let ret = i32::from(valid && len > 0);
    trace_named_call("kernel32.dll", "IsValidLocaleName", u64::from(valid && len > 0));
    ret
}

/// k32_is_wow64_process2 - Melaporkan arsitektur proses native AMD64 (bukan WOW64).
///
/// # Parameters
/// - `_process`: Handle proses target.
/// - `process_machine`: Pointer keluaran `IMAGE_FILE_MACHINE_*` (`0` = `UNKNOWN`/native).
/// - `native_machine`: Pointer keluaran arsitektur host (`0x8664` = `AMD64`).
///
/// # Returns
/// `1` bila kedua pointer valid, selain itu `0` dengan `ERROR_INVALID_PARAMETER`.
extern "win64" fn k32_is_wow64_process2(
    _process: u64,
    process_machine: *mut u16,
    native_machine: *mut u16,
) -> i32 {
    const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0;
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    if process_machine.is_null() || native_machine.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "IsWow64Process2", 0);
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin kedua pointer non-null writable 2 byte.
    unsafe {
        process_machine.write(IMAGE_FILE_MACHINE_UNKNOWN);
        native_machine.write(IMAGE_FILE_MACHINE_AMD64);
    }
    trace_named_call("kernel32.dll", "IsWow64Process2", 1);
    1
}

/// k32_get_process_mitigation_policy - Mengembalikan struct policy mitigasi ter-nol (non-aktif).
///
/// # Parameters
/// - `_process`: Handle proses target.
/// - `policy`: ID `PROCESS_MITIGATION_POLICY` (`0..=15`).
/// - `buffer`: Buffer keluaran struct policy.
/// - `length`: Panjang buffer dalam byte (`1..=64`).
///
/// # Returns
/// `1` saat parameter valid dan buffer di-nolkan; selain itu `0` dengan `ERROR_INVALID_PARAMETER`.
extern "win64" fn k32_get_process_mitigation_policy(
    _process: u64,
    policy: i32,
    buffer: *mut u8,
    length: usize,
) -> i32 {
    if buffer.is_null() || length == 0 || length > 64 || !(0..=15).contains(&policy) {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "GetProcessMitigationPolicy", 0);
        return 0;
    }
    // SAFETY: `buffer` non-null dan pemanggil menjamin ruang tulis `length` byte (<= 64).
    unsafe { core::ptr::write_bytes(buffer, 0, length) };
    trace_named_call("kernel32.dll", "GetProcessMitigationPolicy", 1);
    1
}

/// k32_rtl_capture_stack_back_trace - Mengembalikan `0` frame secara aman tanpa unwinding tak tervalidasi.
extern "win64" fn k32_rtl_capture_stack_back_trace(
    _frames_to_skip: u32,
    _frames_to_capture: u32,
    _back_trace: *mut u64,
    back_trace_hash: *mut u32,
) -> u16 {
    if !back_trace_hash.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `back_trace_hash` writable 4 byte bila non-null.
        unsafe { back_trace_hash.write(0) };
    }
    trace_named_call("kernel32.dll", "RtlCaptureStackBackTrace", 0);
    0
}

/// k32_app_policy_get_process_termination_method - Mengembalikan kebijakan terminasi `ExitProcess`.
extern "win64" fn k32_app_policy_get_process_termination_method(
    _token: u64,
    policy_out: *mut u32,
) -> i32 {
    if policy_out.is_null() {
        trace_named_call(
            "kernel32.dll",
            "AppPolicyGetProcessTerminationMethod",
            u64::from(ERROR_INVALID_PARAMETER),
        );
        return i32::try_from(ERROR_INVALID_PARAMETER).unwrap_or(87);
    }
    // SAFETY: Pemanggil Win64 menjamin `policy_out` non-null writable 4 byte.
    unsafe { policy_out.write(0) };
    trace_named_call("kernel32.dll", "AppPolicyGetProcessTerminationMethod", 0);
    0
}

/// k32_app_policy_get_thread_initialization_type - Mengembalikan `AppPolicyThreadInitializationType_None` (`0`).
extern "win64" fn k32_app_policy_get_thread_initialization_type(
    _token: u64,
    policy_out: *mut u32,
) -> i32 {
    if policy_out.is_null() {
        trace_named_call(
            "kernel32.dll",
            "AppPolicyGetThreadInitializationType",
            u64::from(ERROR_INVALID_PARAMETER),
        );
        return i32::try_from(ERROR_INVALID_PARAMETER).unwrap_or(87);
    }
    // SAFETY: Pemanggil Win64 menjamin `policy_out` non-null writable 4 byte.
    unsafe { policy_out.write(0) };
    trace_named_call("kernel32.dll", "AppPolicyGetThreadInitializationType", 0);
    0
}

pub fn resolve_kernel32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AppPolicyGetProcessTerminationMethod" => {
            (k32_app_policy_get_process_termination_method as *const ()).addr()
        }
        "AppPolicyGetThreadInitializationType" => {
            (k32_app_policy_get_thread_initialization_type as *const ()).addr()
        }
        "AssignProcessToJobObject" => (crate::runtime::job_object::k32_assign_process_to_job_object as *const ()).addr(),
        "CancelIoEx" => (k32_cancel_io_ex as *const ()).addr(),
        "CheckRemoteDebuggerPresent" => (k32_check_remote_debugger_present as *const ()).addr(),
        "ClearCommError" => (os5b_kernel32_002 as *const ()).addr(),
        "ConnectNamedPipe" => (k32_connect_named_pipe as *const ()).addr(),
        "CreateHardLinkW" => (os5b_kernel32_004 as *const ()).addr(),
        "CreateJobObjectW" => (crate::runtime::job_object::k32_create_job_object_w as *const ()).addr(),
        "CreateMemoryResourceNotification" => (os5b_kernel32_006 as *const ()).addr(),
        "CreateNamedPipeA" => (k32_create_named_pipe_a as *const ()).addr(),
        "CreateNamedPipeW" => (k32_create_named_pipe_w as *const ()).addr(),
        "CreateRemoteThread" => (os5b_kernel32_009 as *const ()).addr(),
        "DisconnectNamedPipe" => (k32_disconnect_named_pipe as *const ()).addr(),
        "EnumSystemLocalesEx" => (os5b_kernel32_011 as *const ()).addr(),
        "EscapeCommFunction" => (os5b_kernel32_012 as *const ()).addr(),
        "FindCloseChangeNotification" => (os5b_kernel32_013 as *const ()).addr(),
        "FindFirstChangeNotificationW" => (os5b_kernel32_014 as *const ()).addr(),
        "FindFirstVolumeW" => (os5b_kernel32_015 as *const ()).addr(),
        "FindNextVolumeW" => (os5b_kernel32_016 as *const ()).addr(),
        "FindVolumeClose" => (os5b_kernel32_017 as *const ()).addr(),
        "FoldStringW" => (os5b_kernel32_018 as *const ()).addr(),
        "FreeConsole" => (k32_free_console as *const ()).addr(),
        "GetCommModemStatus" => (os5b_kernel32_019 as *const ()).addr(),
        "GetCommState" => (os5b_kernel32_020 as *const ()).addr(),
        "GetComputerNameExA" => (k32_get_computer_name_ex_a as *const ()).addr(),
        "GetConsoleDisplayMode" => (os5b_kernel32_021 as *const ()).addr(),
        "GetCurrencyFormatEx" => (os5b_kernel32_022 as *const ()).addr(),
        "GetCurrentPackageId" => (k32_get_current_package_id as *const ()).addr(),
        "GetDateFormatEx" => (os5b_kernel32_023 as *const ()).addr(),
        "GetGeoInfoW" => (os5b_kernel32_024 as *const ()).addr(),
        "GetNumberFormatEx" => (os5b_kernel32_025 as *const ()).addr(),
        "GetPriorityClass" => (k32_get_priority_class as *const ()).addr(),
        "GetProcessHandleCount" => (k32_get_process_handle_count as *const ()).addr(),
        "GetProcessHeaps" => (k32_get_process_heaps as *const ()).addr(),
        "GetProcessMitigationPolicy" => (k32_get_process_mitigation_policy as *const ()).addr(),
        "GetShortPathNameW" => (os5b_kernel32_026 as *const ()).addr(),
        "GetSystemDefaultLCID" => (k32_get_system_default_lcid as *const ()).addr(),
        "GetThreadGroupAffinity" => (k32_get_thread_group_affinity as *const ()).addr(),
        "GetThreadPreferredUILanguages" => (os5b_kernel32_027 as *const ()).addr(),
        "GetThreadPriorityBoost" => (k32_get_thread_priority_boost as *const ()).addr(),
        "GetTimeFormatEx" => (os5b_kernel32_028 as *const ()).addr(),
        "GetUserDefaultLangID" => (k32_get_user_default_lang_id as *const ()).addr(),
        "GetUserDefaultUILanguage" => (k32_get_user_default_ui_language as *const ()).addr(),
        "GetUserGeoID" => (os5b_kernel32_029 as *const ()).addr(),
        "GetVolumeNameForVolumeMountPointW" => (os5b_kernel32_030 as *const ()).addr(),
        "GetVolumePathNamesForVolumeNameW" => (os5b_kernel32_031 as *const ()).addr(),
        "GlobalSize" => (k32_global_size as *const ()).addr(),
        "HeapLock" => (k32_heap_lock as *const ()).addr(),
        "HeapUnlock" => (k32_heap_unlock as *const ()).addr(),
        "HeapWalk" => (os5b_kernel32_032 as *const ()).addr(),
        "IsProcessInJob" => (crate::runtime::job_object::k32_is_process_in_job as *const ()).addr(),
        "IsValidLocaleName" => (k32_is_valid_locale_name as *const ()).addr(),
        "IsWow64Process2" => (k32_is_wow64_process2 as *const ()).addr(),
        "K32EmptyWorkingSet" => (os5b_kernel32_033 as *const ()).addr(),
        "K32GetPerformanceInfo" => (os5b_kernel32_034 as *const ()).addr(),
        "K32QueryWorkingSetEx" => (os5b_kernel32_035 as *const ()).addr(),
        "LCIDToLocaleName" => (k32_lcid_to_locale_name as *const ()).addr(),
        "LocalFileTimeToFileTime" => (k32_local_file_time_to_file_time as *const ()).addr(),
        "LocaleNameToLCID" => (k32_locale_name_to_lcid as *const ()).addr(),
        "OpenFileMappingA" => (crate::kernel32_wave3a::k32_open_file_mapping_a as *const ()).addr(),
        "PowerClearRequest" => (os5b_kernel32_037 as *const ()).addr(),
        "PowerCreateRequest" => (os5b_kernel32_038 as *const ()).addr(),
        "PowerSetRequest" => (os5b_kernel32_039 as *const ()).addr(),
        "PurgeComm" => (os5b_kernel32_040 as *const ()).addr(),
        "QueryInformationJobObject" => (crate::runtime::job_object::k32_query_information_job_object as *const ()).addr(),
        "QueryUnbiasedInterruptTime" => (k32_query_unbiased_interrupt_time as *const ()).addr(),
        "RaiseFailFastException" => (k32_raise_fail_fast_exception as *const ()).addr(),
        "RemoveDirectoryA" => (k32_remove_directory_a as *const ()).addr(),
        "ResolveLocaleName" => (k32_resolve_locale_name as *const ()).addr(),
        "RtlCaptureStackBackTrace" => (k32_rtl_capture_stack_back_trace as *const ()).addr(),
        "SetCommState" => (os5b_kernel32_042 as *const ()).addr(),
        "SetCommTimeouts" => (os5b_kernel32_043 as *const ()).addr(),
        "SetInformationJobObject" => (crate::runtime::job_object::k32_set_information_job_object as *const ()).addr(),
        "SetNamedPipeHandleState" => (k32_set_named_pipe_handle_state as *const ()).addr(),
        "SetPriorityClass" => (k32_set_priority_class as *const ()).addr(),
        "SetProcessShutdownParameters" => (os5b_kernel32_046 as *const ()).addr(),
        "SetThreadPriorityBoost" => (k32_set_thread_priority_boost as *const ()).addr(),
        "TerminateJobObject" => (crate::runtime::job_object::k32_terminate_job_object as *const ()).addr(),
        "TransactNamedPipe" => (os5b_kernel32_048 as *const ()).addr(),
        "VirtualAllocEx" => (k32_virtual_alloc_ex as *const ()).addr(),
        "VirtualFreeEx" => (k32_virtual_free_ex as *const ()).addr(),
        "Wow64GetThreadContext" => (os5b_kernel32_049 as *const ()).addr(),
        "WriteProcessMemory" => (k32_write_process_memory as *const ()).addr(),
        "lstrcmpW" => (k32_lstrcmp_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `winmm.dll` (+20 bernama, +0 ordinal) ---
define_traced_stub!(os5b_winmm_050, "winmm.dll", "midiInAddBuffer", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_051, "winmm.dll", "midiInClose", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_052, "winmm.dll", "midiInGetDevCapsW", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_053, "winmm.dll", "midiInGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(os5b_winmm_054, "winmm.dll", "midiInOpen", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_055, "winmm.dll", "midiInPrepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_056, "winmm.dll", "midiInReset", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_057, "winmm.dll", "midiInStart", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_058, "winmm.dll", "midiInUnprepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_059, "winmm.dll", "midiOutClose", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_060, "winmm.dll", "midiOutGetDevCapsW", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_061, "winmm.dll", "midiOutGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(os5b_winmm_062, "winmm.dll", "midiOutLongMsg", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_063, "winmm.dll", "midiOutOpen", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_064, "winmm.dll", "midiOutPrepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_065, "winmm.dll", "midiOutReset", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_066, "winmm.dll", "midiOutShortMsg", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_067, "winmm.dll", "midiOutUnprepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_068, "winmm.dll", "waveOutPause", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_069, "winmm.dll", "waveOutRestart", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));

/// resolve_winmm_wave5b_symbol - Resolver perluasan `winmm.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `winmm.dll`.
pub fn resolve_winmm_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "midiInAddBuffer" => (os5b_winmm_050 as *const ()).addr(),
        "midiInClose" => (os5b_winmm_051 as *const ()).addr(),
        "midiInGetDevCapsW" => (os5b_winmm_052 as *const ()).addr(),
        "midiInGetNumDevs" => (os5b_winmm_053 as *const ()).addr(),
        "midiInOpen" => (os5b_winmm_054 as *const ()).addr(),
        "midiInPrepareHeader" => (os5b_winmm_055 as *const ()).addr(),
        "midiInReset" => (os5b_winmm_056 as *const ()).addr(),
        "midiInStart" => (os5b_winmm_057 as *const ()).addr(),
        "midiInUnprepareHeader" => (os5b_winmm_058 as *const ()).addr(),
        "midiOutClose" => (os5b_winmm_059 as *const ()).addr(),
        "midiOutGetDevCapsW" => (os5b_winmm_060 as *const ()).addr(),
        "midiOutGetNumDevs" => (os5b_winmm_061 as *const ()).addr(),
        "midiOutLongMsg" => (os5b_winmm_062 as *const ()).addr(),
        "midiOutOpen" => (os5b_winmm_063 as *const ()).addr(),
        "midiOutPrepareHeader" => (os5b_winmm_064 as *const ()).addr(),
        "midiOutReset" => (os5b_winmm_065 as *const ()).addr(),
        "midiOutShortMsg" => (os5b_winmm_066 as *const ()).addr(),
        "midiOutUnprepareHeader" => (os5b_winmm_067 as *const ()).addr(),
        "waveOutPause" => (os5b_winmm_068 as *const ()).addr(),
        "waveOutRestart" => (os5b_winmm_069 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `shell32.dll` (+19 bernama, +3 ordinal) ---
define_traced_stub!(os5b_shell32_070, "shell32.dll", "DragQueryFileW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_071, "shell32.dll", "SHAppBarMessage", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_072, "shell32.dll", "SHBrowseForFolderW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_073, "shell32.dll", "SHChangeNotify", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_074, "shell32.dll", "SHCreateItemFromParsingName", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_075, "shell32.dll", "SHGetDesktopFolder", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_076, "shell32.dll", "SHGetFileInfoW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_077, "shell32.dll", "SHGetMalloc", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_078, "shell32.dll", "SHGetPathFromIDListW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_079, "shell32.dll", "SHGetPropertyStoreForWindow", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_080, "shell32.dll", "SHGetSpecialFolderLocation", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_081, "shell32.dll", "SHGetStockIconInfo", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_082, "shell32.dll", "SHOpenFolderAndSelectItems", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_083, "shell32.dll", "SHOpenWithDialog", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_084, "shell32.dll", "SHQueryUserNotificationState", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_085, "shell32.dll", "ShellExecuteA", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_086, "shell32.dll", "ShellExecuteExW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_087, "shell32.dll", "Shell_NotifyIconW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_ord_2, "shell32.dll", "#2", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_ord_4, "shell32.dll", "#4", StubReturnKind::Zero);

/// resolve_shell32_wave5b_symbol - Resolver perluasan `shell32.dll` Wave 5B (nama & ordinal).
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `shell32.dll`.
pub fn resolve_shell32_wave5b_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DragQueryFileW") => (os5b_shell32_070 as *const ()).addr(),
        SymbolLookup::Name("SHAppBarMessage") => (os5b_shell32_071 as *const ()).addr(),
        SymbolLookup::Name("SHBrowseForFolderW") => (os5b_shell32_072 as *const ()).addr(),
        SymbolLookup::Name("SHChangeNotify") => (os5b_shell32_073 as *const ()).addr(),
        SymbolLookup::Name("SHCreateItemFromParsingName") => (os5b_shell32_074 as *const ()).addr(),
        SymbolLookup::Name("SHGetDesktopFolder") => (os5b_shell32_075 as *const ()).addr(),
        SymbolLookup::Name("SHGetFileInfoW") => (os5b_shell32_076 as *const ()).addr(),
        SymbolLookup::Name("SHGetMalloc") => (os5b_shell32_077 as *const ()).addr(),
        SymbolLookup::Name("SHGetPathFromIDListW") => (os5b_shell32_078 as *const ()).addr(),
        SymbolLookup::Name("SHGetPropertyStoreForWindow") => (os5b_shell32_079 as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderLocation") => (os5b_shell32_080 as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderPathW") => (shell32_sh_get_special_folder_path_w as *const ()).addr(),
        SymbolLookup::Name("SHGetStockIconInfo") => (os5b_shell32_081 as *const ()).addr(),
        SymbolLookup::Name("SHOpenFolderAndSelectItems") => (os5b_shell32_082 as *const ()).addr(),
        SymbolLookup::Name("SHOpenWithDialog") => (os5b_shell32_083 as *const ()).addr(),
        SymbolLookup::Name("SHQueryUserNotificationState") => (os5b_shell32_084 as *const ()).addr(),
        SymbolLookup::Name("ShellExecuteA") => (os5b_shell32_085 as *const ()).addr(),
        SymbolLookup::Name("ShellExecuteExW") => (os5b_shell32_086 as *const ()).addr(),
        SymbolLookup::Name("Shell_NotifyIconW") => (os5b_shell32_087 as *const ()).addr(),
        SymbolLookup::Ordinal(2) => (os5b_shell32_ord_2 as *const ()).addr(),
        SymbolLookup::Ordinal(4) => (os5b_shell32_ord_4 as *const ()).addr(),
        SymbolLookup::Ordinal(680) => (sh32_ord_680 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `ws2_32.dll` (+9 bernama, +0 ordinal) ---
define_traced_stub!(os5b_ws2_32_088, "ws2_32.dll", "WSADuplicateSocketW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_089, "ws2_32.dll", "WSAEnumNameSpaceProvidersW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_090, "ws2_32.dll", "WSALookupServiceBeginW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_091, "ws2_32.dll", "WSALookupServiceEnd", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_092, "ws2_32.dll", "WSALookupServiceNextW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_093, "ws2_32.dll", "WSASetServiceW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_094, "ws2_32.dll", "WSCEnumProtocols", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_095, "ws2_32.dll", "WSCGetProviderPath", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));

/// resolve_ws2_32_wave5b_symbol - Resolver perluasan `ws2_32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `ws2_32.dll`.
pub fn resolve_ws2_32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "WSADuplicateSocketW" => (os5b_ws2_32_088 as *const ()).addr(),
        "WSAEnumNameSpaceProvidersW" => (os5b_ws2_32_089 as *const ()).addr(),
        "WSALookupServiceBeginW" => (os5b_ws2_32_090 as *const ()).addr(),
        "WSALookupServiceEnd" => (os5b_ws2_32_091 as *const ()).addr(),
        "WSALookupServiceNextW" => (os5b_ws2_32_092 as *const ()).addr(),
        "WSASetEvent" => (ws2_wsa_set_event as *const ()).addr(),
        "WSASetServiceW" => (os5b_ws2_32_093 as *const ()).addr(),
        "WSCEnumProtocols" => (os5b_ws2_32_094 as *const ()).addr(),
        "WSCGetProviderPath" => (os5b_ws2_32_095 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `secur32.dll` (+8 bernama, +0 ordinal) ---
define_traced_stub!(os5b_secur32_096, "secur32.dll", "AcquireCredentialsHandleA", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_097, "secur32.dll", "CompleteAuthToken", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_098, "secur32.dll", "GetUserNameExW", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_secur32_099, "secur32.dll", "InitializeSecurityContextA", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_100, "secur32.dll", "LsaConnectUntrusted", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_101, "secur32.dll", "LsaDeregisterLogonProcess", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_102, "secur32.dll", "LsaFreeReturnBuffer", StubReturnKind::Zero);
define_traced_stub!(os5b_secur32_103, "secur32.dll", "LsaLogonUser", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));

/// resolve_secur32_wave5b_symbol - Resolver perluasan `secur32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `secur32.dll`.
pub fn resolve_secur32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AcquireCredentialsHandleA" => (os5b_secur32_096 as *const ()).addr(),
        "CompleteAuthToken" => (os5b_secur32_097 as *const ()).addr(),
        "GetUserNameExW" => (os5b_secur32_098 as *const ()).addr(),
        "InitializeSecurityContextA" => (os5b_secur32_099 as *const ()).addr(),
        "LsaConnectUntrusted" => (os5b_secur32_100 as *const ()).addr(),
        "LsaDeregisterLogonProcess" => (os5b_secur32_101 as *const ()).addr(),
        "LsaFreeReturnBuffer" => (os5b_secur32_102 as *const ()).addr(),
        "LsaLogonUser" => (os5b_secur32_103 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `crypt32.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(os5b_crypt32_104, "crypt32.dll", "CertAddCertificateContextToStore", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_105, "crypt32.dll", "CertFindChainInStore", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_106, "crypt32.dll", "CertVerifyTimeValidity", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_107, "crypt32.dll", "CryptAcquireCertificatePrivateKey", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_108, "crypt32.dll", "CryptProtectData", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_109, "crypt32.dll", "CryptUnprotectData", StubReturnKind::Zero);

/// resolve_crypt32_wave5b_symbol - Resolver perluasan `crypt32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `crypt32.dll`.
pub fn resolve_crypt32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CertAddCertificateContextToStore" => (os5b_crypt32_104 as *const ()).addr(),
        "CertFindChainInStore" => (os5b_crypt32_105 as *const ()).addr(),
        "CertVerifyTimeValidity" => (os5b_crypt32_106 as *const ()).addr(),
        "CryptAcquireCertificatePrivateKey" => (os5b_crypt32_107 as *const ()).addr(),
        "CryptProtectData" => (os5b_crypt32_108 as *const ()).addr(),
        "CryptUnprotectData" => (os5b_crypt32_109 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `iphlpapi.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(os5b_iphlpapi_110, "iphlpapi.dll", "CancelIPChangeNotify", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_111, "iphlpapi.dll", "FreeMibTable", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_112, "iphlpapi.dll", "GetIfTable2", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_113, "iphlpapi.dll", "IpReleaseAddress", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_114, "iphlpapi.dll", "IpRenewAddress", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_115, "iphlpapi.dll", "NotifyAddrChange", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));

/// resolve_iphlpapi_wave5b_symbol - Resolver perluasan `iphlpapi.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `iphlpapi.dll`.
pub fn resolve_iphlpapi_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CancelIPChangeNotify" => (os5b_iphlpapi_110 as *const ()).addr(),
        "FreeMibTable" => (os5b_iphlpapi_111 as *const ()).addr(),
        "GetIfTable2" => (os5b_iphlpapi_112 as *const ()).addr(),
        "IpReleaseAddress" => (os5b_iphlpapi_113 as *const ()).addr(),
        "IpRenewAddress" => (os5b_iphlpapi_114 as *const ()).addr(),
        "NotifyAddrChange" => (os5b_iphlpapi_115 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `userenv.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(os5b_userenv_116, "userenv.dll", "CreateEnvironmentBlock", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_117, "userenv.dll", "DestroyEnvironmentBlock", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_118, "userenv.dll", "EnterCriticalPolicySection", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_119, "userenv.dll", "LeaveCriticalPolicySection", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_120, "userenv.dll", "RegisterGPNotification", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_121, "userenv.dll", "UnregisterGPNotification", StubReturnKind::Zero);

/// resolve_userenv_wave5b_symbol - Resolver perluasan `userenv.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `userenv.dll`.
pub fn resolve_userenv_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CreateEnvironmentBlock" => (os5b_userenv_116 as *const ()).addr(),
        "DestroyEnvironmentBlock" => (os5b_userenv_117 as *const ()).addr(),
        "EnterCriticalPolicySection" => (os5b_userenv_118 as *const ()).addr(),
        "LeaveCriticalPolicySection" => (os5b_userenv_119 as *const ()).addr(),
        "RegisterGPNotification" => (os5b_userenv_120 as *const ()).addr(),
        "UnregisterGPNotification" => (os5b_userenv_121 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `imm32.dll` (+4 bernama, +0 ordinal) ---
define_traced_stub!(os5b_imm32_122, "imm32.dll", "ImmGetIMEFileNameW", StubReturnKind::Zero);
define_traced_stub!(os5b_imm32_123, "imm32.dll", "ImmSetCandidateWindow", StubReturnKind::Zero);
define_traced_stub!(os5b_imm32_124, "imm32.dll", "ImmSetCompositionWindow", StubReturnKind::Zero);
define_traced_stub!(os5b_imm32_125, "imm32.dll", "ImmSetOpenStatus", StubReturnKind::Zero);

/// resolve_imm32_wave5b_symbol - Resolver perluasan `imm32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `imm32.dll`.
pub fn resolve_imm32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ImmGetIMEFileNameW" => (os5b_imm32_122 as *const ()).addr(),
        "ImmSetCandidateWindow" => (os5b_imm32_123 as *const ()).addr(),
        "ImmSetCompositionWindow" => (os5b_imm32_124 as *const ()).addr(),
        "ImmSetOpenStatus" => (os5b_imm32_125 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `propsys.dll` (+4 bernama, +0 ordinal) ---
define_traced_stub!(os5b_propsys_126, "propsys.dll", "InitPropVariantFromCLSID", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_propsys_127, "propsys.dll", "PSCreateMemoryPropertyStore", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_propsys_128, "propsys.dll", "PSGetPropertyKeyFromName", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_propsys_129, "propsys.dll", "VariantCompare", StubReturnKind::Hresult(E_NOTIMPL));

/// resolve_propsys_wave5b_symbol - Resolver perluasan `propsys.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `propsys.dll`.
pub fn resolve_propsys_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "InitPropVariantFromCLSID" => (os5b_propsys_126 as *const ()).addr(),
        "PSCreateMemoryPropertyStore" => (os5b_propsys_127 as *const ()).addr(),
        "PSGetPropertyKeyFromName" => (os5b_propsys_128 as *const ()).addr(),
        "VariantCompare" => (os5b_propsys_129 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `dbghelp.dll` (+3 bernama, +0 ordinal) ---
define_traced_stub!(os5b_dbghelp_130, "dbghelp.dll", "StackWalk64", StubReturnKind::Zero);
define_traced_stub!(os5b_dbghelp_131, "dbghelp.dll", "SymFunctionTableAccess64", StubReturnKind::Zero);
define_traced_stub!(os5b_dbghelp_132, "dbghelp.dll", "SymGetModuleBase64", StubReturnKind::Zero);

/// resolve_dbghelp_wave5b_symbol - Resolver perluasan `dbghelp.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `dbghelp.dll`.
pub fn resolve_dbghelp_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "StackWalk64" => (os5b_dbghelp_130 as *const ()).addr(),
        "SymFunctionTableAccess64" => (os5b_dbghelp_131 as *const ()).addr(),
        "SymGetModuleBase64" => (os5b_dbghelp_132 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `hid.dll` (+3 bernama, +0 ordinal) ---
define_traced_stub!(os5b_hid_133, "hid.dll", "HidP_GetScaledUsageValue", StubReturnKind::NtStatus(HIDP_STATUS_NOT_IMPLEMENTED));
define_traced_stub!(os5b_hid_134, "hid.dll", "HidP_GetUsageValue", StubReturnKind::NtStatus(HIDP_STATUS_NOT_IMPLEMENTED));
define_traced_stub!(os5b_hid_135, "hid.dll", "HidP_GetUsagesEx", StubReturnKind::NtStatus(HIDP_STATUS_NOT_IMPLEMENTED));

/// resolve_hid_wave5b_symbol - Resolver perluasan `hid.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `hid.dll`.
pub fn resolve_hid_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "HidP_GetScaledUsageValue" => (os5b_hid_133 as *const ()).addr(),
        "HidP_GetUsageValue" => (os5b_hid_134 as *const ()).addr(),
        "HidP_GetUsagesEx" => (os5b_hid_135 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `shlwapi.dll` (+3 bernama, +2 ordinal) ---
define_traced_stub!(os5b_shlwapi_136, "shlwapi.dll", "AssocQueryStringW", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shlwapi_ord_12, "shlwapi.dll", "#12", StubReturnKind::Zero);
define_traced_stub!(os5b_shlwapi_ord_437, "shlwapi.dll", "#437", StubReturnKind::Zero);

/// resolve_shlwapi_wave5b_symbol - Resolver perluasan `shlwapi.dll` Wave 5B (nama & ordinal).
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `shlwapi.dll`.
pub fn resolve_shlwapi_wave5b_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("AssocQueryStringW") => (os5b_shlwapi_136 as *const ()).addr(),
        SymbolLookup::Name("PathFindExtensionW") => (shlwapi_path_find_extension_w as *const ()).addr(),
        SymbolLookup::Name("PathRemoveExtensionW") => (shlwapi_path_remove_extension_w as *const ()).addr(),
        SymbolLookup::Ordinal(12) => (os5b_shlwapi_ord_12 as *const ()).addr(),
        SymbolLookup::Ordinal(437) => (os5b_shlwapi_ord_437 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wininet.dll` (+1 bernama, +0 ordinal) ---
define_traced_stub!(os5b_wininet_137, "wininet.dll", "GetUrlCacheEntryInfoExW", StubReturnKind::Zero);

/// resolve_wininet_wave5b_symbol - Resolver perluasan `wininet.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `wininet.dll`.
pub fn resolve_wininet_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetUrlCacheEntryInfoExW" => (os5b_wininet_137 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    #[test]
    fn cef_os_wave5b_resolves_all_170_named_and_5_ordinals_and_enforces_hot_contracts() {
        let a: [u16; 4] = [b'A'.into(), b'b'.into(), b'c'.into(), 0];
        let b: [u16; 4] = [b'a'.into(), b'b'.into(), b'c'.into(), 0];
        assert_eq!(k32_lstrcmp_w(a.as_ptr(), a.as_ptr()), 0);
        assert!(k32_lstrcmp_w(a.as_ptr(), b.as_ptr()) < 0);

        let mut dbg = 1i32;
        assert_eq!(k32_check_remote_debugger_present(u64::MAX, &mut dbg), 1);
        assert_eq!(dbg, 0);

        let mut in_job = 1i32;
        assert_eq!(crate::runtime::job_object::k32_is_process_in_job(u64::MAX, 0, &mut in_job), 1);
        assert_eq!(in_job, 0);

        let mut loc_buf = [0u16; 16];
        let loc_len = k32_lcid_to_locale_name(0x0409, loc_buf.as_mut_ptr(), 16, 0);
        assert_eq!(loc_len, 6);
        assert_eq!(
            &loc_buf[..5],
            &[b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into()]
        );

        let mut unbiased = 0u64;
        assert_eq!(k32_query_unbiased_interrupt_time(&mut unbiased), 1);
        assert!(unbiased > 0);

        let src = [1u8, 2, 3, 4];
        let mut dst = [0u8; 4];
        let mut written = 0u64;
        assert_eq!(
            k32_write_process_memory(0x1234, dst.as_mut_ptr(), src.as_ptr(), 4, &mut written),
            0
        );
        assert_eq!(
            k32_write_process_memory(u64::MAX, dst.as_mut_ptr(), src.as_ptr(), 4, &mut written),
            1
        );
        assert_eq!(dst, src);
        assert_eq!(written, 4);
        assert!(k32_virtual_alloc_ex(0x1234, core::ptr::null_mut(), 4096, 0x3000, 4).is_null());
        assert_eq!(k32_virtual_free_ex(0x1234, dst.as_mut_ptr(), 0, 0x8000), 0);

        let mut path: [u16; 8] = [
            b'f'.into(),
            b'o'.into(),
            b'o'.into(),
            b'.'.into(),
            b'd'.into(),
            b'l'.into(),
            b'l'.into(),
            0,
        ];
        let ext = shlwapi_path_find_extension_w(path.as_ptr());
        // SAFETY: `path` memiliki panjang 8 unit UTF-16LE dengan titik di indeks 3.
        assert_eq!(ext, unsafe { path.as_ptr().add(3) });
        shlwapi_path_remove_extension_w(path.as_mut_ptr());
        assert_eq!(&path[..4], &[b'f'.into(), b'o'.into(), b'o'.into(), 0]);

        assert_eq!(sh32_ord_680(), 0);

        let reg = SymbolRegistry::full();
        let mut named_ok = 0usize;
        for entry in reg.entries() {
            let va = match entry.library {
                "kernel32.dll" => resolve_kernel32_wave5b_symbol(entry.name),
                "winmm.dll" => resolve_winmm_wave5b_symbol(entry.name),
                "shell32.dll" => resolve_shell32_wave5b_symbol(SymbolLookup::Name(entry.name)),
                "ws2_32.dll" => resolve_ws2_32_wave5b_symbol(entry.name),
                "secur32.dll" => resolve_secur32_wave5b_symbol(entry.name),
                "crypt32.dll" => resolve_crypt32_wave5b_symbol(entry.name),
                "iphlpapi.dll" => resolve_iphlpapi_wave5b_symbol(entry.name),
                "userenv.dll" => resolve_userenv_wave5b_symbol(entry.name),
                "imm32.dll" => resolve_imm32_wave5b_symbol(entry.name),
                "propsys.dll" => resolve_propsys_wave5b_symbol(entry.name),
                "dbghelp.dll" => resolve_dbghelp_wave5b_symbol(entry.name),
                "hid.dll" => resolve_hid_wave5b_symbol(entry.name),
                "shlwapi.dll" => resolve_shlwapi_wave5b_symbol(SymbolLookup::Name(entry.name)),
                "wininet.dll" => resolve_wininet_wave5b_symbol(entry.name),
                _ => continue,
            };
            if let Some(addr) = va {
                assert_ne!(addr.as_u64(), 0, "null handler for {}!{}", entry.library, entry.name);
                named_ok += 1;
            }
        }
        assert_eq!(named_ok, 171);

        for (dll, ord) in [
            ("shell32.dll", 2u16),
            ("shell32.dll", 4),
            ("shell32.dll", 680),
            ("shlwapi.dll", 12),
            ("shlwapi.dll", 437),
        ] {
            let va = match dll {
                "shell32.dll" => crate::os_builtins_wave3a::resolve_shell32_symbol(SymbolLookup::Ordinal(ord)),
                "shlwapi.dll" => crate::os_builtins_wave3a::resolve_shlwapi_symbol(SymbolLookup::Ordinal(ord)),
                _ => None,
            };
            assert!(va.is_some(), "missing ordinal {dll}!#{ord}");
        }
    }

    #[test]
    fn cef_os_wave5b_review_fixes_global_size_heaps_write_pm_path_ext_and_stub_returns() {
        // Critical #1: GlobalSize(0) & invalid pointer return 0 (never u64::MAX).
        assert_eq!(k32_global_size(0), 0);
        let ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            smallvec::SmallVec::new(),
            crate::win64_api::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            crate::platform::filesystem::HostFilesystem::new(b"/tmp"),
            crate::win64_api::common_trap_stub_address(),
        );
        let state = crate::win64_api::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::runtime::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let ptr = crate::win64_api::win64_heap_alloc(
            windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            0,
            64,
        );
        assert!(!ptr.is_null());
        assert_eq!(k32_global_size(u64::try_from(ptr.addr()).unwrap_or(0)), 64);
        assert_eq!(k32_global_size(0x1234), 0);
        // SAFETY: `ptr` dialokasikan langsung oleh `win64_heap_alloc` pada `PROCESS_HEAP_HANDLE`.
        let _ = unsafe {
            crate::win64_api::win64_heap_free(
                windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
                0,
                ptr,
            )
        };

        // Important #1: GetProcessHeaps returns PROCESS_HEAP_HANDLE (0x10_0000).
        let mut heap_out = 0u64;
        assert_eq!(k32_get_process_heaps(1, &mut heap_out), 1);
        assert_eq!(heap_out, windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0);

        // Important #2: WriteProcessMemory rejects size > isize::MAX.
        let mut dst = [0u8; 4];
        let src = [1u8; 4];
        assert_eq!(
            k32_write_process_memory(
                u64::MAX,
                dst.as_mut_ptr(),
                src.as_ptr(),
                u64::try_from(isize::MAX).unwrap_or(0).saturating_add(1),
                core::ptr::null_mut(),
            ),
            0
        );

        // Important #3: PathRemoveExtensionW on >=4096-unit string without dot must not wipe index 0.
        let mut long_buf = [b'a' as u16; 4100];
        long_buf[4099] = 0;
        shlwapi_path_remove_extension_w(long_buf.as_mut_ptr());
        assert_eq!(long_buf[0], b'a' as u16);

        // Critical #2 & Important #4: stub return values must signify failure (non-zero for winmm/ws2_32, E_NOTIMPL for shell32/shlwapi, 0 for GetUserNameExW).
        assert_ne!(os5b_winmm_054(), 0); // midiInOpen -> MMSYSERR_NOTSUPPORTED
        assert_eq!(os5b_ws2_32_090(), u64::from(u32::MAX)); // WSALookupServiceBeginW -> SOCKET_ERROR
        assert_eq!(os5b_shell32_074(), u64::from(E_NOTIMPL)); // SHCreateItemFromParsingName
        assert_eq!(os5b_secur32_098(), 0); // GetUserNameExW -> FALSE
        assert_eq!(os5b_shlwapi_136(), u64::from(E_NOTIMPL)); // AssocQueryStringW
    }

    #[test]
    fn cef_os_wave5b_named_pipe_blocks_on_ntsync_and_wakes_on_close() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let Some(create_va) = resolve_kernel32_wave5b_symbol("CreateNamedPipeA") else {
            panic!("missing CreateNamedPipeA");
        };
        let Some(connect_va) = resolve_kernel32_wave5b_symbol("ConnectNamedPipe") else {
            panic!("missing ConnectNamedPipe");
        };

        // SAFETY: Memanggil fungsi `extern "win64"` yang baru diresolusi.
        unsafe {
            let create_pipe: extern "win64" fn(
                *const u8,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                *const u8,
            ) -> u64 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(create_va.as_u64()).unwrap_or(0),
            ));
            let connect_pipe: extern "win64" fn(
                u64,
                *mut crate::win64_api::OverlappedLayout,
            ) -> i32 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(connect_va.as_u64()).unwrap_or(0),
            ));

            // Nama NULL wajib gagal dengan INVALID_HANDLE_VALUE (bukan 0).
            assert_eq!(
                create_pipe(core::ptr::null(), 3, 0, 1, 4096, 4096, 0, core::ptr::null()),
                u64::MAX
            );

            let h = create_pipe(
                c"\\\\.\\pipe\\test_ipc_pipe".as_ptr().cast::<u8>(),
                3,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h, 0);
            assert_ne!(h, u64::MAX);

            // ConnectNamedPipe overlapped menandai STATUS_PENDING (0x103) dan mengembalikan 0.
            let mut ov = crate::win64_api::OverlappedLayout::default();
            assert_eq!(connect_pipe(h, &mut ov), 0);
            assert_eq!(ov.internal, 0x0000_0103);

            // ConnectNamedPipe sinkron memblokir pada /dev/ntsync hingga CloseHandle membangunkannya.
            static WAITER_DONE: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            static PIPE_ARG: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
            WAITER_DONE.store(0, core::sync::atomic::Ordering::Release);
            PIPE_ARG.store(h, core::sync::atomic::Ordering::Release);
            extern "win64" fn pipe_waiter(fn_raw: *mut u8) -> u32 {
                // SAFETY: `fn_raw` adalah alamat fungsi `ConnectNamedPipe`.
                let f: extern "win64" fn(u64, *mut crate::win64_api::OverlappedLayout) -> i32 =
                    unsafe { core::mem::transmute(fn_raw) };
                let _ = f(
                    PIPE_ARG.load(core::sync::atomic::Ordering::Acquire),
                    core::ptr::null_mut(),
                );
                WAITER_DONE.store(1, core::sync::atomic::Ordering::Release);
                0
            }
            let th = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(pipe_waiter),
                core::ptr::with_exposed_provenance_mut::<u8>(
                    usize::try_from(connect_va.as_u64()).unwrap_or(0),
                ),
                0,
                core::ptr::null_mut(),
            );
            assert_ne!(th, 0);
            let _ = crate::platform::syscall::sys_nanosleep(15_000_000);
            assert_eq!(
                WAITER_DONE.load(core::sync::atomic::Ordering::Acquire),
                0,
                "synchronous ConnectNamedPipe must block instead of failing immediately"
            );
            assert_eq!(crate::win64_api::win64_close_handle(h), 1);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th, 5000), 0);
            assert_eq!(WAITER_DONE.load(core::sync::atomic::Ordering::Acquire), 1);
            let _ = crate::win64_api::win64_close_handle(th);
        }
    }

    #[test]
    fn cef_os_wave5b_named_pipe_real_unix_socket_io_peek_wait_and_cancel() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pid = crate::platform::syscall::sys_getpid();
        let mut root = smallvec::SmallVec::<[u8; 128]>::new();
        root.extend_from_slice(b"/tmp/win64_pipe_test_");
        let mut digits = [0u8; 12];
        let mut n = pid;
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
        let prev_root = crate::ipc_namespace::active_ipc_root();
        crate::ipc_namespace::set_active_ipc_root(&root);
        if let Err(err) = crate::ipc_namespace::ensure_ipc_subdirs(&root) {
            panic!("ensure_ipc_subdirs failed: {err:?}");
        }

        let Some(create_a_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("CreateFileA")) else {
            panic!("missing CreateFileA");
        };
        let Some(read_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("ReadFile")) else {
            panic!("missing ReadFile");
        };
        let Some(write_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("WriteFile")) else {
            panic!("missing WriteFile");
        };
        let Some(ftype_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("GetFileType")) else {
            panic!("missing GetFileType");
        };
        let Some(ev_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("CreateEventA")) else {
            panic!("missing CreateEventA");
        };

        // SAFETY: Memanggil fungsi `extern "win64"` yang diresolusi dari tabel kernel32.
        unsafe {
            let create_file_a: extern "win64" fn(*const u8, u32, u32, *mut u8, u32, u32, u64) -> u64 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(create_a_va.as_u64()).unwrap_or(0),
                ));
            let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(read_va.as_u64()).unwrap_or(0),
                ));
            let write_file: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(write_va.as_u64()).unwrap_or(0),
                ));
            let get_file_type: extern "win64" fn(u64) -> u32 = core::mem::transmute(
                core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(ftype_va.as_u64()).unwrap_or(0),
                ),
            );
            let create_event_a: extern "win64" fn(*mut u8, i32, i32, *const u8) -> u64 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(ev_va.as_u64()).unwrap_or(0),
                ));

            // 1. Blocking + Cancel via CloseHandle (tanpa timeout palsu 200 ms).
            let h_cancel = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\cancel-test".as_ptr().cast(),
                3,
                0,
                1,
                4096,
                4096,
                50,
                core::ptr::null(),
            );
            assert_ne!(h_cancel, 0);
            assert_ne!(h_cancel, INVALID_HANDLE_VALUE);
            assert_eq!(get_file_type(h_cancel), 3);

            static CANCEL_RC: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(-1);
            static CANCEL_ERR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            static CANCEL_PIPE: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);
            CANCEL_RC.store(-1, Ordering::Release);
            CANCEL_ERR.store(0, Ordering::Release);
            CANCEL_PIPE.store(h_cancel, Ordering::Release);

            extern "win64" fn cancel_worker(_arg: *mut u8) -> u32 {
                let p = CANCEL_PIPE.load(Ordering::Acquire);
                let rc = k32_connect_named_pipe(p, core::ptr::null_mut());
                CANCEL_RC.store(rc, Ordering::Release);
                CANCEL_ERR.store(crate::win64_api::win64_get_last_error(), Ordering::Release);
                0
            }

            let th_cancel = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(cancel_worker),
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            );
            assert_ne!(th_cancel, 0);
            // Wajib tetap memblokir >80 ms (tidak boleh timeout palsu).
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th_cancel, 120), 0x102);
            assert_eq!(crate::win64_api::win64_close_handle(h_cancel), 1);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th_cancel, 2000), 0);
            assert_eq!(CANCEL_RC.load(Ordering::Acquire), 0);
            assert_eq!(CANCEL_ERR.load(Ordering::Acquire), ERROR_OPERATION_ABORTED);
            let _ = crate::win64_api::win64_close_handle(th_cancel);

            // 2. Client <-> Server nyata + WaitNamedPipeW + PeekNamedPipe + ERROR_BROKEN_PIPE.
            let h_srv = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\tai-roundtrip".as_ptr().cast(),
                3,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h_srv, INVALID_HANDLE_VALUE);
            let mut pipe_w = windows_runtime::core::unicode::utf8_to_utf16le(r"\\.\pipe\tai-roundtrip");
            pipe_w.push(0);
            let mut missing_w = windows_runtime::core::unicode::utf8_to_utf16le(r"\\.\pipe\missing-pipe");
            missing_w.push(0);
            assert_eq!(k32_wait_named_pipe_w(pipe_w.as_ptr(), 500), 1);
            assert_eq!(k32_wait_named_pipe_w(missing_w.as_ptr(), 50), 0);

            static SRV_PIPE: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);
            static SRV_CONNECT_OK: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
            SRV_PIPE.store(h_srv, Ordering::Release);
            SRV_CONNECT_OK.store(0, Ordering::Release);
            extern "win64" fn accept_worker(_arg: *mut u8) -> u32 {
                let p = SRV_PIPE.load(Ordering::Acquire);
                let rc = k32_connect_named_pipe(p, core::ptr::null_mut());
                let err = crate::win64_api::win64_get_last_error();
                if rc == 1 || err == 535 {
                    SRV_CONNECT_OK.store(1, Ordering::Release);
                }
                0
            }
            let th_acc = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(accept_worker),
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            );
            assert_ne!(th_acc, 0);

            let h_cli = create_file_a(
                c"\\\\.\\pipe\\tai-roundtrip".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            );
            assert_ne!(h_cli, 0);
            assert_ne!(h_cli, INVALID_HANDLE_VALUE);
            assert_eq!(get_file_type(h_cli), 3);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th_acc, 2000), 0);
            let _ = crate::win64_api::win64_close_handle(th_acc);
            assert_eq!(SRV_CONNECT_OK.load(Ordering::Acquire), 1);

            let mode = 0u32;
            assert_eq!(
                k32_set_named_pipe_handle_state(h_cli, &mode, core::ptr::null(), core::ptr::null()),
                1
            );
            assert_eq!(
                k32_set_named_pipe_handle_state(0x1234_5678, &mode, core::ptr::null(), core::ptr::null()),
                0
            );

            let mut written = 0u32;
            assert_eq!(
                write_file(h_cli, b"hello-pipe".as_ptr(), 10, &mut written, core::ptr::null_mut()),
                1
            );
            assert_eq!(written, 10);

            let mut avail = 0u32;
            assert_eq!(
                k32_peek_named_pipe(
                    h_srv,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    &mut avail,
                    core::ptr::null_mut(),
                ),
                1
            );
            assert_eq!(avail, 10);

            let mut rbuf = [0u8; 32];
            let mut nread = 0u32;
            assert_eq!(
                read_file(h_srv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
                1
            );
            assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"hello-pipe");

            assert_eq!(
                write_file(h_srv, b"pong".as_ptr(), 4, &mut written, core::ptr::null_mut()),
                1
            );
            assert_eq!(
                read_file(h_cli, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
                1
            );
            assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"pong");

            assert_eq!(crate::win64_api::win64_close_handle(h_cli), 1);
            assert_eq!(
                read_file(h_srv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
                0
            );
            assert_eq!(crate::win64_api::win64_get_last_error(), 109);
            assert_eq!(crate::win64_api::win64_close_handle(h_srv), 1);

            // 3. Message mode (PIPE_TYPE_MESSAGE = 4, SOCK_SEQPACKET).
            let h_msrv = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\msg-mode".as_ptr().cast(),
                3,
                4,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h_msrv, INVALID_HANDLE_VALUE);
            SRV_PIPE.store(h_msrv, Ordering::Release);
            SRV_CONNECT_OK.store(0, Ordering::Release);
            let th_macc = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(accept_worker),
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
            );
            let h_mcli = create_file_a(
                c"\\\\.\\pipe\\msg-mode".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            );
            assert_ne!(h_mcli, INVALID_HANDLE_VALUE);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th_macc, 2000), 0);
            let _ = crate::win64_api::win64_close_handle(th_macc);
            assert_eq!(SRV_CONNECT_OK.load(Ordering::Acquire), 1);
            assert_eq!(
                write_file(h_mcli, b"m1".as_ptr(), 2, &mut written, core::ptr::null_mut()),
                1
            );
            assert_eq!(
                write_file(h_mcli, b"m2".as_ptr(), 2, &mut written, core::ptr::null_mut()),
                1
            );
            assert_eq!(
                read_file(h_msrv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
                1
            );
            assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"m1");
            assert_eq!(
                read_file(h_msrv, rbuf.as_mut_ptr(), 32, &mut nread, core::ptr::null_mut()),
                1
            );
            assert_eq!(&rbuf[..usize::try_from(nread).unwrap_or(0)], b"m2");
            let _ = crate::win64_api::win64_close_handle(h_mcli);
            let _ = crate::win64_api::win64_close_handle(h_msrv);

            // 4. OVERLAPPED async ConnectNamedPipe.
            let h_ov = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\ov-test".as_ptr().cast(),
                3 | 0x4000_0000,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h_ov, INVALID_HANDLE_VALUE);
            let ev_ov = create_event_a(core::ptr::null_mut(), 1, 0, core::ptr::null());
            assert_ne!(ev_ov, 0);
            let mut ov = OverlappedLayout {
                internal: 0,
                internal_high: 0,
                offset_low: 0,
                offset_high: 0,
                h_event: ev_ov,
            };
            assert_eq!(k32_connect_named_pipe(h_ov, &mut ov), 0);
            assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_IO_PENDING);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(ev_ov, 30), 0x102);
            let h_ov_cli = create_file_a(
                c"\\\\.\\pipe\\ov-test".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            );
            assert_ne!(h_ov_cli, INVALID_HANDLE_VALUE);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(ev_ov, 500), 0);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(h_ov, 500), 0);
            let _ = crate::win64_api::win64_close_handle(h_ov_cli);
            let _ = crate::win64_api::win64_close_handle(ev_ov);
            let _ = crate::win64_api::win64_close_handle(h_ov);
        }

        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &pipes_dir,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &shm_dir,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &proc_dir,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &root_nul,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        crate::ipc_namespace::set_active_ipc_root(&prev_root);
    }

    #[test]
    fn cef_os_wave5b_named_pipe_review_fixes_disconnect_reuse_prequeued_peek_and_write_eof() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pid = crate::platform::syscall::sys_getpid();
        let mut root = smallvec::SmallVec::<[u8; 128]>::new();
        root.extend_from_slice(b"/tmp/win64_pipe_rev_");
        let mut digits = [0u8; 12];
        let mut n = pid;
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
        let prev_root = crate::ipc_namespace::active_ipc_root();
        crate::ipc_namespace::set_active_ipc_root(&root);
        if let Err(err) = crate::ipc_namespace::ensure_ipc_subdirs(&root) {
            panic!("ensure_ipc_subdirs failed: {err:?}");
        }

        let Some(create_a_va) =
            crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("CreateFileA"))
        else {
            panic!("missing CreateFileA");
        };
        let Some(write_va) =
            crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("WriteFile"))
        else {
            panic!("missing WriteFile");
        };
        let Some(read_va) =
            crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("ReadFile"))
        else {
            panic!("missing ReadFile");
        };
        let Some(ev_va) =
            crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("CreateEventA"))
        else {
            panic!("missing CreateEventA");
        };

        // SAFETY: Memanggil fungsi `extern "win64"` yang diresolusi dari tabel kernel32.
        unsafe {
            let create_file_a: extern "win64" fn(
                *const u8,
                u32,
                u32,
                *mut u8,
                u32,
                u32,
                u64,
            ) -> u64 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(create_a_va.as_u64()).unwrap_or(0),
            ));
            let write_file: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(write_va.as_u64()).unwrap_or(0),
                ));
            let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(read_va.as_u64()).unwrap_or(0),
                ));
            let create_event_a: extern "win64" fn(*mut u8, i32, i32, *const u8) -> u64 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(ev_va.as_u64()).unwrap_or(0),
                ));

            // 1. DisconnectNamedPipe tidak boleh meracuni cancel_eventfd; ConnectNamedPipe
            //    berikutnya + pre-queued client wajib mengembalikan ERROR_PIPE_CONNECTED (535).
            let h_srv = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
                3,
                0,
                1,
                8192,
                8192,
                0,
                core::ptr::null(),
            );
            assert_ne!(h_srv, INVALID_HANDLE_VALUE);
            assert_eq!(k32_disconnect_named_pipe(h_srv), 1);

            let h_cli = create_file_a(
                c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            );
            assert_ne!(h_cli, INVALID_HANDLE_VALUE);
            assert_eq!(k32_connect_named_pipe(h_srv, core::ptr::null_mut()), 0);
            assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_PIPE_CONNECTED);

            // 2. PeekNamedPipe dengan payload > 4096 byte dan buffer null tidak boleh terpotong di 4096.
            let big = alloc::vec![0x5Au8; 5000];
            let mut written = 0u32;
            assert_eq!(
                write_file(h_cli, big.as_ptr(), 5000, &mut written, core::ptr::null_mut()),
                1
            );
            assert_eq!(written, 5000);
            let mut avail = 0u32;
            assert_eq!(
                k32_peek_named_pipe(
                    h_srv,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    &mut avail,
                    core::ptr::null_mut(),
                ),
                1
            );
            assert_eq!(avail, 5000);
            let mut recv_buf = alloc::vec![0u8; 5000];
            let mut nread = 0u32;
            assert_eq!(
                read_file(h_srv, recv_buf.as_mut_ptr(), 5000, &mut nread, core::ptr::null_mut()),
                1
            );
            assert_eq!(nread, 5000);

            // 3. WriteFile setelah peer tutup wajib mengembalikan 0 + ERROR_BROKEN_PIPE (tanpa SIGPIPE).
            assert_eq!(crate::win64_api::win64_close_handle(h_cli), 1);
            assert_eq!(
                write_file(h_srv, b"after-eof".as_ptr(), 9, &mut written, core::ptr::null_mut()),
                0
            );
            assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_BROKEN_PIPE);

            // 4. OVERLAPPED ConnectNamedPipe + CloseHandle harus selesai bersih (worker selesai
            //    menulis STATUS_CANCELLED sebelum CloseHandle kembali) dan recreate nama sama berhasil.
            assert_eq!(k32_disconnect_named_pipe(h_srv), 1);
            let ev_ov = create_event_a(core::ptr::null_mut(), 1, 0, core::ptr::null());
            let mut ov = OverlappedLayout {
                internal: 0,
                internal_high: 0,
                offset_low: 0,
                offset_high: 0,
                h_event: ev_ov,
            };
            assert_eq!(k32_connect_named_pipe(h_srv, &mut ov), 0);
            assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_IO_PENDING);
            assert_eq!(crate::win64_api::win64_close_handle(h_srv), 1);
            assert_eq!(ov.internal, 0xC000_0120);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(ev_ov, 100), 0);
            let _ = crate::win64_api::win64_close_handle(ev_ov);

            let h_srv2 = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
                3,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h_srv2, INVALID_HANDLE_VALUE);
            let h_cli2 = create_file_a(
                c"\\\\.\\pipe\\rev-reuse".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            );
            assert_ne!(h_cli2, INVALID_HANDLE_VALUE);
            let _ = crate::win64_api::win64_close_handle(h_cli2);
            let _ = crate::win64_api::win64_close_handle(h_srv2);

            // 5. CreateFile ke pipe yang tidak ada wajib mengembalikan ERROR_FILE_NOT_FOUND (2).
            assert_eq!(
                create_file_a(
                    c"\\\\.\\pipe\\never-created-999".as_ptr().cast(),
                    0xC000_0000,
                    0,
                    core::ptr::null_mut(),
                    3,
                    0,
                    0,
                ),
                INVALID_HANDLE_VALUE
            );
            assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_FILE_NOT_FOUND);

            // 6. CreateNamedPipe kedua pada nama live tidak boleh menghancurkan listener pertama.
            let h_live1 = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\rev-live".as_ptr().cast(),
                3,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h_live1, INVALID_HANDLE_VALUE);
            let h_live2 = k32_create_named_pipe_a(
                c"\\\\.\\pipe\\rev-live".as_ptr().cast(),
                3,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_eq!(h_live2, INVALID_HANDLE_VALUE);
            assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_PIPE_BUSY);
            let h_lcli = create_file_a(
                c"\\\\.\\pipe\\rev-live".as_ptr().cast(),
                0xC000_0000,
                0,
                core::ptr::null_mut(),
                3,
                0,
                0,
            );
            assert_ne!(h_lcli, INVALID_HANDLE_VALUE);
            let _ = crate::win64_api::win64_close_handle(h_lcli);
            let _ = crate::win64_api::win64_close_handle(h_live1);
        }

        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &pipes_dir,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &shm_dir,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &proc_dir,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            FileDescriptor::AT_FDCWD,
            &root_nul,
            crate::platform::syscall::AT_REMOVEDIR,
        );
        crate::ipc_namespace::set_active_ipc_root(&prev_root);
    }

    #[test]
    fn chromium_wave_c_kernel32_compat_contracts() {
        let resolve = |name: &str| {
            let Some(va) = resolve_kernel32_wave5b_symbol(name) else {
                panic!("missing kernel32.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Alamat berasal dari `resolve_kernel32_wave5b_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let get_pkg_id: extern "win64" fn(*mut u32, *mut u8) -> i32 =
                core::mem::transmute(resolve("GetCurrentPackageId"));
            let mut pkg_len = 64u32;
            assert_eq!(get_pkg_id(&mut pkg_len, core::ptr::null_mut()), 15_700);
            assert_eq!(pkg_len, 0);
            assert_eq!(get_pkg_id(core::ptr::null_mut(), core::ptr::null_mut()), 15_700);

            let is_valid_loc: extern "win64" fn(*const u16) -> i32 =
                core::mem::transmute(resolve("IsValidLocaleName"));
            let loc_ok = windows_runtime::core::unicode::utf8_to_utf16le("en-US");
            let mut loc_ok_z = loc_ok.to_vec();
            loc_ok_z.push(0);
            let mut loc_empty = [0u16; 1];
            loc_empty[0] = 0;
            let mut loc_bad = windows_runtime::core::unicode::utf8_to_utf16le("en_US!").to_vec();
            loc_bad.push(0);
            assert_eq!(is_valid_loc(loc_ok_z.as_ptr()), 1);
            assert_eq!(is_valid_loc(loc_empty.as_ptr()), 0);
            assert_eq!(is_valid_loc(loc_bad.as_ptr()), 0);
            assert_eq!(is_valid_loc(core::ptr::null()), 0);

            let is_wow64_2: extern "win64" fn(u64, *mut u16, *mut u16) -> i32 =
                core::mem::transmute(resolve("IsWow64Process2"));
            let mut proc_m = 0xFFFFu16;
            let mut nat_m = 0u16;
            assert_eq!(is_wow64_2(u64::MAX, core::ptr::null_mut(), &mut nat_m), 0);
            assert_eq!(is_wow64_2(u64::MAX, &mut proc_m, core::ptr::null_mut()), 0);
            assert_eq!(is_wow64_2(u64::MAX, &mut proc_m, &mut nat_m), 1);
            assert_eq!(proc_m, 0);
            assert_eq!(nat_m, 0x8664);

            let get_mitigation: extern "win64" fn(u64, i32, *mut u8, usize) -> i32 =
                core::mem::transmute(resolve("GetProcessMitigationPolicy"));
            let mut pol_buf = [0xAAu8; 8];
            assert_eq!(get_mitigation(u64::MAX, 0, core::ptr::null_mut(), 4), 0);
            assert_eq!(get_mitigation(u64::MAX, 0, pol_buf.as_mut_ptr(), 0), 0);
            assert_eq!(get_mitigation(u64::MAX, 0, pol_buf.as_mut_ptr(), 128), 0);
            assert_eq!(get_mitigation(u64::MAX, 99, pol_buf.as_mut_ptr(), 4), 0);
            assert_eq!(get_mitigation(u64::MAX, 0, pol_buf.as_mut_ptr(), 4), 1);
            assert_eq!(&pol_buf[..4], &[0, 0, 0, 0]);

            let rtl_bt: extern "win64" fn(u32, u32, *mut u64, *mut u32) -> u16 =
                core::mem::transmute(resolve("RtlCaptureStackBackTrace"));
            let mut hash = 0xBEEFu32;
            assert_eq!(rtl_bt(0, 4, core::ptr::null_mut(), &mut hash), 0);
            assert_eq!(hash, 0);

            let app_policy: extern "win64" fn(u64, *mut u32) -> i32 =
                core::mem::transmute(resolve("AppPolicyGetProcessTerminationMethod"));
            let mut method = 99u32;
            assert_eq!(app_policy(0, core::ptr::null_mut()), 87);
            assert_eq!(app_policy(0, &mut method), 0);
            assert_eq!(method, 0);

            let thread_policy: extern "win64" fn(u64, *mut u32) -> i32 =
                core::mem::transmute(resolve("AppPolicyGetThreadInitializationType"));
            let mut tmethod = 99u32;
            assert_eq!(thread_policy(0, core::ptr::null_mut()), 87);
            assert_eq!(thread_policy(0, &mut tmethod), 0);
            assert_eq!(tmethod, 0);

            let find_change: extern "win64" fn(*const u16, i32, u32) -> u64 =
                core::mem::transmute(resolve("FindFirstChangeNotificationW"));
            assert_eq!(find_change(core::ptr::null(), 0, 0), INVALID_HANDLE_VALUE);
        }
    }

    #[test]
    fn named_pipe_close_after_dup_preserves_peer_io() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let dev_fd = state.ntsync.device_fd().as_raw();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pipe_name = r"\\.\pipe\test_dup_close_preserves_peer";
        let h_srv = create_named_pipe_inner(Some(pipe_name), 3, 0, true, "CreateNamedPipeA");
        assert_ne!(h_srv, INVALID_HANDLE_VALUE);

        let Some(h_cli) = open_named_pipe_client_with_inherit(pipe_name, false, true) else {
            panic!("open_named_pipe_client_with_inherit returned None");
        };
        assert_ne!(h_cli, INVALID_HANDLE_VALUE);
        let _ = k32_connect_named_pipe(h_srv, core::ptr::null_mut());

        let (srv_id, cli_id) = with_runtime(|rt| {
            let s = match rt.handles.get(Handle(h_srv)) {
                Some(HandleEntry::NamedPipe(id)) => id,
                _ => panic!("expected server NamedPipe"),
            };
            let c = match rt.handles.get(Handle(h_cli)) {
                Some(HandleEntry::NamedPipe(id)) => id,
                _ => panic!("expected client NamedPipe"),
            };
            (s, c)
        })
        .unwrap_or_else(|| panic!("runtime unavailable"));

        let Some((dup_fd, is_msg)) = named_pipe_export_info(cli_id) else {
            panic!("named_pipe_export_info failed");
        };
        let Some(dup_cli_id) = register_inherited_named_pipe(dup_fd, is_msg, dev_fd) else {
            panic!("register_inherited_named_pipe failed");
        };

        // Simulasi parent menutup handle client miliknya setelah CreateProcessW(inherit=true).
        release_named_pipe(cli_id);

        let msg = b"mojo-ping";
        let mut written = 0u32;
        assert_eq!(
            write_named_pipe(
                srv_id,
                msg.as_ptr(),
                u32::try_from(msg.len()).unwrap_or(0),
                &mut written,
                core::ptr::null_mut(),
            ),
            1,
            "server write must succeed after parent closes duplicated client handle"
        );
        assert_eq!(written, 9);

        let mut buf = [0u8; 16];
        let mut read_n = 0u32;
        assert_eq!(
            read_named_pipe(
                0,
                dup_cli_id,
                buf.as_mut_ptr(),
                16,
                &mut read_n,
                core::ptr::null_mut(),
            ),
            1,
            "duplicated client read must succeed after parent closes original handle"
        );
        assert_eq!(&buf[..usize::try_from(read_n).unwrap_or(0)], msg);

        release_named_pipe(dup_cli_id);
        release_named_pipe(srv_id);
        let _ = crate::win64_api::win64_close_handle(h_srv);
        let _ = crate::win64_api::win64_close_handle(h_cli);
    }

    #[test]
    fn overlapped_named_pipe_read_returns_io_pending_and_notifies_iocp() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pipe_name = r"\\.\pipe\test_overlapped_iocp_read";
        let h_srv = create_named_pipe_inner(
            Some(pipe_name),
            0x4000_0003, // PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
            0,
            false,
            "CreateNamedPipeA",
        );
        assert_ne!(h_srv, INVALID_HANDLE_VALUE);
        let Some(h_cli) = open_named_pipe_client_with_inherit(pipe_name, true, false) else {
            panic!("open_named_pipe_client_with_inherit returned None");
        };
        assert_ne!(h_cli, INVALID_HANDLE_VALUE);
        let _ = k32_connect_named_pipe(h_srv, core::ptr::null_mut());

        // Resolve IOCP & ReadFile via real symbol tables.
        let iocp_create_addr = crate::iocp_threadpool_api::resolve_kernel32_wave4c_symbol(
            "CreateIoCompletionPort",
        )
        .unwrap_or_else(|| panic!("missing CreateIoCompletionPort"))
        .as_u64();
        let iocp_get_addr = crate::iocp_threadpool_api::resolve_kernel32_wave4c_symbol(
            "GetQueuedCompletionStatus",
        )
        .unwrap_or_else(|| panic!("missing GetQueuedCompletionStatus"))
        .as_u64();
        let read_file_addr = crate::win64_api::resolve_kernel32_symbol(
            portable_executable::SymbolLookup::Name("ReadFile"),
        )
        .unwrap_or_else(|| panic!("missing ReadFile"))
        .as_u64();
        // SAFETY: Alamat fungsi valid dari tabel simbol `kernel32.dll`.
        let create_iocp: extern "win64" fn(u64, u64, u64, u32) -> u64 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(iocp_create_addr).unwrap_or(0),
            ))
        };
        // SAFETY: Alamat fungsi valid dari tabel simbol `kernel32.dll`.
        let get_qcs: extern "win64" fn(u64, *mut u32, *mut u64, *mut u64, u32) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(iocp_get_addr).unwrap_or(0),
            ))
        };
        // SAFETY: Alamat fungsi valid dari tabel simbol `kernel32.dll`.
        let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(read_file_addr).unwrap_or(0),
            ))
        };

        let h_iocp = create_iocp(INVALID_HANDLE_VALUE, 0, 0, 0);
        assert_ne!(h_iocp, 0);
        assert_eq!(create_iocp(h_srv, h_iocp, 0x4242, 0), h_iocp);

        // Thread pengirim tertunda 80 ms agar ReadFile OVERLAPPED yang memblokir gagal cepat (tidak hang).
        static WRITE_H_CLI: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        WRITE_H_CLI.store(h_cli, Ordering::Release);
        extern "win64" fn delayed_writer(_arg: *mut u8) -> u32 {
            let _ = crate::platform::syscall::sys_poll(&mut [], 80);
            let hc = WRITE_H_CLI.load(Ordering::Acquire);
            let cli_id = with_runtime(|rt| match rt.handles.get(Handle(hc)) {
                Some(HandleEntry::NamedPipe(id)) => Some(id),
                _ => None,
            })
            .flatten();
            if let Some(id) = cli_id {
                let payload = b"hello-iocp";
                let mut written = 0u32;
                let _ = write_named_pipe(
                    id,
                    payload.as_ptr(),
                    10,
                    &mut written,
                    core::ptr::null_mut(),
                );
            }
            0
        }
        let writer_th = win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(delayed_writer),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        );
        assert_ne!(writer_th, 0);

        let mut buf = [0u8; 32];
        let mut read_n = 0u32;
        let mut ov = OverlappedLayout {
            internal: 0,
            internal_high: 0,
            offset_low: 0,
            offset_high: 0,
            h_event: 0,
        };
        let t0 = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
        let rc = read_file(
            h_srv,
            buf.as_mut_ptr(),
            32,
            &mut read_n,
            core::ptr::addr_of_mut!(ov).cast::<u8>(),
        );
        let elapsed_ms = crate::platform::syscall::sys_clock_gettime_monotonic_ns()
            .unwrap_or(t0)
            .saturating_sub(t0)
            / 1_000_000;
        let err = crate::win64_api::win64_get_last_error();

        assert_eq!(rc, 0, "OVERLAPPED ReadFile on empty pipe must return 0 (pending), not block");
        assert_eq!(err, ERROR_IO_PENDING, "expected ERROR_IO_PENDING (997)");
        assert!(elapsed_ms < 60, "OVERLAPPED ReadFile must not block ({elapsed_ms}ms)");

        let mut bytes = 0u32;
        let mut key = 0u64;
        let mut ov_out = 0u64;
        assert_eq!(get_qcs(h_iocp, &mut bytes, &mut key, &mut ov_out, 2000), 1);
        assert_eq!(bytes, 10);
        assert_eq!(key, 0x4242);
        assert_eq!(
            ov_out,
            u64::try_from(core::ptr::addr_of!(ov).addr()).unwrap_or(0)
        );
        assert_eq!(&buf[..10], b"hello-iocp");
        assert_eq!(ov.internal, 0);
        assert_eq!(ov.internal_high, 10);

        // Uji CancelIoEx membatalkan ReadFile OVERLAPPED tertunda secara bersih.
        let mut buf2 = [0u8; 32];
        let mut read_n2 = 0u32;
        let mut ov2 = OverlappedLayout {
            internal: 0,
            internal_high: 0,
            offset_low: 0,
            offset_high: 0,
            h_event: 0,
        };
        assert_eq!(
            read_file(
                h_srv,
                buf2.as_mut_ptr(),
                32,
                &mut read_n2,
                core::ptr::addr_of_mut!(ov2).cast::<u8>(),
            ),
            0
        );
        assert_eq!(crate::win64_api::win64_get_last_error(), ERROR_IO_PENDING);
        assert_eq!(k32_cancel_io_ex(h_srv, &ov2), 1);
        assert_eq!(ov2.internal, STATUS_CANCELLED);

        let _ = crate::win64_api::win64_wait_for_single_object(writer_th, 2000);
        let _ = crate::win64_api::win64_close_handle(writer_th);
        let _ = crate::win64_api::win64_close_handle(h_iocp);
        let _ = crate::win64_api::win64_close_handle(h_cli);
        let _ = crate::win64_api::win64_close_handle(h_srv);
    }
}
