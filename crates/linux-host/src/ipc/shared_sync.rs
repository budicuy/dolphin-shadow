// Copyright (c) budicuy by dolphin developer 2026
//! Objek `Event` dan `Mutex` bernama lintas-proses berbasis halaman `MAP_SHARED` + futex non-private.

extern crate alloc;

use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use smallvec::SmallVec;
use windows_runtime::core::nt_types::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_runtime::sync::ntsync::NtSyncError;

use crate::ipc::namespace::{active_ipc_root, ensure_ipc_subdirs, normalize_ipc_object_hash};
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{
    Errno, FileDescriptor, MAP_SHARED, O_CLOEXEC, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, PROT_READ,
    PROT_WRITE, sys_clock_gettime_monotonic_ns, sys_close, sys_ftruncate, sys_futex_wait_cleartid,
    sys_futex_wake_shared, sys_kill, sys_mmap, sys_munmap, sys_openat,
};

const SHM_PAGE_SIZE: usize = 4096;
const INFINITE_MS: u32 = 0xFFFF_FFFF;

#[repr(C)]
struct SharedEventPage {
    signaled: AtomicU32,
    manual_reset: AtomicU32,
    initialized: AtomicU32,
}

#[repr(C)]
struct SharedMutexPage {
    owner_tid: AtomicU32,
    recursion: AtomicU32,
    initialized: AtomicU32,
}

#[repr(C)]
struct SharedSemaphorePage {
    count: AtomicU32,
    max_count: AtomicU32,
    initialized: AtomicU32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncKind {
    Event,
    Mutex,
    Semaphore,
}

#[derive(Clone, Copy)]
struct MappedSync {
    id: u64,
    ptr_addr: usize,
    kind: SyncKind,
}

static NEXT_SYNC_ID: AtomicU64 = AtomicU64::new(1);
static MAPPED_SYNCS: FutexLock<Vec<MappedSync>> = FutexLock::new(Vec::new());

fn format_sync_path_nul(prefix: &[u8], name: &str) -> SmallVec<[u8; 96]> {
    let hash = normalize_ipc_object_hash(name);
    let root = active_ipc_root();
    let root_bytes = root.strip_suffix(&[0]).unwrap_or(&root);
    let mut path = SmallVec::<[u8; 96]>::new();
    path.extend_from_slice(root_bytes);
    path.extend_from_slice(b"/shm/");
    path.extend_from_slice(prefix);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for shift in (0..16).rev() {
        let nibble = usize::try_from((hash >> (shift * 4)) & 0xF).unwrap_or(0);
        path.push(HEX[nibble]);
    }
    path.push(0);
    path
}

fn open_or_create_shared_page(
    prefix: &[u8],
    name: &str,
    allow_create: bool,
) -> Option<(usize, bool)> {
    let root = active_ipc_root();
    let _ = ensure_ipc_subdirs(&root);
    let path = format_sync_path_nul(prefix, name);
    let (fd, created) = if allow_create {
        match sys_openat(
            FileDescriptor::AT_FDCWD,
            path.as_slice(),
            O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
            0o600,
        ) {
            Ok(fd) => {
                if sys_ftruncate(fd, 4096).is_err() {
                    let _ = sys_close(fd);
                    return None;
                }
                (fd, true)
            }
            Err(Errno::EEXIST) => {
                let fd = sys_openat(
                    FileDescriptor::AT_FDCWD,
                    path.as_slice(),
                    O_RDWR | O_CLOEXEC,
                    0,
                )
                .ok()?;
                (fd, false)
            }
            Err(_) => return None,
        }
    } else {
        let fd = sys_openat(
            FileDescriptor::AT_FDCWD,
            path.as_slice(),
            O_RDWR | O_CLOEXEC,
            0,
        )
        .ok()?;
        (fd, false)
    };
    let len = NonZeroUsize::new(SHM_PAGE_SIZE)?;
    let map = sys_mmap(None, len, PROT_READ | PROT_WRITE, MAP_SHARED, Some(fd), 0);
    let _ = sys_close(fd);
    let ptr = map.ok()?;
    Some((ptr.as_ptr().addr(), created))
}

fn register_mapping(ptr_addr: usize, kind: SyncKind) -> u64 {
    let id = NEXT_SYNC_ID.fetch_add(1, Ordering::Relaxed).max(1);
    MAPPED_SYNCS.lock().push(MappedSync { id, ptr_addr, kind });
    id
}

fn lookup_mapping(id: u64) -> Option<MappedSync> {
    MAPPED_SYNCS
        .lock()
        .iter()
        .copied()
        .find(|item| item.id == id)
}

/// close_shared_sync - Melepas pemetaan `MAP_SHARED` untuk handle event/mutex bernama.
pub fn close_shared_sync(id: u64) {
    let removed = {
        let mut guard = MAPPED_SYNCS.lock();
        guard
            .iter()
            .position(|item| item.id == id)
            .map(|idx| guard.swap_remove(idx))
    };
    if let Some(item) = removed
        && let Some(len) = NonZeroUsize::new(SHM_PAGE_SIZE)
        && let Some(ptr) = core::ptr::NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(
            item.ptr_addr,
        ))
    {
        // SAFETY: `ptr` merupakan hasil `sys_mmap` ukuran `SHM_PAGE_SIZE` milik entri ini.
        let _ = sys_munmap(ptr, len);
    }
}

/// create_shared_event - Membuat atau membuka event bernama lintas-proses.
pub fn create_shared_event(
    name: &str,
    manual_reset: bool,
    initial_state: bool,
) -> Option<(u64, bool)> {
    let (addr, created) = open_or_create_shared_page(b"ev_", name, true)?;
    let page = core::ptr::with_exposed_provenance::<SharedEventPage>(addr);
    if created {
        // SAFETY: `addr` adalah halaman 4 KiB `MAP_SHARED` yang baru dibuat dan di-zero kernel.
        unsafe {
            (*page).manual_reset.store(u32::from(manual_reset), Ordering::Release);
            (*page).signaled.store(u32::from(initial_state), Ordering::Release);
            (*page).initialized.store(1, Ordering::Release);
        }
    }
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!(
                "[SYNC pid={pid}] CreateEventW(\"{name}\", manual={manual_reset}, init={initial_state}, existed={})\n",
                !created
            ),
        );
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
    }
    Some((register_mapping(addr, SyncKind::Event), !created))
}

/// open_shared_event - Membuka event bernama lintas-proses yang sudah ada.
pub fn open_shared_event(name: &str) -> Option<u64> {
    let (addr, _) = open_or_create_shared_page(b"ev_", name, false)?;
    Some(register_mapping(addr, SyncKind::Event))
}

/// set_shared_event - Men-signal event bernama dan membangunkan waiter lintas-proses.
pub fn set_shared_event(id: u64) -> bool {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Event) else {
        return false;
    };
    let page = core::ptr::with_exposed_provenance::<SharedEventPage>(item.ptr_addr);
    // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
    let (manual, signaled_ptr) = unsafe {
        let manual = (*page).manual_reset.load(Ordering::Acquire) != 0;
        (*page).signaled.store(1, Ordering::Release);
        (manual, core::ptr::addr_of!((*page).signaled))
    };
    let _ = sys_futex_wake_shared(signaled_ptr, if manual { i32::MAX } else { 1 });
    true
}

/// reset_shared_event - Mengembalikan status event bernama ke non-signaled.
pub fn reset_shared_event(id: u64) -> bool {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Event) else {
        return false;
    };
    let page = core::ptr::with_exposed_provenance::<SharedEventPage>(item.ptr_addr);
    // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
    unsafe { (*page).signaled.store(0, Ordering::Release) };
    true
}

/// create_shared_mutex - Membuat atau membuka mutex bernama lintas-proses.
pub fn create_shared_mutex(name: &str, initial_owner: bool) -> Option<(u64, bool)> {
    let (addr, created) = open_or_create_shared_page(b"mtx_", name, true)?;
    let page = core::ptr::with_exposed_provenance::<SharedMutexPage>(addr);
    if created {
        let tid = if initial_owner {
            crate::runtime::thread::ThreadContext::fast_current_tid()
        } else {
            0
        };
        let rec = u32::from(initial_owner);
        // SAFETY: `addr` adalah halaman 4 KiB `MAP_SHARED` yang baru dibuat.
        unsafe {
            (*page).owner_tid.store(tid, Ordering::Release);
            (*page).recursion.store(rec, Ordering::Release);
            (*page).initialized.store(1, Ordering::Release);
        }
    }
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!(
                "[SYNC pid={pid}] CreateMutexW(\"{name}\", init_owner={initial_owner}, existed={})\n",
                !created
            ),
        );
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
    }
    Some((register_mapping(addr, SyncKind::Mutex), !created))
}

/// open_shared_mutex - Membuka mutex bernama lintas-proses yang sudah ada.
pub fn open_shared_mutex(name: &str) -> Option<u64> {
    let Some((addr, _)) = open_or_create_shared_page(b"mtx_", name, false) else {
        if crate::win32::kernel32::is_loader_trace_enabled() {
            let pid = crate::platform::syscall::sys_getpid();
            let mut msg = SmallVec::<[u8; 96]>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
                format_args!("[SYNC pid={pid}] OpenMutexW(\"{name}\") -> MISS\n"),
            );
            let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
        }
        return None;
    };
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!("[SYNC pid={pid}] OpenMutexW(\"{name}\") -> OK\n"),
        );
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
    }
    Some(register_mapping(addr, SyncKind::Mutex))
}

/// release_shared_mutex - Melepas kepemilikan mutex bernama lintas-proses.
pub fn release_shared_mutex(id: u64) -> Result<u32, NtSyncError> {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Mutex) else {
        return Err(NtSyncError::InvalidObject);
    };
    let self_tid = crate::runtime::thread::ThreadContext::fast_current_tid();
    let page = core::ptr::with_exposed_provenance::<SharedMutexPage>(item.ptr_addr);
    // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
    let (prev, wake_ptr) = unsafe {
        if (*page).owner_tid.load(Ordering::Acquire) != self_tid {
            return Err(NtSyncError::NotOwner);
        }
        let rec = (*page).recursion.load(Ordering::Acquire);
        if rec > 1 {
            (*page).recursion.store(rec - 1, Ordering::Release);
            return Ok(rec);
        }
        (*page).recursion.store(0, Ordering::Release);
        (*page).owner_tid.store(0, Ordering::Release);
        (rec, core::ptr::addr_of!((*page).owner_tid))
    };
    let _ = sys_futex_wake_shared(wake_ptr, 1);
    Ok(prev)
}

fn remaining_ns(deadline_ns: Option<u64>) -> Option<Option<u64>> {
    let Some(dl) = deadline_ns else {
        return Some(None);
    };
    let now = sys_clock_gettime_monotonic_ns().ok()?;
    if now >= dl {
        return None;
    }
    Some(Some(dl - now))
}

fn deadline_from_timeout(timeout_ms: u32) -> Option<u64> {
    if timeout_ms == INFINITE_MS {
        return None;
    }
    let now = sys_clock_gettime_monotonic_ns().ok()?;
    Some(now.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000)))
}

/// wait_shared_event - Menunggu event bernama lintas-proses hingga signaled atau timeout.
pub fn wait_shared_event(id: u64, timeout_ms: u32) -> u32 {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Event) else {
        return WAIT_FAILED;
    };
    let deadline = deadline_from_timeout(timeout_ms);
    let page = core::ptr::with_exposed_provenance::<SharedEventPage>(item.ptr_addr);
    loop {
        // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
        let (manual, signaled_ptr) = unsafe {
            (
                (*page).manual_reset.load(Ordering::Acquire) != 0,
                core::ptr::addr_of!((*page).signaled),
            )
        };
        // SAFETY: `signaled_ptr` menunjuk `AtomicU32` valid di halaman `MAP_SHARED`.
        let acquired = unsafe {
            if manual {
                (*signaled_ptr).load(Ordering::Acquire) != 0
            } else {
                (*signaled_ptr)
                    .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            }
        };
        if acquired {
            return WAIT_OBJECT_0;
        }
        let Some(wait_ns) = remaining_ns(deadline) else {
            return WAIT_TIMEOUT;
        };
        match sys_futex_wait_cleartid(signaled_ptr, 0, wait_ns) {
            Ok(()) | Err(Errno::EAGAIN) | Err(Errno::EINTR) => {}
            Err(Errno::ETIMEDOUT) => return WAIT_TIMEOUT,
            Err(_) => return WAIT_TIMEOUT,
        }
    }
}

/// wait_shared_mutex - Menunggu kepemilikan mutex bernama lintas-proses hingga acquired atau timeout.
pub fn wait_shared_mutex(id: u64, timeout_ms: u32) -> u32 {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Mutex) else {
        return WAIT_FAILED;
    };
    let self_tid = crate::runtime::thread::ThreadContext::fast_current_tid();
    let deadline = deadline_from_timeout(timeout_ms);
    let page = core::ptr::with_exposed_provenance::<SharedMutexPage>(item.ptr_addr);
    loop {
        // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
        let (cur, owner_ptr) = unsafe {
            let ptr = core::ptr::addr_of!((*page).owner_tid);
            ((*ptr).load(Ordering::Acquire), ptr)
        };
        if cur == self_tid {
            // SAFETY: Thread aktif adalah pemilik mutex.
            unsafe {
                let rec = (*page).recursion.load(Ordering::Acquire);
                (*page).recursion.store(rec.saturating_add(1), Ordering::Release);
            }
            return WAIT_OBJECT_0;
        }
        if cur == 0 {
            // SAFETY: `owner_ptr` valid pada halaman `MAP_SHARED`.
            if unsafe {
                (*owner_ptr)
                    .compare_exchange(0, self_tid, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            } {
                // SAFETY: Baru memperoleh kepemilikan eksklusif.
                unsafe { (*page).recursion.store(1, Ordering::Release) };
                return WAIT_OBJECT_0;
            }
            continue;
        }
        // Deteksi mutex terbengkalai (pemilik sudah keluar tanpa melepas).
        if let Ok(raw_pid) = i32::try_from(cur)
            && raw_pid > 0
            && sys_kill(raw_pid, 0) == Err(Errno::ESRCH)
        {
            // SAFETY: `owner_ptr` valid pada halaman `MAP_SHARED`.
            let _ = unsafe {
                (*owner_ptr).compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Acquire)
            };
            continue;
        }
        let Some(wait_ns) = remaining_ns(deadline) else {
            return WAIT_TIMEOUT;
        };
        match sys_futex_wait_cleartid(owner_ptr, cur, wait_ns) {
            Ok(()) | Err(Errno::EAGAIN) | Err(Errno::EINTR) => {}
            Err(Errno::ETIMEDOUT) => return WAIT_TIMEOUT,
            Err(_) => return WAIT_TIMEOUT,
        }
    }
}

fn wait_semaphore_initialized(page: *const SharedSemaphorePage) {
    for _ in 0..1024 {
        // SAFETY: `page` menunjuk halaman 4 KiB `MAP_SHARED` yang aktif selama handle hidup.
        if unsafe { (*page).initialized.load(Ordering::Acquire) != 0 } {
            return;
        }
        core::hint::spin_loop();
    }
}

/// create_shared_semaphore - Membuat atau membuka semaphore bernama lintas-proses.
pub fn create_shared_semaphore(
    name: &str,
    initial_count: u32,
    max_count: u32,
) -> Option<(u64, bool)> {
    let (addr, created) = open_or_create_shared_page(b"sem_", name, true)?;
    let page = core::ptr::with_exposed_provenance::<SharedSemaphorePage>(addr);
    if created {
        // SAFETY: `addr` adalah halaman 4 KiB `MAP_SHARED` yang baru dibuat dan di-zero kernel.
        unsafe {
            (*page).max_count.store(max_count, Ordering::Release);
            (*page).count.store(initial_count, Ordering::Release);
            (*page).initialized.store(1, Ordering::Release);
        }
    } else {
        wait_semaphore_initialized(page);
    }
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!(
                "[SYNC pid={pid}] CreateSemaphoreW(\"{name}\", init={initial_count}, max={max_count}, existed={})\n",
                !created
            ),
        );
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
    }
    Some((register_mapping(addr, SyncKind::Semaphore), !created))
}

/// open_shared_semaphore - Membuka semaphore bernama lintas-proses yang sudah ada.
pub fn open_shared_semaphore(name: &str) -> Option<u64> {
    let (addr, _) = open_or_create_shared_page(b"sem_", name, false)?;
    let page = core::ptr::with_exposed_provenance::<SharedSemaphorePage>(addr);
    wait_semaphore_initialized(page);
    Some(register_mapping(addr, SyncKind::Semaphore))
}

/// release_shared_semaphore - Menambah hitungan semaphore bernama lintas-proses dan membangunkan waiter.
pub fn release_shared_semaphore(id: u64, release_count: u32) -> Result<u32, NtSyncError> {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Semaphore) else {
        return Err(NtSyncError::InvalidObject);
    };
    let page = core::ptr::with_exposed_provenance::<SharedSemaphorePage>(item.ptr_addr);
    // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
    let (max_count, count_ptr) = unsafe {
        (
            (*page).max_count.load(Ordering::Acquire),
            core::ptr::addr_of!((*page).count),
        )
    };
    let prev = loop {
        // SAFETY: `count_ptr` valid di halaman `MAP_SHARED`.
        let cur = unsafe { (*count_ptr).load(Ordering::Acquire) };
        let Some(next) = cur.checked_add(release_count).filter(|&v| v <= max_count) else {
            return Err(NtSyncError::MaxCountExceeded);
        };
        // SAFETY: `count_ptr` valid di halaman `MAP_SHARED`.
        if unsafe {
            (*count_ptr)
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        } {
            break cur;
        }
    };
    let wake_n = i32::try_from(release_count).unwrap_or(i32::MAX);
    let _ = sys_futex_wake_shared(count_ptr, wake_n);
    Ok(prev)
}

/// wait_shared_semaphore - Menunggu semaphore bernama lintas-proses hingga count > 0 atau timeout.
pub fn wait_shared_semaphore(id: u64, timeout_ms: u32) -> u32 {
    let Some(item) = lookup_mapping(id).filter(|m| m.kind == SyncKind::Semaphore) else {
        return WAIT_FAILED;
    };
    let deadline = deadline_from_timeout(timeout_ms);
    let page = core::ptr::with_exposed_provenance::<SharedSemaphorePage>(item.ptr_addr);
    // SAFETY: `item.ptr_addr` tetap terpetakan selama handle masih aktif.
    let count_ptr = unsafe { core::ptr::addr_of!((*page).count) };
    loop {
        // SAFETY: `count_ptr` valid di halaman `MAP_SHARED`.
        let cur = unsafe { (*count_ptr).load(Ordering::Acquire) };
        if cur > 0 {
            // SAFETY: `count_ptr` valid di halaman `MAP_SHARED`.
            if unsafe {
                (*count_ptr)
                    .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            } {
                return WAIT_OBJECT_0;
            }
            continue;
        }
        let Some(wait_ns) = remaining_ns(deadline) else {
            return WAIT_TIMEOUT;
        };
        match sys_futex_wait_cleartid(count_ptr, 0, wait_ns) {
            Ok(()) | Err(Errno::EAGAIN) | Err(Errno::EINTR) => {}
            Err(Errno::ETIMEDOUT) => return WAIT_TIMEOUT,
            Err(_) => return WAIT_TIMEOUT,
        }
    }
}

pub(crate) fn publish_shared_device(name: &str) {
    let root = active_ipc_root();
    let _ = ensure_ipc_subdirs(&root);
    let path = format_sync_path_nul(b"dev_", name);
    if let Ok(fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        path.as_slice(),
        O_RDWR | O_CREAT | O_CLOEXEC,
        0o600,
    ) {
        let pid_bytes = crate::platform::syscall::sys_getpid().to_le_bytes();
        let _ = crate::platform::syscall::sys_write(fd, &pid_bytes);
        let _ = sys_close(fd);
    }
}

pub(crate) fn is_shared_device_published(name: &str) -> bool {
    if crate::ipc::driver_ipc::has_live_driver_socket(name) {
        return true;
    }
    let path = format_sync_path_nul(b"dev_", name);
    let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, path.as_slice(), O_RDONLY | O_CLOEXEC, 0) else {
        return false;
    };
    let mut pid_buf = [0u8; 4];
    let n = crate::platform::syscall::sys_read(fd, &mut pid_buf).unwrap_or(0);
    let _ = sys_close(fd);
    if n < 4 {
        return false;
    }
    let pid = i32::from_le_bytes(pid_buf);
    pid > 0 && sys_kill(pid, 0) != Err(Errno::ESRCH)
}
