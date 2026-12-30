// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi Wave 4C `kernel32.dll`: IOCP 100% NTSync-only, Threadpool/TimerQueue, dan 45 simbol baru.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
use portable_executable::VirtualAddress;
use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::sync::iocp_types::{CompletionPacket, CompletionQueue, IocpId};
use windows_runtime::core::nt_types::{
    Handle, INFINITE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WaitMode, Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId, NtSyncWaitMultipleOutcome,
    NtSyncWaitOutcome,
};
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use crate::kernel32_wave3a::{
    SListHeaderLayout, k32_create_process_w, k32_get_full_path_name_w,
    k32_init_once_begin_initialize, k32_init_once_complete, k32_map_view_of_file,
};
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_CREAT, O_PATH, O_RDONLY, O_TRUNC, O_WRONLY,
    sys_clock_gettime_monotonic_ns, sys_close, sys_openat, sys_read, sys_renameat, sys_symlinkat,
    sys_unlinkat, sys_write,
};
use crate::runtime::thread::GuestThreadStart;
use crate::win64_api::{
    read_wide_c_str, resolve_waitable_ntsync, set_current_last_error, trace_named_call,
    win64_close_handle, win64_create_thread, win64_delete_file_w, win64_free_library,
    win64_get_temp_path_w, win64_release_mutex, win64_release_semaphore, win64_set_event,
    win64_wait_for_single_object, with_runtime,
};

const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const TIMER_QUEUE_TAG: u64 = 0x5451_0000_0000_0000;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_FILE_EXISTS: u32 = 80;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_ALREADY_EXISTS: u32 = 183;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_COPY_ALLOWED: u32 = 0x0000_0002;
const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;
const MAX_ANSI_PATH_BYTES: usize = 4096;

/// WaitOrTimerCallbackFn - Signature `WAITORTIMERCALLBACK` Win64.
type WaitOrTimerCallbackFn = extern "win64" fn(*mut u8, u8);
/// InitOnceCallbackFn - Signature `PINIT_ONCE_FN` Win64.
type InitOnceCallbackFn = extern "win64" fn(*mut u64, *mut u8, *mut *mut u8) -> i32;

/// Record internal satu I/O Completion Port beserta event manual-reset `/dev/ntsync`.
struct IocpRecord {
    id: IocpId,
    event_id: NtSyncObjectId,
    queue: CompletionQueue,
}

/// IocpTable - Tabel port penyelesaian I/O berbasis antrean FIFO dan `/dev/ntsync`.
#[derive(Default)]
pub struct IocpTable {
    next_id: u32,
    records: SmallVec<[IocpRecord; 8]>,
}

impl IocpTable {
    /// new - Membuat `IocpTable` kosong (inline hingga 8 port).
    ///
    /// # Returns
    /// Instance `IocpTable` kosong.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap hingga lebih dari 8 port.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            records: SmallVec::new(),
        }
    }

    /// create_port - Mendaftarkan port baru beserta objek event manual-reset `/dev/ntsync`.
    ///
    /// # Parameters
    /// - `event_id`: Objek event manual-reset nonsignaled milik `/dev/ntsync`.
    ///
    /// # Returns
    /// `IocpId` unik untuk `HandleEntry::IoCompletionPort`.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>`.
    pub fn create_port(&mut self, event_id: NtSyncObjectId) -> IocpId {
        let id = IocpId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.records.push(IocpRecord {
            id,
            event_id,
            queue: CompletionQueue::new(),
        });
        id
    }

    /// contains - Memeriksa apakah `id` masih terdaftar di tabel.
    ///
    /// # Parameters
    /// - `id`: Identifikator port yang diperiksa.
    ///
    /// # Returns
    /// `true` jika aktif.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>`.
    pub fn contains(&self, id: IocpId) -> bool {
        self.records.iter().any(|rec| rec.id == id)
    }

    /// event_id_for - Mengembalikan objek event `/dev/ntsync` yang terhubung ke port `id`.
    ///
    /// # Parameters
    /// - `id`: Identifikator port aktif.
    ///
    /// # Returns
    /// `Some(NtSyncObjectId)` jika port ditemukan.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>` sebelum menunggu di luar lock.
    pub fn event_id_for(&self, id: IocpId) -> Option<NtSyncObjectId> {
        self.records.iter().find(|rec| rec.id == id).map(|rec| rec.event_id)
    }

    /// post_packet - Mendorong paket ke antrean FIFO port dan men-signal event `/dev/ntsync`.
    ///
    /// # Parameters
    /// - `id`: Identifikator port target.
    /// - `packet`: Paket penyelesaian FIFO.
    ///
    /// # Returns
    /// `Some(NtSyncObjectId)` dari event yang baru disignal bila port aktif.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>`.
    pub fn post_packet(&mut self, id: IocpId, packet: CompletionPacket) -> Option<NtSyncObjectId> {
        let rec = self.records.iter_mut().find(|rec| rec.id == id)?;
        rec.queue.push(packet);
        let _ = LinuxNtSyncDevice::set_event_raw(rec.event_id);
        Some(rec.event_id)
    }

    /// pop_packet - Mengambil satu paket FIFO dan mereset event `/dev/ntsync` bila antrean kosong.
    ///
    /// # Parameters
    /// - `id`: Identifikator port aktif.
    ///
    /// # Returns
    /// `Some(CompletionPacket)` jika tersedia, atau `None` bila antrean kosong / port invalid.
    ///
    /// # Context
    /// Menjaga event manual-reset tetap signaled selama masih ada paket tersisa.
    pub fn pop_packet(&mut self, id: IocpId) -> Option<CompletionPacket> {
        let rec = self.records.iter_mut().find(|rec| rec.id == id)?;
        let packet = rec.queue.pop()?;
        if rec.queue.is_empty() {
            let _ = LinuxNtSyncDevice::reset_event_raw(rec.event_id);
        }
        Some(packet)
    }

    /// close_port - Menghapus port dari tabel dan menutup objek event `/dev/ntsync`.
    ///
    /// # Parameters
    /// - `id`: Identifikator port yang ditutup.
    /// - `ntsync`: Driver `/dev/ntsync` aktif.
    ///
    /// # Context
    /// Dipanggil saat `CloseHandle` atau `RuntimeState::drop`.
    pub fn close_port(&mut self, id: IocpId, ntsync: &mut LinuxNtSyncDevice) {
        if let Some(pos) = self.records.iter().position(|rec| rec.id == id) {
            let rec = self.records.swap_remove(pos);
            let _ = ntsync.close_object(rec.event_id);
        }
    }
}

struct TimerShared {
    id: u64,
    cancelled: AtomicBool,
    stop_event: NtSyncObjectId,
    due_time_ms: AtomicU32,
    period_ms: AtomicU32,
}

impl Drop for TimerShared {
    fn drop(&mut self) {
        if let Ok(raw) = i32::try_from(self.stop_event.0) {
            let _ = sys_close(FileDescriptor::from_raw(raw));
        }
    }
}

static NEXT_TIMER_QUEUE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_TIMER_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_TP_OBJECT_ID: AtomicU64 = AtomicU64::new(1);
static TIMER_RECORDS: FutexLock<Vec<Arc<TimerShared>>> = FutexLock::new(Vec::new());
static IOCP_FILE_ASSOCS: FutexLock<Vec<(u64, u64, u64)>> = FutexLock::new(Vec::new());

/// Signature callback Threadpool Work (`PTP_WORK_CALLBACK`).
pub(crate) type TpWorkCallbackFn = extern "win64" fn(u64, *mut u8, u64);
/// Signature callback Threadpool Timer (`PTP_TIMER_CALLBACK`).
pub(crate) type TpTimerCallbackFn = extern "win64" fn(u64, *mut u8, u64);
/// Signature callback Threadpool Wait (`PTP_WAIT_CALLBACK`).
pub(crate) type TpWaitCallbackFn = extern "win64" fn(u64, *mut u8, u64, u32);

struct OwnedNtSyncFd(NtSyncObjectId);

impl Drop for OwnedNtSyncFd {
    fn drop(&mut self) {
        if let Ok(raw) = i32::try_from(self.0.0) {
            let _ = sys_close(FileDescriptor::from_raw(raw));
        }
    }
}

fn dup_ntsync_object(obj: NtSyncObjectId) -> Option<OwnedNtSyncFd> {
    let raw = i32::try_from(obj.0).ok()?;
    let dup_fd = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(raw)).ok()?;
    let dup_id = u32::try_from(dup_fd.as_raw()).ok()?;
    Some(OwnedNtSyncFd(NtSyncObjectId(dup_id)))
}

struct WorkerIdleTracker {
    active_workers: AtomicU32,
    lock: FutexLock<()>,
    idle_event: OwnedNtSyncFd,
}

impl WorkerIdleTracker {
    fn new(idle_event: NtSyncObjectId) -> Self {
        Self {
            active_workers: AtomicU32::new(0),
            lock: FutexLock::new(()),
            idle_event: OwnedNtSyncFd(idle_event),
        }
    }

    fn begin_worker(&self) {
        let _g = self.lock.lock();
        if self.active_workers.fetch_add(1, Ordering::AcqRel) == 0 {
            let _ = LinuxNtSyncDevice::reset_event_raw(self.idle_event.0);
        }
    }

    fn end_worker(&self) {
        let _g = self.lock.lock();
        if self.active_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = LinuxNtSyncDevice::set_event_raw(self.idle_event.0);
        }
    }

    fn wait_until_idle(&self) {
        if self.active_workers.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(device_fd) = with_runtime(|state| state.ntsync.device_fd()) {
            let _ = LinuxNtSyncDevice::wait_single_raw(device_fd, self.idle_event.0, INFINITE);
        }
    }
}

struct TpWorkRecord {
    id: u64,
    callback: TpWorkCallbackFn,
    context_addr: usize,
}

struct TpTimerShared {
    id: u64,
    callback: TpTimerCallbackFn,
    context_addr: usize,
    active_stop: FutexLock<Option<Arc<OwnedNtSyncFd>>>,
    tracker: WorkerIdleTracker,
    cancelled: AtomicBool,
    generation: AtomicU32,
}

impl TpTimerShared {
    fn signal_active_stop(&self, replacement: Option<Arc<OwnedNtSyncFd>>) {
        let prev = {
            let mut slot = self.active_stop.lock();
            core::mem::replace(&mut *slot, replacement)
        };
        if let Some(ev) = prev {
            // Event generasi sebelumnya TIDAK pernah di-reset sehingga worker lama pasti terbangun.
            let _ = LinuxNtSyncDevice::set_event_raw(ev.0);
        }
    }
}

#[derive(Clone, Copy)]
enum WaitCallbackKind {
    TpWait(TpWaitCallbackFn),
    LegacyWait(WaitOrTimerCallbackFn),
}

struct TpWaitShared {
    id: u64,
    kind: WaitCallbackKind,
    context_addr: usize,
    active_stop: FutexLock<Option<Arc<OwnedNtSyncFd>>>,
    tracker: WorkerIdleTracker,
    cancelled: AtomicBool,
    generation: AtomicU32,
}

impl TpWaitShared {
    fn signal_active_stop(&self, replacement: Option<Arc<OwnedNtSyncFd>>) {
        let prev = {
            let mut slot = self.active_stop.lock();
            core::mem::replace(&mut *slot, replacement)
        };
        if let Some(ev) = prev {
            let _ = LinuxNtSyncDevice::set_event_raw(ev.0);
        }
    }
}

static TP_WORKS: FutexLock<Vec<TpWorkRecord>> = FutexLock::new(Vec::new());
static TP_TIMERS: FutexLock<Vec<Arc<TpTimerShared>>> = FutexLock::new(Vec::new());
static TP_WAITS: FutexLock<Vec<Arc<TpWaitShared>>> = FutexLock::new(Vec::new());

/// notify_iocp_for_overlapped_io - Mengirim paket penyelesaian IOCP jika `file_handle` terasosiasi.
///
/// # Parameters
/// - `file_handle`: Handle berkas Win32 yang menyelesaikan operasi `OVERLAPPED`.
/// - `bytes`: Jumlah byte yang berhasil ditransfer.
/// - `overlapped_addr`: Alamat struktur `OVERLAPPED` pemanggil.
pub(crate) fn notify_iocp_for_overlapped_io(file_handle: u64, bytes: u32, overlapped_addr: u64) {
    let assoc = {
        let guard = IOCP_FILE_ASSOCS.lock();
        guard
            .iter()
            .find(|(fh, _, _)| *fh == file_handle)
            .map(|&(_, port, key)| (port, key))
    };
    if let Some((port_handle, key)) = assoc {
        let _ = k32_post_queued_completion_status(port_handle, bytes, key, overlapped_addr);
    }
}

/// clear_iocp_assoc - Menghapus asosiasi `file_handle` dari tabel IOCP saat `CloseHandle`.
///
/// # Parameters
/// - `file_handle`: Handle berkas yang sedang ditutup.
pub(crate) fn clear_iocp_assoc(file_handle: u64) {
    IOCP_FILE_ASSOCS.lock().retain(|(fh, _, _)| *fh != file_handle);
}

/// cancel_all_timers - Membatalkan seluruh timer & wait threadpool aktif sebelum `reap_all()`.
pub(crate) fn cancel_all_timers() {
    let drained_tq: Vec<Arc<TimerShared>> = {
        let mut guard = TIMER_RECORDS.lock();
        guard.drain(..).collect()
    };
    for rec in drained_tq {
        rec.cancelled.store(true, Ordering::Release);
        let _ = LinuxNtSyncDevice::set_event_raw(rec.stop_event);
    }
    let drained_tp_timers: Vec<Arc<TpTimerShared>> = {
        let mut guard = TP_TIMERS.lock();
        guard.drain(..).collect()
    };
    for rec in drained_tp_timers {
        rec.cancelled.store(true, Ordering::Release);
        rec.signal_active_stop(None);
    }
    let drained_tp_waits: Vec<Arc<TpWaitShared>> = {
        let mut guard = TP_WAITS.lock();
        guard.drain(..).collect()
    };
    for rec in drained_tp_waits {
        rec.cancelled.store(true, Ordering::Release);
        rec.signal_active_stop(None);
    }
    TP_WORKS.lock().clear();
    IOCP_FILE_ASSOCS.lock().clear();
}

const TP_CALLBACK_INSTANCE_MAGIC: u64 = 0x5450_4349_4E53_5431;

/// TpCallbackInstance - Konteks per-invokasi `TP_CALLBACK_INSTANCE` untuk aksi tertunda saat callback selesai.
#[repr(C)]
struct TpCallbackInstance {
    magic: u64,
    deferred_free_library: u64,
}

impl TpCallbackInstance {
    fn new() -> Self {
        Self {
            magic: TP_CALLBACK_INSTANCE_MAGIC,
            deferred_free_library: 0,
        }
    }

    fn as_pci(&mut self) -> u64 {
        u64::try_from(core::ptr::from_mut(self).addr()).unwrap_or(0)
    }

    fn finish(self) {
        if self.deferred_free_library != 0 {
            let _ = win64_free_library(self.deferred_free_library);
        }
    }
}

struct TpWorkDispatch {
    callback: TpWorkCallbackFn,
    context_addr: usize,
    work_id: u64,
}

extern "win64" fn tp_work_worker(raw: *mut u8) -> u32 {
    if raw.is_null() {
        return 0;
    }
    // SAFETY: `raw` berasal dari `Box::into_raw` pada `k32_submit_threadpool_work`.
    let job = unsafe { Box::from_raw(raw.cast::<TpWorkDispatch>()) };
    let ctx_ptr = core::ptr::with_exposed_provenance_mut::<u8>(job.context_addr);
    let mut inst = TpCallbackInstance::new();
    let pci = inst.as_pci();
    (job.callback)(pci, ctx_ptr, job.work_id);
    inst.finish();
    0
}

struct TpTimerDispatch {
    shared: Arc<TpTimerShared>,
    stop_event: Arc<OwnedNtSyncFd>,
    device_fd: FileDescriptor,
    due_ms: u32,
    period_ms: u32,
    gen_id: u32,
}

// SAFETY: `TpTimerDispatch` dikirim satu kali secara eksklusif ke thread worker baru.
unsafe impl Send for TpTimerDispatch {}

impl Drop for TpTimerDispatch {
    fn drop(&mut self) {
        self.shared.tracker.end_worker();
    }
}

extern "win64" fn tp_timer_worker(raw: *mut u8) -> u32 {
    if raw.is_null() {
        return 0;
    }
    // SAFETY: `raw` berasal dari `Box::into_raw` pada `k32_set_threadpool_timer`.
    let job = unsafe { Box::from_raw(raw.cast::<TpTimerDispatch>()) };
    let outcome = LinuxNtSyncDevice::wait_single_raw(job.device_fd, job.stop_event.0, job.due_ms);
    if !job.shared.cancelled.load(Ordering::Acquire)
        && job.shared.generation.load(Ordering::Acquire) == job.gen_id
        && !matches!(outcome, Ok(NtSyncWaitOutcome::Signaled))
    {
        let ctx_ptr = core::ptr::with_exposed_provenance_mut::<u8>(job.shared.context_addr);
        {
            let mut inst = TpCallbackInstance::new();
            let pci = inst.as_pci();
            (job.shared.callback)(pci, ctx_ptr, job.shared.id);
            inst.finish();
        }
        while job.period_ms > 0
            && !job.shared.cancelled.load(Ordering::Acquire)
            && job.shared.generation.load(Ordering::Acquire) == job.gen_id
        {
            let tick = LinuxNtSyncDevice::wait_single_raw(
                job.device_fd,
                job.stop_event.0,
                job.period_ms,
            );
            if job.shared.cancelled.load(Ordering::Acquire)
                || job.shared.generation.load(Ordering::Acquire) != job.gen_id
                || matches!(tick, Ok(NtSyncWaitOutcome::Signaled))
            {
                break;
            }
            let mut inst = TpCallbackInstance::new();
            let pci = inst.as_pci();
            (job.shared.callback)(pci, ctx_ptr, job.shared.id);
            inst.finish();
        }
    }
    0
}

struct TpWaitDispatch {
    shared: Arc<TpWaitShared>,
    stop_event: Arc<OwnedNtSyncFd>,
    device_fd: FileDescriptor,
    target_obj: OwnedNtSyncFd,
    timeout_ms: u32,
    execute_once: bool,
    gen_id: u32,
}

// SAFETY: `TpWaitDispatch` dikirim satu kali secara eksklusif ke thread worker baru.
unsafe impl Send for TpWaitDispatch {}

impl Drop for TpWaitDispatch {
    fn drop(&mut self) {
        self.shared.tracker.end_worker();
    }
}

extern "win64" fn tp_wait_worker(raw: *mut u8) -> u32 {
    if raw.is_null() {
        return 0;
    }
    // SAFETY: `raw` berasal dari `Box::into_raw` pada `k32_set_threadpool_wait` / `k32_register_wait_for_single_object`.
    let job = unsafe { Box::from_raw(raw.cast::<TpWaitDispatch>()) };
    let objects = [job.target_obj.0, job.stop_event.0];
    loop {
        if job.shared.cancelled.load(Ordering::Acquire)
            || job.shared.generation.load(Ordering::Acquire) != job.gen_id
        {
            break;
        }
        let outcome = LinuxNtSyncDevice::wait_multiple_raw(
            job.device_fd,
            &objects,
            WaitMode::Any,
            job.timeout_ms,
        );
        if job.shared.cancelled.load(Ordering::Acquire)
            || job.shared.generation.load(Ordering::Acquire) != job.gen_id
        {
            break;
        }
        let ctx_ptr = core::ptr::with_exposed_provenance_mut::<u8>(job.shared.context_addr);
        match outcome {
            Ok(NtSyncWaitMultipleOutcome::Signaled(0)) => match job.shared.kind {
                WaitCallbackKind::TpWait(cb) => {
                    let mut inst = TpCallbackInstance::new();
                    let pci = inst.as_pci();
                    cb(pci, ctx_ptr, job.shared.id, WAIT_OBJECT_0);
                    inst.finish();
                }
                WaitCallbackKind::LegacyWait(cb) => cb(ctx_ptr, 0),
            },
            Ok(NtSyncWaitMultipleOutcome::TimedOut) => match job.shared.kind {
                WaitCallbackKind::TpWait(cb) => {
                    let mut inst = TpCallbackInstance::new();
                    let pci = inst.as_pci();
                    cb(pci, ctx_ptr, job.shared.id, WAIT_TIMEOUT);
                    inst.finish();
                }
                WaitCallbackKind::LegacyWait(cb) => cb(ctx_ptr, 1),
            },
            _ => break,
        }
        if job.execute_once {
            break;
        }
    }
    0
}

fn filetime_timeout_to_ms(pft: *const i64) -> u32 {
    if pft.is_null() {
        return INFINITE;
    }
    // SAFETY: `pft` non-null dan menunjuk `FILETIME`/`i64` 8 byte valid.
    let val = unsafe { pft.read_unaligned() };
    if val == 0 {
        return 0;
    }
    if val < 0 {
        let rel_100ns = val.unsigned_abs();
        let ms = rel_100ns / 10_000;
        u32::try_from(ms).unwrap_or(INFINITE - 1)
    } else {
        const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
        let unix_ns = crate::platform::syscall::sys_clock_gettime_realtime_ns().unwrap_or(0);
        let now_100ns = (u128::try_from(unix_ns.max(0)).unwrap_or(0) / 100)
            .saturating_add(EPOCH_DIFF_100NS);
        let target_100ns = u128::from(val.unsigned_abs());
        let delta_ms = target_100ns.saturating_sub(now_100ns) / 10_000;
        u32::try_from(delta_ms).unwrap_or(INFINITE - 1)
    }
}

/// k32_create_threadpool_work - Membuat objek kerja Threadpool berbasis `/dev/ntsync`.
pub(crate) extern "win64" fn k32_create_threadpool_work(
    callback: Option<TpWorkCallbackFn>,
    context: *mut u8,
    _env: u64,
) -> u64 {
    let Some(cb) = callback else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let id = 0x5450_5700_0000_0000u64 | NEXT_TP_OBJECT_ID.fetch_add(1, Ordering::Relaxed);
    TP_WORKS.lock().push(TpWorkRecord {
        id,
        callback: cb,
        context_addr: context.addr(),
    });
    trace_named_call("kernel32.dll", "CreateThreadpoolWork", id);
    id
}

/// k32_submit_threadpool_work - Menjadwalkan satu eksekusi callback Threadpool Work.
pub(crate) extern "win64" fn k32_submit_threadpool_work(work_id: u64) {
    let found = {
        let guard = TP_WORKS.lock();
        guard
            .iter()
            .find(|r| r.id == work_id)
            .map(|r| (r.callback, r.context_addr))
    };
    if let Some((callback, context_addr)) = found {
        let raw = Box::into_raw(Box::new(TpWorkDispatch {
            callback,
            context_addr,
            work_id,
        }));
        let th = win64_create_thread(
            core::ptr::null_mut(),
            0,
            Some(tp_work_worker),
            raw.cast::<u8>(),
            0,
            core::ptr::null_mut(),
        );
        if th == 0 {
            // SAFETY: Thread gagal dibuat sehingga `raw` tetap dimiliki pemanggil.
            unsafe { drop(Box::from_raw(raw)) };
        } else {
            let _ = win64_close_handle(th);
        }
    }
    trace_named_call("kernel32.dll", "SubmitThreadpoolWork", work_id);
}

/// k32_close_threadpool_work - Menghapus objek kerja Threadpool dari registri.
pub(crate) extern "win64" fn k32_close_threadpool_work(work_id: u64) {
    TP_WORKS.lock().retain(|r| r.id != work_id);
    trace_named_call("kernel32.dll", "CloseThreadpoolWork", 0);
}

/// k32_create_threadpool_timer - Membuat objek timer Threadpool berbasis `/dev/ntsync`.
pub(crate) extern "win64" fn k32_create_threadpool_timer(
    callback: Option<TpTimerCallbackFn>,
    context: *mut u8,
    _env: u64,
) -> u64 {
    let Some(cb) = callback else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(idle_event) = with_runtime(|state| {
        state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
            .ok()
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return 0;
    };
    let id = 0x5450_5400_0000_0000u64 | NEXT_TP_OBJECT_ID.fetch_add(1, Ordering::Relaxed);
    TP_TIMERS.lock().push(Arc::new(TpTimerShared {
        id,
        callback: cb,
        context_addr: context.addr(),
        active_stop: FutexLock::new(None),
        tracker: WorkerIdleTracker::new(idle_event),
        cancelled: AtomicBool::new(false),
        generation: AtomicU32::new(0),
    }));
    trace_named_call("kernel32.dll", "CreateThreadpoolTimer", id);
    id
}

/// k32_set_threadpool_timer - Menjadwalkan atau membatalkan timer Threadpool via `/dev/ntsync`.
pub(crate) extern "win64" fn k32_set_threadpool_timer(
    timer_id: u64,
    pft_due_time: *const i64,
    ms_period: u32,
    _ms_window: u32,
) {
    let rec = {
        let guard = TP_TIMERS.lock();
        guard.iter().find(|r| r.id == timer_id).cloned()
    };
    let Some(shared) = rec else {
        return;
    };
    let next_gen = shared.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    if pft_due_time.is_null() {
        shared.signal_active_stop(None);
        trace_named_call("kernel32.dll", "SetThreadpoolTimer", 0);
        return;
    }
    let Some((device_fd, stop_id)) = with_runtime(|state| {
        let stop = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        Some((state.ntsync.device_fd(), stop))
    })
    .flatten() else {
        return;
    };
    let stop_event = Arc::new(OwnedNtSyncFd(stop_id));
    shared.signal_active_stop(Some(Arc::clone(&stop_event)));
    let due_ms = filetime_timeout_to_ms(pft_due_time);
    shared.tracker.begin_worker();
    let raw = Box::into_raw(Box::new(TpTimerDispatch {
        shared,
        stop_event,
        device_fd,
        due_ms,
        period_ms: ms_period,
        gen_id: next_gen,
    }));
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(tp_timer_worker),
        raw.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        // SAFETY: Thread gagal dibuat sehingga `raw` tetap dimiliki pemanggil (`Drop` mereset tracker).
        unsafe { drop(Box::from_raw(raw)) };
    } else {
        let _ = win64_close_handle(th);
    }
    trace_named_call("kernel32.dll", "SetThreadpoolTimer", u64::from(due_ms));
}

/// k32_close_threadpool_timer - Membatalkan dan melepas objek timer Threadpool.
pub(crate) extern "win64" fn k32_close_threadpool_timer(timer_id: u64) {
    let removed = {
        let mut guard = TP_TIMERS.lock();
        guard
            .iter()
            .position(|r| r.id == timer_id)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(rec) = removed {
        rec.cancelled.store(true, Ordering::Release);
        rec.signal_active_stop(None);
    }
    trace_named_call("kernel32.dll", "CloseThreadpoolTimer", 0);
}

/// k32_create_threadpool_wait - Membuat objek wait Threadpool berbasis `/dev/ntsync`.
pub(crate) extern "win64" fn k32_create_threadpool_wait(
    callback: Option<TpWaitCallbackFn>,
    context: *mut u8,
    _env: u64,
) -> u64 {
    let Some(cb) = callback else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(idle_event) = with_runtime(|state| {
        state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
            .ok()
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return 0;
    };
    let id = 0x5450_5300_0000_0000u64 | NEXT_TP_OBJECT_ID.fetch_add(1, Ordering::Relaxed);
    TP_WAITS.lock().push(Arc::new(TpWaitShared {
        id,
        kind: WaitCallbackKind::TpWait(cb),
        context_addr: context.addr(),
        active_stop: FutexLock::new(None),
        tracker: WorkerIdleTracker::new(idle_event),
        cancelled: AtomicBool::new(false),
        generation: AtomicU32::new(0),
    }));
    trace_named_call("kernel32.dll", "CreateThreadpoolWait", id);
    id
}

/// k32_set_threadpool_wait - Memasang target handle & timeout untuk objek wait Threadpool.
pub(crate) extern "win64" fn k32_set_threadpool_wait(
    wait_id: u64,
    handle: u64,
    pft_timeout: *const i64,
) {
    let rec = {
        let guard = TP_WAITS.lock();
        guard.iter().find(|r| r.id == wait_id).cloned()
    };
    let Some(shared) = rec else {
        return;
    };
    let next_gen = shared.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    if handle == 0 {
        shared.signal_active_stop(None);
        trace_named_call("kernel32.dll", "SetThreadpoolWait", 0);
        return;
    }
    let Some((device_fd, target_obj, stop_id)) = with_runtime(|state| {
        let obj = resolve_waitable_ntsync(state, Handle(handle))?;
        let dup_target = dup_ntsync_object(obj)?;
        let stop = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        Some((state.ntsync.device_fd(), dup_target, stop))
    })
    .flatten() else {
        return;
    };
    let stop_event = Arc::new(OwnedNtSyncFd(stop_id));
    shared.signal_active_stop(Some(Arc::clone(&stop_event)));
    let timeout_ms = filetime_timeout_to_ms(pft_timeout);
    shared.tracker.begin_worker();
    let raw = Box::into_raw(Box::new(TpWaitDispatch {
        shared,
        stop_event,
        device_fd,
        target_obj,
        timeout_ms,
        execute_once: true,
        gen_id: next_gen,
    }));
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(tp_wait_worker),
        raw.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        // SAFETY: Thread gagal dibuat sehingga `raw` tetap dimiliki pemanggil.
        unsafe { drop(Box::from_raw(raw)) };
    } else {
        let _ = win64_close_handle(th);
    }
    trace_named_call("kernel32.dll", "SetThreadpoolWait", handle);
}

/// k32_close_threadpool_wait - Membatalkan dan melepas objek wait Threadpool.
pub(crate) extern "win64" fn k32_close_threadpool_wait(wait_id: u64) {
    let removed = {
        let mut guard = TP_WAITS.lock();
        guard
            .iter()
            .position(|r| r.id == wait_id)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(rec) = removed {
        rec.cancelled.store(true, Ordering::Release);
        rec.signal_active_stop(None);
    }
    trace_named_call("kernel32.dll", "CloseThreadpoolWait", 0);
}

/// k32_register_wait_for_single_object - Mendaftarkan wait objek `/dev/ntsync` asinkron.
pub(crate) extern "win64" fn k32_register_wait_for_single_object(
    ph_new_wait_object: *mut u64,
    h_object: u64,
    callback: Option<WaitOrTimerCallbackFn>,
    context: *mut u8,
    timeout_ms: u32,
    flags: u32,
) -> i32 {
    const WT_EXECUTEONLYONCE: u32 = 0x0000_0008;
    if ph_new_wait_object.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(cb) = callback else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some((device_fd, target_obj, stop_id, idle_id)) = with_runtime(|state| {
        let obj = resolve_waitable_ntsync(state, Handle(h_object))?;
        let dup_target = dup_ntsync_object(obj)?;
        let stop = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        let idle = match state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
        {
            Ok(id) => id,
            Err(_) => {
                let _ = state.ntsync.close_object(stop);
                return None;
            }
        };
        Some((state.ntsync.device_fd(), dup_target, stop, idle))
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let stop_event = Arc::new(OwnedNtSyncFd(stop_id));
    let id = 0x5450_5200_0000_0000u64 | NEXT_TP_OBJECT_ID.fetch_add(1, Ordering::Relaxed);
    let shared = Arc::new(TpWaitShared {
        id,
        kind: WaitCallbackKind::LegacyWait(cb),
        context_addr: context.addr(),
        active_stop: FutexLock::new(Some(Arc::clone(&stop_event))),
        tracker: WorkerIdleTracker::new(idle_id),
        cancelled: AtomicBool::new(false),
        generation: AtomicU32::new(1),
    });
    TP_WAITS.lock().push(Arc::clone(&shared));
    shared.tracker.begin_worker();
    let raw = Box::into_raw(Box::new(TpWaitDispatch {
        shared: Arc::clone(&shared),
        stop_event,
        device_fd,
        target_obj,
        timeout_ms,
        execute_once: (flags & WT_EXECUTEONLYONCE) != 0,
        gen_id: 1,
    }));
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(tp_wait_worker),
        raw.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        // SAFETY: Thread gagal dibuat sehingga `raw` tetap dimiliki pemanggil.
        unsafe { drop(Box::from_raw(raw)) };
        shared.cancelled.store(true, Ordering::Release);
        TP_WAITS.lock().retain(|r| r.id != id);
        return 0;
    }
    let _ = win64_close_handle(th);
    // SAFETY: `ph_new_wait_object` diverifikasi non-null dan writable 8 byte.
    unsafe { ph_new_wait_object.write(id) };
    trace_named_call("kernel32.dll", "RegisterWaitForSingleObject", id);
    1
}

struct TimerWorkerArgs {
    callback: WaitOrTimerCallbackFn,
    param: *mut u8,
    device_fd: FileDescriptor,
    shared: Arc<TimerShared>,
}

// SAFETY: `TimerWorkerArgs` dikirim satu kali secara eksklusif ke thread worker baru.
unsafe impl Send for TimerWorkerArgs {}

extern "win64" fn timer_worker_entry(raw_args: *mut u8) -> u32 {
    if raw_args.is_null() {
        return 0;
    }
    // SAFETY: `raw_args` berasal dari `Box::into_raw` di `k32_create_timer_queue_timer`.
    let args = unsafe { Box::from_raw(raw_args.cast::<TimerWorkerArgs>()) };
    let initial_due = args.shared.due_time_ms.load(Ordering::Acquire);
    let outcome =
        LinuxNtSyncDevice::wait_single_raw(args.device_fd, args.shared.stop_event, initial_due);
    if !args.shared.cancelled.load(Ordering::Acquire)
        && !matches!(outcome, Ok(NtSyncWaitOutcome::Signaled))
    {
        (args.callback)(args.param, 1);
        loop {
            let period = args.shared.period_ms.load(Ordering::Acquire);
            if period == 0 || args.shared.cancelled.load(Ordering::Acquire) {
                break;
            }
            let tick =
                LinuxNtSyncDevice::wait_single_raw(args.device_fd, args.shared.stop_event, period);
            if args.shared.cancelled.load(Ordering::Acquire)
                || matches!(tick, Ok(NtSyncWaitOutcome::Signaled))
            {
                break;
            }
            (args.callback)(args.param, 1);
        }
    }
    TIMER_RECORDS.lock().retain(|rec| rec.id != args.shared.id);
    // `args.shared` di-drop di sini; jika ini referensi terakhir, `stop_event` ditutup otomatis.
    0
}

fn read_ansi_bytes(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u8; 256]>::new();
    for offset in 0..MAX_ANSI_PATH_BYTES {
        // SAFETY: Pembacaan berhenti pada byte terminator `\0` atau batas `MAX_ANSI_PATH_BYTES`.
        let byte = unsafe { *ptr.add(offset) };
        if byte == 0 {
            return Some(out);
        }
        out.push(byte);
    }
    None
}

fn ansi_to_wide_nul(ansi: &[u8]) -> SmallVec<[u16; 128]> {
    let text = core::str::from_utf8(ansi).unwrap_or("");
    let mut wide = utf8_to_utf16le(text);
    wide.push(0);
    wide
}

fn translate_str_to_host_existing_nul(text: &str) -> SmallVec<[u8; 256]> {
    let host_path = with_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .resolve_existing_path(text)
            .or_else(|_| state.module_loader.filesystem().resolve_path_for_create(text))
    })
    .and_then(Result::ok);
    let mut nul = SmallVec::<[u8; 256]>::new();
    match host_path {
        Some(resolved) => nul.extend_from_slice(&resolved),
        None => nul.extend_from_slice(text.as_bytes()),
    }
    if nul.last() != Some(&0) {
        nul.push(0);
    }
    nul
}

fn translate_str_to_host_dest_nul(text: &str) -> SmallVec<[u8; 256]> {
    let host_path = with_runtime(|state| {
        state
            .module_loader
            .filesystem()
            .resolve_path_for_create(text)
    })
    .and_then(Result::ok);
    let mut nul = SmallVec::<[u8; 256]>::new();
    match host_path {
        Some(resolved) => nul.extend_from_slice(&resolved),
        None => nul.extend_from_slice(text.as_bytes()),
    }
    if nul.last() != Some(&0) {
        nul.push(0);
    }
    nul
}

fn translate_to_host_nul(ansi: &[u8]) -> Option<SmallVec<[u8; 256]>> {
    let text = core::str::from_utf8(ansi).ok()?;
    Some(translate_str_to_host_existing_nul(text))
}

fn host_path_exists(path_nul: &[u8]) -> bool {
    match sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_PATH | O_CLOEXEC, 0) {
        Ok(fd) => {
            let _ = sys_close(fd);
            true
        }
        Err(_) => false,
    }
}

fn copy_host_file(src_nul: &[u8], dst_nul: &[u8]) -> Result<(), Errno> {
    let src_fd = sys_openat(FileDescriptor::AT_FDCWD, src_nul, O_RDONLY | O_CLOEXEC, 0)?;
    let dst_fd = match sys_openat(
        FileDescriptor::AT_FDCWD,
        dst_nul,
        O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC,
        0o644,
    ) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = sys_close(src_fd);
            return Err(err);
        }
    };
    let mut buf = [0u8; 8192];
    let mut result = Ok(());
    loop {
        match sys_read(src_fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut written = 0usize;
                while written < n {
                    match sys_write(dst_fd, &buf[written..n]) {
                        Ok(0) => {
                            result = Err(Errno(5)); // EIO
                            break;
                        }
                        Ok(w) => written = written.saturating_add(w),
                        Err(err) => {
                            result = Err(err);
                            break;
                        }
                    }
                }
                if result.is_err() {
                    break;
                }
            }
            Err(err) => {
                result = Err(err);
                break;
            }
        }
    }
    let _ = sys_close(dst_fd);
    let _ = sys_close(src_fd);
    result
}

fn rename_or_copy_host_file(src_nul: &[u8], dst_nul: &[u8], allow_copy: bool) -> Result<(), Errno> {
    match sys_renameat(
        FileDescriptor::AT_FDCWD,
        src_nul,
        FileDescriptor::AT_FDCWD,
        dst_nul,
    ) {
        Ok(()) => Ok(()),
        Err(Errno(18)) if allow_copy => {
            copy_host_file(src_nul, dst_nul)?;
            sys_unlinkat(FileDescriptor::AT_FDCWD, src_nul, 0)
        }
        Err(err) => Err(err),
    }
}

fn win32_err_from_errno(err: Errno) -> u32 {
    match err.0 {
        2 => ERROR_FILE_NOT_FOUND,
        13 => ERROR_ACCESS_DENIED,
        17 => ERROR_ALREADY_EXISTS,
        _ => ERROR_INVALID_PARAMETER,
    }
}

// --- IOCP (3 simbol, 100% NTSync-only) ---

extern "win64" fn k32_create_io_completion_port(
    file_handle: u64,
    existing_port: u64,
    completion_key: u64,
    _num_concurrent_threads: u32,
) -> u64 {
    let result = if existing_port != 0 {
        let valid = with_runtime(|state| {
            matches!(
                state.handles.get(Handle(existing_port)),
                Some(HandleEntry::IoCompletionPort(id)) if state.iocp_table.contains(id)
            )
        })
        .unwrap_or(false);
        if valid {
            existing_port
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    } else {
        let created = with_runtime(|state| {
            let event_id = state
                .ntsync
                .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
                .ok()?;
            let iocp_id = state.iocp_table.create_port(event_id);
            let Some(handle) = state.handles.insert(HandleEntry::IoCompletionPort(iocp_id)) else {
                state.iocp_table.close_port(iocp_id, &mut state.ntsync);
                return None;
            };
            Some(handle.0)
        })
        .flatten();
        match created {
            Some(h) => h,
            None => {
                set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                0
            }
        }
    };
    if result != 0 && file_handle != 0 && file_handle != INVALID_HANDLE_VALUE {
        let mut guard = IOCP_FILE_ASSOCS.lock();
        if let Some(slot) = guard.iter_mut().find(|(fh, _, _)| *fh == file_handle) {
            slot.1 = result;
            slot.2 = completion_key;
        } else {
            guard.push((file_handle, result, completion_key));
        }
    }
    trace_named_call("kernel32.dll", "CreateIoCompletionPort", result);
    result
}

extern "win64" fn k32_post_queued_completion_status(
    port_handle: u64,
    bytes_transferred: u32,
    completion_key: u64,
    overlapped_addr: u64,
) -> i32 {
    let ok = with_runtime(|state| {
        let Some(HandleEntry::IoCompletionPort(iocp_id)) = state.handles.get(Handle(port_handle))
        else {
            return false;
        };
        let packet = CompletionPacket {
            bytes_transferred,
            completion_key,
            overlapped_addr,
        };
        state.iocp_table.post_packet(iocp_id, packet).is_some()
    })
    .unwrap_or(false);
    let ret = if ok {
        1
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    };
    trace_named_call("kernel32.dll", "PostQueuedCompletionStatus", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_get_queued_completion_status(
    port_handle: u64,
    bytes_out: *mut u32,
    key_out: *mut u64,
    overlapped_out: *mut u64,
    timeout_ms: u32,
) -> i32 {
    if bytes_out.is_null() || key_out.is_null() || overlapped_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 0);
        return 0;
    }
    let start_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    loop {
        let wait_info = with_runtime(|state| {
            let Some(HandleEntry::IoCompletionPort(iocp_id)) =
                state.handles.get(Handle(port_handle))
            else {
                return None;
            };
            let event_id = state.iocp_table.event_id_for(iocp_id)?;
            let device_fd = state.ntsync.device_fd();
            Some((iocp_id, event_id, device_fd))
        })
        .flatten();
        let Some((iocp_id, event_id, device_fd)) = wait_info else {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 0);
            return 0;
        };

        let remaining_ms = if timeout_ms == INFINITE {
            INFINITE
        } else {
            let elapsed_ms = sys_clock_gettime_monotonic_ns()
                .unwrap_or(start_ns)
                .saturating_sub(start_ns)
                / 1_000_000;
            u64::from(timeout_ms)
                .saturating_sub(elapsed_ms)
                .try_into()
                .unwrap_or(0)
        };

        // Penting: wajib menunggu di luar `FutexLock<RuntimeState>` agar tidak deadlock.
        let outcome = LinuxNtSyncDevice::wait_single_raw(device_fd, event_id, remaining_ms);
        match outcome {
            Ok(NtSyncWaitOutcome::Signaled) => {
                let popped = with_runtime(|state| state.iocp_table.pop_packet(iocp_id)).flatten();
                if let Some(packet) = popped {
                    // SAFETY: Pointer output telah diverifikasi non-null di awal fungsi.
                    unsafe {
                        *bytes_out = packet.bytes_transferred;
                        *key_out = packet.completion_key;
                        *overlapped_out = packet.overlapped_addr;
                    }
                    trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 1);
                    return 1;
                }
                if timeout_ms == 0 || remaining_ms == 0 {
                    // SAFETY: `overlapped_out` valid dan non-null.
                    unsafe { *overlapped_out = 0 };
                    set_current_last_error(WAIT_TIMEOUT);
                    trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 0);
                    return 0;
                }
            }
            Ok(NtSyncWaitOutcome::TimedOut) => {
                // SAFETY: `overlapped_out` valid dan non-null.
                unsafe { *overlapped_out = 0 };
                set_current_last_error(WAIT_TIMEOUT);
                trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 0);
                return 0;
            }
            Err(_) => {
                // SAFETY: `overlapped_out` valid dan non-null.
                unsafe { *overlapped_out = 0 };
                set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 0);
                return 0;
            }
        }
    }
}

// --- Threadpool, TimerQueue, WaitableTimer, Sync (11 simbol) ---

extern "win64" fn k32_create_timer_queue() -> u64 {
    let id = NEXT_TIMER_QUEUE_ID.fetch_add(1, Ordering::Relaxed);
    let handle = TIMER_QUEUE_TAG | id;
    trace_named_call("kernel32.dll", "CreateTimerQueue", handle);
    handle
}

extern "win64" fn k32_create_timer_queue_timer(
    ph_new_timer: *mut u64,
    _timer_queue: u64,
    callback: Option<WaitOrTimerCallbackFn>,
    parameter: *mut u8,
    due_time_ms: u32,
    period_ms: u32,
    _flags: u32,
) -> i32 {
    if ph_new_timer.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CreateTimerQueueTimer", 0);
        return 0;
    }
    let Some(cb) = callback else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CreateTimerQueueTimer", 0);
        return 0;
    };
    let setup = with_runtime(|state| {
        let stop_event = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        let device_fd = state.ntsync.device_fd();
        Some((stop_event, device_fd))
    })
    .flatten();
    let Some((stop_event, device_fd)) = setup else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", "CreateTimerQueueTimer", 0);
        return 0;
    };

    let timer_id = TIMER_QUEUE_TAG | (1u64 << 40) | NEXT_TIMER_ID.fetch_add(1, Ordering::Relaxed);
    let shared = Arc::new(TimerShared {
        id: timer_id,
        cancelled: AtomicBool::new(false),
        stop_event,
        due_time_ms: AtomicU32::new(due_time_ms),
        period_ms: AtomicU32::new(period_ms),
    });

    TIMER_RECORDS.lock().push(Arc::clone(&shared));

    let args = Box::into_raw(Box::new(TimerWorkerArgs {
        callback: cb,
        param: parameter,
        device_fd,
        shared: Arc::clone(&shared),
    }));
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(timer_worker_entry),
        args.cast::<u8>(),
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        // SAFETY: Thread gagal dijalankan sehingga `args` masih milik pemanggil.
        unsafe { drop(Box::from_raw(args)) };
        shared.cancelled.store(true, Ordering::Release);
        TIMER_RECORDS.lock().retain(|rec| rec.id != timer_id);
        trace_named_call("kernel32.dll", "CreateTimerQueueTimer", 0);
        return 0;
    }
    let _ = win64_close_handle(th);
    // SAFETY: `ph_new_timer` telah divalidasi non-null.
    unsafe { *ph_new_timer = timer_id };
    trace_named_call("kernel32.dll", "CreateTimerQueueTimer", 1);
    1
}

extern "win64" fn k32_change_timer_queue_timer(
    _timer_queue: u64,
    timer_handle: u64,
    due_time_ms: u32,
    period_ms: u32,
) -> i32 {
    let found = {
        let guard = TIMER_RECORDS.lock();
        if let Some(rec) = guard.iter().find(|r| r.id == timer_handle) {
            rec.due_time_ms.store(due_time_ms, Ordering::Release);
            rec.period_ms.store(period_ms, Ordering::Release);
            true
        } else {
            false
        }
    };
    let ret = if found { 1 } else { 0 };
    trace_named_call("kernel32.dll", "ChangeTimerQueueTimer", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_delete_timer_queue_timer(
    _timer_queue: u64,
    timer_handle: u64,
    completion_event: u64,
) -> i32 {
    let removed = {
        let mut guard = TIMER_RECORDS.lock();
        guard
            .iter()
            .position(|r| r.id == timer_handle)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(rec) = removed {
        rec.cancelled.store(true, Ordering::Release);
        let _ = LinuxNtSyncDevice::set_event_raw(rec.stop_event);
        if completion_event != 0 && completion_event != INVALID_HANDLE_VALUE {
            let _ = win64_set_event(completion_event);
        }
    }
    trace_named_call("kernel32.dll", "DeleteTimerQueueTimer", 1);
    1
}

extern "win64" fn k32_wait_for_threadpool_timer_callbacks(pti: u64, cancel_pending: i32) {
    let rec = {
        let guard = TP_TIMERS.lock();
        guard.iter().find(|r| r.id == pti).cloned()
    };
    if let Some(shared) = rec {
        if cancel_pending != 0 {
            shared.signal_active_stop(None);
        }
        shared.tracker.wait_until_idle();
    }
    trace_named_call("kernel32.dll", "WaitForThreadpoolTimerCallbacks", 0);
}

extern "win64" fn k32_unregister_wait(wait_handle: u64) -> i32 {
    k32_unregister_wait_ex(wait_handle, 0)
}

extern "win64" fn k32_unregister_wait_ex(wait_handle: u64, completion_event: u64) -> i32 {
    let removed = {
        let mut guard = TP_WAITS.lock();
        guard
            .iter()
            .position(|r| r.id == wait_handle)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(rec) = removed {
        rec.cancelled.store(true, Ordering::Release);
        rec.signal_active_stop(None);
        if completion_event != 0 {
            rec.tracker.wait_until_idle();
            if completion_event != INVALID_HANDLE_VALUE {
                let _ = win64_set_event(completion_event);
            }
        }
    }
    trace_named_call("kernel32.dll", "UnregisterWaitEx", 1);
    1
}

extern "win64" fn k32_queue_user_work_item(
    function: Option<GuestThreadStart>,
    context: *mut u8,
    _flags: u32,
) -> i32 {
    let Some(func) = function else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "QueueUserWorkItem", 0);
        return 0;
    };
    let th = win64_create_thread(
        core::ptr::null_mut(),
        0,
        Some(func),
        context,
        0,
        core::ptr::null_mut(),
    );
    if th == 0 {
        trace_named_call("kernel32.dll", "QueueUserWorkItem", 0);
        return 0;
    }
    let _ = win64_close_handle(th);
    trace_named_call("kernel32.dll", "QueueUserWorkItem", 1);
    1
}

extern "win64" fn k32_create_waitable_timer_w(
    _attrs: *mut u8,
    manual_reset: i32,
    _name: *const u16,
) -> u64 {
    let mode = if manual_reset != 0 {
        EventResetMode::Manual
    } else {
        EventResetMode::Automatic
    };
    let created = with_runtime(|state| {
        let id = state
            .ntsync
            .create_event(mode, InitialEventState::Nonsignaled)
            .ok()?;
        let Some(handle) = state.handles.insert(HandleEntry::NtSyncEvent(id)) else {
            let _ = state.ntsync.close_object(id);
            return None;
        };
        Some(handle.0)
    })
    .flatten();
    let ret = created.unwrap_or(0);
    trace_named_call("kernel32.dll", "CreateWaitableTimerW", ret);
    ret
}

struct WaitableTimerShared {
    handle: u64,
    timer_id: NtSyncObjectId,
    generation: AtomicU32,
    stop: FutexLock<Option<Arc<OwnedNtSyncFd>>>,
}

static WAITABLE_TIMERS: FutexLock<Vec<Arc<WaitableTimerShared>>> = FutexLock::new(Vec::new());
static ACTIVE_WAITABLE_TIMER_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// WaitableTimerStop - Token pembatalan worker `SetWaitableTimer` untuk di-signal di luar `FutexLock`.
pub(crate) struct WaitableTimerStop(Arc<OwnedNtSyncFd>);

/// evict_waitable_timer_for_handle - Menghapus entri timer & menaikkan generasi worker saat handle ditutup.
pub(crate) fn evict_waitable_timer_for_handle(
    handle: u64,
    timer_id: NtSyncObjectId,
) -> Option<WaitableTimerStop> {
    if ACTIVE_WAITABLE_TIMER_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let removed = {
        let mut timers = WAITABLE_TIMERS.lock();
        let pos = timers
            .iter()
            .position(|t| t.handle == handle && t.timer_id == timer_id)?;
        let entry = timers.swap_remove(pos);
        ACTIVE_WAITABLE_TIMER_COUNT.store(timers.len(), Ordering::Release);
        entry
    };
    removed.generation.fetch_add(1, Ordering::AcqRel);
    let stop = removed.stop.lock().take()?;
    Some(WaitableTimerStop(stop))
}

/// signal_waitable_timer_stop - Membangunkan worker `SetWaitableTimer` di luar `FutexLock` runtime.
pub(crate) fn signal_waitable_timer_stop(stop: WaitableTimerStop) {
    let _ = with_runtime(|state| state.ntsync.set_event(stop.0.0));
}

struct WaitableTimerDispatch {
    shared: Arc<WaitableTimerShared>,
    stop_event: Arc<OwnedNtSyncFd>,
    device_fd: FileDescriptor,
    due_ms: u32,
    period_ms: u32,
    gen_id: u32,
    already_signaled_due: bool,
}

// SAFETY: `WaitableTimerDispatch` dikirim eksklusif sekali ke worker thread baru.
unsafe impl Send for WaitableTimerDispatch {}

fn signal_waitable_timer_if_alive(timer_handle: u64, timer_id: NtSyncObjectId) -> bool {
    with_runtime(|state| match state.handles.get(Handle(timer_handle)) {
        Some(HandleEntry::NtSyncEvent(id)) if id == timer_id => {
            state.ntsync.set_event(id).is_ok()
        }
        _ => false,
    })
    .unwrap_or(false)
}

extern "win64" fn waitable_timer_worker(raw: *mut u8) -> u32 {
    if raw.is_null() {
        return 0;
    }
    // SAFETY: `raw` berasal dari `Box::into_raw` pada `k32_set_waitable_timer`.
    let job = unsafe { Box::from_raw(raw.cast::<WaitableTimerDispatch>()) };
    if !job.already_signaled_due {
        let outcome =
            LinuxNtSyncDevice::wait_single_raw(job.device_fd, job.stop_event.0, job.due_ms);
        if job.shared.generation.load(Ordering::Acquire) != job.gen_id
            || matches!(outcome, Ok(NtSyncWaitOutcome::Signaled))
        {
            return 0;
        }
        if !signal_waitable_timer_if_alive(job.shared.handle, job.shared.timer_id) {
            return 0;
        }
    }
    if job.period_ms > 0 {
        loop {
            let tick =
                LinuxNtSyncDevice::wait_single_raw(job.device_fd, job.stop_event.0, job.period_ms);
            if job.shared.generation.load(Ordering::Acquire) != job.gen_id
                || matches!(tick, Ok(NtSyncWaitOutcome::Signaled))
            {
                return 0;
            }
            if !signal_waitable_timer_if_alive(job.shared.handle, job.shared.timer_id) {
                return 0;
            }
        }
    }
    0
}

/// k32_set_waitable_timer - Mempersenjatai handle timer NTSync untuk sinyal segera atau tertunda.
///
/// # Parameters
/// - `timer_handle`: Handle timer hasil `CreateWaitableTimerW`.
/// - `lp_due_time`: Pointer `LARGE_INTEGER` 100-ns (negatif relatif, `0`/masa lalu segera).
/// - `period_ms`: Interval pengulangan dalam ms (`0` untuk one-shot).
///
/// # Returns
/// `1` jika timer berhasil dipersenjatai, `0` bila handle atau parameter tidak valid.
pub(crate) extern "win64" fn k32_set_waitable_timer(
    timer_handle: u64,
    lp_due_time: *const i64,
    period_ms: i32,
    _completion_routine: *mut u8,
    _completion_arg: *mut u8,
    _resume: i32,
) -> i32 {
    if lp_due_time.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "SetWaitableTimer", 0);
        return 0;
    }
    let Some((device_fd, timer_id)) = with_runtime(|state| match state.handles.get(Handle(timer_handle)) {
        Some(HandleEntry::NtSyncEvent(id)) => Some((state.ntsync.device_fd(), id)),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SetWaitableTimer", 0);
        return 0;
    };

    let due_ms = filetime_timeout_to_ms(lp_due_time);
    let repeat_ms = if period_ms > 0 {
        u32::try_from(period_ms).unwrap_or(0)
    } else {
        0
    };

    let shared = {
        let mut timers = WAITABLE_TIMERS.lock();
        if let Some(existing) = timers
            .iter()
            .find(|t| t.handle == timer_handle && t.timer_id == timer_id)
            .cloned()
        {
            existing
        } else {
            let entry = Arc::new(WaitableTimerShared {
                handle: timer_handle,
                timer_id,
                generation: AtomicU32::new(0),
                stop: FutexLock::new(None),
            });
            timers.push(Arc::clone(&entry));
            ACTIVE_WAITABLE_TIMER_COUNT.store(timers.len(), Ordering::Release);
            entry
        }
    };
    let next_gen = shared.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    let prev_stop = {
        let mut slot = shared.stop.lock();
        slot.take()
    };
    if let Some(old) = prev_stop {
        let _ = with_runtime(|state| state.ntsync.set_event(old.0));
    }

    let already_signaled_due = if due_ms == 0 {
        let _ = signal_waitable_timer_if_alive(timer_handle, timer_id);
        true
    } else {
        false
    };

    if !already_signaled_due || repeat_ms > 0 {
        let stop_id = with_runtime(|state| {
            state
                .ntsync
                .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
                .ok()
        })
        .flatten();
        if let Some(sid) = stop_id {
            let stop_event = Arc::new(OwnedNtSyncFd(sid));
            {
                let mut slot = shared.stop.lock();
                *slot = Some(Arc::clone(&stop_event));
            }
            let raw = Box::into_raw(Box::new(WaitableTimerDispatch {
                shared,
                stop_event,
                device_fd,
                due_ms,
                period_ms: repeat_ms,
                gen_id: next_gen,
                already_signaled_due,
            }));
            let th = win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(waitable_timer_worker),
                raw.cast::<u8>(),
                0,
                core::ptr::null_mut(),
            );
            if th == 0 {
                // SAFETY: Thread gagal dibuat sehingga `raw` tetap dimiliki pemanggil.
                unsafe { drop(Box::from_raw(raw)) };
            } else {
                let _ = win64_close_handle(th);
            }
        }
    }

    trace_named_call("kernel32.dll", "SetWaitableTimer", u64::from(due_ms));
    1
}

extern "win64" fn k32_signal_object_and_wait(
    to_signal: u64,
    to_wait: u64,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    let signaled = with_runtime(|state| match state.handles.get(Handle(to_signal)) {
        Some(HandleEntry::NtSyncEvent(_)) => win64_set_event(to_signal) != 0,
        Some(HandleEntry::NtSyncMutex(_)) => win64_release_mutex(to_signal) != 0,
        Some(HandleEntry::NtSyncSemaphore(_)) => {
            win64_release_semaphore(to_signal, 1, core::ptr::null_mut()) != 0
        }
        _ => false,
    })
    .unwrap_or(false);
    let _ = WAIT_OBJECT_0;
    if !signaled {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SignalObjectAndWait", u64::from(WAIT_FAILED));
        return WAIT_FAILED;
    }
    let has_wait_obj = with_runtime(|state| resolve_waitable_ntsync(state, Handle(to_wait)).is_some())
        .unwrap_or(false);
    let ret = if has_wait_obj {
        win64_wait_for_single_object(to_wait, timeout_ms)
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        WAIT_FAILED
    };
    trace_named_call("kernel32.dll", "SignalObjectAndWait", u64::from(ret));
    ret
}

extern "win64" fn k32_init_once_execute_once(
    init_once: *mut u64,
    init_fn: Option<InitOnceCallbackFn>,
    parameter: *mut u8,
    context: *mut *mut u8,
) -> i32 {
    if init_once.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "InitOnceExecuteOnce", 0);
        return 0;
    }
    let Some(func) = init_fn else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "InitOnceExecuteOnce", 0);
        return 0;
    };
    let mut pending = 0i32;
    if k32_init_once_begin_initialize(init_once, 0, &mut pending, context) == 0 {
        trace_named_call("kernel32.dll", "InitOnceExecuteOnce", 0);
        return 0;
    }
    if pending == 0 {
        trace_named_call("kernel32.dll", "InitOnceExecuteOnce", 1);
        return 1;
    }
    let ok = func(init_once, parameter, context);
    if ok != 0 {
        let out_ctx = if context.is_null() {
            core::ptr::null_mut()
        } else {
            // SAFETY: `context` telah diverifikasi non-null.
            unsafe { *context }
        };
        let done = k32_init_once_complete(init_once, 0, out_ctx);
        trace_named_call("kernel32.dll", "InitOnceExecuteOnce", u64::try_from(done).unwrap_or(0));
        done
    } else {
        let _ = k32_init_once_complete(init_once, 1, core::ptr::null_mut());
        trace_named_call("kernel32.dll", "InitOnceExecuteOnce", 0);
        0
    }
}

// --- File, Path, Move, Lock, Disk, Map (14 simbol) ---

extern "win64" fn k32_delete_file_a(path_ptr: *const u8) -> i32 {
    let Some(ansi) = read_ansi_bytes(path_ptr) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let wide = ansi_to_wide_nul(&ansi);
    let ret = win64_delete_file_w(wide.as_ptr());
    trace_named_call("kernel32.dll", "DeleteFileA", u64::try_from(ret).unwrap_or(0));
    ret
}

fn move_utf8_paths(src_utf8: &str, dst_utf8: Option<&str>, flags: u32) -> i32 {
    if src_utf8.is_empty() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let src_nul = translate_str_to_host_existing_nul(src_utf8);
    let Some(dst_str) = dst_utf8.filter(|s| !s.is_empty()) else {
        if (flags & MOVEFILE_DELAY_UNTIL_REBOOT) != 0 {
            return 1;
        }
        return match sys_unlinkat(FileDescriptor::AT_FDCWD, &src_nul, 0) {
            Ok(()) => 1,
            Err(err) => {
                set_current_last_error(win32_err_from_errno(err));
                0
            }
        };
    };
    let dst_nul = translate_str_to_host_dest_nul(dst_str);
    if (flags & MOVEFILE_REPLACE_EXISTING) == 0 && host_path_exists(&dst_nul) {
        set_current_last_error(ERROR_ALREADY_EXISTS);
        return 0;
    }
    let allow_copy = (flags & MOVEFILE_COPY_ALLOWED) != 0;
    match rename_or_copy_host_file(&src_nul, &dst_nul, allow_copy) {
        Ok(()) => 1,
        Err(err) => {
            set_current_last_error(win32_err_from_errno(err));
            0
        }
    }
}

extern "win64" fn k32_move_file_ex_a(existing_ptr: *const u8, new_ptr: *const u8, flags: u32) -> i32 {
    let Some(src_ansi) = read_ansi_bytes(existing_ptr) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(src_str) = core::str::from_utf8(&src_ansi) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let dst_ansi = read_ansi_bytes(new_ptr);
    let dst_str = dst_ansi.as_deref().and_then(|b| core::str::from_utf8(b).ok());
    let ret = move_utf8_paths(src_str, dst_str, flags);
    trace_named_call("kernel32.dll", "MoveFileExA", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_move_file_a(existing_ptr: *const u8, new_ptr: *const u8) -> i32 {
    k32_move_file_ex_a(existing_ptr, new_ptr, MOVEFILE_COPY_ALLOWED)
}

/// k32_move_file_ex_w - Memindahkan atau mengganti nama berkas UTF-16 secara atomik.
///
/// # Parameters
/// - `existing_ptr`: Path sumber UTF-16LE null-terminated.
/// - `new_ptr`: Path tujuan UTF-16LE null-terminated (boleh null bila `MOVEFILE_DELAY_UNTIL_REBOOT`).
/// - `flags`: Bitmask `MOVEFILE_REPLACE_EXISTING` (`0x1`), `MOVEFILE_COPY_ALLOWED` (`0x2`), dsb.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) dengan kode error Win32 di `GetLastError`.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!MoveFileExW`.
pub(crate) extern "win64" fn k32_move_file_ex_w(
    existing_ptr: *const u16,
    new_ptr: *const u16,
    flags: u32,
) -> i32 {
    let Some(src_bytes) = read_wide_c_str(existing_ptr) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "MoveFileExW", 0);
        return 0;
    };
    let Ok(src_utf8) = core::str::from_utf8(&src_bytes) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "MoveFileExW", 0);
        return 0;
    };
    let dst_bytes = read_wide_c_str(new_ptr);
    let dst_utf8 = dst_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let ret = move_utf8_paths(src_utf8, dst_utf8, flags);
    trace_named_call("kernel32.dll", "MoveFileExW", u64::try_from(ret).unwrap_or(0));
    ret
}

/// k32_move_file_w - Memindahkan berkas UTF-16 tanpa menimpa tujuan yang sudah ada.
///
/// # Parameters
/// - `existing_ptr`: Path sumber UTF-16LE null-terminated.
/// - `new_ptr`: Path tujuan UTF-16LE null-terminated.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) bila gagal (mis. `ERROR_ALREADY_EXISTS`).
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!MoveFileW`.
pub(crate) extern "win64" fn k32_move_file_w(existing_ptr: *const u16, new_ptr: *const u16) -> i32 {
    k32_move_file_ex_w(existing_ptr, new_ptr, MOVEFILE_COPY_ALLOWED)
}

/// k32_replace_file_w - Mengganti satu berkas dengan berkas lain secara atomik dengan backup opsional.
///
/// # Parameters
/// - `replaced_ptr`: Path berkas target yang akan diganti.
/// - `replacement_ptr`: Path berkas baru pengganti.
/// - `backup_ptr`: Path backup opsional untuk berkas lama (boleh null).
/// - `_flags`, `_exclude`, `_reserved`: Parameter opsional Win32.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) dengan `SetLastError`.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!ReplaceFileW`.
pub(crate) extern "win64" fn k32_replace_file_w(
    replaced_ptr: *const u16,
    replacement_ptr: *const u16,
    backup_ptr: *const u16,
    _flags: u32,
    _exclude: u64,
    _reserved: u64,
) -> i32 {
    let (Some(dst_bytes), Some(src_bytes)) =
        (read_wide_c_str(replaced_ptr), read_wide_c_str(replacement_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    };
    let (Ok(dst_utf8), Ok(src_utf8)) = (
        core::str::from_utf8(&dst_bytes),
        core::str::from_utf8(&src_bytes),
    ) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    };
    if dst_utf8.is_empty() || src_utf8.is_empty() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    }
    let src_nul = translate_str_to_host_existing_nul(src_utf8);
    let dst_nul = translate_str_to_host_dest_nul(dst_utf8);
    if !host_path_exists(&src_nul) {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        trace_named_call("kernel32.dll", "ReplaceFileW", 0);
        return 0;
    }
    if let Some(bak_bytes) = read_wide_c_str(backup_ptr)
        && let Ok(bak_utf8) = core::str::from_utf8(&bak_bytes)
        && !bak_utf8.is_empty()
        && host_path_exists(&dst_nul)
    {
        let bak_nul = translate_str_to_host_dest_nul(bak_utf8);
        let _ = rename_or_copy_host_file(&dst_nul, &bak_nul, true);
    }
    let ret = match rename_or_copy_host_file(&src_nul, &dst_nul, true) {
        Ok(()) => 1,
        Err(err) => {
            set_current_last_error(win32_err_from_errno(err));
            0
        }
    };
    trace_named_call("kernel32.dll", "ReplaceFileW", u64::try_from(ret).unwrap_or(0));
    ret
}

/// k32_copy_file_w - Menyalin isi berkas UTF-16 dari sumber ke tujuan.
///
/// # Parameters
/// - `existing_ptr`: Path sumber UTF-16LE null-terminated.
/// - `new_ptr`: Path tujuan UTF-16LE null-terminated.
/// - `fail_if_exists`: Non-nol untuk gagal dengan `ERROR_FILE_EXISTS` (80) bila tujuan sudah ada.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, atau `0` (`FALSE`) dengan `SetLastError`.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!CopyFileW`.
pub(crate) extern "win64" fn k32_copy_file_w(
    existing_ptr: *const u16,
    new_ptr: *const u16,
    fail_if_exists: i32,
) -> i32 {
    let (Some(src_bytes), Some(dst_bytes)) =
        (read_wide_c_str(existing_ptr), read_wide_c_str(new_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    };
    let (Ok(src_utf8), Ok(dst_utf8)) = (
        core::str::from_utf8(&src_bytes),
        core::str::from_utf8(&dst_bytes),
    ) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    };
    if src_utf8.is_empty() || dst_utf8.is_empty() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    }
    let src_nul = translate_str_to_host_existing_nul(src_utf8);
    let dst_nul = translate_str_to_host_dest_nul(dst_utf8);
    if fail_if_exists != 0 && host_path_exists(&dst_nul) {
        set_current_last_error(ERROR_FILE_EXISTS);
        trace_named_call("kernel32.dll", "CopyFileW", 0);
        return 0;
    }
    if src_nul == dst_nul {
        trace_named_call("kernel32.dll", "CopyFileW", 1);
        return 1;
    }
    let ret = match copy_host_file(&src_nul, &dst_nul) {
        Ok(()) => 1,
        Err(err) => {
            set_current_last_error(win32_err_from_errno(err));
            0
        }
    };
    trace_named_call("kernel32.dll", "CopyFileW", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_get_full_path_name_a(
    file_name: *const u8,
    buffer_len: u32,
    buffer: *mut u8,
    file_part: *mut *mut u8,
) -> u32 {
    let Some(ansi) = read_ansi_bytes(file_name) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let wide_in = ansi_to_wide_nul(&ansi);
    let mut wide_out = [0u16; 260];
    let wide_len = k32_get_full_path_name_w(
        wide_in.as_ptr(),
        u32::try_from(wide_out.len()).unwrap_or(260),
        wide_out.as_mut_ptr(),
        core::ptr::null_mut(),
    );
    if wide_len == 0 {
        return 0;
    }
    let utf8 = utf16le_to_utf8(&wide_out[..usize::try_from(wide_len).unwrap_or(0).min(wide_out.len())]);
    let needed = u32::try_from(utf8.len()).unwrap_or(0);
    if buffer.is_null() || buffer_len <= needed {
        return needed.saturating_add(1);
    }
    // SAFETY: `buffer` memiliki kapasitas minimal `utf8.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(utf8.as_ptr(), buffer, utf8.len());
        *buffer.add(utf8.len()) = 0;
        if !file_part.is_null() {
            let last_sep = utf8.iter().rposition(|&b| b == b'\\' || b == b'/');
            let off = last_sep.map_or(0, |p| p + 1);
            *file_part = buffer.add(off);
        }
    }
    trace_named_call("kernel32.dll", "GetFullPathNameA", u64::from(needed));
    needed
}

extern "win64" fn k32_get_temp_path_a(buffer_len: u32, buffer: *mut u8) -> u32 {
    let mut wide = [0u16; 260];
    let wide_len = win64_get_temp_path_w(260, wide.as_mut_ptr());
    let utf8 = utf16le_to_utf8(&wide[..usize::try_from(wide_len).unwrap_or(0).min(wide.len())]);
    let needed = u32::try_from(utf8.len()).unwrap_or(0);
    if buffer.is_null() || buffer_len <= needed {
        return needed.saturating_add(1);
    }
    // SAFETY: `buffer` memiliki kapasitas minimal `utf8.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(utf8.as_ptr(), buffer, utf8.len());
        *buffer.add(utf8.len()) = 0;
    }
    trace_named_call("kernel32.dll", "GetTempPathA", u64::from(needed));
    needed
}

fn fill_disk_free_space(
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> i32 {
    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !sectors_per_cluster.is_null() {
            *sectors_per_cluster = 8;
        }
        if !bytes_per_sector.is_null() {
            *bytes_per_sector = 512;
        }
        if !free_clusters.is_null() {
            *free_clusters = 10_000_000;
        }
        if !total_clusters.is_null() {
            *total_clusters = 20_000_000;
        }
    }
    1
}

extern "win64" fn k32_get_disk_free_space_w(
    _root: *const u16,
    spc: *mut u32,
    bps: *mut u32,
    free_c: *mut u32,
    total_c: *mut u32,
) -> i32 {
    let ret = fill_disk_free_space(spc, bps, free_c, total_c);
    trace_named_call("kernel32.dll", "GetDiskFreeSpaceW", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_get_disk_free_space_a(
    _root: *const u8,
    spc: *mut u32,
    bps: *mut u32,
    free_c: *mut u32,
    total_c: *mut u32,
) -> i32 {
    let ret = fill_disk_free_space(spc, bps, free_c, total_c);
    trace_named_call("kernel32.dll", "GetDiskFreeSpaceA", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_create_symbolic_link_w(
    link_ptr: *const u16,
    target_ptr: *const u16,
    _flags: u32,
) -> u8 {
    let (Some(link_u8), Some(target_u8)) =
        (read_wide_c_str(link_ptr), read_wide_c_str(target_ptr))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let (Some(link_nul), Some(target_nul)) =
        (translate_to_host_nul(&link_u8), translate_to_host_nul(&target_u8))
    else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let ok = sys_symlinkat(&target_nul, FileDescriptor::AT_FDCWD, &link_nul).is_ok();
    let ret = u8::from(ok);
    if !ok {
        set_current_last_error(ERROR_ACCESS_DENIED);
    }
    trace_named_call("kernel32.dll", "CreateSymbolicLinkW", u64::from(ret));
    ret
}

extern "win64" fn k32_lock_file(_h: u64, _lo: u32, _hi: u32, _nlo: u32, _nhi: u32) -> i32 {
    trace_named_call("kernel32.dll", "LockFile", 1);
    1
}

extern "win64" fn k32_lock_file_ex(_h: u64, _f: u32, _r: u32, _nlo: u32, _nhi: u32, _ov: u64) -> i32 {
    trace_named_call("kernel32.dll", "LockFileEx", 1);
    1
}

extern "win64" fn k32_unlock_file(_h: u64, _lo: u32, _hi: u32, _nlo: u32, _nhi: u32) -> i32 {
    trace_named_call("kernel32.dll", "UnlockFile", 1);
    1
}

extern "win64" fn k32_unlock_file_ex(_h: u64, _r: u32, _nlo: u32, _nhi: u32, _ov: u64) -> i32 {
    trace_named_call("kernel32.dll", "UnlockFileEx", 1);
    1
}

extern "win64" fn k32_map_view_of_file_ex(
    mapping_handle: u64,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    num_bytes: u64,
    _base_address: u64,
) -> *mut u8 {
    let ptr = k32_map_view_of_file(
        mapping_handle,
        desired_access,
        offset_high,
        offset_low,
        num_bytes,
    );
    trace_named_call("kernel32.dll", "MapViewOfFileEx", u64::try_from(ptr.addr()).unwrap_or(0));
    ptr
}

extern "win64" fn k32_search_path_w(
    _path: *const u16,
    _file_name: *const u16,
    _extension: *const u16,
    _buf_len: u32,
    _buffer: *mut u16,
    _file_part: *mut *mut u16,
) -> u32 {
    set_current_last_error(ERROR_FILE_NOT_FOUND);
    trace_named_call("kernel32.dll", "SearchPathW", 0);
    0
}

// --- System, Heap, Process, String, Unwind, Misc (17 simbol) ---

extern "win64" fn k32_create_process_a(
    app_name: *const u8,
    cmd_line: *mut u8,
    proc_attrs: *mut u8,
    thread_attrs: *mut u8,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *mut u8,
    current_dir: *const u8,
    startup_info: *const u8,
    process_info: *mut u8,
) -> i32 {
    let app_w = read_ansi_bytes(app_name).map(|b| ansi_to_wide_nul(&b));
    let mut cmd_w = read_ansi_bytes(cmd_line).map(|b| ansi_to_wide_nul(&b));
    let cwd_w = read_ansi_bytes(current_dir).map(|b| ansi_to_wide_nul(&b));
    let ret = k32_create_process_w(
        app_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        cmd_w.as_mut().map_or(core::ptr::null_mut(), |v| v.as_mut_ptr()),
        u64::try_from(proc_attrs.addr()).unwrap_or(0),
        u64::try_from(thread_attrs.addr()).unwrap_or(0),
        inherit_handles,
        creation_flags,
        u64::try_from(environment.addr()).unwrap_or(0),
        cwd_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        startup_info.cast(),
        process_info.cast(),
    );
    trace_named_call("kernel32.dll", "CreateProcessA", u64::try_from(ret).unwrap_or(0));
    ret
}

extern "win64" fn k32_disable_thread_library_calls(_module: u64) -> i32 {
    trace_named_call("kernel32.dll", "DisableThreadLibraryCalls", 1);
    1
}

extern "win64" fn k32_flush_process_write_buffers() {
    fence(Ordering::SeqCst);
    trace_named_call("kernel32.dll", "FlushProcessWriteBuffers", 0);
}

extern "win64" fn k32_free_library_when_callback_returns(pci: u64, module: u64) {
    if pci != 0
        && let Ok(addr) = usize::try_from(pci)
    {
        let ptr = core::ptr::with_exposed_provenance_mut::<TpCallbackInstance>(addr);
        // SAFETY: `pci` adalah pointer stack-local `TpCallbackInstance` milik worker threadpool saat ini;
        // verifikasi `magic` memastikan instance valid sebelum mencatat `deferred_free_library`.
        unsafe {
            if (*ptr).magic == TP_CALLBACK_INSTANCE_MAGIC {
                (*ptr).deferred_free_library = module;
                trace_named_call("kernel32.dll", "FreeLibraryWhenCallbackReturns", 0);
                return;
            }
        }
    }
    let _ = win64_free_library(module);
    trace_named_call("kernel32.dll", "FreeLibraryWhenCallbackReturns", 0);
}

extern "win64" fn k32_free_resource(_res_data: u64) -> i32 {
    trace_named_call("kernel32.dll", "FreeResource", 0);
    0
}

extern "win64" fn k32_get_computer_name_ex_w(
    _name_type: u32,
    buffer: *mut u16,
    size_ptr: *mut u32,
) -> i32 {
    const NAME: &[u16] = &[b'H' as u16, b'O' as u16, b'S' as u16, b'T' as u16, 0];
    if size_ptr.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `size_ptr` telah diverifikasi non-null.
    let cap = unsafe { *size_ptr };
    let needed = u32::try_from(NAME.len() - 1).unwrap_or(4);
    if buffer.is_null() || cap <= needed {
        // SAFETY: `size_ptr` valid dan writable.
        unsafe { *size_ptr = needed + 1 };
        set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `buffer` memiliki kapasitas minimal `NAME.len()` unit UTF-16.
    unsafe {
        core::ptr::copy_nonoverlapping(NAME.as_ptr(), buffer, NAME.len());
        *size_ptr = needed;
    }
    trace_named_call("kernel32.dll", "GetComputerNameExW", 1);
    1
}

extern "win64" fn k32_get_current_processor_number() -> u32 {
    0
}

extern "win64" fn k32_get_numa_highest_node_number(node_out: *mut u32) -> i32 {
    if node_out.is_null() {
        return 0;
    }
    // SAFETY: `node_out` telah diverifikasi non-null.
    unsafe { *node_out = 0 };
    trace_named_call("kernel32.dll", "GetNumaHighestNodeNumber", 1);
    1
}

extern "win64" fn k32_get_private_profile_string_w(
    _app_name: *const u16,
    _key_name: *const u16,
    default_ptr: *const u16,
    out_buf: *mut u16,
    out_size: u32,
    _file_name: *const u16,
) -> u32 {
    if out_buf.is_null() || out_size == 0 {
        return 0;
    }
    let cap = usize::try_from(out_size).unwrap_or(1);
    let mut copied = 0usize;
    if !default_ptr.is_null() {
        while copied + 1 < cap {
            // SAFETY: Membaca string UTF-16LE hingga terminator `\0` atau `cap - 1`.
            let ch = unsafe { *default_ptr.add(copied) };
            if ch == 0 {
                break;
            }
            // SAFETY: `copied < cap` menjamin berada di dalam batas `out_buf`.
            unsafe { *out_buf.add(copied) = ch };
            copied += 1;
        }
    }
    // SAFETY: `cap >= 1` dan `copied < cap`.
    unsafe { *out_buf.add(copied) = 0 };
    u32::try_from(copied).unwrap_or(0)
}

extern "win64" fn k32_get_thread_times(
    _thread: u64,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> i32 {
    let now_100ns = sys_clock_gettime_monotonic_ns().unwrap_or(0) / 100;
    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !creation.is_null() {
            *creation = 0;
        }
        if !exit.is_null() {
            *exit = 0;
        }
        if !kernel.is_null() {
            *kernel = now_100ns / 4;
        }
        if !user.is_null() {
            *user = now_100ns;
        }
    }
    1
}

extern "win64" fn k32_heap_compact(_heap: u64, _flags: u32) -> u64 {
    0
}

extern "win64" fn k32_heap_validate(_heap: u64, _flags: u32, _mem: *const u8) -> i32 {
    1
}

extern "win64" fn k32_is_wow64_process(_process: u64, wow64_out: *mut i32) -> i32 {
    if wow64_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `wow64_out` telah diverifikasi non-null; runtime ini native 64-bit.
    unsafe { *wow64_out = 0 };
    trace_named_call("kernel32.dll", "IsWow64Process", 1);
    1
}

extern "win64" fn k32_query_depth_slist(list_head: *const SListHeaderLayout) -> u16 {
    if list_head.is_null() {
        return 0;
    }
    // SAFETY: `list_head` telah diverifikasi non-null.
    let depth_seq = unsafe { (*list_head).depth_seq };
    u16::try_from(depth_seq & 0xFFFF).unwrap_or(0)
}

extern "win64" fn k32_rtl_delete_function_table(_table: u64) -> u8 {
    trace_named_call("kernel32.dll", "RtlDeleteFunctionTable", 1);
    1
}

extern "win64" fn k32_lstrcmpi_a(lhs: *const u8, rhs: *const u8) -> i32 {
    if lhs.is_null() && rhs.is_null() {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    for offset in 0..MAX_ANSI_PATH_BYTES {
        // SAFETY: Pembacaan berhenti pada byte terminator `\0` atau ketidakcocokan pertama.
        let (a, b) = unsafe { (*lhs.add(offset), *rhs.add(offset)) };
        let al = a.to_ascii_lowercase();
        let bl = b.to_ascii_lowercase();
        if al != bl {
            return i32::from(al) - i32::from(bl);
        }
        if a == 0 {
            return 0;
        }
    }
    0
}

extern "win64" fn k32_lstrcpy_a(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    for offset in 0..MAX_ANSI_PATH_BYTES {
        // SAFETY: Menyalin string null-terminated ANSI ke buffer pemanggil.
        let b = unsafe { *src.add(offset) };
        // SAFETY: `dst` menunjuk buffer output valid milik pemanggil.
        unsafe { *dst.add(offset) = b };
        if b == 0 {
            break;
        }
    }
    dst
}

/// resolve_kernel32_wave4c_symbol - Meresolusi 45 simbol tambahan `kernel32.dll` Wave 4C.
///
/// # Parameters
/// - `name`: Nama ekspor `kernel32.dll`.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan salah satu dari 45 simbol Wave 4C.
///
/// # Context
/// Dipanggil dari fallback `kernel32_wave3a::resolve_kernel32_wave3a_symbol`.
pub fn resolve_kernel32_wave4c_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ChangeTimerQueueTimer" => (k32_change_timer_queue_timer as *const ()).addr(),
        "CreateIoCompletionPort" => (k32_create_io_completion_port as *const ()).addr(),
        "CreateProcessA" => (k32_create_process_a as *const ()).addr(),
        "CreateSymbolicLinkW" => (k32_create_symbolic_link_w as *const ()).addr(),
        "CreateTimerQueue" => (k32_create_timer_queue as *const ()).addr(),
        "CreateTimerQueueTimer" => (k32_create_timer_queue_timer as *const ()).addr(),
        "CreateWaitableTimerW" => (k32_create_waitable_timer_w as *const ()).addr(),
        "DeleteFileA" => (k32_delete_file_a as *const ()).addr(),
        "DeleteTimerQueueTimer" => (k32_delete_timer_queue_timer as *const ()).addr(),
        "DisableThreadLibraryCalls" => (k32_disable_thread_library_calls as *const ()).addr(),
        "FlushProcessWriteBuffers" => (k32_flush_process_write_buffers as *const ()).addr(),
        "FreeLibraryWhenCallbackReturns" => {
            (k32_free_library_when_callback_returns as *const ()).addr()
        }
        "FreeResource" => (k32_free_resource as *const ()).addr(),
        "GetComputerNameExW" => (k32_get_computer_name_ex_w as *const ()).addr(),
        "GetCurrentProcessorNumber" => (k32_get_current_processor_number as *const ()).addr(),
        "GetDiskFreeSpaceA" => (k32_get_disk_free_space_a as *const ()).addr(),
        "GetDiskFreeSpaceW" => (k32_get_disk_free_space_w as *const ()).addr(),
        "GetFullPathNameA" => (k32_get_full_path_name_a as *const ()).addr(),
        "GetNumaHighestNodeNumber" => (k32_get_numa_highest_node_number as *const ()).addr(),
        "GetPrivateProfileStringW" => (k32_get_private_profile_string_w as *const ()).addr(),
        "GetQueuedCompletionStatus" => (k32_get_queued_completion_status as *const ()).addr(),
        "GetTempPathA" => (k32_get_temp_path_a as *const ()).addr(),
        "GetThreadTimes" => (k32_get_thread_times as *const ()).addr(),
        "HeapCompact" => (k32_heap_compact as *const ()).addr(),
        "HeapValidate" => (k32_heap_validate as *const ()).addr(),
        "InitOnceExecuteOnce" => (k32_init_once_execute_once as *const ()).addr(),
        "IsWow64Process" => (k32_is_wow64_process as *const ()).addr(),
        "LockFile" => (k32_lock_file as *const ()).addr(),
        "LockFileEx" => (k32_lock_file_ex as *const ()).addr(),
        "lstrcmpiA" => (k32_lstrcmpi_a as *const ()).addr(),
        "lstrcpyA" => (k32_lstrcpy_a as *const ()).addr(),
        "MapViewOfFileEx" => (k32_map_view_of_file_ex as *const ()).addr(),
        "MoveFileA" => (k32_move_file_a as *const ()).addr(),
        "MoveFileExA" => (k32_move_file_ex_a as *const ()).addr(),
        "PostQueuedCompletionStatus" => (k32_post_queued_completion_status as *const ()).addr(),
        "QueryDepthSList" => (k32_query_depth_slist as *const ()).addr(),
        "QueueUserWorkItem" => (k32_queue_user_work_item as *const ()).addr(),
        "RtlDeleteFunctionTable" => (k32_rtl_delete_function_table as *const ()).addr(),
        "SearchPathW" => (k32_search_path_w as *const ()).addr(),
        "SignalObjectAndWait" => (k32_signal_object_and_wait as *const ()).addr(),
        "UnlockFile" => (k32_unlock_file as *const ()).addr(),
        "UnlockFileEx" => (k32_unlock_file_ex as *const ()).addr(),
        "UnregisterWait" => (k32_unregister_wait as *const ()).addr(),
        "UnregisterWaitEx" => (k32_unregister_wait_ex as *const ()).addr(),
        "WaitForThreadpoolTimerCallbacks" => {
            (k32_wait_for_threadpool_timer_callbacks as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::sync_primitives::FutexLock;
    use crate::win64_api::ActiveRuntimeGuard;
    use crate::win64_api::tests::{ACTIVE_RUNTIME_TEST_LOCK, make_test_state_for_sibling};

    fn resolve_fn(name: &str) -> *const () {
        let Some(va) = resolve_kernel32_wave4c_symbol(name) else {
            panic!("missing wave4c kernel32 symbol: {name}");
        };
        assert_ne!(va.as_u64(), 0);
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    }

    #[test]
    fn iocp_ntsync_fifo_post_get_keeps_event_signaled_until_empty_then_times_out() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let create_iocp: extern "win64" fn(u64, u64, u64, u32) -> u64 =
                core::mem::transmute(resolve_fn("CreateIoCompletionPort"));
            let post_iocp: extern "win64" fn(u64, u32, u64, u64) -> i32 =
                core::mem::transmute(resolve_fn("PostQueuedCompletionStatus"));
            let get_iocp: extern "win64" fn(u64, *mut u32, *mut u64, *mut u64, u32) -> i32 =
                core::mem::transmute(resolve_fn("GetQueuedCompletionStatus"));

            let port = create_iocp(u64::MAX, 0, 0, 1);
            assert_ne!(port, 0);
            assert_eq!(post_iocp(port, 42, 0xAAAA, 0x1000), 1);
            assert_eq!(post_iocp(port, 99, 0xBBBB, 0x2000), 1);

            let mut bytes = 0u32;
            let mut key = 0u64;
            let mut ov = 0u64;
            assert_eq!(get_iocp(port, &mut bytes, &mut key, &mut ov, 100), 1);
            assert_eq!((bytes, key, ov), (42, 0xAAAA, 0x1000));

            // Event manual-reset wajib tetap signaled agar panggilan ke-2 langsung kembali tanpa blok.
            assert_eq!(get_iocp(port, &mut bytes, &mut key, &mut ov, 0), 1);
            assert_eq!((bytes, key, ov), (99, 0xBBBB, 0x2000));

            // Antrean kosong: panggilan ke-3 wajib timeout dengan WAIT_TIMEOUT (258).
            assert_eq!(get_iocp(port, &mut bytes, &mut key, &mut ov, 10), 0);
            assert_eq!(win64_close_handle(port), 1);
        }
    }

    extern "win64" fn sample_init_once_cb(
        _once: *mut u64,
        param: *mut u8,
        ctx: *mut *mut u8,
    ) -> i32 {
        // SAFETY: `param` dan `ctx` menunjuk ke variabel lokal valid pada test.
        unsafe {
            let counter = param.cast::<u32>();
            *counter += 1;
            if !ctx.is_null() {
                *ctx = param;
            }
        }
        1
    }

    #[test]
    fn kernel32_wave4c_init_once_timer_queue_disk_and_all_45_symbols_resolve() {
        let names = [
            "ChangeTimerQueueTimer",
            "CreateIoCompletionPort",
            "CreateProcessA",
            "CreateSymbolicLinkW",
            "CreateTimerQueue",
            "CreateTimerQueueTimer",
            "CreateWaitableTimerW",
            "DeleteFileA",
            "DeleteTimerQueueTimer",
            "DisableThreadLibraryCalls",
            "FlushProcessWriteBuffers",
            "FreeLibraryWhenCallbackReturns",
            "FreeResource",
            "GetComputerNameExW",
            "GetCurrentProcessorNumber",
            "GetDiskFreeSpaceA",
            "GetDiskFreeSpaceW",
            "GetFullPathNameA",
            "GetNumaHighestNodeNumber",
            "GetPrivateProfileStringW",
            "GetQueuedCompletionStatus",
            "GetTempPathA",
            "GetThreadTimes",
            "HeapCompact",
            "HeapValidate",
            "InitOnceExecuteOnce",
            "IsWow64Process",
            "LockFile",
            "LockFileEx",
            "lstrcmpiA",
            "lstrcpyA",
            "MapViewOfFileEx",
            "MoveFileA",
            "MoveFileExA",
            "PostQueuedCompletionStatus",
            "QueryDepthSList",
            "QueueUserWorkItem",
            "RtlDeleteFunctionTable",
            "SearchPathW",
            "SignalObjectAndWait",
            "UnlockFile",
            "UnlockFileEx",
            "UnregisterWait",
            "UnregisterWaitEx",
            "WaitForThreadpoolTimerCallbacks",
        ];
        assert_eq!(names.len(), 45);
        for name in names {
            let _ = resolve_fn(name);
        }

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let init_once_exec: extern "win64" fn(
                *mut u64,
                Option<InitOnceCallbackFn>,
                *mut u8,
                *mut *mut u8,
            ) -> i32 = core::mem::transmute(resolve_fn("InitOnceExecuteOnce"));
            let mut once = 0u64;
            let mut count = 0u32;
            let mut out_ctx: *mut u8 = core::ptr::null_mut();
            let count_ptr = core::ptr::from_mut(&mut count).cast::<u8>();
            assert_eq!(
                init_once_exec(&mut once, Some(sample_init_once_cb), count_ptr, &mut out_ctx),
                1
            );
            assert_eq!(count, 1);
            assert_eq!(out_ctx, count_ptr);
            out_ctx = core::ptr::null_mut();
            assert_eq!(
                init_once_exec(&mut once, Some(sample_init_once_cb), count_ptr, &mut out_ctx),
                1
            );
            assert_eq!(count, 1);
            assert_eq!(out_ctx, count_ptr);

            let create_timer: extern "win64" fn(*mut u8, i32, *const u16) -> u64 =
                core::mem::transmute(resolve_fn("CreateWaitableTimerW"));
            let timer = create_timer(core::ptr::null_mut(), 1, core::ptr::null());
            assert_ne!(timer, 0);
            assert_eq!(win64_close_handle(timer), 1);

            let disk_w: extern "win64" fn(*const u16, *mut u32, *mut u32, *mut u32, *mut u32) -> i32 =
                core::mem::transmute(resolve_fn("GetDiskFreeSpaceW"));
            let (mut spc, mut bps, mut free_c, mut total_c) = (0u32, 0u32, 0u32, 0u32);
            assert_eq!(disk_w(core::ptr::null(), &mut spc, &mut bps, &mut free_c, &mut total_c), 1);
            assert!(spc > 0 && bps > 0 && free_c > 0 && total_c > 0);

            let lstrcmpi_a: extern "win64" fn(*const u8, *const u8) -> i32 =
                core::mem::transmute(resolve_fn("lstrcmpiA"));
            assert_eq!(
                lstrcmpi_a(c"Hello".as_ptr().cast::<u8>(), c"hELLO".as_ptr().cast::<u8>()),
                0
            );
            assert!(
                lstrcmpi_a(c"abc".as_ptr().cast::<u8>(), c"abd".as_ptr().cast::<u8>()) < 0
            );

            let lstrcpy_a: extern "win64" fn(*mut u8, *const u8) -> *mut u8 =
                core::mem::transmute(resolve_fn("lstrcpyA"));
            let mut buf = [0xAAu8; 8];
            let ret = lstrcpy_a(buf.as_mut_ptr(), c"hi".as_ptr().cast::<u8>());
            assert_eq!(ret, buf.as_mut_ptr());
            assert_eq!(&buf[..3], b"hi\0");

            let is_wow64: extern "win64" fn(u64, *mut i32) -> i32 =
                core::mem::transmute(resolve_fn("IsWow64Process"));
            let mut wow = 99i32;
            assert_eq!(is_wow64(u64::MAX, &mut wow), 1);
            assert_eq!(wow, 0);
        }
    }

    static TP_WORK_HIT: AtomicU32 = AtomicU32::new(0);
    static TP_TIMER_HIT: AtomicU32 = AtomicU32::new(0);
    static TP_WAIT_HIT: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn test_tp_work_cb(_inst: u64, ctx: *mut u8, _work: u64) {
        if ctx.addr() == 0x55 {
            TP_WORK_HIT.fetch_add(1, Ordering::AcqRel);
        }
    }

    extern "win64" fn test_tp_timer_cb(_inst: u64, ctx: *mut u8, _timer: u64) {
        if ctx.addr() == 0x66 {
            TP_TIMER_HIT.fetch_add(1, Ordering::AcqRel);
        }
    }

    extern "win64" fn test_reg_wait_cb(ctx: *mut u8, timed_out: u8) {
        if ctx.addr() == 0x77 && timed_out == 0 {
            TP_WAIT_HIT.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn iocp_overlapped_file_io_and_threadpool_work_timer_wait_execute_cleanly() {
        TP_WORK_HIT.store(0, Ordering::Release);
        TP_TIMER_HIT.store(0, Ordering::Release);
        TP_WAIT_HIT.store(0, Ordering::Release);

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        let path_nul = b"/tmp/win64_m5_overlapped_iocp.bin\0";
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
        let Ok(fd) = crate::platform::syscall::sys_openat(
            FileDescriptor::AT_FDCWD,
            path_nul,
            crate::platform::syscall::O_RDWR | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC | crate::platform::syscall::O_CLOEXEC,
            0o600,
        ) else {
            panic!("openat temp file failed");
        };
        let Some(file_h) = state
            .handles
            .insert(HandleEntry::File(windows_runtime::core::nt_types::FileDescriptorRaw(fd.as_raw())))
        else {
            panic!("handle insert failed");
        };
        let Ok(ev_obj) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("event create failed");
        };
        let Some(ev_h) = state.handles.insert(HandleEntry::NtSyncEvent(ev_obj)) else {
            panic!("event handle insert failed");
        };

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let to_ptr = |name: &str| {
            let Some(va) =
                crate::win64_api::resolve_kernel32_symbol(portable_executable::SymbolLookup::Name(name))
            else {
                panic!("missing kernel32!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Memanggil handler `extern "win64"` yang diresolusi di atas.
        unsafe {
            let create_iocp: extern "win64" fn(u64, u64, u64, u32) -> u64 =
                core::mem::transmute(to_ptr("CreateIoCompletionPort"));
            let get_iocp: extern "win64" fn(u64, *mut u32, *mut u64, *mut u64, u32) -> i32 =
                core::mem::transmute(to_ptr("GetQueuedCompletionStatus"));
            let write_file: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(to_ptr("WriteFile"));
            let read_file: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
                core::mem::transmute(to_ptr("ReadFile"));
            let get_ov_res: extern "win64" fn(u64, *const u8, *mut u32, i32) -> i32 =
                core::mem::transmute(to_ptr("GetOverlappedResult"));

            // Asosiasi file handle ke IOCP lalu WriteFile/ReadFile OVERLAPPED.
            let port = create_iocp(file_h.0, 0, 0xCAFE, 1);
            assert_ne!(port, 0);
            let mut ov = [0u8; 32];
            ov[16..20].copy_from_slice(&4u32.to_le_bytes()); // offset_low = 4
            let mut written = 0u32;
            assert_eq!(write_file(file_h.0, b"TEST".as_ptr(), 4, &mut written, ov.as_mut_ptr()), 1);
            assert_eq!(written, 4);
            let mut ov_bytes = 0u32;
            assert_eq!(get_ov_res(file_h.0, ov.as_ptr(), &mut ov_bytes, 1), 1);
            assert_eq!(ov_bytes, 4);

            let (mut q_bytes, mut q_key, mut q_ov) = (0u32, 0u64, 0u64);
            assert_eq!(get_iocp(port, &mut q_bytes, &mut q_key, &mut q_ov, 100), 1);
            assert_eq!((q_bytes, q_key, q_ov), (4, 0xCAFE, u64::try_from(ov.as_ptr().addr()).unwrap_or(0)));

            let mut read_buf = [0u8; 4];
            let mut read_n = 0u32;
            assert_eq!(read_file(file_h.0, read_buf.as_mut_ptr(), 4, &mut read_n, ov.as_mut_ptr()), 1);
            assert_eq!(&read_buf, b"TEST");
            assert_eq!(win64_close_handle(file_h.0), 1);
            assert_eq!(win64_close_handle(port), 1);

            // Threadpool Work, Timer, dan RegisterWaitForSingleObject berbasis /dev/ntsync.
            let create_work: extern "win64" fn(
                Option<extern "win64" fn(u64, *mut u8, u64)>,
                *mut u8,
                u64,
            ) -> u64 = core::mem::transmute(to_ptr("CreateThreadpoolWork"));
            let submit_work: extern "win64" fn(u64) = core::mem::transmute(to_ptr("SubmitThreadpoolWork"));
            let close_work: extern "win64" fn(u64) = core::mem::transmute(to_ptr("CloseThreadpoolWork"));
            let w = create_work(Some(test_tp_work_cb), core::ptr::without_provenance_mut(0x55), 0);
            assert_ne!(w, 0);
            submit_work(w);

            let create_timer: extern "win64" fn(
                Option<extern "win64" fn(u64, *mut u8, u64)>,
                *mut u8,
                u64,
            ) -> u64 = core::mem::transmute(to_ptr("CreateThreadpoolTimer"));
            let set_timer: extern "win64" fn(u64, *const i64, u32, u32) =
                core::mem::transmute(to_ptr("SetThreadpoolTimer"));
            let close_timer: extern "win64" fn(u64) = core::mem::transmute(to_ptr("CloseThreadpoolTimer"));
            let t = create_timer(Some(test_tp_timer_cb), core::ptr::without_provenance_mut(0x66), 0);
            assert_ne!(t, 0);
            let due_5ms: i64 = -50_000; // 5 ms relatif
            set_timer(t, &due_5ms, 0, 0);

            let reg_wait: extern "win64" fn(
                *mut u64,
                u64,
                Option<WaitOrTimerCallbackFn>,
                *mut u8,
                u32,
                u32,
            ) -> i32 = core::mem::transmute(to_ptr("RegisterWaitForSingleObject"));
            let unreg_wait: extern "win64" fn(u64, u64) -> i32 =
                core::mem::transmute(to_ptr("UnregisterWaitEx"));
            let mut wait_h = 0u64;
            assert_eq!(
                reg_wait(&mut wait_h, ev_h.0, Some(test_reg_wait_cb), core::ptr::without_provenance_mut(0x77), 2000, 0x8),
                1
            );
            assert_ne!(wait_h, 0);
            assert_eq!(win64_set_event(ev_h.0), 1);

            for _ in 0..200 {
                if TP_WORK_HIT.load(Ordering::Acquire) >= 1
                    && TP_TIMER_HIT.load(Ordering::Acquire) >= 1
                    && TP_WAIT_HIT.load(Ordering::Acquire) >= 1
                {
                    break;
                }
                let _ = crate::platform::syscall::sys_nanosleep(2_000_000);
            }
            assert!(TP_WORK_HIT.load(Ordering::Acquire) >= 1, "ThreadpoolWork did not run");
            assert!(TP_TIMER_HIT.load(Ordering::Acquire) >= 1, "ThreadpoolTimer did not fire");
            assert!(TP_WAIT_HIT.load(Ordering::Acquire) >= 1, "RegisterWait did not fire");

            let _ = unreg_wait(wait_h, 0);
            close_timer(t);
            close_work(w);
            assert_eq!(win64_close_handle(ev_h.0), 1);

            // UnregisterWaitEx(h, INVALID_HANDLE_VALUE) wajib memblokir sampai callback yang sedang
            // berjalan selesai sebelum kembali, dan closing `h_object` setelah RegisterWait tidak merusak FD.
            static SLOW_CB_ENTERED: AtomicU32 = AtomicU32::new(0);
            static SLOW_CB_DONE: AtomicU32 = AtomicU32::new(0);
            SLOW_CB_ENTERED.store(0, Ordering::Release);
            SLOW_CB_DONE.store(0, Ordering::Release);
            extern "win64" fn slow_wait_cb(_ctx: *mut u8, _timed_out: u8) {
                SLOW_CB_ENTERED.store(1, Ordering::Release);
                let _ = crate::platform::syscall::sys_nanosleep(30_000_000);
                SLOW_CB_DONE.store(1, Ordering::Release);
            }
            let ev2 = with_runtime(|s| {
                let id = s
                    .ntsync
                    .create_event(EventResetMode::Manual, InitialEventState::Signaled)
                    .ok()?;
                s.handles.insert(HandleEntry::NtSyncEvent(id))
            })
            .flatten()
            .unwrap_or(Handle(0));
            assert_ne!(ev2.0, 0);
            let mut wait2 = 0u64;
            assert_eq!(
                reg_wait(&mut wait2, ev2.0, Some(slow_wait_cb), core::ptr::null_mut(), 2000, 0x8),
                1
            );
            // Tutup handle sumber segera — worker harus tetap memegang dup FD valid!
            assert_eq!(win64_close_handle(ev2.0), 1);
            for _ in 0..200 {
                if SLOW_CB_ENTERED.load(Ordering::Acquire) != 0 {
                    break;
                }
                let _ = crate::platform::syscall::sys_nanosleep(2_000_000);
            }
            assert_eq!(SLOW_CB_ENTERED.load(Ordering::Acquire), 1);
            assert_eq!(unreg_wait(wait2, u64::MAX), 1);
            assert_eq!(
                SLOW_CB_DONE.load(Ordering::Acquire),
                1,
                "UnregisterWaitEx(INVALID_HANDLE_VALUE) returned before in-flight callback finished"
            );
        }
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
    }

    #[test]
    fn iocp_waitable_timer_signals_immediately_for_past_due_and_after_delay() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        let Some(set_va) =
            crate::kernel32_wave3a_stubs::resolve_kernel32_wave3a_stub("SetWaitableTimer")
        else {
            panic!("missing SetWaitableTimer");
        };
        let set_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(set_va.as_u64()).unwrap_or(0),
        );
        // SAFETY: Alamat berasal dari resolver `kernel32.dll!SetWaitableTimer` ber-ABI `extern "win64"`.
        let set_timer: extern "win64" fn(u64, *const i64, i32, *mut u8, *mut u8, i32) -> i32 =
            unsafe { core::mem::transmute(set_ptr) };

        let timer = k32_create_waitable_timer_w(core::ptr::null_mut(), 1, core::ptr::null());
        assert_ne!(timer, 0);
        // Handle tidak valid dan lpDueTime null wajib gagal (return 0).
        let past_due: i64 = 1;
        assert_eq!(set_timer(0, &past_due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0), 0);
        assert_eq!(
            set_timer(timer, core::ptr::null(), 0, core::ptr::null_mut(), core::ptr::null_mut(), 0),
            0
        );

        // `due = 1` (tahun 1601, sudah lewat) wajib langsung memicu event `WAIT_OBJECT_0`.
        assert_eq!(
            set_timer(timer, &past_due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0),
            1
        );
        assert_eq!(win64_wait_for_single_object(timer, 0), WAIT_OBJECT_0);
        assert_eq!(win64_close_handle(timer), 1);

        // Auto-reset timer dengan delay relatif 20 ms (`-200_000` * 100 ns).
        let rel_timer = k32_create_waitable_timer_w(core::ptr::null_mut(), 0, core::ptr::null());
        assert_ne!(rel_timer, 0);
        let rel_due: i64 = -200_000;
        assert_eq!(
            set_timer(rel_timer, &rel_due, 0, core::ptr::null_mut(), core::ptr::null_mut(), 0),
            1
        );
        assert_eq!(win64_wait_for_single_object(rel_timer, 250), WAIT_OBJECT_0);
        assert_eq!(win64_close_handle(rel_timer), 1);
    }

    #[test]
    fn iocp_waitable_timer_close_invalidates_worker_and_evicts_entry() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&lock);

        let timer = k32_create_waitable_timer_w(core::ptr::null_mut(), 0, core::ptr::null());
        assert_ne!(timer, 0);
        let rel_due: i64 = -400_000;
        assert_eq!(
            k32_set_waitable_timer(
                timer,
                &rel_due,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0
            ),
            1
        );
        {
            let timers = WAITABLE_TIMERS.lock();
            assert!(
                timers.iter().any(|t| t.handle == timer),
                "expected active WAITABLE_TIMERS entry after SetWaitableTimer"
            );
        }
        assert_eq!(win64_close_handle(timer), 1);
        {
            let timers = WAITABLE_TIMERS.lock();
            assert!(
                !timers.iter().any(|t| t.handle == timer),
                "expected WAITABLE_TIMERS entry evicted after CloseHandle"
            );
        }
        let _ = crate::platform::syscall::sys_nanosleep(60_000_000);
    }

    static TP_DEFERRED_RC_INSIDE_CB: AtomicU32 = AtomicU32::new(0);
    static TP_DEFERRED_PCI_NONNULL: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn test_tp_free_lib_when_returns_cb(inst: u64, ctx: *mut u8, _work: u64) {
        TP_DEFERRED_PCI_NONNULL.store(u32::from(inst != 0), Ordering::Release);
        let mod_h = u64::try_from(ctx.addr()).unwrap_or(0);
        k32_free_library_when_callback_returns(inst, mod_h);
        // Selama callback masih berjalan, ref_count BELUM boleh berkurang!
        let rc_now = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(windows_runtime::core::nt_types::ModuleHandle(mod_h))
                .map(|e| e.ref_count)
        })
        .flatten()
        .unwrap_or(0);
        TP_DEFERRED_RC_INSIDE_CB.store(rc_now, Ordering::Release);
    }

    #[test]
    fn iocp_free_library_when_callback_returns_defers_until_callback_finishes() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        let fake_handle = windows_runtime::core::nt_types::ModuleHandle(0x7100_0000);
        let mut cname = smallvec::SmallVec::<[u8; 64]>::new();
        cname.extend_from_slice(b"tp_defer_test.dll");
        let mut wpath = smallvec::SmallVec::<[u16; 128]>::new();
        wpath.extend_from_slice(&windows_runtime::core::unicode::utf8_to_utf16le("C:\\tp_defer_test.dll"));
        state
            .module_loader
            .modules_mut()
            .insert(windows_runtime::ModuleEntry {
                handle: fake_handle,
                canonical_name: cname,
                full_path_utf16: wpath,
                image_size: 0x10000,
                ref_count: 2,
                tls_slot_index: None,
                origin: windows_runtime::ModuleOrigin::MappedImage,
                state: windows_runtime::ModuleInitState::Attached,
            });
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        TP_DEFERRED_RC_INSIDE_CB.store(0, Ordering::Release);
        TP_DEFERRED_PCI_NONNULL.store(0, Ordering::Release);
        let ctx_ptr = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(fake_handle.0).unwrap_or(0),
        );
        let work = k32_create_threadpool_work(Some(test_tp_free_lib_when_returns_cb), ctx_ptr, 0);
        assert_ne!(work, 0);
        k32_submit_threadpool_work(work);

        // Tunggu hingga callback selesai dan FreeLibrary tertunda selesai dijalankan.
        let mut final_rc = 2u32;
        for _ in 0..200 {
            if TP_DEFERRED_RC_INSIDE_CB.load(Ordering::Acquire) != 0 {
                let cur = with_runtime(|s| {
                    s.module_loader
                        .modules()
                        .find_by_handle(fake_handle)
                        .map(|e| e.ref_count)
                })
                .flatten()
                .unwrap_or(0);
                final_rc = cur;
                if cur == 1 {
                    break;
                }
            }
            let _ = crate::platform::syscall::sys_nanosleep(2_000_000);
        }
        k32_close_threadpool_work(work);
        assert_eq!(
            TP_DEFERRED_PCI_NONNULL.load(Ordering::Acquire),
            1,
            "PTP_CALLBACK_INSTANCE must be non-null inside threadpool callback"
        );
        assert_eq!(
            TP_DEFERRED_RC_INSIDE_CB.load(Ordering::Acquire),
            2,
            "ref_count must remain unchanged while callback is still running"
        );
        assert_eq!(
            final_rc, 1,
            "ref_count must be decremented after threadpool callback returns"
        );
    }

    #[test]
    fn iocp_move_file_w_ex_replace_and_copy_file_w_work_on_real_files() {
        use crate::platform::syscall::{O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, sys_mkdirat, sys_openat, sys_read, sys_write};
        use crate::runtime::thread::ThreadContext;
        use crate::win64_api::win64_get_last_error;

        struct MoveTestGsGuard(ThreadContext);
        impl Drop for MoveTestGsGuard {
            fn drop(&mut self) {
                self.0.clear_host_context_ptr();
                self.0.reset_gs();
            }
        }
        let Ok(ctx) = ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) else {
            panic!("failed to allocate ThreadContext");
        };
        let mut gs_guard = MoveTestGsGuard(ctx);
        let self_ptr = core::ptr::from_mut(&mut gs_guard.0);
        gs_guard.0.set_host_context_ptr(self_ptr);
        assert_eq!(gs_guard.0.install_gs(), Ok(()));

        let Some(move_w_va) =
            crate::kernel32_wave3a::resolve_kernel32_wave3a_symbol("MoveFileW")
        else {
            panic!("MoveFileW must resolve");
        };
        let Some(move_ex_va) =
            crate::kernel32_wave3a::resolve_kernel32_wave3a_symbol("MoveFileExW")
        else {
            panic!("MoveFileExW must resolve");
        };
        let Some(replace_va) =
            crate::kernel32_wave3a::resolve_kernel32_wave3a_symbol("ReplaceFileW")
        else {
            panic!("ReplaceFileW must resolve");
        };
        let Some(copy_va) =
            crate::kernel32_wave3a::resolve_kernel32_wave3a_symbol("CopyFileW")
        else {
            panic!("CopyFileW must resolve");
        };

        // SAFETY: Keempat alamat berasal dari resolver `kernel32.dll` ber-ABI `extern "win64"`.
        let (move_w, move_ex_w, replace_w, copy_w) = unsafe {
            (
                core::mem::transmute::<*const (), extern "win64" fn(*const u16, *const u16) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(move_w_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u16, *const u16, u32) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(move_ex_va.as_u64()).unwrap_or(0),
                )),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u16, *const u16, *const u16, u32, u64, u64) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(replace_va.as_u64()).unwrap_or(0),
                )),
                core::mem::transmute::<
                    *const (),
                    extern "win64" fn(*const u16, *const u16, i32) -> i32,
                >(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(copy_va.as_u64()).unwrap_or(0),
                )),
            )
        };

        let pid = crate::platform::syscall::sys_getpid();
        let dir = alloc::format!("/tmp/win64_movefile_test_{pid}");
        let mut dir_nul = dir.as_bytes().to_vec();
        dir_nul.push(0);
        let _ = sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o755);

        let write_all = |path: &str, data: &[u8]| {
            let mut nul = path.as_bytes().to_vec();
            nul.push(0);
            let Ok(fd) = sys_openat(
                FileDescriptor::AT_FDCWD,
                &nul,
                O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC,
                0o644,
            ) else {
                panic!("failed to create test file {path}");
            };
            assert_eq!(sys_write(fd, data).ok(), Some(data.len()));
            let _ = sys_close(fd);
        };
        let read_all = |path: &str| -> Vec<u8> {
            let mut nul = path.as_bytes().to_vec();
            nul.push(0);
            let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &nul, O_RDONLY | O_CLOEXEC, 0) else {
                panic!("failed to open test file {path}");
            };
            let mut buf = alloc::vec![0u8; 64];
            let n = sys_read(fd, &mut buf).unwrap_or(0);
            let _ = sys_close(fd);
            buf.truncate(n);
            buf
        };
        let to_w = |path: &str| {
            let mut w = utf8_to_utf16le(path);
            w.push(0);
            w
        };

        let p_a = alloc::format!("{dir}/a.tmp");
        let p_b = alloc::format!("{dir}/b.cache");
        let p_c = alloc::format!("{dir}/c.tmp");
        let p_bak = alloc::format!("{dir}/b.bak");
        let p_copy = alloc::format!("{dir}/b.copy");
        write_all(&p_a, b"first");
        write_all(&p_c, b"second");

        // 1. MoveFileW a.tmp -> b.cache
        assert_eq!(move_w(to_w(&p_a).as_ptr(), to_w(&p_b).as_ptr()), 1, "MoveFileW must succeed");
        assert_eq!(read_all(&p_b), b"first");

        // 2. MoveFileExW without MOVEFILE_REPLACE_EXISTING must fail with ERROR_ALREADY_EXISTS (183)
        assert_eq!(move_ex_w(to_w(&p_c).as_ptr(), to_w(&p_b).as_ptr(), 0), 0);
        assert_eq!(win64_get_last_error(), 183);

        // 3. MoveFileExW with MOVEFILE_REPLACE_EXISTING (0x1) overwrites b.cache
        assert_eq!(move_ex_w(to_w(&p_c).as_ptr(), to_w(&p_b).as_ptr(), 0x1), 1);
        assert_eq!(read_all(&p_b), b"second");

        // 4. CopyFileW fail_if_exists=1 fails with ERROR_FILE_EXISTS (80); fail_if_exists=0 copies
        assert_eq!(copy_w(to_w(&p_b).as_ptr(), to_w(&p_b).as_ptr(), 1), 0);
        assert_eq!(win64_get_last_error(), 80);
        assert_eq!(copy_w(to_w(&p_b).as_ptr(), to_w(&p_copy).as_ptr(), 0), 1);
        assert_eq!(read_all(&p_copy), b"second");

        // 5. ReplaceFileW moves old target -> backup and replacement -> target
        write_all(&p_a, b"third");
        assert_eq!(
            replace_w(
                to_w(&p_b).as_ptr(),
                to_w(&p_a).as_ptr(),
                to_w(&p_bak).as_ptr(),
                0,
                0,
                0,
            ),
            1
        );
        assert_eq!(read_all(&p_b), b"third");
        assert_eq!(read_all(&p_bak), b"second");

        // Cleanup
        for p in [&p_a, &p_b, &p_c, &p_bak, &p_copy] {
            let mut nul = p.as_bytes().to_vec();
            nul.push(0);
            let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &nul, 0);
        }
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &dir_nul, 0x200);
        drop(gs_guard);
    }
}
