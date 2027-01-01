// Copyright (c) budicuy by dolphin developer 2026
//! I/O Completion Port (`IocpTable`) dan asosiasi overlapped berbasis `/dev/ntsync`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::sync::iocp_types::{CompletionPacket, CompletionQueue, IocpId};
use windows_runtime::core::nt_types::{
    Handle, WAIT_TIMEOUT, Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId, NtSyncWaitOutcome,
};

use super::*;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{
    FileDescriptor, sys_close,
    sys_clock_gettime_monotonic_ns,
};

pub(super) const TIMER_QUEUE_TAG: u64 = 0x5451_0000_0000_0000;
pub(super) const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
pub(super) const MOVEFILE_COPY_ALLOWED: u32 = 0x0000_0002;
pub(super) const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;
pub(super) const MAX_ANSI_PATH_BYTES: usize = 4096;

/// WaitOrTimerCallbackFn - Signature `WAITORTIMERCALLBACK` Win64.
pub(super) type WaitOrTimerCallbackFn = extern "win64" fn(*mut u8, u8);
/// InitOnceCallbackFn - Signature `PINIT_ONCE_FN` Win64.
pub(super) type InitOnceCallbackFn = extern "win64" fn(*mut u64, *mut u8, *mut *mut u8) -> i32;

/// Record internal satu I/O Completion Port beserta event manual-reset `/dev/ntsync`.
pub(super) struct IocpRecord {
    pub(super) id: IocpId,
    pub(super) event_id: NtSyncObjectId,
    pub(super) queue: CompletionQueue,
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

pub(super) struct TimerShared {
    pub(super) id: u64,
    pub(super) cancelled: AtomicBool,
    pub(super) stop_event: NtSyncObjectId,
    pub(super) due_time_ms: AtomicU32,
    pub(super) period_ms: AtomicU32,
}

impl Drop for TimerShared {
    fn drop(&mut self) {
        if let Ok(raw) = i32::try_from(self.stop_event.0) {
            let _ = sys_close(FileDescriptor::from_raw(raw));
        }
    }
}

pub(super) static NEXT_TIMER_QUEUE_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_TIMER_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_TP_OBJECT_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static TIMER_RECORDS: FutexLock<Vec<Arc<TimerShared>>> = FutexLock::new(Vec::new());
pub(super) static IOCP_FILE_ASSOCS: FutexLock<Vec<(u64, u64, u64)>> = FutexLock::new(Vec::new());
pub(super) static IOCP_OVERLAPPED_ERRORS: FutexLock<Vec<(u64, u32)>> = FutexLock::new(Vec::new());

/// Signature callback Threadpool Work (`PTP_WORK_CALLBACK`).
pub(crate) type TpWorkCallbackFn = extern "win64" fn(u64, *mut u8, u64);
/// Signature callback Threadpool Timer (`PTP_TIMER_CALLBACK`).
pub(crate) type TpTimerCallbackFn = extern "win64" fn(u64, *mut u8, u64);
/// Signature callback Threadpool Wait (`PTP_WAIT_CALLBACK`).
pub(crate) type TpWaitCallbackFn = extern "win64" fn(u64, *mut u8, u64, u32);

pub(super) struct OwnedNtSyncFd(pub(super) NtSyncObjectId);

impl Drop for OwnedNtSyncFd {
    fn drop(&mut self) {
        if let Ok(raw) = i32::try_from(self.0.0) {
            let _ = sys_close(FileDescriptor::from_raw(raw));
        }
    }
}

pub(super) fn dup_ntsync_object(obj: NtSyncObjectId) -> Option<OwnedNtSyncFd> {
    let raw = i32::try_from(obj.0).ok()?;
    let dup_fd = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(raw)).ok()?;
    let dup_id = u32::try_from(dup_fd.as_raw()).ok()?;
    Some(OwnedNtSyncFd(NtSyncObjectId(dup_id)))
}

pub(super) struct WorkerIdleTracker {
    pub(super) active_workers: AtomicU32,
    pub(super) lock: FutexLock<()>,
    pub(super) idle_event: OwnedNtSyncFd,
}

impl WorkerIdleTracker {
    pub(super) fn new(idle_event: NtSyncObjectId) -> Self {
        Self {
            active_workers: AtomicU32::new(0),
            lock: FutexLock::new(()),
            idle_event: OwnedNtSyncFd(idle_event),
        }
    }

    pub(super) fn begin_worker(&self) {
        let _g = self.lock.lock();
        if self.active_workers.fetch_add(1, Ordering::AcqRel) == 0 {
            let _ = LinuxNtSyncDevice::reset_event_raw(self.idle_event.0);
        }
    }

    pub(super) fn end_worker(&self) {
        let _g = self.lock.lock();
        if self.active_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = LinuxNtSyncDevice::set_event_raw(self.idle_event.0);
        }
    }

    pub(super) fn wait_until_idle(&self) {
        if self.active_workers.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(device_fd) = with_runtime(|state| state.ntsync.device_fd()) {
            let _ = LinuxNtSyncDevice::wait_single_raw(device_fd, self.idle_event.0, INFINITE);
        }
    }
}

pub(super) struct TpWorkRecord {
    pub(super) id: u64,
    pub(super) callback: TpWorkCallbackFn,
    pub(super) context_addr: usize,
}

pub(super) struct TpTimerShared {
    pub(super) id: u64,
    pub(super) callback: TpTimerCallbackFn,
    pub(super) context_addr: usize,
    pub(super) active_stop: FutexLock<Option<Arc<OwnedNtSyncFd>>>,
    pub(super) tracker: WorkerIdleTracker,
    pub(super) cancelled: AtomicBool,
    pub(super) generation: AtomicU32,
}

impl TpTimerShared {
    pub(super) fn signal_active_stop(&self, replacement: Option<Arc<OwnedNtSyncFd>>) {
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
pub(super) enum WaitCallbackKind {
    TpWait(TpWaitCallbackFn),
    LegacyWait(WaitOrTimerCallbackFn),
}

pub(super) struct TpWaitShared {
    pub(super) id: u64,
    pub(super) kind: WaitCallbackKind,
    pub(super) context_addr: usize,
    pub(super) active_stop: FutexLock<Option<Arc<OwnedNtSyncFd>>>,
    pub(super) tracker: WorkerIdleTracker,
    pub(super) cancelled: AtomicBool,
    pub(super) generation: AtomicU32,
}

impl TpWaitShared {
    pub(super) fn signal_active_stop(&self, replacement: Option<Arc<OwnedNtSyncFd>>) {
        let prev = {
            let mut slot = self.active_stop.lock();
            core::mem::replace(&mut *slot, replacement)
        };
        if let Some(ev) = prev {
            let _ = LinuxNtSyncDevice::set_event_raw(ev.0);
        }
    }
}

pub(super) static TP_WORKS: FutexLock<Vec<TpWorkRecord>> = FutexLock::new(Vec::new());
pub(super) static TP_TIMERS: FutexLock<Vec<Arc<TpTimerShared>>> = FutexLock::new(Vec::new());
pub(super) static TP_WAITS: FutexLock<Vec<Arc<TpWaitShared>>> = FutexLock::new(Vec::new());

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

/// notify_iocp_for_overlapped_io_error - Mengirim paket penyelesaian gagal (mis. `ERROR_OPERATION_ABORTED`) ke IOCP.
pub(crate) fn notify_iocp_for_overlapped_io_error(
    file_handle: u64,
    overlapped_addr: u64,
    win32_err: u32,
) {
    let assoc = {
        let guard = IOCP_FILE_ASSOCS.lock();
        guard
            .iter()
            .find(|(fh, _, _)| *fh == file_handle)
            .map(|&(_, port, key)| (port, key))
    };
    if let Some((port_handle, key)) = assoc {
        if overlapped_addr != 0 && win32_err != 0 {
            IOCP_OVERLAPPED_ERRORS.lock().push((overlapped_addr, win32_err));
        }
        let _ = k32_post_queued_completion_status(port_handle, 0, key, overlapped_addr);
    }
}

/// clear_iocp_assoc - Menghapus asosiasi `file_handle` dari tabel IOCP saat `CloseHandle`.
///
/// # Parameters
/// - `file_handle`: Handle berkas yang sedang ditutup.
pub(crate) fn clear_iocp_assoc(file_handle: u64) {
    IOCP_FILE_ASSOCS.lock().retain(|(fh, _, _)| *fh != file_handle);
}

pub(super) extern "win64" fn k32_create_io_completion_port(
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

pub(super) extern "win64" fn k32_post_queued_completion_status(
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

pub(super) extern "win64" fn k32_get_queued_completion_status(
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
                    let err_code = if packet.overlapped_addr != 0 {
                        let mut guard = IOCP_OVERLAPPED_ERRORS.lock();
                        guard
                            .iter()
                            .position(|&(ov, _)| ov == packet.overlapped_addr)
                            .map(|idx| guard.remove(idx).1)
                    } else {
                        None
                    };
                    if let Some(win_err) = err_code {
                        set_current_last_error(win_err);
                        trace_named_call("kernel32.dll", "GetQueuedCompletionStatus", 0);
                        return 0;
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

