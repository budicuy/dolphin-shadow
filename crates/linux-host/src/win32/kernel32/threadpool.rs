// Copyright (c) budicuy by dolphin developer 2026
//! Threadpool (`PTP_WORK`, `PTP_TIMER`, `PTP_WAIT`) dan worker timer berbasis NTSync.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use windows_runtime::core::nt_types::{
    Handle, WAIT_OBJECT_0, WAIT_TIMEOUT, WaitMode, Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitMultipleOutcome, NtSyncWaitOutcome,
};

use super::*;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::FileDescriptor;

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

pub(super) const TP_CALLBACK_INSTANCE_MAGIC: u64 = 0x5450_4349_4E53_5431;

/// TpCallbackInstance - Konteks per-invokasi `TP_CALLBACK_INSTANCE` untuk aksi tertunda saat callback selesai.
#[repr(C)]
pub(super) struct TpCallbackInstance {
    pub(super) magic: u64,
    pub(super) deferred_free_library: u64,
}

impl TpCallbackInstance {
    pub(super) fn new() -> Self {
        Self {
            magic: TP_CALLBACK_INSTANCE_MAGIC,
            deferred_free_library: 0,
        }
    }

    pub(super) fn as_pci(&mut self) -> u64 {
        u64::try_from(core::ptr::from_mut(self).addr()).unwrap_or(0)
    }

    pub(super) fn finish(self) {
        if self.deferred_free_library != 0 {
            let _ = win64_free_library(self.deferred_free_library);
        }
    }
}

pub(super) struct TpWorkDispatch {
    pub(super) callback: TpWorkCallbackFn,
    pub(super) context_addr: usize,
    pub(super) work_id: u64,
}

pub(super) extern "win64" fn tp_work_worker(raw: *mut u8) -> u32 {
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

pub(super) struct TpTimerDispatch {
    pub(super) shared: Arc<TpTimerShared>,
    pub(super) stop_event: Arc<OwnedNtSyncFd>,
    pub(super) device_fd: FileDescriptor,
    pub(super) due_ms: u32,
    pub(super) period_ms: u32,
    pub(super) gen_id: u32,
}

// SAFETY: `TpTimerDispatch` dikirim satu kali secara eksklusif ke thread worker baru.
unsafe impl Send for TpTimerDispatch {}

impl Drop for TpTimerDispatch {
    fn drop(&mut self) {
        self.shared.tracker.end_worker();
    }
}

pub(super) extern "win64" fn tp_timer_worker(raw: *mut u8) -> u32 {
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

pub(super) struct TpWaitDispatch {
    pub(super) shared: Arc<TpWaitShared>,
    pub(super) stop_event: Arc<OwnedNtSyncFd>,
    pub(super) device_fd: FileDescriptor,
    pub(super) target_obj: OwnedNtSyncFd,
    pub(super) timeout_ms: u32,
    pub(super) execute_once: bool,
    pub(super) gen_id: u32,
}

// SAFETY: `TpWaitDispatch` dikirim satu kali secara eksklusif ke thread worker baru.
unsafe impl Send for TpWaitDispatch {}

impl Drop for TpWaitDispatch {
    fn drop(&mut self) {
        self.shared.tracker.end_worker();
    }
}

pub(super) extern "win64" fn tp_wait_worker(raw: *mut u8) -> u32 {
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

pub(super) fn filetime_timeout_to_ms(pft: *const i64) -> u32 {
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

pub(super) struct TimerWorkerArgs {
    pub(super) callback: WaitOrTimerCallbackFn,
    pub(super) param: *mut u8,
    pub(super) device_fd: FileDescriptor,
    pub(super) shared: Arc<TimerShared>,
}

// SAFETY: `TimerWorkerArgs` dikirim satu kali secara eksklusif ke thread worker baru.
unsafe impl Send for TimerWorkerArgs {}

pub(super) extern "win64" fn timer_worker_entry(raw_args: *mut u8) -> u32 {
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

