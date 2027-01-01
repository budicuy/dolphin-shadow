// Copyright (c) budicuy by dolphin developer 2026
//! Waitable timer, timer queue, `QueueUserWorkItem`, `SignalObjectAndWait`, dan `InitOnceExecuteOnce`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{
    Handle, WAIT_FAILED, WAIT_OBJECT_0, Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId, NtSyncWaitOutcome,
};

use super::*;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::FileDescriptor;
use crate::runtime::thread::GuestThreadStart;

// --- Threadpool, TimerQueue, WaitableTimer, Sync (11 simbol) ---

pub(super) extern "win64" fn k32_create_timer_queue() -> u64 {
    let id = NEXT_TIMER_QUEUE_ID.fetch_add(1, Ordering::Relaxed);
    let handle = TIMER_QUEUE_TAG | id;
    trace_named_call("kernel32.dll", "CreateTimerQueue", handle);
    handle
}

pub(super) extern "win64" fn k32_create_timer_queue_timer(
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
    {
        let fs_base: u64;
        // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
        unsafe {
            core::arch::asm!("rdfsbase {}", out(reg) fs_base, options(nomem, nostack, preserves_flags));
        }
        // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
        let tc = unsafe {
            core::ptr::with_exposed_provenance::<u64>(usize::try_from(fs_base - 0xe8).unwrap_or(0))
                .read_unaligned()
        };
        if tc == 0 {
            let tid = crate::platform::syscall::sys_gettid();
            let mut b = [0u8; 96];
            let msg = b"[TIMER-TC0] CreateTimerQueueTimer sees fs[-0xe8]==0!\n";
            b[..msg.len()].copy_from_slice(msg);
            let _ = tid;
            let _ = crate::platform::syscall::sys_write(
                crate::platform::syscall::FileDescriptor::from_raw(2),
                &b[..msg.len()],
            );
        }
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

pub(super) extern "win64" fn k32_change_timer_queue_timer(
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

pub(super) extern "win64" fn k32_delete_timer_queue_timer(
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

pub(super) extern "win64" fn k32_wait_for_threadpool_timer_callbacks(pti: u64, cancel_pending: i32) {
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

pub(super) extern "win64" fn k32_unregister_wait(wait_handle: u64) -> i32 {
    k32_unregister_wait_ex(wait_handle, 0)
}

pub(super) extern "win64" fn k32_unregister_wait_ex(wait_handle: u64, completion_event: u64) -> i32 {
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

pub(super) extern "win64" fn k32_queue_user_work_item(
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

pub(super) extern "win64" fn k32_create_waitable_timer_w(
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

pub(super) struct WaitableTimerShared {
    pub(super) handle: u64,
    pub(super) timer_id: NtSyncObjectId,
    pub(super) generation: AtomicU32,
    pub(super) stop: FutexLock<Option<Arc<OwnedNtSyncFd>>>,
}

pub(super) static WAITABLE_TIMERS: FutexLock<Vec<Arc<WaitableTimerShared>>> = FutexLock::new(Vec::new());
pub(super) static ACTIVE_WAITABLE_TIMER_COUNT: core::sync::atomic::AtomicUsize =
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

pub(super) struct WaitableTimerDispatch {
    pub(super) shared: Arc<WaitableTimerShared>,
    pub(super) stop_event: Arc<OwnedNtSyncFd>,
    pub(super) device_fd: FileDescriptor,
    pub(super) due_ms: u32,
    pub(super) period_ms: u32,
    pub(super) gen_id: u32,
    pub(super) already_signaled_due: bool,
}

// SAFETY: `WaitableTimerDispatch` dikirim eksklusif sekali ke worker thread baru.
unsafe impl Send for WaitableTimerDispatch {}

pub(super) fn signal_waitable_timer_if_alive(timer_handle: u64, timer_id: NtSyncObjectId) -> bool {
    with_runtime(|state| match state.handles.get(Handle(timer_handle)) {
        Some(HandleEntry::NtSyncEvent(id)) if id == timer_id => {
            state.ntsync.set_event(id).is_ok()
        }
        _ => false,
    })
    .unwrap_or(false)
}

pub(super) extern "win64" fn waitable_timer_worker(raw: *mut u8) -> u32 {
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

pub(super) extern "win64" fn k32_signal_object_and_wait(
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

pub(super) extern "win64" fn k32_init_once_execute_once(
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

