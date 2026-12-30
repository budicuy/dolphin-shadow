// Copyright (c) budicuy by dolphin developer 2026
//! Sinkronisasi NTSync (`Event`, `Mutex`, `Semaphore`, `WaitFor*`, `CloseHandle`) serta `CriticalSection`, `SRWLock`, dan `ConditionVariable`.

use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{
    Handle, ThreadId, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WaitMode,
    Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncError, NtSyncObjectId,
    NtSyncWaitMultipleOutcome, NtSyncWaitOutcome,
};

use super::*;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::{
    ConditionVariableLayout, CriticalSectionLayout, LockMode, SrwLockLayout,
};
use crate::platform::syscall::{
    FileDescriptor, sys_close, sys_gettid,
};
use crate::runtime::thread::ThreadControlBlock;

pub(crate) extern "win64" fn win64_create_event_w(
    attrs: *mut u8,
    manual_reset: i32,
    initial_state: i32,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let reset_mode = EventResetMode::from_win32_flag(manual_reset);
    let init_state = InitialEventState::from_win32_flag(initial_state);
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_event(reset_mode, init_state).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncEvent(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateEventW", raw);
    raw
}

pub(crate) fn resolve_waitable_ntsync(state: &RuntimeState, handle: Handle) -> Option<NtSyncObjectId> {
    match state.handles.get(handle)? {
        HandleEntry::NtSyncEvent(id)
        | HandleEntry::NtSyncMutex(id)
        | HandleEntry::NtSyncSemaphore(id) => Some(id),
        HandleEntry::Thread(thread_obj_id) => {
            let cb = state.thread_manager.get(thread_obj_id)?;
            // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
            Some(unsafe { cb.as_ref().done_event() })
        }
        HandleEntry::ChildProcess(proc_id) => state.process_manager.ntsync_event_for(proc_id),
        HandleEntry::NamedPipe(pipe_id) => {
            crate::ipc::named_pipe::waitable_event_for_named_pipe(pipe_id)
        }
        HandleEntry::ConsoleStream(_)
        | HandleEntry::File(_)
        | HandleEntry::FindSearch(_)
        | HandleEntry::FileMapping(_)
        | HandleEntry::VirtualDevice(_)
        | HandleEntry::IoCompletionPort(_)
        | HandleEntry::JobObject(_)
        | HandleEntry::RemoteProcess(_)
        | HandleEntry::RegistryKey(_) => None,
    }
}

/// signal_win32_event - Men-signal handle event Win32 `/dev/ntsync` dari crate runner grafis.
///
/// # Parameters
/// - `handle`: Handle event Win32 aktif.
///
/// # Returns
/// `1` bila event berhasil di-signal, `0` selain itu.
///
/// # Context
/// Aman dipanggil dari thread host (mis. thread pacer WASAPI) selama runtime aktif.
pub fn signal_win32_event(handle: u64) -> i32 {
    win64_set_event(handle)
}

/// dup_win32_event_handle - Menduplikasi handle event Win32 `/dev/ntsync` menjadi handle independen.
///
/// # Parameters
/// - `handle`: Handle event Win32 sumber yang dimiliki guest.
///
/// # Returns
/// `Some(new_handle)` berisi handle event baru dengan FD terduplikasi bila `handle` valid.
///
/// # Context
/// Digunakan oleh pemanggil host (mis. WASAPI event pacer) agar penutupan handle sumber oleh guest
/// tidak menyebabkan reuse FD atau sinyal keliru pada handle lain.
pub fn dup_win32_event_handle(handle: u64) -> Option<u64> {
    with_runtime(|state| {
        let HandleEntry::NtSyncEvent(orig_id) = state.handles.get(Handle(handle))? else {
            return None;
        };
        let raw = i32::try_from(orig_id.0).ok()?;
        let dup_fd = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(raw)).ok()?;
        let new_id = NtSyncObjectId(u32::try_from(dup_fd.as_raw()).ok()?);
        let Some(new_handle) = state.handles.insert(HandleEntry::NtSyncEvent(new_id)) else {
            let _ = sys_close(dup_fd);
            return None;
        };
        Some(new_handle.0)
    })
    .flatten()
}

/// close_win32_event_handle - Menutup handle event Win32 yang sebelumnya diduplikasi oleh host.
///
/// # Parameters
/// - `handle`: Handle event Win32 hasil `dup_win32_event_handle`.
///
/// # Context
/// No-op bila `handle == 0`.
pub fn close_win32_event_handle(handle: u64) {
    if handle != 0 {
        let _ = win64_close_handle(handle);
    }
}

pub(crate) extern "win64" fn win64_set_event(handle: u64) -> i32 {
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncEvent(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SetEvent", 0);
        return 0;
    };
    let ok = if LinuxNtSyncDevice::set_event_raw(object_id).is_ok() {
        1
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    };
    trace_named_call("kernel32.dll", "SetEvent", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(crate) extern "win64" fn win64_reset_event(handle: u64) -> i32 {
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncEvent(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ResetEvent", 0);
        return 0;
    };
    let ok = if LinuxNtSyncDevice::reset_event_raw(object_id).is_ok() {
        1
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    };
    trace_named_call("kernel32.dll", "ResetEvent", u64::try_from(ok).unwrap_or(0));
    ok
}

/// win64_wait_for_single_object - Menunggu satu objek waitable (`/dev/ntsync`) dengan batas waktu milidetik.
///
/// # Parameters
/// - `handle`: Handle Win32 objek waitable (event, mutex, semaphore, thread, proses, timer).
/// - `timeout_ms`: Batas waktu tunggu dalam milidetik (`0xFFFF_FFFF` = `INFINITE`).
///
/// # Returns
/// `WAIT_OBJECT_0` (`0`), `WAIT_TIMEOUT` (`0x102`), atau `WAIT_FAILED` (`0xFFFF_FFFF`).
pub extern "win64" fn win64_wait_for_single_object(handle: u64, timeout_ms: u32) -> u32 {
    let Some((device_fd, object_id)) = with_runtime(|state| {
        let obj = resolve_waitable_ntsync(state, Handle(handle))?;
        Some((state.ntsync.device_fd(), obj))
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call(
            "kernel32.dll",
            "WaitForSingleObject",
            u64::from(WAIT_FAILED),
        );
        return WAIT_FAILED;
    };
    // Lock dilepas sebelum masuk blocking wait `/dev/ntsync` agar worker thread bebas memanggil `SetEvent`/`Release*`.
    let outcome = match LinuxNtSyncDevice::wait_single_raw(device_fd, object_id, timeout_ms) {
        Ok(NtSyncWaitOutcome::Signaled) => WAIT_OBJECT_0,
        Ok(NtSyncWaitOutcome::TimedOut) => WAIT_TIMEOUT,
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            WAIT_FAILED
        }
    };
    trace_named_call("kernel32.dll", "WaitForSingleObject", u64::from(outcome));
    outcome
}

pub(crate) extern "win64" fn win64_close_handle(handle: u64) -> i32 {
    if let Some(ok) = crate::runtime::hid_hook::close_hid_handle(handle) {
        trace_named_call("kernel32.dll", "CloseHandle", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let outcome = with_runtime(|state| state.close_handle_inner(Handle(handle)));
    let close_out = match outcome {
        Some(out) => {
            if out.ok == 1 {
                set_current_last_error(Win32Error::ERROR_SUCCESS.0);
            } else {
                set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            }
            out
        }
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            CloseOutcome::simple(0)
        }
    };
    let ok = close_out.ok;
    if let Some(stop) = close_out.timer_stop {
        // Bangunkan worker `SetWaitableTimer` di luar `FutexLock` runtime.
        super::signal_waitable_timer_stop(stop);
    }
    if let Some(job_id) = close_out.job_ref {
        // Lepas job (termasuk SIGTERM/poll/SIGKILL hingga 200 ms) di luar `FutexLock` runtime.
        crate::runtime::job_object::release_job_object(job_id);
    }
    if let Some(pipe_id) = close_out.pipe_ref {
        // Lepas pipe & tunggu worker `async_accept_worker` di luar `FutexLock` runtime agar bebas deadlock.
        crate::ipc::named_pipe::release_named_pipe(pipe_id);
    }
    if let Some(cb) = close_out.thread_ref {
        // Lepas referensi handle di luar `FutexLock` agar tidak deadlock bila ini referensi terakhir.
        // SAFETY: `HandleTable` memegang satu referensi `retain()` untuk entri ini.
        unsafe { ThreadControlBlock::release_raw(cb, true) };
    }
    trace_named_call("kernel32.dll", "CloseHandle", u64::try_from(ok).unwrap_or(0));
    ok
}

// --- Wave 1A Handlers: Modul & DLL ---

pub(super) fn load_library_by_str(name: &str, api_name: &str) -> u64 {
    let outcome = with_current_thread(|ctx| {
        with_runtime(|state| {
            let res = state.module_loader.load_library_deferred(name, ctx);
            state.propagate_pending_static_tls();
            res
        })
    })
    .flatten();
    match outcome {
        Some(Ok((handle, pending))) => {
            trace_named_call("kernel32.dll", api_name, handle.0);
            crate::runtime::module_loader::execute_pending_callbacks(&pending);
            handle.0
        }
        _ => {
            emit_load_miss(name);
            set_current_last_error(ERROR_MOD_NOT_FOUND);
            trace_named_call("kernel32.dll", api_name, 0);
            0
        }
    }
}


// --- Wave 1B Handlers: NTSync Lengkap & ANSI ---

pub(super) extern "win64" fn win64_create_event_a(
    attrs: *mut u8,
    manual_reset: i32,
    initial_state: i32,
    _name: *const u8,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let reset_mode = EventResetMode::from_win32_flag(manual_reset);
    let init_state = InitialEventState::from_win32_flag(initial_state);
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_event(reset_mode, init_state).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncEvent(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateEventA", raw);
    raw
}

pub(super) extern "win64" fn win64_create_mutex_w(
    attrs: *mut u8,
    initial_owner: i32,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let owner = if initial_owner != 0 {
        Some(ThreadId(sys_gettid()))
    } else {
        None
    };
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_mutex(owner).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncMutex(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateMutexW", raw);
    raw
}

pub(crate) extern "win64" fn win64_release_mutex(handle: u64) -> i32 {
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncMutex(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ReleaseMutex", 0);
        return 0;
    };
    let ok = match LinuxNtSyncDevice::release_mutex_raw(object_id, ThreadId(sys_gettid())) {
        Ok(_) => 1,
        Err(NtSyncError::NotOwner) => {
            set_current_last_error(ERROR_NOT_OWNER);
            0
        }
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "ReleaseMutex", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) fn create_semaphore_common(
    initial_count: i32,
    max_count: i32,
    inheritable: bool,
    api_name: &str,
) -> u64 {
    if initial_count < 0 || max_count <= 0 || initial_count > max_count {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", api_name, 0);
        return 0;
    }
    let (Ok(init_u32), Ok(max_u32)) = (u32::try_from(initial_count), u32::try_from(max_count))
    else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", api_name, 0);
        return 0;
    };
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_semaphore(init_u32, max_u32).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncSemaphore(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", api_name, raw);
    raw
}

pub(super) extern "win64" fn win64_create_semaphore_a(
    attrs: *mut u8,
    initial_count: i32,
    max_count: i32,
    _name: *const u8,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    create_semaphore_common(initial_count, max_count, inheritable, "CreateSemaphoreA")
}

pub(super) extern "win64" fn win64_create_semaphore_w(
    attrs: *mut u8,
    initial_count: i32,
    max_count: i32,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    create_semaphore_common(initial_count, max_count, inheritable, "CreateSemaphoreW")
}

pub(crate) extern "win64" fn win64_release_semaphore(
    handle: u64,
    release_count: i32,
    previous_count_out: *mut i32,
) -> i32 {
    if release_count <= 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
        return 0;
    }
    let Ok(rel_u32) = u32::try_from(release_count) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
        return 0;
    };
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncSemaphore(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
        return 0;
    };
    let ok = match LinuxNtSyncDevice::release_semaphore_raw(object_id, rel_u32) {
        Ok(prev) => {
            if !previous_count_out.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `previous_count_out` writable bila non-null.
                unsafe { previous_count_out.write(i32::try_from(prev).unwrap_or(i32::MAX)) };
            }
            1
        }
        Err(NtSyncError::MaxCountExceeded) => {
            set_current_last_error(ERROR_TOO_MANY_POSTS);
            0
        }
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    };
    trace_named_call(
        "kernel32.dll",
        "ReleaseSemaphore",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_wait_for_multiple_objects(
    count: u32,
    handles_ptr: *const u64,
    wait_all: i32,
    timeout_ms: u32,
) -> u32 {
    let Ok(count_usize) = usize::try_from(count) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return WAIT_FAILED;
    };
    if count_usize == 0 || count_usize > MAXIMUM_WAIT_OBJECTS || handles_ptr.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call(
            "kernel32.dll",
            "WaitForMultipleObjects",
            u64::from(WAIT_FAILED),
        );
        return WAIT_FAILED;
    }
    // SAFETY: Pemanggil Win64 menjamin `handles_ptr` memuat `count` elemen `HANDLE` valid.
    let raw_handles = unsafe { core::slice::from_raw_parts(handles_ptr, count_usize) };
    let mode = WaitMode::from_win32_flag(wait_all);
    let extracted = with_runtime(|state| {
        let mut ids: SmallVec<[NtSyncObjectId; 64]> = SmallVec::new();
        for &raw in raw_handles {
            let obj_id = resolve_waitable_ntsync(state, Handle(raw))?;
            ids.push(obj_id);
        }
        Some((state.ntsync.device_fd(), ids))
    })
    .flatten();
    let Some((device_fd, ids)) = extracted else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call(
            "kernel32.dll",
            "WaitForMultipleObjects",
            u64::from(WAIT_FAILED),
        );
        return WAIT_FAILED;
    };
    // Lock sudah dilepas sebelum masuk blocking wait `/dev/ntsync`.
    let outcome = match LinuxNtSyncDevice::wait_multiple_raw(device_fd, &ids, mode, timeout_ms) {
        Ok(NtSyncWaitMultipleOutcome::Signaled(idx)) => WAIT_OBJECT_0.saturating_add(idx),
        Ok(NtSyncWaitMultipleOutcome::TimedOut) => WAIT_TIMEOUT,
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            WAIT_FAILED
        }
    };
    trace_named_call(
        "kernel32.dll",
        "WaitForMultipleObjects",
        u64::from(outcome),
    );
    outcome
}

// --- Wave 1B Handlers: Primitif Futex (`CriticalSection`, `SRWLock`, `ConditionVariable`) ---

pub(crate) extern "win64" fn win64_initialize_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    unsafe { CriticalSectionLayout::initialize(cs) };
    trace_named_call("kernel32.dll", "InitializeCriticalSection", 0);
}

pub(super) extern "win64" fn win64_enter_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` menunjuk `CRITICAL_SECTION` aktif.
    unsafe { CriticalSectionLayout::enter(cs) };
    trace_named_call("kernel32.dll", "EnterCriticalSection", 0);
}

pub(super) extern "win64" fn win64_leave_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` menunjuk `CRITICAL_SECTION` aktif.
    unsafe { CriticalSectionLayout::leave(cs) };
    trace_named_call("kernel32.dll", "LeaveCriticalSection", 0);
}

pub(super) extern "win64" fn win64_delete_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin tidak ada thread lain mengakses `cs`.
    unsafe { CriticalSectionLayout::delete(cs) };
    trace_named_call("kernel32.dll", "DeleteCriticalSection", 0);
}

pub(super) extern "win64" fn win64_initialize_srw_lock(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` valid 8 byte.
    unsafe { SrwLockLayout::initialize(srw) };
    trace_named_call("kernel32.dll", "InitializeSRWLock", 0);
}

pub(super) extern "win64" fn win64_acquire_srw_lock_exclusive(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` menunjuk `SRWLOCK` aktif.
    unsafe { SrwLockLayout::acquire_exclusive(srw) };
    trace_named_call("kernel32.dll", "AcquireSRWLockExclusive", 0);
}

pub(super) extern "win64" fn win64_release_srw_lock_exclusive(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` sedang dikunci eksklusif.
    unsafe { SrwLockLayout::release_exclusive(srw) };
    trace_named_call("kernel32.dll", "ReleaseSRWLockExclusive", 0);
}

pub(super) extern "win64" fn win64_acquire_srw_lock_shared(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` menunjuk `SRWLOCK` aktif.
    unsafe { SrwLockLayout::acquire_shared(srw) };
    trace_named_call("kernel32.dll", "AcquireSRWLockShared", 0);
}

pub(super) extern "win64" fn win64_release_srw_lock_shared(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` sedang dikunci shared.
    unsafe { SrwLockLayout::release_shared(srw) };
    trace_named_call("kernel32.dll", "ReleaseSRWLockShared", 0);
}

pub(super) extern "win64" fn win64_initialize_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` valid 8 byte.
    unsafe { ConditionVariableLayout::initialize(cv) };
    trace_named_call("kernel32.dll", "InitializeConditionVariable", 0);
}

pub(super) extern "win64" fn win64_sleep_condition_variable_srw(
    cv: *mut ConditionVariableLayout,
    srw: *mut SrwLockLayout,
    timeout_ms: u32,
    flags: u32,
) -> i32 {
    let mode = if (flags & CONDITION_VARIABLE_LOCKMODE_SHARED) != 0 {
        LockMode::Shared
    } else {
        LockMode::Exclusive
    };
    // SAFETY: Pemanggil Win64 menjamin `cv` dan `srw` aktif serta `srw` sedang dipegang sesuai `mode`.
    let woken = unsafe { ConditionVariableLayout::sleep_srw(cv, srw, timeout_ms, mode) };
    if !woken {
        set_current_last_error(ERROR_TIMEOUT);
    }
    let ok = i32::from(woken);
    trace_named_call(
        "kernel32.dll",
        "SleepConditionVariableSRW",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_wake_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` menunjuk `CONDITION_VARIABLE` aktif.
    unsafe { ConditionVariableLayout::wake_one(cv) };
    trace_named_call("kernel32.dll", "WakeConditionVariable", 0);
}

pub(super) extern "win64" fn win64_wake_all_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` menunjuk `CONDITION_VARIABLE` aktif.
    unsafe { ConditionVariableLayout::wake_all(cv) };
    trace_named_call("kernel32.dll", "WakeAllConditionVariable", 0);
}

