// Copyright (c) budicuy by dolphin developer 2026
//! Sinkronisasi NTSync (`Event`, `Mutex`, `Semaphore`, `WaitFor*`, `CloseHandle`) serta `CriticalSection`, `SRWLock`, dan `ConditionVariable`.

extern crate alloc;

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
use crate::platform::syscall::{
    FileDescriptor, sys_close, sys_gettid,
};
use crate::runtime::thread::ThreadControlBlock;

pub(crate) extern "win64" fn win64_create_event_w(
    attrs: *mut u8,
    manual_reset: i32,
    initial_state: i32,
    name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let name_buf = (!name.is_null()).then(|| read_wide_c_str(name)).flatten();
    if let Some(name_str) = name_buf
        .as_ref()
        .and_then(|b| core::str::from_utf8(b).ok())
        .filter(|s| !s.is_empty())
        && let Some((sync_id, existed)) =
            crate::ipc::shared_sync::create_shared_event(name_str, manual_reset != 0, initial_state != 0)
    {
        let raw = with_runtime(|state| {
            state
                .handles
                .insert_with_inherit(HandleEntry::SharedEvent(sync_id), inheritable)
                .map(|h| h.0)
        })
        .flatten();
        if let Some(h) = raw {
            set_current_last_error(if existed { 183 } else { 0 });
            trace_named_call("kernel32.dll", "CreateEventW", h);
            return h;
        }
        crate::ipc::shared_sync::close_shared_sync(sync_id);
    }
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
        | HandleEntry::RegistryKey(_)
        | HandleEntry::SharedEvent(_)
        | HandleEntry::SharedMutex(_)
        | HandleEntry::SharedSemaphore(_) => None,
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

static OPEN_VIRTUAL_DEVICES: crate::runtime::sync_primitives::FutexLock<
    alloc::vec::Vec<(u64, smallvec::SmallVec<[u8; 64]>)>,
> = crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());

pub(super) fn track_open_virtual_device(handle: u64, dev_name: &str) {
    let mut name = smallvec::SmallVec::<[u8; 64]>::new();
    name.extend_from_slice(dev_name.as_bytes());
    let mut guard = OPEN_VIRTUAL_DEVICES.lock();
    if !guard.iter().any(|(h, _)| *h == handle) {
        guard.push((handle, name));
    }
}

pub(super) fn untrack_open_virtual_device(handle: u64) {
    let mut guard = OPEN_VIRTUAL_DEVICES.lock();
    guard.retain(|(h, _)| *h != handle);
}

/// close_all_open_virtual_devices_on_exit - Menutup seluruh handle perangkat virtual terbuka saat proses keluar.
pub(super) fn close_all_open_virtual_devices_on_exit() {
    let items = {
        let mut guard = OPEN_VIRTUAL_DEVICES.lock();
        core::mem::take(&mut *guard)
    };
    let pid = u64::from(crate::platform::syscall::sys_getpid());
    for (handle, dev_buf) in items {
        if let Ok(dev_name) = core::str::from_utf8(&dev_buf) {
            let file_key = (pid << 32) | (handle & 0xFFFF_FFFF);
            let _ = crate::ipc::driver_ipc::send_driver_irp(
                dev_name,
                crate::ipc::driver_ipc::IRP_MJ_CLEANUP,
                0,
                file_key,
                &[],
                &mut [],
            );
            let _ = crate::ipc::driver_ipc::send_driver_irp(
                dev_name,
                crate::ipc::driver_ipc::IRP_MJ_CLOSE,
                0,
                file_key,
                &[],
                &mut [],
            );
        }
    }
}

pub(crate) extern "win64" fn win64_set_event(handle: u64) -> i32 {
    let kind = with_runtime(|state| state.handles.get(Handle(handle))).flatten();
    let ok = match kind {
        Some(HandleEntry::NtSyncEvent(id)) => {
            if LinuxNtSyncDevice::set_event_raw(id).is_ok() {
                1
            } else {
                set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                0
            }
        }
        Some(HandleEntry::SharedEvent(id)) => {
            if is_loader_trace_enabled() {
                let pid = crate::platform::syscall::sys_getpid();
                let mut msg = SmallVec::<[u8; 96]>::new();
                let _ = core::fmt::Write::write_fmt(
                    &mut StackFmtBuf(&mut msg),
                    format_args!("[SYNC pid={pid}] SetEvent(h=0x{handle:x})\n"),
                );
                let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
            }
            if crate::ipc::shared_sync::set_shared_event(id) {
                1
            } else {
                set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                0
            }
        }
        _ => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    };
    crate::runtime::state::trace_hot_call("kernel32.dll", "SetEvent", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(crate) extern "win64" fn win64_reset_event(handle: u64) -> i32 {
    let kind = with_runtime(|state| state.handles.get(Handle(handle))).flatten();
    let ok = match kind {
        Some(HandleEntry::NtSyncEvent(id)) => {
            if LinuxNtSyncDevice::reset_event_raw(id).is_ok() {
                1
            } else {
                set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                0
            }
        }
        Some(HandleEntry::SharedEvent(id))
            if crate::ipc::shared_sync::reset_shared_event(id) =>
        {
            1
        }
        Some(HandleEntry::SharedEvent(_)) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
        _ => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    };
    crate::runtime::state::trace_hot_call("kernel32.dll", "ResetEvent", u64::try_from(ok).unwrap_or(0));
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
    let kind = with_runtime(|state| state.handles.get(Handle(handle))).flatten();
    if let Some(HandleEntry::SharedEvent(id)) = kind {
        let outcome = crate::ipc::shared_sync::wait_shared_event(id, timeout_ms);
        if is_loader_trace_enabled() {
            let pid = crate::platform::syscall::sys_getpid();
            let mut msg = SmallVec::<[u8; 96]>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut StackFmtBuf(&mut msg),
                format_args!("[SYNC pid={pid}] WaitEvent(h=0x{handle:x}, timeout={timeout_ms}) -> 0x{outcome:x}\n"),
            );
            let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_slice());
        }
        crate::runtime::state::trace_hot_call("kernel32.dll", "WaitForSingleObject", u64::from(outcome));
        return outcome;
    }
    if let Some(HandleEntry::SharedMutex(id)) = kind {
        let outcome = crate::ipc::shared_sync::wait_shared_mutex(id, timeout_ms);
        crate::runtime::state::trace_hot_call("kernel32.dll", "WaitForSingleObject", u64::from(outcome));
        return outcome;
    }
    if let Some(HandleEntry::SharedSemaphore(id)) = kind {
        let outcome = crate::ipc::shared_sync::wait_shared_semaphore(id, timeout_ms);
        crate::runtime::state::trace_hot_call("kernel32.dll", "WaitForSingleObject", u64::from(outcome));
        return outcome;
    }
    let Some((device_fd, object_id)) = with_runtime(|state| {
        let obj = resolve_waitable_ntsync(state, Handle(handle))?;
        Some((state.ntsync.device_fd(), obj))
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        crate::runtime::state::trace_hot_call(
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
    crate::runtime::state::trace_hot_call("kernel32.dll", "WaitForSingleObject", u64::from(outcome));
    outcome
}

pub(crate) extern "win64" fn win64_close_handle(handle: u64) -> i32 {
    if let Some(ok) = crate::runtime::hid_hook::close_hid_handle(handle) {
        trace_named_call("kernel32.dll", "CloseHandle", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let closing_dev = with_runtime(|state| {
        if let Some(HandleEntry::VirtualDevice(dev_id)) = state.handles.get(Handle(handle)) {
            state.device_namespace.get(dev_id).map(|view| {
                let mut buf = SmallVec::<[u8; 64]>::new();
                buf.extend_from_slice(view.name.as_bytes());
                buf
            })
        } else {
            None
        }
    })
    .flatten();
    if let Some(dev_buf) = closing_dev
        && let Ok(dev_name) = core::str::from_utf8(&dev_buf)
    {
        untrack_open_virtual_device(handle);
        let file_key = (u64::from(crate::platform::syscall::sys_getpid()) << 32)
            | (handle & 0xFFFF_FFFF);
        let _ = crate::ipc::driver_ipc::send_driver_irp(
            dev_name,
            crate::ipc::driver_ipc::IRP_MJ_CLEANUP,
            0,
            file_key,
            &[],
            &mut [],
        );
        let _ = crate::ipc::driver_ipc::send_driver_irp(
            dev_name,
            crate::ipc::driver_ipc::IRP_MJ_CLOSE,
            0,
            file_key,
            &[],
            &mut [],
        );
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
    name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let name_buf = (!name.is_null()).then(|| read_wide_c_str(name)).flatten();
    if let Some(name_str) = name_buf
        .as_ref()
        .and_then(|b| core::str::from_utf8(b).ok())
        .filter(|s| !s.is_empty())
        && let Some((sync_id, existed)) =
            crate::ipc::shared_sync::create_shared_mutex(name_str, initial_owner != 0)
    {
        let raw = with_runtime(|state| {
            state
                .handles
                .insert_with_inherit(HandleEntry::SharedMutex(sync_id), inheritable)
                .map(|h| h.0)
        })
        .flatten();
        if let Some(h) = raw {
            set_current_last_error(if existed { 183 } else { 0 });
            trace_named_call("kernel32.dll", "CreateMutexW", h);
            return h;
        }
        crate::ipc::shared_sync::close_shared_sync(sync_id);
    }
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
        Some(h) => {
            set_current_last_error(0);
            h.0
        }
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateMutexW", raw);
    raw
}

pub(crate) extern "win64" fn win64_open_mutex_w(
    _desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> u64 {
    let Some(name_buf) = (!name.is_null()).then(|| read_wide_c_str(name)).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "OpenMutexW", 0);
        return 0;
    };
    let name_str = core::str::from_utf8(&name_buf).unwrap_or("");
    let Some(sync_id) = (!name_str.is_empty())
        .then(|| crate::ipc::shared_sync::open_shared_mutex(name_str))
        .flatten()
    else {
        set_current_last_error(2); // ERROR_FILE_NOT_FOUND
        trace_named_call("kernel32.dll", "OpenMutexW", 0);
        return 0;
    };
    let handle = with_runtime(|state| {
        state
            .handles
            .insert_with_inherit(HandleEntry::SharedMutex(sync_id), inherit_handle != 0)
            .map(|h| h.0)
    })
    .flatten();
    let raw = match handle {
        Some(h) => {
            set_current_last_error(0);
            h
        }
        None => {
            crate::ipc::shared_sync::close_shared_sync(sync_id);
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "OpenMutexW", raw);
    raw
}

pub(crate) extern "win64" fn win64_release_mutex(handle: u64) -> i32 {
    let kind = with_runtime(|state| state.handles.get(Handle(handle))).flatten();
    let res = match kind {
        Some(HandleEntry::NtSyncMutex(id)) => {
            LinuxNtSyncDevice::release_mutex_raw(id, ThreadId(sys_gettid()))
        }
        Some(HandleEntry::SharedMutex(id)) => crate::ipc::shared_sync::release_shared_mutex(id),
        _ => Err(NtSyncError::InvalidObject),
    };
    let ok = match res {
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
    name: Option<&str>,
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
    if let Some(name_str) = name.filter(|s| !s.is_empty())
        && let Some((sync_id, existed)) =
            crate::ipc::shared_sync::create_shared_semaphore(name_str, init_u32, max_u32)
    {
        let raw = with_runtime(|state| {
            state
                .handles
                .insert_with_inherit(HandleEntry::SharedSemaphore(sync_id), inheritable)
                .map(|h| h.0)
        })
        .flatten();
        if let Some(h) = raw {
            set_current_last_error(if existed { 183 } else { 0 });
            trace_named_call("kernel32.dll", api_name, h);
            return h;
        }
        crate::ipc::shared_sync::close_shared_sync(sync_id);
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", api_name, 0);
        return 0;
    }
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
        Some(h) => {
            set_current_last_error(0);
            h.0
        }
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
    name: *const u8,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let name_str = (!name.is_null()).then(|| read_ansi_c_str(name)).flatten();
    create_semaphore_common(
        initial_count,
        max_count,
        inheritable,
        name_str,
        "CreateSemaphoreA",
    )
}

pub(super) extern "win64" fn win64_create_semaphore_w(
    attrs: *mut u8,
    initial_count: i32,
    max_count: i32,
    name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let name_buf = (!name.is_null()).then(|| read_wide_c_str(name)).flatten();
    let name_str = name_buf
        .as_ref()
        .and_then(|b| core::str::from_utf8(b).ok());
    create_semaphore_common(
        initial_count,
        max_count,
        inheritable,
        name_str,
        "CreateSemaphoreW",
    )
}

pub(crate) extern "win64" fn win64_open_semaphore_w(
    _desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> u64 {
    let Some(name_buf) = (!name.is_null()).then(|| read_wide_c_str(name)).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "OpenSemaphoreW", 0);
        return 0;
    };
    let name_str = core::str::from_utf8(&name_buf).unwrap_or("");
    let Some(sync_id) = (!name_str.is_empty())
        .then(|| crate::ipc::shared_sync::open_shared_semaphore(name_str))
        .flatten()
    else {
        set_current_last_error(2); // ERROR_FILE_NOT_FOUND
        trace_named_call("kernel32.dll", "OpenSemaphoreW", 0);
        return 0;
    };
    let handle = with_runtime(|state| {
        state
            .handles
            .insert_with_inherit(HandleEntry::SharedSemaphore(sync_id), inherit_handle != 0)
            .map(|h| h.0)
    })
    .flatten();
    let raw = match handle {
        Some(h) => {
            set_current_last_error(0);
            h
        }
        None => {
            crate::ipc::shared_sync::close_shared_sync(sync_id);
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "OpenSemaphoreW", raw);
    raw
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
    let kind = with_runtime(|state| state.handles.get(Handle(handle))).flatten();
    let res = match kind {
        Some(HandleEntry::NtSyncSemaphore(object_id)) => {
            LinuxNtSyncDevice::release_semaphore_raw(object_id, rel_u32)
        }
        Some(HandleEntry::SharedSemaphore(id)) => {
            crate::ipc::shared_sync::release_shared_semaphore(id, rel_u32)
        }
        _ => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
            return 0;
        }
    };
    let ok = match res {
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

pub(crate) use super::sync_locks::*;
