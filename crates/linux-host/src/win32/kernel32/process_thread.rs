// Copyright (c) budicuy by dolphin developer 2026
//! Siklus hidup thread guest, exit hook, `GetCurrentThread`/`Process`, dan `DuplicateHandle`.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use smallvec::SmallVec;
use windows_runtime::core::handle_table::{HandleEntry, HandleTable};
use windows_runtime::core::nt_types::{
    FileDescriptorRaw, Handle, ThreadId,
    Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId,
};

use super::*;
use crate::platform::allocator::MmapAllocator;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::platform::syscall::{
    FileDescriptor, sys_close, sys_dup, sys_gettid,
};
use crate::runtime::module_loader::{DllCallReason, PendingModuleCallback};
use crate::runtime::thread::{GuestThreadStart, ThreadContext, ThreadControlBlock};

// --- Process Handlers: Threading & Process ---

pub(super) fn snapshot_thread_callbacks(reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]> {
    let arr_ptr = if matches!(reason, DllCallReason::ThreadAttach) {
        with_current_thread(|ctx| ctx.static_tls_array_ptr()).unwrap_or(0)
    } else {
        0
    };
    with_runtime(|state| {
        if arr_ptr != 0 {
            state.propagate_all_static_tls_to(arr_ptr);
        }
        state.module_loader.take_thread_callbacks(reason)
    })
    .unwrap_or_default()
}

/// finalize_thread_exit_without_os_exit - Membersihkan state thread sekunder tanpa keluar OS.
///
/// # Parameters
/// - `exit_code`: Exit code 32-bit thread Win64.
///
/// # Returns
/// `true` jika thread adalah thread sekunder dan state telah dilepas;
/// `false` jika dipanggil dari main thread (yang tidak memiliki `ThreadControlBlock`).
pub fn finalize_thread_exit_without_os_exit(exit_code: u32) -> bool {
    let detach_cbs = snapshot_thread_callbacks(DllCallReason::ThreadDetach);
    crate::runtime::module_loader::execute_pending_callbacks(&detach_cbs);
    let _ = with_current_thread(run_current_thread_fls_destructors);
    // SAFETY: `GS` menunjuk `HostTebPage` milik thread aktif bila ada.
    let ctx_ptr_opt = unsafe { ThreadContext::current_thread_context() };
    let cb_raw = ctx_ptr_opt
        .map(|ctx_ptr| {
            // SAFETY: `ctx_ptr` eksklusif dimiliki thread aktif ini.
            unsafe { (*ctx_ptr).control_block_ptr() }
        })
        .unwrap_or(core::ptr::null_mut());

    if let Some(cb) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) {
        // SAFETY: `cb` tetap hidup di bawah referensi thread + `ThreadManager`.
        let done_event = unsafe {
            cb.as_ref().mark_exited(exit_code);
            cb.as_ref().done_event()
        };
        let _ = with_runtime(|_| {
            // SAFETY: Clearing `tls_array_ptr` di bawah lock runtime mencegah propagasi ke halaman yang di-drop.
            unsafe { cb.as_ref().clear_tls_array_ptr() };
        });
        let _ = LinuxNtSyncDevice::set_event_raw(done_event);
        // SAFETY: Melepas referensi milik thread tanpa me-`munmap` stack yang masih dipakai.
        unsafe { ThreadControlBlock::release_raw(cb, false) };
        if let Some(ctx_ptr) = ctx_ptr_opt {
            // SAFETY: Child `ThreadContext` dialokasikan via `MmapAllocator`.
            unsafe {
                (*ctx_ptr).disable_sud();
                (*ctx_ptr).clear_host_context_ptr();
                (*ctx_ptr).reset_gs();
                core::ptr::drop_in_place(ctx_ptr);
                let allocator = MmapAllocator::new();
                if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                    allocator.dealloc(ctx_ptr.cast::<u8>(), layout);
                }
            }
        }
        return true;
    }
    false
}

pub(super) extern "C" fn guest_thread_exit_hook(exit_code: u32) -> ! {
    let spawner = with_runtime(|state| state.thread_spawner)
        .flatten()
        .unwrap_or(&crate::runtime::thread::RAW_CLONE_SPAWNER);
    if finalize_thread_exit_without_os_exit(exit_code) {
        spawner.exit_current_thread(exit_code);
    }
    // Jika main thread memanggil `ExitThread`, akhiri proses dengan rapi.
    win64_exit_process(exit_code);
}

/// ThreadLaunchOutcome - Membedakan kegagalan sebelum spawn dari kegagalan insert handle pasca-spawn.
pub(crate) enum ThreadLaunchOutcome {
    Started(u64),
    StartedWithoutHandle,
    FailedPreSpawn,
}

fn create_thread_inner(
    stack_size: u64,
    start_address: Option<GuestThreadStart>,
    parameter: *mut u8,
    creation_flags: u32,
    thread_id_out: *mut u32,
    allocate_handle: bool,
) -> ThreadLaunchOutcome {
    let Some(start_routine) = start_address else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "CreateThread", 0);
        return ThreadLaunchOutcome::FailedPreSpawn;
    };
    let setup = with_runtime(|state| {
        if allocate_handle && !state.handles.has_available_slot() {
            return None;
        }
        let peb_base = state.peb_image_base;
        let tls_templates = state.module_loader.snapshot_tls_templates();
        let obj_id = state.thread_manager.allocate_id();
        let done_event = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        let spawner = state
            .thread_spawner
            .unwrap_or(&crate::runtime::thread::RAW_CLONE_SPAWNER);
        Some((peb_base, tls_templates, obj_id, done_event, spawner))
    })
    .flatten();
    let Some((peb_base, tls_templates, obj_id, done_event, spawner)) = setup else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", "CreateThread", 0);
        return ThreadLaunchOutcome::FailedPreSpawn;
    };

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    let req_stack = usize::try_from(stack_size).unwrap_or(0);
    let spawned = spawner.spawn(crate::runtime::thread::ThreadLaunchRequest {
        id: obj_id,
        done_event,
        peb_image_base: peb_base,
        tls_templates,
        stack_size_bytes: req_stack,
        start_routine,
        parameter,
        callbacks_provider: snapshot_thread_callbacks,
        exit_hook: guest_thread_exit_hook,
        create_suspended: (creation_flags & CREATE_SUSPENDED) != 0,
    });
    let (cb, tid) = match spawned {
        Ok(pair) => pair,
        Err(_) => {
            let _ = with_runtime(|state| state.ntsync.close_object(done_event));
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_named_call("kernel32.dll", "CreateThread", 0);
            return ThreadLaunchOutcome::FailedPreSpawn;
        }
    };
    let post = with_runtime(|state| {
        if allocate_handle {
            // Tambahkan 1 referensi khusus untuk entri `HandleTable` agar `CloseHandle` seimbang dengan `retain`.
            // SAFETY: `cb` hidup di bawah referensi registri + child thread.
            unsafe { cb.as_ref().retain() };
        }
        state.thread_manager.register(cb);
        // SAFETY: `cb` baru diregistrasi dan dicek `!is_exited()` di bawah lock runtime.
        let child_tls_arr = unsafe {
            if cb.as_ref().is_exited() {
                0
            } else {
                cb.as_ref().static_tls_array_ptr()
            }
        };
        state.propagate_all_static_tls_to(child_tls_arr);
        if allocate_handle {
            state.handles.insert(HandleEntry::Thread(obj_id))
        } else {
            Some(Handle(0))
        }
    });
    let handle = match post {
        Some(Some(handle)) => handle,
        Some(None) => {
            // SAFETY: `retain()` baru saja dipanggil di dalam `with_runtime`, lalu `HandleTable::insert` gagal.
            unsafe { ThreadControlBlock::release_raw(cb, true) };
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_named_call("kernel32.dll", "CreateThread", 0);
            return ThreadLaunchOutcome::StartedWithoutHandle;
        }
        None => {
            // Runtime telah teardown sebelum registrasi: jangan panggil `release_raw` tanpa `retain()`
            // agar child yang sudah berjalan tidak berakhir dengan `ref_count == 1` tanpa reaper.
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_named_call("kernel32.dll", "CreateThread", 0);
            return ThreadLaunchOutcome::StartedWithoutHandle;
        }
    };
    if !thread_id_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `thread_id_out` writable bila non-null.
        unsafe { thread_id_out.write(tid.0) };
    }
    trace_named_call("kernel32.dll", "CreateThread", handle.0);
    if allocate_handle {
        ThreadLaunchOutcome::Started(handle.0)
    } else {
        ThreadLaunchOutcome::StartedWithoutHandle
    }
}

pub(crate) fn create_thread_checked(
    stack_size: u64,
    start_address: Option<GuestThreadStart>,
    parameter: *mut u8,
    creation_flags: u32,
    thread_id_out: *mut u32,
) -> ThreadLaunchOutcome {
    create_thread_inner(
        stack_size,
        start_address,
        parameter,
        creation_flags,
        thread_id_out,
        true,
    )
}

pub(crate) fn create_thread_detached(
    stack_size: u64,
    start_address: Option<GuestThreadStart>,
    parameter: *mut u8,
    creation_flags: u32,
    thread_id_out: *mut u32,
) -> ThreadLaunchOutcome {
    create_thread_inner(
        stack_size,
        start_address,
        parameter,
        creation_flags,
        thread_id_out,
        false,
    )
}

pub(crate) extern "win64" fn win64_create_thread(
    _attrs: *mut u8,
    stack_size: u64,
    start_address: Option<GuestThreadStart>,
    parameter: *mut u8,
    creation_flags: u32,
    thread_id_out: *mut u32,
) -> u64 {
    match create_thread_checked(
        stack_size,
        start_address,
        parameter,
        creation_flags,
        thread_id_out,
    ) {
        ThreadLaunchOutcome::Started(h) => h,
        ThreadLaunchOutcome::StartedWithoutHandle | ThreadLaunchOutcome::FailedPreSpawn => 0,
    }
}

pub(crate) extern "win64" fn win64_exit_thread(exit_code: u32) -> ! {
    trace_named_call("kernel32.dll", "ExitThread", u64::from(exit_code));
    guest_thread_exit_hook(exit_code);
}

pub(super) extern "win64" fn win64_get_exit_code_thread(handle: u64, out_code: *mut u32) -> i32 {
    if out_code.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let code = with_runtime(|state| {
        let Some(HandleEntry::Thread(obj_id)) = state.handles.get(Handle(handle)) else {
            return None;
        };
        let cb = state.thread_manager.get(obj_id)?;
        // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
        Some(unsafe { cb.as_ref().exit_code() })
    })
    .flatten();
    let Some(code) = code else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetExitCodeThread", 0);
        return 0;
    };
    // SAFETY: `out_code` sudah dicek non-null.
    unsafe { out_code.write(code) };
    trace_named_call("kernel32.dll", "GetExitCodeThread", u64::from(code));
    1
}

pub(super) extern "win64" fn win64_get_thread_id(handle: u64) -> u32 {
    if handle == CURRENT_THREAD_PSEUDO_HANDLE {
        let tid = sys_gettid();
        trace_named_call("kernel32.dll", "GetThreadId", u64::from(tid));
        return tid;
    }
    let tid = with_runtime(|state| {
        let Some(HandleEntry::Thread(obj_id)) = state.handles.get(Handle(handle)) else {
            return None;
        };
        let cb = state.thread_manager.get(obj_id)?;
        // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
        Some(unsafe { cb.as_ref().thread_id().0 })
    })
    .flatten()
    .unwrap_or(0);
    if tid == 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
    }
    trace_named_call("kernel32.dll", "GetThreadId", u64::from(tid));
    tid
}

pub(super) extern "win64" fn win64_get_current_thread() -> u64 {
    trace_named_call(
        "kernel32.dll",
        "GetCurrentThread",
        CURRENT_THREAD_PSEUDO_HANDLE,
    );
    CURRENT_THREAD_PSEUDO_HANDLE
}

pub(super) extern "win64" fn win64_get_current_process() -> u64 {
    trace_named_call("kernel32.dll", "GetCurrentProcess", Handle::CURRENT_PROCESS.0);
    Handle::CURRENT_PROCESS.0
}

pub(super) fn duplicate_handle_inner(state: &mut RuntimeState, source: Handle) -> Option<Handle> {
    if source == Handle::CURRENT_PROCESS
        || HandleTable::is_pseudo_console_handle(source).is_some()
    {
        return Some(source);
    }
    if source.0 == CURRENT_THREAD_PSEUDO_HANDLE {
        let cb_raw =
            with_current_thread(|ctx| ctx.control_block_ptr()).unwrap_or(core::ptr::null_mut());
        if let Some(cb) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) {
            // SAFETY: `cb` dimiliki oleh thread aktif yang memanggil `DuplicateHandle`.
            let (obj_id, tid) = unsafe {
                cb.as_ref().retain();
                (cb.as_ref().id(), cb.as_ref().thread_id().0)
            };
            return match state.handles.insert(HandleEntry::Thread(obj_id)) {
                Some(h) => {
                    let effective_tid = if tid != 0 { tid } else { sys_gettid() };
                    crate::runtime::thread::suspend::cache_handle_tid(h.0, effective_tid);
                    Some(h)
                }
                None => {
                    // SAFETY: Lepas referensi ekstra bila tabel handle penuh.
                    unsafe { ThreadControlBlock::release_raw(cb, false) };
                    None
                }
            };
        }
        return Some(source);
    }
    let entry = state.handles.get(source)?;
    let mut duplicated_thread_tid: Option<u32> = None;
    let duplicated = match entry {
        HandleEntry::ConsoleStream(kind) => HandleEntry::ConsoleStream(kind),
        HandleEntry::NtSyncEvent(id) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            HandleEntry::NtSyncEvent(NtSyncObjectId(u32::try_from(new_fd.as_raw()).ok()?))
        }
        HandleEntry::NtSyncMutex(id) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            HandleEntry::NtSyncMutex(NtSyncObjectId(u32::try_from(new_fd.as_raw()).ok()?))
        }
        HandleEntry::NtSyncSemaphore(id) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            HandleEntry::NtSyncSemaphore(NtSyncObjectId(u32::try_from(new_fd.as_raw()).ok()?))
        }
        HandleEntry::File(raw_fd) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(raw_fd.0)).ok()?;
            HandleEntry::File(FileDescriptorRaw(new_fd.as_raw()))
        }
        HandleEntry::Thread(obj_id) => {
            let cb = state.thread_manager.get(obj_id)?;
            // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
            let tid = unsafe {
                cb.as_ref().retain();
                cb.as_ref().thread_id().0
            };
            if tid != 0 {
                duplicated_thread_tid = Some(tid);
            }
            HandleEntry::Thread(obj_id)
        }
        HandleEntry::FileMapping(mid) => {
            let (dup_fd, size, src_writable) =
                super::file_mapping_export_info(mid.0)?;
            let new_mid = super::register_inherited_file_mapping(
                dup_fd,
                size,
                src_writable,
            );
            HandleEntry::FileMapping(windows_runtime::core::nt_types::FileMappingId(new_mid))
        }
        HandleEntry::RemoteProcess(pid) => HandleEntry::RemoteProcess(pid),
        HandleEntry::ChildProcess(proc_id) => {
            if !state.process_manager.retain_handle(proc_id) {
                return None;
            }
            HandleEntry::ChildProcess(proc_id)
        }
        HandleEntry::FindSearch(_)
        | HandleEntry::VirtualDevice(_)
        | HandleEntry::IoCompletionPort(_)
        | HandleEntry::NamedPipe(_)
        | HandleEntry::JobObject(_) => return None,
        HandleEntry::RegistryKey(id) => HandleEntry::RegistryKey(id),
        HandleEntry::SharedEvent(_)
        | HandleEntry::SharedMutex(_)
        | HandleEntry::SharedSemaphore(_) => return None,
    };
    let Some(inserted) = state.handles.insert(duplicated) else {
        if let HandleEntry::ChildProcess(proc_id) = duplicated {
            state
                .process_manager
                .release_handle(proc_id, &mut state.ntsync);
        }
        return None;
    };
    if let Some(tid) = duplicated_thread_tid {
        crate::runtime::thread::suspend::cache_handle_tid(inserted.0, tid);
    }
    Some(inserted)
}

/// win64_open_thread - Handler Win64 `kernel32.dll!OpenThread`.
///
/// # Parameters
/// - `_desired_access`: Bitmask hak akses thread Win32.
/// - `_inherit_handle`: Bendera pewarisan handle.
/// - `thread_id`: Thread ID Linux/Win32 target.
///
/// # Returns
/// Handle thread baru yang valid di `HandleTable` serta tercatat di `HANDLE_TID_CACHE`,
/// atau `0` jika `thread_id` tidak ditemukan.
pub(crate) extern "win64" fn win64_open_thread(
    _desired_access: u32,
    _inherit_handle: i32,
    thread_id: u32,
) -> u64 {
    let handle = with_runtime(|state| {
        let cb = state.thread_manager.find_by_tid(ThreadId(thread_id))?;
        // SAFETY: `cb` hidup di bawah referensi registri `ThreadManager`.
        let obj_id = unsafe {
            cb.as_ref().retain();
            cb.as_ref().id()
        };
        match state.handles.insert(HandleEntry::Thread(obj_id)) {
            Some(h) => {
                crate::runtime::thread::suspend::cache_handle_tid(h.0, thread_id);
                Some(h.0)
            }
            None => {
                // SAFETY: Lepas referensi ekstra bila tabel handle penuh.
                unsafe { ThreadControlBlock::release_raw(cb, false) };
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h,
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "OpenThread", raw);
    raw
}

pub(super) fn resolve_process_target_pid(handle: u64) -> Option<Option<u32>> {
    if handle == Handle::CURRENT_PROCESS.0 {
        return Some(None);
    }
    let self_pid = crate::platform::syscall::sys_getpid();
    with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::RemoteProcess(pid)) if pid.0 == self_pid => Some(None),
        Some(HandleEntry::RemoteProcess(pid)) => Some(Some(pid.0)),
        Some(HandleEntry::ChildProcess(cid)) => state.process_manager.pid_for(cid).map(Some),
        _ => None,
    })
    .flatten()
}

pub(super) extern "win64" fn win64_duplicate_handle(
    source_process: u64,
    source_handle: u64,
    target_process: u64,
    target_handle_out: *mut u64,
    desired_access: u32,
    inherit_handle: i32,
    options: u32,
) -> i32 {
    const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    const ERROR_ACCESS_DENIED: u32 = 5;
    if target_handle_out.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    }
    let inheritable = inherit_handle != 0;
    let close_source = (options & DUPLICATE_CLOSE_SOURCE) != 0;
    let same_access = (options & DUPLICATE_SAME_ACCESS) != 0;
    let req_write =
        (desired_access & FILE_MAP_WRITE) != 0 || desired_access == FILE_MAP_ALL_ACCESS;
    let Some(src_kind) = resolve_process_target_pid(source_process) else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    };
    let Some(dst_kind) = resolve_process_target_pid(target_process) else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    };

    // Validasi akses tulis pada handle `FileMapping` lokal sebelum duplikasi.
    let mut local_fm_writable: Option<bool> = None;
    if src_kind.is_none() {
        let fm_id = with_runtime(|state| match state.handles.get(Handle(source_handle)) {
            Some(HandleEntry::FileMapping(mid)) => Some(mid.0),
            _ => None,
        })
        .flatten();
        if let Some(mid) = fm_id {
            let src_writable = super::file_mapping_is_writable(mid).unwrap_or(true);
            if !same_access && req_write && !src_writable {
                set_current_last_error(ERROR_ACCESS_DENIED);
                trace_named_call("kernel32.dll", "DuplicateHandle", 0);
                return 0;
            }
            let new_writable = if same_access || desired_access == 0 {
                src_writable
            } else {
                src_writable && req_write
            };
            local_fm_writable = Some(new_writable);
        }
    }

    const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
    const STATUS_PROCESS_IS_TERMINATING: u32 = 0xC000_010A;
    let mut remote_fail_status: Option<(u32, u32)> = None;
    let is_peer_gone = |err: crate::platform::syscall::Errno| -> bool {
        matches!(
            err,
            crate::platform::syscall::Errno::ESRCH
                | crate::platform::syscall::Errno::ENOENT
                | crate::platform::syscall::Errno::ECONNREFUSED
                | crate::platform::syscall::Errno::EPIPE
                | crate::platform::syscall::Errno::ECONNRESET
        )
    };
    let new_handle_opt: Option<u64> = match (src_kind, dst_kind) {
        (None, None) => {
            // Khusus `NamedPipe` (memerlukan lock `NAMED_PIPES` + `ntsync`), lakukan di luar `FutexLock` runtime.
            let is_pipe = with_runtime(|state| match state.handles.get(Handle(source_handle)) {
                Some(HandleEntry::NamedPipe(pid)) => Some(pid),
                _ => None,
            })
            .flatten();
            if let Some(pipe_id) = is_pipe {
                crate::ipc::named_pipe::named_pipe_export_info(pipe_id).and_then(|(dup_fd, is_msg)| {
                    let h = crate::ipc::handle_passing::import_handle_fd(
                        crate::ipc::handle_passing::InheritedHandleKind::NamedPipe,
                        dup_fd,
                        u64::from(is_msg),
                        inheritable,
                    );
                    if h.is_some() && close_source {
                        let _ = win64_close_handle(source_handle);
                    }
                    h
                })
            } else {
                let result = with_runtime(|state| {
                    let new_h = duplicate_handle_inner(state, Handle(source_handle))?;
                    let _ = state.handles.set_inheritable(new_h, inheritable);
                    let new_fm_id = match state.handles.get(new_h) {
                        Some(HandleEntry::FileMapping(mid)) => Some(mid.0),
                        _ => None,
                    };
                    let close_out = if close_source {
                        state.close_handle_inner(Handle(source_handle))
                    } else {
                        CloseOutcome::simple(0)
                    };
                    Some((new_h, new_fm_id, close_out))
                })
                .flatten();
                result.map(|(new_h, new_fm_id, close_out)| {
                    if let (Some(mid), Some(writable)) = (new_fm_id, local_fm_writable) {
                        super::set_file_mapping_writable(mid, writable);
                    }
                    if let Some(stop) = close_out.timer_stop {
                        super::signal_waitable_timer_stop(stop);
                    }
                    if let Some(job_id) = close_out.job_ref {
                        crate::runtime::job_object::release_job_object(job_id);
                    }
                    if let Some(pipe_id) = close_out.pipe_ref {
                        crate::ipc::named_pipe::release_named_pipe(pipe_id);
                    }
                    if let Some(cb) = close_out.thread_ref {
                        // SAFETY: Lepas referensi `DUPLICATE_CLOSE_SOURCE` di luar `FutexLock`.
                        unsafe { ThreadControlBlock::release_raw(cb, true) };
                    }
                    new_h.0
                })
            }
        }
        (None, Some(dst_pid)) => {
            let exported = crate::ipc::handle_passing::export_handle_fd(source_handle);
            exported.and_then(|(kind, dup_fd, mut meta)| {
                if kind == crate::ipc::handle_passing::InheritedHandleKind::FileMapping
                    && let Some(writable) = local_fm_writable
                {
                    meta &= !crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
                    if !writable {
                        meta |= crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
                    }
                }
                let res = match crate::ipc::handle_passing::push_handle_to_remote(
                    dst_pid,
                    kind,
                    dup_fd,
                    meta,
                    inheritable,
                ) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        if is_peer_gone(err) {
                            remote_fail_status =
                                Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                        }
                        None
                    }
                };
                let _ = sys_close(dup_fd);
                if res.is_some() && close_source {
                    let _ = win64_close_handle(source_handle);
                }
                res
            })
        }
        (Some(src_pid), None) => {
            match crate::ipc::handle_passing::pull_handle_from_remote(
                src_pid,
                source_handle,
                close_source,
            ) {
                Ok((kind, fd, meta)) => {
                    crate::ipc::handle_passing::import_handle_fd(kind, fd, meta, inheritable)
                }
                Err(err) => {
                    if is_peer_gone(err) {
                        remote_fail_status =
                            Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                    }
                    None
                }
            }
        }
        (Some(src_pid), Some(dst_pid)) => {
            match crate::ipc::handle_passing::pull_handle_from_remote(
                src_pid,
                source_handle,
                close_source,
            ) {
                Ok((kind, fd, meta)) => {
                    let res = match crate::ipc::handle_passing::push_handle_to_remote(
                        dst_pid,
                        kind,
                        fd,
                        meta,
                        inheritable,
                    ) {
                        Ok(h) => Some(h),
                        Err(err) => {
                            if is_peer_gone(err) {
                                remote_fail_status =
                                    Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                            }
                            None
                        }
                    };
                    let _ = sys_close(fd);
                    res
                }
                Err(err) => {
                    if is_peer_gone(err) {
                        remote_fail_status =
                            Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                    }
                    None
                }
            }
        }
    };

    let Some(new_handle) = new_handle_opt else {
        let (win32_err, nt_status) = remote_fail_status
            .unwrap_or((Win32Error::ERROR_INVALID_HANDLE.0, STATUS_INVALID_HANDLE));
        set_current_last_error(win32_err);
        set_current_last_nt_status(nt_status);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    };
    // SAFETY: `target_handle_out` sudah dicek non-null.
    unsafe { target_handle_out.write(new_handle) };
    trace_named_call("kernel32.dll", "DuplicateHandle", new_handle);
    1
}

