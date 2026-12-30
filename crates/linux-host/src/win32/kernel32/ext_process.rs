// Copyright (c) budicuy by dolphin developer 2026
//! `CreateProcessW`, pewarisan handle, `OpenProcess`, konversi waktu, dan informasi proses/sistem.

extern crate alloc;

use core::sync::atomic::Ordering;
use smallvec::SmallVec;
use windows_runtime::core::nt_types::Handle;
use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend};
use windows_runtime::core::unicode::utf8_to_utf16le;

use super::*;
use crate::runtime::process_manager::{
    ModuleEntry32WLayout, ProcessEntry32WLayout, ProcessInformationLayout, ProcessSpawnRequest,
    StartupInfoWLayout, ThreadEntry32Layout,
};
use crate::platform::syscall::{
    sys_clock_gettime_monotonic_ns, sys_close,
};

/// collect_inheritable_specs - Mengumpulkan `InheritedHandleSpec` untuk `CreateProcessW`.
pub(crate) fn collect_inheritable_specs(
    handle_list_filter: Option<&[u64]>,
) -> SmallVec<[crate::ipc::handle_passing::InheritedHandleSpec; 16]> {
    let mut raw_entries = SmallVec::<[(Handle, windows_runtime::core::handle_table::HandleEntry); 32]>::new();

    with_active_runtime(|state| {
        if let Some(filter) = handle_list_filter {
            for &h_val in filter {
                let h = Handle(h_val);
                if let Some(entry) = state.handles.get(h) {
                    raw_entries.push((h, entry));
                }
            }
        } else {
            raw_entries = state.handles.collect_inheritable();
        }
    });
    let mut specs = SmallVec::new();
    for (h, entry) in raw_entries {
        if let Some(spec) = export_entry_as_inherited_spec(h.0, entry) {
            specs.push(spec);
        }
    }
    specs
}

pub(super) fn release_exported_dup_fds(specs: &[crate::ipc::handle_passing::InheritedHandleSpec]) {
    use crate::ipc::handle_passing::InheritedHandleKind;
    for spec in specs {
        if matches!(
            spec.kind,
            InheritedHandleKind::NamedPipe | InheritedHandleKind::FileMapping
        ) {
            let _ = sys_close(spec.fd);
        }
    }
}

pub(super) fn truncate_utf8_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn log_proc_spawn_trace(inherit: bool, child_pid: Option<u32>, cmd: &str, err_code: u32) {
    if !super::is_loader_trace_enabled() {
        return;
    }
    let pid = crate::platform::syscall::sys_getpid();
    let short_cmd = truncate_utf8_boundary(cmd, 256);
    let mut buf = alloc::string::String::with_capacity(short_cmd.len().saturating_add(96));
    let _ = match child_pid {
        Some(cpid) => core::fmt::Write::write_fmt(
            &mut buf,
            format_args!(
                "[PROC pid={pid}] CreateProcessW(inherit={inherit}, child_pid={cpid}, cmd=\"{short_cmd}\")\n"
            ),
        ),
        None => core::fmt::Write::write_fmt(
            &mut buf,
            format_args!(
                "[PROC pid={pid}] CreateProcessW(inherit={inherit}, FAILED err={err_code}, cmd=\"{short_cmd}\")\n"
            ),
        ),
    };
    let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, buf.as_bytes());
}

pub(crate) extern "win64" fn k32_create_process_w(
    app_name: *const u16,
    cmd_line: *mut u16,
    _proc_attr: u64,
    _thread_attr: u64,
    inherit_handles: i32,
    flags: u32,
    _env: u64,
    current_dir: *const u16,
    startup_info: *const StartupInfoWLayout,
    proc_info: *mut ProcessInformationLayout,
) -> i32 {
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    if proc_info.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let handle_list_opt = if (flags & EXTENDED_STARTUPINFO_PRESENT) != 0 && !startup_info.is_null() {
        // SAFETY: Bila `EXTENDED_STARTUPINFO_PRESENT`, `startup_info` menunjuk `STARTUPINFOEXW` (112 byte)
        // dengan `lpAttributeList` di offset 104.
        let attr_list_ptr = unsafe {
            let base = startup_info.cast::<u8>();
            let cb = base.cast::<u32>().read_unaligned();
            if cb >= 112 {
                base.byte_add(104).cast::<u64>().read_unaligned()
            } else {
                0
            }
        };
        crate::win32::kernel32::ext_a::read_handle_list_from_attr_list(attr_list_ptr)
    } else {
        None
    };
    let target_wide = if !app_name.is_null() {
        read_wide_string(app_name)
    } else {
        read_wide_string(cmd_line.cast_const())
    };
    let Some(target_bytes) = target_wide else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let inherited_specs = if inherit_handles != 0 {
        collect_inheritable_specs(handle_list_opt.as_deref())
    } else {
        SmallVec::new()
    };
    let cmd_bytes = read_wide_string(cmd_line.cast_const()).unwrap_or_else(|| target_bytes.clone());
    let target_str = core::str::from_utf8(&target_bytes).unwrap_or("");
    let cmd_str = core::str::from_utf8(&cmd_bytes).unwrap_or(target_str);
    let trimmed_target = target_str.trim();
    let first_token = if !app_name.is_null() {
        trimmed_target.trim_matches('"')
    } else if let Some(rest) = trimmed_target.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        trimmed_target
            .split_whitespace()
            .next()
            .unwrap_or(trimmed_target)
    };
    let cur_dir_buf = read_wide_string(current_dir);

    let spawn_res: Option<Result<(u64, u64, u32), crate::HostError>> = with_active_runtime(|state| {
        let host_exe = state
            .module_loader
            .filesystem()
            .resolve_existing_path(first_token)?;
        let host_exe_trimmed = host_exe.strip_suffix(&[0]).unwrap_or(&host_exe);
        let cur_dir_host = cur_dir_buf
            .as_ref()
            .and_then(|b| core::str::from_utf8(b).ok())
            .and_then(|s| state.module_loader.filesystem().resolve_existing_path(s).ok());
        let cur_dir_slice = cur_dir_host
            .as_ref()
            .map(|b| b.strip_suffix(&[0]).unwrap_or(b));
        let req = ProcessSpawnRequest {
            executable_host_path: host_exe_trimmed,
            command_line_utf8: cmd_str,
            current_dir_host_path: cur_dir_slice,
            ntsync_device_fd: Some(state.ntsync.device_fd()),
            inherited_handles: &inherited_specs,
        };
        let (proc_id, pid) = state.process_manager.spawn_child_with_refs(&mut state.ntsync, &req, 2)?;
        let Some(h_proc) = state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::ChildProcess(proc_id))
        else {
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            return Err(crate::HostError::IoError("handle table full"));
        };
        let Some(h_thread) = state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::ChildProcess(proc_id))
        else {
            let _ = state.handles.remove(h_proc);
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            return Err(crate::HostError::IoError("handle table full"));
        };
        Ok((h_proc.0, h_thread.0, pid))
    });
    release_exported_dup_fds(&inherited_specs);
    match spawn_res {
        Some(Ok((proc_handle, thread_handle, pid))) => {
            // SAFETY: `proc_info` non-null writable 24 byte.
            unsafe {
                proc_info.write(ProcessInformationLayout {
                    process_handle: proc_handle,
                    thread_handle,
                    process_id: pid,
                    thread_id: pid,
                });
            }
            log_proc_spawn_trace(inherit_handles != 0, Some(pid), cmd_str, 0);
            trace_named_call("kernel32.dll", "CreateProcessW", u64::from(pid));
            1
        }
        _ => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            log_proc_spawn_trace(inherit_handles != 0, None, cmd_str, ERROR_FILE_NOT_FOUND);
            trace_named_call("kernel32.dll", "CreateProcessW", 0);
            0
        }
    }
}

pub(super) extern "win64" fn k32_get_exit_code_process(handle: u64, code_out: *mut u32) -> i32 {
    if code_out.is_null() {
        return 0;
    }
    if handle == u64::MAX {
        // SAFETY: writable 4 byte.
        unsafe { code_out.write(crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE) };
        return 1;
    }
    let code = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(id)) => {
            state.process_manager.get_exit_code(id)
        }
        Some(windows_runtime::core::handle_table::HandleEntry::RemoteProcess(pid)) => {
            let self_pid = crate::platform::syscall::sys_getpid();
            if pid.0 == self_pid
                || (pid.0 == crate::runtime::process_manager::SYNTHETIC_PARENT_PID
                    && state
                        .process_manager
                        .compat_options()
                        .parent_process_str()
                        .is_some())
            {
                Some(crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE)
            } else if let Ok(raw_pid) = i32::try_from(pid.0)
                && raw_pid > 0
            {
                match crate::platform::syscall::sys_kill(raw_pid, 0) {
                    Ok(()) | Err(crate::platform::syscall::Errno::EPERM) => {
                        Some(crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE)
                    }
                    Err(crate::platform::syscall::Errno::ESRCH) => Some(0),
                    Err(_) => None,
                }
            } else {
                None
            }
        }
        _ => None,
    })
    .flatten();
    match code {
        Some(c) => {
            // SAFETY: writable 4 byte.
            unsafe { code_out.write(c) };
            1
        }
        None => {
            set_current_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }
}

pub(super) extern "win64" fn k32_create_toolhelp32_snapshot(_flags: u32, _pid: u32) -> u64 {
    let pid = crate::platform::syscall::sys_getpid();
    let items = with_active_runtime(|state| {
        state.process_manager.build_process_snapshot(pid, "app.exe")
    })
    .unwrap_or_default();
    let id = SNAP_HANDLE_TAG | (NEXT_FIND_ID.fetch_add(1, Ordering::Relaxed) & 0x7FFF_FFFF).max(1);
    SNAP_SESSIONS.lock().push(ProcessSnapSession {
        id,
        items,
        cursor: 0,
    });
    with_active_runtime(|state| {
        state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::FindSearch(
                windows_runtime::core::nt_types::FindSearchId(id),
            ))
            .map(|h| h.0)
    })
    .flatten()
    .unwrap_or_else(|| {
        SNAP_SESSIONS.lock().retain(|s| s.id != id);
        INVALID_HANDLE_VALUE
    })
}

pub(super) fn snap_session_id(handle: u64) -> Option<u32> {
    with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid))
            if (fid.0 & SNAP_HANDLE_TAG) != 0 =>
        {
            Some(fid.0)
        }
        _ => None,
    })
    .flatten()
}

pub(super) extern "win64" fn k32_process32_first_w(handle: u64, entry: *mut ProcessEntry32WLayout) -> i32 {
    if entry.is_null() {
        return 0;
    }
    let Some(snap_id) = snap_session_id(handle) else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut guard = SNAP_SESSIONS.lock();
    let Some(session) = guard.iter_mut().find(|s| s.id == snap_id) else {
        return 0;
    };
    session.cursor = 0;
    let Some(item) = session.items.first() else {
        return 0;
    };
    session.cursor = 1;
    let mut out = ProcessEntry32WLayout {
        th32_process_id: item.pid,
        th32_parent_process_id: item.parent_pid,
        ..ProcessEntry32WLayout::default()
    };
    let wide = utf8_to_utf16le(item.exe_name_str());
    let copy_len = wide.len().min(259);
    out.sz_exe_file[..copy_len].copy_from_slice(&wide[..copy_len]);
    // SAFETY: `entry` non-null writable 568 byte.
    unsafe { entry.write(out) };
    1
}

pub(super) extern "win64" fn k32_process32_next_w(handle: u64, entry: *mut ProcessEntry32WLayout) -> i32 {
    if entry.is_null() {
        return 0;
    }
    let Some(snap_id) = snap_session_id(handle) else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut guard = SNAP_SESSIONS.lock();
    let Some(session) = guard.iter_mut().find(|s| s.id == snap_id) else {
        return 0;
    };
    let Some(item) = session.items.get(session.cursor) else {
        set_current_last_error(ERROR_NO_MORE_FILES);
        return 0;
    };
    session.cursor += 1;
    let mut out = ProcessEntry32WLayout {
        th32_process_id: item.pid,
        th32_parent_process_id: item.parent_pid,
        ..ProcessEntry32WLayout::default()
    };
    let wide = utf8_to_utf16le(item.exe_name_str());
    let copy_len = wide.len().min(259);
    out.sz_exe_file[..copy_len].copy_from_slice(&wide[..copy_len]);
    // SAFETY: `entry` non-null writable 568 byte.
    unsafe { entry.write(out) };
    1
}

pub(super) extern "win64" fn k32_module32_first_w(_handle: u64, _entry: *mut ModuleEntry32WLayout) -> i32 {
    0
}

pub(super) extern "win64" fn k32_thread32_first(_handle: u64, _entry: *mut ThreadEntry32Layout) -> i32 {
    0
}

pub(super) extern "win64" fn k32_create_event_ex_w(
    _sec: u64,
    _name: *const u16,
    flags: u32,
    _access: u32,
) -> u64 {
    let reset = if (flags & 1) != 0 {
        EventResetMode::Manual
    } else {
        EventResetMode::Automatic
    };
    let init = if (flags & 2) != 0 {
        InitialEventState::Signaled
    } else {
        InitialEventState::Nonsignaled
    };
    with_active_runtime(|state| {
        let obj = state.ntsync.create_event(reset, init).ok()?;
        match state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(obj))
        {
            Some(h) => Some(h.0),
            None => {
                let _ = state.ntsync.close_object(obj);
                None
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

pub(super) extern "win64" fn k32_create_semaphore_ex_w(
    sec: u64,
    initial: i32,
    maximum: i32,
    _name: *const u16,
    _flags: u32,
    _access: u32,
) -> u64 {
    let inheritable = super::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    let init = u32::try_from(initial.max(0)).unwrap_or(0);
    let max_v = u32::try_from(maximum.max(1)).unwrap_or(1);
    with_active_runtime(|state| {
        let obj = state.ntsync.create_semaphore(init, max_v).ok()?;
        match state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::NtSyncSemaphore(obj),
            inheritable,
        ) {
            Some(h) => Some(h.0),
            None => {
                let _ = state.ntsync.close_object(obj);
                None
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

pub(super) extern "win64" fn k32_create_mutex_a(sec: u64, initial_owner: i32, _name: *const u8) -> u64 {
    let inheritable = super::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    let owner = if initial_owner != 0 {
        Some(windows_runtime::core::nt_types::ThreadId(crate::platform::syscall::sys_gettid()))
    } else {
        None
    };
    with_active_runtime(|state| {
        let obj = state.ntsync.create_mutex(owner).ok()?;
        match state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::NtSyncMutex(obj),
            inheritable,
        ) {
            Some(h) => Some(h.0),
            None => {
                let _ = state.ntsync.close_object(obj);
                None
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

pub(super) extern "win64" fn k32_sleep_ex(ms: u32, _alertable: i32) -> u32 {
    win64_sleep(ms);
    0
}

pub(super) extern "win64" fn k32_wait_multiple_ex(
    count: u32,
    handles: *const u64,
    wait_all: i32,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    if count == 0 || count > 64 || handles.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return u32::MAX;
    }
    let count_usize = usize::try_from(count).unwrap_or(0);
    let ids_opt: Option<SmallVec<[windows_runtime::sync::ntsync::NtSyncObjectId; 16]>> =
        with_active_runtime(|state| {
            let mut out = SmallVec::new();
            for idx in 0..count_usize {
                // SAFETY: Pemanggil menjamin array `handles` berisi `count` entri.
                let h = unsafe { handles.add(idx).read() };
                let id = match state.handles.get(Handle(h)) {
                    Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(i))
                    | Some(windows_runtime::core::handle_table::HandleEntry::NtSyncMutex(i))
                    | Some(windows_runtime::core::handle_table::HandleEntry::NtSyncSemaphore(i)) => Some(i),
                    Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(pid)) => {
                        state.process_manager.ntsync_event_for(pid)
                    }
                    _ => None,
                }?;
                out.push(id);
            }
            Some(out)
        })
        .flatten();
    let Some(ids) = ids_opt else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return u32::MAX;
    };
    let dev_fd = with_active_runtime(|state| state.ntsync.device_fd());
    let Some(fd) = dev_fd else {
        return u32::MAX;
    };
    let mode = windows_runtime::core::nt_types::WaitMode::from_win32_flag(wait_all);
    match crate::platform::ntsync_device::LinuxNtSyncDevice::wait_multiple_raw(fd, &ids, mode, timeout_ms) {
        Ok(windows_runtime::sync::ntsync::NtSyncWaitMultipleOutcome::Signaled(idx)) => idx,
        Ok(windows_runtime::sync::ntsync::NtSyncWaitMultipleOutcome::TimedOut) => 0x0000_0102,
        Err(_) => u32::MAX,
    }
}

pub(super) extern "win64" fn k32_free_library_and_exit_thread(_module: u64, exit_code: u32) -> ! {
    super::win64_exit_thread(exit_code);
}

pub(super) extern "win64" fn k32_get_tick_count() -> u32 {
    let ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    u32::try_from((ns / 1_000_000) & 0xFFFF_FFFF).unwrap_or(0)
}
