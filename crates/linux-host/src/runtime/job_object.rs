// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `JobObject` Win32 (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` dan `TerminateJobObject`).

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{Handle, JobObjectId, Win32Error};

use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{SIGKILL, SIGTERM, sys_kill, sys_poll};
use crate::win32::kernel32::{security_attributes_inheritable, set_last_error_code, with_runtime};

/// Flag Win32 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub(crate) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
/// Kelas informasi Win32 `JobObjectExtendedLimitInformation`.
pub(crate) const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: u32 = 9;
const JOB_OBJECT_BASIC_LIMIT_INFO_CLASS: u32 = 2;
const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: u32 = 4;
const JOB_OBJECT_SECURITY_LIMIT_INFO_CLASS: u32 = 5;
const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFO_CLASS: u32 = 7;
const JOB_OBJECT_NOTIFICATION_LIMIT_INFO_CLASS: u32 = 12;
const JOB_OBJECT_CPU_RATE_CONTROL_INFO_CLASS: u32 = 15;

/// JobObjectBasicLimitInfoLayout - Layout ABI `JOBOBJECT_BASIC_LIMIT_INFORMATION` Win64 (64 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobObjectBasicLimitInfoLayout {
    /// Batas waktu user per proses.
    pub per_process_user_time_limit: i64,
    /// Batas waktu user per job.
    pub per_job_user_time_limit: i64,
    /// Bitmask `JOB_OBJECT_LIMIT_*`.
    pub limit_flags: u32,
    /// Padding penyelarasan 64-bit.
    pub pad0: u32,
    /// Ukuran minimum working set.
    pub minimum_working_set_size: u64,
    /// Ukuran maksimum working set.
    pub maximum_working_set_size: u64,
    /// Batas jumlah proses aktif.
    pub active_process_limit: u32,
    /// Padding penyelarasan 64-bit.
    pub pad1: u32,
    /// Mask afinitas CPU.
    pub affinity: u64,
    /// Kelas prioritas.
    pub priority_class: u32,
    /// Kelas penjadwalan.
    pub scheduling_class: u32,
}

const _: () = assert!(core::mem::size_of::<JobObjectBasicLimitInfoLayout>() == 64);
const _: () = assert!(core::mem::offset_of!(JobObjectBasicLimitInfoLayout, limit_flags) == 16);

/// JobObjectExtendedLimitInfoLayout - Layout ABI `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` Win64 (144 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobObjectExtendedLimitInfoLayout {
    /// Informasi batas dasar (offset 0).
    pub basic_limit_info: JobObjectBasicLimitInfoLayout,
    /// `IO_COUNTERS` (48 byte).
    pub io_info: [u64; 6],
    /// Batas memori per proses.
    pub process_memory_limit: u64,
    /// Batas memori per job.
    pub job_memory_limit: u64,
    /// Puncak memori proses.
    pub peak_process_memory_used: u64,
    /// Puncak memori job.
    pub peak_job_memory_used: u64,
}

const _: () = assert!(core::mem::size_of::<JobObjectExtendedLimitInfoLayout>() == 144);
const _: () =
    assert!(core::mem::offset_of!(JobObjectExtendedLimitInfoLayout, basic_limit_info) == 0);

struct JobObjectRecord {
    id: JobObjectId,
    limit_flags: u32,
    ui_restrictions: u32,
    assigned_pids: SmallVec<[u32; 8]>,
}

static NEXT_JOB_ID: AtomicU32 = AtomicU32::new(1);
static JOB_OBJECTS: FutexLock<Vec<JobObjectRecord>> = FutexLock::new(Vec::new());

fn terminate_pids(pids: &[u32]) {
    let mut alive: SmallVec<[i32; 8]> = SmallVec::new();
    for &pid in pids {
        if let Ok(pid_i32) = i32::try_from(pid)
            && pid_i32 > 0
            && sys_kill(pid_i32, SIGTERM).is_ok()
        {
            alive.push(pid_i32);
        }
    }
    if alive.is_empty() {
        return;
    }
    for _ in 0..20u32 {
        alive.retain(|p| sys_kill(*p, 0).is_ok());
        if alive.is_empty() {
            return;
        }
        let _ = sys_poll(&mut [], 10);
    }
    for p in alive {
        let _ = sys_kill(p, SIGKILL);
    }
}

fn resolve_process_pid(h_proc: u64) -> Option<u32> {
    if h_proc == Handle::CURRENT_PROCESS.0 {
        return Some(crate::platform::syscall::sys_getpid());
    }
    with_runtime(|s| match s.handles.get(Handle(h_proc)) {
        Some(HandleEntry::ChildProcess(cid)) => s.process_manager.pid_for(cid),
        Some(HandleEntry::RemoteProcess(pid)) => Some(pid.0),
        _ => None,
    })
    .flatten()
}

/// k32_create_job_object_w - Membuat objek job Win32 baru.
pub(crate) extern "win64" fn k32_create_job_object_w(
    sec_attr: *const u8,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(sec_attr);
    let id = JobObjectId(NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed).max(1));
    JOB_OBJECTS.lock().push(JobObjectRecord {
        id,
        limit_flags: 0,
        ui_restrictions: 0,
        assigned_pids: SmallVec::new(),
    });
    let inserted = with_runtime(|s| s.handles.insert_with_inherit(HandleEntry::JobObject(id), inheritable))
        .flatten()
        .map(|h| h.0);
    match inserted {
        Some(h) => {
            set_last_error_code(0);
            h
        }
        None => {
            JOB_OBJECTS.lock().retain(|j| j.id != id);
            set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    }
}

/// k32_set_information_job_object - Mengatur batas `JobObject` (khususnya `KILL_ON_JOB_CLOSE`).
pub(crate) extern "win64" fn k32_set_information_job_object(
    h_job: u64,
    info_class: u32,
    info_ptr: *const u8,
    info_len: u32,
) -> i32 {
    if info_ptr.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let Some(id) = with_runtime(|s| match s.handles.get(Handle(h_job)) {
        Some(HandleEntry::JobObject(jid)) => Some(jid),
        _ => None,
    })
    .flatten() else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    enum JobInfoUpdate {
        LimitFlags(u32),
        UiRestrictions(u32),
        NoOp,
    }
    let update = match info_class {
        JOB_OBJECT_BASIC_LIMIT_INFO_CLASS if info_len >= 64 => {
            // SAFETY: `info_ptr` non-null dan `info_len >= 64`.
            Some(JobInfoUpdate::LimitFlags(unsafe {
                info_ptr
                    .cast::<JobObjectBasicLimitInfoLayout>()
                    .read_unaligned()
                    .limit_flags
            }))
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS if info_len >= 144 => {
            // SAFETY: `info_ptr` non-null dan `info_len >= 144`.
            Some(JobInfoUpdate::LimitFlags(unsafe {
                info_ptr
                    .cast::<JobObjectExtendedLimitInfoLayout>()
                    .read_unaligned()
                    .basic_limit_info
                    .limit_flags
            }))
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS if info_len >= 4 => {
            // SAFETY: `info_ptr` non-null dan `info_len >= 4` (`JOBOBJECT_BASIC_UI_RESTRICTIONS`).
            Some(JobInfoUpdate::UiRestrictions(unsafe {
                info_ptr.cast::<u32>().read_unaligned()
            }))
        }
        JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFO_CLASS if info_len >= 16 => {
            Some(JobInfoUpdate::NoOp)
        }
        JOB_OBJECT_SECURITY_LIMIT_INFO_CLASS
        | JOB_OBJECT_NOTIFICATION_LIMIT_INFO_CLASS
        | JOB_OBJECT_CPU_RATE_CONTROL_INFO_CLASS
            if info_len >= 4 =>
        {
            Some(JobInfoUpdate::NoOp)
        }
        _ => None,
    };
    if let Some(upd) = update {
        let mut guard = JOB_OBJECTS.lock();
        if let Some(rec) = guard.iter_mut().find(|j| j.id == id) {
            match upd {
                JobInfoUpdate::LimitFlags(new_flags) => rec.limit_flags = new_flags,
                JobInfoUpdate::UiRestrictions(ui) => rec.ui_restrictions = ui,
                JobInfoUpdate::NoOp => {}
            }
            set_last_error_code(0);
            return 1;
        }
    }
    set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
    0
}

/// k32_query_information_job_object - Membaca batas `JobObject` aktif.
pub(crate) extern "win64" fn k32_query_information_job_object(
    h_job: u64,
    info_class: u32,
    info_ptr: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    if info_ptr.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let Some(id) = with_runtime(|s| match s.handles.get(Handle(h_job)) {
        Some(HandleEntry::JobObject(jid)) => Some(jid),
        _ => None,
    })
    .flatten() else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let (flags, ui_restrictions) = {
        let guard = JOB_OBJECTS.lock();
        let Some(rec) = guard.iter().find(|j| j.id == id) else {
            set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
            return 0;
        };
        (rec.limit_flags, rec.ui_restrictions)
    };
    match info_class {
        JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS if info_len >= 4 => {
            // SAFETY: `info_ptr` non-null dan writable minimal 4 byte.
            unsafe {
                info_ptr.cast::<u32>().write_unaligned(ui_restrictions);
            }
            if !return_len.is_null() {
                // SAFETY: `return_len` writable 4 byte.
                unsafe { return_len.write(4) };
            }
            1
        }
        JOB_OBJECT_BASIC_LIMIT_INFO_CLASS if info_len >= 64 => {
            let out = JobObjectBasicLimitInfoLayout {
                limit_flags: flags,
                ..JobObjectBasicLimitInfoLayout::default()
            };
            // SAFETY: `info_ptr` non-null dan writable minimal 64 byte.
            unsafe {
                info_ptr
                    .cast::<JobObjectBasicLimitInfoLayout>()
                    .write_unaligned(out);
            }
            if !return_len.is_null() {
                // SAFETY: `return_len` writable 4 byte.
                unsafe { return_len.write(64) };
            }
            1
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS if info_len >= 144 => {
            let mut out = JobObjectExtendedLimitInfoLayout::default();
            out.basic_limit_info.limit_flags = flags;
            // SAFETY: `info_ptr` non-null dan writable minimal 144 byte.
            unsafe {
                info_ptr
                    .cast::<JobObjectExtendedLimitInfoLayout>()
                    .write_unaligned(out);
            }
            if !return_len.is_null() {
                // SAFETY: `return_len` writable 4 byte.
                unsafe { return_len.write(144) };
            }
            1
        }
        _ => {
            set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    }
}

/// k32_assign_process_to_job_object - Menambahkan proses anak ke `JobObject`.
pub(crate) extern "win64" fn k32_assign_process_to_job_object(h_job: u64, h_proc: u64) -> i32 {
    let Some(id) = with_runtime(|s| match s.handles.get(Handle(h_job)) {
        Some(HandleEntry::JobObject(jid)) => Some(jid),
        _ => None,
    })
    .flatten() else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let Some(pid) = resolve_process_pid(h_proc) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let mut guard = JOB_OBJECTS.lock();
    let Some(rec) = guard.iter_mut().find(|j| j.id == id) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    if !rec.assigned_pids.contains(&pid) {
        rec.assigned_pids.push(pid);
    }
    set_last_error_code(0);
    1
}

/// k32_terminate_job_object - Menghentikan seluruh proses yang terdaftar pada `JobObject`.
pub(crate) extern "win64" fn k32_terminate_job_object(h_job: u64, _exit_code: u32) -> i32 {
    let Some(id) = with_runtime(|s| match s.handles.get(Handle(h_job)) {
        Some(HandleEntry::JobObject(jid)) => Some(jid),
        _ => None,
    })
    .flatten() else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let pids = {
        let mut guard = JOB_OBJECTS.lock();
        let Some(rec) = guard.iter_mut().find(|j| j.id == id) else {
            return 0;
        };
        core::mem::take(&mut rec.assigned_pids)
    };
    terminate_pids(&pids);
    set_last_error_code(0);
    1
}

/// k32_is_process_in_job - Memeriksa apakah proses terdaftar pada `h_job` (atau job mana pun jika null).
pub(crate) extern "win64" fn k32_is_process_in_job(
    h_proc: u64,
    h_job: u64,
    result: *mut i32,
) -> i32 {
    if result.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let Some(pid) = resolve_process_pid(h_proc) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    let found = if h_job == 0 {
        JOB_OBJECTS
            .lock()
            .iter()
            .any(|j| j.assigned_pids.contains(&pid))
    } else {
        let Some(id) = with_runtime(|s| match s.handles.get(Handle(h_job)) {
            Some(HandleEntry::JobObject(jid)) => Some(jid),
            _ => None,
        })
        .flatten() else {
            set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
            return 0;
        };
        JOB_OBJECTS
            .lock()
            .iter()
            .find(|j| j.id == id)
            .is_some_and(|j| j.assigned_pids.contains(&pid))
    };
    // SAFETY: `result` non-null dan writable 4 byte.
    unsafe { result.write(i32::from(found)) };
    1
}

/// release_job_object - Melepas job saat `CloseHandle`, membunuh child bila `KILL_ON_JOB_CLOSE`.
pub(crate) fn release_job_object(id: JobObjectId) {
    let removed = {
        let mut guard = JOB_OBJECTS.lock();
        guard
            .iter()
            .position(|j| j.id == id)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(rec) = removed
        && (rec.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0
    {
        terminate_pids(&rec.assigned_pids);
    }
}

/// terminate_kill_on_close_jobs_on_exit - Menghentikan seluruh child `KILL_ON_JOB_CLOSE` saat `ExitProcess`.
pub(crate) fn terminate_kill_on_close_jobs_on_exit() {
    let mut pids: SmallVec<[u32; 16]> = SmallVec::new();
    {
        let mut guard = JOB_OBJECTS.lock();
        for rec in guard.iter_mut() {
            if (rec.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0 {
                pids.extend(rec.assigned_pids.drain(..));
            }
        }
    }
    terminate_pids(&pids);
}

#[cfg(test)]
mod tests {
    use super::{
        JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JobObjectExtendedLimitInfoLayout, k32_assign_process_to_job_object,
        k32_create_job_object_w, k32_is_process_in_job, k32_query_information_job_object,
        k32_set_information_job_object, k32_terminate_job_object,
    };
    use crate::platform::syscall::{SIGKILL, sys_execve, sys_fork, sys_kill, sys_wait4};

    fn spawn_sleep_child() -> u32 {
        // SAFETY: Langsung memanggil `execve("/bin/sleep", ...)` atau `exit_group` di child.
        let pid = unsafe { sys_fork() };
        let Ok(pid_i32) = pid else {
            panic!("sys_fork failed: {pid:?}");
        };
        if pid_i32 == 0 {
            let arg0 = b"/bin/sleep\0";
            let arg1 = b"30\0";
            let argv: [*const u8; 3] = [arg0.as_ptr(), arg1.as_ptr(), core::ptr::null()];
            let envp: [*const u8; 1] = [core::ptr::null()];
            // SAFETY: Array `argv` dan `envp` null-terminated statis valid.
            unsafe {
                let _ = sys_execve(arg0, argv.as_ptr(), envp.as_ptr());
            }
            crate::platform::syscall::sys_exit_group(127);
        }
        u32::try_from(pid_i32).unwrap_or(0)
    }

    fn wait_pid_dead(pid: u32, max_ms: u32) -> bool {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        let mut elapsed = 0u32;
        while elapsed < max_ms {
            let mut status = 0i32;
            match sys_wait4(pid_i32, &mut status, 1 /* WNOHANG */) {
                Ok(reaped) if reaped == pid_i32 => return true,
                Err(_) => return true,
                _ => {}
            }
            let _ = crate::platform::syscall::sys_poll(&mut [], 10);
            elapsed = elapsed.saturating_add(10);
        }
        false
    }

    #[test]
    fn job_object_kill_on_close_terminates_assigned_child_and_preserves_without_flag() {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

        let h_job = k32_create_job_object_w(core::ptr::null(), core::ptr::null());
        assert_ne!(h_job, 0);
        let mut info = JobObjectExtendedLimitInfoLayout::default();
        info.basic_limit_info.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        assert_eq!(
            k32_set_information_job_object(
                h_job,
                JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                core::ptr::from_ref(&info).cast(),
                u32::try_from(core::mem::size_of::<JobObjectExtendedLimitInfoLayout>()).unwrap_or(144),
            ),
            1
        );

        let child1 = spawn_sleep_child();
        let h_proc1 = crate::win32::kernel32::k32_open_process(0, 0, child1);
        assert_eq!(k32_assign_process_to_job_object(h_job, h_proc1), 1);
        let mut in_job = 0i32;
        assert_eq!(k32_is_process_in_job(h_proc1, h_job, &mut in_job), 1);
        assert_eq!(in_job, 1);

        assert_eq!(crate::win32::kernel32::win64_close_handle(h_job), 1);
        assert!(wait_pid_dead(child1, 2000), "child1 must be killed when kill-on-close job closes");
        let _ = crate::win32::kernel32::win64_close_handle(h_proc1);

        let h_job2 = k32_create_job_object_w(core::ptr::null(), core::ptr::null());
        let child2 = spawn_sleep_child();
        let h_proc2 = crate::win32::kernel32::k32_open_process(0, 0, child2);
        assert_eq!(k32_assign_process_to_job_object(h_job2, h_proc2), 1);
        assert_eq!(crate::win32::kernel32::win64_close_handle(h_job2), 1);
        assert!(!wait_pid_dead(child2, 120), "child2 must survive closing job without kill-on-close");
        let _ = sys_kill(i32::try_from(child2).unwrap_or(0), SIGKILL);
        assert!(wait_pid_dead(child2, 2000));
        let _ = crate::win32::kernel32::win64_close_handle(h_proc2);

        let h_job3 = k32_create_job_object_w(core::ptr::null(), core::ptr::null());
        let child3 = spawn_sleep_child();
        let h_proc3 = crate::win32::kernel32::k32_open_process(0, 0, child3);
        assert_eq!(k32_assign_process_to_job_object(h_job3, h_proc3), 1);
        assert_eq!(k32_terminate_job_object(h_job3, 42), 1);
        assert!(wait_pid_dead(child3, 2000), "child3 must be killed by TerminateJobObject");
        let _ = crate::win32::kernel32::win64_close_handle(h_proc3);
        let _ = crate::win32::kernel32::win64_close_handle(h_job3);
    }

    #[test]
    fn job_object_supports_basic_ui_restrictions_and_completion_port() {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);
        let h_job = k32_create_job_object_w(core::ptr::null(), core::ptr::null());
        assert_ne!(h_job, 0);

        // JobObjectBasicUIRestrictions (class 4, 4 bytes) dipakai Chromium sandbox::Job::Init.
        let ui_flags: u32 = 0x0000_00FF;
        assert_eq!(
            k32_set_information_job_object(
                h_job,
                4,
                core::ptr::addr_of!(ui_flags).cast::<u8>(),
                4,
            ),
            1
        );
        let mut queried_ui: u32 = 0;
        let mut ret_len: u32 = 0;
        assert_eq!(
            k32_query_information_job_object(
                h_job,
                4,
                core::ptr::addr_of_mut!(queried_ui).cast::<u8>(),
                4,
                &mut ret_len,
            ),
            1
        );
        assert_eq!(queried_ui, ui_flags);
        assert_eq!(ret_len, 4);

        // JobObjectAssociateCompletionPortInformation (class 7, 16 bytes).
        let assoc_port = [0u64; 2];
        assert_eq!(
            k32_set_information_job_object(
                h_job,
                7,
                assoc_port.as_ptr().cast::<u8>(),
                16,
            ),
            1
        );
        assert_eq!(crate::win32::kernel32::win64_close_handle(h_job), 1);
    }
}
