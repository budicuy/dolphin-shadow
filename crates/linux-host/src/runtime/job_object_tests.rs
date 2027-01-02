// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `job_object.rs`.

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
