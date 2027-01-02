// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `process_manager.rs`.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use smallvec::SmallVec;
use windows_runtime::core::compat_config::CompatOptions;

use super::*;
use crate::platform::ntsync_device::LinuxNtSyncDevice;

struct FakeSpawner;

impl ProcessSpawner for FakeSpawner {
    fn spawn_child(
        &self,
        _request: &ProcessSpawnRequest<'_>,
        shared: Arc<ChildExitShared>,
    ) -> Result<SpawnedProcessInfo, HostError> {
        shared.exit_code.store(42, Ordering::Release);
        let _ = LinuxNtSyncDevice::set_event_raw_fd(shared.done_event_fd);
        Ok(SpawnedProcessInfo { child_pid: 9999 })
    }
}

#[test]
fn process_manager_snapshot_injects_parent_only_when_opt_in_enabled() {
    let mgr_plain = ProcessManager::new(CompatOptions::default());
    let plain = mgr_plain.build_process_snapshot(1234, "app.exe");
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].pid, 1234);
    assert_eq!(plain[0].parent_pid, 0);

    let mut parent = SmallVec::<[u8; 64]>::new();
    parent.extend_from_slice(b"steam.exe");
    let opts = CompatOptions {
        parent_process_name: Some(parent),
        ..CompatOptions::default()
    };
    let mgr_opt = ProcessManager::new(opts);
    let snap = mgr_opt.build_process_snapshot(1234, "app.exe");
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].pid, SYNTHETIC_PARENT_PID);
    assert_eq!(snap[0].exe_name_str(), "steam.exe");
    assert_eq!(snap[1].pid, 1234);
    assert_eq!(snap[1].parent_pid, SYNTHETIC_PARENT_PID);

    let mut sys_buf = [0u8; 1024];
    let written = match mgr_opt.write_system_process_information(1234, "app.exe", &mut sys_buf)
    {
        Ok(n) => n,
        Err(err) => panic!("expected SystemProcessInformation buffer write: {err:?}"),
    };
    assert!(written >= core::mem::size_of::<SystemProcessInformationLayout>() * 2);
    let next_off = u32::from_le_bytes([sys_buf[0], sys_buf[1], sys_buf[2], sys_buf[3]]) as usize;
    assert!(next_off >= core::mem::size_of::<SystemProcessInformationLayout>());
    let second_parent_pid = u64::from_le_bytes([
        sys_buf[next_off + 88],
        sys_buf[next_off + 89],
        sys_buf[next_off + 90],
        sys_buf[next_off + 91],
        sys_buf[next_off + 92],
        sys_buf[next_off + 93],
        sys_buf[next_off + 94],
        sys_buf[next_off + 95],
    ]);
    assert_eq!(second_parent_pid, u64::from(SYNTHETIC_PARENT_PID));
}

#[test]
fn process_manager_child_ntsync_wait_exit_code_and_early_close_are_safe() {
    let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
        panic!("expected /dev/ntsync available");
    };
    let mut mgr = ProcessManager::new(CompatOptions::default());
    static FAKE_SPAWNER: FakeSpawner = FakeSpawner;
    mgr.set_spawner(Some(&FAKE_SPAWNER));

    let req = ProcessSpawnRequest {
        executable_host_path: b"/tmp/child.exe",
        command_line_utf8: "D:\\child.exe",
        current_dir_host_path: None,
        ntsync_device_fd: None,
        inherited_handles: &[],
    };
    let (proc_id, pid) = match mgr.spawn_child(&mut ntsync, &req) {
        Ok(pair) => pair,
        Err(err) => panic!("expected fake spawn: {err:?}"),
    };
    assert_eq!(pid, 9999);
    let Some(event_id) = mgr.ntsync_event_for(proc_id) else {
        panic!("expected child NTSync event");
    };
    assert_eq!(
        ntsync.wait_single(event_id, 1000),
        Ok(windows_runtime::sync::ntsync::NtSyncWaitOutcome::Signaled)
    );
    assert_eq!(
        ntsync.wait_single(event_id, 0),
        Ok(windows_runtime::sync::ntsync::NtSyncWaitOutcome::Signaled)
    );
    assert_eq!(mgr.get_exit_code(proc_id), Some(42));
    mgr.release_handle(proc_id, &mut ntsync);
    mgr.release_handle(proc_id, &mut ntsync);
    assert_eq!(mgr.get_exit_code(proc_id), None);
}

struct FailingSpawner;
impl ProcessSpawner for FailingSpawner {
    fn spawn_child(
        &self,
        _request: &ProcessSpawnRequest<'_>,
        _shared: Arc<ChildExitShared>,
    ) -> Result<SpawnedProcessInfo, HostError> {
        Err(HostError::IoError("intentional spawn failure"))
    }
}

#[test]
fn process_manager_fix_pass_refcount_and_single_close_on_spawn_error() {
    let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
        panic!("expected /dev/ntsync");
    };
    let mut mgr = ProcessManager::new(CompatOptions::default());
    static FAIL_SPAWNER: FailingSpawner = FailingSpawner;
    mgr.set_spawner(Some(&FAIL_SPAWNER));
    let req = ProcessSpawnRequest {
        executable_host_path: b"/tmp/nope.exe",
        command_line_utf8: "D:\\nope.exe",
        current_dir_host_path: None,
        ntsync_device_fd: None,
        inherited_handles: &[],
    };
    // Critical #2: Must not double-close done_event_fd when spawner returns Err.
    assert!(mgr.spawn_child(&mut ntsync, &req).is_err());

    // Critical #1: Refcount 2 lets hThread close independently without invalidating hProcess.
    static FAKE_SPAWNER: FakeSpawner = FakeSpawner;
    mgr.set_spawner(Some(&FAKE_SPAWNER));
    let (proc_id, _) = match mgr.spawn_child_with_refs(&mut ntsync, &req, 2) {
        Ok(pair) => pair,
        Err(err) => panic!("expected spawn: {err:?}"),
    };
    mgr.release_handle(proc_id, &mut ntsync);
    assert_eq!(mgr.get_exit_code(proc_id), Some(42));
    assert!(mgr.ntsync_event_for(proc_id).is_some());
    mgr.release_handle(proc_id, &mut ntsync);
    assert_eq!(mgr.get_exit_code(proc_id), None);
}
