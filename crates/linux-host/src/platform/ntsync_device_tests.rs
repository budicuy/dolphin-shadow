// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `ntsync_device.rs`.

use super::*;

#[test]
fn linux_ntsync_open_missing_device_fails_loudly_without_fallback() {
    let result = LinuxNtSyncDevice::open_path(b"/dev/nonexistent_ntsync_device\0");
    assert!(matches!(result, Err(HostError::NtSyncUnavailable(_))));
}

#[test]
fn linux_ntsync_event_create_set_reset_and_wait_against_real_kernel() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync to be available: {err:?}"),
    };
    let id = match device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled) {
        Ok(object_id) => object_id,
        Err(err) => panic!("expected kernel event creation: {err:?}"),
    };

    assert_eq!(device.wait_single(id, 0), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(device.wait_single(id, 5), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(device.set_event(id), Ok(EventSignalState::Nonsignaled));
    assert_eq!(device.wait_single(id, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(
        device.wait_single(id, INFINITE),
        Ok(NtSyncWaitOutcome::Signaled)
    );
    assert_eq!(device.reset_event(id), Ok(EventSignalState::Signaled));
    assert_eq!(device.wait_single(id, 0), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(device.close_object(id), Ok(()));
}

#[test]
fn linux_ntsync_auto_reset_event_resets_after_single_wait() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync to be available: {err:?}"),
    };
    let id =
        match device.create_event(EventResetMode::Automatic, InitialEventState::Signaled) {
            Ok(object_id) => object_id,
            Err(err) => panic!("expected kernel event creation: {err:?}"),
        };

    assert_eq!(device.wait_single(id, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(device.wait_single(id, 0), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(device.close_object(id), Ok(()));
}

#[test]
fn linux_ntsync_semaphore_acquire_release_and_overflow_against_real_kernel() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync to be available: {err:?}"),
    };
    let Ok(sem) = device.create_semaphore(1, 2) else {
        panic!("expected kernel semaphore creation");
    };
    assert_eq!(device.wait_single(sem, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(device.wait_single(sem, 0), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(device.release_semaphore(sem, 2), Ok(0));
    assert_eq!(
        device.release_semaphore(sem, 1),
        Err(NtSyncError::MaxCountExceeded)
    );
    assert_eq!(device.close_object(sem), Ok(()));
}

#[test]
fn linux_ntsync_mutex_recursive_owner_and_wrong_owner_rejected() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync to be available: {err:?}"),
    };
    let self_tid = ThreadId(crate::platform::syscall::sys_gettid());
    let other_tid = ThreadId(self_tid.0.wrapping_add(9999));
    let Ok(mutex) = device.create_mutex(Some(self_tid)) else {
        panic!("expected kernel mutex creation");
    };
    assert_eq!(device.wait_single(mutex, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(
        device.release_mutex(mutex, other_tid),
        Err(NtSyncError::NotOwner)
    );
    assert_eq!(device.release_mutex(mutex, self_tid), Ok(2));
    assert_eq!(device.release_mutex(mutex, self_tid), Ok(1));
    assert_eq!(
        device.release_mutex(mutex, self_tid),
        Err(NtSyncError::NotOwner)
    );
    assert_eq!(device.close_object(mutex), Ok(()));
}

#[test]
fn linux_ntsync_wait_multiple_any_returns_index_and_all_waits_for_every_object() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync to be available: {err:?}"),
    };
    let Ok(e1) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event 1");
    };
    let Ok(e2) = device.create_event(EventResetMode::Manual, InitialEventState::Signaled)
    else {
        panic!("expected event 2");
    };
    assert_eq!(
        device.wait_multiple(&[e1, e2], WaitMode::Any, 0),
        Ok(NtSyncWaitMultipleOutcome::Signaled(1))
    );
    assert_eq!(
        device.wait_multiple(&[e1, e2], WaitMode::All, 5),
        Ok(NtSyncWaitMultipleOutcome::TimedOut)
    );
    assert_eq!(device.set_event(e1), Ok(EventSignalState::Nonsignaled));
    assert_eq!(
        device.wait_multiple(&[e1, e2], WaitMode::All, 0),
        Ok(NtSyncWaitMultipleOutcome::Signaled(0))
    );
    assert_eq!(device.close_object(e1), Ok(()));
    assert_eq!(device.close_object(e2), Ok(()));
}
