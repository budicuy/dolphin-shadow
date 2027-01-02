// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `ntsync.rs`.

use smallvec::SmallVec;

use super::*;

#[derive(Clone, Copy)]
enum MockObject {
    Event {
        reset_mode: EventResetMode,
        signaled: bool,
    },
    Semaphore {
        count: u32,
        max_count: u32,
    },
    Mutex {
        owner: Option<ThreadId>,
        count: u32,
    },
}

const MOCK_OWNER_TID: ThreadId = ThreadId(10);

#[derive(Default)]
struct MockNtSyncBackend {
    slots: SmallVec<[Option<MockObject>; 8]>,
}

impl MockNtSyncBackend {
    fn is_signaled(&self, id: NtSyncObjectId) -> Result<bool, NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(Some(obj)) = self.slots.get(index) else {
            return Err(NtSyncError::InvalidObject);
        };
        Ok(match obj {
            MockObject::Event { signaled, .. } => *signaled,
            MockObject::Semaphore { count, .. } => *count > 0,
            MockObject::Mutex { owner, .. } => owner.is_none() || *owner == Some(MOCK_OWNER_TID),
        })
    }

    fn consume_signal(&mut self, id: NtSyncObjectId) -> Result<(), NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(Some(obj)) = self.slots.get_mut(index) else {
            return Err(NtSyncError::InvalidObject);
        };
        match obj {
            MockObject::Event {
                reset_mode,
                signaled,
            } => {
                if *reset_mode == EventResetMode::Automatic {
                    *signaled = false;
                }
            }
            MockObject::Semaphore { count, .. } => {
                *count = count.saturating_sub(1);
            }
            MockObject::Mutex { owner, count } => {
                *owner = Some(MOCK_OWNER_TID);
                *count = count.saturating_add(1);
            }
        }
        Ok(())
    }
}

impl NtSyncBackend for MockNtSyncBackend {
    fn create_event(
        &mut self,
        reset_mode: EventResetMode,
        initial_state: InitialEventState,
    ) -> Result<NtSyncObjectId, NtSyncError> {
        let id = u32::try_from(self.slots.len()).map_err(|_| NtSyncError::Unavailable)?;
        self.slots.push(Some(MockObject::Event {
            reset_mode,
            signaled: initial_state == InitialEventState::Signaled,
        }));
        Ok(NtSyncObjectId(id))
    }

    fn set_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(Some(MockObject::Event { signaled, .. })) = self.slots.get_mut(index) else {
            return Err(NtSyncError::InvalidObject);
        };
        let prev = if *signaled {
            EventSignalState::Signaled
        } else {
            EventSignalState::Nonsignaled
        };
        *signaled = true;
        Ok(prev)
    }

    fn reset_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(Some(MockObject::Event { signaled, .. })) = self.slots.get_mut(index) else {
            return Err(NtSyncError::InvalidObject);
        };
        let prev = if *signaled {
            EventSignalState::Signaled
        } else {
            EventSignalState::Nonsignaled
        };
        *signaled = false;
        Ok(prev)
    }

    fn wait_single(
        &mut self,
        id: NtSyncObjectId,
        _timeout_ms: u32,
    ) -> Result<NtSyncWaitOutcome, NtSyncError> {
        if self.is_signaled(id)? {
            self.consume_signal(id)?;
            Ok(NtSyncWaitOutcome::Signaled)
        } else {
            Ok(NtSyncWaitOutcome::TimedOut)
        }
    }

    fn close_object(&mut self, id: NtSyncObjectId) -> Result<(), NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(slot) = self.slots.get_mut(index) else {
            return Err(NtSyncError::InvalidObject);
        };
        if slot.take().is_some() {
            Ok(())
        } else {
            Err(NtSyncError::InvalidObject)
        }
    }

    fn create_semaphore(
        &mut self,
        initial_count: u32,
        max_count: u32,
    ) -> Result<NtSyncObjectId, NtSyncError> {
        if max_count == 0 || initial_count > max_count {
            return Err(NtSyncError::MaxCountExceeded);
        }
        let id = u32::try_from(self.slots.len()).map_err(|_| NtSyncError::Unavailable)?;
        self.slots.push(Some(MockObject::Semaphore {
            count: initial_count,
            max_count,
        }));
        Ok(NtSyncObjectId(id))
    }

    fn release_semaphore(
        &mut self,
        id: NtSyncObjectId,
        release_count: u32,
    ) -> Result<u32, NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(Some(MockObject::Semaphore { count, max_count })) = self.slots.get_mut(index)
        else {
            return Err(NtSyncError::InvalidObject);
        };
        let prev = *count;
        let next = prev
            .checked_add(release_count)
            .ok_or(NtSyncError::MaxCountExceeded)?;
        if next > *max_count {
            return Err(NtSyncError::MaxCountExceeded);
        }
        *count = next;
        Ok(prev)
    }

    fn create_mutex(
        &mut self,
        initial_owner: Option<ThreadId>,
    ) -> Result<NtSyncObjectId, NtSyncError> {
        let id = u32::try_from(self.slots.len()).map_err(|_| NtSyncError::Unavailable)?;
        let count = if initial_owner.is_some() { 1 } else { 0 };
        self.slots.push(Some(MockObject::Mutex {
            owner: initial_owner,
            count,
        }));
        Ok(NtSyncObjectId(id))
    }

    fn release_mutex(
        &mut self,
        id: NtSyncObjectId,
        owner: ThreadId,
    ) -> Result<u32, NtSyncError> {
        let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        let Some(Some(MockObject::Mutex {
            owner: current_owner,
            count,
        })) = self.slots.get_mut(index)
        else {
            return Err(NtSyncError::InvalidObject);
        };
        if *current_owner != Some(owner) || *count == 0 {
            return Err(NtSyncError::NotOwner);
        }
        let prev = *count;
        *count = prev.saturating_sub(1);
        if *count == 0 {
            *current_owner = None;
        }
        Ok(prev)
    }

    fn wait_multiple(
        &mut self,
        ids: &[NtSyncObjectId],
        mode: WaitMode,
        _timeout_ms: u32,
    ) -> Result<NtSyncWaitMultipleOutcome, NtSyncError> {
        if ids.is_empty() {
            return Err(NtSyncError::InvalidObject);
        }
        match mode {
            WaitMode::Any => {
                for (idx, id) in ids.iter().enumerate() {
                    if self.is_signaled(*id)? {
                        self.consume_signal(*id)?;
                        let out_idx =
                            u32::try_from(idx).map_err(|_| NtSyncError::InvalidObject)?;
                        return Ok(NtSyncWaitMultipleOutcome::Signaled(out_idx));
                    }
                }
                Ok(NtSyncWaitMultipleOutcome::TimedOut)
            }
            WaitMode::All => {
                for id in ids {
                    if !self.is_signaled(*id)? {
                        return Ok(NtSyncWaitMultipleOutcome::TimedOut);
                    }
                }
                for id in ids {
                    self.consume_signal(*id)?;
                }
                Ok(NtSyncWaitMultipleOutcome::Signaled(0))
            }
        }
    }
}

#[test]
fn mock_ntsync_manual_reset_event_stays_signaled_until_reset() {
    let mut backend = MockNtSyncBackend::default();
    let id = match backend.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    {
        Ok(object_id) => object_id,
        Err(err) => panic!("expected event creation success, got: {err:?}"),
    };

    assert_eq!(backend.wait_single(id, 0), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(backend.set_event(id), Ok(EventSignalState::Nonsignaled));
    assert_eq!(backend.wait_single(id, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(backend.wait_single(id, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(backend.reset_event(id), Ok(EventSignalState::Signaled));
    assert_eq!(backend.wait_single(id, 0), Ok(NtSyncWaitOutcome::TimedOut));
}

#[test]
fn mock_ntsync_auto_reset_event_consumes_signal_on_wait() {
    let mut backend = MockNtSyncBackend::default();
    let id =
        match backend.create_event(EventResetMode::Automatic, InitialEventState::Signaled) {
            Ok(object_id) => object_id,
            Err(err) => panic!("expected event creation success, got: {err:?}"),
        };

    assert_eq!(backend.wait_single(id, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(backend.wait_single(id, 0), Ok(NtSyncWaitOutcome::TimedOut));
}

#[test]
fn mock_ntsync_closed_or_unknown_object_returns_invalid_object() {
    let mut backend = MockNtSyncBackend::default();
    assert_eq!(
        backend.wait_single(NtSyncObjectId(99), 0),
        Err(NtSyncError::InvalidObject)
    );
    let id = match backend.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    {
        Ok(object_id) => object_id,
        Err(err) => panic!("expected event creation success, got: {err:?}"),
    };
    assert_eq!(backend.close_object(id), Ok(()));
    assert_eq!(backend.close_object(id), Err(NtSyncError::InvalidObject));
    assert_eq!(backend.set_event(id), Err(NtSyncError::InvalidObject));
}

#[test]
fn mock_ntsync_semaphore_respects_count_and_max_limit() {
    let mut backend = MockNtSyncBackend::default();
    let Ok(sem) = backend.create_semaphore(1, 2) else {
        panic!("expected semaphore creation");
    };
    assert_eq!(backend.wait_single(sem, 0), Ok(NtSyncWaitOutcome::Signaled));
    assert_eq!(backend.wait_single(sem, 0), Ok(NtSyncWaitOutcome::TimedOut));
    assert_eq!(backend.release_semaphore(sem, 2), Ok(0));
    assert_eq!(
        backend.release_semaphore(sem, 1),
        Err(NtSyncError::MaxCountExceeded)
    );
}

#[test]
fn mock_ntsync_mutex_supports_recursion_and_rejects_wrong_owner() {
    let mut backend = MockNtSyncBackend::default();
    let Ok(mutex) = backend.create_mutex(Some(ThreadId(10))) else {
        panic!("expected mutex creation");
    };
    assert_eq!(
        backend.release_mutex(mutex, ThreadId(20)),
        Err(NtSyncError::NotOwner)
    );
    assert_eq!(backend.release_mutex(mutex, ThreadId(10)), Ok(1));
    assert_eq!(
        backend.release_mutex(mutex, ThreadId(10)),
        Err(NtSyncError::NotOwner)
    );
}

#[test]
fn mock_ntsync_wait_multiple_any_and_all_semantics() {
    let mut backend = MockNtSyncBackend::default();
    let Ok(e1) = backend.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event 1");
    };
    let Ok(e2) = backend.create_event(EventResetMode::Manual, InitialEventState::Signaled)
    else {
        panic!("expected event 2");
    };
    assert_eq!(
        backend.wait_multiple(&[e1, e2], WaitMode::Any, 0),
        Ok(NtSyncWaitMultipleOutcome::Signaled(1))
    );
    assert_eq!(
        backend.wait_multiple(&[e1, e2], WaitMode::All, 0),
        Ok(NtSyncWaitMultipleOutcome::TimedOut)
    );
    assert_eq!(backend.set_event(e1), Ok(EventSignalState::Nonsignaled));
    assert_eq!(
        backend.wait_multiple(&[e1, e2], WaitMode::All, 0),
        Ok(NtSyncWaitMultipleOutcome::Signaled(0))
    );
}
