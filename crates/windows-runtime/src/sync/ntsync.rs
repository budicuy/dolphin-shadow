// Copyright (c) budicuy by dolphin developer 2026
//! Kontrak trait backend sinkronisasi NTSync bebas syscall (diverifikasi di bawah Miri).

use crate::core::nt_types::{ThreadId, WaitMode};

/// NtSyncObjectId - Identifikator objek sinkronisasi kernel (mis. file descriptor event).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NtSyncObjectId(pub u32);

const _: () = assert!(core::mem::size_of::<NtSyncObjectId>() == 4);

/// EventResetMode - Mode reset event NTSync (menggantikan parameter `bool` rawan tertukar).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventResetMode {
    /// Event otomatis kembali ke nonsignaled setelah satu wait berhasil.
    Automatic,
    /// Event tetap signaled hingga `reset_event` dipanggil secara eksplisit.
    Manual,
}

impl EventResetMode {
    /// from_win32_flag - Mengonversi flag `bManualReset` Win32 menjadi enum domain.
    ///
    /// # Parameters
    /// - `value`: Nilai integer Win32 (`0` = otomatis, non-nol = manual).
    ///
    /// # Returns
    /// `EventResetMode::Manual` bila non-nol, selain itu `EventResetMode::Automatic`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn from_win32_flag(value: i32) -> Self {
        if value != 0 {
            Self::Manual
        } else {
            Self::Automatic
        }
    }
}

/// InitialEventState - Keadaan awal event saat baru dibuat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialEventState {
    /// Event dibuat dalam keadaan belum signaled.
    Nonsignaled,
    /// Event dibuat dalam keadaan langsung signaled.
    Signaled,
}

impl InitialEventState {
    /// from_win32_flag - Mengonversi flag `bInitialState` Win32 menjadi enum domain.
    ///
    /// # Parameters
    /// - `value`: Nilai integer Win32 (`0` = nonsignaled, non-nol = signaled).
    ///
    /// # Returns
    /// `InitialEventState::Signaled` bila non-nol, selain itu `InitialEventState::Nonsignaled`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn from_win32_flag(value: i32) -> Self {
        if value != 0 {
            Self::Signaled
        } else {
            Self::Nonsignaled
        }
    }
}

/// EventSignalState - Keadaan sinyal event sebelum operasi set/reset dieksekusi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventSignalState {
    /// Sebelumnya nonsignaled.
    Nonsignaled,
    /// Sebelumnya signaled.
    Signaled,
}

/// NtSyncError - Kegagalan backend sinkronisasi NTSync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtSyncError {
    /// Perangkat `/dev/ntsync` tidak tersedia atau izin ditolak.
    Unavailable,
    /// Identifikator objek tidak dikenal atau sudah ditutup.
    InvalidObject,
    /// Thread pemanggil bukan pemilik mutex yang dilepas.
    NotOwner,
    /// Pelepasan semaphore melebihi `max_count`.
    MaxCountExceeded,
    /// Kegagalan `ioctl` atau syscall dengan kode `errno`.
    IoFailure(i32),
}

/// NtSyncWaitOutcome - Hasil operasi `wait_single`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtSyncWaitOutcome {
    /// Objek terpicu sebelum batas waktu berakhir.
    Signaled,
    /// Batas waktu tunggu habis sebelum objek terpicu.
    TimedOut,
}

/// NtSyncWaitMultipleOutcome - Hasil operasi `wait_multiple`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtSyncWaitMultipleOutcome {
    /// Objek terpicu; membawa indeks objek (`0` untuk `WaitMode::All`).
    Signaled(u32),
    /// Batas waktu tunggu habis sebelum syarat terpenuhi.
    TimedOut,
}

/// NtSyncBackend - Abstraksi backend NTSync untuk pemisahan host Linux dan unit test Miri.
pub trait NtSyncBackend {
    /// create_event - Membuat objek event NTSync baru.
    ///
    /// # Parameters
    /// - `reset_mode`: Mode reset otomatis atau manual.
    /// - `initial_state`: Keadaan sinyal awal event.
    ///
    /// # Returns
    /// `NtSyncObjectId` milik objek yang baru dibuat.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila backend gagal mengalokasikan objek.
    ///
    /// # Context
    /// Dapat dipanggil dari `linux-host` (`/dev/ntsync`) maupun mock in-memory di bawah Miri.
    fn create_event(
        &mut self,
        reset_mode: EventResetMode,
        initial_state: InitialEventState,
    ) -> Result<NtSyncObjectId, NtSyncError>;

    /// set_event - Mengubah status event menjadi signaled.
    ///
    /// # Parameters
    /// - `id`: Identifikator event target.
    ///
    /// # Returns
    /// `EventSignalState` sebelum pemanggilan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::InvalidObject` atau `IoFailure` bila gagal.
    ///
    /// # Context
    /// Memetakan langsung ke `NTSYNC_IOC_EVENT_SET` pada backend kernel Linux.
    fn set_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError>;

    /// reset_event - Mengubah status event menjadi nonsignaled.
    ///
    /// # Parameters
    /// - `id`: Identifikator event target.
    ///
    /// # Returns
    /// `EventSignalState` sebelum pemanggilan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::InvalidObject` atau `IoFailure` bila gagal.
    ///
    /// # Context
    /// Memetakan langsung ke `NTSYNC_IOC_EVENT_RESET` pada backend kernel Linux.
    fn reset_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError>;

    /// wait_single - Menunggu satu objek hingga signaled atau timeout habis.
    ///
    /// # Parameters
    /// - `id`: Identifikator event target.
    /// - `timeout_ms`: Batas waktu milidetik (`0` = poll, `u32::MAX` = tak terhingga).
    ///
    /// # Returns
    /// `NtSyncWaitOutcome::Signaled` atau `NtSyncWaitOutcome::TimedOut`.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::InvalidObject` atau `IoFailure` bila gagal.
    ///
    /// # Context
    /// Memetakan langsung ke `NTSYNC_IOC_WAIT_ANY` pada backend kernel Linux.
    fn wait_single(
        &mut self,
        id: NtSyncObjectId,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitOutcome, NtSyncError>;

    /// close_object - Menutup dan melepaskan objek NTSync.
    ///
    /// # Parameters
    /// - `id`: Identifikator objek yang akan ditutup.
    ///
    /// # Returns
    /// `Ok(())` bila berhasil ditutup.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::InvalidObject` bila objek sudah ditutup atau tidak dikenal.
    ///
    /// # Context
    /// Memetakan ke penutupan file descriptor objek pada backend kernel Linux.
    fn close_object(&mut self, id: NtSyncObjectId) -> Result<(), NtSyncError>;

    /// create_semaphore - Membuat objek semaphore NTSync baru.
    ///
    /// # Parameters
    /// - `initial_count`: Nilai awal semaphore.
    /// - `max_count`: Nilai maksimum semaphore (`>= 1` dan `>= initial_count`).
    ///
    /// # Returns
    /// `NtSyncObjectId` milik semaphore baru.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila parameter tidak valid atau backend gagal.
    ///
    /// # Context
    /// Memetakan ke `NTSYNC_IOC_CREATE_SEM`.
    fn create_semaphore(
        &mut self,
        initial_count: u32,
        max_count: u32,
    ) -> Result<NtSyncObjectId, NtSyncError>;

    /// release_semaphore - Menaikkan count semaphore sebanyak `release_count`.
    ///
    /// # Parameters
    /// - `id`: Identifikator semaphore target.
    /// - `release_count`: Jumlah slot yang dilepas (`>= 1`).
    ///
    /// # Returns
    /// Nilai count sebelum pelepasan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::MaxCountExceeded` bila melebihi batas maksimum.
    ///
    /// # Context
    /// Memetakan ke `NTSYNC_IOC_SEM_RELEASE`.
    fn release_semaphore(
        &mut self,
        id: NtSyncObjectId,
        release_count: u32,
    ) -> Result<u32, NtSyncError>;

    /// create_mutex - Membuat objek mutex NTSync rekursif baru.
    ///
    /// # Parameters
    /// - `initial_owner`: Thread ID pemilik awal bila langsung dimiliki.
    ///
    /// # Returns
    /// `NtSyncObjectId` milik mutex baru.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila backend gagal.
    ///
    /// # Context
    /// Memetakan ke `NTSYNC_IOC_CREATE_MUTEX`.
    fn create_mutex(
        &mut self,
        initial_owner: Option<ThreadId>,
    ) -> Result<NtSyncObjectId, NtSyncError>;

    /// release_mutex - Melepaskan satu tingkat kepemilikan mutex oleh `owner`.
    ///
    /// # Parameters
    /// - `id`: Identifikator mutex target.
    /// - `owner`: Thread ID pemanggil yang wajib cocok dengan pemilik aktif.
    ///
    /// # Returns
    /// Nilai recursion count sebelum pelepasan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::NotOwner` bila bukan pemilik aktif.
    ///
    /// # Context
    /// Memetakan ke `NTSYNC_IOC_MUTEX_UNLOCK`.
    fn release_mutex(&mut self, id: NtSyncObjectId, owner: ThreadId) -> Result<u32, NtSyncError>;

    /// wait_multiple - Menunggu beberapa objek NTSync secara atomik (`Any` atau `All`).
    ///
    /// # Parameters
    /// - `ids`: Daftar objek tunggu non-kosong.
    /// - `mode`: `WaitMode::Any` atau `WaitMode::All`.
    /// - `timeout_ms`: Batas waktu milidetik (`0` = poll, `u32::MAX` = tak terhingga).
    ///
    /// # Returns
    /// `NtSyncWaitMultipleOutcome::Signaled(index)` atau `TimedOut`.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila daftar kosong, objek tidak valid, atau `ioctl` gagal.
    ///
    /// # Context
    /// Memetakan ke `NTSYNC_IOC_WAIT_ANY` atau `NTSYNC_IOC_WAIT_ALL`.
    fn wait_multiple(
        &mut self,
        ids: &[NtSyncObjectId],
        mode: WaitMode,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitMultipleOutcome, NtSyncError>;
}

#[cfg(test)]
mod tests {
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
}
