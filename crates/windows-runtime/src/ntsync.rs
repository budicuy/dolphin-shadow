// Copyright (c) budicuy by dolphin developer 2026
//! Kontrak trait backend sinkronisasi NTSync bebas syscall (diverifikasi di bawah Miri).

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
    /// - `id`: Identifikator event yang akan ditutup.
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
}

#[cfg(test)]
mod tests {
    use smallvec::SmallVec;

    use super::*;

    #[derive(Clone, Copy)]
    struct MockEvent {
        reset_mode: EventResetMode,
        signaled: bool,
    }

    #[derive(Default)]
    struct MockNtSyncBackend {
        slots: SmallVec<[Option<MockEvent>; 8]>,
    }

    impl NtSyncBackend for MockNtSyncBackend {
        fn create_event(
            &mut self,
            reset_mode: EventResetMode,
            initial_state: InitialEventState,
        ) -> Result<NtSyncObjectId, NtSyncError> {
            let id = u32::try_from(self.slots.len()).map_err(|_| NtSyncError::Unavailable)?;
            self.slots.push(Some(MockEvent {
                reset_mode,
                signaled: initial_state == InitialEventState::Signaled,
            }));
            Ok(NtSyncObjectId(id))
        }

        fn set_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
            let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
            let Some(Some(event)) = self.slots.get_mut(index) else {
                return Err(NtSyncError::InvalidObject);
            };
            let prev = if event.signaled {
                EventSignalState::Signaled
            } else {
                EventSignalState::Nonsignaled
            };
            event.signaled = true;
            Ok(prev)
        }

        fn reset_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
            let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
            let Some(Some(event)) = self.slots.get_mut(index) else {
                return Err(NtSyncError::InvalidObject);
            };
            let prev = if event.signaled {
                EventSignalState::Signaled
            } else {
                EventSignalState::Nonsignaled
            };
            event.signaled = false;
            Ok(prev)
        }

        fn wait_single(
            &mut self,
            id: NtSyncObjectId,
            _timeout_ms: u32,
        ) -> Result<NtSyncWaitOutcome, NtSyncError> {
            let index = usize::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
            let Some(Some(event)) = self.slots.get_mut(index) else {
                return Err(NtSyncError::InvalidObject);
            };
            if event.signaled {
                if event.reset_mode == EventResetMode::Automatic {
                    event.signaled = false;
                }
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
}
