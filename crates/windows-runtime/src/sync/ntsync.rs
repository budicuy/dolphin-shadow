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
#[path = "ntsync_tests.rs"]
mod tests;
