// Copyright (c) budicuy by dolphin developer 2026
//! Driver kernel Linux `/dev/ntsync` nyata (NTSync-only, tanpa fallback Fsync/Esync).

use smallvec::SmallVec;
use windows_runtime::core::nt_types::{ThreadId, WaitMode};
use windows_runtime::sync::ntsync::{
    EventResetMode, EventSignalState, InitialEventState, NtSyncBackend, NtSyncError,
    NtSyncObjectId, NtSyncWaitMultipleOutcome, NtSyncWaitOutcome,
};
use windows_runtime::INFINITE;

use crate::HostError;
use crate::platform::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_NONBLOCK, O_RDWR, sys_close,
    sys_clock_gettime_monotonic_ns, sys_ioctl, sys_openat,
};

const NTSYNC_DEVICE_PATH: &[u8] = b"/dev/ntsync\0";
const NTSYNC_IOC_CREATE_SEM: u64 = 0x4008_4E80;
const NTSYNC_IOC_SEM_RELEASE: u64 = 0xC004_4E81;
const NTSYNC_IOC_WAIT_ANY: u64 = 0xC028_4E82;
const NTSYNC_IOC_WAIT_ALL: u64 = 0xC028_4E83;
const NTSYNC_IOC_CREATE_MUTEX: u64 = 0x4008_4E84;
const NTSYNC_IOC_MUTEX_UNLOCK: u64 = 0xC008_4E85;
const NTSYNC_IOC_CREATE_EVENT: u64 = 0x4008_4E87;
const NTSYNC_IOC_EVENT_SET: u64 = 0x8004_4E88;
const NTSYNC_IOC_EVENT_RESET: u64 = 0x8004_4E89;

#[repr(C)]
struct NtSyncSemArgs {
    count: u32,
    max: u32,
}

const _: () = assert!(core::mem::size_of::<NtSyncSemArgs>() == 8);

#[repr(C)]
struct NtSyncMutexArgs {
    owner: u32,
    count: u32,
}

const _: () = assert!(core::mem::size_of::<NtSyncMutexArgs>() == 8);

#[repr(C)]
struct NtSyncEventArgs {
    manual: u32,
    signaled: u32,
}

const _: () = assert!(core::mem::size_of::<NtSyncEventArgs>() == 8);

#[repr(C)]
struct NtSyncWaitArgs {
    timeout: u64,
    objs: u64,
    count: u32,
    index: u32,
    flags: u32,
    owner: u32,
    alert: u32,
    pad: u32,
}

const _: () = assert!(core::mem::size_of::<NtSyncWaitArgs>() == 40);

/// LinuxNtSyncDevice - Handle aktif ke perangkat kernel `/dev/ntsync`.
#[derive(Debug)]
pub struct LinuxNtSyncDevice {
    device_fd: FileDescriptor,
}

impl LinuxNtSyncDevice {
    /// open - Membuka perangkat `/dev/ntsync` default tanpa fallback.
    ///
    /// # Returns
    /// Instance `LinuxNtSyncDevice` aktif.
    ///
    /// # Errors
    /// Mengembalikan `HostError::NtSyncUnavailable` bila perangkat tidak tersedia atau izin ditolak.
    ///
    /// # Context
    /// Proyek ini NTSync-only; kegagalan membuka `/dev/ntsync` menghentikan inisialisasi secara tegas.
    pub fn open() -> Result<Self, HostError> {
        Self::open_path(NTSYNC_DEVICE_PATH)
    }

    /// open_path - Membuka path perangkat NTSync null-terminated (berguna untuk pengujian error).
    ///
    /// # Parameters
    /// - `path_nul`: Path perangkat diakhiri `\0`.
    ///
    /// # Returns
    /// Instance `LinuxNtSyncDevice` aktif.
    ///
    /// # Errors
    /// Mengembalikan `HostError::NtSyncUnavailable` bila `openat` gagal.
    ///
    /// # Context
    /// Hanya dipakai untuk membuka `/dev/ntsync` atau memverifikasi jalur kegagalan pada unit test.
    pub fn open_path(path_nul: &[u8]) -> Result<Self, HostError> {
        let fd = sys_openat(
            FileDescriptor::AT_FDCWD,
            path_nul,
            O_RDWR | O_CLOEXEC | O_NONBLOCK,
            0,
        )
        .map_err(HostError::NtSyncUnavailable)?;
        Ok(Self { device_fd: fd })
    }

    /// device_fd - Mengembalikan file descriptor `/dev/ntsync` untuk operasi wait lock-free.
    pub fn device_fd(&self) -> FileDescriptor {
        self.device_fd
    }

    /// from_inherited_fd - Mengadopsi file descriptor `/dev/ntsync` yang diwariskan dari proses induk.
    ///
    /// # Parameters
    /// - `fd`: Descriptor `/dev/ntsync` aktif milik pohon proses yang sama (`WIN64_NTSYNC_DEVICE_FD`).
    ///
    /// # Returns
    /// Instance `LinuxNtSyncDevice` yang berbagi `struct ntsync_device` kernel dengan induk.
    pub fn from_inherited_fd(fd: FileDescriptor) -> Self {
        Self { device_fd: fd }
    }

    fn event_fd_from_id(id: NtSyncObjectId) -> Result<FileDescriptor, NtSyncError> {
        let raw = i32::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        Ok(FileDescriptor::from_raw(raw))
    }

    fn compute_timeout_ns(timeout_ms: u32) -> Result<u64, NtSyncError> {
        if timeout_ms == INFINITE {
            Ok(u64::MAX)
        } else if timeout_ms == 0 {
            Ok(0)
        } else {
            let now_ns =
                sys_clock_gettime_monotonic_ns().map_err(|err| NtSyncError::IoFailure(err.0))?;
            Ok(now_ns.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000)))
        }
    }

    /// set_event_raw - Menjadikan event NTSync signaled tanpa memerlukan borrow mutable perangkat.
    ///
    /// # Parameters
    /// - `id`: Identifikator event target.
    ///
    /// # Returns
    /// `EventSignalState` sebelum pemanggilan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila `ioctl` gagal.
    ///
    /// # Context
    /// Aman dipanggil di luar `FutexLock<SharedRuntimeState>` selama fd masih hidup.
    pub fn set_event_raw_fd(event_fd: FileDescriptor) -> Result<EventSignalState, NtSyncError> {
        let mut previous: u32 = 0;
        sys_ioctl(
            event_fd,
            NTSYNC_IOC_EVENT_SET,
            core::ptr::from_mut(&mut previous).cast::<u8>(),
        )
        .map_err(|err| NtSyncError::IoFailure(err.0))?;
        Ok(if previous != 0 {
            EventSignalState::Signaled
        } else {
            EventSignalState::Nonsignaled
        })
    }

    pub fn set_event_raw(id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
        let event_fd = Self::event_fd_from_id(id)?;
        let mut previous: u32 = 0;
        sys_ioctl(
            event_fd,
            NTSYNC_IOC_EVENT_SET,
            core::ptr::from_mut(&mut previous).cast::<u8>(),
        )
        .map_err(|err| NtSyncError::IoFailure(err.0))?;
        Ok(if previous != 0 {
            EventSignalState::Signaled
        } else {
            EventSignalState::Nonsignaled
        })
    }

    /// reset_event_raw - Menjadikan event NTSync nonsignaled tanpa memerlukan borrow mutable perangkat.
    ///
    /// # Parameters
    /// - `id`: Identifikator event target.
    ///
    /// # Returns
    /// `EventSignalState` sebelum pemanggilan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila `ioctl` gagal.
    ///
    /// # Context
    /// Aman dipanggil di luar `FutexLock<SharedRuntimeState>`.
    pub fn reset_event_raw(id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
        let event_fd = Self::event_fd_from_id(id)?;
        let mut previous: u32 = 0;
        sys_ioctl(
            event_fd,
            NTSYNC_IOC_EVENT_RESET,
            core::ptr::from_mut(&mut previous).cast::<u8>(),
        )
        .map_err(|err| NtSyncError::IoFailure(err.0))?;
        Ok(if previous != 0 {
            EventSignalState::Signaled
        } else {
            EventSignalState::Nonsignaled
        })
    }

    /// release_semaphore_raw - Menaikkan count semaphore tanpa memerlukan borrow mutable perangkat.
    ///
    /// # Parameters
    /// - `id`: Identifikator semaphore target.
    /// - `release_count`: Jumlah slot yang dilepas.
    ///
    /// # Returns
    /// Count semaphore sebelum pelepasan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::MaxCountExceeded` bila melebihi batas maksimum.
    ///
    /// # Context
    /// Aman dipanggil di luar `FutexLock<SharedRuntimeState>`.
    pub fn release_semaphore_raw(
        id: NtSyncObjectId,
        release_count: u32,
    ) -> Result<u32, NtSyncError> {
        let sem_fd = Self::event_fd_from_id(id)?;
        let mut count_arg = release_count;
        match sys_ioctl(
            sem_fd,
            NTSYNC_IOC_SEM_RELEASE,
            core::ptr::from_mut(&mut count_arg).cast::<u8>(),
        ) {
            Ok(_) => Ok(count_arg),
            Err(Errno::EOVERFLOW) => Err(NtSyncError::MaxCountExceeded),
            Err(err) => Err(NtSyncError::IoFailure(err.0)),
        }
    }

    /// release_mutex_raw - Melepaskan satu tingkat kepemilikan mutex tanpa borrow mutable perangkat.
    ///
    /// # Parameters
    /// - `id`: Identifikator mutex target.
    /// - `owner`: Thread ID pemanggil.
    ///
    /// # Returns
    /// Recursion count sebelum pelepasan.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError::NotOwner` bila bukan pemilik aktif.
    ///
    /// # Context
    /// Aman dipanggil di luar `FutexLock<SharedRuntimeState>`.
    pub fn release_mutex_raw(id: NtSyncObjectId, owner: ThreadId) -> Result<u32, NtSyncError> {
        let mutex_fd = Self::event_fd_from_id(id)?;
        let mut args = NtSyncMutexArgs {
            owner: owner.0,
            count: 0,
        };
        match sys_ioctl(
            mutex_fd,
            NTSYNC_IOC_MUTEX_UNLOCK,
            core::ptr::from_mut(&mut args).cast::<u8>(),
        ) {
            Ok(_) => Ok(args.count),
            Err(Errno::EPERM) => Err(NtSyncError::NotOwner),
            Err(err) => Err(NtSyncError::IoFailure(err.0)),
        }
    }

    /// wait_single_raw - Menunggu satu objek NTSync tanpa memegang lock shared runtime.
    ///
    /// # Parameters
    /// - `device_fd`: File descriptor `/dev/ntsync`.
    /// - `id`: Identifikator objek target.
    /// - `timeout_ms`: Batas waktu milidetik.
    ///
    /// # Returns
    /// `NtSyncWaitOutcome::Signaled` atau `TimedOut`.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila `ioctl` gagal.
    ///
    /// # Context
    /// Wajib dipanggil di luar `FutexLock<SharedRuntimeState>` untuk mencegah deadlock.
    pub fn wait_single_raw(
        device_fd: FileDescriptor,
        id: NtSyncObjectId,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitOutcome, NtSyncError> {
        match Self::wait_multiple_raw(device_fd, &[id], WaitMode::Any, timeout_ms)? {
            NtSyncWaitMultipleOutcome::Signaled(_) => Ok(NtSyncWaitOutcome::Signaled),
            NtSyncWaitMultipleOutcome::TimedOut => Ok(NtSyncWaitOutcome::TimedOut),
        }
    }

    /// wait_multiple_raw - Menunggu banyak objek NTSync tanpa memegang lock shared runtime.
    ///
    /// # Parameters
    /// - `device_fd`: File descriptor `/dev/ntsync`.
    /// - `ids`: Daftar objek tunggu non-kosong.
    /// - `mode`: `WaitMode::Any` atau `WaitMode::All`.
    /// - `timeout_ms`: Batas waktu milidetik.
    ///
    /// # Returns
    /// `NtSyncWaitMultipleOutcome::Signaled(index)` atau `TimedOut`.
    ///
    /// # Errors
    /// Mengembalikan `NtSyncError` bila daftar kosong atau `ioctl` gagal.
    ///
    /// # Context
    /// Menggunakan `owner: sys_gettid()` sesuai syarat kernel `/dev/ntsync`.
    pub fn wait_multiple_raw(
        device_fd: FileDescriptor,
        ids: &[NtSyncObjectId],
        mode: WaitMode,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitMultipleOutcome, NtSyncError> {
        if ids.is_empty() {
            return Err(NtSyncError::InvalidObject);
        }
        let mut fds: SmallVec<[i32; 64]> = SmallVec::new();
        for id in ids {
            fds.push(Self::event_fd_from_id(*id)?.as_raw());
        }
        let timeout = Self::compute_timeout_ns(timeout_ms)?;
        let count = u32::try_from(fds.len()).map_err(|_| NtSyncError::InvalidObject)?;
        let objs_addr = u64::try_from(fds.as_mut_ptr().addr())
            .map_err(|_| NtSyncError::InvalidObject)?;
        let mut args = NtSyncWaitArgs {
            timeout,
            objs: objs_addr,
            count,
            index: 0,
            flags: 0,
            // Kernel `/dev/ntsync` mewajibkan `owner != 0` pada `WAIT_ANY`/`WAIT_ALL`.
            owner: crate::runtime::thread::ThreadContext::fast_current_tid(),
            alert: 0,
            pad: 0,
        };
        let ioctl_req = match mode {
            WaitMode::Any => NTSYNC_IOC_WAIT_ANY,
            WaitMode::All => NTSYNC_IOC_WAIT_ALL,
        };
        match sys_ioctl(
            device_fd,
            ioctl_req,
            core::ptr::from_mut(&mut args).cast::<u8>(),
        ) {
            Ok(_) => Ok(NtSyncWaitMultipleOutcome::Signaled(match mode {
                WaitMode::Any => args.index,
                WaitMode::All => 0,
            })),
            Err(Errno::ETIMEDOUT) => Ok(NtSyncWaitMultipleOutcome::TimedOut),
            Err(err) => Err(NtSyncError::IoFailure(err.0)),
        }
    }
}

impl Drop for LinuxNtSyncDevice {
    fn drop(&mut self) {
        let _ = sys_close(self.device_fd);
    }
}

impl NtSyncBackend for LinuxNtSyncDevice {
    fn create_event(
        &mut self,
        reset_mode: EventResetMode,
        initial_state: InitialEventState,
    ) -> Result<NtSyncObjectId, NtSyncError> {
        let mut args = NtSyncEventArgs {
            manual: match reset_mode {
                EventResetMode::Automatic => 0,
                EventResetMode::Manual => 1,
            },
            signaled: match initial_state {
                InitialEventState::Nonsignaled => 0,
                InitialEventState::Signaled => 1,
            },
        };
        let fd_u64 = sys_ioctl(
            self.device_fd,
            NTSYNC_IOC_CREATE_EVENT,
            core::ptr::from_mut(&mut args).cast::<u8>(),
        )
        .map_err(|err| NtSyncError::IoFailure(err.0))?;
        let id = u32::try_from(fd_u64).map_err(|_| NtSyncError::InvalidObject)?;
        Ok(NtSyncObjectId(id))
    }

    fn set_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
        Self::set_event_raw(id)
    }

    fn reset_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
        Self::reset_event_raw(id)
    }

    fn wait_single(
        &mut self,
        id: NtSyncObjectId,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitOutcome, NtSyncError> {
        Self::wait_single_raw(self.device_fd, id, timeout_ms)
    }

    fn close_object(&mut self, id: NtSyncObjectId) -> Result<(), NtSyncError> {
        let event_fd = Self::event_fd_from_id(id)?;
        sys_close(event_fd).map_err(|_| NtSyncError::InvalidObject)
    }

    fn create_semaphore(
        &mut self,
        initial_count: u32,
        max_count: u32,
    ) -> Result<NtSyncObjectId, NtSyncError> {
        let mut args = NtSyncSemArgs {
            count: initial_count,
            max: max_count,
        };
        let fd_u64 = sys_ioctl(
            self.device_fd,
            NTSYNC_IOC_CREATE_SEM,
            core::ptr::from_mut(&mut args).cast::<u8>(),
        )
        .map_err(|err| NtSyncError::IoFailure(err.0))?;
        let id = u32::try_from(fd_u64).map_err(|_| NtSyncError::InvalidObject)?;
        Ok(NtSyncObjectId(id))
    }

    fn release_semaphore(
        &mut self,
        id: NtSyncObjectId,
        release_count: u32,
    ) -> Result<u32, NtSyncError> {
        Self::release_semaphore_raw(id, release_count)
    }

    fn create_mutex(
        &mut self,
        initial_owner: Option<ThreadId>,
    ) -> Result<NtSyncObjectId, NtSyncError> {
        let (owner, count) = match initial_owner {
            Some(tid) => (tid.0, 1),
            None => (0, 0),
        };
        let mut args = NtSyncMutexArgs { owner, count };
        let fd_u64 = sys_ioctl(
            self.device_fd,
            NTSYNC_IOC_CREATE_MUTEX,
            core::ptr::from_mut(&mut args).cast::<u8>(),
        )
        .map_err(|err| NtSyncError::IoFailure(err.0))?;
        let id = u32::try_from(fd_u64).map_err(|_| NtSyncError::InvalidObject)?;
        Ok(NtSyncObjectId(id))
    }

    fn release_mutex(&mut self, id: NtSyncObjectId, owner: ThreadId) -> Result<u32, NtSyncError> {
        Self::release_mutex_raw(id, owner)
    }

    fn wait_multiple(
        &mut self,
        ids: &[NtSyncObjectId],
        mode: WaitMode,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitMultipleOutcome, NtSyncError> {
        Self::wait_multiple_raw(self.device_fd, ids, mode, timeout_ms)
    }
}

#[cfg(test)]
mod tests {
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
}
