// Copyright (c) budicuy by dolphin developer 2026
//! Driver kernel Linux `/dev/ntsync` nyata (NTSync-only, tanpa fallback Fsync/Esync).

use windows_runtime::INFINITE;
use windows_runtime::ntsync::{
    EventResetMode, EventSignalState, InitialEventState, NtSyncBackend, NtSyncError,
    NtSyncObjectId, NtSyncWaitOutcome,
};

use crate::HostError;
use crate::syscall::{
    Errno, FileDescriptor, O_CLOEXEC, O_NONBLOCK, O_RDWR, sys_close,
    sys_clock_gettime_monotonic_ns, sys_gettid, sys_ioctl, sys_openat,
};

const NTSYNC_DEVICE_PATH: &[u8] = b"/dev/ntsync\0";
const NTSYNC_IOC_CREATE_EVENT: u64 = 0x4008_4E87;
const NTSYNC_IOC_EVENT_SET: u64 = 0x8004_4E88;
const NTSYNC_IOC_EVENT_RESET: u64 = 0x8004_4E89;
const NTSYNC_IOC_WAIT_ANY: u64 = 0xC028_4E82;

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

    fn event_fd_from_id(id: NtSyncObjectId) -> Result<FileDescriptor, NtSyncError> {
        let raw = i32::try_from(id.0).map_err(|_| NtSyncError::InvalidObject)?;
        Ok(FileDescriptor::from_raw(raw))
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

    fn reset_event(&mut self, id: NtSyncObjectId) -> Result<EventSignalState, NtSyncError> {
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

    fn wait_single(
        &mut self,
        id: NtSyncObjectId,
        timeout_ms: u32,
    ) -> Result<NtSyncWaitOutcome, NtSyncError> {
        let event_fd = Self::event_fd_from_id(id)?;
        let timeout = if timeout_ms == INFINITE {
            u64::MAX
        } else if timeout_ms == 0 {
            0
        } else {
            let now_ns =
                sys_clock_gettime_monotonic_ns().map_err(|err| NtSyncError::IoFailure(err.0))?;
            now_ns.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000))
        };

        let mut objs = [event_fd.as_raw()];
        let objs_addr = u64::try_from(core::ptr::from_mut(&mut objs).addr())
            .map_err(|_| NtSyncError::InvalidObject)?;
        let mut args = NtSyncWaitArgs {
            timeout,
            objs: objs_addr,
            count: 1,
            index: 0,
            flags: 0,
            // Kernel `/dev/ntsync` mewajibkan `owner != 0` pada `NTSYNC_IOC_WAIT_ANY`;
            // gunakan Thread ID Linux aktif agar selaras dengan identitas thread Win64.
            owner: sys_gettid(),
            alert: 0,
            pad: 0,
        };

        match sys_ioctl(
            self.device_fd,
            NTSYNC_IOC_WAIT_ANY,
            core::ptr::from_mut(&mut args).cast::<u8>(),
        ) {
            Ok(_) => Ok(NtSyncWaitOutcome::Signaled),
            Err(Errno::ETIMEDOUT) => Ok(NtSyncWaitOutcome::TimedOut),
            Err(err) => Err(NtSyncError::IoFailure(err.0)),
        }
    }

    fn close_object(&mut self, id: NtSyncObjectId) -> Result<(), NtSyncError> {
        let event_fd = Self::event_fd_from_id(id)?;
        sys_close(event_fd).map_err(|_| NtSyncError::InvalidObject)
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
}
