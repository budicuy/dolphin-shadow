// Copyright (c) budicuy by dolphin developer 2026
//! Peluncur worker thread guest berbasis RAII (`spawn_typed_worker<T>`).

extern crate alloc;

use alloc::boxed::Box;
use windows_runtime::core::nt_types::Win32Error;

use crate::win32::kernel32::{
    ThreadLaunchOutcome, create_thread_checked, create_thread_detached, win64_close_handle,
};

struct WorkerEnvelope<T> {
    payload: T,
    entry: fn(T) -> u32,
}

struct BoxedRawGuard<T> {
    raw: *mut WorkerEnvelope<T>,
}

impl<T> BoxedRawGuard<T> {
    fn new(envelope: WorkerEnvelope<T>) -> Self {
        Self {
            raw: Box::into_raw(Box::new(envelope)),
        }
    }

    fn as_ptr(&self) -> *mut u8 {
        self.raw.cast::<u8>()
    }

    fn disarm(&mut self) {
        self.raw = core::ptr::null_mut();
    }
}

impl<T> Drop for BoxedRawGuard<T> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` berasal dari `Box::into_raw` dan belum diserahkan ke OS thread.
            unsafe { drop(Box::from_raw(self.raw)) };
            self.raw = core::ptr::null_mut();
        }
    }
}

extern "win64" fn typed_worker_trampoline<T: Send + 'static>(raw: *mut u8) -> u32 {
    if raw.is_null() {
        return 0;
    }
    // SAFETY: `raw` berasal dari `BoxedRawGuard::new` dan kepemilikannya diserahkan eksklusif
    // saat thread worker berhasil diluncurkan.
    // Unboxing dilakukan sebelum `entry(payload)` agar alokasi `Box` langsung bebas meski `entry`
    // mengakhiri thread via `ExitThread` (`siglongjmp`).
    let WorkerEnvelope { payload, entry } = unsafe { *Box::from_raw(raw.cast::<WorkerEnvelope<T>>()) };
    entry(payload)
}

/// SpawnedWorker - Handle RAII atas thread pekerja guest yang diluncurkan `spawn_typed_worker`.
///
/// Jika tidak diambil melalui `into_raw_handle()`, handle thread otomatis ditutup saat `Drop`.
pub(crate) struct SpawnedWorker {
    handle: u64,
}

impl SpawnedWorker {
    /// into_raw_handle - Menyerahkan handle Win32 mentah (jika ada) ke pemanggil tanpa menutupnya.
    pub(crate) fn into_raw_handle(mut self) -> Option<u64> {
        let h = self.handle;
        self.handle = 0;
        if h == 0 { None } else { Some(h) }
    }
}

impl Drop for SpawnedWorker {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _ = win64_close_handle(self.handle);
            self.handle = 0;
        }
    }
}

fn spawn_typed_worker_with<T: Send + 'static, F>(
    payload: T,
    entry: fn(T) -> u32,
    launcher: F,
) -> Result<SpawnedWorker, Win32Error>
where
    F: FnOnce(extern "win64" fn(*mut u8) -> u32, *mut u8) -> ThreadLaunchOutcome,
{
    let mut guard = BoxedRawGuard::new(WorkerEnvelope { payload, entry });
    match launcher(typed_worker_trampoline::<T>, guard.as_ptr()) {
        ThreadLaunchOutcome::Started(handle) => {
            guard.disarm();
            Ok(SpawnedWorker { handle })
        }
        ThreadLaunchOutcome::StartedWithoutHandle => {
            // Child thread sudah berjalan dan memiliki `WorkerEnvelope<T>`; kembalikan `Ok` dengan
            // handle `0` agar pemanggil tidak membatalkan resource/FD yang sedang dipakai worker.
            guard.disarm();
            Ok(SpawnedWorker { handle: 0 })
        }
        ThreadLaunchOutcome::FailedPreSpawn => Err(Win32Error::ERROR_NOT_ENOUGH_MEMORY),
    }
}

/// spawn_typed_worker - Meluncurkan thread pekerja guest dengan payload bertipe `T` dan handle RAII.
pub(crate) fn spawn_typed_worker<T: Send + 'static>(
    payload: T,
    entry: fn(T) -> u32,
) -> Result<SpawnedWorker, Win32Error> {
    spawn_typed_worker_with(payload, entry, |trampoline, param| {
        create_thread_checked(0, Some(trampoline), param, 0, core::ptr::null_mut())
    })
}

/// spawn_typed_worker_detached - Meluncurkan thread pekerja detached tanpa mengalokasikan slot `HandleTable`.
pub(crate) fn spawn_typed_worker_detached<T: Send + 'static>(
    payload: T,
    entry: fn(T) -> u32,
) -> Result<(), Win32Error> {
    spawn_typed_worker_with(payload, entry, |trampoline, param| {
        create_thread_detached(0, Some(trampoline), param, 0, core::ptr::null_mut())
    })
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn spawn_typed_worker_drops_payload_on_spawn_error_and_transfers_on_success() {
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        // 1. Jalur gagal: launcher mengembalikan handle 0 -> payload di-drop tepat 1 kali.
        let fail_drops = Arc::new(AtomicUsize::new(0));
        let err = spawn_typed_worker_with(
            DropCounter(Arc::clone(&fail_drops)),
            |_p| 0,
            |_entry, _param| ThreadLaunchOutcome::FailedPreSpawn,
        );
        assert_eq!(err.err(), Some(Win32Error::ERROR_NOT_ENOUGH_MEMORY));
        assert_eq!(fail_drops.load(Ordering::Acquire), 1);

        // 2. Jalur sukses: launcher menjalankan trampoline langsung -> payload ditransfer & di-drop tepat 1 kali.
        let ok_drops = Arc::new(AtomicUsize::new(0));
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_clone = Arc::clone(&ran);
        let res = spawn_typed_worker_with(
            (DropCounter(Arc::clone(&ok_drops)), ran_clone),
            |(_dc, flag)| {
                flag.fetch_add(1, Ordering::AcqRel);
                7
            },
            |entry, param| {
                assert_eq!(entry(param), 7);
                ThreadLaunchOutcome::Started(0x42)
            },
        );
        let Ok(worker) = res else {
            panic!("expected Ok(SpawnedWorker)");
        };
        assert_eq!(worker.into_raw_handle(), Some(0x42));
        assert_eq!(ran.load(Ordering::Acquire), 1);
        assert_eq!(ok_drops.load(Ordering::Acquire), 1);
    }

    #[test]
    fn spawn_typed_worker_disarms_guard_on_post_spawn_handle_failure() {
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let res = spawn_typed_worker_with(
            DropCounter(Arc::clone(&drops)),
            |_p| 0,
            |entry, param| {
                // Simulasi child thread sudah mulai dan mengonsumsi payload, lalu `HandleTable::insert` gagal.
                let _ = entry(param);
                ThreadLaunchOutcome::StartedWithoutHandle
            },
        );
        let Ok(worker) = res else {
            panic!("StartedWithoutHandle means worker IS already running; must return Ok so callers never rollback/double-close");
        };
        assert_eq!(worker.into_raw_handle(), None);
        assert_eq!(
            drops.load(Ordering::Acquire),
            1,
            "post-spawn handle failure must not double-drop payload"
        );
    }
}
