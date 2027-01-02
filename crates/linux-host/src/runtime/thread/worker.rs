// Copyright (c) budicuy by dolphin developer 2026
//! Peluncur worker thread guest berbasis RAII (`spawn_typed_worker<T>`).

extern crate alloc;

use alloc::boxed::Box;
use windows_runtime::core::nt_types::Win32Error;

use crate::win32::kernel32::{ThreadLaunchOutcome, create_thread_checked, win64_close_handle};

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
    // saat `spawn_typed_worker_with` menerima handle thread non-nol.
    let envelope = unsafe { Box::from_raw(raw.cast::<WorkerEnvelope<T>>()) };
    (envelope.entry)(envelope.payload)
}

/// SpawnedWorker - Handle RAII atas thread pekerja guest yang diluncurkan `spawn_typed_worker`.
///
/// Jika tidak diambil melalui `into_raw_handle()`, handle thread otomatis ditutup saat `Drop`.
pub(crate) struct SpawnedWorker {
    handle: u64,
}

impl SpawnedWorker {
    /// into_raw_handle - Menyerahkan handle Win32 mentah ke pemanggil tanpa menutupnya.
    pub(crate) fn into_raw_handle(mut self) -> u64 {
        let h = self.handle;
        self.handle = 0;
        h
    }

    /// detach - Melepaskan handle thread dengan menutupnya melalui `Drop`.
    pub(crate) fn detach(self) {
        drop(self);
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
            // Child thread sudah berjalan dan memiliki `WorkerEnvelope<T>`; cegah double-free.
            guard.disarm();
            Err(Win32Error::ERROR_NOT_ENOUGH_MEMORY)
        }
        ThreadLaunchOutcome::FailedPreSpawn => Err(Win32Error::ERROR_NOT_ENOUGH_MEMORY),
    }
}

/// spawn_typed_worker - Meluncurkan thread pekerja guest dengan payload bertipe `T` secara RAII.
///
/// # Parameters
/// - `payload`: Data yang dipindahkan secara eksklusif ke thread pekerja baru.
/// - `entry`: Fungsi titik masuk Rust biasa yang menerima `payload` dan mengembalikan kode keluar `u32`.
///
/// # Returns
/// `Ok(SpawnedWorker)` saat thread berhasil diluncurkan.
///
/// # Errors
/// Mengembalikan `Win32Error::ERROR_NOT_ENOUGH_MEMORY` bila peluncuran gagal (dan `payload`
/// otomatis di-drop oleh RAII guard tanpa kebocoran).
pub(crate) fn spawn_typed_worker<T: Send + 'static>(
    payload: T,
    entry: fn(T) -> u32,
) -> Result<SpawnedWorker, Win32Error> {
    spawn_typed_worker_with(payload, entry, |trampoline, param| {
        create_thread_checked(0, Some(trampoline), param, 0, core::ptr::null_mut())
    })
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
        assert_eq!(worker.into_raw_handle(), 0x42);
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
        let err = spawn_typed_worker_with(
            DropCounter(Arc::clone(&drops)),
            |_p| 0,
            |entry, param| {
                // Simulasi child thread sudah mulai dan mengonsumsi payload, lalu `HandleTable::insert` gagal.
                let _ = entry(param);
                ThreadLaunchOutcome::StartedWithoutHandle
            },
        );
        assert_eq!(err.err(), Some(Win32Error::ERROR_NOT_ENOUGH_MEMORY));
        assert_eq!(
            drops.load(Ordering::Acquire),
            1,
            "post-spawn handle failure must not double-drop payload"
        );
    }
}
