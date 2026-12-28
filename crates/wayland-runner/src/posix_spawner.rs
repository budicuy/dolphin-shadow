// Copyright (c) budicuy by dolphin developer 2026
//! `PosixThreadSpawner` berbasis `pthread_create` agar `FS`/TCB glibc aman untuk Vulkan dan Wayland.

use core::arch::asm;
use core::ffi::c_void;
use core::ptr::NonNull;
use linux_host::HostError;
use linux_host::thread_manager::{
    ThreadControlBlock, ThreadLaunchRequest, ThreadSpawner, destroy_unused_child_bootstrap,
    prepare_child_bootstrap, run_child_bootstrap_and_return,
};
use linux_host::finalize_thread_exit_without_os_exit;
use windows_runtime::nt_types::ThreadId;

use crate::ffi::{PthreadT, pthread_exit_now, pthread_join_raw, pthread_spawn_raw};

/// PosixThreadSpawner - Spawner thread guest berbasis `pthread_create`/`pthread_join`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PosixThreadSpawner;

/// Instance statis `PosixThreadSpawner` untuk `win64-wayland-runner`.
pub static POSIX_THREAD_SPAWNER: PosixThreadSpawner = PosixThreadSpawner;

unsafe extern "C" fn posix_join_callback(handle: *mut u8) {
    let tid: PthreadT = handle.addr();
    // SAFETY: `tid` disimpan dari `pthread_spawn_raw` dan di-join tepat sekali.
    unsafe { pthread_join_raw(tid) };
}

unsafe extern "C" fn posix_thread_entry(arg: *mut c_void) -> *mut c_void {
    // SAFETY: `arg` berasal dari `prepare_child_bootstrap` dan hanya dijalankan sekali oleh thread ini.
    let exit_code = unsafe { run_child_bootstrap_and_return(arg.cast::<u8>()) };
    let _ = finalize_thread_exit_without_os_exit(exit_code);
    core::ptr::null_mut()
}

impl ThreadSpawner for PosixThreadSpawner {
    fn spawn(
        &self,
        request: ThreadLaunchRequest,
    ) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError> {
        let control_block = ThreadControlBlock::new_for_external(request.id, request.done_event)?;
        let cur_rsp: u64;
        // SAFETY: Nilai awal sementara sebelum thread child berjalan; tidak mengubah state.
        unsafe {
            asm!("mov {}, rsp", out(reg) cur_rsp, options(nomem, nostack, preserves_flags));
        }
        let bootstrap = match prepare_child_bootstrap(
            &request,
            control_block,
            cur_rsp,
            cur_rsp.saturating_sub(0x0010_0000),
        ) {
            Ok(ptr) => ptr,
            Err(err) => {
                // SAFETY: Melepas dua referensi awal karena thread gagal dibuat.
                unsafe {
                    ThreadControlBlock::release_raw(control_block, false);
                    ThreadControlBlock::release_raw(control_block, true);
                }
                return Err(err);
            }
        };

        // SAFETY: `bootstrap` valid hingga dikonsumsi oleh `posix_thread_entry`.
        let pthread_id = unsafe { pthread_spawn_raw(posix_thread_entry, bootstrap.as_ptr().cast()) };
        match pthread_id {
            Ok(handle) => {
                // SAFETY: `control_block` hidup di bawah referensi registri + thread.
                unsafe {
                    control_block
                        .as_ref()
                        .set_join_handle(core::ptr::without_provenance_mut(handle), posix_join_callback);
                }
                let tid32 = u32::try_from(handle & 0xFFFF_FFFF).unwrap_or(1);
                Ok((control_block, ThreadId(tid32)))
            }
            Err(_) => {
                // SAFETY: Thread gagal dimulai; bersihkan bootstrap dan `control_block`.
                unsafe {
                    destroy_unused_child_bootstrap(bootstrap);
                    ThreadControlBlock::release_raw(control_block, false);
                    ThreadControlBlock::release_raw(control_block, true);
                }
                Err(HostError::IoError("pthread_create failed"))
            }
        }
    }

    fn exit_current_thread(&self, _code: u32) -> ! {
        pthread_exit_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use linux_host::ntsync_device::LinuxNtSyncDevice;
    use linux_host::thread_context::ThreadContext;
    use linux_host::thread_manager::ThreadManager;
    use linux_host::{DllCallReason, module_loader::PendingModuleCallback};
    use smallvec::SmallVec;
    use windows_runtime::nt_types::WaitMode;
    use windows_runtime::ntsync::{
        EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitMultipleOutcome,
    };

    static GLIBC_OK_COUNT: AtomicU32 = AtomicU32::new(0);
    static GS_OK_COUNT: AtomicU32 = AtomicU32::new(0);
    static SLEEP_DONE: AtomicU32 = AtomicU32::new(0);

    fn no_callbacks(_reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]> {
        SmallVec::new()
    }

    extern "C" fn unused_exit_hook(code: u32) -> ! {
        let _ = finalize_thread_exit_without_os_exit(code);
        POSIX_THREAD_SPAWNER.exit_current_thread(code);
    }

    extern "win64" fn posix_worker(param: *mut u8) -> u32 {
        let marker = u32::try_from(param.addr()).unwrap_or(0);
        // SAFETY: Memanggil `pthread_self()` untuk memastikan `FS`/TCB glibc aktif di thread ini.
        let tid = unsafe { crate::ffi::pthread_self_raw() };
        if tid != 0 {
            GLIBC_OK_COUNT.fetch_add(1, Ordering::AcqRel);
        }
        // SAFETY: `GS` sudah dipasang ke `HostTebPage` milik thread ini oleh bootstrap.
        if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
            // SAFETY: Eksklusif milik thread aktif ini.
            unsafe {
                (*ctx_ptr).set_last_error(marker.saturating_add(500));
                if (*ctx_ptr).get_last_error() == marker.saturating_add(500) {
                    GS_OK_COUNT.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        let _ = linux_host::syscall::sys_nanosleep(15_000_000);
        SLEEP_DONE.fetch_add(1, Ordering::AcqRel);
        marker.saturating_mul(3)
    }

    #[test]
    fn posix_thread_spawner_preserves_glibc_tls_and_joins_cleanly() {
        GLIBC_OK_COUNT.store(0, Ordering::Release);
        GS_OK_COUNT.store(0, Ordering::Release);
        SLEEP_DONE.store(0, Ordering::Release);
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev_a) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("event a failed");
        };
        let Ok(ev_b) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("event b failed");
        };
        let mut manager = ThreadManager::new();
        let id_a = manager.allocate_id();
        let id_b = manager.allocate_id();
        let (cb_a, _) = match POSIX_THREAD_SPAWNER.spawn(ThreadLaunchRequest {
            id: id_a,
            done_event: ev_a,
            peb_image_base: 0x1_4000_0000,
            tls_templates: Vec::new(),
            stack_size_bytes: 0,
            start_routine: posix_worker,
            parameter: core::ptr::without_provenance_mut(3),
            callbacks_provider: no_callbacks,
            exit_hook: unused_exit_hook,
        }) {
            Ok(pair) => pair,
            Err(err) => panic!("spawn a failed: {err:?}"),
        };
        let (cb_b, _) = match POSIX_THREAD_SPAWNER.spawn(ThreadLaunchRequest {
            id: id_b,
            done_event: ev_b,
            peb_image_base: 0x1_4000_0000,
            tls_templates: Vec::new(),
            stack_size_bytes: 0,
            start_routine: posix_worker,
            parameter: core::ptr::without_provenance_mut(4),
            callbacks_provider: no_callbacks,
            exit_hook: unused_exit_hook,
        }) {
            Ok(pair) => pair,
            Err(err) => panic!("spawn b failed: {err:?}"),
        };
        // Simulasi CloseHandle dini sebelum worker selesai tidur.
        // SAFETY: `cb_a` dijaga hidup oleh referensi registri + thread aktif.
        unsafe {
            cb_a.as_ref().retain();
            ThreadControlBlock::release_raw(cb_a, true);
        }
        manager.register(cb_a);
        manager.register(cb_b);
        assert_eq!(
            LinuxNtSyncDevice::wait_multiple_raw(
                device.device_fd(),
                &[ev_a, ev_b],
                WaitMode::All,
                1000
            ),
            Ok(NtSyncWaitMultipleOutcome::Signaled(0))
        );
        manager.reap_all();

        assert_eq!(GLIBC_OK_COUNT.load(Ordering::Acquire), 2);
        assert_eq!(GS_OK_COUNT.load(Ordering::Acquire), 2);
        assert_eq!(SLEEP_DONE.load(Ordering::Acquire), 2);
    }
}
