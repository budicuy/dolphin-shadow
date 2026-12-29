// Copyright (c) budicuy by dolphin developer 2026
//! `PosixThreadSpawner` berbasis `pthread_create` + `sigsetjmp` agar `FS`/TCB glibc dan `ExitThread` aman.

use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};
use std::cell::Cell;
use std::os::unix::process::CommandExt;
use std::sync::Arc;

use linux_host::HostError;
use linux_host::thread_manager::{
    BootstrapExit, ThreadControlBlock, ThreadLaunchRequest, ThreadSpawner,
    destroy_unused_child_bootstrap, prepare_child_bootstrap, run_child_bootstrap_and_return,
};
use linux_host::{
    ChildExitShared, ProcessSpawnRequest, ProcessSpawner, SpawnedProcessInfo,
    finalize_thread_exit_without_os_exit,
};
use std::sync::Mutex;
use windows_runtime::nt_types::ThreadId;

use crate::ffi::{
    PthreadT, SigJmpBuf, pthread_current_stack_bounds, pthread_join_raw, pthread_spawn_with_stack,
    run_with_exit_jmp, siglongjmp_now,
};

thread_local! {
    static ACTIVE_EXIT_JMP: Cell<*mut SigJmpBuf> = const { Cell::new(core::ptr::null_mut()) };
}

/// PosixProcessSpawner - Peluncur proses anak aman multi-thread (`posix_spawn` via `std::process::Command`).
#[derive(Clone, Copy, Debug, Default)]
pub struct PosixProcessSpawner;

/// Instance statis `PosixProcessSpawner` untuk `win64-wayland-runner`.
pub static POSIX_PROCESS_SPAWNER: PosixProcessSpawner = PosixProcessSpawner;

static FORWARDED_CHILD_ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static ACTIVE_IPC_ROOT: Mutex<String> = Mutex::new(String::new());

/// set_forwarded_runner_args - Menyimpan flag runner (`--prefix`, `--drive`, opt-in) untuk child `.exe`.
pub fn set_forwarded_runner_args(args: Vec<String>) {
    if let Ok(mut guard) = FORWARDED_CHILD_ARGS.lock() {
        *guard = args;
    }
}

/// set_ipc_root - Menyimpan direktori akar namespace IPC aktif untuk dipropagasikan ke child `.exe`.
pub fn set_ipc_root(root: String) {
    if let Ok(mut guard) = ACTIVE_IPC_ROOT.lock() {
        *guard = root;
    }
}

/// PeChildLaunchSpec - Spesifikasi argumen dan environment peluncuran child executable PE32+.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeChildLaunchSpec {
    pub args: Vec<String>,
    pub guest_cmdline_utf8: String,
    pub ipc_root: Option<String>,
}

/// build_pe_child_launch_spec - Menyusun argumen `--` dan environment IPC untuk proses anak `.exe`.
///
/// # Parameters
/// - `executable_host_path`: Path Linux executable anak.
/// - `command_line_utf8`: Command line Windows penuh dari `CreateProcessW`.
///
/// # Returns
/// `Ok(PeChildLaunchSpec)` berisi daftar argumen `run ... -- <exe>` dan variabel env.
///
/// # Errors
/// Mengembalikan `HostError::IoError` bila path executable bukan UTF-8 valid.
pub(crate) fn build_pe_child_launch_spec(
    executable_host_path: &[u8],
    command_line_utf8: &str,
) -> Result<PeChildLaunchSpec, HostError> {
    let exe_str = core::str::from_utf8(executable_host_path)
        .map_err(|_| HostError::IoError("invalid child executable UTF-8"))?;
    let mut args = Vec::new();
    args.push("run".to_string());
    if let Ok(guard) = FORWARDED_CHILD_ARGS.lock() {
        for flag in guard.iter() {
            args.push(flag.clone());
        }
    }
    args.push("--".to_string());
    args.push(exe_str.to_string());
    let ipc_root = ACTIVE_IPC_ROOT
        .lock()
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.clone());
    Ok(PeChildLaunchSpec {
        args,
        guest_cmdline_utf8: command_line_utf8.to_string(),
        ipc_root,
    })
}

fn split_cmd_tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in cmd.chars() {
        if ch == '"' {
            in_quote = !in_quote;
        } else if ch.is_whitespace() && !in_quote {
            if !cur.is_empty() {
                out.push(core::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

impl ProcessSpawner for PosixProcessSpawner {
    fn owns_wait_reap(&self) -> bool {
        true
    }

    fn spawn_child(
        &self,
        request: &ProcessSpawnRequest<'_>,
        shared: Arc<ChildExitShared>,
    ) -> Result<SpawnedProcessInfo, HostError> {
        let exe_str = core::str::from_utf8(request.executable_host_path)
            .map_err(|_| HostError::IoError("invalid child executable UTF-8"))?;
        let is_pe_exe = exe_str.to_ascii_lowercase().ends_with(".exe");
        let mut command = if is_pe_exe {
            let spec =
                build_pe_child_launch_spec(request.executable_host_path, request.command_line_utf8)?;
            let mut cmd = std::process::Command::new("/proc/self/exe");
            for arg in &spec.args {
                cmd.arg(arg);
            }
            cmd.env("WIN64_GUEST_CMDLINE_UTF8", &spec.guest_cmdline_utf8);
            if let Some(ipc_root) = &spec.ipc_root {
                cmd.env("WIN64_IPC_ROOT", ipc_root);
            }
            if let Some(ntsync_fd) = request.ntsync_device_fd {
                let (target_ntsync, remapped) = linux_host::ipc_handle_passing::plan_pre_exec_fd_remap(
                    ntsync_fd,
                    request.inherited_handles,
                );
                cmd.env("WIN64_NTSYNC_DEVICE_FD", target_ntsync.to_string());
                if !remapped.is_empty() {
                    cmd.env(
                        "WIN64_INHERITED_HANDLES",
                        linux_host::ipc_handle_passing::serialize_inherited_handles(&remapped),
                    );
                }
                let mut pairs: Vec<(i32, i32)> = Vec::with_capacity(remapped.len() + 1);
                pairs.push((ntsync_fd.as_raw(), target_ntsync));
                for (src, dst) in request.inherited_handles.iter().zip(remapped.iter()) {
                    pairs.push((src.fd.as_raw(), dst.fd.as_raw()));
                }
                // SAFETY: `pre_exec` hanya menjalankan raw syscall `dup2` (async-signal-safe, nol alokasi).
                unsafe {
                    cmd.pre_exec(move || {
                        for &(src, dst) in &pairs {
                            let src_fd = linux_host::FileDescriptor::from_raw(src);
                            let dst_fd = linux_host::FileDescriptor::from_raw(dst);
                            if let Err(err) = linux_host::syscall::sys_dup2(src_fd, dst_fd) {
                                return Err(std::io::Error::from_raw_os_error(err.0));
                            }
                        }
                        Ok(())
                    });
                }
            }
            cmd
        } else {
            let mut cmd = std::process::Command::new(exe_str);
            let tokens = split_cmd_tokens(request.command_line_utf8);
            for arg in tokens.into_iter().skip(1) {
                cmd.arg(arg);
            }
            cmd
        };
        if let Some(dir_bytes) = request.current_dir_host_path
            && let Ok(dir_str) = core::str::from_utf8(dir_bytes)
        {
            command.current_dir(dir_str);
        }
        let mut child = command
            .spawn()
            .map_err(|_| HostError::IoError("failed to spawn child process"))?;
        let child_pid = child.id();
        std::thread::spawn(move || {
            let code = match child.wait() {
                Ok(status) => status.code().unwrap_or(1),
                Err(_) => 1,
            };
            let _ = shared.exit_code.compare_exchange(
                -1,
                code,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            let _ = linux_host::ntsync_device::LinuxNtSyncDevice::set_event_raw_fd(
                shared.done_event_fd,
            );
        });
        Ok(SpawnedProcessInfo { child_pid })
    }
}

/// PosixThreadSpawner - Spawner thread guest berbasis `pthread_create`/`pthread_join`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PosixThreadSpawner;

/// Instance statis `PosixThreadSpawner` untuk `win64-wayland-runner`.
pub static POSIX_THREAD_SPAWNER: PosixThreadSpawner = PosixThreadSpawner;

struct LaunchEnvelope {
    bootstrap_ptr: *mut u8,
    ready_tid: Arc<AtomicU32>,
}

unsafe extern "C" fn posix_join_callback(handle: *mut u8) {
    let tid: PthreadT = handle.addr();
    // SAFETY: `tid` disimpan dari `pthread_spawn_with_stack` dan di-join tepat sekali.
    unsafe { pthread_join_raw(tid) };
}

unsafe extern "C" fn run_bootstrap_trampoline(arg: *mut c_void) -> u32 {
    // SAFETY: `arg` menunjuk `Box<LaunchEnvelope>` yang diambil alih tunggal di sini.
    let envelope = unsafe { Box::from_raw(arg.cast::<LaunchEnvelope>()) };
    let (stack_limit, stack_base) = pthread_current_stack_bounds().unwrap_or((0, 0));
    // SAFETY: `bootstrap_ptr` berasal dari `prepare_child_bootstrap` dan hanya dijalankan sekali.
    match unsafe {
        run_child_bootstrap_and_return(
            envelope.bootstrap_ptr,
            stack_limit,
            stack_base,
            Some(&envelope.ready_tid),
        )
    } {
        BootstrapExit::Returned(code) => {
            let _ = finalize_thread_exit_without_os_exit(code);
            code
        }
        BootstrapExit::InitFailed => 1,
    }
}

unsafe extern "C" fn posix_thread_entry(arg: *mut c_void) -> *mut c_void {
    let mut jmp_buf = SigJmpBuf::zeroed();
    let jmp_ptr = core::ptr::from_mut(&mut jmp_buf);
    ACTIVE_EXIT_JMP.with(|slot| slot.set(jmp_ptr));
    // SAFETY: `jmp_ptr` tetap hidup di frame `posix_thread_entry` selama `run_with_exit_jmp`.
    // Jika `ExitThread` memanggil `siglongjmp_now`, kontrol kembali ke sini tanpa forced unwind
    // sehingga thread keluar normal dan glibc membersihkan TLS-nya dengan aman.
    let _ = unsafe { run_with_exit_jmp(run_bootstrap_trampoline, arg, jmp_ptr) };
    ACTIVE_EXIT_JMP.with(|slot| slot.set(core::ptr::null_mut()));
    core::ptr::null_mut()
}

impl ThreadSpawner for PosixThreadSpawner {
    fn spawn(
        &self,
        request: ThreadLaunchRequest,
    ) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError> {
        let control_block = ThreadControlBlock::new_for_external(request.id, request.done_event)?;
        // Nilai `stack_top`/`stack_limit` awal dihitung ulang dengan stack asli child di `posix_thread_entry`.
        let bootstrap = match prepare_child_bootstrap(&request, control_block, 0, 0) {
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

        let ready_tid = Arc::new(AtomicU32::new(0));
        let envelope = Box::new(LaunchEnvelope {
            bootstrap_ptr: bootstrap.as_ptr(),
            ready_tid: Arc::clone(&ready_tid),
        });
        let env_raw = Box::into_raw(envelope);

        // SAFETY: `env_raw` diambil alih oleh `posix_thread_entry` bila `pthread_create` sukses.
        let pthread_id = unsafe {
            pthread_spawn_with_stack(posix_thread_entry, env_raw.cast(), request.stack_size_bytes)
        };
        match pthread_id {
            Ok(handle) => {
                // SAFETY: `control_block` hidup di bawah referensi registri + thread.
                unsafe {
                    control_block.as_ref().set_join_handle(
                        core::ptr::without_provenance_mut(handle),
                        posix_join_callback,
                    );
                }
                let mut real_tid = 0u32;
                while real_tid == 0 {
                    real_tid = ready_tid.load(Ordering::Acquire);
                    if real_tid == 0 {
                        core::hint::spin_loop();
                    }
                }
                Ok((control_block, ThreadId(real_tid)))
            }
            Err(_) => {
                // SAFETY: Thread gagal dimulai; ambil kembali `env_raw` dan bersihkan seluruh alokasi.
                unsafe {
                    let leaked = Box::from_raw(env_raw);
                    if let Some(boot_nn) = NonNull::new(leaked.bootstrap_ptr) {
                        destroy_unused_child_bootstrap(boot_nn);
                    }
                    ThreadControlBlock::release_raw(control_block, false);
                    ThreadControlBlock::release_raw(control_block, true);
                }
                Err(HostError::IoError("pthread_create failed"))
            }
        }
    }

    fn exit_current_thread(&self, _code: u32) -> ! {
        let jmp_ptr = ACTIVE_EXIT_JMP.with(Cell::get);
        if !jmp_ptr.is_null() {
            // SAFETY: `jmp_ptr` dipasang oleh `posix_thread_entry` pada stack thread ini sendiri
            // dan seluruh `Drop` guard (`ThreadContext`/`CrashAltStackGuard`) sudah dibersihkan
            // oleh `finalize_thread_exit_without_os_exit`.
            unsafe { siglongjmp_now(jmp_ptr) };
        }
        linux_host::syscall::sys_exit_thread(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::arch::asm;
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

    static CHILD_REAL_TID: AtomicU32 = AtomicU32::new(0);
    static CHILD_STACK_OK: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn exit_early_worker(_param: *mut u8) -> u32 {
        let real_tid = linux_host::syscall::sys_gettid();
        CHILD_REAL_TID.store(real_tid, Ordering::Release);
        let cur_rsp: u64;
        // SAFETY: Membaca `rsp` aktif milik thread POSIX child.
        unsafe {
            asm!("mov {}, rsp", out(reg) cur_rsp, options(nomem, nostack, preserves_flags));
        }
        // SAFETY: `GS` terpasang pada `HostTebPage` milik thread child ini.
        if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
            // SAFETY: Eksklusif milik thread ini.
            let (limit, base) = unsafe { (*ctx_ptr).stack_bounds() };
            if limit <= cur_rsp && cur_rsp <= base {
                CHILD_STACK_OK.store(1, Ordering::Release);
            }
        }
        let _ = finalize_thread_exit_without_os_exit(55);
        POSIX_THREAD_SPAWNER.exit_current_thread(55);
    }

    #[test]
    fn posix_thread_spawner_reports_real_tid_child_stack_and_supports_exit_thread() {
        CHILD_REAL_TID.store(0, Ordering::Release);
        CHILD_STACK_OK.store(0, Ordering::Release);
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("event failed");
        };
        let mut manager = ThreadManager::new();
        let id = manager.allocate_id();
        let (cb, spawned_tid) = match POSIX_THREAD_SPAWNER.spawn(ThreadLaunchRequest {
            id,
            done_event: ev,
            peb_image_base: 0x1_4000_0000,
            tls_templates: Vec::new(),
            stack_size_bytes: 2 * 1024 * 1024,
            start_routine: exit_early_worker,
            parameter: core::ptr::null_mut(),
            callbacks_provider: no_callbacks,
            exit_hook: unused_exit_hook,
        }) {
            Ok(pair) => pair,
            Err(err) => panic!("spawn failed: {err:?}"),
        };
        manager.register(cb);
        assert_eq!(
            LinuxNtSyncDevice::wait_multiple_raw(
                device.device_fd(),
                &[ev],
                WaitMode::Any,
                2000
            ),
            Ok(NtSyncWaitMultipleOutcome::Signaled(0))
        );
        // SAFETY: Thread telah memanggil `finalize_thread_exit_without_os_exit(55)`.
        unsafe {
            assert_eq!(cb.as_ref().exit_code(), 55);
        }
        manager.reap_all();
        assert_ne!(spawned_tid.0, 0);
        assert_eq!(spawned_tid.0, CHILD_REAL_TID.load(Ordering::Acquire));
        assert_eq!(CHILD_STACK_OK.load(Ordering::Acquire), 1);
    }

    #[test]
    fn posix_process_spawner_runs_child_signals_ntsync_and_reports_exit_code() {
        let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
            panic!("expected /dev/ntsync");
        };
        let mut mgr = linux_host::ProcessManager::new(windows_runtime::compat_config::CompatOptions::default());
        mgr.set_spawner(Some(&POSIX_PROCESS_SPAWNER));
        let req = linux_host::ProcessSpawnRequest {
            executable_host_path: b"/bin/sh",
            command_line_utf8: "/bin/sh -c \"exit 7\"",
            current_dir_host_path: None,
            ntsync_device_fd: None,
            inherited_handles: &[],
        };
        let (proc_id, pid) = match mgr.spawn_child(&mut ntsync, &req) {
            Ok(pair) => pair,
            Err(err) => panic!("expected spawn success: {err:?}"),
        };
        assert!(pid > 0);
        let Some(ev) = mgr.ntsync_event_for(proc_id) else {
            panic!("expected NTSync event");
        };
        assert_eq!(
            LinuxNtSyncDevice::wait_multiple_raw(ntsync.device_fd(), &[ev], WaitMode::Any, 3000),
            Ok(NtSyncWaitMultipleOutcome::Signaled(0))
        );
        assert_eq!(mgr.get_exit_code(proc_id), Some(7));
        mgr.release_handle(proc_id, &mut ntsync);
    }

    #[test]
    fn posix_process_spawner_forwards_pe_child_command_line_and_ipc_root() {
        let prev_flags = FORWARDED_CHILD_ARGS
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let prev_root = ACTIVE_IPC_ROOT.lock().map(|g| g.clone()).unwrap_or_default();
        set_forwarded_runner_args(vec!["--prefix=/tmp/test_pfx".to_string()]);
        set_ipc_root("/tmp/test_pfx/.runtime-ipc".to_string());

        let cmdline = "\"D:\\Plugins\\ZFGameBrowser.exe\" --channel=\"zfb_proxyChannel-1\" --no-sandbox";
        let spec = build_pe_child_launch_spec(b"/tmp/test_pfx/drive_c/ZFGameBrowser.exe", cmdline)
            .unwrap_or_else(|err| panic!("build_pe_child_launch_spec failed: {err:?}"));
        let sep_pos = spec.args.iter().position(|a| a == "--");
        let Some(pos) = sep_pos else {
            panic!("expected `--` separator before child exe path, got {:?}", spec.args);
        };
        assert_eq!(
            spec.args.get(pos + 1).map(String::as_str),
            Some("/tmp/test_pfx/drive_c/ZFGameBrowser.exe")
        );
        assert_eq!(spec.guest_cmdline_utf8, cmdline);
        assert_eq!(spec.ipc_root.as_deref(), Some("/tmp/test_pfx/.runtime-ipc"));

        // Pastikan `spawn_child` tidak lagi menolak argumen CLI child `.exe` (gagalnya hanya
        // karena `/tmp/nonexistent_helper.exe` atau hasil eksekusi child, bukan penolakan `tokens.len() > 1`).
        let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
            panic!("expected /dev/ntsync");
        };
        let mut mgr = linux_host::ProcessManager::new(
            windows_runtime::compat_config::CompatOptions::default(),
        );
        mgr.set_spawner(Some(&POSIX_PROCESS_SPAWNER));
        let req = linux_host::ProcessSpawnRequest {
            executable_host_path: b"/tmp/nonexistent_helper.exe",
            command_line_utf8: cmdline,
            current_dir_host_path: None,
            ntsync_device_fd: None,
            inherited_handles: &[],
        };
        if let Err(HostError::IoError(msg)) = mgr.spawn_child(&mut ntsync, &req) {
            assert!(
                !msg.contains("not supported"),
                "spawn_child must no longer reject child PE command-line arguments: {msg}"
            );
        }

        set_forwarded_runner_args(prev_flags);
        set_ipc_root(prev_root);
    }
}
