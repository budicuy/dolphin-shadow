// Copyright (c) budicuy by dolphin developer 2026
//! `PosixThreadSpawner` berbasis `pthread_create` + `sigsetjmp` agar `FS`/TCB glibc dan `ExitThread` aman.

use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};
use std::cell::Cell;
use std::os::unix::process::CommandExt;
use std::sync::Arc;

use linux_host::HostError;
use linux_host::runtime::thread::{
    BootstrapExit, ThreadControlBlock, ThreadLaunchRequest, ThreadSpawner,
    destroy_unused_child_bootstrap, prepare_child_bootstrap, run_child_bootstrap_and_return,
};
use linux_host::{
    ChildExitShared, ProcessSpawnRequest, ProcessSpawner, SpawnedProcessInfo,
    finalize_thread_exit_without_os_exit,
};
use std::sync::Mutex;
use windows_runtime::core::nt_types::ThreadId;

use crate::backend::process::ffi::{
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
static ONE_HOP_CHILD_ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static ACTIVE_IPC_ROOT: Mutex<String> = Mutex::new(String::new());

/// set_forwarded_runner_args - Menyimpan flag runner (`--prefix`, `--drive`, opt-in) untuk child `.exe`.
pub fn set_forwarded_runner_args(args: Vec<String>) {
    if let Ok(mut guard) = FORWARDED_CHILD_ARGS.lock() {
        *guard = args;
    }
}

/// set_one_hop_child_args - Menyimpan flag satu-lompatan (mis. `--block-first-net-req` dari shim ke game).
pub fn set_one_hop_child_args(args: Vec<String>) {
    if let Ok(mut guard) = ONE_HOP_CHILD_ARGS.lock() {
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
    args.push("--no-profile".to_string());
    if let Ok(guard) = FORWARDED_CHILD_ARGS.lock() {
        for flag in guard.iter() {
            args.push(flag.clone());
        }
    }
    if let Ok(mut guard) = ONE_HOP_CHILD_ARGS.lock() {
        for flag in guard.drain(..) {
            args.push(flag);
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

struct DupFdGuard(Vec<linux_host::FileDescriptor>);

impl Drop for DupFdGuard {
    fn drop(&mut self) {
        for fd in self.0.drain(..) {
            let _ = linux_host::platform::syscall::sys_close(fd);
        }
    }
}

struct PreparedInheritedFds {
    ntsync_fd: i32,
    remapped: smallvec::SmallVec<[linux_host::ipc::handle_passing::InheritedHandleSpec; 16]>,
    parent_dups: Vec<linux_host::FileDescriptor>,
}

/// prepare_inherited_fd_dups - Menduplikasi fd NTSync dan handle terwarisi dengan `F_DUPFD_CLOEXEC >= 10`.
///
/// Seluruh descriptor hasil duplikasi tetap terbuka di induk sampai `Command::spawn()` selesai
/// agar tidak dapat bertabrakan dengan pipe error internal `std::process::Command`.
///
/// # Parameters
/// - `ntsync_fd`: Descriptor `/dev/ntsync` milik proses induk.
/// - `specs`: Daftar handle terwarisi beserta fd sumber induk.
///
/// # Returns
/// `PreparedInheritedFds` berisi fd NTSync terduplikasi, spec hasil remap, dan daftar fd induk sementara.
///
/// # Errors
/// Mengembalikan `HostError::IoError` jika salah satu `fcntl(F_DUPFD_CLOEXEC)` gagal;
/// seluruh fd sementara yang terlanjur dibuat otomatis ditutup lewat `DupFdGuard`.
fn prepare_inherited_fd_dups(
    ntsync_fd: linux_host::FileDescriptor,
    specs: &[linux_host::ipc::handle_passing::InheritedHandleSpec],
) -> Result<PreparedInheritedFds, HostError> {
    use linux_host::FileDescriptor;
    use linux_host::ipc::handle_passing::InheritedHandleSpec;
    use linux_host::platform::syscall::{F_DUPFD_CLOEXEC, sys_fcntl};

    let mut dup_guard = DupFdGuard(Vec::with_capacity(specs.len() + 1));
    let dup_ntsync = sys_fcntl(ntsync_fd, F_DUPFD_CLOEXEC, 10)
        .map_err(|_| HostError::IoError("failed to duplicate ntsync fd"))?;
    dup_guard.0.push(FileDescriptor::from_raw(dup_ntsync));

    let mut remapped = smallvec::SmallVec::with_capacity(specs.len());
    for spec in specs {
        let dup_raw = sys_fcntl(spec.fd, F_DUPFD_CLOEXEC, 10)
            .map_err(|_| HostError::IoError("failed to duplicate inherited handle fd"))?;
        let dup_fd = FileDescriptor::from_raw(dup_raw);
        dup_guard.0.push(dup_fd);
        remapped.push(InheritedHandleSpec {
            win32_handle: spec.win32_handle,
            kind: spec.kind,
            fd: dup_fd,
            meta: spec.meta,
        });
    }
    Ok(PreparedInheritedFds {
        ntsync_fd: dup_ntsync,
        remapped,
        parent_dups: core::mem::take(&mut dup_guard.0),
    })
}

fn apply_child_pe_env(cmd: &mut std::process::Command, spec: &PeChildLaunchSpec) {
    cmd.env("WIN64_GUEST_CMDLINE_UTF8", &spec.guest_cmdline_utf8);
    cmd.env("WIN64_PARENT_PID", std::process::id().to_string());
    cmd.env_remove("BLOCK_FIRST_REQ");
    cmd.env_remove("PROFILE");
    cmd.env_remove("WIN64_USE_STEAM_SHIM");
    cmd.env_remove("WIN64_PARENT_PROCESS");
    if let Some(ipc_root) = &spec.ipc_root {
        cmd.env("WIN64_IPC_ROOT", ipc_root);
    }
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
        let exe_lower = exe_str.to_ascii_lowercase();
        let is_pe_exe = exe_lower.ends_with(".exe");
        let is_sys_driver = exe_lower.ends_with(".sys");
        let mut _dup_guard = DupFdGuard(Vec::new());
        let mut command = if is_pe_exe || is_sys_driver {
            let mut spec =
                build_pe_child_launch_spec(request.executable_host_path, request.command_line_utf8)?;
            if is_sys_driver {
                let svc_arg = format!("--driver-service={}", request.command_line_utf8);
                if let Some(pos) = spec.args.iter().position(|a| a == "--") {
                    spec.args.insert(pos, svc_arg);
                }
            }
            let mut cmd = std::process::Command::new("/proc/self/exe");
            for arg in &spec.args {
                cmd.arg(arg);
            }
            apply_child_pe_env(&mut cmd, &spec);
            // Selalu bersihkan env warisan lama agar proses cucu dengan `bInheritHandles=FALSE`
            // tidak pernah membaca nomor fd basi dari proses induk.
            cmd.env_remove("WIN64_NTSYNC_DEVICE_FD");
            cmd.env_remove("WIN64_INHERITED_HANDLES");
            if let Some(ntsync_fd) = request.ntsync_device_fd {
                let prepared = prepare_inherited_fd_dups(ntsync_fd, request.inherited_handles)?;
                _dup_guard.0 = prepared.parent_dups;
                let dup_ntsync = prepared.ntsync_fd;
                let remapped = prepared.remapped;
                cmd.env("WIN64_NTSYNC_DEVICE_FD", dup_ntsync.to_string());
                if !remapped.is_empty() {
                    cmd.env(
                        "WIN64_INHERITED_HANDLES",
                        linux_host::ipc::handle_passing::serialize_inherited_handles(&remapped),
                    );
                }
                let mut clear_cloexec_fds: Vec<i32> = Vec::with_capacity(remapped.len() + 1);
                clear_cloexec_fds.push(dup_ntsync);
                for item in &remapped {
                    clear_cloexec_fds.push(item.fd.as_raw());
                }
                // SAFETY: `pre_exec` hanya menjalankan raw `fcntl(fd, F_SETFD, 0)` pada fd yang
                // sudah diduplikasi di induk sebelum `spawn()`, sehingga tidak mungkin bertabrakan
                // dengan pipe error internal `std::process::Command`.
                unsafe {
                    cmd.pre_exec(move || {
                        for &fd_raw in &clear_cloexec_fds {
                            let fd = linux_host::FileDescriptor::from_raw(fd_raw);
                            if let Err(err) = linux_host::platform::syscall::sys_fcntl(
                                fd,
                                linux_host::platform::syscall::F_SETFD,
                                0,
                            ) {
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
            let _ = linux_host::platform::ntsync_device::LinuxNtSyncDevice::set_event_raw_fd(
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
    // SAFETY: `arg` menunjuk `Box<LaunchEnvelope>` yang diambil alih tunggal di sini;
    // unbox sebelum masuk `run_child_bootstrap_and_return` agar `Box` bebas sebelum `siglongjmp`.
    let LaunchEnvelope {
        bootstrap_ptr,
        ready_tid,
    } = unsafe { *Box::from_raw(arg.cast::<LaunchEnvelope>()) };
    let (stack_limit, stack_base) = pthread_current_stack_bounds().unwrap_or((0, 0));
    // SAFETY: `bootstrap_ptr` berasal dari `prepare_child_bootstrap` dan hanya dijalankan sekali.
    match unsafe {
        run_child_bootstrap_and_return(bootstrap_ptr, stack_limit, stack_base, Some(ready_tid))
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
        linux_host::platform::syscall::sys_exit_thread(0);
    }
}

#[cfg(test)]
#[path = "spawner_tests.rs"]
mod tests;
