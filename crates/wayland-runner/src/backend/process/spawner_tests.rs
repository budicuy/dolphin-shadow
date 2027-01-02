// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `spawner.rs`.

use super::*;
use core::arch::asm;
use linux_host::platform::ntsync_device::LinuxNtSyncDevice;
use linux_host::runtime::thread::ThreadContext;
use linux_host::runtime::thread::ThreadManager;
use linux_host::{DllCallReason, runtime::module_loader::PendingModuleCallback};
use smallvec::SmallVec;
use windows_runtime::core::nt_types::WaitMode;
use windows_runtime::sync::ntsync::{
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
    let tid = unsafe { crate::backend::process::ffi::pthread_self_raw() };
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
    let _ = linux_host::platform::syscall::sys_nanosleep(15_000_000);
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
        create_suspended: false,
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
        create_suspended: false,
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
    let real_tid = linux_host::platform::syscall::sys_gettid();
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
        create_suspended: false,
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
    let mut mgr = linux_host::ProcessManager::new(windows_runtime::core::compat_config::CompatOptions::default());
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
        windows_runtime::core::compat_config::CompatOptions::default(),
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

#[test]
fn posix_process_spawner_prepares_non_colliding_dup_fds() {
    use linux_host::FileDescriptor;
    use linux_host::ipc::handle_passing::{InheritedHandleKind, InheritedHandleSpec};
    use linux_host::platform::syscall::{
        EFD_CLOEXEC, EFD_NONBLOCK, F_GETFD, FD_CLOEXEC, sys_eventfd2, sys_fcntl,
    };

    let ntsync_src = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC)
        .unwrap_or_else(|err| panic!("eventfd ntsync failed: {err:?}"));
    let handle_src = sys_eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC)
        .unwrap_or_else(|err| panic!("eventfd handle failed: {err:?}"));
    let _src_guard = DupFdGuard(vec![ntsync_src, handle_src]);

    let specs = [InheritedHandleSpec {
        win32_handle: 0x104,
        kind: InheritedHandleKind::NtSyncEvent,
        fd: handle_src,
        meta: 0,
    }];
    let prepared = prepare_inherited_fd_dups(ntsync_src, &specs)
        .unwrap_or_else(|err| panic!("prepare_inherited_fd_dups failed: {err:?}"));
    let _dup_guard = DupFdGuard(prepared.parent_dups);
    let dup_ntsync = prepared.ntsync_fd;
    let remapped = prepared.remapped;

    assert!(dup_ntsync >= 10);
    assert_eq!(remapped.len(), 1);
    let dup_handle = remapped[0].fd.as_raw();
    assert!(dup_handle >= 10);
    assert_ne!(dup_ntsync, dup_handle);
    assert_ne!(dup_ntsync, ntsync_src.as_raw());
    assert_ne!(dup_handle, handle_src.as_raw());
    assert_eq!(remapped[0].win32_handle, 0x104);
    assert_eq!(remapped[0].kind, InheritedHandleKind::NtSyncEvent);

    // Seluruh dup tetap `FD_CLOEXEC` di induk sampai `pre_exec` child membersihkannya.
    assert_eq!(
        sys_fcntl(FileDescriptor::from_raw(dup_ntsync), F_GETFD, 0).map(|v| v & FD_CLOEXEC),
        Ok(FD_CLOEXEC)
    );
    assert_eq!(
        sys_fcntl(FileDescriptor::from_raw(dup_handle), F_GETFD, 0).map(|v| v & FD_CLOEXEC),
        Ok(FD_CLOEXEC)
    );
    // Descriptor sumber asli di induk tetap hidup dan valid.
    assert!(sys_fcntl(ntsync_src, F_GETFD, 0).is_ok());
    assert!(sys_fcntl(handle_src, F_GETFD, 0).is_ok());
}

#[test]
fn review_fix_child_pe_env_strips_parent_process_emulation_var() {
    let mut cmd = std::process::Command::new("/bin/true");
    let spec = build_pe_child_launch_spec(b"/tmp/game.exe", "\"C:\\game.exe\"")
        .unwrap_or_else(|err| panic!("build_pe_child_launch_spec failed: {err:?}"));
    apply_child_pe_env(&mut cmd, &spec);
    let removed: Vec<&std::ffi::OsStr> = cmd
        .get_envs()
        .filter_map(|(k, v)| if v.is_none() { Some(k) } else { None })
        .collect();
    assert!(
        removed.iter().any(|k| *k == "WIN64_PARENT_PROCESS"),
        "child PE command must env_remove WIN64_PARENT_PROCESS, got: {removed:?}"
    );
    assert!(removed.iter().any(|k| *k == "BLOCK_FIRST_REQ"));
    assert!(removed.iter().any(|k| *k == "WIN64_USE_STEAM_SHIM"));
}

#[test]
fn spawner_child_pe_spec_includes_no_profile_and_strips_profile_env() {
    let mut cmd = std::process::Command::new("/bin/true");
    let spec = build_pe_child_launch_spec(b"/tmp/game.exe", "\"C:\\game.exe\"")
        .unwrap_or_else(|err| panic!("build_pe_child_launch_spec failed: {err:?}"));
    let sep_pos = match spec.args.iter().position(|a| a == "--") {
        Some(p) => p,
        None => panic!("expected -- separator in {:?}", spec.args),
    };
    assert!(
        spec.args[..sep_pos].iter().any(|a| a == "--no-profile"),
        "child PE spec must pass --no-profile before --, got: {:?}",
        spec.args
    );
    apply_child_pe_env(&mut cmd, &spec);
    let removed: Vec<&std::ffi::OsStr> = cmd
        .get_envs()
        .filter_map(|(k, v)| if v.is_none() { Some(k) } else { None })
        .collect();
    assert!(
        removed.iter().any(|k| *k == "PROFILE"),
        "child PE command must env_remove PROFILE, got: {removed:?}"
    );
}
