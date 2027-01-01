// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `ThreadManager`, `RawCloneSpawner`, dan bootstrap thread anak.

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use smallvec::SmallVec;

use super::*;
use crate::platform::allocator::MmapAllocator;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::platform::syscall::{sys_exit_thread, sys_gettid};
use crate::runtime::module_loader::{DllCallReason, PendingModuleCallback, StaticTlsTemplate};
use crate::runtime::thread::ThreadContext;
use windows_runtime::core::nt_types::{ThreadId, ThreadObjectId, WaitMode};
use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitMultipleOutcome};

static THREAD_TLS_SLOT_0_A: AtomicU32 = AtomicU32::new(0);
static THREAD_TLS_SLOT_0_B: AtomicU32 = AtomicU32::new(0);
static THREAD_TID_A: AtomicU32 = AtomicU32::new(0);
static THREAD_TID_B: AtomicU32 = AtomicU32::new(0);
static THREAD_ERR_A: AtomicU32 = AtomicU32::new(0);
static THREAD_ERR_B: AtomicU32 = AtomicU32::new(0);

fn no_callbacks(_reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]> {
    SmallVec::new()
}

extern "C" fn test_exit_hook(code: u32) -> ! {
    // SAFETY: `GS` sudah terpasang oleh trampoline `spawn_guest_thread`.
    if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
        // SAFETY: `ctx_ptr` menunjuk `ThreadContext` milik thread ini yang dialokasikan `MmapAllocator`.
        let cb_raw = unsafe { (*ctx_ptr).control_block_ptr() };
        if let Some(cb) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) {
            // SAFETY: `cb` masih hidup di bawah referensi thread + registri.
            let done_event = unsafe {
                cb.as_ref().mark_exited(code);
                cb.as_ref().done_event()
            };
            let _ = LinuxNtSyncDevice::set_event_raw(done_event);
            // SAFETY: Melepas referensi milik thread tanpa munmap stack sendiri.
            unsafe { ThreadControlBlock::release_raw(cb, false) };
        }
        // SAFETY: Bersihkan pointer `GS` lalu lepas `ThreadContext`.
        unsafe {
            (*ctx_ptr).clear_host_context_ptr();
            (*ctx_ptr).reset_gs();
            core::ptr::drop_in_place(ctx_ptr);
            let allocator = MmapAllocator::new();
            if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                allocator.dealloc(ctx_ptr.cast::<u8>(), layout);
            }
        }
    }
    sys_exit_thread(0);
}

extern "win64" fn tls_worker(param: *mut u8) -> u32 {
    let marker = u32::try_from(param.addr()).unwrap_or(0);
    // SAFETY: `GS` sudah terpasang pada thread child ini.
    if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
        // SAFETY: `ctx_ptr` eksklusif milik thread ini.
        let ctx = unsafe { &mut *ctx_ptr };
        ctx.set_last_error(marker.saturating_add(100));
        let tbl = core::ptr::with_exposed_provenance::<u64>(
            usize::try_from(ctx.static_tls_array_ptr()).unwrap_or(0),
        );
        // SAFETY: Slot 0 sudah dimaterialisasi dari template 4-byte.
        let slot0_addr = unsafe { tbl.read() };
        let slot0_ptr = core::ptr::with_exposed_provenance_mut::<u32>(
            usize::try_from(slot0_addr).unwrap_or(0),
        );
        // SAFETY: Blok TLS 0 berukuran minimal 4 byte.
        unsafe {
            slot0_ptr.write(slot0_ptr.read().saturating_add(marker));
            let val = slot0_ptr.read();
            if marker == 1 {
                THREAD_TLS_SLOT_0_A.store(val, Ordering::Release);
                THREAD_TID_A.store(ctx.teb_thread_id(), Ordering::Release);
                THREAD_ERR_A.store(ctx.get_last_error(), Ordering::Release);
            } else {
                THREAD_TLS_SLOT_0_B.store(val, Ordering::Release);
                THREAD_TID_B.store(ctx.teb_thread_id(), Ordering::Release);
                THREAD_ERR_B.store(ctx.get_last_error(), Ordering::Release);
            }
        }
    }
    marker.saturating_mul(10)
}

#[test]
fn thread_manager_spawn_runs_isolated_teb_static_tls_and_signals_done_event() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync: {err:?}"),
    };
    let Ok(ev_a) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event a");
    };
    let Ok(ev_b) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event b");
    };
    let tpl = alloc::vec![StaticTlsTemplate {
        slot: 0,
        data: 40u32.to_le_bytes().to_vec(),
        zero_fill: 4,
    }];
    let (cb_a, tid_a) = match spawn_guest_thread(
        ThreadObjectId(1),
        ev_a,
        0x1_4000_0000,
        tpl.clone(),
        0,
        tls_worker,
        core::ptr::without_provenance_mut(1),
        no_callbacks,
        test_exit_hook,
    ) {
        Ok(res) => res,
        Err(err) => panic!("spawn a failed: {err:?}"),
    };
    let (cb_b, tid_b) = match spawn_guest_thread(
        ThreadObjectId(2),
        ev_b,
        0x1_4000_0000,
        tpl,
        0,
        tls_worker,
        core::ptr::without_provenance_mut(2),
        no_callbacks,
        test_exit_hook,
    ) {
        Ok(res) => res,
        Err(err) => panic!("spawn b failed: {err:?}"),
    };

    assert_ne!(tid_a, tid_b);
    assert_eq!(
        LinuxNtSyncDevice::wait_multiple_raw(
            device.device_fd(),
            &[ev_a, ev_b],
            WaitMode::All,
            5000
        ),
        Ok(NtSyncWaitMultipleOutcome::Signaled(0))
    );
    assert_eq!(THREAD_TLS_SLOT_0_A.load(Ordering::Acquire), 41);
    assert_eq!(THREAD_TLS_SLOT_0_B.load(Ordering::Acquire), 42);
    assert_eq!(THREAD_ERR_A.load(Ordering::Acquire), 101);
    assert_eq!(THREAD_ERR_B.load(Ordering::Acquire), 102);
    assert_ne!(
        THREAD_TID_A.load(Ordering::Acquire),
        THREAD_TID_B.load(Ordering::Acquire)
    );
    // SAFETY: Kedua thread sudah selesai dan kita memegang referensi registri.
    unsafe {
        assert_eq!(cb_a.as_ref().exit_code(), 10);
        assert_eq!(cb_b.as_ref().exit_code(), 20);
        ThreadControlBlock::release_raw(cb_a, true);
        ThreadControlBlock::release_raw(cb_b, true);
    }
}

static SLEEPING_WORKER_DONE: AtomicU32 = AtomicU32::new(0);

extern "win64" fn sleeping_worker(_param: *mut u8) -> u32 {
    let _ = crate::platform::syscall::sys_nanosleep(15_000_000);
    SLEEPING_WORKER_DONE.store(1, Ordering::Release);
    77
}

#[test]
fn thread_manager_early_close_handle_does_not_unmap_running_stack() {
    SLEEPING_WORKER_DONE.store(0, Ordering::Release);
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync: {err:?}"),
    };
    let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event");
    };
    let mut manager = ThreadManager::new();
    let id = manager.allocate_id();
    let (cb, _tid) = match spawn_guest_thread(
        id,
        ev,
        0x1_4000_0000,
        Vec::new(),
        0,
        sleeping_worker,
        core::ptr::null_mut(),
        no_callbacks,
        test_exit_hook,
    ) {
        Ok(res) => res,
        Err(err) => panic!("spawn failed: {err:?}"),
    };
    // Simulasi `CloseHandle` dini saat thread masih tidur: hanya menurunkan ref ekstra (retain/release).
    // SAFETY: `cb` hidup di bawah referensi thread + registri.
    unsafe {
        cb.as_ref().retain();
        ThreadControlBlock::release_raw(cb, true);
    }
    manager.register(cb);
    // `reap_all` wajib menunggu `CLONE_CHILD_CLEARTID == 0` sebelum me-`munmap` stack!
    manager.reap_all();
    assert_eq!(
        SLEEPING_WORKER_DONE.load(Ordering::Acquire),
        1,
        "reap_all returned before sleeping worker finished!"
    );
}

static CUSTOM_JOIN_CALLED: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn mock_join_fn(handle: *mut u8) {
    assert_eq!(handle.addr(), 0x1234);
    CUSTOM_JOIN_CALLED.store(true, Ordering::Release);
}

#[test]
fn thread_control_block_uses_custom_join_fn_before_releasing_resources() {
    CUSTOM_JOIN_CALLED.store(false, Ordering::Release);
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync: {err:?}"),
    };
    let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event");
    };
    let mut manager = ThreadManager::new();
    let id = manager.allocate_id();
    let cb = match ThreadControlBlock::new_for_external(id, ev) {
        Ok(ptr) => ptr,
        Err(err) => panic!("new_for_external failed: {err:?}"),
    };
    // SAFETY: `cb` hidup di bawah referensi `manager` dan kita melepas ref ekstra thread.
    unsafe {
        cb.as_ref()
            .set_join_handle(core::ptr::without_provenance_mut(0x1234), mock_join_fn);
        cb.as_ref().mark_exited(42);
        ThreadControlBlock::release_raw(cb, false);
    }
    manager.register(cb);
    manager.reap_all();
    assert!(CUSTOM_JOIN_CALLED.load(Ordering::Acquire));
}

#[test]
fn raw_clone_spawner_runs_with_per_thread_sigaltstack() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync: {err:?}"),
    };
    let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event");
    };
    let req = ThreadLaunchRequest {
        id: ThreadObjectId(99),
        done_event: ev,
        peb_image_base: 0x1_4000_0000,
        tls_templates: alloc::vec![StaticTlsTemplate {
            slot: 0,
            data: 40u32.to_le_bytes().to_vec(),
            zero_fill: 4,
        }],
        stack_size_bytes: 0,
        start_routine: tls_worker,
        parameter: core::ptr::without_provenance_mut(1),
        callbacks_provider: no_callbacks,
        exit_hook: test_exit_hook,
        create_suspended: false,
    };
    let (cb, _tid) = match RawCloneSpawner.spawn(req) {
        Ok(pair) => pair,
        Err(err) => panic!("RawCloneSpawner failed: {err:?}"),
    };
    assert_eq!(
        LinuxNtSyncDevice::wait_multiple_raw(
            device.device_fd(),
            &[ev],
            WaitMode::Any,
            5000
        ),
        Ok(NtSyncWaitMultipleOutcome::Signaled(0))
    );
    // SAFETY: Thread telah selesai dan kita memegang referensi registri.
    unsafe {
        assert_eq!(cb.as_ref().exit_code(), 10);
        ThreadControlBlock::release_raw(cb, true);
    }
}

#[test]
fn thread_manager_main_thread_stack_query_and_find_by_tid_succeed() {
    let mut device = match LinuxNtSyncDevice::open() {
        Ok(dev) => dev,
        Err(err) => panic!("expected /dev/ntsync: {err:?}"),
    };
    let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
    else {
        panic!("expected event");
    };
    let mut manager = ThreadManager::new();
    let id = manager.allocate_id();
    let tid = ThreadId(sys_gettid());
    let cb = match ThreadControlBlock::new_for_main_thread(
        id,
        ev,
        tid,
        0x7000_0000,
        0x7001_0000,
    ) {
        Ok(ptr) => ptr,
        Err(err) => panic!("new_for_main_thread failed: {err:?}"),
    };
    manager.register(cb);

    assert_eq!(manager.find_by_tid(tid), Some(cb));
    assert_eq!(manager.find_by_tid(ThreadId(0)), None);

    let mbi = match manager.query_thread_stack_region(0x7000_2000) {
        Some(info) => info,
        None => panic!("expected stack MBI"),
    };
    assert_eq!(mbi.base_address, 0x7000_2000);
    assert_eq!(mbi.allocation_base, 0x7000_0000);
    assert_eq!(mbi.region_size, 0xE000);
    assert_eq!(mbi.state, 0x1000);
    assert_eq!(mbi.protect, 0x04);
    assert_eq!(mbi.memory_type, 0x0002_0000);
    assert!(manager.query_thread_stack_region(0x6FFF_F000).is_none());

    // `reap_all` pada main thread tidak boleh memblokir atau me-`munmap` alamat stack.
    manager.reap_all();
}
