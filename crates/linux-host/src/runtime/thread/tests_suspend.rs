// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `SuspendThread`, `ResumeThread`, dan `GetThreadContext` berbasis `SIGUSR2`.

use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::suspend::*;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_gettid, sys_mmap, sys_munmap,
    sys_nanosleep,
};
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::unwind::{CONTEXT_FULL, X64Context};

struct WorkerSync {
    tid: AtomicU32,
    ready: AtomicBool,
    stop: AtomicBool,
}

static WORKER_SYNC: WorkerSync = WorkerSync {
    tid: AtomicU32::new(0),
    ready: AtomicBool::new(false),
    stop: AtomicBool::new(false),
};

unsafe extern "C" fn spin_worker() -> ! {
    WORKER_SYNC.tid.store(sys_gettid(), Ordering::Release);
    WORKER_SYNC.ready.store(true, Ordering::Release);
    while !WORKER_SYNC.stop.load(Ordering::Acquire) {
        let _ = sys_nanosleep(1_000_000);
    }
    crate::platform::syscall::sys_exit_thread(0);
}

#[test]
fn thread_suspend_captures_worker_context_and_resumes_cleanly() {
    assert!(install_suspend_signal_handler().is_ok());
    WORKER_SYNC.tid.store(0, Ordering::Release);
    WORKER_SYNC.ready.store(false, Ordering::Release);
    WORKER_SYNC.stop.store(false, Ordering::Release);

    let Some(stack_len) = NonZeroUsize::new(128 * 1024) else {
        panic!("stack size constant");
    };
    let Ok(stack_base) = sys_mmap(
        None,
        stack_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    ) else {
        panic!("mmap stack failed");
    };
    // SAFETY: `stack_top` berada tepat di batas atas stack 16-byte aligned.
    let stack_top = unsafe { stack_base.as_ptr().add(stack_len.get()) };
    let entry = (spin_worker as *const ()).addr();
    let mut child_done = AtomicU32::new(1);
    // SAFETY: Memanggil `clone` Linux x86-64 dengan stack baru yang valid.
    let rc: isize = unsafe {
        let out: isize;
        let flags: usize =
            0x0001_0000 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800 | 0x0020_0000;
        core::arch::asm!(
            "mov rax, 56",
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "and rsp, -16",
            "jmp r12",
            "2:",
            in("rdi") flags,
            in("rsi") stack_top,
            in("rdx") 0usize,
            in("r10") core::ptr::from_mut(&mut child_done).addr(),
            in("r8") 0usize,
            in("r12") entry,
            lateout("rax") out,
            out("rcx") _,
            out("r11") _,
        );
        out
    };
    assert!(rc > 0, "clone failed: {rc}");

    for _ in 0..200 {
        if WORKER_SYNC.ready.load(Ordering::Acquire) {
            break;
        }
        let _ = sys_nanosleep(1_000_000);
    }
    let tid = WORKER_SYNC.tid.load(Ordering::Acquire);
    assert_ne!(tid, 0);

    // Uji suspensi rekursif dan pembacaan context melalui cache lock-free.
    const FAKE_HANDLE: u64 = 0x4444_0004;
    cache_handle_tid(FAKE_HANDLE, tid);
    assert_eq!(suspend_thread_by_tid(tid), Some(0));
    assert_eq!(suspend_thread_by_tid(tid), Some(1));
    let mut ctx = X64Context::default();
    assert_eq!(k32_get_thread_context(FAKE_HANDLE, &mut ctx), 1);
    assert_ne!(ctx.rip, 0);
    assert_ne!(ctx.rsp, 0);
    assert_eq!(ctx.context_flags, CONTEXT_FULL);

    assert_eq!(resume_thread_by_tid(tid), 2);
    assert_eq!(resume_thread_by_tid(tid), 1);
    clear_cached_handle(FAKE_HANDLE);

    WORKER_SYNC.stop.store(true, Ordering::Release);
    for _ in 0..200 {
        if child_done.load(Ordering::Acquire) == 0 {
            break;
        }
        let _ = sys_nanosleep(1_000_000);
    }
    assert_eq!(child_done.load(Ordering::Acquire), 0);
    let _ = sys_munmap(stack_base, stack_len);
}

#[test]
fn k32_resume_thread_accepts_child_process_thread_handle() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    let h_child = crate::win32::kernel32::with_runtime(|s| {
        s.handles
            .insert(HandleEntry::ChildProcess(
                windows_runtime::core::nt_types::ProcessObjectId(42),
            ))
            .map(|h| h.0)
    })
    .flatten()
    .unwrap_or(0);
    assert_ne!(h_child, 0);
    assert_eq!(k32_resume_thread(h_child), 1);
    let _ = crate::win32::kernel32::win64_close_handle(h_child);
}
