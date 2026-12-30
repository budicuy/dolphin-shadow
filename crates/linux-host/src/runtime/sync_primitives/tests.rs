// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `FutexLock`, `CRITICAL_SECTION`, `SRWLOCK`, dan `CONDITION_VARIABLE`.

use core::num::NonZeroUsize;
use windows_runtime::INFINITE;

use super::*;
use crate::platform::syscall::{
    CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_SIGHAND, CLONE_SYSVSEM, CLONE_THREAD,
    CLONE_VM, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_clone_thread,
    sys_exit_thread, sys_futex_wait_cleartid, sys_mmap, sys_munmap,
};

struct TestThread {
    stack: core::ptr::NonNull<u8>,
    stack_len: NonZeroUsize,
    cleartid: core::ptr::NonNull<AtomicU32>,
    cleartid_len: NonZeroUsize,
}

impl TestThread {
    fn spawn(entry: extern "C" fn(*mut u8) -> !, arg: *mut u8) -> Self {
        let Some(stack_len) = NonZeroUsize::new(65536) else {
            panic!("nonzero");
        };
        let Some(cleartid_len) = NonZeroUsize::new(4096) else {
            panic!("nonzero");
        };
        let Ok(stack) = sys_mmap(
            None,
            stack_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("stack mmap failed");
        };
        let Ok(cleartid_mem) = sys_mmap(
            None,
            cleartid_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("cleartid mmap failed");
        };
        let cleartid = cleartid_mem.cast::<AtomicU32>();
        // SAFETY: Halaman baru di-mmap dan writable; inisialisasi nilai non-nol sebelum clone.
        unsafe { cleartid.as_ptr().write(AtomicU32::new(1)) };
        let flags = CLONE_VM
            | CLONE_FS
            | CLONE_FILES
            | CLONE_SIGHAND
            | CLONE_THREAD
            | CLONE_SYSVSEM
            | CLONE_CHILD_CLEARTID;
        // SAFETY: `stack` berukuran 65536 byte ter-align halaman sehingga `stack_top` kelipatan 16.
        let stack_top = unsafe { stack.as_ptr().byte_add(stack_len.get()) };
        // SAFETY: `stack_top` valid writable dan `cleartid` hidup hingga `join()` selesai.
        let res = unsafe {
            sys_clone_thread(
                flags,
                stack_top,
                core::ptr::null_mut(),
                cleartid.as_ptr().cast::<u32>(),
                entry,
                arg,
            )
        };
        if let Err(err) = res {
            panic!("clone failed: {err:?}");
        }
        Self {
            stack,
            stack_len,
            cleartid,
            cleartid_len,
        }
    }

    fn join(self) {
        loop {
            // SAFETY: `cleartid` valid selama `self` hidup.
            let val = unsafe { self.cleartid.as_ref().load(Ordering::Acquire) };
            if val == 0 {
                break;
            }
            let _ = sys_futex_wait_cleartid(self.cleartid.as_ptr(), val, None);
        }
        let _ = sys_munmap(self.stack, self.stack_len);
        let _ = sys_munmap(self.cleartid.cast::<u8>(), self.cleartid_len);
    }
}

struct LockCounterCtx {
    lock: *const FutexLock<u64>,
}

extern "C" fn lock_worker(arg: *mut u8) -> ! {
    // SAFETY: `arg` menunjuk `LockCounterCtx` di stack parent yang menunggu `join()`.
    let ctx = unsafe { &*arg.cast::<LockCounterCtx>() };
    // SAFETY: `lock` hidup sampai kedua worker di-join.
    let lock = unsafe { &*ctx.lock };
    for _ in 0..10_000 {
        let mut guard = lock.lock();
        *guard = guard.saturating_add(1);
    }
    sys_exit_thread(0);
}

#[test]
fn futex_lock_serializes_concurrent_counter_updates() {
    let lock = FutexLock::new(0u64);
    let mut ctx = LockCounterCtx {
        lock: core::ptr::from_ref(&lock),
    };
    let t1 = TestThread::spawn(lock_worker, core::ptr::from_mut(&mut ctx).cast::<u8>());
    let t2 = TestThread::spawn(lock_worker, core::ptr::from_mut(&mut ctx).cast::<u8>());
    t1.join();
    t2.join();
    assert_eq!(*lock.lock(), 20_000);
}

struct CsCtx {
    cs: *mut CriticalSectionLayout,
    counter: *mut u64,
}

extern "C" fn cs_worker(arg: *mut u8) -> ! {
    // SAFETY: `arg` menunjuk `CsCtx` yang hidup sampai `join()`.
    let ctx = unsafe { &*arg.cast::<CsCtx>() };
    for _ in 0..5_000 {
        // SAFETY: `ctx.cs` dan `ctx.counter` valid sampai `join()`.
        unsafe {
            CriticalSectionLayout::enter(ctx.cs);
            CriticalSectionLayout::enter(ctx.cs);
            *ctx.counter = (*ctx.counter).saturating_add(1);
            CriticalSectionLayout::leave(ctx.cs);
            CriticalSectionLayout::leave(ctx.cs);
        }
    }
    sys_exit_thread(0);
}

#[test]
fn critical_section_supports_nested_recursion_and_mutual_exclusion() {
    let mut cs = CriticalSectionLayout {
        debug_info: 0,
        lock_count: AtomicU32::new(0),
        recursion_count: AtomicU32::new(0),
        owning_thread: AtomicU64::new(0),
        lock_semaphore: 0,
        spin_count: 0,
    };
    let mut counter = 0u64;
    // SAFETY: `cs` lokal di stack dan eksklusif saat `initialize`/`delete`.
    unsafe { CriticalSectionLayout::initialize(core::ptr::from_mut(&mut cs)) };
    let mut ctx = CsCtx {
        cs: core::ptr::from_mut(&mut cs),
        counter: core::ptr::from_mut(&mut counter),
    };
    let t1 = TestThread::spawn(cs_worker, core::ptr::from_mut(&mut ctx).cast::<u8>());
    let t2 = TestThread::spawn(cs_worker, core::ptr::from_mut(&mut ctx).cast::<u8>());
    t1.join();
    t2.join();
    // SAFETY: Kedua worker sudah di-join.
    unsafe { CriticalSectionLayout::delete(core::ptr::from_mut(&mut cs)) };
    assert_eq!(counter, 10_000);
}

struct SrwCtx {
    srw: *mut SrwLockLayout,
    cv: *mut ConditionVariableLayout,
    ready: *const AtomicU32,
    sum: *mut u64,
}

extern "C" fn producer_worker(arg: *mut u8) -> ! {
    // SAFETY: `arg` menunjuk `SrwCtx` yang hidup sampai `join()`.
    let ctx = unsafe { &*arg.cast::<SrwCtx>() };
    // SAFETY: `ctx.ready` menunjuk `AtomicU32` yang hidup sampai `join()`.
    let ready = unsafe { &*ctx.ready };
    for value in 1u32..=50 {
        // SAFETY: `ctx.srw` dan `ctx.cv` valid sampai `join()`.
        unsafe {
            SrwLockLayout::acquire_exclusive(ctx.srw);
            while ready.load(Ordering::Acquire) != 0 {
                let _ = ConditionVariableLayout::sleep_srw(
                    ctx.cv,
                    ctx.srw,
                    INFINITE,
                    LockMode::Exclusive,
                );
            }
            ready.store(value, Ordering::Release);
            SrwLockLayout::release_exclusive(ctx.srw);
            ConditionVariableLayout::wake_all(ctx.cv);
        }
    }
    sys_exit_thread(0);
}

extern "C" fn consumer_worker(arg: *mut u8) -> ! {
    // SAFETY: `arg` menunjuk `SrwCtx` yang hidup sampai `join()`.
    let ctx = unsafe { &*arg.cast::<SrwCtx>() };
    // SAFETY: `ctx.ready` menunjuk `AtomicU32` yang hidup sampai `join()`.
    let ready = unsafe { &*ctx.ready };
    for _ in 0..50 {
        // SAFETY: `ctx.srw`, `ctx.cv`, dan `ctx.sum` valid sampai `join()`.
        unsafe {
            SrwLockLayout::acquire_exclusive(ctx.srw);
            while ready.load(Ordering::Acquire) == 0 {
                let _ = ConditionVariableLayout::sleep_srw(
                    ctx.cv,
                    ctx.srw,
                    INFINITE,
                    LockMode::Exclusive,
                );
            }
            *ctx.sum = (*ctx.sum).saturating_add(u64::from(ready.load(Ordering::Acquire)));
            ready.store(0, Ordering::Release);
            SrwLockLayout::release_exclusive(ctx.srw);
            ConditionVariableLayout::wake_all(ctx.cv);
        }
    }
    sys_exit_thread(0);
}

#[test]
fn srw_lock_allows_multiple_readers_and_serializes_writers() {
    let mut srw = SrwLockLayout {
        state: AtomicU32::new(99),
        reserved: AtomicU32::new(99),
    };
    let ptr = core::ptr::from_mut(&mut srw);
    // SAFETY: `srw` lokal di stack dan eksklusif pada test single-threaded ini.
    unsafe {
        SrwLockLayout::initialize(ptr);
        SrwLockLayout::acquire_shared(ptr);
        SrwLockLayout::acquire_shared(ptr);
    }
    assert_eq!(srw.state.load(Ordering::Acquire), 2);
    // SAFETY: Dua lock shared baru diambil di atas.
    unsafe {
        SrwLockLayout::release_shared(ptr);
        SrwLockLayout::release_shared(ptr);
    }
    assert_eq!(srw.state.load(Ordering::Acquire), 0);
    // SAFETY: Lock bebas dan eksklusif.
    unsafe {
        SrwLockLayout::acquire_exclusive(ptr);
        SrwLockLayout::release_exclusive(ptr);
    }
    assert_eq!(srw.state.load(Ordering::Acquire), 0);
}

#[test]
fn condition_variable_producer_consumer_and_timeout_behave_accurately() {
    let mut srw = SrwLockLayout {
        state: AtomicU32::new(0),
        reserved: AtomicU32::new(0),
    };
    let mut cv = ConditionVariableLayout {
        sequence: AtomicU32::new(0),
        waiters: AtomicU32::new(0),
    };
    let srw_ptr = core::ptr::from_mut(&mut srw);
    let cv_ptr = core::ptr::from_mut(&mut cv);
    // SAFETY: `srw` dan `cv` lokal di stack serta valid sepanjang test.
    let woken = unsafe {
        SrwLockLayout::initialize(srw_ptr);
        ConditionVariableLayout::initialize(cv_ptr);
        SrwLockLayout::acquire_exclusive(srw_ptr);
        ConditionVariableLayout::sleep_srw(cv_ptr, srw_ptr, 5, LockMode::Exclusive)
    };
    assert!(!woken);
    assert_ne!(srw.state.load(Ordering::Acquire), 0);
    // SAFETY: `srw_ptr` masih dipegang eksklusif pasca `sleep_srw`.
    unsafe { SrwLockLayout::release_exclusive(srw_ptr) };

    let ready = AtomicU32::new(0);
    let mut sum = 0u64;
    let mut ctx = SrwCtx {
        srw: srw_ptr,
        cv: cv_ptr,
        ready: core::ptr::from_ref(&ready),
        sum: core::ptr::from_mut(&mut sum),
    };
    let prod = TestThread::spawn(producer_worker, core::ptr::from_mut(&mut ctx).cast::<u8>());
    let cons = TestThread::spawn(consumer_worker, core::ptr::from_mut(&mut ctx).cast::<u8>());
    prod.join();
    cons.join();
    assert_eq!(sum, 1275);
}
