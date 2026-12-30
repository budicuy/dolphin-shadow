// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `SuspendThread`, `ResumeThread`, dan `GetThreadContext` berbasis `SIGUSR2` + `futex`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{Handle, Win32Error};
use windows_runtime::core::unwind::{CONTEXT_FULL, X64Context};

use crate::HostError;
use crate::platform::crash_handler::signal_restorer;
use crate::platform::syscall::{
    SA_ONSTACK, SA_RESTART, SA_RESTORER, SA_SIGINFO, SigAction, sys_futex_wait, sys_futex_wake,
    sys_getpid, sys_gettid, sys_rt_sigaction, sys_tgkill,
};
use crate::win64_api::{
    set_current_last_error, trace_named_call, win64_rtl_capture_context, with_runtime,
};

const SIGUSR2: i32 = 12;
const MAX_SUSPEND_SLOTS: usize = 128;
const TID_EMPTY: u32 = 0;
const TID_CLAIMING: u32 = u32::MAX;
const STATE_RUNNING: u32 = 0;
const STATE_SUSPEND_REQUESTED: u32 = 1;
const STATE_SUSPENDED: u32 = 2;
const STATE_RESUMING: u32 = 3;
const CURRENT_THREAD_PSEUDO_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFE;
const ERROR_INVALID_PARAMETER: u32 = 87;

const UCONTEXT_GREGS_OFFSET: usize = 40;
const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_R11: usize = 3;
const REG_R12: usize = 4;
const REG_R13: usize = 5;
const REG_R14: usize = 6;
const REG_R15: usize = 7;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_EFL: usize = 17;

struct SuspendSlot {
    tid: AtomicU32,
    state: AtomicU32,
    suspend_count: AtomicU32,
    in_handler: AtomicBool,
    regs: [AtomicU64; 18],
}

impl SuspendSlot {
    const fn empty() -> Self {
        Self {
            tid: AtomicU32::new(TID_EMPTY),
            state: AtomicU32::new(STATE_RUNNING),
            suspend_count: AtomicU32::new(0),
            in_handler: AtomicBool::new(false),
            regs: [const { AtomicU64::new(0) }; 18],
        }
    }
}

struct HandleTidEntry {
    handle: AtomicU64,
    tid: AtomicU32,
}

impl HandleTidEntry {
    const fn empty() -> Self {
        Self {
            handle: AtomicU64::new(0),
            tid: AtomicU32::new(0),
        }
    }
}

static SUSPEND_SLOTS: [SuspendSlot; MAX_SUSPEND_SLOTS] =
    [const { SuspendSlot::empty() }; MAX_SUSPEND_SLOTS];
// Cache lock-free `HANDLE -> tid` agar `GetThreadContext` tidak pernah mengunci `RuntimeState`
// ketika thread target tersuspensi saat memegang `FutexLock<RuntimeState>`.
static HANDLE_TID_CACHE: [HandleTidEntry; MAX_SUSPEND_SLOTS] =
    [const { HandleTidEntry::empty() }; MAX_SUSPEND_SLOTS];
static HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn cache_handle_tid(handle: u64, tid: u32) {
    if handle == 0 || tid == 0 {
        return;
    }
    for entry in &HANDLE_TID_CACHE {
        if entry.handle.load(Ordering::Acquire) == handle {
            entry.tid.store(tid, Ordering::Release);
            return;
        }
    }
    for entry in &HANDLE_TID_CACHE {
        if entry
            .handle
            .compare_exchange(0, handle, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            entry.tid.store(tid, Ordering::Release);
            return;
        }
    }
}

fn lookup_cached_tid(handle: u64) -> Option<u32> {
    if handle == 0 {
        return None;
    }
    for entry in &HANDLE_TID_CACHE {
        if entry.handle.load(Ordering::Acquire) == handle {
            let tid = entry.tid.load(Ordering::Acquire);
            if tid != 0 {
                return Some(tid);
            }
        }
    }
    None
}

pub(crate) fn clear_cached_handle(handle: u64) {
    if handle == 0 {
        return;
    }
    for entry in &HANDLE_TID_CACHE {
        if entry.handle.load(Ordering::Acquire) == handle {
            entry.tid.store(0, Ordering::Release);
            entry.handle.store(0, Ordering::Release);
        }
    }
}

fn find_slot(tid: u32) -> Option<&'static SuspendSlot> {
    if tid == TID_EMPTY || tid == TID_CLAIMING {
        return None;
    }
    SUSPEND_SLOTS
        .iter()
        .find(|slot| slot.tid.load(Ordering::Acquire) == tid)
}

fn find_or_claim_slot(tid: u32) -> Option<&'static SuspendSlot> {
    if tid == TID_EMPTY || tid == TID_CLAIMING {
        return None;
    }
    if let Some(slot) = find_slot(tid) {
        return Some(slot);
    }
    for slot in &SUSPEND_SLOTS {
        if slot.in_handler.load(Ordering::Acquire) {
            continue;
        }
        // Gunakan sentinel `TID_CLAIMING` agar `state`/`suspend_count` selalu bersih sebelum `tid` terpublikasi.
        if slot
            .tid
            .compare_exchange(TID_EMPTY, TID_CLAIMING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if slot.in_handler.load(Ordering::Acquire) {
                slot.tid.store(TID_EMPTY, Ordering::Release);
                continue;
            }
            slot.state.store(STATE_RUNNING, Ordering::Release);
            slot.suspend_count.store(0, Ordering::Release);
            slot.tid.store(tid, Ordering::Release);
            return Some(slot);
        }
    }
    None
}

unsafe extern "C" fn suspend_signal_handler(_sig: i32, _info: *const u8, ucontext: *const u8) {
    let my_tid = sys_gettid();
    let Some(slot) = find_slot(my_tid) else {
        return;
    };
    slot.in_handler.store(true, Ordering::Release);
    if slot
        .state
        .compare_exchange(
            STATE_SUSPEND_REQUESTED,
            STATE_SUSPENDED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        slot.in_handler.store(false, Ordering::Release);
        return;
    }
    if !ucontext.is_null() {
        for (idx, dst) in slot.regs.iter().enumerate() {
            let offset = UCONTEXT_GREGS_OFFSET.saturating_add(idx.saturating_mul(8));
            // SAFETY: `ucontext` berasal dari kernel Linux x86-64 dengan 23 qword `gregs`.
            let val = unsafe { ucontext.add(offset).cast::<u64>().read_unaligned() };
            dst.store(val, Ordering::Relaxed);
        }
    }
    let _ = sys_futex_wake(&slot.state, i32::MAX);
    while slot.state.load(Ordering::Acquire) == STATE_SUSPENDED {
        let _ = sys_futex_wait(&slot.state, STATE_SUSPENDED, None);
    }
    // Lepaskan `in_handler` sebelum `state` kembali `STATE_RUNNING` agar slot aman dipakai ulang.
    slot.in_handler.store(false, Ordering::Release);
    slot.state.store(STATE_RUNNING, Ordering::Release);
    let _ = sys_futex_wake(&slot.state, i32::MAX);
}

/// install_suspend_signal_handler - Memasang handler `SIGUSR2` async-signal-safe untuk `SuspendThread`.
///
/// # Returns
/// `Ok(())` bila handler berhasil dipasang.
///
/// # Errors
/// Mengembalikan `HostError::SyscallFailed` jika `rt_sigaction` gagal.
pub fn install_suspend_signal_handler() -> Result<(), HostError> {
    if HANDLER_INSTALLED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let action = SigAction {
        sa_handler: u64::try_from((suspend_signal_handler as *const ()).addr()).unwrap_or(0),
        sa_flags: SA_SIGINFO | SA_ONSTACK | SA_RESTART | SA_RESTORER,
        sa_restorer: u64::try_from((signal_restorer as *const ()).addr()).unwrap_or(0),
        sa_mask: 0,
    };
    // SAFETY: `suspend_signal_handler` hanya memakai atomik dan `futex` (async-signal-safe).
    let res = unsafe { sys_rt_sigaction(SIGUSR2, &action, core::ptr::null_mut()) };
    if let Err(err) = res {
        HANDLER_INSTALLED.store(false, Ordering::Release);
        return Err(HostError::SyscallFailed(err));
    }
    Ok(())
}

fn thread_tid_for_handle(handle: u64) -> Option<u32> {
    if handle == CURRENT_THREAD_PSEUDO_HANDLE {
        return Some(sys_gettid());
    }
    if let Some(tid) = lookup_cached_tid(handle) {
        return Some(tid);
    }
    with_runtime(|state| {
        let Some(HandleEntry::Thread(obj_id)) = state.handles.get(Handle(handle)) else {
            return None;
        };
        let cb = state.thread_manager.get(obj_id)?;
        // SAFETY: `cb` hidup selama `ThreadManager` menyimpan referensinya.
        let tid = unsafe { cb.as_ref().thread_id().0 };
        if tid == 0 {
            None
        } else {
            cache_handle_tid(handle, tid);
            Some(tid)
        }
    })
    .flatten()
}

fn wait_until_suspended(slot: &SuspendSlot) -> bool {
    for _ in 0..40 {
        match slot.state.load(Ordering::Acquire) {
            STATE_SUSPENDED => return true,
            STATE_RUNNING => return false,
            STATE_RESUMING => {
                let _ = sys_futex_wait(&slot.state, STATE_RESUMING, Some(5_000_000));
            }
            _ => {
                let _ = sys_futex_wait(&slot.state, STATE_SUSPEND_REQUESTED, Some(5_000_000));
            }
        }
    }
    false
}

/// suspend_thread_by_tid - Menghentikan satu thread target via `SIGUSR2` dan menyimpan register.
///
/// # Parameters
/// - `tid`: Linux thread ID target (tidak boleh thread pemanggil sendiri).
///
/// # Returns
/// `Some(prev_suspend_count)` bila berhasil, atau `None` jika gagal/slot penuh/self-suspend.
pub(crate) fn suspend_thread_by_tid(tid: u32) -> Option<u32> {
    if tid == TID_EMPTY || tid == TID_CLAIMING || tid == sys_gettid() {
        return None;
    }
    let _ = install_suspend_signal_handler();
    let slot = find_or_claim_slot(tid)?;
    let prev = slot.suspend_count.fetch_add(1, Ordering::AcqRel);
    if prev > 0 {
        // Tunggu hingga pemanggil pertama menyelesaikan handshake suspensi sebelum kembali.
        return if wait_until_suspended(slot) {
            Some(prev)
        } else {
            None
        };
    }
    // Pastikan handler dari siklus resume sebelumnya benar-benar telah keluar.
    for _ in 0..20 {
        if slot.state.load(Ordering::Acquire) == STATE_RUNNING && !slot.in_handler.load(Ordering::Acquire) {
            break;
        }
        let _ = sys_futex_wait(&slot.state, STATE_RESUMING, Some(2_000_000));
    }
    slot.state.store(STATE_SUSPEND_REQUESTED, Ordering::Release);
    if sys_tgkill(sys_getpid(), tid, SIGUSR2).is_err() {
        slot.state.store(STATE_RUNNING, Ordering::Release);
        slot.suspend_count.store(0, Ordering::Release);
        if !slot.in_handler.load(Ordering::Acquire) {
            slot.tid.store(TID_EMPTY, Ordering::Release);
        }
        return None;
    }
    if wait_until_suspended(slot) {
        return Some(0);
    }
    slot.state.store(STATE_RUNNING, Ordering::Release);
    slot.suspend_count.store(0, Ordering::Release);
    let _ = sys_futex_wake(&slot.state, i32::MAX);
    if !slot.in_handler.load(Ordering::Acquire) {
        slot.tid.store(TID_EMPTY, Ordering::Release);
    }
    None
}

/// resume_thread_by_tid - Melanjutkan eksekusi thread yang sedang disuspensi `SIGUSR2`.
///
/// # Parameters
/// - `tid`: Linux thread ID target.
///
/// # Returns
/// Previous suspend count (`0` jika tidak sedang disuspensi).
pub(crate) fn resume_thread_by_tid(tid: u32) -> u32 {
    let Some(slot) = find_slot(tid) else {
        return 0;
    };
    let prev = loop {
        let cur = slot.suspend_count.load(Ordering::Acquire);
        if cur == 0 {
            return 0;
        }
        if slot
            .suspend_count
            .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break cur;
        }
    };
    if prev == 1 {
        slot.state.store(STATE_RESUMING, Ordering::Release);
        let _ = sys_futex_wake(&slot.state, i32::MAX);
        // Jangan pernah melepas `slot.tid` sebelum signal handler target benar-benar keluar.
        for _ in 0..40 {
            if !slot.in_handler.load(Ordering::Acquire)
                && slot.state.load(Ordering::Acquire) == STATE_RUNNING
            {
                break;
            }
            let _ = sys_futex_wait(&slot.state, STATE_RESUMING, Some(2_000_000));
        }
    }
    prev
}

/// read_suspended_context_by_tid - Menyalin snapshot register dari thread yang sedang disuspensi.
pub(crate) fn read_suspended_context_by_tid(tid: u32, ctx_out: &mut X64Context) -> bool {
    let Some(slot) = find_slot(tid) else {
        return false;
    };
    if slot.state.load(Ordering::Acquire) != STATE_SUSPENDED {
        return false;
    }
    ctx_out.context_flags = CONTEXT_FULL;
    ctx_out.r8 = slot.regs[REG_R8].load(Ordering::Relaxed);
    ctx_out.r9 = slot.regs[REG_R9].load(Ordering::Relaxed);
    ctx_out.r10 = slot.regs[REG_R10].load(Ordering::Relaxed);
    ctx_out.r11 = slot.regs[REG_R11].load(Ordering::Relaxed);
    ctx_out.r12 = slot.regs[REG_R12].load(Ordering::Relaxed);
    ctx_out.r13 = slot.regs[REG_R13].load(Ordering::Relaxed);
    ctx_out.r14 = slot.regs[REG_R14].load(Ordering::Relaxed);
    ctx_out.r15 = slot.regs[REG_R15].load(Ordering::Relaxed);
    ctx_out.rdi = slot.regs[REG_RDI].load(Ordering::Relaxed);
    ctx_out.rsi = slot.regs[REG_RSI].load(Ordering::Relaxed);
    ctx_out.rbp = slot.regs[REG_RBP].load(Ordering::Relaxed);
    ctx_out.rbx = slot.regs[REG_RBX].load(Ordering::Relaxed);
    ctx_out.rdx = slot.regs[REG_RDX].load(Ordering::Relaxed);
    ctx_out.rax = slot.regs[REG_RAX].load(Ordering::Relaxed);
    ctx_out.rcx = slot.regs[REG_RCX].load(Ordering::Relaxed);
    ctx_out.rsp = slot.regs[REG_RSP].load(Ordering::Relaxed);
    ctx_out.rip = slot.regs[REG_RIP].load(Ordering::Relaxed);
    ctx_out.eflags = u32::try_from(slot.regs[REG_EFL].load(Ordering::Relaxed) & 0xFFFF_FFFF)
        .unwrap_or(0);
    true
}

/// k32_suspend_thread - Handler Win64 `kernel32.dll!SuspendThread`.
pub(crate) extern "win64" fn k32_suspend_thread(handle: u64) -> u32 {
    let Some(tid) = thread_tid_for_handle(handle) else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SuspendThread", 0xFFFF_FFFF);
        return u32::MAX;
    };
    let ret = suspend_thread_by_tid(tid).unwrap_or(u32::MAX);
    trace_named_call("kernel32.dll", "SuspendThread", u64::from(ret));
    ret
}

/// k32_resume_thread - Handler Win64 `kernel32.dll!ResumeThread`.
pub(crate) extern "win64" fn k32_resume_thread(handle: u64) -> u32 {
    if let Some(tid) = thread_tid_for_handle(handle) {
        let ret = resume_thread_by_tid(tid);
        trace_named_call("kernel32.dll", "ResumeThread", u64::from(ret));
        return ret;
    }
    let is_child_thread =
        with_runtime(|state| matches!(state.handles.get(Handle(handle)), Some(HandleEntry::ChildProcess(_))))
            .unwrap_or(false);
    if is_child_thread {
        // `CreateProcessW` mengembalikan `HandleEntry::ChildProcess` sebagai `pi.hThread`
        // (proses anak POSIX langsung berjalan tanpa `SIGSTOP`).
        trace_named_call("kernel32.dll", "ResumeThread", 1);
        return 1;
    }
    set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
    trace_named_call("kernel32.dll", "ResumeThread", 0xFFFF_FFFF);
    u32::MAX
}

/// k32_get_thread_context - Handler Win64 `kernel32.dll!GetThreadContext`.
///
/// Menggunakan `HANDLE_TID_CACHE` terlebih dahulu agar tidak pernah melakukan lock-inversion
/// deadlock ketika thread target tersuspensi di dalam `FutexLock<RuntimeState>`.
pub(crate) extern "win64" fn k32_get_thread_context(handle: u64, ctx_ptr: *mut X64Context) -> i32 {
    if ctx_ptr.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let tid_opt = if handle == CURRENT_THREAD_PSEUDO_HANDLE {
        Some(sys_gettid())
    } else {
        lookup_cached_tid(handle)
    };
    let Some(tid) = tid_opt else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    if tid == sys_gettid() {
        win64_rtl_capture_context(ctx_ptr);
        trace_named_call("kernel32.dll", "GetThreadContext", 1);
        return 1;
    }
    // SAFETY: `ctx_ptr` telah diverifikasi non-null dan menunjuk `X64Context` writable.
    let ok = unsafe { read_suspended_context_by_tid(tid, &mut *ctx_ptr) };
    let ret = i32::from(ok);
    if !ok {
        set_current_last_error(ERROR_INVALID_PARAMETER);
    }
    trace_named_call("kernel32.dll", "GetThreadContext", u64::try_from(ret).unwrap_or(0));
    ret
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::syscall::{
        MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_mmap, sys_munmap, sys_nanosleep,
    };
    use core::num::NonZeroUsize;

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
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let h_child = crate::win64_api::with_runtime(|s| {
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
        let _ = crate::win64_api::win64_close_handle(h_child);
    }
}
