// Copyright (c) budicuy by dolphin developer 2026
//! Primitif sinkronisasi ringan (`CRITICAL_SECTION`, `SRWLOCK`, `CONDITION_VARIABLE`, `WaitOnAddress`).

use super::*;
use crate::runtime::sync_primitives::{
    ConditionVariableLayout, CriticalSectionLayout, LockMode, SrwLockLayout,
};
use windows_runtime::core::nt_types::Win32Error;

pub(crate) extern "win64" fn win64_initialize_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    unsafe { CriticalSectionLayout::initialize(cs) };
    super::ext_types::assign_cs_debug_info(cs, 0, 0);
    trace_named_call("kernel32.dll", "InitializeCriticalSection", 0);
}

pub(super) extern "win64" fn win64_enter_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` menunjuk `CRITICAL_SECTION` aktif.
    unsafe { CriticalSectionLayout::enter(cs) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "EnterCriticalSection", 0);
}

pub(super) extern "win64" fn win64_leave_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` menunjuk `CRITICAL_SECTION` aktif.
    unsafe { CriticalSectionLayout::leave(cs) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "LeaveCriticalSection", 0);
}

pub(super) extern "win64" fn win64_delete_critical_section(cs: *mut CriticalSectionLayout) {
    super::ext_types::release_cs_debug_info(cs);
    // SAFETY: Pemanggil Win64 menjamin tidak ada thread lain mengakses `cs`.
    unsafe { CriticalSectionLayout::delete(cs) };
    trace_named_call("kernel32.dll", "DeleteCriticalSection", 0);
}

pub(super) extern "win64" fn win64_initialize_srw_lock(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` valid 8 byte.
    unsafe { SrwLockLayout::initialize(srw) };
    trace_named_call("kernel32.dll", "InitializeSRWLock", 0);
}

pub(super) extern "win64" fn win64_acquire_srw_lock_exclusive(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` menunjuk `SRWLOCK` aktif.
    unsafe { SrwLockLayout::acquire_exclusive(srw) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "AcquireSRWLockExclusive", 0);
}

pub(super) extern "win64" fn win64_release_srw_lock_exclusive(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` sedang dikunci eksklusif.
    unsafe { SrwLockLayout::release_exclusive(srw) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "ReleaseSRWLockExclusive", 0);
}

pub(super) extern "win64" fn win64_acquire_srw_lock_shared(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` menunjuk `SRWLOCK` aktif.
    unsafe { SrwLockLayout::acquire_shared(srw) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "AcquireSRWLockShared", 0);
}

pub(super) extern "win64" fn win64_release_srw_lock_shared(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` sedang dikunci shared.
    unsafe { SrwLockLayout::release_shared(srw) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "ReleaseSRWLockShared", 0);
}

pub(super) extern "win64" fn win64_initialize_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` valid 8 byte.
    unsafe { ConditionVariableLayout::initialize(cv) };
    trace_named_call("kernel32.dll", "InitializeConditionVariable", 0);
}

pub(super) extern "win64" fn win64_sleep_condition_variable_srw(
    cv: *mut ConditionVariableLayout,
    srw: *mut SrwLockLayout,
    timeout_ms: u32,
    flags: u32,
) -> i32 {
    let mode = if (flags & CONDITION_VARIABLE_LOCKMODE_SHARED) != 0 {
        LockMode::Shared
    } else {
        LockMode::Exclusive
    };
    // SAFETY: Pemanggil Win64 menjamin `cv` dan `srw` aktif serta `srw` sedang dipegang sesuai `mode`.
    let woken = unsafe { ConditionVariableLayout::sleep_srw(cv, srw, timeout_ms, mode) };
    if !woken {
        set_current_last_error(ERROR_TIMEOUT);
    }
    let ok = i32::from(woken);
    trace_named_call(
        "kernel32.dll",
        "SleepConditionVariableSRW",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_wake_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` menunjuk `CONDITION_VARIABLE` aktif.
    unsafe { ConditionVariableLayout::wake_one(cv) };
    trace_named_call("kernel32.dll", "WakeConditionVariable", 0);
}

pub(super) extern "win64" fn win64_wake_all_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` menunjuk `CONDITION_VARIABLE` aktif.
    unsafe { ConditionVariableLayout::wake_all(cv) };
    trace_named_call("kernel32.dll", "WakeAllConditionVariable", 0);
}

static WAIT_ON_ADDR_BUCKETS: [core::sync::atomic::AtomicU32; 256] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 256];

fn wait_addr_bucket(addr: *const u8) -> &'static core::sync::atomic::AtomicU32 {
    let idx = (addr.addr().wrapping_shr(3) ^ addr.addr().wrapping_shr(11)) & 0xFF;
    &WAIT_ON_ADDR_BUCKETS[idx]
}

fn address_matches_compare(addr: *const u8, compare: *const u8, size: usize) -> Option<bool> {
    // SAFETY: Pemanggil Win32 menjamin `addr` dan `compare` valid dibaca sepanjang `size` (1/2/4/8 byte).
    unsafe {
        match size {
            1 => Some(core::ptr::read_volatile(addr) == core::ptr::read_unaligned(compare)),
            2 => Some(
                core::ptr::read_volatile(addr.cast::<u16>())
                    == core::ptr::read_unaligned(compare.cast::<u16>()),
            ),
            4 => Some(
                core::ptr::read_volatile(addr.cast::<u32>())
                    == core::ptr::read_unaligned(compare.cast::<u32>()),
            ),
            8 => Some(
                core::ptr::read_volatile(addr.cast::<u64>())
                    == core::ptr::read_unaligned(compare.cast::<u64>()),
            ),
            _ => None,
        }
    }
}

pub(crate) extern "win64" fn k32_wait_on_address(
    address: *const u8,
    compare_address: *const u8,
    address_size: usize,
    dw_milliseconds: u32,
) -> i32 {
    if address.is_null()
        || compare_address.is_null()
        || !matches!(address_size, 1 | 2 | 4 | 8)
    {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "WaitOnAddress", 0);
        return 0;
    }
    let bucket = wait_addr_bucket(address);
    let infinite = dw_milliseconds == u32::MAX;
    let deadline_ns = if infinite {
        0u64
    } else {
        let now = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
        now.saturating_add(u64::from(dw_milliseconds).saturating_mul(1_000_000))
    };
    loop {
        let seq = bucket.load(core::sync::atomic::Ordering::Acquire);
        if address_matches_compare(address, compare_address, address_size) != Some(true) {
            trace_named_call("kernel32.dll", "WaitOnAddress", 1);
            return 1;
        }
        let timeout_ns = if infinite {
            None
        } else {
            let now = crate::platform::syscall::sys_clock_gettime_monotonic_ns()
                .unwrap_or(deadline_ns);
            if now >= deadline_ns {
                set_current_last_error(ERROR_TIMEOUT);
                trace_named_call("kernel32.dll", "WaitOnAddress", 0);
                return 0;
            }
            Some(deadline_ns.saturating_sub(now))
        };
        match crate::platform::syscall::sys_futex_wait(bucket, seq, timeout_ns) {
            Ok(()) | Err(crate::platform::syscall::Errno::EAGAIN)
            | Err(crate::platform::syscall::Errno::EINTR) => {}
            Err(crate::platform::syscall::Errno::ETIMEDOUT) => {
                if address_matches_compare(address, compare_address, address_size) != Some(true) {
                    trace_named_call("kernel32.dll", "WaitOnAddress", 1);
                    return 1;
                }
                set_current_last_error(ERROR_TIMEOUT);
                trace_named_call("kernel32.dll", "WaitOnAddress", 0);
                return 0;
            }
            Err(_) => {
                set_current_last_error(ERROR_TIMEOUT);
                trace_named_call("kernel32.dll", "WaitOnAddress", 0);
                return 0;
            }
        }
    }
}

pub(super) extern "win64" fn k32_wake_by_address_single(address: *const u8) {
    if !address.is_null() {
        let bucket = wait_addr_bucket(address);
        bucket.fetch_add(1, core::sync::atomic::Ordering::Release);
        let _ = crate::platform::syscall::sys_futex_wake(bucket, i32::MAX);
    }
    trace_named_call("kernel32.dll", "WakeByAddressSingle", 0);
}

pub(super) extern "win64" fn k32_wake_by_address_all(address: *const u8) {
    if !address.is_null() {
        let bucket = wait_addr_bucket(address);
        bucket.fetch_add(1, core::sync::atomic::Ordering::Release);
        let _ = crate::platform::syscall::sys_futex_wake(bucket, i32::MAX);
    }
    trace_named_call("kernel32.dll", "WakeByAddressAll", 0);
}

