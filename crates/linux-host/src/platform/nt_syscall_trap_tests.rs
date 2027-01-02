// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `nt_syscall_trap.rs`.

use super::*;
use core::num::NonZeroUsize;
use crate::platform::syscall::{PROT_EXEC, PROT_READ, PROT_WRITE, sys_getpid, sys_mprotect, sys_munmap};
use crate::runtime::guest_va::mmap_in_guest_arena;

fn map_guest_syscall_stub(ssn: u32) -> (core::ptr::NonNull<u8>, NonZeroUsize) {
    let len = match NonZeroUsize::new(4096) {
        Some(l) => l,
        None => panic!("constant page"),
    };
    let ptr = match mmap_in_guest_arena(None, len, PROT_READ | PROT_WRITE, true) {
        Ok(p) => p,
        Err(err) => panic!("guest arena mmap failed: {err:?}"),
    };
    let ssn_le = ssn.to_le_bytes();
    // mov r10, rcx; mov eax, <ssn>; syscall; ret
    let code = [
        0x4C, 0x8B, 0xD1,
        0xB8, ssn_le[0], ssn_le[1], ssn_le[2], ssn_le[3],
        0x0F, 0x05,
        0xC3,
    ];
    // SAFETY: `ptr` baru dipetakan RW 4096 byte.
    unsafe {
        core::ptr::copy_nonoverlapping(code.as_ptr(), ptr.as_ptr(), code.len());
    }
    assert_eq!(sys_mprotect(ptr, len, PROT_READ | PROT_EXEC), Ok(()));
    (ptr, len)
}

#[test]
fn nt_syscall_trap_intercepts_direct_syscall_from_guest_va_buffer_and_allows_host_syscalls() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext alloc failed: {err:?}"),
    };
    let ctx_ptr = core::ptr::from_mut(&mut ctx);
    ctx.set_host_context_ptr(ctx_ptr);
    assert_eq!(ctx.install_gs(), Ok(()));
    let _ = crate::debug::crash::install_current_thread_sigaltstack();

    let (stub_ptr, stub_len) = map_guest_syscall_stub(SSN_NT_DELAY_EXECUTION);
    let selector = ctx.syscall_dispatch_selector_ptr();
    // SAFETY: `selector` milik `ctx` yang hidup selama test berlangsung.
    assert_eq!(unsafe { install_nt_syscall_trap_for_current_thread(selector) }, Ok(()));

    // SAFETY: `stub_ptr` berisi fungsi RX valid `extern "win64" fn(u8, *const i64) -> u32`.
    let f: extern "win64" fn(u8, *const i64) -> u32 =
        unsafe { core::mem::transmute(stub_ptr.as_ptr()) };
    let zero_interval: i64 = 0;
    let status = f(0, core::ptr::from_ref(&zero_interval));
    let pid_after = sys_getpid();

    disable_nt_syscall_trap_for_current_thread();
    ctx.clear_host_context_ptr();
    ctx.reset_gs();
    let _ = sys_munmap(stub_ptr, stub_len);

    assert_eq!(status, 0);
    assert!(pid_after > 0);
}

#[test]
fn nt_syscall_trap_unhandled_ssn_returns_status_not_implemented() {
    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext alloc failed: {err:?}"),
    };
    let ctx_ptr = core::ptr::from_mut(&mut ctx);
    ctx.set_host_context_ptr(ctx_ptr);
    assert_eq!(ctx.install_gs(), Ok(()));
    let _ = crate::debug::crash::install_current_thread_sigaltstack();

    let (stub_ptr, stub_len) = map_guest_syscall_stub(0x1FFF);
    let selector = ctx.syscall_dispatch_selector_ptr();
    // SAFETY: `selector` milik `ctx` yang hidup selama test berlangsung.
    assert_eq!(unsafe { install_nt_syscall_trap_for_current_thread(selector) }, Ok(()));

    // SAFETY: `stub_ptr` berisi fungsi RX valid `extern "win64" fn() -> u32`.
    let f: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(stub_ptr.as_ptr()) };
    let status = f();

    disable_nt_syscall_trap_for_current_thread();
    ctx.clear_host_context_ptr();
    ctx.reset_gs();
    let _ = sys_munmap(stub_ptr, stub_len);

    assert_eq!(status, STATUS_NOT_IMPLEMENTED);
}

#[test]
fn nt_syscall_trap_low_u32_masks_upper_bits_and_preserves_ioctl() {
    assert_eq!(low_u32(0xFFFF_FFFF_8100_4000), 0x8100_4000);
    assert_eq!(low_u32(0x0000_7F12_0000_0020), 0x0000_0020);
    assert_eq!(low_u32(0), 0);
}
