// Copyright (c) budicuy by dolphin developer 2026
//! Trampoline adapter ABI `extern "win64"` -> `extern "C"` Vulkan (hasil generator offline).
//!
//! Jangan sunting manual; regenerasi melalui `scripts/gen_vulkan_thunks.py`.

use core::sync::atomic::{AtomicUsize, Ordering};

const ENTRY_COUNT: usize = 307;

static INSTANCE_SLOTS: [AtomicUsize; ENTRY_COUNT] = [const { AtomicUsize::new(0) }; ENTRY_COUNT];
static DEVICE_SLOTS: [AtomicUsize; ENTRY_COUNT] = [const { AtomicUsize::new(0) }; ENTRY_COUNT];

/// thunk_count - Jumlah total fungsi Vulkan yang memiliki trampoline Win64 -> SysV.
#[cfg(test)]
pub const fn thunk_count() -> usize {
    ENTRY_COUNT
}

#[inline]
fn call_sig_0(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64, u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_1(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_2(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_3(slot: &AtomicUsize, a0: u64, a1: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_4(slot: &AtomicUsize, a0: u64, a1: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_5(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_6(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u32, a4: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_7(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_8(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_9(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_10(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_11(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_12(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u64, a6: u32, a7: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u32, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7)
}

#[inline]
fn call_sig_13(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_14(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_15(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u64, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_16(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u64, a6: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u64, u64, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_17(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64, a7: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u64, u32, u32, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7)
}

#[inline]
fn call_sig_18(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_19(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_20(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u32, a4: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_21(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u32, a4: u32, a5: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u32, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_22(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u64, u32, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_23(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u32, a4: u64, a5: u64, a6: u64, a7: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u32, u64, u64, u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7)
}

#[inline]
fn call_sig_24(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_25(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u32, a4: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_26(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u32, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_27(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u32, a4: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_28(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u32, a6: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64, u64, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_29(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u32, a6: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u64, u64, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_30(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_31(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32, a6: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u32, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_32(slot: &AtomicUsize, a0: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0)
}

#[inline]
fn call_sig_33(slot: &AtomicUsize, a0: u64, a1: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_34(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u64, a6: u32, a7: u64, a8: u32, a9: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u32, u32, u64, u32, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9)
}

#[inline]
fn call_sig_35(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u32, a4: u32, a5: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u32, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_36(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_37(slot: &AtomicUsize, a0: u64, a1: f32, a2: f32, a3: f32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, f32, f32, f32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_38(slot: &AtomicUsize, a0: u64, a1: f32, a2: f32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, f32, f32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_39(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u64, a6: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u32, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_40(slot: &AtomicUsize, a0: u64, a1: f32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, f32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_41(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_42(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u64, a4: u64, a5: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u64, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_43(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_44(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32, a6: u64, a7: u32, a8: u64, a9: u32, a10: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u32, u32, u64, u32, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10)
}

#[inline]
fn call_sig_45(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_46(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u64, a4: u32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u64, u32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_47(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u64, a4: u64, a5: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u64, u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_48(slot: &AtomicUsize, a0: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0)
}

#[inline]
fn call_sig_49(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_50(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_51(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_52(slot: &AtomicUsize, a0: u64, a1: u64) -> u64 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u64::from(u32::from_ne_bytes((-3i32).to_ne_bytes())); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64) -> u64 = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_53(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u64, a4: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

#[inline]
fn call_sig_54(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_55(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3)
}

#[inline]
fn call_sig_56(slot: &AtomicUsize, a0: u64, a1: u32) -> u64 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u64::from(u32::from_ne_bytes((-3i32).to_ne_bytes())); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32) -> u64 = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_57(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u32, u32, u32, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6)
}

#[inline]
fn call_sig_58(slot: &AtomicUsize, a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u64, a7: u64) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u32, u32, u32, u32, u64, u64) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7)
}

#[inline]
fn call_sig_59(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32, a3: u32, a4: u64, a5: u64, a6: u64, a7: u32) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32, u32, u64, u64, u64, u32) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5, a6, a7)
}

#[inline]
fn call_sig_60(slot: &AtomicUsize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u32, a5: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u64, u64, u32, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4, a5)
}

#[inline]
fn call_sig_61(slot: &AtomicUsize, a0: u64, a1: u32) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1)
}

#[inline]
fn call_sig_62(slot: &AtomicUsize, a0: u64, a1: u64, a2: u32) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, u32) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_63(slot: &AtomicUsize, a0: u64, a1: u64, a2: f32) {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return; }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u64, f32) -> () = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2)
}

#[inline]
fn call_sig_64(slot: &AtomicUsize, a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) -> u32 {
    let raw = slot.load(Ordering::Acquire);
    if raw == 0 { return u32::from_ne_bytes((-3i32).to_ne_bytes()); }
    // SAFETY: Slot diisi pointer SysV AMD64 dari `libvulkan.so.1` bertipe cocok.
    let f: extern "C" fn(u64, u32, u64, u32, u64) -> u32 = unsafe { core::mem::transmute(raw) };
    f(a0, a1, a2, a3, a4)
}

extern "win64" fn inst_0(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 { call_sig_0(&INSTANCE_SLOTS[0], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_0(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 { call_sig_0(&DEVICE_SLOTS[0], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_1(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[1], a0, a1, a2) }
extern "win64" fn dev_1(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[1], a0, a1, a2) }
extern "win64" fn inst_2(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[2], a0, a1, a2) }
extern "win64" fn dev_2(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[2], a0, a1, a2) }
extern "win64" fn inst_3(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[3], a0, a1, a2, a3) }
extern "win64" fn dev_3(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[3], a0, a1, a2, a3) }
extern "win64" fn inst_4(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[4], a0, a1) }
extern "win64" fn dev_4(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[4], a0, a1) }
extern "win64" fn inst_5(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[5], a0, a1, a2, a3) }
extern "win64" fn dev_5(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[5], a0, a1, a2, a3) }
extern "win64" fn inst_6(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[6], a0, a1, a2, a3) }
extern "win64" fn dev_6(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[6], a0, a1, a2, a3) }
extern "win64" fn inst_7(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[7], a0, a1) }
extern "win64" fn dev_7(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[7], a0, a1) }
extern "win64" fn inst_8(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[8], a0, a1) }
extern "win64" fn dev_8(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[8], a0, a1) }
extern "win64" fn inst_9(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&INSTANCE_SLOTS[9], a0, a1, a2, a3) }
extern "win64" fn dev_9(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&DEVICE_SLOTS[9], a0, a1, a2, a3) }
extern "win64" fn inst_10(a0: u64, a1: u64, a2: u32, a3: u32, a4: u32) { call_sig_6(&INSTANCE_SLOTS[10], a0, a1, a2, a3, a4) }
extern "win64" fn dev_10(a0: u64, a1: u64, a2: u32, a3: u32, a4: u32) { call_sig_6(&DEVICE_SLOTS[10], a0, a1, a2, a3, a4) }
extern "win64" fn inst_11(a0: u64, a1: u64, a2: u32) { call_sig_7(&INSTANCE_SLOTS[11], a0, a1, a2) }
extern "win64" fn dev_11(a0: u64, a1: u64, a2: u32) { call_sig_7(&DEVICE_SLOTS[11], a0, a1, a2) }
extern "win64" fn inst_12(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[12], a0, a1, a2) }
extern "win64" fn dev_12(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[12], a0, a1, a2) }
extern "win64" fn inst_13(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[13], a0, a1) }
extern "win64" fn dev_13(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[13], a0, a1) }
extern "win64" fn inst_14(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) { call_sig_9(&INSTANCE_SLOTS[14], a0, a1, a2, a3, a4) }
extern "win64" fn dev_14(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) { call_sig_9(&DEVICE_SLOTS[14], a0, a1, a2, a3, a4) }
extern "win64" fn inst_15(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[15], a0, a1) }
extern "win64" fn dev_15(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[15], a0, a1) }
extern "win64" fn inst_16(a0: u64, a1: u32, a2: u64, a3: u32) { call_sig_10(&INSTANCE_SLOTS[16], a0, a1, a2, a3) }
extern "win64" fn dev_16(a0: u64, a1: u32, a2: u64, a3: u32) { call_sig_10(&DEVICE_SLOTS[16], a0, a1, a2, a3) }
extern "win64" fn inst_17(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[17], a0, a1, a2) }
extern "win64" fn dev_17(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[17], a0, a1, a2) }
extern "win64" fn inst_18(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u64, a6: u32, a7: u64) { call_sig_12(&INSTANCE_SLOTS[18], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn dev_18(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u64, a6: u32, a7: u64) { call_sig_12(&DEVICE_SLOTS[18], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn inst_19(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[19], a0, a1) }
extern "win64" fn dev_19(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[19], a0, a1) }
extern "win64" fn inst_20(a0: u64, a1: u64, a2: u64, a3: u32) { call_sig_13(&INSTANCE_SLOTS[20], a0, a1, a2, a3) }
extern "win64" fn dev_20(a0: u64, a1: u64, a2: u64, a3: u32) { call_sig_13(&DEVICE_SLOTS[20], a0, a1, a2, a3) }
extern "win64" fn inst_21(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) { call_sig_14(&INSTANCE_SLOTS[21], a0, a1, a2, a3, a4) }
extern "win64" fn dev_21(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) { call_sig_14(&DEVICE_SLOTS[21], a0, a1, a2, a3, a4) }
extern "win64" fn inst_22(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[22], a0, a1, a2) }
extern "win64" fn dev_22(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[22], a0, a1, a2) }
extern "win64" fn inst_23(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[23], a0, a1) }
extern "win64" fn dev_23(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[23], a0, a1) }
extern "win64" fn inst_24(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[24], a0, a1) }
extern "win64" fn dev_24(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[24], a0, a1) }
extern "win64" fn inst_25(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u64) { call_sig_15(&INSTANCE_SLOTS[25], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_25(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u64) { call_sig_15(&DEVICE_SLOTS[25], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_26(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) { call_sig_9(&INSTANCE_SLOTS[26], a0, a1, a2, a3, a4) }
extern "win64" fn dev_26(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) { call_sig_9(&DEVICE_SLOTS[26], a0, a1, a2, a3, a4) }
extern "win64" fn inst_27(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u64, a6: u64) { call_sig_16(&INSTANCE_SLOTS[27], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_27(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u64, a6: u64) { call_sig_16(&DEVICE_SLOTS[27], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_28(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64, a7: u64) { call_sig_17(&INSTANCE_SLOTS[28], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn dev_28(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64, a7: u64) { call_sig_17(&DEVICE_SLOTS[28], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn inst_29(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[29], a0, a1) }
extern "win64" fn dev_29(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[29], a0, a1) }
extern "win64" fn inst_30(a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) { call_sig_18(&INSTANCE_SLOTS[30], a0, a1, a2, a3, a4) }
extern "win64" fn dev_30(a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) { call_sig_18(&DEVICE_SLOTS[30], a0, a1, a2, a3, a4) }
extern "win64" fn inst_31(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) { call_sig_19(&INSTANCE_SLOTS[31], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_31(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) { call_sig_19(&DEVICE_SLOTS[31], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_32(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) { call_sig_19(&INSTANCE_SLOTS[32], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_32(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) { call_sig_19(&DEVICE_SLOTS[32], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_33(a0: u64, a1: u64, a2: u64, a3: u32, a4: u64) { call_sig_20(&INSTANCE_SLOTS[33], a0, a1, a2, a3, a4) }
extern "win64" fn dev_33(a0: u64, a1: u64, a2: u64, a3: u32, a4: u64) { call_sig_20(&DEVICE_SLOTS[33], a0, a1, a2, a3, a4) }
extern "win64" fn inst_34(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[34], a0, a1) }
extern "win64" fn dev_34(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[34], a0, a1) }
extern "win64" fn inst_35(a0: u64, a1: u64, a2: u64, a3: u32, a4: u32, a5: u64) { call_sig_21(&INSTANCE_SLOTS[35], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_35(a0: u64, a1: u64, a2: u64, a3: u32, a4: u32, a5: u64) { call_sig_21(&DEVICE_SLOTS[35], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_36(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[36], a0, a1) }
extern "win64" fn dev_36(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[36], a0, a1) }
extern "win64" fn inst_37(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64) { call_sig_22(&INSTANCE_SLOTS[37], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_37(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64) { call_sig_22(&DEVICE_SLOTS[37], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_38(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[38], a0, a1) }
extern "win64" fn dev_38(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[38], a0, a1) }
extern "win64" fn inst_39(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) { call_sig_19(&INSTANCE_SLOTS[39], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_39(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u64) { call_sig_19(&DEVICE_SLOTS[39], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_40(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[40], a0, a1) }
extern "win64" fn dev_40(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[40], a0, a1) }
extern "win64" fn inst_41(a0: u64, a1: u64, a2: u32, a3: u32, a4: u64, a5: u64, a6: u64, a7: u32) { call_sig_23(&INSTANCE_SLOTS[41], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn dev_41(a0: u64, a1: u64, a2: u32, a3: u32, a4: u64, a5: u64, a6: u64, a7: u32) { call_sig_23(&DEVICE_SLOTS[41], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn inst_42(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[42], a0, a1) }
extern "win64" fn dev_42(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[42], a0, a1) }
extern "win64" fn inst_43(a0: u64, a1: u32, a2: u32, a3: u32) { call_sig_24(&INSTANCE_SLOTS[43], a0, a1, a2, a3) }
extern "win64" fn dev_43(a0: u64, a1: u32, a2: u32, a3: u32) { call_sig_24(&DEVICE_SLOTS[43], a0, a1, a2, a3) }
extern "win64" fn inst_44(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[44], a0, a1, a2) }
extern "win64" fn dev_44(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[44], a0, a1, a2) }
extern "win64" fn inst_45(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32) { call_sig_25(&INSTANCE_SLOTS[45], a0, a1, a2, a3, a4) }
extern "win64" fn dev_45(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32) { call_sig_25(&DEVICE_SLOTS[45], a0, a1, a2, a3, a4) }
extern "win64" fn inst_46(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) { call_sig_26(&INSTANCE_SLOTS[46], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_46(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32) { call_sig_26(&DEVICE_SLOTS[46], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_47(a0: u64, a1: u64, a2: u64, a3: u32, a4: u32) { call_sig_27(&INSTANCE_SLOTS[47], a0, a1, a2, a3, a4) }
extern "win64" fn dev_47(a0: u64, a1: u64, a2: u64, a3: u32, a4: u32) { call_sig_27(&DEVICE_SLOTS[47], a0, a1, a2, a3, a4) }
extern "win64" fn inst_48(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u32, a6: u32) { call_sig_28(&INSTANCE_SLOTS[48], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_48(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u32, a6: u32) { call_sig_28(&DEVICE_SLOTS[48], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_49(a0: u64, a1: u64, a2: u64, a3: u32, a4: u32) { call_sig_27(&INSTANCE_SLOTS[49], a0, a1, a2, a3, a4) }
extern "win64" fn dev_49(a0: u64, a1: u64, a2: u64, a3: u32, a4: u32) { call_sig_27(&DEVICE_SLOTS[49], a0, a1, a2, a3, a4) }
extern "win64" fn inst_50(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u32, a6: u32) { call_sig_29(&INSTANCE_SLOTS[50], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_50(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64, a5: u32, a6: u32) { call_sig_29(&DEVICE_SLOTS[50], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_51(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u32, a6: u32) { call_sig_28(&INSTANCE_SLOTS[51], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_51(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u32, a6: u32) { call_sig_28(&DEVICE_SLOTS[51], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_52(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32) { call_sig_30(&INSTANCE_SLOTS[52], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_52(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32) { call_sig_30(&DEVICE_SLOTS[52], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_53(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32, a6: u64) { call_sig_31(&INSTANCE_SLOTS[53], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_53(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32, a6: u64) { call_sig_31(&DEVICE_SLOTS[53], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_54(a0: u64) { call_sig_32(&INSTANCE_SLOTS[54], a0) }
extern "win64" fn dev_54(a0: u64) { call_sig_32(&DEVICE_SLOTS[54], a0) }
extern "win64" fn inst_55(a0: u64) { call_sig_32(&INSTANCE_SLOTS[55], a0) }
extern "win64" fn dev_55(a0: u64) { call_sig_32(&DEVICE_SLOTS[55], a0) }
extern "win64" fn inst_56(a0: u64, a1: u64, a2: u32) { call_sig_7(&INSTANCE_SLOTS[56], a0, a1, a2) }
extern "win64" fn dev_56(a0: u64, a1: u64, a2: u32) { call_sig_7(&DEVICE_SLOTS[56], a0, a1, a2) }
extern "win64" fn inst_57(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&INSTANCE_SLOTS[57], a0, a1, a2, a3) }
extern "win64" fn dev_57(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&DEVICE_SLOTS[57], a0, a1, a2, a3) }
extern "win64" fn inst_58(a0: u64) { call_sig_32(&INSTANCE_SLOTS[58], a0) }
extern "win64" fn dev_58(a0: u64) { call_sig_32(&DEVICE_SLOTS[58], a0) }
extern "win64" fn inst_59(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[59], a0, a1) }
extern "win64" fn dev_59(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[59], a0, a1) }
extern "win64" fn inst_60(a0: u64) { call_sig_32(&INSTANCE_SLOTS[60], a0) }
extern "win64" fn dev_60(a0: u64) { call_sig_32(&DEVICE_SLOTS[60], a0) }
extern "win64" fn inst_61(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) { call_sig_9(&INSTANCE_SLOTS[61], a0, a1, a2, a3, a4) }
extern "win64" fn dev_61(a0: u64, a1: u32, a2: u32, a3: u64, a4: u64) { call_sig_9(&DEVICE_SLOTS[61], a0, a1, a2, a3, a4) }
extern "win64" fn inst_62(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[62], a0, a1, a2) }
extern "win64" fn dev_62(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[62], a0, a1, a2) }
extern "win64" fn inst_63(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) { call_sig_14(&INSTANCE_SLOTS[63], a0, a1, a2, a3, a4) }
extern "win64" fn dev_63(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) { call_sig_14(&DEVICE_SLOTS[63], a0, a1, a2, a3, a4) }
extern "win64" fn inst_64(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[64], a0, a1) }
extern "win64" fn dev_64(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[64], a0, a1) }
extern "win64" fn inst_65(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[65], a0, a1) }
extern "win64" fn dev_65(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[65], a0, a1) }
extern "win64" fn inst_66(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[66], a0, a1, a2) }
extern "win64" fn dev_66(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[66], a0, a1, a2) }
extern "win64" fn inst_67(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u64, a6: u32, a7: u64, a8: u32, a9: u64) { call_sig_34(&INSTANCE_SLOTS[67], a0, a1, a2, a3, a4, a5, a6, a7, a8, a9) }
extern "win64" fn dev_67(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u64, a6: u32, a7: u64, a8: u32, a9: u64) { call_sig_34(&DEVICE_SLOTS[67], a0, a1, a2, a3, a4, a5, a6, a7, a8, a9) }
extern "win64" fn inst_68(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[68], a0, a1) }
extern "win64" fn dev_68(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[68], a0, a1) }
extern "win64" fn inst_69(a0: u64, a1: u64, a2: u32, a3: u32, a4: u32, a5: u64) { call_sig_35(&INSTANCE_SLOTS[69], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_69(a0: u64, a1: u64, a2: u32, a3: u32, a4: u32, a5: u64) { call_sig_35(&DEVICE_SLOTS[69], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_70(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[70], a0, a1) }
extern "win64" fn dev_70(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[70], a0, a1) }
extern "win64" fn inst_71(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[71], a0, a1) }
extern "win64" fn dev_71(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[71], a0, a1) }
extern "win64" fn inst_72(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[72], a0, a1) }
extern "win64" fn dev_72(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[72], a0, a1) }
extern "win64" fn inst_73(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[73], a0, a1) }
extern "win64" fn dev_73(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[73], a0, a1) }
extern "win64" fn inst_74(a0: u64, a1: u64, a2: u32) { call_sig_7(&INSTANCE_SLOTS[74], a0, a1, a2) }
extern "win64" fn dev_74(a0: u64, a1: u64, a2: u32) { call_sig_7(&DEVICE_SLOTS[74], a0, a1, a2) }
extern "win64" fn inst_75(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[75], a0, a1, a2) }
extern "win64" fn dev_75(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[75], a0, a1, a2) }
extern "win64" fn inst_76(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&INSTANCE_SLOTS[76], a0, a1, a2, a3) }
extern "win64" fn dev_76(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&DEVICE_SLOTS[76], a0, a1, a2, a3) }
extern "win64" fn inst_77(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64) { call_sig_22(&INSTANCE_SLOTS[77], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_77(a0: u64, a1: u64, a2: u32, a3: u64, a4: u32, a5: u32, a6: u64) { call_sig_22(&DEVICE_SLOTS[77], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_78(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[78], a0, a1) }
extern "win64" fn dev_78(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[78], a0, a1) }
extern "win64" fn inst_79(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[79], a0, a1) }
extern "win64" fn dev_79(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[79], a0, a1) }
extern "win64" fn inst_80(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[80], a0, a1) }
extern "win64" fn dev_80(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[80], a0, a1) }
extern "win64" fn inst_81(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[81], a0, a1) }
extern "win64" fn dev_81(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[81], a0, a1) }
extern "win64" fn inst_82(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[82], a0, a1) }
extern "win64" fn dev_82(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[82], a0, a1) }
extern "win64" fn inst_83(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[83], a0, a1, a2, a3) }
extern "win64" fn dev_83(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[83], a0, a1, a2, a3) }
extern "win64" fn inst_84(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[84], a0, a1, a2, a3) }
extern "win64" fn dev_84(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[84], a0, a1, a2, a3) }
extern "win64" fn inst_85(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[85], a0, a1, a2, a3) }
extern "win64" fn dev_85(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[85], a0, a1, a2, a3) }
extern "win64" fn inst_86(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[86], a0, a1) }
extern "win64" fn dev_86(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[86], a0, a1) }
extern "win64" fn inst_87(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[87], a0, a1) }
extern "win64" fn dev_87(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[87], a0, a1) }
extern "win64" fn inst_88(a0: u64, a1: f32, a2: f32, a3: f32) { call_sig_37(&INSTANCE_SLOTS[88], a0, a1, a2, a3) }
extern "win64" fn dev_88(a0: u64, a1: f32, a2: f32, a3: f32) { call_sig_37(&DEVICE_SLOTS[88], a0, a1, a2, a3) }
extern "win64" fn inst_89(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[89], a0, a1) }
extern "win64" fn dev_89(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[89], a0, a1) }
extern "win64" fn inst_90(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[90], a0, a1) }
extern "win64" fn dev_90(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[90], a0, a1) }
extern "win64" fn inst_91(a0: u64, a1: f32, a2: f32) { call_sig_38(&INSTANCE_SLOTS[91], a0, a1, a2) }
extern "win64" fn dev_91(a0: u64, a1: f32, a2: f32) { call_sig_38(&DEVICE_SLOTS[91], a0, a1, a2) }
extern "win64" fn inst_92(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[92], a0, a1) }
extern "win64" fn dev_92(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[92], a0, a1) }
extern "win64" fn inst_93(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[93], a0, a1) }
extern "win64" fn dev_93(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[93], a0, a1) }
extern "win64" fn inst_94(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[94], a0, a1) }
extern "win64" fn dev_94(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[94], a0, a1) }
extern "win64" fn inst_95(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[95], a0, a1) }
extern "win64" fn dev_95(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[95], a0, a1) }
extern "win64" fn inst_96(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[96], a0, a1) }
extern "win64" fn dev_96(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[96], a0, a1) }
extern "win64" fn inst_97(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[97], a0, a1) }
extern "win64" fn dev_97(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[97], a0, a1) }
extern "win64" fn inst_98(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[98], a0, a1) }
extern "win64" fn dev_98(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[98], a0, a1) }
extern "win64" fn inst_99(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u64, a6: u64) { call_sig_39(&INSTANCE_SLOTS[99], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_99(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u64, a6: u64) { call_sig_39(&DEVICE_SLOTS[99], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_100(a0: u64, a1: u64, a2: u32) { call_sig_7(&INSTANCE_SLOTS[100], a0, a1, a2) }
extern "win64" fn dev_100(a0: u64, a1: u64, a2: u32) { call_sig_7(&DEVICE_SLOTS[100], a0, a1, a2) }
extern "win64" fn inst_101(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[101], a0, a1, a2) }
extern "win64" fn dev_101(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[101], a0, a1, a2) }
extern "win64" fn inst_102(a0: u64, a1: f32) { call_sig_40(&INSTANCE_SLOTS[102], a0, a1) }
extern "win64" fn dev_102(a0: u64, a1: f32) { call_sig_40(&DEVICE_SLOTS[102], a0, a1) }
extern "win64" fn inst_103(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[103], a0, a1) }
extern "win64" fn dev_103(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[103], a0, a1) }
extern "win64" fn inst_104(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[104], a0, a1) }
extern "win64" fn dev_104(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[104], a0, a1) }
extern "win64" fn inst_105(a0: u64, a1: f32) { call_sig_40(&INSTANCE_SLOTS[105], a0, a1) }
extern "win64" fn dev_105(a0: u64, a1: f32) { call_sig_40(&DEVICE_SLOTS[105], a0, a1) }
extern "win64" fn inst_106(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[106], a0, a1) }
extern "win64" fn dev_106(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[106], a0, a1) }
extern "win64" fn inst_107(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[107], a0, a1) }
extern "win64" fn dev_107(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[107], a0, a1) }
extern "win64" fn inst_108(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[108], a0, a1) }
extern "win64" fn dev_108(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[108], a0, a1) }
extern "win64" fn inst_109(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[109], a0, a1) }
extern "win64" fn dev_109(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[109], a0, a1) }
extern "win64" fn inst_110(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[110], a0, a1) }
extern "win64" fn dev_110(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[110], a0, a1) }
extern "win64" fn inst_111(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[111], a0, a1) }
extern "win64" fn dev_111(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[111], a0, a1) }
extern "win64" fn inst_112(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[112], a0, a1) }
extern "win64" fn dev_112(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[112], a0, a1) }
extern "win64" fn inst_113(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[113], a0, a1) }
extern "win64" fn dev_113(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[113], a0, a1) }
extern "win64" fn inst_114(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[114], a0, a1) }
extern "win64" fn dev_114(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[114], a0, a1) }
extern "win64" fn inst_115(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[115], a0, a1, a2) }
extern "win64" fn dev_115(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[115], a0, a1, a2) }
extern "win64" fn inst_116(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[116], a0, a1, a2, a3) }
extern "win64" fn dev_116(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[116], a0, a1, a2, a3) }
extern "win64" fn inst_117(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[117], a0, a1, a2) }
extern "win64" fn dev_117(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[117], a0, a1, a2) }
extern "win64" fn inst_118(a0: u64, a1: u32, a2: u32) { call_sig_41(&INSTANCE_SLOTS[118], a0, a1, a2) }
extern "win64" fn dev_118(a0: u64, a1: u32, a2: u32) { call_sig_41(&DEVICE_SLOTS[118], a0, a1, a2) }
extern "win64" fn inst_119(a0: u64, a1: u32, a2: u64, a3: u64, a4: u64, a5: u64) { call_sig_42(&INSTANCE_SLOTS[119], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_119(a0: u64, a1: u32, a2: u64, a3: u64, a4: u64, a5: u64) { call_sig_42(&DEVICE_SLOTS[119], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_120(a0: u64, a1: u32, a2: u32) { call_sig_41(&INSTANCE_SLOTS[120], a0, a1, a2) }
extern "win64" fn dev_120(a0: u64, a1: u32, a2: u32) { call_sig_41(&DEVICE_SLOTS[120], a0, a1, a2) }
extern "win64" fn inst_121(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[121], a0, a1) }
extern "win64" fn dev_121(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[121], a0, a1) }
extern "win64" fn inst_122(a0: u64, a1: u32, a2: u32) { call_sig_41(&INSTANCE_SLOTS[122], a0, a1, a2) }
extern "win64" fn dev_122(a0: u64, a1: u32, a2: u32) { call_sig_41(&DEVICE_SLOTS[122], a0, a1, a2) }
extern "win64" fn inst_123(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[123], a0, a1) }
extern "win64" fn dev_123(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[123], a0, a1) }
extern "win64" fn inst_124(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[124], a0, a1, a2, a3) }
extern "win64" fn dev_124(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[124], a0, a1, a2, a3) }
extern "win64" fn inst_125(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[125], a0, a1, a2) }
extern "win64" fn dev_125(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[125], a0, a1, a2) }
extern "win64" fn inst_126(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) { call_sig_43(&INSTANCE_SLOTS[126], a0, a1, a2, a3, a4) }
extern "win64" fn dev_126(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) { call_sig_43(&DEVICE_SLOTS[126], a0, a1, a2, a3, a4) }
extern "win64" fn inst_127(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32, a6: u64, a7: u32, a8: u64, a9: u32, a10: u64) { call_sig_44(&INSTANCE_SLOTS[127], a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10) }
extern "win64" fn dev_127(a0: u64, a1: u32, a2: u64, a3: u32, a4: u32, a5: u32, a6: u64, a7: u32, a8: u64, a9: u32, a10: u64) { call_sig_44(&DEVICE_SLOTS[127], a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10) }
extern "win64" fn inst_128(a0: u64, a1: u32, a2: u64, a3: u64) { call_sig_45(&INSTANCE_SLOTS[128], a0, a1, a2, a3) }
extern "win64" fn dev_128(a0: u64, a1: u32, a2: u64, a3: u64) { call_sig_45(&DEVICE_SLOTS[128], a0, a1, a2, a3) }
extern "win64" fn inst_129(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) { call_sig_14(&INSTANCE_SLOTS[129], a0, a1, a2, a3, a4) }
extern "win64" fn dev_129(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32) { call_sig_14(&DEVICE_SLOTS[129], a0, a1, a2, a3, a4) }
extern "win64" fn inst_130(a0: u64, a1: u32, a2: u64, a3: u64, a4: u32) { call_sig_46(&INSTANCE_SLOTS[130], a0, a1, a2, a3, a4) }
extern "win64" fn dev_130(a0: u64, a1: u32, a2: u64, a3: u64, a4: u32) { call_sig_46(&DEVICE_SLOTS[130], a0, a1, a2, a3, a4) }
extern "win64" fn inst_131(a0: u64, a1: u32, a2: u64, a3: u32) { call_sig_10(&INSTANCE_SLOTS[131], a0, a1, a2, a3) }
extern "win64" fn dev_131(a0: u64, a1: u32, a2: u64, a3: u32) { call_sig_10(&DEVICE_SLOTS[131], a0, a1, a2, a3) }
extern "win64" fn inst_132(a0: u64, a1: u64, a2: u64, a3: u32) { call_sig_13(&INSTANCE_SLOTS[132], a0, a1, a2, a3) }
extern "win64" fn dev_132(a0: u64, a1: u64, a2: u64, a3: u32) { call_sig_13(&DEVICE_SLOTS[132], a0, a1, a2, a3) }
extern "win64" fn inst_133(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[133], a0, a1, a2, a3) }
extern "win64" fn dev_133(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[133], a0, a1, a2, a3) }
extern "win64" fn inst_134(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[134], a0, a1, a2, a3) }
extern "win64" fn dev_134(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[134], a0, a1, a2, a3) }
extern "win64" fn inst_135(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[135], a0, a1, a2, a3) }
extern "win64" fn dev_135(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[135], a0, a1, a2, a3) }
extern "win64" fn inst_136(a0: u64, a1: u64, a2: u32, a3: u64, a4: u64, a5: u64) -> u32 { call_sig_47(&INSTANCE_SLOTS[136], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_136(a0: u64, a1: u64, a2: u32, a3: u64, a4: u64, a5: u64) -> u32 { call_sig_47(&DEVICE_SLOTS[136], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_137(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[137], a0, a1, a2, a3) }
extern "win64" fn dev_137(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[137], a0, a1, a2, a3) }
extern "win64" fn inst_138(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[138], a0, a1, a2, a3) }
extern "win64" fn dev_138(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[138], a0, a1, a2, a3) }
extern "win64" fn inst_139(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[139], a0, a1, a2, a3) }
extern "win64" fn dev_139(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[139], a0, a1, a2, a3) }
extern "win64" fn inst_140(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[140], a0, a1, a2, a3) }
extern "win64" fn dev_140(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[140], a0, a1, a2, a3) }
extern "win64" fn inst_141(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[141], a0, a1, a2, a3) }
extern "win64" fn dev_141(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[141], a0, a1, a2, a3) }
extern "win64" fn inst_142(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[142], a0, a1, a2, a3) }
extern "win64" fn dev_142(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[142], a0, a1, a2, a3) }
extern "win64" fn inst_143(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[143], a0, a1, a2, a3) }
extern "win64" fn dev_143(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[143], a0, a1, a2, a3) }
extern "win64" fn inst_144(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[144], a0, a1, a2, a3) }
extern "win64" fn dev_144(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[144], a0, a1, a2, a3) }
extern "win64" fn inst_145(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[145], a0, a1, a2, a3) }
extern "win64" fn dev_145(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[145], a0, a1, a2, a3) }
extern "win64" fn inst_146(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[146], a0, a1, a2, a3) }
extern "win64" fn dev_146(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[146], a0, a1, a2, a3) }
extern "win64" fn inst_147(a0: u64, a1: u64, a2: u32, a3: u64, a4: u64, a5: u64) -> u32 { call_sig_47(&INSTANCE_SLOTS[147], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_147(a0: u64, a1: u64, a2: u32, a3: u64, a4: u64, a5: u64) -> u32 { call_sig_47(&DEVICE_SLOTS[147], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_148(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[148], a0, a1, a2, a3) }
extern "win64" fn dev_148(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[148], a0, a1, a2, a3) }
extern "win64" fn inst_149(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[149], a0, a1, a2, a3) }
extern "win64" fn dev_149(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[149], a0, a1, a2, a3) }
extern "win64" fn inst_150(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[150], a0, a1, a2) }
extern "win64" fn dev_150(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[150], a0, a1, a2) }
extern "win64" fn inst_151(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[151], a0, a1, a2, a3) }
extern "win64" fn dev_151(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[151], a0, a1, a2, a3) }
extern "win64" fn inst_152(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[152], a0, a1, a2, a3) }
extern "win64" fn dev_152(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[152], a0, a1, a2, a3) }
extern "win64" fn inst_153(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[153], a0, a1, a2, a3) }
extern "win64" fn dev_153(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[153], a0, a1, a2, a3) }
extern "win64" fn inst_154(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[154], a0, a1, a2, a3) }
extern "win64" fn dev_154(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[154], a0, a1, a2, a3) }
extern "win64" fn inst_155(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[155], a0, a1, a2, a3) }
extern "win64" fn dev_155(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[155], a0, a1, a2, a3) }
extern "win64" fn inst_156(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[156], a0, a1, a2, a3) }
extern "win64" fn dev_156(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[156], a0, a1, a2, a3) }
extern "win64" fn inst_157(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[157], a0, a1, a2, a3) }
extern "win64" fn dev_157(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[157], a0, a1, a2, a3) }
extern "win64" fn inst_158(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[158], a0, a1, a2, a3) }
extern "win64" fn dev_158(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[158], a0, a1, a2, a3) }
extern "win64" fn inst_159(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[159], a0, a1, a2, a3) }
extern "win64" fn dev_159(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[159], a0, a1, a2, a3) }
extern "win64" fn inst_160(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[160], a0, a1, a2) }
extern "win64" fn dev_160(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[160], a0, a1, a2) }
extern "win64" fn inst_161(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[161], a0, a1, a2) }
extern "win64" fn dev_161(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[161], a0, a1, a2) }
extern "win64" fn inst_162(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[162], a0, a1, a2) }
extern "win64" fn dev_162(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[162], a0, a1, a2) }
extern "win64" fn inst_163(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[163], a0, a1, a2) }
extern "win64" fn dev_163(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[163], a0, a1, a2) }
extern "win64" fn inst_164(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[164], a0, a1, a2) }
extern "win64" fn dev_164(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[164], a0, a1, a2) }
extern "win64" fn inst_165(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[165], a0, a1, a2) }
extern "win64" fn dev_165(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[165], a0, a1, a2) }
extern "win64" fn inst_166(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[166], a0, a1, a2) }
extern "win64" fn dev_166(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[166], a0, a1, a2) }
extern "win64" fn inst_167(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[167], a0, a1, a2) }
extern "win64" fn dev_167(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[167], a0, a1, a2) }
extern "win64" fn inst_168(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[168], a0, a1, a2) }
extern "win64" fn dev_168(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[168], a0, a1, a2) }
extern "win64" fn inst_169(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[169], a0, a1) }
extern "win64" fn dev_169(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[169], a0, a1) }
extern "win64" fn inst_170(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[170], a0, a1, a2) }
extern "win64" fn dev_170(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[170], a0, a1, a2) }
extern "win64" fn inst_171(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[171], a0, a1, a2) }
extern "win64" fn dev_171(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[171], a0, a1, a2) }
extern "win64" fn inst_172(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[172], a0, a1, a2) }
extern "win64" fn dev_172(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[172], a0, a1, a2) }
extern "win64" fn inst_173(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[173], a0, a1, a2) }
extern "win64" fn dev_173(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[173], a0, a1, a2) }
extern "win64" fn inst_174(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[174], a0, a1, a2) }
extern "win64" fn dev_174(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[174], a0, a1, a2) }
extern "win64" fn inst_175(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[175], a0, a1) }
extern "win64" fn dev_175(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[175], a0, a1) }
extern "win64" fn inst_176(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[176], a0, a1, a2) }
extern "win64" fn dev_176(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[176], a0, a1, a2) }
extern "win64" fn inst_177(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[177], a0, a1, a2) }
extern "win64" fn dev_177(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[177], a0, a1, a2) }
extern "win64" fn inst_178(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[178], a0, a1, a2) }
extern "win64" fn dev_178(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[178], a0, a1, a2) }
extern "win64" fn inst_179(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[179], a0, a1, a2) }
extern "win64" fn dev_179(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[179], a0, a1, a2) }
extern "win64" fn inst_180(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[180], a0, a1, a2) }
extern "win64" fn dev_180(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[180], a0, a1, a2) }
extern "win64" fn inst_181(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[181], a0, a1, a2) }
extern "win64" fn dev_181(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[181], a0, a1, a2) }
extern "win64" fn inst_182(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[182], a0, a1, a2) }
extern "win64" fn dev_182(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[182], a0, a1, a2) }
extern "win64" fn inst_183(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[183], a0, a1, a2) }
extern "win64" fn dev_183(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[183], a0, a1, a2) }
extern "win64" fn inst_184(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[184], a0, a1, a2) }
extern "win64" fn dev_184(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[184], a0, a1, a2) }
extern "win64" fn inst_185(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[185], a0, a1, a2) }
extern "win64" fn dev_185(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[185], a0, a1, a2) }
extern "win64" fn inst_186(a0: u64) -> u32 { call_sig_48(&INSTANCE_SLOTS[186], a0) }
extern "win64" fn dev_186(a0: u64) -> u32 { call_sig_48(&DEVICE_SLOTS[186], a0) }
extern "win64" fn inst_187(a0: u64) -> u32 { call_sig_48(&INSTANCE_SLOTS[187], a0) }
extern "win64" fn dev_187(a0: u64) -> u32 { call_sig_48(&DEVICE_SLOTS[187], a0) }
extern "win64" fn inst_188(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[188], a0, a1, a2, a3) }
extern "win64" fn dev_188(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[188], a0, a1, a2, a3) }
extern "win64" fn inst_189(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[189], a0, a1, a2) }
extern "win64" fn dev_189(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[189], a0, a1, a2) }
extern "win64" fn inst_190(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[190], a0, a1) }
extern "win64" fn dev_190(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[190], a0, a1) }
extern "win64" fn inst_191(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[191], a0, a1, a2) }
extern "win64" fn dev_191(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[191], a0, a1, a2) }
extern "win64" fn inst_192(a0: u64, a1: u32, a2: u64) -> u32 { call_sig_49(&INSTANCE_SLOTS[192], a0, a1, a2) }
extern "win64" fn dev_192(a0: u64, a1: u32, a2: u64) -> u32 { call_sig_49(&DEVICE_SLOTS[192], a0, a1, a2) }
extern "win64" fn inst_193(a0: u64, a1: u64, a2: u32, a3: u64) { call_sig_50(&INSTANCE_SLOTS[193], a0, a1, a2, a3) }
extern "win64" fn dev_193(a0: u64, a1: u64, a2: u32, a3: u64) { call_sig_50(&DEVICE_SLOTS[193], a0, a1, a2, a3) }
extern "win64" fn inst_194(a0: u64, a1: u64, a2: u32, a3: u64) -> u32 { call_sig_51(&INSTANCE_SLOTS[194], a0, a1, a2, a3) }
extern "win64" fn dev_194(a0: u64, a1: u64, a2: u32, a3: u64) -> u32 { call_sig_51(&DEVICE_SLOTS[194], a0, a1, a2, a3) }
extern "win64" fn inst_195(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[195], a0, a1, a2) }
extern "win64" fn dev_195(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[195], a0, a1, a2) }
extern "win64" fn inst_196(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[196], a0, a1, a2) }
extern "win64" fn dev_196(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[196], a0, a1, a2) }
extern "win64" fn inst_197(a0: u64, a1: u64) -> u64 { call_sig_52(&INSTANCE_SLOTS[197], a0, a1) }
extern "win64" fn dev_197(a0: u64, a1: u64) -> u64 { call_sig_52(&DEVICE_SLOTS[197], a0, a1) }
extern "win64" fn inst_198(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[198], a0, a1, a2) }
extern "win64" fn dev_198(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[198], a0, a1, a2) }
extern "win64" fn inst_199(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[199], a0, a1, a2) }
extern "win64" fn dev_199(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[199], a0, a1, a2) }
extern "win64" fn inst_200(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[200], a0, a1, a2) }
extern "win64" fn dev_200(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[200], a0, a1, a2) }
extern "win64" fn inst_201(a0: u64, a1: u32, a2: u64, a3: u64, a4: u64) -> u32 { call_sig_53(&INSTANCE_SLOTS[201], a0, a1, a2, a3, a4) }
extern "win64" fn dev_201(a0: u64, a1: u32, a2: u64, a3: u64, a4: u64) -> u32 { call_sig_53(&DEVICE_SLOTS[201], a0, a1, a2, a3, a4) }
extern "win64" fn inst_202(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[202], a0, a1, a2, a3) }
extern "win64" fn dev_202(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[202], a0, a1, a2, a3) }
extern "win64" fn inst_203(a0: u64, a1: u64, a2: u32, a3: u64) { call_sig_50(&INSTANCE_SLOTS[203], a0, a1, a2, a3) }
extern "win64" fn dev_203(a0: u64, a1: u64, a2: u32, a3: u64) { call_sig_50(&DEVICE_SLOTS[203], a0, a1, a2, a3) }
extern "win64" fn inst_204(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[204], a0, a1, a2) }
extern "win64" fn dev_204(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[204], a0, a1, a2) }
extern "win64" fn inst_205(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[205], a0, a1, a2) }
extern "win64" fn dev_205(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[205], a0, a1, a2) }
extern "win64" fn inst_206(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[206], a0, a1) }
extern "win64" fn dev_206(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[206], a0, a1) }
extern "win64" fn inst_207(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[207], a0, a1, a2, a3) }
extern "win64" fn dev_207(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[207], a0, a1, a2, a3) }
extern "win64" fn inst_208(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[208], a0, a1, a2) }
extern "win64" fn dev_208(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[208], a0, a1, a2) }
extern "win64" fn inst_209(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[209], a0, a1, a2) }
extern "win64" fn dev_209(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[209], a0, a1, a2) }
extern "win64" fn inst_210(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[210], a0, a1, a2) }
extern "win64" fn dev_210(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[210], a0, a1, a2) }
extern "win64" fn inst_211(a0: u64, a1: u64) -> u64 { call_sig_52(&INSTANCE_SLOTS[211], a0, a1) }
extern "win64" fn dev_211(a0: u64, a1: u64) -> u64 { call_sig_52(&DEVICE_SLOTS[211], a0, a1) }
extern "win64" fn inst_212(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[212], a0, a1, a2, a3) }
extern "win64" fn dev_212(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[212], a0, a1, a2, a3) }
extern "win64" fn inst_213(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[213], a0, a1) }
extern "win64" fn dev_213(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[213], a0, a1) }
extern "win64" fn inst_214(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[214], a0, a1) }
extern "win64" fn dev_214(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[214], a0, a1) }
extern "win64" fn inst_215(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[215], a0, a1, a2) }
extern "win64" fn dev_215(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[215], a0, a1, a2) }
extern "win64" fn inst_216(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[216], a0, a1, a2) }
extern "win64" fn dev_216(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[216], a0, a1, a2) }
extern "win64" fn inst_217(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[217], a0, a1, a2, a3) }
extern "win64" fn dev_217(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[217], a0, a1, a2, a3) }
extern "win64" fn inst_218(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[218], a0, a1, a2) }
extern "win64" fn dev_218(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[218], a0, a1, a2) }
extern "win64" fn inst_219(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[219], a0, a1, a2, a3) }
extern "win64" fn dev_219(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[219], a0, a1, a2, a3) }
extern "win64" fn inst_220(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[220], a0, a1, a2, a3) }
extern "win64" fn dev_220(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[220], a0, a1, a2, a3) }
extern "win64" fn inst_221(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[221], a0, a1, a2, a3) }
extern "win64" fn dev_221(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[221], a0, a1, a2, a3) }
extern "win64" fn inst_222(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[222], a0, a1, a2, a3) }
extern "win64" fn dev_222(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[222], a0, a1, a2, a3) }
extern "win64" fn inst_223(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[223], a0, a1, a2) }
extern "win64" fn dev_223(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[223], a0, a1, a2) }
extern "win64" fn inst_224(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[224], a0, a1) }
extern "win64" fn dev_224(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[224], a0, a1) }
extern "win64" fn inst_225(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[225], a0, a1, a2) }
extern "win64" fn dev_225(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[225], a0, a1, a2) }
extern "win64" fn inst_226(a0: u64, a1: u64) -> u64 { call_sig_52(&INSTANCE_SLOTS[226], a0, a1) }
extern "win64" fn dev_226(a0: u64, a1: u64) -> u64 { call_sig_52(&DEVICE_SLOTS[226], a0, a1) }
extern "win64" fn inst_227(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[227], a0, a1, a2) }
extern "win64" fn dev_227(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[227], a0, a1, a2) }
extern "win64" fn inst_228(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[228], a0, a1, a2) }
extern "win64" fn dev_228(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[228], a0, a1, a2) }
extern "win64" fn inst_229(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[229], a0, a1, a2) }
extern "win64" fn dev_229(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[229], a0, a1, a2) }
extern "win64" fn inst_230(a0: u64, a1: u32) -> u64 { call_sig_56(&INSTANCE_SLOTS[230], a0, a1) }
extern "win64" fn dev_230(a0: u64, a1: u32) -> u64 { call_sig_56(&DEVICE_SLOTS[230], a0, a1) }
extern "win64" fn inst_231(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[231], a0, a1, a2) }
extern "win64" fn dev_231(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[231], a0, a1, a2) }
extern "win64" fn inst_232(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[232], a0, a1) }
extern "win64" fn dev_232(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[232], a0, a1) }
extern "win64" fn inst_233(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[233], a0, a1) }
extern "win64" fn dev_233(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[233], a0, a1) }
extern "win64" fn inst_234(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[234], a0, a1, a2) }
extern "win64" fn dev_234(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[234], a0, a1, a2) }
extern "win64" fn inst_235(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[235], a0, a1, a2) }
extern "win64" fn dev_235(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[235], a0, a1, a2) }
extern "win64" fn inst_236(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u64) -> u32 { call_sig_57(&INSTANCE_SLOTS[236], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn dev_236(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u64) -> u32 { call_sig_57(&DEVICE_SLOTS[236], a0, a1, a2, a3, a4, a5, a6) }
extern "win64" fn inst_237(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[237], a0, a1, a2) }
extern "win64" fn dev_237(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[237], a0, a1, a2) }
extern "win64" fn inst_238(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[238], a0, a1) }
extern "win64" fn dev_238(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[238], a0, a1) }
extern "win64" fn inst_239(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[239], a0, a1) }
extern "win64" fn dev_239(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[239], a0, a1) }
extern "win64" fn inst_240(a0: u64, a1: u32, a2: u64) { call_sig_11(&INSTANCE_SLOTS[240], a0, a1, a2) }
extern "win64" fn dev_240(a0: u64, a1: u32, a2: u64) { call_sig_11(&DEVICE_SLOTS[240], a0, a1, a2) }
extern "win64" fn inst_241(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[241], a0, a1) }
extern "win64" fn dev_241(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[241], a0, a1) }
extern "win64" fn inst_242(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[242], a0, a1) }
extern "win64" fn dev_242(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[242], a0, a1) }
extern "win64" fn inst_243(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[243], a0, a1, a2) }
extern "win64" fn dev_243(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[243], a0, a1, a2) }
extern "win64" fn inst_244(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[244], a0, a1, a2) }
extern "win64" fn dev_244(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[244], a0, a1, a2) }
extern "win64" fn inst_245(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u64, a7: u64) { call_sig_58(&INSTANCE_SLOTS[245], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn dev_245(a0: u64, a1: u32, a2: u32, a3: u32, a4: u32, a5: u32, a6: u64, a7: u64) { call_sig_58(&DEVICE_SLOTS[245], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn inst_246(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[246], a0, a1, a2, a3) }
extern "win64" fn dev_246(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[246], a0, a1, a2, a3) }
extern "win64" fn inst_247(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[247], a0, a1, a2) }
extern "win64" fn dev_247(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[247], a0, a1, a2) }
extern "win64" fn inst_248(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[248], a0, a1, a2) }
extern "win64" fn dev_248(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[248], a0, a1, a2) }
extern "win64" fn inst_249(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[249], a0, a1, a2, a3) }
extern "win64" fn dev_249(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[249], a0, a1, a2, a3) }
extern "win64" fn inst_250(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[250], a0, a1, a2, a3) }
extern "win64" fn dev_250(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[250], a0, a1, a2, a3) }
extern "win64" fn inst_251(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[251], a0, a1, a2, a3) }
extern "win64" fn dev_251(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[251], a0, a1, a2, a3) }
extern "win64" fn inst_252(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[252], a0, a1, a2, a3) }
extern "win64" fn dev_252(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[252], a0, a1, a2, a3) }
extern "win64" fn inst_253(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[253], a0, a1, a2, a3) }
extern "win64" fn dev_253(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[253], a0, a1, a2, a3) }
extern "win64" fn inst_254(a0: u64, a1: u64, a2: u32, a3: u32, a4: u64, a5: u64, a6: u64, a7: u32) -> u32 { call_sig_59(&INSTANCE_SLOTS[254], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn dev_254(a0: u64, a1: u64, a2: u32, a3: u32, a4: u64, a5: u64, a6: u64, a7: u32) -> u32 { call_sig_59(&DEVICE_SLOTS[254], a0, a1, a2, a3, a4, a5, a6, a7) }
extern "win64" fn inst_255(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[255], a0, a1, a2) }
extern "win64" fn dev_255(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[255], a0, a1, a2) }
extern "win64" fn inst_256(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[256], a0, a1, a2) }
extern "win64" fn dev_256(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[256], a0, a1, a2) }
extern "win64" fn inst_257(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[257], a0, a1, a2) }
extern "win64" fn dev_257(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[257], a0, a1, a2) }
extern "win64" fn inst_258(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[258], a0, a1, a2) }
extern "win64" fn dev_258(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[258], a0, a1, a2) }
extern "win64" fn inst_259(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[259], a0, a1, a2) }
extern "win64" fn dev_259(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[259], a0, a1, a2) }
extern "win64" fn inst_260(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[260], a0, a1, a2) }
extern "win64" fn dev_260(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[260], a0, a1, a2) }
extern "win64" fn inst_261(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[261], a0, a1, a2) }
extern "win64" fn dev_261(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[261], a0, a1, a2) }
extern "win64" fn inst_262(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[262], a0, a1, a2) }
extern "win64" fn dev_262(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[262], a0, a1, a2) }
extern "win64" fn inst_263(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[263], a0, a1, a2, a3) }
extern "win64" fn dev_263(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[263], a0, a1, a2, a3) }
extern "win64" fn inst_264(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[264], a0, a1, a2, a3) }
extern "win64" fn dev_264(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[264], a0, a1, a2, a3) }
extern "win64" fn inst_265(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[265], a0, a1, a2, a3) }
extern "win64" fn dev_265(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[265], a0, a1, a2, a3) }
extern "win64" fn inst_266(a0: u64, a1: u32, a2: u64) -> u32 { call_sig_49(&INSTANCE_SLOTS[266], a0, a1, a2) }
extern "win64" fn dev_266(a0: u64, a1: u32, a2: u64) -> u32 { call_sig_49(&DEVICE_SLOTS[266], a0, a1, a2) }
extern "win64" fn inst_267(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[267], a0, a1, a2) }
extern "win64" fn dev_267(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[267], a0, a1, a2) }
extern "win64" fn inst_268(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32, a5: u64) -> u32 { call_sig_60(&INSTANCE_SLOTS[268], a0, a1, a2, a3, a4, a5) }
extern "win64" fn dev_268(a0: u64, a1: u64, a2: u64, a3: u64, a4: u32, a5: u64) -> u32 { call_sig_60(&DEVICE_SLOTS[268], a0, a1, a2, a3, a4, a5) }
extern "win64" fn inst_269(a0: u64, a1: u64, a2: u32, a3: u64) -> u32 { call_sig_51(&INSTANCE_SLOTS[269], a0, a1, a2, a3) }
extern "win64" fn dev_269(a0: u64, a1: u64, a2: u32, a3: u64) -> u32 { call_sig_51(&DEVICE_SLOTS[269], a0, a1, a2, a3) }
extern "win64" fn inst_270(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[270], a0, a1) }
extern "win64" fn dev_270(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[270], a0, a1) }
extern "win64" fn inst_271(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[271], a0, a1, a2, a3) }
extern "win64" fn dev_271(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[271], a0, a1, a2, a3) }
extern "win64" fn inst_272(a0: u64) { call_sig_32(&INSTANCE_SLOTS[272], a0) }
extern "win64" fn dev_272(a0: u64) { call_sig_32(&DEVICE_SLOTS[272], a0) }
extern "win64" fn inst_273(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[273], a0, a1) }
extern "win64" fn dev_273(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[273], a0, a1) }
extern "win64" fn inst_274(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[274], a0, a1) }
extern "win64" fn dev_274(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[274], a0, a1) }
extern "win64" fn inst_275(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[275], a0, a1) }
extern "win64" fn dev_275(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[275], a0, a1) }
extern "win64" fn inst_276(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[276], a0, a1, a2, a3) }
extern "win64" fn dev_276(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[276], a0, a1, a2, a3) }
extern "win64" fn inst_277(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[277], a0, a1, a2, a3) }
extern "win64" fn dev_277(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[277], a0, a1, a2, a3) }
extern "win64" fn inst_278(a0: u64) -> u32 { call_sig_48(&INSTANCE_SLOTS[278], a0) }
extern "win64" fn dev_278(a0: u64) -> u32 { call_sig_48(&DEVICE_SLOTS[278], a0) }
extern "win64" fn inst_279(a0: u64, a1: u64, a2: u32, a3: u64) -> u32 { call_sig_51(&INSTANCE_SLOTS[279], a0, a1, a2, a3) }
extern "win64" fn dev_279(a0: u64, a1: u64, a2: u32, a3: u64) -> u32 { call_sig_51(&DEVICE_SLOTS[279], a0, a1, a2, a3) }
extern "win64" fn inst_280(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[280], a0, a1) }
extern "win64" fn dev_280(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[280], a0, a1) }
extern "win64" fn inst_281(a0: u64, a1: u32) -> u32 { call_sig_61(&INSTANCE_SLOTS[281], a0, a1) }
extern "win64" fn dev_281(a0: u64, a1: u32) -> u32 { call_sig_61(&DEVICE_SLOTS[281], a0, a1) }
extern "win64" fn inst_282(a0: u64, a1: u64, a2: u32) -> u32 { call_sig_62(&INSTANCE_SLOTS[282], a0, a1, a2) }
extern "win64" fn dev_282(a0: u64, a1: u64, a2: u32) -> u32 { call_sig_62(&DEVICE_SLOTS[282], a0, a1, a2) }
extern "win64" fn inst_283(a0: u64, a1: u64, a2: u32) -> u32 { call_sig_62(&INSTANCE_SLOTS[283], a0, a1, a2) }
extern "win64" fn dev_283(a0: u64, a1: u64, a2: u32) -> u32 { call_sig_62(&DEVICE_SLOTS[283], a0, a1, a2) }
extern "win64" fn inst_284(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[284], a0, a1) }
extern "win64" fn dev_284(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[284], a0, a1) }
extern "win64" fn inst_285(a0: u64, a1: u32, a2: u64) -> u32 { call_sig_49(&INSTANCE_SLOTS[285], a0, a1, a2) }
extern "win64" fn dev_285(a0: u64, a1: u32, a2: u64) -> u32 { call_sig_49(&DEVICE_SLOTS[285], a0, a1, a2) }
extern "win64" fn inst_286(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&INSTANCE_SLOTS[286], a0, a1, a2, a3) }
extern "win64" fn dev_286(a0: u64, a1: u64, a2: u32, a3: u32) { call_sig_5(&DEVICE_SLOTS[286], a0, a1, a2, a3) }
extern "win64" fn inst_287(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[287], a0, a1) }
extern "win64" fn dev_287(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[287], a0, a1) }
extern "win64" fn inst_288(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[288], a0, a1) }
extern "win64" fn dev_288(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[288], a0, a1) }
extern "win64" fn inst_289(a0: u64, a1: u64, a2: f32) { call_sig_63(&INSTANCE_SLOTS[289], a0, a1, a2) }
extern "win64" fn dev_289(a0: u64, a1: u64, a2: f32) { call_sig_63(&DEVICE_SLOTS[289], a0, a1, a2) }
extern "win64" fn inst_290(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[290], a0, a1) }
extern "win64" fn dev_290(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[290], a0, a1) }
extern "win64" fn inst_291(a0: u64, a1: u32, a2: u64, a3: u64) { call_sig_45(&INSTANCE_SLOTS[291], a0, a1, a2, a3) }
extern "win64" fn dev_291(a0: u64, a1: u32, a2: u64, a3: u64) { call_sig_45(&DEVICE_SLOTS[291], a0, a1, a2, a3) }
extern "win64" fn inst_292(a0: u64, a1: u64, a2: u64) { call_sig_8(&INSTANCE_SLOTS[292], a0, a1, a2) }
extern "win64" fn dev_292(a0: u64, a1: u64, a2: u64) { call_sig_8(&DEVICE_SLOTS[292], a0, a1, a2) }
extern "win64" fn inst_293(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[293], a0, a1, a2) }
extern "win64" fn dev_293(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[293], a0, a1, a2) }
extern "win64" fn inst_294(a0: u64, a1: u64, a2: u32) -> u32 { call_sig_62(&INSTANCE_SLOTS[294], a0, a1, a2) }
extern "win64" fn dev_294(a0: u64, a1: u64, a2: u32) -> u32 { call_sig_62(&DEVICE_SLOTS[294], a0, a1, a2) }
extern "win64" fn inst_295(a0: u64, a1: u64) -> u32 { call_sig_3(&INSTANCE_SLOTS[295], a0, a1) }
extern "win64" fn dev_295(a0: u64, a1: u64) -> u32 { call_sig_3(&DEVICE_SLOTS[295], a0, a1) }
extern "win64" fn inst_296(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&INSTANCE_SLOTS[296], a0, a1, a2, a3) }
extern "win64" fn dev_296(a0: u64, a1: u32, a2: u32, a3: u64) { call_sig_36(&DEVICE_SLOTS[296], a0, a1, a2, a3) }
extern "win64" fn inst_297(a0: u64, a1: u64) { call_sig_4(&INSTANCE_SLOTS[297], a0, a1) }
extern "win64" fn dev_297(a0: u64, a1: u64) { call_sig_4(&DEVICE_SLOTS[297], a0, a1) }
extern "win64" fn inst_298(a0: u64, a1: u32) { call_sig_33(&INSTANCE_SLOTS[298], a0, a1) }
extern "win64" fn dev_298(a0: u64, a1: u32) { call_sig_33(&DEVICE_SLOTS[298], a0, a1) }
extern "win64" fn inst_299(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&INSTANCE_SLOTS[299], a0, a1, a2, a3) }
extern "win64" fn dev_299(a0: u64, a1: u64, a2: u64, a3: u64) { call_sig_54(&DEVICE_SLOTS[299], a0, a1, a2, a3) }
extern "win64" fn inst_300(a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) { call_sig_18(&INSTANCE_SLOTS[300], a0, a1, a2, a3, a4) }
extern "win64" fn dev_300(a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) { call_sig_18(&DEVICE_SLOTS[300], a0, a1, a2, a3, a4) }
extern "win64" fn inst_301(a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) -> u32 { call_sig_64(&INSTANCE_SLOTS[301], a0, a1, a2, a3, a4) }
extern "win64" fn dev_301(a0: u64, a1: u32, a2: u64, a3: u32, a4: u64) -> u32 { call_sig_64(&DEVICE_SLOTS[301], a0, a1, a2, a3, a4) }
extern "win64" fn inst_302(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[302], a0, a1, a2) }
extern "win64" fn dev_302(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[302], a0, a1, a2) }
extern "win64" fn inst_303(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&INSTANCE_SLOTS[303], a0, a1, a2, a3) }
extern "win64" fn dev_303(a0: u64, a1: u64, a2: u64, a3: u64) -> u32 { call_sig_2(&DEVICE_SLOTS[303], a0, a1, a2, a3) }
extern "win64" fn inst_304(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&INSTANCE_SLOTS[304], a0, a1, a2) }
extern "win64" fn dev_304(a0: u64, a1: u64, a2: u64) -> u32 { call_sig_1(&DEVICE_SLOTS[304], a0, a1, a2) }
extern "win64" fn inst_305(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[305], a0, a1, a2, a3) }
extern "win64" fn dev_305(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[305], a0, a1, a2, a3) }
extern "win64" fn inst_306(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&INSTANCE_SLOTS[306], a0, a1, a2, a3) }
extern "win64" fn dev_306(a0: u64, a1: u32, a2: u64, a3: u64) -> u32 { call_sig_55(&DEVICE_SLOTS[306], a0, a1, a2, a3) }

fn lookup_index(name: &str) -> Option<usize> {
    match name {
        "vkAcquireNextImageKHR" => Some(0),
        "vkAllocateCommandBuffers" => Some(1),
        "vkAllocateDescriptorSets" => Some(2),
        "vkAllocateMemory" => Some(3),
        "vkBeginCommandBuffer" => Some(4),
        "vkBindBufferMemory" => Some(5),
        "vkBindImageMemory" => Some(6),
        "vkCmdBeginConditionalRenderingEXT" => Some(7),
        "vkCmdBeginDebugUtilsLabelEXT" => Some(8),
        "vkCmdBeginQuery" => Some(9),
        "vkCmdBeginQueryIndexedEXT" => Some(10),
        "vkCmdBeginRenderPass" => Some(11),
        "vkCmdBeginRenderPass2" => Some(12),
        "vkCmdBeginRendering" => Some(13),
        "vkCmdBeginTransformFeedbackEXT" => Some(14),
        "vkCmdBindDescriptorBufferEmbeddedSamplers2EXT" => Some(15),
        "vkCmdBindDescriptorBufferEmbeddedSamplersEXT" => Some(16),
        "vkCmdBindDescriptorBuffersEXT" => Some(17),
        "vkCmdBindDescriptorSets" => Some(18),
        "vkCmdBindDescriptorSets2KHR" => Some(19),
        "vkCmdBindIndexBuffer" => Some(20),
        "vkCmdBindIndexBuffer2KHR" => Some(21),
        "vkCmdBindPipeline" => Some(22),
        "vkCmdBindResourceHeapEXT" => Some(23),
        "vkCmdBindSamplerHeapEXT" => Some(24),
        "vkCmdBindTransformFeedbackBuffersEXT" => Some(25),
        "vkCmdBindVertexBuffers" => Some(26),
        "vkCmdBindVertexBuffers2" => Some(27),
        "vkCmdBlitImage" => Some(28),
        "vkCmdBlitImage2" => Some(29),
        "vkCmdClearAttachments" => Some(30),
        "vkCmdClearColorImage" => Some(31),
        "vkCmdClearDepthStencilImage" => Some(32),
        "vkCmdCopyBuffer" => Some(33),
        "vkCmdCopyBuffer2" => Some(34),
        "vkCmdCopyBufferToImage" => Some(35),
        "vkCmdCopyBufferToImage2" => Some(36),
        "vkCmdCopyImage" => Some(37),
        "vkCmdCopyImage2" => Some(38),
        "vkCmdCopyImageToBuffer" => Some(39),
        "vkCmdCopyImageToBuffer2" => Some(40),
        "vkCmdCopyQueryPoolResults" => Some(41),
        "vkCmdCuLaunchKernelNVX" => Some(42),
        "vkCmdDispatch" => Some(43),
        "vkCmdDispatchIndirect" => Some(44),
        "vkCmdDraw" => Some(45),
        "vkCmdDrawIndexed" => Some(46),
        "vkCmdDrawIndexedIndirect" => Some(47),
        "vkCmdDrawIndexedIndirectCount" => Some(48),
        "vkCmdDrawIndirect" => Some(49),
        "vkCmdDrawIndirectByteCountEXT" => Some(50),
        "vkCmdDrawIndirectCount" => Some(51),
        "vkCmdDrawMultiEXT" => Some(52),
        "vkCmdDrawMultiIndexedEXT" => Some(53),
        "vkCmdEndConditionalRenderingEXT" => Some(54),
        "vkCmdEndDebugUtilsLabelEXT" => Some(55),
        "vkCmdEndQuery" => Some(56),
        "vkCmdEndQueryIndexedEXT" => Some(57),
        "vkCmdEndRenderPass" => Some(58),
        "vkCmdEndRenderPass2" => Some(59),
        "vkCmdEndRendering" => Some(60),
        "vkCmdEndTransformFeedbackEXT" => Some(61),
        "vkCmdExecuteCommands" => Some(62),
        "vkCmdFillBuffer" => Some(63),
        "vkCmdInsertDebugUtilsLabelEXT" => Some(64),
        "vkCmdNextSubpass" => Some(65),
        "vkCmdNextSubpass2" => Some(66),
        "vkCmdPipelineBarrier" => Some(67),
        "vkCmdPipelineBarrier2" => Some(68),
        "vkCmdPushConstants" => Some(69),
        "vkCmdPushConstants2KHR" => Some(70),
        "vkCmdPushDataEXT" => Some(71),
        "vkCmdPushDescriptorSet2KHR" => Some(72),
        "vkCmdPushDescriptorSetWithTemplate2KHR" => Some(73),
        "vkCmdResetEvent" => Some(74),
        "vkCmdResetEvent2" => Some(75),
        "vkCmdResetQueryPool" => Some(76),
        "vkCmdResolveImage" => Some(77),
        "vkCmdResolveImage2" => Some(78),
        "vkCmdSetAlphaToCoverageEnableEXT" => Some(79),
        "vkCmdSetAlphaToOneEnableEXT" => Some(80),
        "vkCmdSetBlendConstants" => Some(81),
        "vkCmdSetCheckpointNV" => Some(82),
        "vkCmdSetColorBlendEnableEXT" => Some(83),
        "vkCmdSetColorBlendEquationEXT" => Some(84),
        "vkCmdSetColorWriteMaskEXT" => Some(85),
        "vkCmdSetConservativeRasterizationModeEXT" => Some(86),
        "vkCmdSetCullMode" => Some(87),
        "vkCmdSetDepthBias" => Some(88),
        "vkCmdSetDepthBias2EXT" => Some(89),
        "vkCmdSetDepthBiasEnable" => Some(90),
        "vkCmdSetDepthBounds" => Some(91),
        "vkCmdSetDepthBoundsTestEnable" => Some(92),
        "vkCmdSetDepthClampEnableEXT" => Some(93),
        "vkCmdSetDepthClipEnableEXT" => Some(94),
        "vkCmdSetDepthCompareOp" => Some(95),
        "vkCmdSetDepthTestEnable" => Some(96),
        "vkCmdSetDepthWriteEnable" => Some(97),
        "vkCmdSetDescriptorBufferOffsets2EXT" => Some(98),
        "vkCmdSetDescriptorBufferOffsetsEXT" => Some(99),
        "vkCmdSetEvent" => Some(100),
        "vkCmdSetEvent2" => Some(101),
        "vkCmdSetExtraPrimitiveOverestimationSizeEXT" => Some(102),
        "vkCmdSetFrontFace" => Some(103),
        "vkCmdSetLineRasterizationModeEXT" => Some(104),
        "vkCmdSetLineWidth" => Some(105),
        "vkCmdSetLogicOpEnableEXT" => Some(106),
        "vkCmdSetPolygonModeEXT" => Some(107),
        "vkCmdSetPrimitiveRestartEnable" => Some(108),
        "vkCmdSetPrimitiveTopology" => Some(109),
        "vkCmdSetRasterizationSamplesEXT" => Some(110),
        "vkCmdSetRasterizationStreamEXT" => Some(111),
        "vkCmdSetRasterizerDiscardEnable" => Some(112),
        "vkCmdSetSampleLocationsEXT" => Some(113),
        "vkCmdSetSampleLocationsEnableEXT" => Some(114),
        "vkCmdSetSampleMaskEXT" => Some(115),
        "vkCmdSetScissor" => Some(116),
        "vkCmdSetScissorWithCount" => Some(117),
        "vkCmdSetStencilCompareMask" => Some(118),
        "vkCmdSetStencilOp" => Some(119),
        "vkCmdSetStencilReference" => Some(120),
        "vkCmdSetStencilTestEnable" => Some(121),
        "vkCmdSetStencilWriteMask" => Some(122),
        "vkCmdSetTessellationDomainOriginEXT" => Some(123),
        "vkCmdSetViewport" => Some(124),
        "vkCmdSetViewportWithCount" => Some(125),
        "vkCmdUpdateBuffer" => Some(126),
        "vkCmdWaitEvents" => Some(127),
        "vkCmdWaitEvents2" => Some(128),
        "vkCmdWriteBufferMarker2AMD" => Some(129),
        "vkCmdWriteBufferMarkerAMD" => Some(130),
        "vkCmdWriteTimestamp" => Some(131),
        "vkCmdWriteTimestamp2" => Some(132),
        "vkCreateBuffer" => Some(133),
        "vkCreateBufferView" => Some(134),
        "vkCreateCommandPool" => Some(135),
        "vkCreateComputePipelines" => Some(136),
        "vkCreateCuFunctionNVX" => Some(137),
        "vkCreateCuModuleNVX" => Some(138),
        "vkCreateDebugUtilsMessengerEXT" => Some(139),
        "vkCreateDescriptorPool" => Some(140),
        "vkCreateDescriptorSetLayout" => Some(141),
        "vkCreateDescriptorUpdateTemplate" => Some(142),
        "vkCreateDevice" => Some(143),
        "vkCreateEvent" => Some(144),
        "vkCreateFence" => Some(145),
        "vkCreateFramebuffer" => Some(146),
        "vkCreateGraphicsPipelines" => Some(147),
        "vkCreateImage" => Some(148),
        "vkCreateImageView" => Some(149),
        "vkCreateInstance" => Some(150),
        "vkCreatePipelineCache" => Some(151),
        "vkCreatePipelineLayout" => Some(152),
        "vkCreateQueryPool" => Some(153),
        "vkCreateRenderPass" => Some(154),
        "vkCreateRenderPass2" => Some(155),
        "vkCreateSampler" => Some(156),
        "vkCreateSemaphore" => Some(157),
        "vkCreateShaderModule" => Some(158),
        "vkCreateSwapchainKHR" => Some(159),
        "vkDestroyBuffer" => Some(160),
        "vkDestroyBufferView" => Some(161),
        "vkDestroyCommandPool" => Some(162),
        "vkDestroyCuFunctionNVX" => Some(163),
        "vkDestroyCuModuleNVX" => Some(164),
        "vkDestroyDebugUtilsMessengerEXT" => Some(165),
        "vkDestroyDescriptorPool" => Some(166),
        "vkDestroyDescriptorSetLayout" => Some(167),
        "vkDestroyDescriptorUpdateTemplate" => Some(168),
        "vkDestroyDevice" => Some(169),
        "vkDestroyEvent" => Some(170),
        "vkDestroyFence" => Some(171),
        "vkDestroyFramebuffer" => Some(172),
        "vkDestroyImage" => Some(173),
        "vkDestroyImageView" => Some(174),
        "vkDestroyInstance" => Some(175),
        "vkDestroyPipeline" => Some(176),
        "vkDestroyPipelineCache" => Some(177),
        "vkDestroyPipelineLayout" => Some(178),
        "vkDestroyQueryPool" => Some(179),
        "vkDestroyRenderPass" => Some(180),
        "vkDestroySampler" => Some(181),
        "vkDestroySemaphore" => Some(182),
        "vkDestroyShaderModule" => Some(183),
        "vkDestroySurfaceKHR" => Some(184),
        "vkDestroySwapchainKHR" => Some(185),
        "vkDeviceWaitIdle" => Some(186),
        "vkEndCommandBuffer" => Some(187),
        "vkEnumerateDeviceExtensionProperties" => Some(188),
        "vkEnumerateInstanceExtensionProperties" => Some(189),
        "vkEnumerateInstanceLayerProperties" => Some(190),
        "vkEnumeratePhysicalDevices" => Some(191),
        "vkFlushMappedMemoryRanges" => Some(192),
        "vkFreeCommandBuffers" => Some(193),
        "vkFreeDescriptorSets" => Some(194),
        "vkFreeMemory" => Some(195),
        "vkGetAccelerationStructureOpaqueCaptureDescriptorDataEXT" => Some(196),
        "vkGetBufferDeviceAddress" => Some(197),
        "vkGetBufferMemoryRequirements" => Some(198),
        "vkGetBufferMemoryRequirements2" => Some(199),
        "vkGetBufferOpaqueCaptureDescriptorDataEXT" => Some(200),
        "vkGetCalibratedTimestampsKHR" => Some(201),
        "vkGetDescriptorEXT" => Some(202),
        "vkGetDescriptorSetLayoutBindingOffsetEXT" => Some(203),
        "vkGetDescriptorSetLayoutSizeEXT" => Some(204),
        "vkGetDeviceBufferMemoryRequirements" => Some(205),
        "vkGetDeviceFaultDebugInfoKHR" => Some(206),
        "vkGetDeviceFaultReportsKHR" => Some(207),
        "vkGetDeviceImageMemoryRequirements" => Some(208),
        "vkGetDeviceImageSubresourceLayoutKHR" => Some(209),
        "vkGetDeviceMemoryCommitment" => Some(210),
        "vkGetDeviceProcAddr" => Some(211),
        "vkGetDeviceQueue" => Some(212),
        "vkGetEventStatus" => Some(213),
        "vkGetFenceStatus" => Some(214),
        "vkGetImageMemoryRequirements" => Some(215),
        "vkGetImageMemoryRequirements2" => Some(216),
        "vkGetImageOpaqueCaptureDataEXT" => Some(217),
        "vkGetImageOpaqueCaptureDescriptorDataEXT" => Some(218),
        "vkGetImageSparseMemoryRequirements" => Some(219),
        "vkGetImageSparseMemoryRequirements2" => Some(220),
        "vkGetImageSubresourceLayout" => Some(221),
        "vkGetImageSubresourceLayout2KHR" => Some(222),
        "vkGetImageViewAddressNVX" => Some(223),
        "vkGetImageViewHandleNVX" => Some(224),
        "vkGetImageViewOpaqueCaptureDescriptorDataEXT" => Some(225),
        "vkGetInstanceProcAddr" => Some(226),
        "vkGetLatencyTimingsNV" => Some(227),
        "vkGetPastPresentationTimingEXT" => Some(228),
        "vkGetPhysicalDeviceCalibrateableTimeDomainsKHR" => Some(229),
        "vkGetPhysicalDeviceDescriptorSizeEXT" => Some(230),
        "vkGetPhysicalDeviceExternalSemaphoreProperties" => Some(231),
        "vkGetPhysicalDeviceFeatures" => Some(232),
        "vkGetPhysicalDeviceFeatures2" => Some(233),
        "vkGetPhysicalDeviceFormatProperties" => Some(234),
        "vkGetPhysicalDeviceFormatProperties2" => Some(235),
        "vkGetPhysicalDeviceImageFormatProperties" => Some(236),
        "vkGetPhysicalDeviceImageFormatProperties2" => Some(237),
        "vkGetPhysicalDeviceMemoryProperties" => Some(238),
        "vkGetPhysicalDeviceMemoryProperties2" => Some(239),
        "vkGetPhysicalDeviceMultisamplePropertiesEXT" => Some(240),
        "vkGetPhysicalDeviceProperties" => Some(241),
        "vkGetPhysicalDeviceProperties2" => Some(242),
        "vkGetPhysicalDeviceQueueFamilyProperties" => Some(243),
        "vkGetPhysicalDeviceQueueFamilyProperties2" => Some(244),
        "vkGetPhysicalDeviceSparseImageFormatProperties" => Some(245),
        "vkGetPhysicalDeviceSparseImageFormatProperties2" => Some(246),
        "vkGetPhysicalDeviceSurfaceCapabilities2KHR" => Some(247),
        "vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => Some(248),
        "vkGetPhysicalDeviceSurfaceFormats2KHR" => Some(249),
        "vkGetPhysicalDeviceSurfaceFormatsKHR" => Some(250),
        "vkGetPhysicalDeviceSurfacePresentModesKHR" => Some(251),
        "vkGetPhysicalDeviceSurfaceSupportKHR" => Some(252),
        "vkGetPipelineCacheData" => Some(253),
        "vkGetQueryPoolResults" => Some(254),
        "vkGetQueueCheckpointData2NV" => Some(255),
        "vkGetQueueCheckpointDataNV" => Some(256),
        "vkGetRenderAreaGranularity" => Some(257),
        "vkGetRenderingAreaGranularityKHR" => Some(258),
        "vkGetSamplerOpaqueCaptureDescriptorDataEXT" => Some(259),
        "vkGetSemaphoreCounterValue" => Some(260),
        "vkGetShaderModuleCreateInfoIdentifierEXT" => Some(261),
        "vkGetShaderModuleIdentifierEXT" => Some(262),
        "vkGetSwapchainImagesKHR" => Some(263),
        "vkGetSwapchainTimeDomainPropertiesEXT" => Some(264),
        "vkGetSwapchainTimingPropertiesEXT" => Some(265),
        "vkInvalidateMappedMemoryRanges" => Some(266),
        "vkLatencySleepNV" => Some(267),
        "vkMapMemory" => Some(268),
        "vkMergePipelineCaches" => Some(269),
        "vkQueueBeginDebugUtilsLabelEXT" => Some(270),
        "vkQueueBindSparse" => Some(271),
        "vkQueueEndDebugUtilsLabelEXT" => Some(272),
        "vkQueueInsertDebugUtilsLabelEXT" => Some(273),
        "vkQueueNotifyOutOfBandNV" => Some(274),
        "vkQueuePresentKHR" => Some(275),
        "vkQueueSubmit" => Some(276),
        "vkQueueSubmit2" => Some(277),
        "vkQueueWaitIdle" => Some(278),
        "vkRegisterCustomBorderColorEXT" => Some(279),
        "vkReleaseSwapchainImagesEXT" => Some(280),
        "vkResetCommandBuffer" => Some(281),
        "vkResetCommandPool" => Some(282),
        "vkResetDescriptorPool" => Some(283),
        "vkResetEvent" => Some(284),
        "vkResetFences" => Some(285),
        "vkResetQueryPool" => Some(286),
        "vkSetDebugUtilsObjectNameEXT" => Some(287),
        "vkSetDebugUtilsObjectTagEXT" => Some(288),
        "vkSetDeviceMemoryPriorityEXT" => Some(289),
        "vkSetEvent" => Some(290),
        "vkSetHdrMetadataEXT" => Some(291),
        "vkSetLatencyMarkerNV" => Some(292),
        "vkSetLatencySleepModeNV" => Some(293),
        "vkSetSwapchainPresentTimingQueueSizeEXT" => Some(294),
        "vkSignalSemaphore" => Some(295),
        "vkSubmitDebugUtilsMessageEXT" => Some(296),
        "vkUnmapMemory" => Some(297),
        "vkUnregisterCustomBorderColorEXT" => Some(298),
        "vkUpdateDescriptorSetWithTemplate" => Some(299),
        "vkUpdateDescriptorSets" => Some(300),
        "vkWaitForFences" => Some(301),
        "vkWaitForPresent2KHR" => Some(302),
        "vkWaitForPresentKHR" => Some(303),
        "vkWaitSemaphores" => Some(304),
        "vkWriteResourceDescriptorsEXT" => Some(305),
        "vkWriteSamplerDescriptorsEXT" => Some(306),
        _ => None,
    }
}

fn inst_thunk_ptr(idx: usize) -> Option<usize> {
    let addr = match idx {
        0 => (inst_0 as *const ()).addr(),
        1 => (inst_1 as *const ()).addr(),
        2 => (inst_2 as *const ()).addr(),
        3 => (inst_3 as *const ()).addr(),
        4 => (inst_4 as *const ()).addr(),
        5 => (inst_5 as *const ()).addr(),
        6 => (inst_6 as *const ()).addr(),
        7 => (inst_7 as *const ()).addr(),
        8 => (inst_8 as *const ()).addr(),
        9 => (inst_9 as *const ()).addr(),
        10 => (inst_10 as *const ()).addr(),
        11 => (inst_11 as *const ()).addr(),
        12 => (inst_12 as *const ()).addr(),
        13 => (inst_13 as *const ()).addr(),
        14 => (inst_14 as *const ()).addr(),
        15 => (inst_15 as *const ()).addr(),
        16 => (inst_16 as *const ()).addr(),
        17 => (inst_17 as *const ()).addr(),
        18 => (inst_18 as *const ()).addr(),
        19 => (inst_19 as *const ()).addr(),
        20 => (inst_20 as *const ()).addr(),
        21 => (inst_21 as *const ()).addr(),
        22 => (inst_22 as *const ()).addr(),
        23 => (inst_23 as *const ()).addr(),
        24 => (inst_24 as *const ()).addr(),
        25 => (inst_25 as *const ()).addr(),
        26 => (inst_26 as *const ()).addr(),
        27 => (inst_27 as *const ()).addr(),
        28 => (inst_28 as *const ()).addr(),
        29 => (inst_29 as *const ()).addr(),
        30 => (inst_30 as *const ()).addr(),
        31 => (inst_31 as *const ()).addr(),
        32 => (inst_32 as *const ()).addr(),
        33 => (inst_33 as *const ()).addr(),
        34 => (inst_34 as *const ()).addr(),
        35 => (inst_35 as *const ()).addr(),
        36 => (inst_36 as *const ()).addr(),
        37 => (inst_37 as *const ()).addr(),
        38 => (inst_38 as *const ()).addr(),
        39 => (inst_39 as *const ()).addr(),
        40 => (inst_40 as *const ()).addr(),
        41 => (inst_41 as *const ()).addr(),
        42 => (inst_42 as *const ()).addr(),
        43 => (inst_43 as *const ()).addr(),
        44 => (inst_44 as *const ()).addr(),
        45 => (inst_45 as *const ()).addr(),
        46 => (inst_46 as *const ()).addr(),
        47 => (inst_47 as *const ()).addr(),
        48 => (inst_48 as *const ()).addr(),
        49 => (inst_49 as *const ()).addr(),
        50 => (inst_50 as *const ()).addr(),
        51 => (inst_51 as *const ()).addr(),
        52 => (inst_52 as *const ()).addr(),
        53 => (inst_53 as *const ()).addr(),
        54 => (inst_54 as *const ()).addr(),
        55 => (inst_55 as *const ()).addr(),
        56 => (inst_56 as *const ()).addr(),
        57 => (inst_57 as *const ()).addr(),
        58 => (inst_58 as *const ()).addr(),
        59 => (inst_59 as *const ()).addr(),
        60 => (inst_60 as *const ()).addr(),
        61 => (inst_61 as *const ()).addr(),
        62 => (inst_62 as *const ()).addr(),
        63 => (inst_63 as *const ()).addr(),
        64 => (inst_64 as *const ()).addr(),
        65 => (inst_65 as *const ()).addr(),
        66 => (inst_66 as *const ()).addr(),
        67 => (inst_67 as *const ()).addr(),
        68 => (inst_68 as *const ()).addr(),
        69 => (inst_69 as *const ()).addr(),
        70 => (inst_70 as *const ()).addr(),
        71 => (inst_71 as *const ()).addr(),
        72 => (inst_72 as *const ()).addr(),
        73 => (inst_73 as *const ()).addr(),
        74 => (inst_74 as *const ()).addr(),
        75 => (inst_75 as *const ()).addr(),
        76 => (inst_76 as *const ()).addr(),
        77 => (inst_77 as *const ()).addr(),
        78 => (inst_78 as *const ()).addr(),
        79 => (inst_79 as *const ()).addr(),
        80 => (inst_80 as *const ()).addr(),
        81 => (inst_81 as *const ()).addr(),
        82 => (inst_82 as *const ()).addr(),
        83 => (inst_83 as *const ()).addr(),
        84 => (inst_84 as *const ()).addr(),
        85 => (inst_85 as *const ()).addr(),
        86 => (inst_86 as *const ()).addr(),
        87 => (inst_87 as *const ()).addr(),
        88 => (inst_88 as *const ()).addr(),
        89 => (inst_89 as *const ()).addr(),
        90 => (inst_90 as *const ()).addr(),
        91 => (inst_91 as *const ()).addr(),
        92 => (inst_92 as *const ()).addr(),
        93 => (inst_93 as *const ()).addr(),
        94 => (inst_94 as *const ()).addr(),
        95 => (inst_95 as *const ()).addr(),
        96 => (inst_96 as *const ()).addr(),
        97 => (inst_97 as *const ()).addr(),
        98 => (inst_98 as *const ()).addr(),
        99 => (inst_99 as *const ()).addr(),
        100 => (inst_100 as *const ()).addr(),
        101 => (inst_101 as *const ()).addr(),
        102 => (inst_102 as *const ()).addr(),
        103 => (inst_103 as *const ()).addr(),
        104 => (inst_104 as *const ()).addr(),
        105 => (inst_105 as *const ()).addr(),
        106 => (inst_106 as *const ()).addr(),
        107 => (inst_107 as *const ()).addr(),
        108 => (inst_108 as *const ()).addr(),
        109 => (inst_109 as *const ()).addr(),
        110 => (inst_110 as *const ()).addr(),
        111 => (inst_111 as *const ()).addr(),
        112 => (inst_112 as *const ()).addr(),
        113 => (inst_113 as *const ()).addr(),
        114 => (inst_114 as *const ()).addr(),
        115 => (inst_115 as *const ()).addr(),
        116 => (inst_116 as *const ()).addr(),
        117 => (inst_117 as *const ()).addr(),
        118 => (inst_118 as *const ()).addr(),
        119 => (inst_119 as *const ()).addr(),
        120 => (inst_120 as *const ()).addr(),
        121 => (inst_121 as *const ()).addr(),
        122 => (inst_122 as *const ()).addr(),
        123 => (inst_123 as *const ()).addr(),
        124 => (inst_124 as *const ()).addr(),
        125 => (inst_125 as *const ()).addr(),
        126 => (inst_126 as *const ()).addr(),
        127 => (inst_127 as *const ()).addr(),
        128 => (inst_128 as *const ()).addr(),
        129 => (inst_129 as *const ()).addr(),
        130 => (inst_130 as *const ()).addr(),
        131 => (inst_131 as *const ()).addr(),
        132 => (inst_132 as *const ()).addr(),
        133 => (inst_133 as *const ()).addr(),
        134 => (inst_134 as *const ()).addr(),
        135 => (inst_135 as *const ()).addr(),
        136 => (inst_136 as *const ()).addr(),
        137 => (inst_137 as *const ()).addr(),
        138 => (inst_138 as *const ()).addr(),
        139 => (inst_139 as *const ()).addr(),
        140 => (inst_140 as *const ()).addr(),
        141 => (inst_141 as *const ()).addr(),
        142 => (inst_142 as *const ()).addr(),
        143 => (inst_143 as *const ()).addr(),
        144 => (inst_144 as *const ()).addr(),
        145 => (inst_145 as *const ()).addr(),
        146 => (inst_146 as *const ()).addr(),
        147 => (inst_147 as *const ()).addr(),
        148 => (inst_148 as *const ()).addr(),
        149 => (inst_149 as *const ()).addr(),
        150 => (inst_150 as *const ()).addr(),
        151 => (inst_151 as *const ()).addr(),
        152 => (inst_152 as *const ()).addr(),
        153 => (inst_153 as *const ()).addr(),
        154 => (inst_154 as *const ()).addr(),
        155 => (inst_155 as *const ()).addr(),
        156 => (inst_156 as *const ()).addr(),
        157 => (inst_157 as *const ()).addr(),
        158 => (inst_158 as *const ()).addr(),
        159 => (inst_159 as *const ()).addr(),
        160 => (inst_160 as *const ()).addr(),
        161 => (inst_161 as *const ()).addr(),
        162 => (inst_162 as *const ()).addr(),
        163 => (inst_163 as *const ()).addr(),
        164 => (inst_164 as *const ()).addr(),
        165 => (inst_165 as *const ()).addr(),
        166 => (inst_166 as *const ()).addr(),
        167 => (inst_167 as *const ()).addr(),
        168 => (inst_168 as *const ()).addr(),
        169 => (inst_169 as *const ()).addr(),
        170 => (inst_170 as *const ()).addr(),
        171 => (inst_171 as *const ()).addr(),
        172 => (inst_172 as *const ()).addr(),
        173 => (inst_173 as *const ()).addr(),
        174 => (inst_174 as *const ()).addr(),
        175 => (inst_175 as *const ()).addr(),
        176 => (inst_176 as *const ()).addr(),
        177 => (inst_177 as *const ()).addr(),
        178 => (inst_178 as *const ()).addr(),
        179 => (inst_179 as *const ()).addr(),
        180 => (inst_180 as *const ()).addr(),
        181 => (inst_181 as *const ()).addr(),
        182 => (inst_182 as *const ()).addr(),
        183 => (inst_183 as *const ()).addr(),
        184 => (inst_184 as *const ()).addr(),
        185 => (inst_185 as *const ()).addr(),
        186 => (inst_186 as *const ()).addr(),
        187 => (inst_187 as *const ()).addr(),
        188 => (inst_188 as *const ()).addr(),
        189 => (inst_189 as *const ()).addr(),
        190 => (inst_190 as *const ()).addr(),
        191 => (inst_191 as *const ()).addr(),
        192 => (inst_192 as *const ()).addr(),
        193 => (inst_193 as *const ()).addr(),
        194 => (inst_194 as *const ()).addr(),
        195 => (inst_195 as *const ()).addr(),
        196 => (inst_196 as *const ()).addr(),
        197 => (inst_197 as *const ()).addr(),
        198 => (inst_198 as *const ()).addr(),
        199 => (inst_199 as *const ()).addr(),
        200 => (inst_200 as *const ()).addr(),
        201 => (inst_201 as *const ()).addr(),
        202 => (inst_202 as *const ()).addr(),
        203 => (inst_203 as *const ()).addr(),
        204 => (inst_204 as *const ()).addr(),
        205 => (inst_205 as *const ()).addr(),
        206 => (inst_206 as *const ()).addr(),
        207 => (inst_207 as *const ()).addr(),
        208 => (inst_208 as *const ()).addr(),
        209 => (inst_209 as *const ()).addr(),
        210 => (inst_210 as *const ()).addr(),
        211 => (inst_211 as *const ()).addr(),
        212 => (inst_212 as *const ()).addr(),
        213 => (inst_213 as *const ()).addr(),
        214 => (inst_214 as *const ()).addr(),
        215 => (inst_215 as *const ()).addr(),
        216 => (inst_216 as *const ()).addr(),
        217 => (inst_217 as *const ()).addr(),
        218 => (inst_218 as *const ()).addr(),
        219 => (inst_219 as *const ()).addr(),
        220 => (inst_220 as *const ()).addr(),
        221 => (inst_221 as *const ()).addr(),
        222 => (inst_222 as *const ()).addr(),
        223 => (inst_223 as *const ()).addr(),
        224 => (inst_224 as *const ()).addr(),
        225 => (inst_225 as *const ()).addr(),
        226 => (inst_226 as *const ()).addr(),
        227 => (inst_227 as *const ()).addr(),
        228 => (inst_228 as *const ()).addr(),
        229 => (inst_229 as *const ()).addr(),
        230 => (inst_230 as *const ()).addr(),
        231 => (inst_231 as *const ()).addr(),
        232 => (inst_232 as *const ()).addr(),
        233 => (inst_233 as *const ()).addr(),
        234 => (inst_234 as *const ()).addr(),
        235 => (inst_235 as *const ()).addr(),
        236 => (inst_236 as *const ()).addr(),
        237 => (inst_237 as *const ()).addr(),
        238 => (inst_238 as *const ()).addr(),
        239 => (inst_239 as *const ()).addr(),
        240 => (inst_240 as *const ()).addr(),
        241 => (inst_241 as *const ()).addr(),
        242 => (inst_242 as *const ()).addr(),
        243 => (inst_243 as *const ()).addr(),
        244 => (inst_244 as *const ()).addr(),
        245 => (inst_245 as *const ()).addr(),
        246 => (inst_246 as *const ()).addr(),
        247 => (inst_247 as *const ()).addr(),
        248 => (inst_248 as *const ()).addr(),
        249 => (inst_249 as *const ()).addr(),
        250 => (inst_250 as *const ()).addr(),
        251 => (inst_251 as *const ()).addr(),
        252 => (inst_252 as *const ()).addr(),
        253 => (inst_253 as *const ()).addr(),
        254 => (inst_254 as *const ()).addr(),
        255 => (inst_255 as *const ()).addr(),
        256 => (inst_256 as *const ()).addr(),
        257 => (inst_257 as *const ()).addr(),
        258 => (inst_258 as *const ()).addr(),
        259 => (inst_259 as *const ()).addr(),
        260 => (inst_260 as *const ()).addr(),
        261 => (inst_261 as *const ()).addr(),
        262 => (inst_262 as *const ()).addr(),
        263 => (inst_263 as *const ()).addr(),
        264 => (inst_264 as *const ()).addr(),
        265 => (inst_265 as *const ()).addr(),
        266 => (inst_266 as *const ()).addr(),
        267 => (inst_267 as *const ()).addr(),
        268 => (inst_268 as *const ()).addr(),
        269 => (inst_269 as *const ()).addr(),
        270 => (inst_270 as *const ()).addr(),
        271 => (inst_271 as *const ()).addr(),
        272 => (inst_272 as *const ()).addr(),
        273 => (inst_273 as *const ()).addr(),
        274 => (inst_274 as *const ()).addr(),
        275 => (inst_275 as *const ()).addr(),
        276 => (inst_276 as *const ()).addr(),
        277 => (inst_277 as *const ()).addr(),
        278 => (inst_278 as *const ()).addr(),
        279 => (inst_279 as *const ()).addr(),
        280 => (inst_280 as *const ()).addr(),
        281 => (inst_281 as *const ()).addr(),
        282 => (inst_282 as *const ()).addr(),
        283 => (inst_283 as *const ()).addr(),
        284 => (inst_284 as *const ()).addr(),
        285 => (inst_285 as *const ()).addr(),
        286 => (inst_286 as *const ()).addr(),
        287 => (inst_287 as *const ()).addr(),
        288 => (inst_288 as *const ()).addr(),
        289 => (inst_289 as *const ()).addr(),
        290 => (inst_290 as *const ()).addr(),
        291 => (inst_291 as *const ()).addr(),
        292 => (inst_292 as *const ()).addr(),
        293 => (inst_293 as *const ()).addr(),
        294 => (inst_294 as *const ()).addr(),
        295 => (inst_295 as *const ()).addr(),
        296 => (inst_296 as *const ()).addr(),
        297 => (inst_297 as *const ()).addr(),
        298 => (inst_298 as *const ()).addr(),
        299 => (inst_299 as *const ()).addr(),
        300 => (inst_300 as *const ()).addr(),
        301 => (inst_301 as *const ()).addr(),
        302 => (inst_302 as *const ()).addr(),
        303 => (inst_303 as *const ()).addr(),
        304 => (inst_304 as *const ()).addr(),
        305 => (inst_305 as *const ()).addr(),
        306 => (inst_306 as *const ()).addr(),
        _ => return None,
    };
    Some(addr)
}

fn dev_thunk_ptr(idx: usize) -> Option<usize> {
    let addr = match idx {
        0 => (dev_0 as *const ()).addr(),
        1 => (dev_1 as *const ()).addr(),
        2 => (dev_2 as *const ()).addr(),
        3 => (dev_3 as *const ()).addr(),
        4 => (dev_4 as *const ()).addr(),
        5 => (dev_5 as *const ()).addr(),
        6 => (dev_6 as *const ()).addr(),
        7 => (dev_7 as *const ()).addr(),
        8 => (dev_8 as *const ()).addr(),
        9 => (dev_9 as *const ()).addr(),
        10 => (dev_10 as *const ()).addr(),
        11 => (dev_11 as *const ()).addr(),
        12 => (dev_12 as *const ()).addr(),
        13 => (dev_13 as *const ()).addr(),
        14 => (dev_14 as *const ()).addr(),
        15 => (dev_15 as *const ()).addr(),
        16 => (dev_16 as *const ()).addr(),
        17 => (dev_17 as *const ()).addr(),
        18 => (dev_18 as *const ()).addr(),
        19 => (dev_19 as *const ()).addr(),
        20 => (dev_20 as *const ()).addr(),
        21 => (dev_21 as *const ()).addr(),
        22 => (dev_22 as *const ()).addr(),
        23 => (dev_23 as *const ()).addr(),
        24 => (dev_24 as *const ()).addr(),
        25 => (dev_25 as *const ()).addr(),
        26 => (dev_26 as *const ()).addr(),
        27 => (dev_27 as *const ()).addr(),
        28 => (dev_28 as *const ()).addr(),
        29 => (dev_29 as *const ()).addr(),
        30 => (dev_30 as *const ()).addr(),
        31 => (dev_31 as *const ()).addr(),
        32 => (dev_32 as *const ()).addr(),
        33 => (dev_33 as *const ()).addr(),
        34 => (dev_34 as *const ()).addr(),
        35 => (dev_35 as *const ()).addr(),
        36 => (dev_36 as *const ()).addr(),
        37 => (dev_37 as *const ()).addr(),
        38 => (dev_38 as *const ()).addr(),
        39 => (dev_39 as *const ()).addr(),
        40 => (dev_40 as *const ()).addr(),
        41 => (dev_41 as *const ()).addr(),
        42 => (dev_42 as *const ()).addr(),
        43 => (dev_43 as *const ()).addr(),
        44 => (dev_44 as *const ()).addr(),
        45 => (dev_45 as *const ()).addr(),
        46 => (dev_46 as *const ()).addr(),
        47 => (dev_47 as *const ()).addr(),
        48 => (dev_48 as *const ()).addr(),
        49 => (dev_49 as *const ()).addr(),
        50 => (dev_50 as *const ()).addr(),
        51 => (dev_51 as *const ()).addr(),
        52 => (dev_52 as *const ()).addr(),
        53 => (dev_53 as *const ()).addr(),
        54 => (dev_54 as *const ()).addr(),
        55 => (dev_55 as *const ()).addr(),
        56 => (dev_56 as *const ()).addr(),
        57 => (dev_57 as *const ()).addr(),
        58 => (dev_58 as *const ()).addr(),
        59 => (dev_59 as *const ()).addr(),
        60 => (dev_60 as *const ()).addr(),
        61 => (dev_61 as *const ()).addr(),
        62 => (dev_62 as *const ()).addr(),
        63 => (dev_63 as *const ()).addr(),
        64 => (dev_64 as *const ()).addr(),
        65 => (dev_65 as *const ()).addr(),
        66 => (dev_66 as *const ()).addr(),
        67 => (dev_67 as *const ()).addr(),
        68 => (dev_68 as *const ()).addr(),
        69 => (dev_69 as *const ()).addr(),
        70 => (dev_70 as *const ()).addr(),
        71 => (dev_71 as *const ()).addr(),
        72 => (dev_72 as *const ()).addr(),
        73 => (dev_73 as *const ()).addr(),
        74 => (dev_74 as *const ()).addr(),
        75 => (dev_75 as *const ()).addr(),
        76 => (dev_76 as *const ()).addr(),
        77 => (dev_77 as *const ()).addr(),
        78 => (dev_78 as *const ()).addr(),
        79 => (dev_79 as *const ()).addr(),
        80 => (dev_80 as *const ()).addr(),
        81 => (dev_81 as *const ()).addr(),
        82 => (dev_82 as *const ()).addr(),
        83 => (dev_83 as *const ()).addr(),
        84 => (dev_84 as *const ()).addr(),
        85 => (dev_85 as *const ()).addr(),
        86 => (dev_86 as *const ()).addr(),
        87 => (dev_87 as *const ()).addr(),
        88 => (dev_88 as *const ()).addr(),
        89 => (dev_89 as *const ()).addr(),
        90 => (dev_90 as *const ()).addr(),
        91 => (dev_91 as *const ()).addr(),
        92 => (dev_92 as *const ()).addr(),
        93 => (dev_93 as *const ()).addr(),
        94 => (dev_94 as *const ()).addr(),
        95 => (dev_95 as *const ()).addr(),
        96 => (dev_96 as *const ()).addr(),
        97 => (dev_97 as *const ()).addr(),
        98 => (dev_98 as *const ()).addr(),
        99 => (dev_99 as *const ()).addr(),
        100 => (dev_100 as *const ()).addr(),
        101 => (dev_101 as *const ()).addr(),
        102 => (dev_102 as *const ()).addr(),
        103 => (dev_103 as *const ()).addr(),
        104 => (dev_104 as *const ()).addr(),
        105 => (dev_105 as *const ()).addr(),
        106 => (dev_106 as *const ()).addr(),
        107 => (dev_107 as *const ()).addr(),
        108 => (dev_108 as *const ()).addr(),
        109 => (dev_109 as *const ()).addr(),
        110 => (dev_110 as *const ()).addr(),
        111 => (dev_111 as *const ()).addr(),
        112 => (dev_112 as *const ()).addr(),
        113 => (dev_113 as *const ()).addr(),
        114 => (dev_114 as *const ()).addr(),
        115 => (dev_115 as *const ()).addr(),
        116 => (dev_116 as *const ()).addr(),
        117 => (dev_117 as *const ()).addr(),
        118 => (dev_118 as *const ()).addr(),
        119 => (dev_119 as *const ()).addr(),
        120 => (dev_120 as *const ()).addr(),
        121 => (dev_121 as *const ()).addr(),
        122 => (dev_122 as *const ()).addr(),
        123 => (dev_123 as *const ()).addr(),
        124 => (dev_124 as *const ()).addr(),
        125 => (dev_125 as *const ()).addr(),
        126 => (dev_126 as *const ()).addr(),
        127 => (dev_127 as *const ()).addr(),
        128 => (dev_128 as *const ()).addr(),
        129 => (dev_129 as *const ()).addr(),
        130 => (dev_130 as *const ()).addr(),
        131 => (dev_131 as *const ()).addr(),
        132 => (dev_132 as *const ()).addr(),
        133 => (dev_133 as *const ()).addr(),
        134 => (dev_134 as *const ()).addr(),
        135 => (dev_135 as *const ()).addr(),
        136 => (dev_136 as *const ()).addr(),
        137 => (dev_137 as *const ()).addr(),
        138 => (dev_138 as *const ()).addr(),
        139 => (dev_139 as *const ()).addr(),
        140 => (dev_140 as *const ()).addr(),
        141 => (dev_141 as *const ()).addr(),
        142 => (dev_142 as *const ()).addr(),
        143 => (dev_143 as *const ()).addr(),
        144 => (dev_144 as *const ()).addr(),
        145 => (dev_145 as *const ()).addr(),
        146 => (dev_146 as *const ()).addr(),
        147 => (dev_147 as *const ()).addr(),
        148 => (dev_148 as *const ()).addr(),
        149 => (dev_149 as *const ()).addr(),
        150 => (dev_150 as *const ()).addr(),
        151 => (dev_151 as *const ()).addr(),
        152 => (dev_152 as *const ()).addr(),
        153 => (dev_153 as *const ()).addr(),
        154 => (dev_154 as *const ()).addr(),
        155 => (dev_155 as *const ()).addr(),
        156 => (dev_156 as *const ()).addr(),
        157 => (dev_157 as *const ()).addr(),
        158 => (dev_158 as *const ()).addr(),
        159 => (dev_159 as *const ()).addr(),
        160 => (dev_160 as *const ()).addr(),
        161 => (dev_161 as *const ()).addr(),
        162 => (dev_162 as *const ()).addr(),
        163 => (dev_163 as *const ()).addr(),
        164 => (dev_164 as *const ()).addr(),
        165 => (dev_165 as *const ()).addr(),
        166 => (dev_166 as *const ()).addr(),
        167 => (dev_167 as *const ()).addr(),
        168 => (dev_168 as *const ()).addr(),
        169 => (dev_169 as *const ()).addr(),
        170 => (dev_170 as *const ()).addr(),
        171 => (dev_171 as *const ()).addr(),
        172 => (dev_172 as *const ()).addr(),
        173 => (dev_173 as *const ()).addr(),
        174 => (dev_174 as *const ()).addr(),
        175 => (dev_175 as *const ()).addr(),
        176 => (dev_176 as *const ()).addr(),
        177 => (dev_177 as *const ()).addr(),
        178 => (dev_178 as *const ()).addr(),
        179 => (dev_179 as *const ()).addr(),
        180 => (dev_180 as *const ()).addr(),
        181 => (dev_181 as *const ()).addr(),
        182 => (dev_182 as *const ()).addr(),
        183 => (dev_183 as *const ()).addr(),
        184 => (dev_184 as *const ()).addr(),
        185 => (dev_185 as *const ()).addr(),
        186 => (dev_186 as *const ()).addr(),
        187 => (dev_187 as *const ()).addr(),
        188 => (dev_188 as *const ()).addr(),
        189 => (dev_189 as *const ()).addr(),
        190 => (dev_190 as *const ()).addr(),
        191 => (dev_191 as *const ()).addr(),
        192 => (dev_192 as *const ()).addr(),
        193 => (dev_193 as *const ()).addr(),
        194 => (dev_194 as *const ()).addr(),
        195 => (dev_195 as *const ()).addr(),
        196 => (dev_196 as *const ()).addr(),
        197 => (dev_197 as *const ()).addr(),
        198 => (dev_198 as *const ()).addr(),
        199 => (dev_199 as *const ()).addr(),
        200 => (dev_200 as *const ()).addr(),
        201 => (dev_201 as *const ()).addr(),
        202 => (dev_202 as *const ()).addr(),
        203 => (dev_203 as *const ()).addr(),
        204 => (dev_204 as *const ()).addr(),
        205 => (dev_205 as *const ()).addr(),
        206 => (dev_206 as *const ()).addr(),
        207 => (dev_207 as *const ()).addr(),
        208 => (dev_208 as *const ()).addr(),
        209 => (dev_209 as *const ()).addr(),
        210 => (dev_210 as *const ()).addr(),
        211 => (dev_211 as *const ()).addr(),
        212 => (dev_212 as *const ()).addr(),
        213 => (dev_213 as *const ()).addr(),
        214 => (dev_214 as *const ()).addr(),
        215 => (dev_215 as *const ()).addr(),
        216 => (dev_216 as *const ()).addr(),
        217 => (dev_217 as *const ()).addr(),
        218 => (dev_218 as *const ()).addr(),
        219 => (dev_219 as *const ()).addr(),
        220 => (dev_220 as *const ()).addr(),
        221 => (dev_221 as *const ()).addr(),
        222 => (dev_222 as *const ()).addr(),
        223 => (dev_223 as *const ()).addr(),
        224 => (dev_224 as *const ()).addr(),
        225 => (dev_225 as *const ()).addr(),
        226 => (dev_226 as *const ()).addr(),
        227 => (dev_227 as *const ()).addr(),
        228 => (dev_228 as *const ()).addr(),
        229 => (dev_229 as *const ()).addr(),
        230 => (dev_230 as *const ()).addr(),
        231 => (dev_231 as *const ()).addr(),
        232 => (dev_232 as *const ()).addr(),
        233 => (dev_233 as *const ()).addr(),
        234 => (dev_234 as *const ()).addr(),
        235 => (dev_235 as *const ()).addr(),
        236 => (dev_236 as *const ()).addr(),
        237 => (dev_237 as *const ()).addr(),
        238 => (dev_238 as *const ()).addr(),
        239 => (dev_239 as *const ()).addr(),
        240 => (dev_240 as *const ()).addr(),
        241 => (dev_241 as *const ()).addr(),
        242 => (dev_242 as *const ()).addr(),
        243 => (dev_243 as *const ()).addr(),
        244 => (dev_244 as *const ()).addr(),
        245 => (dev_245 as *const ()).addr(),
        246 => (dev_246 as *const ()).addr(),
        247 => (dev_247 as *const ()).addr(),
        248 => (dev_248 as *const ()).addr(),
        249 => (dev_249 as *const ()).addr(),
        250 => (dev_250 as *const ()).addr(),
        251 => (dev_251 as *const ()).addr(),
        252 => (dev_252 as *const ()).addr(),
        253 => (dev_253 as *const ()).addr(),
        254 => (dev_254 as *const ()).addr(),
        255 => (dev_255 as *const ()).addr(),
        256 => (dev_256 as *const ()).addr(),
        257 => (dev_257 as *const ()).addr(),
        258 => (dev_258 as *const ()).addr(),
        259 => (dev_259 as *const ()).addr(),
        260 => (dev_260 as *const ()).addr(),
        261 => (dev_261 as *const ()).addr(),
        262 => (dev_262 as *const ()).addr(),
        263 => (dev_263 as *const ()).addr(),
        264 => (dev_264 as *const ()).addr(),
        265 => (dev_265 as *const ()).addr(),
        266 => (dev_266 as *const ()).addr(),
        267 => (dev_267 as *const ()).addr(),
        268 => (dev_268 as *const ()).addr(),
        269 => (dev_269 as *const ()).addr(),
        270 => (dev_270 as *const ()).addr(),
        271 => (dev_271 as *const ()).addr(),
        272 => (dev_272 as *const ()).addr(),
        273 => (dev_273 as *const ()).addr(),
        274 => (dev_274 as *const ()).addr(),
        275 => (dev_275 as *const ()).addr(),
        276 => (dev_276 as *const ()).addr(),
        277 => (dev_277 as *const ()).addr(),
        278 => (dev_278 as *const ()).addr(),
        279 => (dev_279 as *const ()).addr(),
        280 => (dev_280 as *const ()).addr(),
        281 => (dev_281 as *const ()).addr(),
        282 => (dev_282 as *const ()).addr(),
        283 => (dev_283 as *const ()).addr(),
        284 => (dev_284 as *const ()).addr(),
        285 => (dev_285 as *const ()).addr(),
        286 => (dev_286 as *const ()).addr(),
        287 => (dev_287 as *const ()).addr(),
        288 => (dev_288 as *const ()).addr(),
        289 => (dev_289 as *const ()).addr(),
        290 => (dev_290 as *const ()).addr(),
        291 => (dev_291 as *const ()).addr(),
        292 => (dev_292 as *const ()).addr(),
        293 => (dev_293 as *const ()).addr(),
        294 => (dev_294 as *const ()).addr(),
        295 => (dev_295 as *const ()).addr(),
        296 => (dev_296 as *const ()).addr(),
        297 => (dev_297 as *const ()).addr(),
        298 => (dev_298 as *const ()).addr(),
        299 => (dev_299 as *const ()).addr(),
        300 => (dev_300 as *const ()).addr(),
        301 => (dev_301 as *const ()).addr(),
        302 => (dev_302 as *const ()).addr(),
        303 => (dev_303 as *const ()).addr(),
        304 => (dev_304 as *const ()).addr(),
        305 => (dev_305 as *const ()).addr(),
        306 => (dev_306 as *const ()).addr(),
        _ => return None,
    };
    Some(addr)
}

/// resolve_instance_thunk - Menyimpan pointer SysV `vkGetInstanceProcAddr` dan mengembalikan trampoline Win64.
pub fn resolve_instance_thunk(name: &str, raw_fn: usize) -> Option<usize> {
    if raw_fn == 0 {
        return None;
    }
    let idx = lookup_index(name)?;
    INSTANCE_SLOTS[idx].store(raw_fn, Ordering::Release);
    inst_thunk_ptr(idx)
}

/// resolve_device_thunk - Menyimpan pointer SysV `vkGetDeviceProcAddr` dan mengembalikan trampoline Win64.
pub fn resolve_device_thunk(name: &str, raw_fn: usize) -> Option<usize> {
    if raw_fn == 0 {
        return None;
    }
    let idx = lookup_index(name)?;
    DEVICE_SLOTS[idx].store(raw_fn, Ordering::Release);
    dev_thunk_ptr(idx)
}
