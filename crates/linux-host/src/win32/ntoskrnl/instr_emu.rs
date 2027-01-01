// Copyright (c) budicuy by dolphin developer 2026
//! Emulator instruksi kernel mode pengguna (selaras Wine `ntoskrnl.exe/instr.c`): baca `KUSER_SHARED_DATA` `0xFFFFF780_00000000` dan `CRx`/`DRx`/`RDMSR`/`CLI`/`STI`.

use core::sync::atomic::{AtomicBool, Ordering};
use windows_runtime::core::unwind::X64Context;

fn log_emu_hit(_rip: u64, _op: u8, _addr: u64, _val: u64, _rbx: u64, _rcx: u64, _rdx: u64) {}

const KERNEL_KUSER_SHARED_DATA: u64 = 0xFFFF_F780_0000_0000;
const USER_KUSER_SHARED_DATA: usize = 0x7FFE_0000;
const KUSER_PAGE_SIZE: u64 = 0x1000;

const REX_B: u8 = 1;
const REX_X: u8 = 2;
const REX_R: u8 = 4;
const REX_W: u8 = 8;

static KERNEL_EMU_ENABLED: AtomicBool = AtomicBool::new(false);

/// set_enabled - Mengaktifkan atau menonaktifkan emulasi instruksi kernel pada proses driver host.
pub fn set_enabled(enabled: bool) {
    KERNEL_EMU_ENABLED.store(enabled, Ordering::Release);
}

/// is_enabled - Memeriksa apakah emulasi instruksi kernel sedang aktif.
pub fn is_enabled() -> bool {
    KERNEL_EMU_ENABLED.load(Ordering::Acquire)
}

fn get_reg(ctx: &X64Context, idx: usize) -> u64 {
    match idx & 15 {
        0 => ctx.rax,
        1 => ctx.rcx,
        2 => ctx.rdx,
        3 => ctx.rbx,
        4 => ctx.rsp,
        5 => ctx.rbp,
        6 => ctx.rsi,
        7 => ctx.rdi,
        8 => ctx.r8,
        9 => ctx.r9,
        10 => ctx.r10,
        11 => ctx.r11,
        12 => ctx.r12,
        13 => ctx.r13,
        14 => ctx.r14,
        _ => ctx.r15,
    }
}

fn set_reg(ctx: &mut X64Context, idx: usize, val: u64) {
    match idx & 15 {
        0 => ctx.rax = val,
        1 => ctx.rcx = val,
        2 => ctx.rdx = val,
        3 => ctx.rbx = val,
        4 => ctx.rsp = val,
        5 => ctx.rbp = val,
        6 => ctx.rsi = val,
        7 => ctx.rdi = val,
        8 => ctx.r8 = val,
        9 => ctx.r9 = val,
        10 => ctx.r10 = val,
        11 => ctx.r11 = val,
        12 => ctx.r12 = val,
        13 => ctx.r13 = val,
        14 => ctx.r14 = val,
        _ => ctx.r15 = val,
    }
}

fn op_size(long_op: bool, rex: u8) -> usize {
    if (rex & REX_W) != 0 {
        8
    } else if long_op {
        4
    } else {
        2
    }
}

#[derive(Clone, Copy)]
enum AluOp {
    Mov,
    Or,
    Xor,
}

fn apply_word_op(ctx: &mut X64Context, reg_idx: usize, src_val: u64, size: usize, op: AluOp) {
    let cur = get_reg(ctx, reg_idx);
    let next = match (size, op) {
        (8, AluOp::Mov) => src_val,
        (8, AluOp::Or) => cur | src_val,
        (8, AluOp::Xor) => cur ^ src_val,
        // Pada x86-64, operasi 32-bit me-zero-extend bit 32..63 register tujuan.
        (4, AluOp::Mov) => src_val & 0xFFFF_FFFF,
        (4, AluOp::Or) => (cur | src_val) & 0xFFFF_FFFF,
        (4, AluOp::Xor) => (cur ^ src_val) & 0xFFFF_FFFF,
        (2, AluOp::Mov) => (cur & !0xFFFF) | (src_val & 0xFFFF),
        (2, AluOp::Or) => (cur & !0xFFFF) | ((cur | src_val) & 0xFFFF),
        (2, AluOp::Xor) => (cur & !0xFFFF) | ((cur ^ src_val) & 0xFFFF),
        _ => cur,
    };
    set_reg(ctx, reg_idx, next);
}

fn apply_byte_op(ctx: &mut X64Context, reg_idx: usize, rex: u8, src_byte: u8, op: AluOp) {
    let (target_reg, shift) = if rex == 0 && (4..8).contains(&reg_idx) {
        (reg_idx - 4, 8u32)
    } else {
        (reg_idx, 0u32)
    };
    let cur = get_reg(ctx, target_reg);
    let old_b = u8::try_from((cur >> shift) & 0xFF).unwrap_or(0);
    let new_b = match op {
        AluOp::Mov => src_byte,
        AluOp::Or => old_b | src_byte,
        AluOp::Xor => old_b ^ src_byte,
    };
    let mask = !(0xFFu64 << shift);
    set_reg(ctx, target_reg, (cur & mask) | (u64::from(new_b) << shift));
}

unsafe fn read_kuser_bytes(ctx: &X64Context, offset: u64, size: usize) -> Option<u64> {
    let sz_u64 = u64::try_from(size).ok()?;
    if offset.checked_add(sz_u64)? > KUSER_PAGE_SIZE {
        return None;
    }
    crate::win32::kernel32::refresh_kuser_shared_data();
    let ptr = core::ptr::with_exposed_provenance::<u8>(
        USER_KUSER_SHARED_DATA.saturating_add(usize::try_from(offset).ok()?),
    );
    let mut val = 0u64;
    for i in 0..size {
        // SAFETY: `offset + size <= 4096` di dalam halaman `0x7FFE_0000`.
        let b = unsafe { ptr.add(i).read_volatile() };
        val |= u64::from(b) << (i * 8);
    }
    log_emu_hit(
        ctx.rip,
        u8::try_from(size).unwrap_or(0),
        KERNEL_KUSER_SHARED_DATA + offset,
        val,
        ctx.rbx,
        ctx.rcx,
        ctx.rdx,
    );
    Some(val)
}

/// decode_modrm_addr - Menghitung alamat efektif operand memori ModR/M+SIB+disp dan panjang byte tambahan.
unsafe fn decode_modrm_addr(
    ctx: &X64Context,
    modrm_ptr: *const u8,
    addl_instr_len: usize,
    long_addr: bool,
    rex: u8,
) -> (u64, usize, u8) {
    // SAFETY: `modrm_ptr` berada pada aliran kode valid di `ctx.rip`.
    let modrm = unsafe { modrm_ptr.read() };
    let mut len = 1usize;
    let mod_bits = modrm >> 6;
    let mut rm = usize::from(modrm & 7) | if (rex & REX_B) != 0 { 8 } else { 0 };
    if mod_bits == 3 {
        return (0, len, modrm);
    }
    let mut have_sib = false;
    let mut index: u64 = 0;
    let mut scale: u32 = 0;
    if (rm & 7) == 4 {
        // SAFETY: Byte SIB mengikuti ModR/M.
        let sib = unsafe { modrm_ptr.add(len).read() };
        len += 1;
        rm = usize::from(sib & 7) | if (rex & REX_B) != 0 { 8 } else { 0 };
        let idx_reg = usize::from((sib >> 3) & 7) | if (rex & REX_X) != 0 { 8 } else { 0 };
        scale = u32::from(sib >> 6);
        index = if idx_reg != 4 {
            get_reg(ctx, idx_reg)
        } else {
            0
        };
        if !long_addr {
            index &= 0xFFFF_FFFF;
        }
        have_sib = true;
    }
    let mut base = get_reg(ctx, rm);
    if !long_addr {
        base &= 0xFFFF_FFFF;
    }
    match mod_bits {
        0 => {
            if (rm & 7) == 5 {
                // SAFETY: disp32 mengikuti ModR/M atau SIB.
                let disp = unsafe { modrm_ptr.add(len).cast::<i32>().read_unaligned() };
                len += 4;
                if have_sib {
                    base = i64::from(disp).cast_unsigned();
                } else {
                    let next_rip = ctx
                        .rip
                        .wrapping_add(u64::try_from(addl_instr_len + len).unwrap_or(0));
                    base = next_rip.wrapping_add(i64::from(disp).cast_unsigned());
                    if !long_addr {
                        base &= 0xFFFF_FFFF;
                    }
                }
            }
        }
        1 => {
            // SAFETY: disp8 mengikuti ModR/M atau SIB.
            let disp = unsafe { modrm_ptr.add(len).cast::<i8>().read() };
            len += 1;
            base = base.wrapping_add(i64::from(disp).cast_unsigned());
        }
        2 => {
            // SAFETY: disp32 mengikuti ModR/M atau SIB.
            let disp = unsafe { modrm_ptr.add(len).cast::<i32>().read_unaligned() };
            len += 4;
            base = base.wrapping_add(i64::from(disp).cast_unsigned());
        }
        _ => {}
    }
    (base.wrapping_add(index.wrapping_shl(scale)), len, modrm)
}

extern "win64" fn fake_lstar_syscall() {}

/// try_emulate_kernel_instruction - Mengemulasi baca `KUSER_SHARED_DATA` kernel atau instruksi terprivilese x64.
///
/// # Context
/// 100% async-signal-safe (nol alokasi heap, nol lock).
pub fn try_emulate_kernel_instruction(ctx: &mut X64Context) -> bool {
    if ctx.rip < 0x1_0000 || ctx.rip >= crate::runtime::guest_va::GUEST_VA_MAX {
        return false;
    }
    let Ok(rip_addr) = usize::try_from(ctx.rip) else {
        return false;
    };
    let mut instr = core::ptr::with_exposed_provenance::<u8>(rip_addr);
    let mut prefix_len = 0usize;
    let mut long_op = true;
    let mut long_addr = true;
    let mut rex: u8 = 0;

    while prefix_len < 12 {
        // SAFETY: `instr` berada di kode executable guest `ctx.rip`.
        let b = unsafe { instr.read() };
        match b {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0xF0 | 0xF2 | 0xF3 => {}
            0x66 => long_op = !long_op,
            0x67 => long_addr = !long_addr,
            0x40..=0x4F => rex = b,
            _ => break,
        }
        // SAFETY: Memajukan pointer prefix <= 12 byte dalam instruksi aktif.
        instr = unsafe { instr.add(1) };
        prefix_len += 1;
    }

    // SAFETY: Membaca opcode utama instruksi yang memicu sinyal.
    let op0 = unsafe { instr.read() };
    match op0 {
        0x0F => {
            // SAFETY: Membaca byte kedua opcode `0F xx`.
            let op1 = unsafe { instr.add(1).read() };
            match op1 {
                0x20 => {
                    // mov r64, crX
                    // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                    let modrm = unsafe { instr.add(2).read() };
                    let cr = usize::from((modrm >> 3) & 7) | if (rex & REX_R) != 0 { 8 } else { 0 };
                    let rm = usize::from(modrm & 7) | if (rex & REX_B) != 0 { 8 } else { 0 };
                    let val = match cr {
                        0 => 0x8005_0033u64,
                        2 | 3 | 8 => 0u64,
                        4 => 0x20u64,
                        _ => return false,
                    };
                    set_reg(ctx, rm, val);
                    ctx.rip = ctx.rip.wrapping_add(u64::try_from(prefix_len + 3).unwrap_or(0));
                    true
                }
                0x22 => {
                    // mov crX, r64 (no-op)
                    ctx.rip = ctx.rip.wrapping_add(u64::try_from(prefix_len + 3).unwrap_or(0));
                    true
                }
                0x21 => {
                    // mov r64, drX
                    // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                    let modrm = unsafe { instr.add(2).read() };
                    let dr = usize::from((modrm >> 3) & 7) | if (rex & REX_R) != 0 { 8 } else { 0 };
                    let rm = usize::from(modrm & 7) | if (rex & REX_B) != 0 { 8 } else { 0 };
                    let val = match dr {
                        0..=3 => ctx.dr[dr],
                        4 | 6 => ctx.dr[4],
                        5 | 7 => 0x400,
                        _ => return false,
                    };
                    set_reg(ctx, rm, val);
                    ctx.rip = ctx.rip.wrapping_add(u64::try_from(prefix_len + 3).unwrap_or(0));
                    true
                }
                0x23 => {
                    // mov drX, r64
                    ctx.rip = ctx.rip.wrapping_add(u64::try_from(prefix_len + 3).unwrap_or(0));
                    true
                }
                0x32 => {
                    // rdmsr
                    let msr = u32::try_from(ctx.rcx & 0xFFFF_FFFF).unwrap_or(0);
                    match msr {
                        0xC000_0082 => {
                            let f = u64::try_from((fake_lstar_syscall as *const ()).addr()).unwrap_or(0);
                            ctx.rax = f & 0xFFFF_FFFF;
                            ctx.rdx = f >> 32;
                        }
                        0x4000_0000 | 0x4000_0001 | 0x4B56_4D00 => return false,
                        _ => {
                            ctx.rax = 0;
                            ctx.rdx = 0;
                        }
                    }
                    ctx.rip = ctx.rip.wrapping_add(u64::try_from(prefix_len + 2).unwrap_or(0));
                    true
                }
                0xB6 | 0xB7 => {
                    // movzx r, byte/word [mem]
                    // SAFETY: Kernel trap/driver emulation caller guarantees context and memory operand validity.
                    let (addr, modrm_len, modrm) = unsafe {
                        decode_modrm_addr(ctx, instr.add(2), prefix_len + 2, long_addr, rex)
                    };
                    let Some(off) = addr.checked_sub(KERNEL_KUSER_SHARED_DATA) else {
                        return false;
                    };
                    let src_sz = if op1 == 0xB7 { 2 } else { 1 };
                    // SAFETY: Caller verified KUSER_SHARED_DATA trap address and operand width.
                    let Some(val) = (unsafe { read_kuser_bytes(ctx, off, src_sz) }) else {
                        return false;
                    };
                    let reg_idx =
                        usize::from((modrm >> 3) & 7) | if (rex & REX_R) != 0 { 8 } else { 0 };
                    apply_word_op(ctx, reg_idx, val, op_size(long_op, rex), AluOp::Mov);
                    ctx.rip = ctx
                        .rip
                        .wrapping_add(u64::try_from(prefix_len + 2 + modrm_len).unwrap_or(0));
                    true
                }
                _ => false,
            }
        }
        0x8A | 0x8B | 0x0B | 0x33 => {
            // SAFETY: Kernel trap/driver emulation caller guarantees context and memory operand validity.
            let (addr, modrm_len, modrm) = unsafe {
                decode_modrm_addr(ctx, instr.add(1), prefix_len + 1, long_addr, rex)
            };
            let Some(off) = addr.checked_sub(KERNEL_KUSER_SHARED_DATA) else {
                return false;
            };
            let reg_idx = usize::from((modrm >> 3) & 7) | if (rex & REX_R) != 0 { 8 } else { 0 };
            if op0 == 0x8A {
                // SAFETY: Caller verified KUSER_SHARED_DATA trap address and operand width.
                let Some(val) = (unsafe { read_kuser_bytes(ctx, off, 1) }) else {
                    return false;
                };
                apply_byte_op(ctx, reg_idx, rex, u8::try_from(val & 0xFF).unwrap_or(0), AluOp::Mov);
            } else {
                let sz = op_size(long_op, rex);
                // SAFETY: Caller verified KUSER_SHARED_DATA trap address and operand width.
                let Some(val) = (unsafe { read_kuser_bytes(ctx, off, sz) }) else {
                    return false;
                };
                let alu = match op0 {
                    0x0B => AluOp::Or,
                    0x33 => AluOp::Xor,
                    _ => AluOp::Mov,
                };
                apply_word_op(ctx, reg_idx, val, sz, alu);
            }
            ctx.rip = ctx
                .rip
                .wrapping_add(u64::try_from(prefix_len + 1 + modrm_len).unwrap_or(0));
            true
        }
        0xA0 | 0xA1 => {
            let (addr, imm_len) = if long_addr {
                // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                (unsafe { instr.add(1).cast::<u64>().read_unaligned() }, 8usize)
            } else {
                (
                    // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
                    u64::from(unsafe { instr.add(1).cast::<u32>().read_unaligned() }),
                    4usize,
                )
            };
            let Some(off) = addr.checked_sub(KERNEL_KUSER_SHARED_DATA) else {
                return false;
            };
            if op0 == 0xA0 {
                // SAFETY: Caller verified KUSER_SHARED_DATA trap address and operand width.
                let Some(val) = (unsafe { read_kuser_bytes(ctx, off, 1) }) else {
                    return false;
                };
                apply_byte_op(ctx, 0, rex, u8::try_from(val & 0xFF).unwrap_or(0), AluOp::Mov);
            } else {
                let sz = op_size(long_op, rex);
                // SAFETY: Caller verified KUSER_SHARED_DATA trap address and operand width.
                let Some(val) = (unsafe { read_kuser_bytes(ctx, off, sz) }) else {
                    return false;
                };
                apply_word_op(ctx, 0, val, sz, AluOp::Mov);
            }
            ctx.rip = ctx
                .rip
                .wrapping_add(u64::try_from(prefix_len + 1 + imm_len).unwrap_or(0));
            true
        }
        0xFA | 0xFB => {
            // cli / sti
            ctx.rip = ctx.rip.wrapping_add(u64::try_from(prefix_len + 1).unwrap_or(0));
            true
        }
        _ => false,
    }
}
