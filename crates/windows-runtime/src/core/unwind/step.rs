// Copyright (c) budicuy by dolphin developer 2026
//! Evaluator langkah unwind stack x64 berdasarkan tabel `UNWIND_CODE`.

use portable_executable::{RelativeVirtualAddress, RuntimeFunction, VirtualAddress};

use super::parser::{parse_unwind_header, read_u32_le_at};
use super::{UNW_FLAG_CHAININFO, UnwindCode, UnwindError, UnwindOp, X64Context};

fn read_u16_slot(codes_bytes: &[u8], slot_index: usize) -> Result<u16, UnwindError> {
    let offset = slot_index
        .checked_mul(2)
        .ok_or(UnwindError::TruncatedInfo)?;
    let end = offset.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
    let raw = codes_bytes
        .get(offset..end)
        .ok_or(UnwindError::TruncatedInfo)?;
    let arr: [u8; 2] = raw.try_into().map_err(|_| UnwindError::TruncatedInfo)?;
    Ok(u16::from_le_bytes(arr))
}


fn read_register(context: &X64Context, reg_index: u8) -> Result<u64, UnwindError> {
    match reg_index {
        0 => Ok(context.rax),
        1 => Ok(context.rcx),
        2 => Ok(context.rdx),
        3 => Ok(context.rbx),
        4 => Ok(context.rsp),
        5 => Ok(context.rbp),
        6 => Ok(context.rsi),
        7 => Ok(context.rdi),
        8 => Ok(context.r8),
        9 => Ok(context.r9),
        10 => Ok(context.r10),
        11 => Ok(context.r11),
        12 => Ok(context.r12),
        13 => Ok(context.r13),
        14 => Ok(context.r14),
        15 => Ok(context.r15),
        other => Err(UnwindError::UnsupportedOpcode(other)),
    }
}

fn write_register(
    context: &mut X64Context,
    reg_index: u8,
    value: u64,
) -> Result<(), UnwindError> {
    match reg_index {
        0 => context.rax = value,
        1 => context.rcx = value,
        2 => context.rdx = value,
        3 => context.rbx = value,
        4 => context.rsp = value,
        5 => context.rbp = value,
        6 => context.rsi = value,
        7 => context.rdi = value,
        8 => context.r8 = value,
        9 => context.r9 = value,
        10 => context.r10 = value,
        11 => context.r11 = value,
        12 => context.r12 = value,
        13 => context.r13 = value,
        14 => context.r14 = value,
        15 => context.r15 = value,
        other => return Err(UnwindError::UnsupportedOpcode(other)),
    }
    Ok(())
}

/// unwind_frame - Menerapkan satu blok `UNWIND_INFO` terhadap `X64ContextSubset`.
///
/// # Parameters
/// - `unwind_bytes`: Slice yang dimulai di awal `UNWIND_INFO` (minimal sampai akhir `chaininfo`).
/// - `stack_reader`: Closure pembaca `u64` dari alamat stack guest; `None` bila gagal.
/// - `context`: Snapshot register yang akan dimodifikasi mundur satu frame.
///
/// # Returns
/// Pasangan `(establisher_frame, chained_function)`. Jika `UNW_FLAG_CHAININFO` aktif,
/// return address **belum** di-pop dan `chained_function` berisi `Some(RuntimeFunction)`
/// agar pemanggil melanjutkan evaluasi pada rantai berikutnya (maksimal `MAX_UNWIND_CHAIN_DEPTH`).
///
/// # Errors
/// Mengembalikan `UnwindError` jika data terpotong, versi/opcode tidak didukung,
/// kalkulasi alamat overflow, atau `stack_reader` gagal.
///
/// # Context
/// Fungsi `no_std` murni dan aman dijalankan penuh di bawah Miri.
pub fn unwind_frame(
    unwind_bytes: &[u8],
    stack_reader: impl Fn(u64) -> Option<u64>,
    context: &mut X64Context,
) -> Result<(VirtualAddress, Option<RuntimeFunction>), UnwindError> {
    unwind_frame_at_offset(unwind_bytes, None, stack_reader, context)
}

fn find_set_fpreg_offset(codes_bytes: &[u8], code_count: usize) -> Result<Option<u8>, UnwindError> {
    let mut index = 0usize;
    while index < code_count {
        let slot_off = index.checked_mul(2).ok_or(UnwindError::TruncatedInfo)?;
        let raw_code = codes_bytes
            .get(slot_off..slot_off.checked_add(2).ok_or(UnwindError::TruncatedInfo)?)
            .ok_or(UnwindError::TruncatedInfo)?;
        let code = UnwindCode {
            code_offset: raw_code[0],
            unwind_op_and_info: raw_code[1],
        };
        let step = match code.op() {
            UnwindOp::SetFrameReg => return Ok(Some(code.code_offset)),
            UnwindOp::PushNonVol | UnwindOp::AllocSmall | UnwindOp::Epilog | UnwindOp::PushMachFrame => 1usize,
            UnwindOp::SaveNonVol | UnwindOp::SaveXmm128 => 2usize,
            UnwindOp::SaveNonVolFar | UnwindOp::SaveXmm128Far => 3usize,
            UnwindOp::AllocLarge => {
                if code.op_info() == 0 {
                    2usize
                } else if code.op_info() == 1 {
                    3usize
                } else {
                    return Err(UnwindError::UnsupportedOpcode(1));
                }
            }
            UnwindOp::Unknown(other) => return Err(UnwindError::UnsupportedOpcode(other)),
        };
        index = index.checked_add(step).ok_or(UnwindError::TruncatedInfo)?;
    }
    Ok(None)
}

/// unwind_frame_at_offset - Menerapkan `UNWIND_INFO` dengan penyaringan offset prolog opsional.
///
/// # Parameters
/// - `unwind_bytes`: Slice mulai dari awal `UNWIND_INFO`.
/// - `prolog_offset`: `Some(offset)` bila `control_pc` berada di dalam prolog (`< size_of_prolog`);
///   kode unwind dengan `code_offset > offset` dilewati. `None` menjalankan seluruh kode.
/// - `stack_reader`: Closure pembaca `u64` dari stack guest.
/// - `context`: Snapshot register yang dimodifikasi mundur satu frame.
///
/// # Returns
/// Pasangan `(establisher_frame, chained_function)`.
///
/// # Errors
/// Mengembalikan `UnwindError` jika data terpotong, versi/opcode tidak didukung, atau stack gagal dibaca.
///
/// # Context
/// Fungsi `no_std` murni dan aman dijalankan penuh di bawah Miri.
pub fn unwind_frame_at_offset(
    unwind_bytes: &[u8],
    prolog_offset: Option<u8>,
    stack_reader: impl Fn(u64) -> Option<u64>,
    context: &mut X64Context,
) -> Result<(VirtualAddress, Option<RuntimeFunction>), UnwindError> {
    let header = parse_unwind_header(unwind_bytes)?;
    let code_count = usize::from(header.count_of_codes);
    let codes_byte_len = code_count
        .checked_mul(2)
        .ok_or(UnwindError::TruncatedInfo)?;
    let codes_end = 4usize
        .checked_add(codes_byte_len)
        .ok_or(UnwindError::TruncatedInfo)?;
    let codes_bytes = unwind_bytes
        .get(4..codes_end)
        .ok_or(UnwindError::TruncatedInfo)?;

    let set_fpreg_off = find_set_fpreg_offset(codes_bytes, code_count)?;
    let frame_reg_active = header.frame_register() != 0
        && match prolog_offset {
            None => true,
            Some(pc_off) => set_fpreg_off.is_some_and(|fp_off| fp_off <= pc_off),
        };
    let frame_base = if frame_reg_active {
        let reg_val = read_register(context, header.frame_register())?;
        reg_val
            .checked_sub(header.frame_offset())
            .ok_or(UnwindError::StackReadFailed)?
    } else {
        context.rsp
    };

    let mut index = 0usize;
    let mut mach_frame_seen = false;
    while index < code_count {
        let slot_off = index.checked_mul(2).ok_or(UnwindError::TruncatedInfo)?;
        let raw_code = codes_bytes
            .get(slot_off..slot_off.checked_add(2).ok_or(UnwindError::TruncatedInfo)?)
            .ok_or(UnwindError::TruncatedInfo)?;
        let code = UnwindCode {
            code_offset: raw_code[0],
            unwind_op_and_info: raw_code[1],
        };
        let info = code.op_info();
        let should_apply = match prolog_offset {
            None => true,
            Some(pc_off) => code.code_offset <= pc_off,
        };
        match code.op() {
            UnwindOp::PushNonVol => {
                if should_apply {
                    let value = stack_reader(context.rsp).ok_or(UnwindError::StackReadFailed)?;
                    write_register(context, info, value)?;
                    context.rsp = context
                        .rsp
                        .checked_add(8)
                        .ok_or(UnwindError::StackReadFailed)?;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::AllocLarge => {
                if info == 0 {
                    let scaled = u64::from(read_u16_slot(
                        codes_bytes,
                        index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                    )?);
                    if should_apply {
                        let delta = scaled.checked_mul(8).ok_or(UnwindError::StackReadFailed)?;
                        context.rsp = context
                            .rsp
                            .checked_add(delta)
                            .ok_or(UnwindError::StackReadFailed)?;
                    }
                    index = index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
                } else if info == 1 {
                    let low = u64::from(read_u16_slot(
                        codes_bytes,
                        index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                    )?);
                    let high = u64::from(read_u16_slot(
                        codes_bytes,
                        index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?,
                    )?);
                    if should_apply {
                        let delta = low | (high << 16);
                        context.rsp = context
                            .rsp
                            .checked_add(delta)
                            .ok_or(UnwindError::StackReadFailed)?;
                    }
                    index = index.checked_add(3).ok_or(UnwindError::TruncatedInfo)?;
                } else {
                    return Err(UnwindError::UnsupportedOpcode(1));
                }
            }
            UnwindOp::AllocSmall => {
                if should_apply {
                    let delta = u64::from(info)
                        .checked_mul(8)
                        .and_then(|v| v.checked_add(8))
                        .ok_or(UnwindError::StackReadFailed)?;
                    context.rsp = context
                        .rsp
                        .checked_add(delta)
                        .ok_or(UnwindError::StackReadFailed)?;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SetFrameReg => {
                if should_apply && header.frame_register() != 0 {
                    let reg_val = read_register(context, header.frame_register())?;
                    context.rsp = reg_val
                        .checked_sub(header.frame_offset())
                        .ok_or(UnwindError::StackReadFailed)?;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveNonVol => {
                let scaled = u64::from(read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?);
                if should_apply {
                    let addr = scaled
                        .checked_mul(8)
                        .and_then(|off| frame_base.checked_add(off))
                        .ok_or(UnwindError::StackReadFailed)?;
                    let value = stack_reader(addr).ok_or(UnwindError::StackReadFailed)?;
                    write_register(context, info, value)?;
                }
                index = index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveNonVolFar => {
                let low = u64::from(read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?);
                let high = u64::from(read_u16_slot(
                    codes_bytes,
                    index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?,
                )?);
                if should_apply {
                    let addr = frame_base
                        .checked_add(low | (high << 16))
                        .ok_or(UnwindError::StackReadFailed)?;
                    let value = stack_reader(addr).ok_or(UnwindError::StackReadFailed)?;
                    write_register(context, info, value)?;
                }
                index = index.checked_add(3).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::Epilog => {
                // `UWOP_EPILOG` versi 2 memakai 1 slot metadata epilog tanpa efek pada frame prolog.
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveXmm128 => {
                let _ = read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?;
                index = index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::SaveXmm128Far => {
                let _ = read_u16_slot(
                    codes_bytes,
                    index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?,
                )?;
                let _ = read_u16_slot(
                    codes_bytes,
                    index.checked_add(2).ok_or(UnwindError::TruncatedInfo)?,
                )?;
                index = index.checked_add(3).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::PushMachFrame => {
                if should_apply {
                    let base = if info == 1 {
                        context
                            .rsp
                            .checked_add(8)
                            .ok_or(UnwindError::StackReadFailed)?
                    } else {
                        context.rsp
                    };
                    let saved_rip = stack_reader(base).ok_or(UnwindError::StackReadFailed)?;
                    let saved_rsp = stack_reader(
                        base.checked_add(24).ok_or(UnwindError::StackReadFailed)?,
                    )
                    .ok_or(UnwindError::StackReadFailed)?;
                    context.rip = saved_rip;
                    context.rsp = saved_rsp;
                    mach_frame_seen = true;
                }
                index = index.checked_add(1).ok_or(UnwindError::TruncatedInfo)?;
            }
            UnwindOp::Unknown(other) => {
                return Err(UnwindError::UnsupportedOpcode(other));
            }
        }
    }

    if (header.flags() & UNW_FLAG_CHAININFO) != 0 {
        let aligned_codes = code_count
            .checked_add(1)
            .ok_or(UnwindError::TruncatedInfo)?
            & !1usize;
        let chain_offset = 4usize
            .checked_add(
                aligned_codes
                    .checked_mul(2)
                    .ok_or(UnwindError::TruncatedInfo)?,
            )
            .ok_or(UnwindError::TruncatedInfo)?;
        let begin = RelativeVirtualAddress::new(read_u32_le_at(unwind_bytes, chain_offset)?);
        let end = RelativeVirtualAddress::new(read_u32_le_at(
            unwind_bytes,
            chain_offset
                .checked_add(4)
                .ok_or(UnwindError::TruncatedInfo)?,
        )?);
        let unwind = RelativeVirtualAddress::new(read_u32_le_at(
            unwind_bytes,
            chain_offset
                .checked_add(8)
                .ok_or(UnwindError::TruncatedInfo)?,
        )?);
        return Ok((
            VirtualAddress::new(frame_base),
            Some(RuntimeFunction {
                begin_address: begin,
                end_address: end,
                unwind_data: unwind,
            }),
        ));
    }

    if !mach_frame_seen {
        let return_address = stack_reader(context.rsp).ok_or(UnwindError::StackReadFailed)?;
        context.rsp = context
            .rsp
            .checked_add(8)
            .ok_or(UnwindError::StackReadFailed)?;
        context.rip = return_address;
    }

    Ok((VirtualAddress::new(frame_base), None))
}

