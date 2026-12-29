// Copyright (c) budicuy by dolphin developer 2026
//! Unit test parser `UNWIND_INFO` dan evaluator stack unwind x64.

use portable_executable::{RelativeVirtualAddress, RuntimeFunction, VirtualAddress};

use super::*;

fn read_from_stack(base: u64, slots: &[u64], addr: u64) -> Option<u64> {
    let delta = addr.checked_sub(base)?;
    if !delta.is_multiple_of(8) {
        return None;
    }
    let idx = usize::try_from(delta / 8).ok()?;
    slots.get(idx).copied()
}

#[test]
fn unwind_frame_handles_push_nonvol_alloc_small_and_pops_return_address() {
    // Prolog: push rbp; push rbx; sub rsp, 0x20
    // Reverse order codes:
    //   ALLOC_SMALL info=3 => (3*8)+8 = 0x20
    //   PUSH_NONVOL rbx (3)
    //   PUSH_NONVOL rbp (5)
    let unwind_bytes: [u8; 10] = [
        0x01, 0x09, 0x03, 0x00, // header: v1, flags=0, prolog=9, codes=3, frame=0
        0x09, 0x32, // ALLOC_SMALL (op=2, info=3 => 0x20)
        0x05, 0x30, // PUSH_NONVOL rbx (op=0, info=3)
        0x04, 0x50, // PUSH_NONVOL rbp (op=0, info=5)
    ];

    let base = 0x1000u64;
    // Stack slots (8 bytes each): [0..3]=locals(0x20), [4]=saved rbx, [5]=saved rbp, [6]=ret_addr
    let stack: [u64; 7] = [0, 0, 0, 0, 0xBBBB_1111, 0xCCCC_2222, 0x1_4000_2050];
    let mut ctx = X64Context {
        rsp: base,
        rip: 0x1_4000_1020,
        ..X64Context::default()
    };

    let result = unwind_frame(
        &unwind_bytes,
        |addr| read_from_stack(base, &stack, addr),
        &mut ctx,
    );
    let (establisher, chained) = match result {
        Ok(pair) => pair,
        Err(err) => panic!("expected unwind_frame success, got {err:?}"),
    };

    assert_eq!(chained, None);
    assert_eq!(establisher, VirtualAddress::new(base));
    assert_eq!(ctx.rbx, 0xBBBB_1111);
    assert_eq!(ctx.rbp, 0xCCCC_2222);
    assert_eq!(ctx.rsp, base + 0x38);
    assert_eq!(ctx.rip, 0x1_4000_2050);
}

#[test]
fn unwind_frame_handles_alloc_large_info_zero_and_one_plus_save_nonvol_and_xmm() {
    // Case A: ALLOC_LARGE info=0 (slot * 8 = 0x20 * 8 = 0x100), SAVE_NONVOL rsi (6) at slot 1 (0x08),
    // SAVE_XMM128 (skip 2 slots).
    let bytes_a: [u8; 18] = [
        0x01, 0x14, 0x06, 0x00, // v1, codes=6
        0x14, 0x08, 0x02, 0x00, // SAVE_XMM128 (2 slots)
        0x10, 0x64, 0x01, 0x00, // SAVE_NONVOL rsi (op=4, info=6), offset=1*8=0x08 (2 slots)
        0x08, 0x01, 0x20, 0x00, // ALLOC_LARGE info=0, 0x20*8 = 0x100 (2 slots)
        0x00, 0x00, // trailing padding
    ];
    let base_a = 0x2000u64;
    let mut stack_a = [0u64; 34];
    stack_a[1] = 0x5566_7788; // saved rsi at base_a + 8
    stack_a[32] = 0x1_4000_9999; // ret_addr at base_a + 0x100
    let mut ctx_a = X64Context {
        rsp: base_a,
        ..X64Context::default()
    };
    let (_, chained_a) = match unwind_frame(
        &bytes_a,
        |addr| read_from_stack(base_a, &stack_a, addr),
        &mut ctx_a,
    ) {
        Ok(pair) => pair,
        Err(err) => panic!("expected case A unwind success: {err:?}"),
    };
    assert_eq!(chained_a, None);
    assert_eq!(ctx_a.rsi, 0x5566_7788);
    assert_eq!(ctx_a.rsp, base_a + 0x108);
    assert_eq!(ctx_a.rip, 0x1_4000_9999);

    // Case B: ALLOC_LARGE info=1 (32-bit unscaled size = 0x120) + SET_FPREG (rbp, frame_offset=1 => 16).
    let bytes_b: [u8; 12] = [
        0x01, 0x0C, 0x04, 0x15, // v1, codes=4, frame_reg=5 (rbp), frame_offset=1 (16)
        0x0C, 0x03, // SET_FPREG (1 slot)
        0x08, 0x11, 0x20, 0x01, 0x00, 0x00, // ALLOC_LARGE info=1, size=0x0000_0120 (3 slots)
    ];
    let base_b = 0x3000u64;
    let mut stack_b = [0u64; 37];
    stack_b[36] = 0x1_4000_AAAA; // ret_addr at base_b + 0x120
    let mut ctx_b = X64Context {
        rsp: 0x2800, // simulasikan dynamic alloca
        rbp: base_b + 16,
        ..X64Context::default()
    };
    let (_, chained_b) = match unwind_frame(
        &bytes_b,
        |addr| read_from_stack(base_b, &stack_b, addr),
        &mut ctx_b,
    ) {
        Ok(pair) => pair,
        Err(err) => panic!("expected case B unwind success: {err:?}"),
    };
    assert_eq!(chained_b, None);
    assert_eq!(ctx_b.rsp, base_b + 0x128);
    assert_eq!(ctx_b.rip, 0x1_4000_AAAA);
}

#[test]
fn unwind_frame_returns_chained_runtime_function_when_chaininfo_set() {
    // flags = UNW_FLAG_CHAININFO (0x04) => version_and_flags = 1 | (0x04 << 3) = 0x21
    // count_of_codes = 1 => padded to 2 slots (4 bytes) before 12-byte RuntimeFunction.
    let mut bytes = [0u8; 20];
    bytes[0] = 0x21;
    bytes[1] = 0x04;
    bytes[2] = 0x01;
    bytes[3] = 0x00;
    bytes[4] = 0x04; // ALLOC_SMALL info=1 => 0x10
    bytes[5] = 0x12;
    bytes[6] = 0x00; // padding slot
    bytes[7] = 0x00;
    bytes[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&0x1080u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&0x2040u32.to_le_bytes());

    let mut ctx = X64Context {
        rsp: 0x4000,
        rip: 0x1_4000_1050,
        ..X64Context::default()
    };
    let (establisher, chained) = match unwind_frame(&bytes, |_| None, &mut ctx) {
        Ok(pair) => pair,
        Err(err) => panic!("expected chained unwind success: {err:?}"),
    };
    assert_eq!(establisher, VirtualAddress::new(0x4000));
    assert_eq!(ctx.rsp, 0x4010);
    // Return address belum di-pop sampai chain selesai.
    assert_eq!(ctx.rip, 0x1_4000_1050);
    assert_eq!(
        chained,
        Some(RuntimeFunction {
            begin_address: RelativeVirtualAddress::new(0x1000),
            end_address: RelativeVirtualAddress::new(0x1080),
            unwind_data: RelativeVirtualAddress::new(0x2040),
        })
    );
}

#[test]
fn unwind_frame_rejects_truncated_info_bad_version_and_failed_stack_read() {
    let mut ctx = X64Context {
        rsp: 0x5000,
        ..X64Context::default()
    };
    assert_eq!(parse_unwind_header(&[0x01, 0x00]), Err(UnwindError::TruncatedInfo));
    assert_eq!(
        parse_unwind_header(&[0x03, 0x00, 0x00, 0x00]),
        Err(UnwindError::UnsupportedVersion(3))
    );
    // Header menyatakan 2 kode tetapi slice hanya 4 byte.
    assert_eq!(
        unwind_frame(&[0x01, 0x00, 0x02, 0x00], |_| None, &mut ctx),
        Err(UnwindError::TruncatedInfo)
    );
    // Header valid dengan 0 kode, tetapi stack_reader gagal membaca return address.
    assert_eq!(
        unwind_frame(&[0x01, 0x00, 0x00, 0x00], |_| None, &mut ctx),
        Err(UnwindError::StackReadFailed)
    );
    // Opcode tidak dikenal (0x07).
    assert_eq!(
        unwind_frame(&[0x01, 0x02, 0x01, 0x00, 0x02, 0x07], |_| None, &mut ctx),
        Err(UnwindError::UnsupportedOpcode(7))
    );
}

#[test]
fn unwind_frame_at_offset_skips_codes_beyond_prolog_offset() {
    // Prolog: push rbp (end@1); push rbx (end@2); sub rsp, 0x20 (end@6)
    let unwind_bytes: [u8; 10] = [
        0x01, 0x06, 0x03, 0x00,
        0x06, 0x32, // ALLOC_SMALL 0x20 at code_offset=6
        0x02, 0x30, // PUSH_NONVOL rbx at code_offset=2
        0x01, 0x50, // PUSH_NONVOL rbp at code_offset=1
    ];
    let base = 0x6000u64;
    // Berhenti di offset 2: `sub rsp, 0x20` belum berjalan, jadi stack hanya punya rbx, rbp, ret_addr.
    let stack: [u64; 3] = [0x1111_AAAA, 0x2222_BBBB, 0x1_4000_7777];
    let mut ctx = X64Context {
        rsp: base,
        rip: 0x1_4000_1002,
        ..X64Context::default()
    };
    let (_, chained) = match unwind_frame_at_offset(
        &unwind_bytes,
        Some(2),
        |addr| read_from_stack(base, &stack, addr),
        &mut ctx,
    ) {
        Ok(pair) => pair,
        Err(err) => panic!("expected partial prolog unwind success: {err:?}"),
    };
    assert_eq!(chained, None);
    assert_eq!(ctx.rbx, 0x1111_AAAA);
    assert_eq!(ctx.rbp, 0x2222_BBBB);
    assert_eq!(ctx.rsp, base + 24);
    assert_eq!(ctx.rip, 0x1_4000_7777);
}

#[test]
fn parse_unwind_handler_extracts_ehandler_uhandler_and_skips_chaininfo() {
    // count_of_codes = 1 (ganjil) => padding 2 byte sebelum RVA handler di offset 8.
    let mut bytes = [0u8; 16];
    bytes[0] = 0x01 | (UNW_FLAG_EHANDLER << 3);
    bytes[1] = 0x04;
    bytes[2] = 0x01;
    bytes[3] = 0x00;
    bytes[4] = 0x04;
    bytes[5] = 0x12;
    bytes[8..12].copy_from_slice(&0x0000_4560u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let parsed = parse_unwind_handler(&bytes);
    assert_eq!(
        parsed,
        Ok(Some(UnwindHandlerInfo {
            kind: UnwindHandlerKind::ExceptionOnly,
            handler_rva: RelativeVirtualAddress::new(0x0000_4560),
            handler_data_offset: 12,
        }))
    );

    bytes[0] = 0x01 | (UNW_FLAG_UHANDLER << 3);
    assert_eq!(
        parse_unwind_handler(&bytes),
        Ok(Some(UnwindHandlerInfo {
            kind: UnwindHandlerKind::UnwindOnly,
            handler_rva: RelativeVirtualAddress::new(0x0000_4560),
            handler_data_offset: 12,
        }))
    );

    bytes[0] = 0x01 | ((UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) << 3);
    assert_eq!(
        parse_unwind_handler(&bytes),
        Ok(Some(UnwindHandlerInfo {
            kind: UnwindHandlerKind::Both,
            handler_rva: RelativeVirtualAddress::new(0x0000_4560),
            handler_data_offset: 12,
        }))
    );

    bytes[0] = 0x01;
    assert_eq!(parse_unwind_handler(&bytes), Ok(None));

    bytes[0] = 0x01 | (UNW_FLAG_CHAININFO << 3);
    assert_eq!(parse_unwind_handler(&bytes), Ok(None));

    bytes[0] = 0x01 | (UNW_FLAG_EHANDLER << 3);
    assert_eq!(
        parse_unwind_handler(&bytes[..10]),
        Err(UnwindError::TruncatedInfo)
    );
}

#[test]
fn unwind_epilog_opcode_version_two_skips_slots_and_unwinds_caller() {
    // UNWIND_INFO versi 2 dengan 2 slot UWOP_EPILOG (kode 6) + 1 UWOP_ALLOC_SMALL (32 byte).
    let unwind_info: [u8; 10] = [
        0x02, // version=2, flags=0
        0x08, // size_of_prolog=8
        0x03, // count_of_codes=3
        0x00, // frame_register=0
        0x04, 0x06, // UWOP_EPILOG (size=4, flags=0)
        0x10, 0x06, // UWOP_EPILOG (offset=0x10)
        0x04, 0x32, // UWOP_ALLOC_SMALL (info=3 => (3+1)*8 = 32 byte)
    ];
    let mut ctx = X64Context {
        rip: 0x1_4000_1020,
        rsp: 0x7000_1000,
        ..X64Context::default()
    };
    let expected_ret = 0x1_4000_9999u64;
    let res = unwind_frame_at_offset(
        &unwind_info,
        None,
        |addr| {
            if addr == 0x7000_1020 {
                Some(expected_ret)
            } else {
                None
            }
        },
        &mut ctx,
    );
    assert_eq!(res, Ok((VirtualAddress::new(0x7000_1000), None)));
    assert_eq!(ctx.rip, expected_ret);
    assert_eq!(ctx.rsp, 0x7000_1028);
}
