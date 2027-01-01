// Copyright (c) budicuy by dolphin developer 2026
//! SEH/Unwind x64: `RtlLookupFunctionEntry`, `RtlVirtualUnwind`, `RtlUnwindEx`, `RaiseException`, dan VEH.

use portable_executable::{RuntimeFunction, VirtualAddress};
use windows_runtime::core::nt_types::{
    ModuleHandle,
    Win32Error,
};
pub(super) use windows_runtime::core::unwind::{
    CONTEXT_FULL, DispatcherContext, MAX_UNWIND_CHAIN_DEPTH, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER,
    UnwindHandlerKind, X64Context, parse_unwind_handler, parse_unwind_header,
    unwind_frame_at_offset,
};

use super::*;
pub(super) use crate::platform::seh_host::{
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_MAXIMUM_PARAMETERS, ExceptionPointers, ExceptionRecord,
    VectoredExceptionHandlerFn, VectoredHandlerOrder, dispatch_vectored_handlers,
};
use crate::platform::syscall::{
    FileDescriptor, sys_exit_group, sys_write,
};
use crate::runtime::thread::ThreadContext;

// --- Wave 1C Handlers: SEH / Unwind x64 Ramping ---

pub(super) extern "win64" fn win64_rtl_lookup_function_entry(
    control_pc: u64,
    image_base_out: *mut u64,
    _history_table: *mut u8,
) -> *const RuntimeFunction {
    let found = with_runtime(|state| {
        state
            .module_loader
            .lookup_runtime_function_ptr(VirtualAddress::new(control_pc))
    })
    .flatten();
    let result = match found {
        Some((ptr, base)) => {
            if !image_base_out.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `image_base_out` writable bila non-null.
                unsafe { image_base_out.write(base.0) };
            }
            ptr
        }
        None => {
            if !image_base_out.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `image_base_out` writable bila non-null.
                unsafe { image_base_out.write(0) };
            }
            core::ptr::null()
        }
    };
    trace_named_call(
        "kernel32.dll",
        "RtlLookupFunctionEntry",
        u64::try_from(result.addr()).unwrap_or(0),
    );
    result
}

pub(super) fn read_guest_stack_u64_in_bounds(address: u64, stack_limit: u64, stack_base: u64) -> Option<u64> {
    if !address.is_multiple_of(8) || address < stack_limit {
        return None;
    }
    let end = address.checked_add(8)?;
    if end > stack_base {
        return None;
    }
    let addr_usize = usize::try_from(address).ok()?;
    let ptr = core::ptr::with_exposed_provenance::<u64>(addr_usize);
    // SAFETY: `address..address+8` berada di dalam rentang `[stack_limit, stack_base]` thread aktif
    // dan sudah diselaraskan 8-byte.
    Some(unsafe { core::ptr::read_unaligned(ptr) })
}

pub(crate) fn read_guest_stack_u64(address: u64) -> Option<u64> {
    let (stack_limit, stack_base) = with_current_thread(|ctx| ctx.stack_bounds())?;
    if let Some(v) = read_guest_stack_u64_in_bounds(address, stack_limit, stack_base) {
        return Some(v);
    }
    let (alt_limit, alt_base) = with_current_thread(|ctx| ctx.alt_stack_bounds()).flatten()?;
    read_guest_stack_u64_in_bounds(address, alt_limit, alt_base)
}

pub(super) const EXCEPTION_UNWINDING: u32 = 0x0000_0002;
pub(super) const EXCEPTION_TARGET_UNWIND: u32 = 0x0000_0020;
pub(super) const EXCEPTION_DISPOSITION_CONTINUE_EXECUTION: u32 = 0;
pub(super) const STATUS_UNWIND: u32 = 0xC000_0027;
pub(super) const MAX_SEH_WALK_FRAMES: usize = 512;

pub(super) type LanguageHandlerFn = extern "win64" fn(
    *mut ExceptionRecord,
    u64,
    *mut X64Context,
    *mut DispatcherContext,
) -> u32;

pub(super) fn handler_kind_matches(kind: UnwindHandlerKind, handler_type: u32) -> bool {
    let want_e = (handler_type & u32::from(UNW_FLAG_EHANDLER)) != 0;
    let want_u = (handler_type & u32::from(UNW_FLAG_UHANDLER)) != 0;
    match kind {
        UnwindHandlerKind::Both => want_e || want_u,
        UnwindHandlerKind::ExceptionOnly => want_e,
        UnwindHandlerKind::UnwindOnly => want_u,
    }
}

pub(crate) extern "win64" fn win64_rtl_virtual_unwind(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: *const RuntimeFunction,
    context_record: *mut X64Context,
    handler_data: *mut u64,
    establisher_frame: *mut u64,
    _context_pointers: *mut u8,
) -> u64 {
    if image_base == 0 || function_entry.is_null() || context_record.is_null() {
        trace_named_call("kernel32.dll", "RtlVirtualUnwind", 0);
        return 0;
    }
    if !handler_data.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `handler_data` writable bila non-null.
        unsafe { handler_data.write(0) };
    }
    // SAFETY: `function_entry` sudah dicek non-null dan menunjuk `RUNTIME_FUNCTION` valid.
    let mut current_rf = unsafe { core::ptr::read_unaligned(function_entry) };
    // SAFETY: `context_record` sudah dicek non-null dan menunjuk `X64Context` eksklusif.
    let context = unsafe { &mut *context_record };
    let saved_context = *context;
    let mut final_establisher: Option<u64> = None;
    let mut matched_handler: u64 = 0;
    let mut matched_handler_data: u64 = 0;
    let mut reached_terminal = false;

    for depth in 0..MAX_UNWIND_CHAIN_DEPTH {
        let region = with_runtime(|state| {
            state
                .module_loader
                .unwind_region_for_rva(ModuleHandle(image_base), current_rf.unwind_data)
        })
        .flatten();
        let Some((ptr, len)) = region else {
            break;
        };
        // SAFETY: `ptr..ptr+len` berada di dalam section readable modul yang sudah dipetakan.
        let unwind_bytes = unsafe { core::slice::from_raw_parts(ptr.as_ptr(), len) };
        if depth == 0
            && let Ok(Some(handler_info)) = parse_unwind_handler(unwind_bytes)
            && handler_kind_matches(handler_info.kind, handler_type)
            && let Some(h_va) = image_base.checked_add(u64::from(handler_info.handler_rva.as_u32()))
        {
            let data_off_u64 = u64::try_from(handler_info.handler_data_offset).unwrap_or(0);
            let data_va = image_base
                .checked_add(u64::from(current_rf.unwind_data.as_u32()))
                .and_then(|info_va| info_va.checked_add(data_off_u64))
                .unwrap_or(0);
            matched_handler = h_va;
            matched_handler_data = data_va;
        }
        let prolog_offset = if depth == 0 {
            let fn_start = image_base.checked_add(u64::from(current_rf.begin_address.as_u32()));
            match (fn_start, parse_unwind_header(unwind_bytes)) {
                (Some(start), Ok(header)) => control_pc
                    .checked_sub(start)
                    .filter(|&delta| delta < u64::from(header.size_of_prolog))
                    .and_then(|delta| u8::try_from(delta).ok()),
                _ => None,
            }
        } else {
            None
        };
        match unwind_frame_at_offset(unwind_bytes, prolog_offset, read_guest_stack_u64, context) {
            Ok((est, Some(chained))) => {
                if final_establisher.is_none() {
                    final_establisher = Some(est.as_u64());
                }
                current_rf = chained;
            }
            Ok((est, None)) => {
                let frame_out = final_establisher.unwrap_or(est.as_u64());
                if !establisher_frame.is_null() {
                    // SAFETY: Pemanggil Win64 menjamin `establisher_frame` writable bila non-null.
                    unsafe { establisher_frame.write(frame_out) };
                }
                reached_terminal = true;
                break;
            }
            Err(_) => break,
        }
    }

    if !reached_terminal {
        *context = saved_context;
        if !establisher_frame.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `establisher_frame` writable bila non-null.
            unsafe { establisher_frame.write(0) };
        }
        matched_handler = 0;
    } else if matched_handler != 0 && !handler_data.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `handler_data` writable bila non-null.
        unsafe { handler_data.write(matched_handler_data) };
    }

    trace_named_call("kernel32.dll", "RtlVirtualUnwind", matched_handler);
    matched_handler
}

#[unsafe(naked)]
pub(crate) extern "win64" fn win64_rtl_capture_context(context_record: *mut X64Context) {
    // Menyimpan register integer, kontrol, dan XMM0..XMM15 sesuai layout 1232B `X64Context`.
    core::arch::naked_asm!(
        "test rcx, rcx",
        "jz 2f",
        "mov dword ptr [rcx + 0x30], {ctx_full}",
        "mov [rcx + 0x78], rax",
        "mov [rcx + 0x80], rcx",
        "mov [rcx + 0x88], rdx",
        "mov [rcx + 0x90], rbx",
        "lea rax, [rsp + 8]",
        "mov [rcx + 0x98], rax",
        "mov [rcx + 0xA0], rbp",
        "mov [rcx + 0xA8], rsi",
        "mov [rcx + 0xB0], rdi",
        "mov [rcx + 0xB8], r8",
        "mov [rcx + 0xC0], r9",
        "mov [rcx + 0xC8], r10",
        "mov [rcx + 0xD0], r11",
        "mov [rcx + 0xD8], r12",
        "mov [rcx + 0xE0], r13",
        "mov [rcx + 0xE8], r14",
        "mov [rcx + 0xF0], r15",
        "mov rax, [rsp]",
        "mov [rcx + 0xF8], rax",
        "pushfq",
        "pop rax",
        "mov dword ptr [rcx + 0x44], eax",
        "movdqu [rcx + 0x1A0], xmm0",
        "movdqu [rcx + 0x1B0], xmm1",
        "movdqu [rcx + 0x1C0], xmm2",
        "movdqu [rcx + 0x1D0], xmm3",
        "movdqu [rcx + 0x1E0], xmm4",
        "movdqu [rcx + 0x1F0], xmm5",
        "movdqu [rcx + 0x200], xmm6",
        "movdqu [rcx + 0x210], xmm7",
        "movdqu [rcx + 0x220], xmm8",
        "movdqu [rcx + 0x230], xmm9",
        "movdqu [rcx + 0x240], xmm10",
        "movdqu [rcx + 0x250], xmm11",
        "movdqu [rcx + 0x260], xmm12",
        "movdqu [rcx + 0x270], xmm13",
        "movdqu [rcx + 0x280], xmm14",
        "movdqu [rcx + 0x290], xmm15",
        "mov rax, [rcx + 0x78]",
        "2:",
        "ret",
        ctx_full = const CONTEXT_FULL,
    );
}

#[unsafe(naked)]
pub(super) unsafe extern "win64" fn restore_and_jump_x64_context(context_record: *const X64Context) -> ! {
    // Memulihkan register non-volatil, rax, rsp, lalu melompat ke `rip` target.
    core::arch::naked_asm!(
        "mov rbx, [rcx + 0x90]",
        "mov rbp, [rcx + 0xA0]",
        "mov rsi, [rcx + 0xA8]",
        "mov rdi, [rcx + 0xB0]",
        "mov r12, [rcx + 0xD8]",
        "mov r13, [rcx + 0xE0]",
        "mov r14, [rcx + 0xE8]",
        "mov r15, [rcx + 0xF0]",
        "movdqu xmm6,  [rcx + 0x200]",
        "movdqu xmm7,  [rcx + 0x210]",
        "movdqu xmm8,  [rcx + 0x220]",
        "movdqu xmm9,  [rcx + 0x230]",
        "movdqu xmm10, [rcx + 0x240]",
        "movdqu xmm11, [rcx + 0x250]",
        "movdqu xmm12, [rcx + 0x260]",
        "movdqu xmm13, [rcx + 0x270]",
        "movdqu xmm14, [rcx + 0x280]",
        "movdqu xmm15, [rcx + 0x290]",
        "mov r11, [rcx + 0xF8]",
        "mov rdx, [rcx + 0x88]",
        "mov rax, [rcx + 0x78]",
        "mov rsp, [rcx + 0x98]",
        "mov rcx, [rcx + 0x80]",
        "jmp r11",
    );
}

#[unsafe(naked)]
pub(super) unsafe extern "win64" fn resume_full_x64_context(context_record: *const X64Context) -> ! {
    // Memulihkan seluruh register GPR (termasuk volatil), XMM0..XMM15, MXCSR, EFlags, dan RSP,
    // lalu kembali ke RIP melalui `[target_rsp - 8]` + `ret` agar `rcx` dan `r11` tetap utuh.
    core::arch::naked_asm!(
        "ldmxcsr [rcx + 0x34]",
        "movdqu xmm0,  [rcx + 0x1A0]",
        "movdqu xmm1,  [rcx + 0x1B0]",
        "movdqu xmm2,  [rcx + 0x1C0]",
        "movdqu xmm3,  [rcx + 0x1D0]",
        "movdqu xmm4,  [rcx + 0x1E0]",
        "movdqu xmm5,  [rcx + 0x1F0]",
        "movdqu xmm6,  [rcx + 0x200]",
        "movdqu xmm7,  [rcx + 0x210]",
        "movdqu xmm8,  [rcx + 0x220]",
        "movdqu xmm9,  [rcx + 0x230]",
        "movdqu xmm10, [rcx + 0x240]",
        "movdqu xmm11, [rcx + 0x250]",
        "movdqu xmm12, [rcx + 0x260]",
        "movdqu xmm13, [rcx + 0x270]",
        "movdqu xmm14, [rcx + 0x280]",
        "movdqu xmm15, [rcx + 0x290]",
        "mov rbx, [rcx + 0x90]",
        "mov rbp, [rcx + 0xA0]",
        "mov rsi, [rcx + 0xA8]",
        "mov rdi, [rcx + 0xB0]",
        "mov r12, [rcx + 0xD8]",
        "mov r13, [rcx + 0xE0]",
        "mov r14, [rcx + 0xE8]",
        "mov r15, [rcx + 0xF0]",
        "mov rax, [rcx + 0x98]",
        "mov rdx, [rcx + 0xF8]",
        "mov [rax - 8], rdx",
        "mov rdx, [rcx + 0x88]",
        "mov r8,  [rcx + 0xB8]",
        "mov r9,  [rcx + 0xC0]",
        "mov r10, [rcx + 0xC8]",
        "mov r11, [rcx + 0xD0]",
        "mov eax, dword ptr [rcx + 0x44]",
        "push rax",
        "popfq",
        "mov rax, [rcx + 0x98]",
        "lea rsp, [rax - 8]",
        "mov rax, [rcx + 0x78]",
        "mov rcx, [rcx + 0x80]",
        "ret",
    );
}

/// win64_rtl_restore_context - Memulihkan register penuh dari `X64Context` dan melompat ke `rip`.
///
/// # Parameters
/// - `context_record`: Pointer ke `CONTEXT` x64 sumber.
/// - `_exception_record`: Parameter `ExceptionRecord` opsional Win32.
///
/// # Context
/// ABI `extern "win64"` untuk `kernel32.dll!RtlRestoreContext` dan `ntdll.dll!RtlRestoreContext`.
pub(crate) extern "win64" fn win64_rtl_restore_context(
    context_record: *const X64Context,
    _exception_record: *const ExceptionRecord,
) {
    if context_record.is_null() {
        return;
    }
    trace_named_call("kernel32.dll", "RtlRestoreContext", 0);
    // SAFETY: Pemanggil Win32 menjamin `context_record` memuat snapshot `X64Context` valid
    // beserta `rsp` writable untuk trampoline `ret`.
    unsafe { resume_full_x64_context(context_record) };
}

pub(crate) fn lookup_function_entry_for_pc(
    control_pc: u64,
    is_return_address: bool,
    image_base_out: *mut u64,
    history_table: *mut u8,
) -> *const RuntimeFunction {
    let probe_pc = if is_return_address {
        control_pc.saturating_sub(1)
    } else {
        control_pc
    };
    win64_rtl_lookup_function_entry(probe_pc, image_base_out, history_table)
}

pub(super) const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;
pub(super) type ConsolidateCallbackFn = extern "win64" fn(*const ExceptionRecord) -> u64;

pub(super) struct ExceptionDispatchGuard(pub(super) bool);

impl Drop for ExceptionDispatchGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = with_current_thread(|tc| {
                let _ = tc.pop_exception_dispatch_context();
            });
        }
    }
}

pub(super) extern "win64" fn rtl_unwind_ex_impl(
    target_frame: u64,
    target_ip: u64,
    exception_record: *const ExceptionRecord,
    return_value: u64,
    original_context: *mut X64Context,
    history_table: *mut u8,
    captured_context: *mut X64Context,
) -> ! {
    // Deteksi transfer konteks langsung (`target_frame == 0`, `target_ip != 0`, tanpa `ExceptionRecord`)
    // saat pemanggil menyediakan `original_context` pra-tangkap (mis. `RtlCaptureContext` + `Rsp` khusus).
    // Untuk seluruh unwind SEH/C++ nyata (`target_frame != 0`, `exception_record != null`, atau buffer
    // scratch kosong), `original_context` selalu diisi dari `*captured_context` sebelum berjalan di `.pdata`.
    let direct_context_jump = target_frame == 0
        && target_ip != 0
        && exception_record.is_null()
        && !original_context.is_null()
        && {
            // SAFETY: `original_context` non-null dan pemanggil Win64 menjamin 1232 byte valid.
            let orig = unsafe { &*original_context };
            (orig.context_flags & CONTEXT_FULL) == CONTEXT_FULL && orig.rsp != 0 && orig.rip != 0
        };
    let ctx = if original_context.is_null() {
        // SAFETY: `captured_context` selalu menunjuk `X64Context` 1232B valid di stack `win64_rtl_unwind_ex`.
        unsafe { &mut *captured_context }
    } else if direct_context_jump {
        // SAFETY: Pemanggil Win64 menyediakan `X64Context` pra-tangkap 1232 byte yang valid.
        unsafe { &mut *original_context }
    } else {
        // SAFETY: Pemanggil Win64 menyediakan scratch `X64Context` 1232 byte; isi dengan konteks caller.
        unsafe {
            *original_context = *captured_context;
            &mut *original_context
        }
    };
    let mut unwind_record = if exception_record.is_null() {
        ExceptionRecord {
            exception_code: STATUS_UNWIND,
            exception_flags: EXCEPTION_UNWINDING,
            exception_record: 0,
            exception_address: target_ip,
            number_parameters: 0,
            padding0: 0,
            exception_information: [0; EXCEPTION_MAXIMUM_PARAMETERS],
        }
    } else {
        // SAFETY: Pemanggil Win64 menjamin `exception_record` valid dibaca.
        let mut copy = unsafe { *exception_record };
        copy.exception_flags |= EXCEPTION_UNWINDING;
        copy
    };

    if !direct_context_jump {
        let mut bridge_cursor =
            with_current_thread(|tc| tc.exception_dispatch_depth()).unwrap_or(0);
        let mut is_ret_addr = true;
        for _frame_idx in 0..MAX_SEH_WALK_FRAMES {
            let mut image_base = 0u64;
            let control_pc = ctx.rip;
            let fn_entry = lookup_function_entry_for_pc(
                control_pc,
                is_ret_addr,
                core::ptr::from_mut(&mut image_base),
                history_table,
            );
            if fn_entry.is_null() {
                // Jika baru saja menjembatani ke frame leaf guest (tanpa `.pdata`), unwind leaf `[rsp]`.
                if !is_ret_addr {
                    if let Some(ret_ip) = read_guest_stack_u64(ctx.rsp) {
                        ctx.rip = ret_ip;
                        ctx.rsp = ctx.rsp.saturating_add(8);
                        is_ret_addr = true;
                        continue;
                    }
                    break;
                }
                // Jika walk menabrak frame Rust host (`raise_exception_impl` / `crash_signal_handler`),
                // jembatani kembali ke `X64Context` guest tanpa menghapus slot secara dini karena
                // unwind handler (mis. MinGW GCC `_GCC_specific_handler` -> `RaiseException(0x21474343)`)
                // masih membutuhkan tumpukan ini sebelum `prune_exception_dispatch_contexts_below`.
                let bridged = with_current_thread(|tc| {
                    tc.peek_exception_dispatch_context_above(ctx.rsp, &mut bridge_cursor)
                })
                .flatten();
                if let Some(guest_ctx) = bridged {
                    *ctx = guest_ctx;
                    is_ret_addr = false;
                    continue;
                }
                break;
            }
            is_ret_addr = true;
            let prev_ctx = *ctx;
            let mut handler_data = 0u64;
            let mut establisher = 0u64;
            let handler_addr = win64_rtl_virtual_unwind(
                u32::from(UNW_FLAG_UHANDLER),
                image_base,
                control_pc,
                fn_entry,
                core::ptr::from_mut(ctx),
                core::ptr::from_mut(&mut handler_data),
                core::ptr::from_mut(&mut establisher),
                core::ptr::null_mut(),
            );
            let (guest_limit, guest_base) =
                with_current_thread(|tc| tc.stack_bounds()).unwrap_or((0, 0));
            let target_on_guest_stack =
                guest_base > guest_limit && target_frame >= guest_limit && target_frame <= guest_base;
            let est_on_guest_stack =
                guest_base > guest_limit && establisher >= guest_limit && establisher <= guest_base;
            let at_target = target_frame != 0
                && if target_on_guest_stack {
                    est_on_guest_stack && establisher >= target_frame
                } else {
                    establisher >= target_frame
                };
            if handler_addr != 0 {
                if at_target {
                    unwind_record.exception_flags |= EXCEPTION_TARGET_UNWIND;
                    *ctx = prev_ctx;
                }
                let mut dispatch_ctx = DispatcherContext {
                    control_pc,
                    image_base,
                    function_entry: u64::try_from(fn_entry.addr()).unwrap_or(0),
                    establisher_frame: establisher,
                    target_ip,
                    context_record: u64::try_from(core::ptr::from_mut(ctx).addr()).unwrap_or(0),
                    language_handler: handler_addr,
                    handler_data,
                    history_table: u64::try_from(history_table.addr()).unwrap_or(0),
                    scope_index: 0,
                    fill0: 0,
                };
                let h_ptr = core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(handler_addr).unwrap_or(0),
                );
                // SAFETY: `handler_addr` berasal dari `.pdata` `UNW_FLAG_UHANDLER` modul terpetakan.
                // Dorong `prev_ctx` selama callback berjalan agar nested `RaiseException` (mis.
                // `_Unwind_Resume` -> `RtlUnwindEx` -> `_GCC_specific_handler` -> `0x21474343`)
                // dapat menjembatani frame Rust host kembali ke frame guest yang sedang di-unwind.
                let pushed =
                    with_current_thread(|tc| tc.push_exception_dispatch_context(prev_ctx))
                        .unwrap_or(false);
                let _frame_guard = ExceptionDispatchGuard(pushed);
                // SAFETY: Target ABI function pointer signature matches the resolved Win64 export contract.
                let handler: LanguageHandlerFn = unsafe { core::mem::transmute(h_ptr) };
                let _ = handler(
                    core::ptr::from_mut(&mut unwind_record),
                    establisher,
                    core::ptr::from_mut(ctx),
                    core::ptr::from_mut(&mut dispatch_ctx),
                );
                if at_target {
                    break;
                }
            } else if at_target {
                *ctx = prev_ctx;
                break;
            }
            // Hentikan segera jika unwind gagal / tidak membuat progres.
            if ctx.rip == prev_ctx.rip && ctx.rsp == prev_ctx.rsp {
                break;
            }
        }
    }

    let mut final_target_ip = target_ip;
    if unwind_record.exception_code == STATUS_UNWIND_CONSOLIDATE
        && unwind_record.number_parameters >= 1
        && unwind_record.exception_information[0] != 0
    {
        let cb_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(unwind_record.exception_information[0]).unwrap_or(0),
        );
        // SAFETY: Kontrak `STATUS_UNWIND_CONSOLIDATE` menyimpan fungsi `fn(*const ExceptionRecord) -> u64`
        // di `ExceptionInformation[0]` untuk mengeksekusi catch funclet dan mengembalikan IP lanjutan.
        let consolidate_cb: ConsolidateCallbackFn = unsafe { core::mem::transmute(cb_ptr) };
        let resumed_ip = consolidate_cb(core::ptr::from_ref(&unwind_record));
        if resumed_ip != 0 {
            final_target_ip = resumed_ip;
        }
    }

    let _ = with_current_thread(|tc| tc.prune_exception_dispatch_contexts_below(ctx.rsp));
    ctx.rax = return_value;
    if final_target_ip != 0 {
        ctx.rip = final_target_ip;
    }
    trace_named_call("kernel32.dll", "RtlUnwindEx", return_value);
    // SAFETY: `ctx` memuat `rsp`, `rip`, dan register non-volatil hasil unwind yang valid.
    unsafe { restore_and_jump_x64_context(core::ptr::from_ref(ctx)) };
}

#[unsafe(naked)]
pub(crate) extern "win64" fn win64_rtl_unwind_ex(
    _target_frame: u64,
    _target_ip: u64,
    _exception_record: *const ExceptionRecord,
    _return_value: u64,
    _original_context: *mut X64Context,
    _history_table: *mut u8,
) {
    // Frame 0x528 byte menyelaraskan rsp ke kelipatan 16 sebelum `call rtl_unwind_ex_impl`:
    //   [rsp + 0x00..0x20] ruang cadangan 32-byte ABI Win64
    //   [rsp + 0x20]       arg 5 (original_context)
    //   [rsp + 0x28]       arg 6 (history_table)
    //   [rsp + 0x30]       arg 7 (captured_context)
    //   [rsp + 0x40..0x510] X64Context (1232 byte = 0x4D0, 16-byte aligned)
    //   [rsp + 0x528]      return address pemanggil (rip)
    //   rsp + 0x530        stack pointer pemanggil (rsp)
    //   [rsp + 0x550]      original_context pemanggil
    //   [rsp + 0x558]      history_table pemanggil
    core::arch::naked_asm!(
        // Gunakan `lea` agar EFLAGS pemanggil tetap utuh sebelum disimpan via `pushfq`.
        "lea rsp, [rsp - 0x528]",
        "mov [rsp + 0x00], rcx",
        "mov [rsp + 0x08], rdx",
        "mov [rsp + 0x10], r8",
        "mov [rsp + 0x18], r9",
        "mov [rsp + 0x20], rax",
        "mov [rsp + 0x28], rdi",
        "pushfq",
        "pop rax",
        "mov [rsp + 0x38], rax",
        "lea rdi, [rsp + 0x40]",
        "xor eax, eax",
        "mov ecx, 154",
        "cld",
        "rep stosq",
        "mov rcx, [rsp + 0x00]",
        "mov rdx, [rsp + 0x08]",
        "mov r8,  [rsp + 0x10]",
        "mov r9,  [rsp + 0x18]",
        "mov rax, [rsp + 0x20]",
        "mov rdi, [rsp + 0x28]",
        "mov dword ptr [rsp + 0x40 + 0x30], {ctx_full}",
        "stmxcsr [rsp + 0x40 + 0x34]",
        "mov [rsp + 0x40 + 0x78], rax",
        "mov [rsp + 0x40 + 0x80], rcx",
        "mov [rsp + 0x40 + 0x88], rdx",
        "mov [rsp + 0x40 + 0x90], rbx",
        "lea rax, [rsp + 0x530]",
        "mov [rsp + 0x40 + 0x98], rax",
        "mov [rsp + 0x40 + 0xA0], rbp",
        "mov [rsp + 0x40 + 0xA8], rsi",
        "mov [rsp + 0x40 + 0xB0], rdi",
        "mov [rsp + 0x40 + 0xB8], r8",
        "mov [rsp + 0x40 + 0xC0], r9",
        "mov [rsp + 0x40 + 0xC8], r10",
        "mov [rsp + 0x40 + 0xD0], r11",
        "mov [rsp + 0x40 + 0xD8], r12",
        "mov [rsp + 0x40 + 0xE0], r13",
        "mov [rsp + 0x40 + 0xE8], r14",
        "mov [rsp + 0x40 + 0xF0], r15",
        "mov rax, [rsp + 0x528]",
        "mov [rsp + 0x40 + 0xF8], rax",
        "mov eax, dword ptr [rsp + 0x38]",
        "mov dword ptr [rsp + 0x40 + 0x44], eax",
        "movdqu [rsp + 0x40 + 0x1A0], xmm0",
        "movdqu [rsp + 0x40 + 0x1B0], xmm1",
        "movdqu [rsp + 0x40 + 0x1C0], xmm2",
        "movdqu [rsp + 0x40 + 0x1D0], xmm3",
        "movdqu [rsp + 0x40 + 0x1E0], xmm4",
        "movdqu [rsp + 0x40 + 0x1F0], xmm5",
        "movdqu [rsp + 0x40 + 0x200], xmm6",
        "movdqu [rsp + 0x40 + 0x210], xmm7",
        "movdqu [rsp + 0x40 + 0x220], xmm8",
        "movdqu [rsp + 0x40 + 0x230], xmm9",
        "movdqu [rsp + 0x40 + 0x240], xmm10",
        "movdqu [rsp + 0x40 + 0x250], xmm11",
        "movdqu [rsp + 0x40 + 0x260], xmm12",
        "movdqu [rsp + 0x40 + 0x270], xmm13",
        "movdqu [rsp + 0x40 + 0x280], xmm14",
        "movdqu [rsp + 0x40 + 0x290], xmm15",
        "mov rax, [rsp + 0x550]",
        "mov [rsp + 0x20], rax",
        "mov rax, [rsp + 0x558]",
        "mov [rsp + 0x28], rax",
        "lea rax, [rsp + 0x40]",
        "mov [rsp + 0x30], rax",
        "call {impl_fn}",
        ctx_full = const CONTEXT_FULL,
        impl_fn = sym rtl_unwind_ex_impl,
    );
}

pub(crate) extern "win64" fn win64_add_vectored_exception_handler(
    first: u32,
    handler: Option<VectoredExceptionHandlerFn>,
) -> u64 {
    let Some(func) = handler else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "AddVectoredExceptionHandler", 0);
        return 0;
    };
    let order = VectoredHandlerOrder::from_win32_first(first);
    let handle = with_runtime(|state| state.vectored_handlers.add(order, func)).unwrap_or(0);
    trace_named_call("kernel32.dll", "AddVectoredExceptionHandler", handle);
    handle
}

pub(crate) extern "win64" fn win64_remove_vectored_exception_handler(handle: u64) -> u32 {
    let removed = with_runtime(|state| state.vectored_handlers.remove(handle)).unwrap_or(false);
    let result = u32::from(removed);
    trace_named_call(
        "kernel32.dll",
        "RemoveVectoredExceptionHandler",
        u64::from(result),
    );
    result
}

pub(super) const EXCEPTION_NONCONTINUABLE: u32 = 0x0000_0001;

pub(super) extern "win64" fn raise_exception_impl(
    exception_code: u32,
    exception_flags: u32,
    num_args: u32,
    args: *const u64,
    context_ptr: *mut X64Context,
) {
    let mut info = [0u64; EXCEPTION_MAXIMUM_PARAMETERS];
    let count_usize = if args.is_null() {
        0
    } else {
        usize::try_from(num_args)
            .unwrap_or(0)
            .min(EXCEPTION_MAXIMUM_PARAMETERS)
    };
    if count_usize > 0 {
        // SAFETY: Pemanggil Win64 menjamin `args` berisi minimal `num_args` nilai `u64`.
        let slice = unsafe { core::slice::from_raw_parts(args, count_usize) };
        info[..count_usize].copy_from_slice(slice);
    }

    // SAFETY: `context_ptr` selalu menunjuk `X64Context` 1232B yang disiapkan stub naked di stack.
    let caller_rip = unsafe { (*context_ptr).rip };

    let mut record = ExceptionRecord {
        exception_code,
        exception_flags,
        exception_record: 0,
        exception_address: caller_rip,
        number_parameters: u32::try_from(count_usize).unwrap_or(0),
        padding0: 0,
        exception_information: info,
    };
    let mut pointers = ExceptionPointers {
        exception_record: u64::try_from(core::ptr::from_mut(&mut record).addr()).unwrap_or(0),
        context_record: u64::try_from(context_ptr.addr()).unwrap_or(0),
    };

    // Ambil snapshot handler di bawah lock, lalu eksekusi di luar lock agar callback bebas memanggil API Win64.
    let handlers = with_runtime(|state| state.vectored_handlers.snapshot()).unwrap_or_default();
    let disposition = dispatch_vectored_handlers(&handlers, core::ptr::from_mut(&mut pointers));
    trace_named_call("kernel32.dll", "RaiseException", u64::from(exception_code));

    if (exception_flags & EXCEPTION_NONCONTINUABLE) == 0
        && disposition == EXCEPTION_CONTINUE_EXECUTION
    {
        return;
    }

    // Frame-based SEH / C++ unwind (`.pdata` `UNW_FLAG_EHANDLER`), sepenuhnya di luar `FutexLock`.
    // SAFETY: `context_ptr` valid 1232B di stack stub `win64_raise_exception`.
    let mut walk_ctx = unsafe { *context_ptr };
    // Simpan kursor sebelum mendorong frame ini agar exception nested (mis. MinGW GCC
    // `_GCC_specific_handler` -> `RaiseException(0x21474343)`) dapat menjembatani frame Rust
    // host tanpa merusak tumpukan `ExceptionDispatchGuard` milik exception luar.
    let mut bridge_cursor =
        with_current_thread(|tc| tc.exception_dispatch_depth()).unwrap_or(0);
    let pushed = with_current_thread(|tc| tc.push_exception_dispatch_context(walk_ctx))
        .unwrap_or(false);
    let _dispatch_guard = ExceptionDispatchGuard(pushed);
    let mut is_ret_addr = true;
    for _ in 0..MAX_SEH_WALK_FRAMES {
        let mut image_base = 0u64;
        let control_pc = walk_ctx.rip;
        let mut fn_entry = lookup_function_entry_for_pc(
            control_pc,
            is_ret_addr,
            core::ptr::from_mut(&mut image_base),
            core::ptr::null_mut(),
        );
        if fn_entry.is_null() && !is_ret_addr {
            fn_entry = lookup_function_entry_for_pc(
                control_pc,
                true,
                core::ptr::from_mut(&mut image_base),
                core::ptr::null_mut(),
            );
        }
        if fn_entry.is_null() {
            let bridged = with_current_thread(|tc| {
                tc.peek_exception_dispatch_context_above(walk_ctx.rsp, &mut bridge_cursor)
            })
            .flatten();
            if let Some(guest_ctx) = bridged {
                walk_ctx = guest_ctx;
                is_ret_addr = false;
                continue;
            }
            break;
        }
        is_ret_addr = true;
        let prev_ctx = walk_ctx;
        let mut handler_data = 0u64;
        let mut establisher = 0u64;
        let handler_addr = win64_rtl_virtual_unwind(
            u32::from(UNW_FLAG_EHANDLER),
            image_base,
            control_pc,
            fn_entry,
            core::ptr::from_mut(&mut walk_ctx),
            core::ptr::from_mut(&mut handler_data),
            core::ptr::from_mut(&mut establisher),
            core::ptr::null_mut(),
        );
        if handler_addr != 0 {
            let mut dispatch_ctx = DispatcherContext {
                control_pc,
                image_base,
                function_entry: u64::try_from(fn_entry.addr()).unwrap_or(0),
                establisher_frame: establisher,
                target_ip: 0,
                context_record: u64::try_from(context_ptr.addr()).unwrap_or(0),
                language_handler: handler_addr,
                handler_data,
                history_table: 0,
                scope_index: 0,
                fill0: 0,
            };
            let h_ptr = core::ptr::with_exposed_provenance::<()>(
                usize::try_from(handler_addr).unwrap_or(0),
            );
            // SAFETY: `handler_addr` berasal dari `.pdata` `UNW_FLAG_EHANDLER` modul terpetakan.
            let handler: LanguageHandlerFn = unsafe { core::mem::transmute(h_ptr) };
            let h_disp = handler(
                core::ptr::from_mut(&mut record),
                establisher,
                context_ptr,
                core::ptr::from_mut(&mut dispatch_ctx),
            );
            if h_disp == EXCEPTION_DISPOSITION_CONTINUE_EXECUTION
                && (exception_flags & EXCEPTION_NONCONTINUABLE) == 0
            {
                drop(_dispatch_guard);
                // SAFETY: Handler meminta lanjut pada `context_ptr` penuh termasuk register volatil.
                unsafe { resume_full_x64_context(context_ptr.cast_const()) };
            }
        }
        if walk_ctx.rip == prev_ctx.rip && walk_ctx.rsp == prev_ctx.rsp {
            break;
        }
    }

    let pid = crate::platform::syscall::sys_getpid();
    let mut loc_buf = [0u8; 128];
    let loc_len = crate::platform::crash_handler::format_fault_location(caller_rip, &mut loc_buf);
    let loc_str = core::str::from_utf8(&loc_buf[..loc_len]).unwrap_or("unknown");
    let mut msg = StackWriter::new();
    let _ = core::fmt::Write::write_fmt(
        &mut msg,
        format_args!(
            "[UNHANDLED pid={pid}] exception 0x{exception_code:08X} at {loc_str} (rip=0x{caller_rip:X})\n"
        ),
    );
    let _ = sys_write(FileDescriptor::STANDARD_ERROR, msg.as_bytes());
    // SAFETY: Membaca `ThreadContext` thread aktif hanya untuk dump diagnostik sebelum `exit_group`.
    if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
        // SAFETY: Eksklusif pada thread yang sedang keluar karena exception tak tertangani.
        unsafe { (*ctx_ptr).dump_call_ring_to_stderr() };
    }
    crate::runtime::job_object::terminate_kill_on_close_jobs_on_exit();
    crate::ipc::namespace::run_exit_cleanup_hook();
    sys_exit_group(1);
}

#[unsafe(naked)]
pub(super) extern "win64" fn win64_raise_exception(
    _exception_code: u32,
    _exception_flags: u32,
    _num_args: u32,
    _args: *const u64,
) {
    // Frame 0x508 byte menyelaraskan rsp ke kelipatan 16 sebelum `call raise_exception_impl`:
    //   [rsp + 0x00..0x20] ruang cadangan 32-byte ABI Win64
    //   [rsp + 0x20..0x28] argumen ke-5 (pointer ke X64Context 1232B)
    //   [rsp + 0x28..0x30] padding penyelarasan 16-byte
    //   [rsp + 0x30..0x500] X64Context (1232 byte = 0x4D0)
    //   [rsp + 0x508]       return address pemanggil guest (rip)
    //   rsp + 0x510         stack pointer pemanggil guest (rsp)
    core::arch::naked_asm!(
        "sub rsp, 0x508",
        // Simpan register argumen dan scratch sementara agar `rep stosq` men-nol-kan penuh 1232B.
        "mov [rsp + 0x00], rcx",
        "mov [rsp + 0x08], rdx",
        "mov [rsp + 0x10], r8",
        "mov [rsp + 0x18], r9",
        "mov [rsp + 0x20], rax",
        "mov [rsp + 0x28], rdi",
        "lea rdi, [rsp + 0x30]",
        "xor eax, eax",
        "mov ecx, 154",
        "cld",
        "rep stosq",
        "mov rcx, [rsp + 0x00]",
        "mov rdx, [rsp + 0x08]",
        "mov r8,  [rsp + 0x10]",
        "mov r9,  [rsp + 0x18]",
        "mov rax, [rsp + 0x20]",
        "mov rdi, [rsp + 0x28]",
        "mov dword ptr [rsp + 0x30 + 0x30], {ctx_full}",
        "stmxcsr [rsp + 0x30 + 0x34]",
        "mov [rsp + 0x30 + 0x78], rax",
        "mov [rsp + 0x30 + 0x80], rcx",
        "mov [rsp + 0x30 + 0x88], rdx",
        "mov [rsp + 0x30 + 0x90], rbx",
        "lea rax, [rsp + 0x510]",
        "mov [rsp + 0x30 + 0x98], rax",
        "mov [rsp + 0x30 + 0xA0], rbp",
        "mov [rsp + 0x30 + 0xA8], rsi",
        "mov [rsp + 0x30 + 0xB0], rdi",
        "mov [rsp + 0x30 + 0xB8], r8",
        "mov [rsp + 0x30 + 0xC0], r9",
        "mov [rsp + 0x30 + 0xC8], r10",
        "mov [rsp + 0x30 + 0xD0], r11",
        "mov [rsp + 0x30 + 0xD8], r12",
        "mov [rsp + 0x30 + 0xE0], r13",
        "mov [rsp + 0x30 + 0xE8], r14",
        "mov [rsp + 0x30 + 0xF0], r15",
        "mov rax, [rsp + 0x508]",
        "mov [rsp + 0x30 + 0xF8], rax",
        "pushfq",
        "pop rax",
        "mov dword ptr [rsp + 0x30 + 0x44], eax",
        "movdqu [rsp + 0x30 + 0x1A0], xmm0",
        "movdqu [rsp + 0x30 + 0x1B0], xmm1",
        "movdqu [rsp + 0x30 + 0x1C0], xmm2",
        "movdqu [rsp + 0x30 + 0x1D0], xmm3",
        "movdqu [rsp + 0x30 + 0x1E0], xmm4",
        "movdqu [rsp + 0x30 + 0x1F0], xmm5",
        "movdqu [rsp + 0x30 + 0x200], xmm6",
        "movdqu [rsp + 0x30 + 0x210], xmm7",
        "movdqu [rsp + 0x30 + 0x220], xmm8",
        "movdqu [rsp + 0x30 + 0x230], xmm9",
        "movdqu [rsp + 0x30 + 0x240], xmm10",
        "movdqu [rsp + 0x30 + 0x250], xmm11",
        "movdqu [rsp + 0x30 + 0x260], xmm12",
        "movdqu [rsp + 0x30 + 0x270], xmm13",
        "movdqu [rsp + 0x30 + 0x280], xmm14",
        "movdqu [rsp + 0x30 + 0x290], xmm15",
        "lea rax, [rsp + 0x30]",
        "mov [rsp + 0x20], rax",
        "call {impl_fn}",
        "add rsp, 0x508",
        "ret",
        ctx_full = const CONTEXT_FULL,
        impl_fn = sym raise_exception_impl,
    );
}

