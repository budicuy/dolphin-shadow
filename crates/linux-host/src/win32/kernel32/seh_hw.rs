// Copyright (c) budicuy by dolphin developer 2026
//! Dispatch exception perangkat keras (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`) ke VEH dan SEH `.pdata` Win64.

use super::seh::{
    DispatcherContext, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_DISPOSITION_CONTINUE_EXECUTION,
    EXCEPTION_MAXIMUM_PARAMETERS, ExceptionPointers, ExceptionRecord, LanguageHandlerFn,
    MAX_SEH_WALK_FRAMES, UNW_FLAG_EHANDLER, X64Context, dispatch_vectored_handlers,
    lookup_function_entry_for_pc, read_guest_stack_u64, win64_rtl_virtual_unwind,
};
use super::{with_current_thread, with_runtime};

/// try_dispatch_hardware_exception - Mencoba menangani sinyal hardware guest via VEH lalu SEH `.pdata`.
///
/// # Parameters
/// - `exception_code`: Kode `NTSTATUS` Win32 (mis. `STATUS_ACCESS_VIOLATION = 0xC000_0005`).
/// - `fault_rip`: Alamat instruksi guest saat fault terjadi.
/// - `num_params`: Jumlah parameter tambahan `ExceptionInformation` (0..=2).
/// - `info0`: Parameter pertama (mis. jenis akses baca/tulis pada `AV`).
/// - `info1`: Parameter kedua (mis. alamat fault virtual pada `AV`).
/// - `context_ptr`: Pointer `X64Context` 1232 byte pada stack sinyal yang dapat dimodifikasi handler.
///
/// # Returns
/// `true` apabila VEH atau SEH handler mengembalikan `EXCEPTION_CONTINUE_EXECUTION` (`-1` / `0`).
///
/// # Context
/// Dipanggil dari `crash_signal_handler` sebelum crash fatal. Bila handler memanggil `RtlUnwindEx`
/// (`EXCEPTION_COLLIDED_UNWIND` / non-local transfer), fungsi ini langsung melompat ke konteks target.
pub(crate) fn try_dispatch_hardware_exception(
    exception_code: u32,
    fault_rip: u64,
    num_params: u32,
    info0: u64,
    info1: u64,
    context_ptr: *mut X64Context,
) -> bool {
    if context_ptr.is_null() {
        return false;
    }
    let mut info = [0u64; EXCEPTION_MAXIMUM_PARAMETERS];
    if num_params >= 1 {
        info[0] = info0;
    }
    if num_params >= 2 {
        info[1] = info1;
    }
    let mut record = ExceptionRecord {
        exception_code,
        exception_flags: 0,
        exception_record: 0,
        exception_address: fault_rip,
        number_parameters: num_params.min(2),
        padding0: 0,
        exception_information: info,
    };
    let mut pointers = ExceptionPointers {
        exception_record: u64::try_from(core::ptr::from_mut(&mut record).addr()).unwrap_or(0),
        context_record: u64::try_from(context_ptr.addr()).unwrap_or(0),
    };

    let handlers = with_runtime(|state| state.vectored_handlers.snapshot()).unwrap_or_default();
    let veh_res = dispatch_vectored_handlers(&handlers, core::ptr::from_mut(&mut pointers));
    if super::is_loader_trace_enabled() {
        let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
        let h0 = handlers.first().map(|f| (*f as *const ()).addr()).unwrap_or(0);
        let _ = core::fmt::Write::write_fmt(
            &mut super::StackFmtBuf(&mut msg),
            format_args!(
                "[EXC] code=0x{exception_code:x} rip=0x{fault_rip:x} addr=0x{info1:x} nveh={} h0=0x{h0:x} veh={veh_res}\n",
                handlers.len()
            ),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_slice(),
        );
        if fault_rip != 0x18209c34a && !context_ptr.is_null() {
            // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
            let ctx = unsafe { &*context_ptr };
            let mut rbuf = smallvec::SmallVec::<[u8; 96]>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut super::StackFmtBuf(&mut rbuf),
                format_args!(
                    "[EXC-R] rax=0x{:x} rcx=0x{:x} rdx=0x{:x} rbx=0x{:x}\n",
                    ctx.rax, ctx.rcx, ctx.rdx, ctx.rbx
                ),
            );
            let _ = crate::platform::syscall::sys_write(
                crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
                rbuf.as_slice(),
            );
            rbuf.clear();
            let _ = core::fmt::Write::write_fmt(
                &mut super::StackFmtBuf(&mut rbuf),
                format_args!(
                    "[EXC-R2] rsi=0x{:x} rdi=0x{:x} r8=0x{:x} r9=0x{:x} rsp=0x{:x}\n",
                    ctx.rsi, ctx.rdi, ctx.r8, ctx.r9, ctx.rsp
                ),
            );
            let _ = crate::platform::syscall::sys_write(
                crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
                rbuf.as_slice(),
            );
            if fault_rip >= 0x1_4000_0000 {
                let p = core::ptr::with_exposed_provenance::<u8>(
                    usize::try_from(fault_rip.saturating_sub(16)).unwrap_or(0),
                );
                // SAFETY: Caller guarantees pointer is valid and readable for the specified slice length.
                let bytes = unsafe { core::slice::from_raw_parts(p, 48) };
                rbuf.clear();
                let _ = core::fmt::Write::write_fmt(&mut super::StackFmtBuf(&mut rbuf), format_args!("[EXC-B] "));
                for &b in bytes.iter().take(32) {
                    let _ = core::fmt::Write::write_fmt(&mut super::StackFmtBuf(&mut rbuf), format_args!("{b:02x}"));
                }
                rbuf.push(b'\n');
                let _ = crate::platform::syscall::sys_write(
                    crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
                    rbuf.as_slice(),
                );
            }
        }
    }
    if veh_res == EXCEPTION_CONTINUE_EXECUTION {
        return true;
    }

    // SAFETY: `context_ptr` valid 1232B di stack `crash_signal_handler`.
    let mut walk_ctx = unsafe { *context_ptr };
    struct HardwareExceptionDispatchGuard(bool);
    impl Drop for HardwareExceptionDispatchGuard {
        fn drop(&mut self) {
            if self.0 {
                let _ = with_current_thread(|tc| {
                    let _ = tc.pop_exception_dispatch_context();
                });
            }
        }
    }
    let pushed =
        with_current_thread(|tc| tc.push_exception_dispatch_context(walk_ctx)).unwrap_or(false);
    let _dispatch_guard = HardwareExceptionDispatchGuard(pushed);

    for frame_idx in 0..MAX_SEH_WALK_FRAMES {
        let mut image_base = 0u64;
        let control_pc = walk_ctx.rip;
        let fn_entry = lookup_function_entry_for_pc(
            control_pc,
            frame_idx > 0,
            core::ptr::from_mut(&mut image_base),
            core::ptr::null_mut(),
        );
        if fn_entry.is_null() {
            if frame_idx == 0
                && let Some(ret_ip) = read_guest_stack_u64(walk_ctx.rsp)
            {
                walk_ctx.rip = ret_ip;
                walk_ctx.rsp = walk_ctx.rsp.saturating_add(8);
                continue;
            }
            break;
        }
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
            if h_disp == EXCEPTION_DISPOSITION_CONTINUE_EXECUTION {
                return true;
            }
        }
        if walk_ctx.rip == prev_ctx.rip && walk_ctx.rsp == prev_ctx.rsp {
            break;
        }
    }
    false
}
