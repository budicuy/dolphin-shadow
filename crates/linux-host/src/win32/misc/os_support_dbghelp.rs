// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `dbghelp.dll` (`MiniDumpWriteDump`, `StackWalk64`, `SymFunctionTableAccess64`, `SymGetModuleBase64`).

use portable_executable::{SymbolLookup, VirtualAddress};

#[repr(C)]
#[derive(Clone, Copy)]
struct Address64 {
    offset: u64,
    segment: u16,
    pad0: u16,
    mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StackFrame64Head {
    addr_pc: Address64,
    addr_return: Address64,
    addr_frame: Address64,
    addr_stack: Address64,
    addr_bstore: Address64,
    func_table_entry: u64,
    params: [u64; 4],
    far: i32,
    virtual_frame: i32,
    reserved: [u64; 3],
}

const _: () = assert!(core::mem::size_of::<Address64>() == 16);
const _: () = assert!(core::mem::offset_of!(StackFrame64Head, func_table_entry) == 80);
const _: () = assert!(core::mem::offset_of!(StackFrame64Head, reserved) == 128);

fn unwind_one_x64_frame(
    ctx: &mut windows_runtime::core::unwind::X64Context,
    is_return_pc: bool,
) -> Option<u64> {
    let pc = ctx.rip;
    if pc < 0x10000 {
        return None;
    }
    let mut image_base = 0u64;
    let fn_entry = crate::win32::kernel32::seh::lookup_function_entry_for_pc(
        pc,
        is_return_pc,
        core::ptr::from_mut(&mut image_base),
        core::ptr::null_mut(),
    );
    if !fn_entry.is_null() {
        let prev_rip = ctx.rip;
        let prev_rsp = ctx.rsp;
        let mut handler_data = 0u64;
        let mut establisher = 0u64;
        let _ = crate::win32::kernel32::seh::win64_rtl_virtual_unwind(
            0,
            image_base,
            pc,
            fn_entry,
            core::ptr::from_mut(ctx),
            core::ptr::from_mut(&mut handler_data),
            core::ptr::from_mut(&mut establisher),
            core::ptr::null_mut(),
        );
        if ctx.rip == 0 || (ctx.rip == prev_rip && ctx.rsp == prev_rsp) {
            return None;
        }
        return Some(u64::try_from(fn_entry.addr()).unwrap_or(0));
    }
    let ret_ip = crate::win32::kernel32::seh::read_guest_stack_u64(ctx.rsp)?;
    if ret_ip < 0x10000 {
        return None;
    }
    ctx.rip = ret_ip;
    ctx.rsp = ctx.rsp.saturating_add(8);
    Some(0)
}

extern "win64" fn dbg_mini_dump_write_dump(
    _h_process: u64,
    _process_id: u32,
    _h_file: u64,
    _dump_type: u32,
    _exception_param: *const u8,
    _user_stream: *const u8,
    _callback_param: *const u8,
) -> i32 {
    0
}

extern "win64" fn dbg_sym_function_table_access64(_h_process: u64, addr_base: u64) -> u64 {
    let mut image_base = 0u64;
    let ptr = crate::win32::kernel32::seh::lookup_function_entry_for_pc(
        addr_base,
        false,
        core::ptr::from_mut(&mut image_base),
        core::ptr::null_mut(),
    );
    u64::try_from(ptr.addr()).unwrap_or(0)
}

extern "win64" fn dbg_sym_get_module_base64(_h_process: u64, qw_addr: u64) -> u64 {
    crate::win32::kernel32::with_runtime(|state| {
        state
            .module_loader
            .get_module_handle_by_address(VirtualAddress::new(qw_addr))
            .map(|h| h.0)
    })
    .flatten()
    .unwrap_or(0)
}

extern "win64" fn dbg_stack_walk64(
    machine_type: u32,
    _h_process: u64,
    _h_thread: u64,
    stack_frame: *mut StackFrame64Head,
    context_record: *mut windows_runtime::core::unwind::X64Context,
    _read_mem: u64,
    _func_table_access: u64,
    _get_module_base: u64,
    _translate_addr: u64,
) -> i32 {
    if machine_type != 0x8664 || stack_frame.is_null() || context_record.is_null() {
        return 0;
    }
    // SAFETY: `stack_frame` dan `context_record` pointer valid dari guest `StackWalk64`.
    let sf = unsafe { &mut *stack_frame };
    // SAFETY: `context_record` menunjuk ke `X64Context` 1232B.
    let ctx = unsafe { &mut *context_record };
    if sf.reserved[0] >= 2 {
        return 0;
    }
    let is_first = sf.reserved[0] == 0;
    if is_first {
        sf.reserved[0] = 1;
        sf.reserved[1] = 1;
        if ctx.rip == 0 && sf.addr_pc.offset != 0 {
            ctx.rip = sf.addr_pc.offset;
        }
        if ctx.rsp == 0 && sf.addr_stack.offset != 0 {
            ctx.rsp = sf.addr_stack.offset;
        }
    } else {
        if sf.addr_return.offset == 0 {
            sf.reserved[0] = 2;
            return 0;
        }
        let is_ret = sf.reserved[1] > 1;
        let Some(fte) = unwind_one_x64_frame(ctx, is_ret) else {
            sf.reserved[0] = 2;
            return 0;
        };
        sf.func_table_entry = fte;
        sf.reserved[1] = sf.reserved[1].saturating_add(1);
    }
    sf.addr_pc = Address64 { offset: ctx.rip, segment: 0, pad0: 0, mode: 3 };
    sf.addr_stack = Address64 { offset: ctx.rsp, segment: 0, pad0: 0, mode: 3 };
    sf.addr_frame = Address64 { offset: ctx.rbp, segment: 0, pad0: 0, mode: 3 };
    let mut peek = *ctx;
    let next_ret = if unwind_one_x64_frame(&mut peek, !is_first).is_some() {
        peek.rip
    } else {
        0
    };
    sf.addr_return = Address64 { offset: next_ret, segment: 0, pad0: 0, mode: 3 };
    1
}

extern "win64" fn dbg_stub_zero() -> u64 {
    0
}

/// resolve_dbghelp_ext_symbol - Resolver simbol unwind `dbghelp.dll`.
pub fn resolve_dbghelp_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "StackWalk64" => (dbg_stack_walk64 as *const ()).addr(),
        "SymFunctionTableAccess64" => (dbg_sym_function_table_access64 as *const ()).addr(),
        "SymGetModuleBase64" => (dbg_sym_get_module_base64 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

/// resolve_dbghelp_symbol - Resolver modul builtin `dbghelp.dll`.
pub fn resolve_dbghelp_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    match name {
        "MiniDumpWriteDump" => {
            return Some(VirtualAddress::new(
                u64::try_from((dbg_mini_dump_write_dump as *const ()).addr()).ok()?,
            ));
        }
        "ImageDirectoryEntryToData"
        | "ImageNtHeader"
        | "SymGetModuleInfo64"
        | "SymGetModuleInfoW64"
        | "SymGetOptions"
        | "SymGetSymFromAddr64"
        | "SymInitializeW"
        | "SymLoadModuleExW" => {
            return Some(VirtualAddress::new(
                u64::try_from((dbg_stub_zero as *const ()).addr()).ok()?,
            ));
        }
        _ => {}
    }
    crate::win32::kernel32::ext_a::resolve_dbghelp_compat_symbol(name)
        .or_else(|| resolve_dbghelp_ext_symbol(name))
}
