// Copyright (c) budicuy by dolphin developer 2026
//! 15 handler `vcruntime140.dll` (`FallbackAfterDisk`).

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::runtime::traced_stub::log_traced_stub_once;
use super::*;

// --- 15 handler `vcruntime140.dll` (`FallbackAfterDisk`) ---

#[repr(C)]
#[derive(Clone, Copy)]
struct ScopeTableEntry {
    begin_address: u32,
    end_address: u32,
    handler_address: u32,
    jump_target: u32,
}

#[repr(C)]
struct ScopeTable {
    count: u32,
    records: [ScopeTableEntry; 1],
}

#[repr(C)]
struct DispatcherContextView {
    control_pc: u64,
    image_base: u64,
    function_entry: u64,
    establisher_frame: u64,
    target_ip: u64,
    context_record: *mut windows_runtime::X64Context,
    language_handler: u64,
    handler_data: *const ScopeTable,
    history_table: *mut u8,
    scope_index: u32,
    fill0: u32,
}

const EXCEPTION_UNWINDING_MASK: u32 = 0x0000_0006; // EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND
const EXCEPTION_TARGET_UNWIND: u32 = 0x0000_0020;

/// vcr_c_specific_handler - Implementasi `__C_specific_handler` sesuai `dlls/ntdll/signal_x86_64.c` Wine.
pub(crate) extern "win64" fn vcr_c_specific_handler(
    rec: *mut crate::ExceptionRecord,
    frame: u64,
    ctx: *mut windows_runtime::X64Context,
    dispatcher: *mut u8,
) -> i32 {
    if rec.is_null() || dispatcher.is_null() {
        return 1; // ExceptionContinueSearch
    }
    // SAFETY: `dispatcher` menunjuk `DISPATCHER_CONTEXT` valid selama dispatch SEH x64.
    let dispatch = unsafe { &mut *dispatcher.cast::<DispatcherContextView>() };
    let table = dispatch.handler_data;
    if table.is_null() || dispatch.image_base == 0 {
        return 1;
    }
    // SAFETY: `rec` menunjuk `EXCEPTION_RECORD` valid; `table` menunjuk `SCOPE_TABLE` di `.xdata`.
    let (exc_code, exc_flags, count) = unsafe { ((*rec).exception_code, (*rec).exception_flags, (*table).count) };
    if count > 4096 {
        return 1;
    }
    let start_idx = usize::try_from(dispatch.scope_index).unwrap_or(0);
    let count_usize = usize::try_from(count).unwrap_or(0);
    // SAFETY: `table` non-null menunjuk `SCOPE_TABLE` di `.xdata`.
    let records_ptr = unsafe { core::ptr::addr_of!((*table).records) }.cast::<ScopeTableEntry>();
    let pc_rva = dispatch.control_pc.saturating_sub(dispatch.image_base);

    if (exc_flags & EXCEPTION_UNWINDING_MASK) != 0 {
        for idx in start_idx..count_usize {
            // SAFETY: `idx < count` berada di dalam `SCOPE_TABLE.ScopeRecord`.
            let entry = unsafe { records_ptr.add(idx).read_unaligned() };
            let begin = u64::from(entry.begin_address);
            let end = u64::from(entry.end_address);
            if pc_rva < begin || pc_rva >= end {
                continue;
            }
            if entry.jump_target != 0 {
                if (exc_flags & EXCEPTION_TARGET_UNWIND) != 0
                    && dispatch.target_ip.saturating_sub(dispatch.image_base) == u64::from(entry.jump_target)
                {
                    break;
                }
                continue;
            }
            if entry.handler_address == 0 {
                continue;
            }
            let next_idx = u32::try_from(idx + 1).unwrap_or(count);
            dispatch.scope_index = next_idx;
            let handler_va = dispatch.image_base.saturating_add(u64::from(entry.handler_address));
            if let Ok(addr) = usize::try_from(handler_va) {
                // SAFETY: `handler_va` adalah alamat `__finally` valid dalam `.text` modul.
                let finally_fn: extern "win64" fn(u8, u64) =
                    unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(addr)) };
                finally_fn(1, frame);
            }
        }
        return 1;
    }

    for idx in start_idx..count_usize {
        // SAFETY: `idx < count` berada di dalam `SCOPE_TABLE.ScopeRecord`.
        let entry = unsafe { records_ptr.add(idx).read_unaligned() };
        let begin = u64::from(entry.begin_address);
        let end = u64::from(entry.end_address);
        if pc_rva < begin || pc_rva >= end {
            continue;
        }
        if entry.jump_target == 0 {
            continue;
        }
        let filter_res: i32 = if entry.handler_address == 1 {
            1 // EXCEPTION_EXECUTE_HANDLER
        } else if entry.handler_address == 0 {
            0 // EXCEPTION_CONTINUE_SEARCH
        } else {
            let mut ptrs = crate::ExceptionPointers {
                exception_record: u64::try_from(rec.addr()).unwrap_or(0),
                context_record: u64::try_from(ctx.addr()).unwrap_or(0),
            };
            let filter_va = dispatch.image_base.saturating_add(u64::from(entry.handler_address));
            let Ok(addr) = usize::try_from(filter_va) else {
                continue;
            };
            // SAFETY: `filter_va` adalah alamat filter `__except(...)` valid dalam `.text` modul.
            let filter_fn: extern "win64" fn(*mut crate::ExceptionPointers, u64) -> i32 =
                unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(addr)) };
            filter_fn(core::ptr::from_mut(&mut ptrs), frame)
        };
        if filter_res < 0 {
            return 0; // ExceptionContinueExecution
        }
        if filter_res > 0 {
            let target_ip = dispatch.image_base.saturating_add(u64::from(entry.jump_target));
            crate::win32::kernel32::seh::win64_rtl_unwind_ex(
                frame,
                target_ip,
                rec.cast_const(),
                u64::from(exc_code),
                dispatch.context_record,
                dispatch.history_table,
            );
            return 1;
        }
    }
    1 // ExceptionContinueSearch
}

pub(super) extern "win64" fn vcr_cxx_frame_handler3(
    _record: *const u8,
    _frame: u64,
    _ctx: *mut u8,
    _dispatcher: *mut u8,
) -> i32 {
    1 // ExceptionContinueSearch
}

pub(super) extern "win64" fn vcr_cxx_throw_exception(_object: *const u8, _throw_info: *const u8) -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("vcruntime140.dll", "_CxxThrowException", 0, &SEEN);
    msvcrt_abort()
}

pub(super) extern "win64" fn vcr_purecall() -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("vcruntime140.dll", "_purecall", 0, &SEEN);
    msvcrt_abort()
}

pub(super) extern "win64" fn vcr_rt_dynamic_cast(
    _inptr: *const u8,
    _vfdelta: i32,
    _srctype: *const u8,
    _targettype: *const u8,
    _is_ref: i32,
) -> *const u8 {
    core::ptr::null()
}

pub(super) extern "win64" fn vcr_std_exception_copy(_src: *const u8, dst: *mut u8) {
    if !dst.is_null() && !_src.is_null() {
        // SAFETY: `__std_exception_data` berukuran 16 byte (`_What`, `_DoFree`).
        unsafe {
            core::ptr::copy_nonoverlapping(_src, dst, 16);
        }
    }
}

pub(super) extern "win64" fn vcr_std_exception_destroy(data: *mut u8) {
    if !data.is_null() {
        // SAFETY: `__std_exception_data` berukuran 16 byte.
        unsafe {
            core::ptr::write_bytes(data, 0, 16);
        }
    }
}

pub(super) extern "win64" fn vcr_std_terminate() -> ! {
    msvcrt_abort()
}

pub(super) extern "win64" fn vcr_std_type_info_compare(lhs: *const u8, rhs: *const u8) -> i32 {
    if lhs == rhs {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    // Layout `__std_type_info_data` MSVC x64: `_UndecoratedName` (8 byte @ +0), `_DecoratedName` dimulai `?` @ +8.
    let mut idx = 0usize;
    loop {
        // SAFETY: Pemanggil `vcruntime140` menjamin `lhs`/`rhs` adalah `__std_type_info_data` valid berakhiran nol.
        let (a, b) = unsafe { (lhs.byte_add(9 + idx).read(), rhs.byte_add(9 + idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

pub(super) extern "win64" fn vcr_std_type_info_destroy_list(_list: *mut u8) {}

/// resolve_vcruntime140_symbol - Resolver modul builtin `vcruntime140.dll` (15 simbol).
pub fn resolve_vcruntime140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "_CxxThrowException" => (vcr_cxx_throw_exception as *const ()).addr(),
        "__C_specific_handler" => (vcr_c_specific_handler as *const ()).addr(),
        "__CxxFrameHandler3" => (vcr_cxx_frame_handler3 as *const ()).addr(),
        "__RTDynamicCast" => (vcr_rt_dynamic_cast as *const ()).addr(),
        "__std_exception_copy" => (vcr_std_exception_copy as *const ()).addr(),
        "__std_exception_destroy" => (vcr_std_exception_destroy as *const ()).addr(),
        "__std_terminate" => (vcr_std_terminate as *const ()).addr(),
        "__std_type_info_compare" => (vcr_std_type_info_compare as *const ()).addr(),
        "__std_type_info_destroy_list" => (vcr_std_type_info_destroy_list as *const ()).addr(),
        "_purecall" => (vcr_purecall as *const ()).addr(),
        "memchr" => (msvcrt_memchr as *const ()).addr(),
        "memcmp" => (msvcrt_memcmp as *const ()).addr(),
        "memcpy" => (msvcrt_memcpy as *const ()).addr(),
        "memmove" => (msvcrt_memmove as *const ()).addr(),
        "memset" => (msvcrt_memset as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


