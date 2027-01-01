// Copyright (c) budicuy by dolphin developer 2026
//! Pemuatan modul (`LoadLibrary*`, `FreeLibrary`, `GetModuleHandle*`, `GetProcAddress`) dan slot FLS.

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::{
    ModuleHandle,
    Win32Error,
};

use super::*;
use crate::runtime::thread::{FlsCallbackFn, ThreadContext};

pub(crate) extern "win64" fn win64_load_library_a(name_ptr: *const u8) -> u64 {
    let Some(name) = read_ansi_c_str(name_ptr) else {
        return 0;
    };
    let res = load_library_by_str(name, "LoadLibraryA");
    if is_loader_trace_enabled() {
        let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut StackFmtBuf(&mut msg),
            format_args!("[LLA] \"{name}\" -> 0x{res:x}\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_slice(),
        );
    }
    res
}

pub(crate) extern "win64" fn win64_load_library_w(name_ptr: *const u16) -> u64 {
    let Some(name_bytes) = read_wide_c_str(name_ptr) else {
        return 0;
    };
    let Ok(name) = core::str::from_utf8(&name_bytes) else {
        return 0;
    };
    let res = load_library_by_str(name, "LoadLibraryW");
    if is_loader_trace_enabled() {
        let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut StackFmtBuf(&mut msg),
            format_args!("[LLW] \"{name}\" -> 0x{res:x}\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_slice(),
        );
    }
    res
}

pub(crate) extern "win64" fn win64_free_library(module: u64) -> i32 {
    let outcome = with_runtime(|state| {
        state
            .module_loader
            .free_library_deferred(ModuleHandle(module))
    })
    .flatten();
    if outcome.is_none() {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "FreeLibrary", 0);
        return 0;
    }
    trace_named_call("kernel32.dll", "FreeLibrary", 1);
    match outcome {
        Some(Some(cb)) => {
            cb.execute();
            1
        }
        Some(None) => 1,
        None => 0,
    }
}

pub(super) fn get_module_handle_by_opt_str(name: Option<&str>, api_name: &str) -> u64 {
    let handle = with_runtime(|state| match name {
        None => Some(state.main_module),
        Some(text) => state.module_loader.get_loaded_module_handle_by_name(text),
    })
    .flatten();
    match handle {
        Some(h) => {
            trace_named_call("kernel32.dll", api_name, h.0);
            h.0
        }
        None => {
            set_current_last_error(ERROR_MOD_NOT_FOUND);
            trace_named_call("kernel32.dll", api_name, 0);
            0
        }
    }
}

pub extern "win64" fn win64_get_module_handle_a(name_ptr: *const u8) -> u64 {
    let name = if name_ptr.is_null() {
        None
    } else {
        read_ansi_c_str(name_ptr)
    };
    get_module_handle_by_opt_str(name, "GetModuleHandleA")
}

pub(super) extern "win64" fn win64_get_module_handle_w(name_ptr: *const u16) -> u64 {
    if name_ptr.is_null() {
        return get_module_handle_by_opt_str(None, "GetModuleHandleW");
    }
    let Some(bytes) = read_wide_c_str(name_ptr) else {
        return 0;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    get_module_handle_by_opt_str(Some(text), "GetModuleHandleW")
}

pub(super) const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
pub(super) const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x2;

pub(super) fn finish_get_module_handle_ex(
    flags: u32,
    handle: Option<ModuleHandle>,
    out_module: *mut u64,
    api_name: &str,
) -> i32 {
    match handle {
        Some(h) => {
            if (flags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT) == 0 {
                let pin = (flags & GET_MODULE_HANDLE_EX_FLAG_PIN) != 0;
                let _ = with_runtime(|state| state.module_loader.add_module_ref(h, pin));
            }
            // SAFETY: `out_module` sudah dicek non-null dan writable sesuai kontrak Win32.
            unsafe { out_module.write(h.0) };
            trace_named_call("kernel32.dll", api_name, 1);
            1
        }
        None => {
            set_current_last_error(ERROR_MOD_NOT_FOUND);
            trace_named_call("kernel32.dll", api_name, 0);
            0
        }
    }
}

pub(super) extern "win64" fn win64_get_module_handle_ex_a(
    flags: u32,
    name_or_addr: *const u8,
    out_module: *mut u64,
) -> i32 {
    if out_module.is_null()
        || (flags & (GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
            == (GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)
    {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "GetModuleHandleExA", 0);
        return 0;
    }
    let handle = if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0 {
        let addr = VirtualAddress::new(u64::try_from(name_or_addr.addr()).unwrap_or(0));
        with_runtime(|state| state.module_loader.get_module_handle_by_address(addr)).flatten()
    } else if name_or_addr.is_null() {
        with_runtime(|state| Some(state.main_module)).flatten()
    } else {
        let Some(name) = read_ansi_c_str(name_or_addr) else {
            return 0;
        };
        with_runtime(|state| state.module_loader.get_loaded_module_handle_by_name(name)).flatten()
    };
    finish_get_module_handle_ex(flags, handle, out_module, "GetModuleHandleExA")
}

pub(super) extern "win64" fn win64_get_module_handle_ex_w(
    flags: u32,
    name_or_addr: *const u16,
    out_module: *mut u64,
) -> i32 {
    if out_module.is_null()
        || (flags & (GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
            == (GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)
    {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "GetModuleHandleExW", 0);
        return 0;
    }
    let handle = if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0 {
        let addr = VirtualAddress::new(u64::try_from(name_or_addr.addr()).unwrap_or(0));
        with_runtime(|state| state.module_loader.get_module_handle_by_address(addr)).flatten()
    } else if name_or_addr.is_null() {
        with_runtime(|state| Some(state.main_module)).flatten()
    } else {
        let Some(bytes) = read_wide_c_str(name_or_addr) else {
            return 0;
        };
        let Ok(name) = core::str::from_utf8(&bytes) else {
            return 0;
        };
        with_runtime(|state| state.module_loader.get_loaded_module_handle_by_name(name)).flatten()
    };
    finish_get_module_handle_ex(flags, handle, out_module, "GetModuleHandleExW")
}

pub extern "win64" fn win64_get_proc_address(module: u64, proc_name_or_ord: *const u8) -> u64 {
    if proc_name_or_ord.is_null() {
        return 0;
    }
    let raw_addr = proc_name_or_ord.addr();
    let lookup_owned: Option<&str> = if raw_addr <= 0xFFFF {
        None
    } else {
        read_ansi_c_str(proc_name_or_ord)
    };
    let lookup = match lookup_owned {
        Some(name) => SymbolLookup::Name(name),
        None => {
            let Ok(ord) = u16::try_from(raw_addr) else {
                return 0;
            };
            SymbolLookup::Ordinal(ord)
        }
    };
    let target = with_runtime(|state| {
        state
            .module_loader
            .get_proc_address(ModuleHandle(module), lookup)
    })
    .flatten();
    match target {
        Some(va) => {
            if is_loader_trace_enabled() && (module == 0x2000b0000 || module == 0x207810000 || module == 0x207820000) {
                let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
                let _ = core::fmt::Write::write_fmt(
                    &mut StackFmtBuf(&mut msg),
                    format_args!("[GPA] mod=0x{module:x} {:?} -> 0x{:x}\n", lookup, va.as_u64()),
                );
                let _ = crate::platform::syscall::sys_write(
                    crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
                    msg.as_slice(),
                );
            }
            trace_named_call("kernel32.dll", "GetProcAddress", va.as_u64());
            va.as_u64()
        }
        None => {
            emit_proc_miss(ModuleHandle(module), lookup);
            set_current_last_error(ERROR_PROC_NOT_FOUND);
            trace_named_call("kernel32.dll", "GetProcAddress", 0);
            0
        }
    }
}

pub(crate) extern "win64" fn win64_get_module_file_name_w(
    module: u64,
    buffer: *mut u16,
    capacity: u32,
) -> u32 {
    if buffer.is_null() || capacity == 0 {
        return 0;
    }
    let copied = with_runtime(|state| {
        let handle = if module == 0 {
            state.main_module
        } else {
            ModuleHandle(module)
        };
        let units = state.module_loader.get_module_file_name_w(handle)?;
        let max_chars = usize::try_from(capacity).unwrap_or(0).saturating_sub(1);
        let copy_len = units.len().min(max_chars);
        // SAFETY: `buffer` writable sepanjang `capacity` code unit `u16`.
        unsafe {
            if copy_len > 0 {
                core::ptr::copy_nonoverlapping(units.as_ptr(), buffer, copy_len);
            }
            buffer.add(copy_len).write(0);
        }
        Some(u32::try_from(copy_len).unwrap_or(0))
    })
    .flatten();
    let len = match copied {
        Some(n) => n,
        None => {
            set_current_last_error(ERROR_MOD_NOT_FOUND);
            0
        }
    };
    trace_named_call("kernel32.dll", "GetModuleFileNameW", u64::from(len));
    len
}

// --- Wave 1A Handlers: FLS ---

/// run_current_thread_fls_destructors - Menjalankan destructor FLS proses-wide untuk thread aktif.
///
/// # Parameters
/// - `ctx`: `ThreadContext` milik thread aktif.
///
/// # Context
/// Wajib dipanggil di luar `FutexLock<RuntimeState>` agar callback guest aman memanggil API Win64.
pub(crate) fn run_current_thread_fls_destructors(ctx: &mut ThreadContext) {
    let (values, gens) = ctx.snapshot_and_clear_fls_values();
    let callbacks = with_runtime(|state| {
        let mut cbs: [FlsCallbackFn; 64] = [None; 64];
        for (idx, item) in cbs.iter_mut().enumerate() {
            if let Ok(idx_u32) = u32::try_from(idx)
                && let Some((proc_gen, cb)) = state.fls_table.get_allocated(idx_u32)
                && proc_gen == gens[idx]
            {
                *item = cb;
            }
        }
        cbs
    })
    .unwrap_or([None; 64]);
    for (cb, val) in callbacks.into_iter().zip(values) {
        if let Some(func) = cb
            && !val.is_null()
        {
            func(val);
        }
    }
}

pub(super) extern "win64" fn win64_fls_alloc(callback: FlsCallbackFn) -> u32 {
    let allocated = with_runtime(|state| state.fls_table.alloc(callback)).flatten();
    let index = match allocated {
        Some((idx, slot_gen)) => {
            let _ = with_current_thread(|ctx| {
                ctx.fls_set_value_gen(idx, core::ptr::null_mut(), slot_gen)
            });
            idx
        }
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            FLS_OUT_OF_INDEXES
        }
    };
    trace_named_call("kernel32.dll", "FlsAlloc", u64::from(index));
    index
}

pub(crate) extern "win64" fn win64_fls_get_value(index: u32) -> *mut u8 {
    let meta = with_runtime(|state| state.fls_table.get_allocated(index)).flatten();
    let ptr = match meta {
        Some((slot_gen, _)) => with_current_thread(|ctx| match ctx.fls_get_value_gen(index, slot_gen) {
            Some(p) => {
                ctx.set_last_error(Win32Error::ERROR_SUCCESS.0);
                p
            }
            None => {
                ctx.set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                core::ptr::null_mut()
            }
        })
        .unwrap_or(core::ptr::null_mut()),
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            core::ptr::null_mut()
        }
    };
    crate::runtime::state::trace_hot_call(
        "kernel32.dll",
        "FlsGetValue",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(super) extern "win64" fn win64_fls_set_value(index: u32, value: *mut u8) -> i32 {
    let meta = with_runtime(|state| state.fls_table.get_allocated(index)).flatten();
    let ok = match meta {
        Some((slot_gen, _)) => with_current_thread(|ctx| {
            if ctx.fls_set_value_gen(index, value, slot_gen) {
                1
            } else {
                ctx.set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                0
            }
        })
        .unwrap_or(0),
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    crate::runtime::state::trace_hot_call("kernel32.dll", "FlsSetValue", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn win64_fls_free(index: u32) -> i32 {
    let removed = with_runtime(|state| state.fls_table.free(index)).flatten();
    let ok = match removed {
        Some((slot_gen, callback)) => {
            let value = with_current_thread(|ctx| ctx.take_fls_value_for_slot(index, slot_gen))
                .unwrap_or(core::ptr::null_mut());
            if let Some(func) = callback
                && !value.is_null()
            {
                func(value);
            }
            1
        }
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "FlsFree", u64::try_from(ok).unwrap_or(0));
    ok
}

// --- Wave 1A Handlers: Waktu, ANSI & Env ---
