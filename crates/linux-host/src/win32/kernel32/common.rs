// Copyright (c) budicuy by dolphin developer 2026
//! Konstanta dasar Win32, `OverlappedLayout`, trap simbol hilang, stdout/console, `ExitProcess`, dan `LastError`.

use core::num::NonZeroUsize;
use core::sync::atomic::Ordering;
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::core::diagnostics::format_missing_symbol;
use windows_runtime::core::handle_table::{HandleEntry, HandleTable};
use windows_runtime::core::nt_types::{
    FileAccessMode, FileCreationDisposition, Handle, ProcessId, ThreadId,
    Win32Error,
};
use windows_runtime::core::unicode::utf16le_to_utf8;

use super::*;
use crate::platform::syscall::{
    FileDescriptor, PROT_EXEC, PROT_NONE,
    PROT_READ, PROT_WRITE, sys_exit_group,
    sys_getpid, sys_write,
};
use crate::runtime::thread::ThreadContext;

pub(super) const FILE_TYPE_UNKNOWN: u32 = 0x0000;
pub(super) const FILE_TYPE_DISK: u32 = 0x0001;
pub(super) const FILE_TYPE_CHAR: u32 = 0x0002;
pub(super) const FILE_TYPE_PIPE: u32 = 0x0003;
pub(super) const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
pub(crate) const MEM_COMMIT: u32 = 0x0000_1000;
pub(crate) const MEM_RESERVE: u32 = 0x0000_2000;
pub(crate) const MEM_DECOMMIT: u32 = 0x0000_4000;
pub(crate) const MEM_RELEASE: u32 = 0x0000_8000;
pub(super) const PAGE_NOACCESS: u32 = 0x01;
pub(super) const PAGE_READONLY: u32 = 0x02;
pub(super) const PAGE_READWRITE: u32 = 0x04;
pub(super) const PAGE_EXECUTE: u32 = 0x10;
pub(super) const PAGE_EXECUTE_READ: u32 = 0x20;
pub(super) const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub(super) const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
pub(super) const FLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
pub(super) const PAGE_SIZE: usize = 4096;
pub(super) const EXIT_CODE_MISSING_SYMBOL: i32 = 127;
pub(super) const CURRENT_THREAD_PSEUDO_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFE;
pub(super) const CONDITION_VARIABLE_LOCKMODE_SHARED: u32 = 0x0000_0001;
pub(super) const DUPLICATE_CLOSE_SOURCE: u32 = 0x0000_0001;
pub(super) const ERROR_NOT_OWNER: u32 = 288;
pub(super) const ERROR_TOO_MANY_POSTS: u32 = 298;
pub(super) const ERROR_TIMEOUT: u32 = 1460;
pub(super) const MAXIMUM_WAIT_OBJECTS: usize = 64;

pub(super) const GENERIC_WRITE: u32 = 0x4000_0000;
pub(super) const GENERIC_READ: u32 = 0x8000_0000;
pub(super) const ERROR_FILE_NOT_FOUND: u32 = 2;
pub(super) const ERROR_MOD_NOT_FOUND: u32 = 126;
pub(super) const ERROR_PROC_NOT_FOUND: u32 = 127;
pub(super) const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
pub(super) const ERROR_ALREADY_EXISTS: u32 = 183;
pub(super) const INVALID_HANDLE_VALUE: u64 = u64::MAX;
pub(super) const INFINITE: u32 = u32::MAX;
pub(super) const ERROR_ACCESS_DENIED: u32 = 5;
pub(super) const ERROR_INVALID_HANDLE: u32 = 6;
pub(super) const ERROR_NO_MORE_FILES: u32 = 18;
pub(super) const ERROR_FILE_EXISTS: u32 = 80;
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(super) const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
pub(super) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(super) const ERROR_NO_MORE_ITEMS: u32 = 259;
pub(super) const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;


pub use crate::runtime::state::{
    RuntimeState, trace_matches_module,
    trace_named_call,
};
pub(crate) use crate::runtime::state::{
    CloseOutcome, LOADER_TRACE_ENABLED, PROCESS_TLS_ALLOCATED_MASK, PROCESS_TLS_GENERATIONS,
    StackWriter, active_exec_heap_alloc, active_exec_heap_free, active_exec_heap_realloc,
    active_heap_alloc, active_heap_free, active_heap_realloc, console_output_fd,
    with_active_exec_heap,
    emit_load_miss, emit_proc_miss, file_fd_for_handle, get_current_last_error,
    get_current_last_nt_status,
    module_info_for_handle_active, readable_fd, set_current_last_error,
    set_current_last_nt_status, set_last_error_code_inner, trace_call, with_active_heap, with_current_thread, with_runtime, writable_fd,
};
pub(super) fn read_ansi_c_str<'a>(ptr: *const u8) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Pemanggil Win64 menjamin string C berakhir `\0`.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Rentang `len` byte valid dan immutable.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(bytes).ok()
}


pub(crate) fn read_wide_c_str(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Pemanggil Win64 menjamin string UTF-16LE berakhir `0u16`.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Rentang `len` code unit valid dan immutable.
    let units = unsafe { core::slice::from_raw_parts(ptr, len) };
    Some(utf16le_to_utf8(units))
}

pub(super) fn write_all(fd: FileDescriptor, data: &[u8]) -> Result<usize, ()> {
    let mut total = 0usize;
    while total < data.len() {
        let remaining = data.get(total..).ok_or(())?;
        let written = sys_write(fd, remaining).map_err(|_| ())?;
        if written == 0 {
            return Err(());
        }
        total = total.checked_add(written).ok_or(())?;
    }
    Ok(total)
}

pub(super) fn align_up_page(size: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = size.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

pub(crate) fn win32_protect_to_linux(protect: u32) -> i32 {
    match protect {
        PAGE_NOACCESS => PROT_NONE,
        PAGE_READONLY => PROT_READ,
        PAGE_READWRITE => PROT_READ | PROT_WRITE,
        PAGE_EXECUTE => PROT_EXEC,
        PAGE_EXECUTE_READ => PROT_READ | PROT_EXEC,
        PAGE_EXECUTE_READWRITE => PROT_READ | PROT_WRITE | PROT_EXEC,
        _ => PROT_READ | PROT_WRITE,
    }
}

pub(super) fn parse_win32_access(desired_access: u32) -> FileAccessMode {
    const GENERIC_ALL: u32 = 0x1000_0000;
    const FILE_READ_DATA: u32 = 0x0000_0001;
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    if (desired_access & GENERIC_ALL) != 0 {
        return FileAccessMode::ReadWrite;
    }
    let read = (desired_access & (GENERIC_READ | FILE_READ_DATA)) != 0;
    let write = (desired_access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
    match (read, write) {
        (true, true) => FileAccessMode::ReadWrite,
        (false, true) => FileAccessMode::WriteOnly,
        _ => FileAccessMode::ReadOnly,
    }
}

/// OverlappedLayout - Layout ABI `OVERLAPPED` Windows x64 (32 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverlappedLayout {
    /// Status penyelesaian I/O (`0` = `STATUS_SUCCESS`, `+0x00`).
    pub internal: u64,
    /// Jumlah byte ditransfer (`+0x08`).
    pub internal_high: u64,
    /// 32-bit bawah offset berkas (`+0x10`).
    pub offset_low: u32,
    /// 32-bit atas offset berkas (`+0x14`).
    pub offset_high: u32,
    /// Handle event opsional (`+0x18`; bit 0 = lewati notifikasi IOCP).
    pub h_event: u64,
}

const _: () = assert!(core::mem::size_of::<OverlappedLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(OverlappedLayout, internal_high) == 0x08);
const _: () = assert!(core::mem::offset_of!(OverlappedLayout, offset_low) == 0x10);
const _: () = assert!(core::mem::offset_of!(OverlappedLayout, h_event) == 0x18);

pub(super) fn pwrite64_all(fd: FileDescriptor, data: &[u8], base_offset: i64) -> Result<usize, ()> {
    let mut written = 0usize;
    while written < data.len() {
        let Some(off) = i64::try_from(written).ok().and_then(|d| base_offset.checked_add(d)) else {
            return Err(());
        };
        let Some(tail) = data.get(written..) else {
            return Err(());
        };
        match crate::platform::syscall::sys_pwrite64(fd, tail, off) {
            Ok(0) => return Err(()),
            Ok(n) => {
                written = written.checked_add(n).ok_or(())?;
            }
            Err(crate::platform::syscall::Errno::EINTR) => {}
            Err(_) => return Err(()),
        }
    }
    Ok(written)
}

pub(crate) fn complete_overlapped_io(
    handle: u64,
    overlapped: *mut OverlappedLayout,
    transferred: u32,
) {
    // SAFETY: Pemanggil menjamin `overlapped` non-null dan menunjuk `OVERLAPPED` 32 byte writable.
    let h_event = unsafe {
        (*overlapped).internal = 0;
        (*overlapped).internal_high = u64::from(transferred);
        (*overlapped).h_event
    };
    let clean_event = h_event & !1u64;
    if clean_event != 0 {
        let _ = win64_set_event(clean_event);
    }
    // Bit 0 pada `hEvent` menandakan penekanan notifikasi IOCP sesuai spesifikasi Win32.
    if (h_event & 1u64) == 0 {
        let ov_addr = u64::try_from(overlapped.addr()).unwrap_or(0);
        super::notify_iocp_for_overlapped_io(handle, transferred, ov_addr);
    }
}

/// complete_overlapped_io_error - Menyelesaikan operasi `OVERLAPPED` dengan kode `NTSTATUS` gagal.
///
/// # Parameters
/// - `handle`: Handle berkas/pipe Win32 yang menyelesaikan operasi.
/// - `overlapped`: Pointer non-null writable ke `OVERLAPPED` (32 byte).
/// - `ntstatus`: Kode status NT gagal (mis. `STATUS_PIPE_BROKEN` / `STATUS_CANCELLED`).
pub(crate) fn complete_overlapped_io_error(
    handle: u64,
    overlapped: *mut OverlappedLayout,
    ntstatus: u64,
) {
    // SAFETY: Pemanggil menjamin `overlapped` non-null dan menunjuk `OVERLAPPED` 32 byte writable.
    let h_event = unsafe {
        (*overlapped).internal = ntstatus;
        (*overlapped).internal_high = 0;
        (*overlapped).h_event
    };
    let clean_event = h_event & !1u64;
    if clean_event != 0 {
        let _ = win64_set_event(clean_event);
    }
    if (h_event & 1u64) == 0 {
        let ov_addr = u64::try_from(overlapped.addr()).unwrap_or(0);
        super::notify_iocp_for_overlapped_io(handle, 0, ov_addr);
    }
}

pub(super) fn parse_win32_disposition(value: u32) -> Option<FileCreationDisposition> {
    match value {
        1 => Some(FileCreationDisposition::CreateNew),
        2 => Some(FileCreationDisposition::CreateAlways),
        3 => Some(FileCreationDisposition::OpenExisting),
        4 => Some(FileCreationDisposition::OpenAlways),
        5 => Some(FileCreationDisposition::TruncateExisting),
        _ => None,
    }
}

pub(super) extern "C" fn handle_missing_symbol(missing_index: u32, caller_rip: u64) -> ! {
    let mut writer = StackWriter::new();
    let written = with_runtime(|state| {
        let idx = usize::try_from(missing_index).unwrap_or(usize::MAX);
        let Some(desc) = state
            .module_loader
            .find_missing_descriptor(idx)
            .or_else(|| state.trap_table().descriptor(idx))
        else {
            return false;
        };
        let lib = core::str::from_utf8(&desc.library).unwrap_or("unknown.dll");
        let lookup = match (&desc.name, desc.ordinal) {
            (Some(name_bytes), _) => {
                SymbolLookup::Name(core::str::from_utf8(name_bytes).unwrap_or("unknown"))
            }
            (None, Some(ord)) => SymbolLookup::Ordinal(ord),
            (None, None) => SymbolLookup::Name("unknown"),
        };
        format_missing_symbol(&mut writer, lib, lookup, VirtualAddress::new(caller_rip)).is_ok()
    })
    .unwrap_or(false);

    if written {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    } else {
        let _ = sys_write(
            FileDescriptor::STANDARD_ERROR,
            b"[MISSING] unknown!unknown\n",
        );
    }
    sys_exit_group(EXIT_CODE_MISSING_SYMBOL);
}

/// common_trap_stub - Trampoline assembly yang menangkap `eax` & `[rsp]` dan memanggil handler Rust.
///
/// # Safety
/// Hanya boleh dipanggil oleh stub 16-byte di `TrapTable` dengan `eax = missing_index`.
#[unsafe(naked)]
pub unsafe extern "C" fn common_trap_stub() {
    core::arch::naked_asm!(
        "mov edi, eax",
        "mov rsi, [rsp]",
        "and rsp, -16",
        "call {handler}",
        "ud2",
        handler = sym handle_missing_symbol,
    );
}

/// common_trap_stub_address - Mengembalikan `VirtualAddress` fungsi `common_trap_stub`.
///
/// # Returns
/// `VirtualAddress` dari entry trampoline trap bersama.
///
/// # Context
/// Dipakai saat membangun `TrapTable`.
pub fn common_trap_stub_address() -> VirtualAddress {
    let addr = (common_trap_stub as *const ()).addr();
    VirtualAddress::new(u64::try_from(addr).unwrap_or(0))
}

// --- Milestone 0 Handlers ---

pub(super) extern "win64" fn win64_get_std_handle(std_handle: u32) -> u64 {
    let result = match std_handle {
        0xFFFF_FFF6 => Handle::STD_INPUT_HANDLE,
        0xFFFF_FFF5 => Handle::STD_OUTPUT_HANDLE,
        0xFFFF_FFF4 => Handle::STD_ERROR_HANDLE,
        _ => Handle::INVALID_HANDLE_VALUE,
    };
    let _ = with_runtime(|state| trace_call(state, "GetStdHandle", result.0));
    result.0
}

pub(super) extern "win64" fn win64_write_file(
    handle: u64,
    buffer: *const u8,
    bytes_to_write: u32,
    bytes_written: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    if buffer.is_null() && bytes_to_write > 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "WriteFile", 0);
        return 0;
    }
    if crate::runtime::hid_hook::is_hid_handle(handle) {
        // SAFETY: `WriteFile` menerima pointer buffer, `bytes_written`, dan `overlapped` valid dari pemanggil Win64.
        let ok = unsafe {
            crate::runtime::hid_hook::handle_hid_write_file(
                handle,
                buffer,
                bytes_to_write,
                bytes_written,
                overlapped.cast::<OverlappedLayout>(),
            )
        };
        trace_named_call("kernel32.dll", "WriteFile", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let pipe_id = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NamedPipe(id)) => Some(id),
        _ => None,
    })
    .flatten();
    if let Some(id) = pipe_id {
        let mut written_local = 0u32;
        let out_ptr = if bytes_written.is_null() {
            &mut written_local
        } else {
            bytes_written
        };
        let ok = crate::ipc::named_pipe::write_named_pipe(
            id,
            buffer,
            bytes_to_write,
            out_ptr,
            overlapped.cast::<OverlappedLayout>(),
        );
        if ok == 1 && !overlapped.is_null() {
            // SAFETY: `out_ptr` baru ditulis oleh `write_named_pipe`.
            let written_val = unsafe { *out_ptr };
            complete_overlapped_io(handle, overlapped.cast::<OverlappedLayout>(), written_val);
        }
        trace_named_call("kernel32.dll", "WriteFile", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let Some(fd) = with_runtime(|state| writable_fd(state, Handle(handle))).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "WriteFile", 0);
        return 0;
    };
    let len = usize::try_from(bytes_to_write).unwrap_or(0);
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Pemanggil Win64 menjamin `buffer` valid sepanjang `bytes_to_write` byte.
        unsafe { core::slice::from_raw_parts(buffer, len) }
    };
    // Lock sudah dilepas sebelum syscall blocking `pwrite64_all`/`write_all`.
    let write_res = if !overlapped.is_null() {
        let ov = overlapped.cast::<OverlappedLayout>();
        // SAFETY: `overlapped` non-null dan menunjuk `OVERLAPPED` 32 byte valid.
        let (off_lo, off_hi) = unsafe { ((*ov).offset_low, (*ov).offset_high) };
        let offset_u64 = (u64::from(off_hi) << 32) | u64::from(off_lo);
        match i64::try_from(offset_u64) {
            Ok(off_i64) => pwrite64_all(fd, slice, off_i64),
            Err(_) => Err(()),
        }
    } else {
        write_all(fd, slice)
    };
    let ok = match write_res {
        Ok(written) => {
            let written_u32 = u32::try_from(written).unwrap_or(bytes_to_write);
            if !bytes_written.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `bytes_written` writable bila non-null.
                unsafe { bytes_written.write(written_u32) };
            }
            if !overlapped.is_null() {
                complete_overlapped_io(handle, overlapped.cast::<OverlappedLayout>(), written_u32);
            }
            1
        }
        Err(()) => 0,
    };
    trace_named_call("kernel32.dll", "WriteFile", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn win64_write_console_w(
    handle: u64,
    buffer: *const u16,
    chars_to_write: u32,
    chars_written: *mut u32,
    _reserved: *mut u8,
) -> i32 {
    let Some(fd) = console_output_fd(Handle(handle)) else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "WriteConsoleW", 0);
        return 0;
    };
    if buffer.is_null() && chars_to_write > 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "WriteConsoleW", 0);
        return 0;
    }
    let count = usize::try_from(chars_to_write).unwrap_or(0);
    let units = if count == 0 {
        &[]
    } else {
        // SAFETY: Pemanggil Win64 menjamin `buffer` valid sepanjang `chars_to_write` elemen `u16`.
        unsafe { core::slice::from_raw_parts(buffer, count) }
    };
    let utf8 = utf16le_to_utf8(units);
    // Lock tidak dipegang selama syscall `write_all`.
    let ok = match write_all(fd, &utf8) {
        Ok(_) => {
            if !chars_written.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `chars_written` writable bila non-null.
                unsafe { chars_written.write(chars_to_write) };
            }
            1
        }
        Err(()) => 0,
    };
    trace_named_call(
        "kernel32.dll",
        "WriteConsoleW",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_get_file_type(handle: u64) -> u32 {
    let file_type = with_runtime(|state| {
        if HandleTable::is_pseudo_console_handle(Handle(handle)).is_some() {
            (FILE_TYPE_CHAR, Win32Error::ERROR_SUCCESS.0)
        } else {
            match state.handles.get(Handle(handle)) {
                Some(HandleEntry::File(_)) => (FILE_TYPE_DISK, Win32Error::ERROR_SUCCESS.0),
                Some(HandleEntry::NamedPipe(_)) => (FILE_TYPE_PIPE, Win32Error::ERROR_SUCCESS.0),
                _ => (FILE_TYPE_UNKNOWN, Win32Error::ERROR_INVALID_HANDLE.0),
            }
        }
    });
    let (res, err) = file_type.unwrap_or((FILE_TYPE_UNKNOWN, Win32Error::ERROR_INVALID_HANDLE.0));
    set_current_last_error(err);
    trace_named_call("kernel32.dll", "GetFileType", u64::from(res));
    res
}

pub(crate) struct StackFmtBuf<'a>(pub(crate) &'a mut SmallVec<[u8; 96]>);

impl core::fmt::Write for StackFmtBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

pub(crate) fn is_loader_trace_enabled() -> bool {
    LOADER_TRACE_ENABLED.load(Ordering::Relaxed)
}

#[inline]
pub(super) fn exit_stack_slot_in_bounds(addr: u64, stack_limit: u64, stack_base: u64) -> bool {
    stack_base > stack_limit
        && addr >= stack_limit
        && addr.checked_add(8).is_some_and(|end| end <= stack_base)
}

pub(crate) extern "win64" fn win64_exit_process(exit_code: u32) -> ! {
    if is_loader_trace_enabled() {
        let mut msg = SmallVec::<[u8; 96]>::new();
        let pid = crate::platform::syscall::sys_getpid();
        let _ = core::fmt::Write::write_fmt(
            &mut StackFmtBuf(&mut msg),
            format_args!("[EXIT pid={pid}] ExitProcess(0x{exit_code:x})"),
        );
        let mut sp: u64 = 0;
        // SAFETY: Membaca register `rsp` hanya untuk diagnostik caller saat `--trace-loader` aktif.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        let (stack_limit, stack_base) =
            with_current_thread(|ctx| ctx.stack_bounds()).unwrap_or((0, 0));
        let mut loc_buf = [0u8; 96];
        let mut found = 0usize;
        for slot in 0..64usize {
            let Some(addr) = sp.checked_add(u64::try_from(slot * 8).unwrap_or(0)) else {
                break;
            };
            if !exit_stack_slot_in_bounds(addr, stack_limit, stack_base) {
                break;
            }
            let Ok(ptr_usize) = usize::try_from(addr) else {
                break;
            };
            let ptr = core::ptr::with_exposed_provenance::<u64>(ptr_usize);
            // SAFETY: Membaca slot stack aktif di atas `rsp` thread ini untuk pencetakan backtrace.
            let candidate = unsafe { ptr.read_unaligned() };
            let n = crate::platform::crash_handler::format_fault_location(candidate, &mut loc_buf);
            if n > 0
                && !loc_buf[..n].starts_with(b"unknown")
                && let Ok(loc) = core::str::from_utf8(&loc_buf[..n])
            {
                let _ = core::fmt::Write::write_fmt(
                    &mut StackFmtBuf(&mut msg),
                    format_args!(" <- {loc}"),
                );
                found += 1;
                if found >= 4 {
                    break;
                }
            } else if exit_code == 0xdead_c0de && slot < 24 && candidate > 0x10000 {
                let _ = core::fmt::Write::write_fmt(
                    &mut StackFmtBuf(&mut msg),
                    format_args!(" [{slot}]=0x{candidate:x}"),
                );
            }
        }
        msg.push(b'\n');
        let _ = sys_write(FileDescriptor::from_raw(2), &msg);
        let _ = with_current_thread(|ctx| ctx.dump_call_ring_to_stderr());
    }
    crate::win32::ntdll::set_process_shutdown_in_progress(true);
    // Kumpulkan callback di dalam borrow singkat, lalu eksekusi DI LUAR `with_runtime`
    // agar `DllMain(DLL_PROCESS_DETACH)` / destructor FLS tidak memicu deadlock maupun aliasing.
    let detach_callbacks = with_runtime(|state| state.module_loader.take_detach_callbacks());
    trace_named_call("kernel32.dll", "ExitProcess", u64::from(exit_code));
    if let Some(cbs) = detach_callbacks {
        crate::runtime::module_loader::execute_pending_callbacks(&cbs);
    }
    let _ = with_current_thread(run_current_thread_fls_destructors);
    super::sync::close_all_open_virtual_devices_on_exit();
    crate::runtime::job_object::terminate_kill_on_close_jobs_on_exit();
    crate::ipc::namespace::run_exit_cleanup_hook();
    sys_exit_group(i32::from_ne_bytes(exit_code.to_ne_bytes()));
}

pub(super) extern "win64" fn win64_get_current_process_id() -> u32 {
    let pid = ProcessId(sys_getpid());
    crate::runtime::state::trace_hot_call("kernel32.dll", "GetCurrentProcessId", u64::from(pid.0));
    pid.0
}

pub(super) extern "win64" fn win64_get_current_thread_id() -> u32 {
    let tid = ThreadId(ThreadContext::fast_current_tid());
    crate::runtime::state::trace_hot_call("kernel32.dll", "GetCurrentThreadId", u64::from(tid.0));
    tid.0
}

pub(crate) fn try_get_current_last_error() -> Option<u32> {
    with_current_thread(|ctx| ctx.get_last_error())
}

pub(crate) extern "win64" fn win64_get_last_error() -> u32 {
    let err = get_current_last_error();
    crate::runtime::state::trace_hot_call("kernel32.dll", "GetLastError", u64::from(err));
    err
}

pub(super) extern "win64" fn win64_set_last_error(code: u32) {
    set_current_last_error(code);
    crate::runtime::state::trace_hot_call("kernel32.dll", "SetLastError", u64::from(code));
}

pub(super) extern "win64" fn win64_get_process_heap() -> u64 {
    let handle = Handle::PROCESS_HEAP_HANDLE.0;
    trace_named_call("kernel32.dll", "GetProcessHeap", handle);
    handle
}

