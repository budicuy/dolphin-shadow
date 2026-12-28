// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi 24 handler API Win64 `extern "win64"`, konteks runtime aktif, dan trace simbol.

use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::diagnostics::{format_missing_symbol, format_symbol_call};
use windows_runtime::handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
use windows_runtime::nt_types::{
    Handle, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, Win32Error,
};
use windows_runtime::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitOutcome,
};
use windows_runtime::symbol_registry::SymbolId;
use windows_runtime::unicode::utf16le_to_utf8;

use crate::allocator::MmapAllocator;
use crate::image_loader::SymbolTraceMode;
use crate::ntsync_device::LinuxNtSyncDevice;
use crate::syscall::{
    FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
    sys_exit_group, sys_getpid, sys_gettid, sys_mmap, sys_munmap, sys_write,
};
use crate::thread_context::ThreadContext;
use crate::trap_thunk::TrapTable;

const FILE_TYPE_UNKNOWN: u32 = 0x0000;
const FILE_TYPE_CHAR: u32 = 0x0002;
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
const PAGE_SIZE: usize = 4096;
const EXIT_CODE_MISSING_SYMBOL: i32 = 127;

struct StackWriter {
    buffer: SmallVec<[u8; 256]>,
}

impl StackWriter {
    fn new() -> Self {
        Self {
            buffer: SmallVec::new(),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buffer
    }
}

impl core::fmt::Write for StackWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.buffer.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

struct HeapBlock {
    ptr: NonNull<u8>,
    size: usize,
}

struct VirtualMapping {
    base: NonNull<u8>,
    len: NonZeroUsize,
}

/// RuntimeState - State global proses yang diakses oleh ke-24 handler `extern "win64"`.
pub struct RuntimeState {
    ntsync: LinuxNtSyncDevice,
    handles: HandleTable,
    thread_context: ThreadContext,
    trap_table: TrapTable,
    trace_mode: SymbolTraceMode,
    heap_blocks: SmallVec<[HeapBlock; 32]>,
    virtual_mappings: SmallVec<[VirtualMapping; 16]>,
    allocator: MmapAllocator,
}

impl RuntimeState {
    /// new - Menyusun `RuntimeState` baru untuk satu sesi eksekusi PE32+.
    ///
    /// # Parameters
    /// - `ntsync`: Driver `/dev/ntsync` aktif.
    /// - `thread_context`: `TEB`/`PEB` teralokasi.
    /// - `trap_table`: Tabel stub simbol hilang `RX`.
    /// - `trace_mode`: Pilihan pelacakan panggilan API (`Disabled`/`Enabled`).
    ///
    /// # Returns
    /// Instance `RuntimeState` siap dipasang sebagai runtime aktif.
    ///
    /// # Context
    /// Tidak melakukan alokasi heap sebelum runtime berjalan.
    pub fn new(
        ntsync: LinuxNtSyncDevice,
        thread_context: ThreadContext,
        trap_table: TrapTable,
        trace_mode: SymbolTraceMode,
    ) -> Self {
        Self {
            ntsync,
            handles: HandleTable::new(),
            thread_context,
            trap_table,
            trace_mode,
            heap_blocks: SmallVec::new(),
            virtual_mappings: SmallVec::new(),
            allocator: MmapAllocator::new(),
        }
    }

    /// thread_context - Mengembalikan referensi immutable ke `ThreadContext`.
    ///
    /// # Returns
    /// Referensi `&ThreadContext`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn thread_context(&self) -> &ThreadContext {
        &self.thread_context
    }

    /// trap_table - Mengembalikan referensi immutable ke `TrapTable`.
    ///
    /// # Returns
    /// Referensi `&TrapTable`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn trap_table(&self) -> &TrapTable {
        &self.trap_table
    }

    fn close_handle_inner(&mut self, handle: Handle) -> i32 {
        if HandleTable::is_pseudo_console_handle(handle).is_some() {
            self.thread_context
                .set_last_error(Win32Error::ERROR_SUCCESS.0);
            return 1;
        }
        let Some(entry) = self.handles.remove(handle) else {
            self.thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            return 0;
        };
        match entry {
            HandleEntry::ConsoleStream(_) => 1,
            HandleEntry::NtSyncEvent(id) => match self.ntsync.close_object(id) {
                Ok(()) => 1,
                Err(_) => {
                    self.thread_context
                        .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                    0
                }
            },
        }
    }
}

impl Drop for RuntimeState {
    fn drop(&mut self) {
        for entry in self.handles.take_all_entries() {
            if let HandleEntry::NtSyncEvent(id) = entry {
                let _ = self.ntsync.close_object(id);
            }
        }
        let allocator = self.allocator;
        for block in self.heap_blocks.drain(..) {
            if let Ok(layout) = Layout::from_size_align(block.size, 16) {
                // SAFETY: Setiap entri `heap_blocks` dialokasikan dengan alignment 16 lewat `allocator`.
                unsafe { allocator.dealloc(block.ptr.as_ptr(), layout) };
            }
        }
        for mapping in self.virtual_mappings.drain(..) {
            let _ = sys_munmap(mapping.base, mapping.len);
        }
    }
}

static ACTIVE_RUNTIME: AtomicPtr<RuntimeState> = AtomicPtr::new(core::ptr::null_mut());

/// ActiveRuntimeGuard - Guard RAII yang menjaga `ACTIVE_RUNTIME` selalu bersih saat keluar.
pub struct ActiveRuntimeGuard;

impl ActiveRuntimeGuard {
    /// install - Memasang pointer `state` sebagai runtime aktif proses saat ini.
    ///
    /// # Parameters
    /// - `state`: Referensi mutable ke `RuntimeState` yang hidup minimal selama guard aktif.
    ///
    /// # Returns
    /// Guard RAII yang mereset `ACTIVE_RUNTIME` ke null saat di-drop.
    ///
    /// # Context
    /// Dipanggil pada jalur eksekusi single-threaded tepat sebelum melompat ke entry point PE64.
    pub fn install(state: &mut RuntimeState) -> Self {
        ACTIVE_RUNTIME.store(core::ptr::from_mut(state), Ordering::Release);
        Self
    }
}

impl Drop for ActiveRuntimeGuard {
    fn drop(&mut self) {
        ACTIVE_RUNTIME.store(core::ptr::null_mut(), Ordering::Release);
    }
}

fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    let ptr = ACTIVE_RUNTIME.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_RUNTIME` hanya dipasang oleh `ActiveRuntimeGuard` pada thread tunggal ini.
    let state = unsafe { &mut *ptr };
    Some(f(state))
}

fn trace_call(state: &RuntimeState, name: &str, result_hex: u64) {
    if state.trace_mode != SymbolTraceMode::Enabled {
        return;
    }
    let mut writer = StackWriter::new();
    if format_symbol_call(&mut writer, "kernel32.dll", name, result_hex).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

fn console_output_fd(handle: Handle) -> Option<FileDescriptor> {
    match HandleTable::is_pseudo_console_handle(handle)? {
        ConsoleStreamKind::StandardOutput => Some(FileDescriptor::STANDARD_OUTPUT),
        ConsoleStreamKind::StandardError => Some(FileDescriptor::STANDARD_ERROR),
        ConsoleStreamKind::StandardInput => None,
    }
}

fn write_all(fd: FileDescriptor, data: &[u8]) -> Result<usize, ()> {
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

fn align_up_page(size: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = size.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

fn win32_protect_to_linux(protect: u32) -> i32 {
    match protect {
        PAGE_NOACCESS => PROT_NONE,
        PAGE_READONLY => PROT_READ,
        PAGE_READWRITE => PROT_READ | PROT_WRITE,
        PAGE_EXECUTE_READ => PROT_READ | PROT_EXEC,
        _ => PROT_READ | PROT_WRITE,
    }
}

/// handle_missing_symbol - Handler akhir ketika kode PE64 memanggil stub trap simbol hilang.
///
/// # Parameters
/// - `missing_index`: Indeks simbol hilang dari register `eax`.
/// - `caller_rip`: Alamat instruksi pemanggil dari `[rsp]`.
///
/// # Context
/// Mencetak pesan `[MISSING] ...` ke `stderr` Linux lalu keluar dengan kode `127`.
extern "C" fn handle_missing_symbol(missing_index: u32, caller_rip: u64) -> ! {
    let mut writer = StackWriter::new();
    let written = with_runtime(|state| {
        let idx = usize::try_from(missing_index).unwrap_or(usize::MAX);
        let Some(desc) = state.trap_table().descriptor(idx) else {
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
/// Dipakai oleh `image_loader` saat membangun `TrapTable`.
pub fn common_trap_stub_address() -> VirtualAddress {
    let addr = (common_trap_stub as *const ()).addr();
    VirtualAddress::new(u64::try_from(addr).unwrap_or(0))
}

extern "win64" fn win64_get_std_handle(std_handle: u32) -> u64 {
    let result = match std_handle {
        0xFFFF_FFF6 => Handle::STD_INPUT_HANDLE,
        0xFFFF_FFF5 => Handle::STD_OUTPUT_HANDLE,
        0xFFFF_FFF4 => Handle::STD_ERROR_HANDLE,
        _ => Handle::INVALID_HANDLE_VALUE,
    };
    let _ = with_runtime(|state| trace_call(state, "GetStdHandle", result.0));
    result.0
}

extern "win64" fn win64_write_file(
    handle: u64,
    buffer: *const u8,
    bytes_to_write: u32,
    bytes_written: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    with_runtime(|state| {
        let Some(fd) = console_output_fd(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "WriteFile", 0);
            return 0;
        };
        if buffer.is_null() && bytes_to_write > 0 {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "WriteFile", 0);
            return 0;
        }
        let len = usize::try_from(bytes_to_write).unwrap_or(0);
        let slice = if len == 0 {
            &[]
        } else {
            // SAFETY: Pemanggil Win64 menjamin `buffer` valid sepanjang `bytes_to_write` byte.
            unsafe { core::slice::from_raw_parts(buffer, len) }
        };
        let ok = match write_all(fd, slice) {
            Ok(written) => {
                if !bytes_written.is_null() {
                    // SAFETY: Pemanggil Win64 menjamin `bytes_written` writable bila non-null.
                    unsafe {
                        bytes_written.write(u32::try_from(written).unwrap_or(bytes_to_write));
                    }
                }
                1
            }
            Err(()) => 0,
        };
        trace_call(state, "WriteFile", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_write_console_w(
    handle: u64,
    buffer: *const u16,
    chars_to_write: u32,
    chars_written: *mut u32,
    _reserved: *mut u8,
) -> i32 {
    with_runtime(|state| {
        let Some(fd) = console_output_fd(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "WriteConsoleW", 0);
            return 0;
        };
        if buffer.is_null() && chars_to_write > 0 {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "WriteConsoleW", 0);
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
        trace_call(state, "WriteConsoleW", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_get_file_type(handle: u64) -> u32 {
    with_runtime(|state| {
        let file_type = if HandleTable::is_pseudo_console_handle(Handle(handle)).is_some() {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_SUCCESS.0);
            FILE_TYPE_CHAR
        } else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            FILE_TYPE_UNKNOWN
        };
        trace_call(state, "GetFileType", u64::from(file_type));
        file_type
    })
    .unwrap_or(FILE_TYPE_UNKNOWN)
}

extern "win64" fn win64_exit_process(exit_code: u32) -> ! {
    let _ = with_runtime(|state| trace_call(state, "ExitProcess", u64::from(exit_code)));
    sys_exit_group(i32::from_ne_bytes(exit_code.to_ne_bytes()));
}

extern "win64" fn win64_get_current_process_id() -> u32 {
    let pid = sys_getpid();
    let _ = with_runtime(|state| trace_call(state, "GetCurrentProcessId", u64::from(pid)));
    pid
}

extern "win64" fn win64_get_current_thread_id() -> u32 {
    let tid = sys_gettid();
    let _ = with_runtime(|state| trace_call(state, "GetCurrentThreadId", u64::from(tid)));
    tid
}

extern "win64" fn win64_get_last_error() -> u32 {
    with_runtime(|state| {
        let err = state.thread_context.get_last_error();
        trace_call(state, "GetLastError", u64::from(err));
        err
    })
    .unwrap_or(0)
}

extern "win64" fn win64_set_last_error(code: u32) {
    let _ = with_runtime(|state| {
        state.thread_context.set_last_error(code);
        trace_call(state, "SetLastError", u64::from(code));
    });
}

extern "win64" fn win64_get_process_heap() -> u64 {
    let handle = Handle::PROCESS_HEAP_HANDLE.0;
    let _ = with_runtime(|state| trace_call(state, "GetProcessHeap", handle));
    handle
}

extern "win64" fn win64_heap_alloc(heap: u64, flags: u32, bytes: u64) -> *mut u8 {
    with_runtime(|state| {
        if Handle(heap) != Handle::PROCESS_HEAP_HANDLE {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "HeapAlloc", 0);
            return core::ptr::null_mut();
        }
        let Ok(size) = usize::try_from(bytes) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "HeapAlloc", 0);
            return core::ptr::null_mut();
        };
        let alloc_size = size.max(1);
        let Ok(layout) = Layout::from_size_align(alloc_size, 16) else {
            trace_call(state, "HeapAlloc", 0);
            return core::ptr::null_mut();
        };
        // SAFETY: `layout` valid dan non-nol.
        let raw = unsafe { state.allocator.alloc(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "HeapAlloc", 0);
            return core::ptr::null_mut();
        };
        if (flags & HEAP_ZERO_MEMORY) != 0 {
            // SAFETY: `ptr` writable sepanjang `alloc_size` byte.
            unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0, alloc_size) };
        }
        state.heap_blocks.push(HeapBlock {
            ptr,
            size: alloc_size,
        });
        trace_call(state, "HeapAlloc", u64::try_from(ptr.as_ptr().addr()).unwrap_or(0));
        ptr.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut())
}

extern "win64" fn win64_heap_realloc(
    heap: u64,
    flags: u32,
    mem: *mut u8,
    bytes: u64,
) -> *mut u8 {
    with_runtime(|state| {
        if Handle(heap) != Handle::PROCESS_HEAP_HANDLE {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "HeapReAlloc", 0);
            return core::ptr::null_mut();
        }
        let Ok(new_size) = usize::try_from(bytes) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "HeapReAlloc", 0);
            return core::ptr::null_mut();
        };
        let Some(pos) = state
            .heap_blocks
            .iter()
            .position(|block| block.ptr.as_ptr() == mem)
        else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "HeapReAlloc", 0);
            return core::ptr::null_mut();
        };
        let old_size = state.heap_blocks[pos].size;
        let alloc_size = new_size.max(1);
        let Ok(old_layout) = Layout::from_size_align(old_size, 16) else {
            trace_call(state, "HeapReAlloc", 0);
            return core::ptr::null_mut();
        };
        // SAFETY: `mem` berasal dari `state.allocator` dengan `old_layout`.
        let raw = unsafe { state.allocator.realloc(mem, old_layout, alloc_size) };
        let Some(new_ptr) = NonNull::new(raw) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "HeapReAlloc", 0);
            return core::ptr::null_mut();
        };
        if (flags & HEAP_ZERO_MEMORY) != 0 && alloc_size > old_size {
            // SAFETY: Sisa ruang `(new_ptr + old_size .. new_ptr + alloc_size)` valid dan writable.
            unsafe {
                core::ptr::write_bytes(new_ptr.byte_add(old_size).as_ptr(), 0, alloc_size - old_size);
            }
        }
        state.heap_blocks[pos] = HeapBlock {
            ptr: new_ptr,
            size: alloc_size,
        };
        trace_call(
            state,
            "HeapReAlloc",
            u64::try_from(new_ptr.as_ptr().addr()).unwrap_or(0),
        );
        new_ptr.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut())
}

extern "win64" fn win64_heap_free(heap: u64, _flags: u32, mem: *mut u8) -> i32 {
    with_runtime(|state| {
        if Handle(heap) != Handle::PROCESS_HEAP_HANDLE {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "HeapFree", 0);
            return 0;
        }
        if mem.is_null() {
            trace_call(state, "HeapFree", 1);
            return 1;
        }
        let Some(pos) = state
            .heap_blocks
            .iter()
            .position(|block| block.ptr.as_ptr() == mem)
        else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "HeapFree", 0);
            return 0;
        };
        let block = state.heap_blocks.swap_remove(pos);
        if let Ok(layout) = Layout::from_size_align(block.size, 16) {
            // SAFETY: `block.ptr` dimiliki oleh `heap_blocks` dan dilepas tepat sekali.
            unsafe { state.allocator.dealloc(block.ptr.as_ptr(), layout) };
        }
        trace_call(state, "HeapFree", 1);
        1
    })
    .unwrap_or(0)
}

extern "win64" fn win64_virtual_alloc(
    address: *mut u8,
    size: u64,
    _alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    with_runtime(|state| {
        let Ok(raw_size) = usize::try_from(size) else {
            trace_call(state, "VirtualAlloc", 0);
            return core::ptr::null_mut();
        };
        let Some(len) = align_up_page(raw_size.max(1)) else {
            trace_call(state, "VirtualAlloc", 0);
            return core::ptr::null_mut();
        };
        let hint = if address.is_null() {
            None
        } else {
            u64::try_from(address.addr()).ok().map(VirtualAddress::new)
        };
        let prot = win32_protect_to_linux(protect);
        let Ok(base) = sys_mmap(hint, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, None, 0) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "VirtualAlloc", 0);
            return core::ptr::null_mut();
        };
        state.virtual_mappings.push(VirtualMapping { base, len });
        trace_call(
            state,
            "VirtualAlloc",
            u64::try_from(base.as_ptr().addr()).unwrap_or(0),
        );
        base.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut())
}

extern "win64" fn win64_virtual_free(address: *mut u8, _size: u64, _free_type: u32) -> i32 {
    with_runtime(|state| {
        let Some(pos) = state
            .virtual_mappings
            .iter()
            .position(|mapping| mapping.base.as_ptr() == address)
        else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "VirtualFree", 0);
            return 0;
        };
        let mapping = state.virtual_mappings.swap_remove(pos);
        let ok = if sys_munmap(mapping.base, mapping.len).is_ok() {
            1
        } else {
            0
        };
        trace_call(state, "VirtualFree", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_tls_alloc() -> u32 {
    with_runtime(|state| {
        let index = match state.thread_context.tls_alloc() {
            Some(idx) => idx,
            None => {
                state
                    .thread_context
                    .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                TLS_OUT_OF_INDEXES
            }
        };
        trace_call(state, "TlsAlloc", u64::from(index));
        index
    })
    .unwrap_or(TLS_OUT_OF_INDEXES)
}

extern "win64" fn win64_tls_get_value(index: u32) -> *mut u8 {
    with_runtime(|state| {
        let Some(ptr) = state.thread_context.tls_get_ptr(index) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "TlsGetValue", 0);
            return core::ptr::null_mut();
        };
        state
            .thread_context
            .set_last_error(Win32Error::ERROR_SUCCESS.0);
        trace_call(state, "TlsGetValue", u64::try_from(ptr.addr()).unwrap_or(0));
        ptr
    })
    .unwrap_or(core::ptr::null_mut())
}

extern "win64" fn win64_tls_set_value(index: u32, value: *mut u8) -> i32 {
    with_runtime(|state| {
        let ok = if state.thread_context.tls_set_ptr(index, value) {
            1
        } else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        };
        trace_call(state, "TlsSetValue", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_tls_free(index: u32) -> i32 {
    with_runtime(|state| {
        let ok = if state.thread_context.tls_free(index) {
            1
        } else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        };
        trace_call(state, "TlsFree", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_create_event_w(
    _attrs: *mut u8,
    manual_reset: i32,
    initial_state: i32,
    _name: *const u16,
) -> u64 {
    with_runtime(|state| {
        let reset_mode = EventResetMode::from_win32_flag(manual_reset);
        let init_state = InitialEventState::from_win32_flag(initial_state);
        let Ok(object_id) = state.ntsync.create_event(reset_mode, init_state) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "CreateEventW", 0);
            return 0;
        };
        let Some(handle) = state.handles.insert(HandleEntry::NtSyncEvent(object_id)) else {
            let _ = state.ntsync.close_object(object_id);
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, "CreateEventW", 0);
            return 0;
        };
        trace_call(state, "CreateEventW", handle.0);
        handle.0
    })
    .unwrap_or(0)
}

extern "win64" fn win64_set_event(handle: u64) -> i32 {
    with_runtime(|state| {
        let Some(HandleEntry::NtSyncEvent(object_id)) = state.handles.get(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "SetEvent", 0);
            return 0;
        };
        let ok = if state.ntsync.set_event(object_id).is_ok() {
            1
        } else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        };
        trace_call(state, "SetEvent", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_reset_event(handle: u64) -> i32 {
    with_runtime(|state| {
        let Some(HandleEntry::NtSyncEvent(object_id)) = state.handles.get(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "ResetEvent", 0);
            return 0;
        };
        let ok = if state.ntsync.reset_event(object_id).is_ok() {
            1
        } else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        };
        trace_call(state, "ResetEvent", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_wait_for_single_object(handle: u64, timeout_ms: u32) -> u32 {
    with_runtime(|state| {
        let Some(HandleEntry::NtSyncEvent(object_id)) = state.handles.get(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "WaitForSingleObject", u64::from(WAIT_FAILED));
            return WAIT_FAILED;
        };
        let outcome = match state.ntsync.wait_single(object_id, timeout_ms) {
            Ok(NtSyncWaitOutcome::Signaled) => WAIT_OBJECT_0,
            Ok(NtSyncWaitOutcome::TimedOut) => WAIT_TIMEOUT,
            Err(_) => {
                state
                    .thread_context
                    .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                WAIT_FAILED
            }
        };
        trace_call(state, "WaitForSingleObject", u64::from(outcome));
        outcome
    })
    .unwrap_or(WAIT_FAILED)
}

extern "win64" fn win64_close_handle(handle: u64) -> i32 {
    with_runtime(|state| {
        let ok = state.close_handle_inner(Handle(handle));
        trace_call(state, "CloseHandle", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

/// handler_address - Mengembalikan `VirtualAddress` handler `extern "win64"` untuk `id`.
///
/// # Parameters
/// - `id`: Varian `SymbolId` Milestone 0.
///
/// # Returns
/// `VirtualAddress` alamat fungsi handler di binary host.
///
/// # Context
/// Dipakai saat menambal slot IAT untuk setiap simbol berstatus `SymbolStatus::Ready`.
pub fn handler_address(id: SymbolId) -> VirtualAddress {
    let raw = match id {
        SymbolId::GetStdHandle => (win64_get_std_handle as *const ()).addr(),
        SymbolId::WriteFile => (win64_write_file as *const ()).addr(),
        SymbolId::WriteConsoleW => (win64_write_console_w as *const ()).addr(),
        SymbolId::GetFileType => (win64_get_file_type as *const ()).addr(),
        SymbolId::ExitProcess => (win64_exit_process as *const ()).addr(),
        SymbolId::GetCurrentProcessId => (win64_get_current_process_id as *const ()).addr(),
        SymbolId::GetCurrentThreadId => (win64_get_current_thread_id as *const ()).addr(),
        SymbolId::GetLastError => (win64_get_last_error as *const ()).addr(),
        SymbolId::SetLastError => (win64_set_last_error as *const ()).addr(),
        SymbolId::GetProcessHeap => (win64_get_process_heap as *const ()).addr(),
        SymbolId::HeapAlloc => (win64_heap_alloc as *const ()).addr(),
        SymbolId::HeapReAlloc => (win64_heap_realloc as *const ()).addr(),
        SymbolId::HeapFree => (win64_heap_free as *const ()).addr(),
        SymbolId::VirtualAlloc => (win64_virtual_alloc as *const ()).addr(),
        SymbolId::VirtualFree => (win64_virtual_free as *const ()).addr(),
        SymbolId::TlsAlloc => (win64_tls_alloc as *const ()).addr(),
        SymbolId::TlsGetValue => (win64_tls_get_value as *const ()).addr(),
        SymbolId::TlsSetValue => (win64_tls_set_value as *const ()).addr(),
        SymbolId::TlsFree => (win64_tls_free as *const ()).addr(),
        SymbolId::CreateEventW => (win64_create_event_w as *const ()).addr(),
        SymbolId::SetEvent => (win64_set_event as *const ()).addr(),
        SymbolId::ResetEvent => (win64_reset_event as *const ()).addr(),
        SymbolId::WaitForSingleObject => (win64_wait_for_single_object as *const ()).addr(),
        SymbolId::CloseHandle => (win64_close_handle as *const ()).addr(),
    };
    VirtualAddress::new(u64::try_from(raw).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_runtime::symbol_registry::MILESTONE_ZERO_SYMBOLS;

    #[test]
    fn win64_api_maps_all_twenty_four_symbol_ids_to_distinct_nonzero_handlers() {
        let mut seen = SmallVec::<[VirtualAddress; 24]>::new();
        for entry in MILESTONE_ZERO_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0);
            assert!(!seen.contains(&addr));
            seen.push(addr);
        }
        assert_eq!(seen.len(), 24);
    }

    #[test]
    fn win64_api_close_pseudo_handle_and_double_close_event_behave_safely() {
        let ntsync = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync available: {err:?}"),
        };
        let thread_context =
            match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
                Ok(ctx) => ctx,
                Err(err) => panic!("expected thread context: {err:?}"),
            };
        let trap_table = match TrapTable::build(SmallVec::new(), common_trap_stub_address()) {
            Ok(table) => table,
            Err(err) => panic!("expected empty trap table: {err:?}"),
        };
        let mut state = RuntimeState::new(
            ntsync,
            thread_context,
            trap_table,
            SymbolTraceMode::Disabled,
        );

        assert_eq!(state.close_handle_inner(Handle::STD_OUTPUT_HANDLE), 1);

        let object_id = match state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        {
            Ok(id) => id,
            Err(err) => panic!("expected kernel event: {err:?}"),
        };
        let handle = match state.handles.insert(HandleEntry::NtSyncEvent(object_id)) {
            Some(h) => h,
            None => panic!("expected handle insert"),
        };

        assert_eq!(state.close_handle_inner(handle), 1);
        assert_eq!(state.close_handle_inner(handle), 0);
        assert_eq!(
            state.thread_context.get_last_error(),
            Win32Error::ERROR_INVALID_HANDLE.0
        );
    }

    #[test]
    fn win64_api_rejects_write_to_standard_input_handle() {
        assert_eq!(console_output_fd(Handle::STD_INPUT_HANDLE), None);
        assert_eq!(
            console_output_fd(Handle::STD_OUTPUT_HANDLE),
            Some(FileDescriptor::STANDARD_OUTPUT)
        );
        assert_eq!(
            console_output_fd(Handle::STD_ERROR_HANDLE),
            Some(FileDescriptor::STANDARD_ERROR)
        );
    }

    #[test]
    fn win64_api_runtime_drop_closes_remaining_ntsync_events() {
        let ntsync = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync available: {err:?}"),
        };
        let thread_context =
            match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
                Ok(ctx) => ctx,
                Err(err) => panic!("expected thread context: {err:?}"),
            };
        let trap_table = match TrapTable::build(SmallVec::new(), common_trap_stub_address()) {
            Ok(table) => table,
            Err(err) => panic!("expected empty trap table: {err:?}"),
        };
        let mut state = RuntimeState::new(
            ntsync,
            thread_context,
            trap_table,
            SymbolTraceMode::Disabled,
        );
        let object_id = match state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        {
            Ok(id) => id,
            Err(err) => panic!("expected kernel event: {err:?}"),
        };
        let _handle = state.handles.insert(HandleEntry::NtSyncEvent(object_id));
        drop(state);

        // Setelah `RuntimeState` di-drop, fd kernel event wajib sudah tertutup (`EBADF = 9`).
        assert_eq!(
            crate::syscall::sys_close(FileDescriptor::from_raw(
                i32::try_from(object_id.0).unwrap_or(-1)
            )),
            Err(crate::syscall::Errno(9))
        );
    }
}
