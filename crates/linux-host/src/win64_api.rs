// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi handler API Win64 `extern "win64"` (M0 + Wave 1A), konteks runtime aktif, dan trace simbol.

use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::diagnostics::{format_missing_symbol, format_symbol_call};
use windows_runtime::handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
use windows_runtime::nt_types::{
    FileAccessMode, FileCreationDisposition, FileDescriptorRaw, Handle, ModuleHandle,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, Win32Error,
};
use windows_runtime::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitOutcome,
};
use windows_runtime::symbol_registry::{SymbolId, SymbolRegistry};
use windows_runtime::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use crate::allocator::MmapAllocator;
use crate::image_loader::SymbolTraceMode;
use crate::module_loader::ModuleLoader;
use crate::msvcrt_api::{CrtAllocation, CrtFile};
use crate::ntsync_device::LinuxNtSyncDevice;
use crate::syscall::{
    Errno, FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
    SEEK_CUR, SEEK_END, SEEK_SET, sys_clock_gettime_monotonic_ns, sys_close, sys_exit_group,
    sys_fstat_size, sys_fsync, sys_getpid, sys_gettid, sys_lseek, sys_mmap, sys_munmap,
    sys_nanosleep, sys_read, sys_write,
};
use crate::thread_context::{FlsCallbackFn, ThreadContext};
use crate::trap_thunk::TrapTable;

const FILE_TYPE_UNKNOWN: u32 = 0x0000;
const FILE_TYPE_DISK: u32 = 0x0001;
const FILE_TYPE_CHAR: u32 = 0x0002;
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
const FLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
const PAGE_SIZE: usize = 4096;
const EXIT_CODE_MISSING_SYMBOL: i32 = 127;

const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const ERROR_ALREADY_EXISTS: u32 = 183;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

/// Handle sintetis modul builtin `kernel32.dll`.
pub const BUILTIN_KERNEL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0001);
/// Handle sintetis modul builtin `msvcrt.dll`.
pub const BUILTIN_MSVCRT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0002);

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

/// RuntimeState - State global proses yang diakses oleh seluruh handler `extern "win64"`.
pub struct RuntimeState {
    ntsync: LinuxNtSyncDevice,
    handles: HandleTable,
    pub(crate) thread_context: ThreadContext,
    trap_table: TrapTable,
    pub(crate) module_loader: ModuleLoader,
    main_module: ModuleHandle,
    trace_mode: SymbolTraceMode,
    heap_blocks: SmallVec<[HeapBlock; 32]>,
    virtual_mappings: SmallVec<[VirtualMapping; 16]>,
    pub(crate) crt_allocs: SmallVec<[CrtAllocation; 32]>,
    pub(crate) crt_files: SmallVec<[NonNull<CrtFile>; 16]>,
    pub(crate) allocator: MmapAllocator,
}

impl RuntimeState {
    /// new - Menyusun `RuntimeState` baru untuk satu sesi eksekusi PE32+.
    ///
    /// # Parameters
    /// - `ntsync`: Driver `/dev/ntsync` aktif.
    /// - `thread_context`: `TEB`/`PEB` teralokasi beserta array `gs:[0x58]`.
    /// - `trap_table`: Tabel stub simbol hilang `RX` tambahan.
    /// - `module_loader`: Pengelola multi-DLL beserta `BuiltinModuleRegistry`.
    /// - `trace_mode`: Pilihan pencatatan `[CALL]` pada `stderr`.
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
        module_loader: ModuleLoader,
        trace_mode: SymbolTraceMode,
    ) -> Self {
        Self {
            ntsync,
            handles: HandleTable::new(),
            thread_context,
            trap_table,
            module_loader,
            main_module: ModuleHandle(0),
            trace_mode,
            heap_blocks: SmallVec::new(),
            virtual_mappings: SmallVec::new(),
            crt_allocs: SmallVec::new(),
            crt_files: SmallVec::new(),
            allocator: MmapAllocator::new(),
        }
    }

    /// set_main_module - Menyimpan handle executable utama untuk `GetModuleHandle(NULL)`.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` berkas `.exe` utama.
    ///
    /// # Context
    /// Dipanggil tepat setelah executable utama dipetakan oleh `ModuleLoader`.
    pub fn set_main_module(&mut self, handle: ModuleHandle) {
        self.main_module = handle;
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

    /// shutdown_gracefully - Menjalankan `DLL_PROCESS_DETACH` LIFO dan seluruh destructor FLS.
    ///
    /// # Context
    /// Dipanggil di luar borrow `ACTIVE_RUNTIME` atau pada unit test.
    pub fn shutdown_gracefully(&mut self) {
        self.module_loader.detach_all_modules();
        self.thread_context.run_fls_destructors();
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
            HandleEntry::NtSyncEvent(id)
            | HandleEntry::NtSyncMutex(id)
            | HandleEntry::NtSyncSemaphore(id) => match self.ntsync.close_object(id) {
                Ok(()) => 1,
                Err(_) => {
                    self.thread_context
                        .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
                    0
                }
            },
            HandleEntry::Thread(_) => 1,
            HandleEntry::File(raw_fd) => match sys_close(FileDescriptor::from_raw(raw_fd.0)) {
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
            match entry {
                HandleEntry::NtSyncEvent(id)
                | HandleEntry::NtSyncMutex(id)
                | HandleEntry::NtSyncSemaphore(id) => {
                    let _ = self.ntsync.close_object(id);
                }
                HandleEntry::File(raw_fd) => {
                    let _ = sys_close(FileDescriptor::from_raw(raw_fd.0));
                }
                HandleEntry::ConsoleStream(_) | HandleEntry::Thread(_) => {}
            }
        }
        let allocator = self.allocator;
        for file_ptr in self.crt_files.drain(..) {
            // SAFETY: Setiap entri `crt_files` dimiliki unik oleh `RuntimeState`.
            unsafe {
                let file = file_ptr.as_ref();
                if file.open {
                    let _ = sys_close(file.fd);
                }
                if let Ok(layout) = Layout::new::<CrtFile>().align_to(16) {
                    allocator.dealloc(file_ptr.cast::<u8>().as_ptr(), layout);
                }
            }
        }
        for alloc_entry in self.crt_allocs.drain(..) {
            if let Ok(layout) = Layout::from_size_align(alloc_entry.size, alloc_entry.align) {
                // SAFETY: Setiap entri `crt_allocs` dialokasikan lewat `allocator`.
                unsafe { allocator.dealloc(alloc_entry.ptr.as_ptr(), layout) };
            }
        }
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
    /// - `state`: Referensi mutable ke `RuntimeState`.
    ///
    /// # Returns
    /// Guard RAII yang mereset `ACTIVE_RUNTIME` ke null saat di-drop.
    ///
    /// # Context
    /// Dipanggil pada jalur eksekusi single-threaded tepat sebelum melompat ke kode PE64.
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

/// with_active_runtime - Mengeksekusi closure dengan akses mutable ke `RuntimeState` aktif.
///
/// # Parameters
/// - `f`: Closure yang menerima `&mut RuntimeState`.
///
/// # Returns
/// `Some(R)` bila runtime terpasang, atau `None` selain itu.
///
/// # Context
/// Dipakai oleh handler `win64_api` dan `msvcrt_api`.
pub(crate) fn with_active_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    let ptr = ACTIVE_RUNTIME.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_RUNTIME` hanya dipasang oleh `ActiveRuntimeGuard` pada thread tunggal ini.
    let state = unsafe { &mut *ptr };
    Some(f(state))
}

fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    with_active_runtime(f)
}

/// trace_named_call - Mencetak baris `[CALL]` ke `stderr` bila `SymbolTraceMode::Enabled`.
///
/// # Parameters
/// - `library`: Nama DLL kanonis.
/// - `name`: Nama simbol fungsi.
/// - `result_hex`: Nilai kembalian mentah 64-bit.
///
/// # Context
/// Dipakai bersama oleh `win64_api` dan `msvcrt_api`.
pub(crate) fn trace_named_call(library: &str, name: &str, result_hex: u64) {
    let _ = with_active_runtime(|state| {
        if state.trace_mode != SymbolTraceMode::Enabled {
            return;
        }
        let mut writer = StackWriter::new();
        if format_symbol_call(&mut writer, library, name, result_hex).is_ok() {
            let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
        }
    });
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

fn writable_fd(state: &RuntimeState, handle: Handle) -> Option<FileDescriptor> {
    if let Some(fd) = console_output_fd(handle) {
        return Some(fd);
    }
    match state.handles.get(handle)? {
        HandleEntry::File(raw_fd) => Some(FileDescriptor::from_raw(raw_fd.0)),
        HandleEntry::ConsoleStream(ConsoleStreamKind::StandardOutput) => {
            Some(FileDescriptor::STANDARD_OUTPUT)
        }
        HandleEntry::ConsoleStream(ConsoleStreamKind::StandardError) => {
            Some(FileDescriptor::STANDARD_ERROR)
        }
        _ => None,
    }
}

fn readable_fd(state: &RuntimeState, handle: Handle) -> Option<FileDescriptor> {
    if HandleTable::is_pseudo_console_handle(handle) == Some(ConsoleStreamKind::StandardInput) {
        return Some(FileDescriptor::STANDARD_INPUT);
    }
    match state.handles.get(handle)? {
        HandleEntry::File(raw_fd) => Some(FileDescriptor::from_raw(raw_fd.0)),
        _ => None,
    }
}

fn read_ansi_c_str<'a>(ptr: *const u8) -> Option<&'a str> {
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

fn read_wide_c_str(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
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

fn parse_win32_access(desired_access: u32) -> FileAccessMode {
    let read = (desired_access & GENERIC_READ) != 0;
    let write = (desired_access & GENERIC_WRITE) != 0;
    match (read, write) {
        (true, true) => FileAccessMode::ReadWrite,
        (false, true) => FileAccessMode::WriteOnly,
        _ => FileAccessMode::ReadOnly,
    }
}

fn parse_win32_disposition(value: u32) -> Option<FileCreationDisposition> {
    match value {
        1 => Some(FileCreationDisposition::CreateNew),
        2 => Some(FileCreationDisposition::CreateAlways),
        3 => Some(FileCreationDisposition::OpenExisting),
        4 => Some(FileCreationDisposition::OpenAlways),
        5 => Some(FileCreationDisposition::TruncateExisting),
        _ => None,
    }
}

extern "C" fn handle_missing_symbol(missing_index: u32, caller_rip: u64) -> ! {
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
        let Some(fd) = writable_fd(state, Handle(handle)) else {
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
        } else if matches!(state.handles.get(Handle(handle)), Some(HandleEntry::File(_))) {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_SUCCESS.0);
            FILE_TYPE_DISK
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
    // Kumpulkan callback di dalam borrow singkat, lalu eksekusi DI LUAR `with_runtime`
    // agar `DllMain(DLL_PROCESS_DETACH)` / destructor FLS tidak memicu aliasing `&mut RuntimeState`.
    let pending = with_runtime(|state| {
        let detach = state.module_loader.take_detach_callbacks();
        let fls = state.thread_context.take_all_fls_destructors();
        trace_call(state, "ExitProcess", u64::from(exit_code));
        (detach, fls)
    });
    if let Some((detach_callbacks, (fls_callbacks, fls_count))) = pending {
        crate::module_loader::execute_pending_callbacks(&detach_callbacks);
        for (callback, value) in fls_callbacks.into_iter().take(fls_count) {
            if let Some(func) = callback {
                func(value);
            }
        }
    }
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
        trace_call(
            state,
            "HeapAlloc",
            u64::try_from(ptr.as_ptr().addr()).unwrap_or(0),
        );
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
            // SAFETY: Sisa ruang writable sepanjang `alloc_size - old_size`.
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

// --- Wave 1A Handlers: Modul & DLL ---

fn load_library_by_str(name: &str, api_name: &str) -> u64 {
    let outcome = with_runtime(|state| {
        let RuntimeState {
            module_loader,
            thread_context,
            ..
        } = state;
        match module_loader.load_library_deferred(name, thread_context) {
            Ok((handle, pending)) => {
                trace_call(state, api_name, handle.0);
                Ok((handle, pending))
            }
            Err(_) => {
                thread_context.set_last_error(ERROR_MOD_NOT_FOUND);
                trace_call(state, api_name, 0);
                Err(())
            }
        }
    });
    match outcome {
        Some(Ok((handle, pending))) => {
            crate::module_loader::execute_pending_callbacks(&pending);
            handle.0
        }
        _ => 0,
    }
}

extern "win64" fn win64_load_library_a(name_ptr: *const u8) -> u64 {
    let Some(name) = read_ansi_c_str(name_ptr) else {
        return 0;
    };
    load_library_by_str(name, "LoadLibraryA")
}

extern "win64" fn win64_load_library_w(name_ptr: *const u16) -> u64 {
    let Some(name_bytes) = read_wide_c_str(name_ptr) else {
        return 0;
    };
    let Ok(name) = core::str::from_utf8(&name_bytes) else {
        return 0;
    };
    load_library_by_str(name, "LoadLibraryW")
}

extern "win64" fn win64_free_library(module: u64) -> i32 {
    let outcome = with_runtime(|state| match state
        .module_loader
        .free_library_deferred(ModuleHandle(module))
    {
        Some(pending) => {
            trace_call(state, "FreeLibrary", 1);
            Some(pending)
        }
        None => {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "FreeLibrary", 0);
            None
        }
    })
    .flatten();
    match outcome {
        Some(Some(cb)) => {
            cb.execute();
            1
        }
        Some(None) => 1,
        None => 0,
    }
}

fn get_module_handle_by_opt_str(name: Option<&str>, api_name: &str) -> u64 {
    with_runtime(|state| {
        let handle = match name {
            None => Some(state.main_module),
            Some(text) => state.module_loader.get_module_handle_by_name(text),
        };
        match handle {
            Some(h) => {
                trace_call(state, api_name, h.0);
                h.0
            }
            None => {
                state.thread_context.set_last_error(ERROR_MOD_NOT_FOUND);
                trace_call(state, api_name, 0);
                0
            }
        }
    })
    .unwrap_or(0)
}

extern "win64" fn win64_get_module_handle_a(name_ptr: *const u8) -> u64 {
    let name = if name_ptr.is_null() {
        None
    } else {
        read_ansi_c_str(name_ptr)
    };
    get_module_handle_by_opt_str(name, "GetModuleHandleA")
}

extern "win64" fn win64_get_module_handle_w(name_ptr: *const u16) -> u64 {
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

extern "win64" fn win64_get_module_handle_ex_a(
    flags: u32,
    name_or_addr: *const u8,
    out_module: *mut u64,
) -> i32 {
    if out_module.is_null() {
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
        with_runtime(|state| state.module_loader.get_module_handle_by_name(name)).flatten()
    };
    match handle {
        Some(h) => {
            // SAFETY: `out_module` sudah dicek non-null dan writable sesuai kontrak Win32.
            unsafe { out_module.write(h.0) };
            trace_named_call("kernel32.dll", "GetModuleHandleExA", 1);
            1
        }
        None => {
            let _ = with_runtime(|state| state.thread_context.set_last_error(ERROR_MOD_NOT_FOUND));
            trace_named_call("kernel32.dll", "GetModuleHandleExA", 0);
            0
        }
    }
}

extern "win64" fn win64_get_module_handle_ex_w(
    flags: u32,
    name_or_addr: *const u16,
    out_module: *mut u64,
) -> i32 {
    if out_module.is_null() {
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
        with_runtime(|state| state.module_loader.get_module_handle_by_name(name)).flatten()
    };
    match handle {
        Some(h) => {
            // SAFETY: `out_module` sudah dicek non-null dan writable sesuai kontrak Win32.
            unsafe { out_module.write(h.0) };
            trace_named_call("kernel32.dll", "GetModuleHandleExW", 1);
            1
        }
        None => {
            let _ = with_runtime(|state| state.thread_context.set_last_error(ERROR_MOD_NOT_FOUND));
            trace_named_call("kernel32.dll", "GetModuleHandleExW", 0);
            0
        }
    }
}

extern "win64" fn win64_get_proc_address(module: u64, proc_name_or_ord: *const u8) -> u64 {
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
    with_runtime(|state| {
        let target = state
            .module_loader
            .get_proc_address(ModuleHandle(module), lookup);
        match target {
            Some(va) => {
                trace_call(state, "GetProcAddress", va.as_u64());
                va.as_u64()
            }
            None => {
                state.thread_context.set_last_error(ERROR_PROC_NOT_FOUND);
                trace_call(state, "GetProcAddress", 0);
                0
            }
        }
    })
    .unwrap_or(0)
}

extern "win64" fn win64_get_module_file_name_w(
    module: u64,
    buffer: *mut u16,
    capacity: u32,
) -> u32 {
    if buffer.is_null() || capacity == 0 {
        return 0;
    }
    with_runtime(|state| {
        let handle = if module == 0 {
            state.main_module
        } else {
            ModuleHandle(module)
        };
        let Some(units) = state.module_loader.get_module_file_name_w(handle) else {
            state.thread_context.set_last_error(ERROR_MOD_NOT_FOUND);
            trace_call(state, "GetModuleFileNameW", 0);
            return 0;
        };
        let max_chars = usize::try_from(capacity).unwrap_or(0).saturating_sub(1);
        let copy_len = units.len().min(max_chars);
        // SAFETY: `buffer` writable sepanjang `capacity` code unit `u16`.
        unsafe {
            if copy_len > 0 {
                core::ptr::copy_nonoverlapping(units.as_ptr(), buffer, copy_len);
            }
            buffer.add(copy_len).write(0);
        }
        let written = u32::try_from(copy_len).unwrap_or(0);
        trace_call(state, "GetModuleFileNameW", u64::from(written));
        written
    })
    .unwrap_or(0)
}

// --- Wave 1A Handlers: FLS ---

extern "win64" fn win64_fls_alloc(callback: FlsCallbackFn) -> u32 {
    with_runtime(|state| {
        let index = match state.thread_context.fls_alloc(callback) {
            Some(idx) => idx,
            None => {
                state
                    .thread_context
                    .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                FLS_OUT_OF_INDEXES
            }
        };
        trace_call(state, "FlsAlloc", u64::from(index));
        index
    })
    .unwrap_or(FLS_OUT_OF_INDEXES)
}

extern "win64" fn win64_fls_get_value(index: u32) -> *mut u8 {
    with_runtime(|state| {
        let Some(ptr) = state.thread_context.fls_get_value(index) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "FlsGetValue", 0);
            return core::ptr::null_mut();
        };
        state
            .thread_context
            .set_last_error(Win32Error::ERROR_SUCCESS.0);
        trace_call(state, "FlsGetValue", u64::try_from(ptr.addr()).unwrap_or(0));
        ptr
    })
    .unwrap_or(core::ptr::null_mut())
}

extern "win64" fn win64_fls_set_value(index: u32, value: *mut u8) -> i32 {
    with_runtime(|state| {
        let ok = if state.thread_context.fls_set_value(index, value) {
            1
        } else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        };
        trace_call(state, "FlsSetValue", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_fls_free(index: u32) -> i32 {
    let taken = with_runtime(|state| match state.thread_context.take_fls_entry(index) {
        Some(pair) => {
            trace_call(state, "FlsFree", 1);
            Some(pair)
        }
        None => {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "FlsFree", 0);
            None
        }
    })
    .flatten();
    match taken {
        Some((Some(func), value)) => {
            if !value.is_null() {
                func(value);
            }
            1
        }
        Some((None, _)) => 1,
        None => 0,
    }
}

// --- Wave 1A Handlers: Waktu, ANSI & Env ---

extern "win64" fn win64_query_performance_counter(out: *mut i64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Ok(ns) = sys_clock_gettime_monotonic_ns() else {
        return 0;
    };
    let val = i64::try_from(ns).unwrap_or(i64::MAX);
    // SAFETY: `out` sudah dicek non-null dan writable sepanjang 8 byte.
    unsafe { out.write(val) };
    trace_named_call("kernel32.dll", "QueryPerformanceCounter", ns);
    1
}

extern "win64" fn win64_query_performance_frequency(out: *mut i64) -> i32 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: `out` sudah dicek non-null dan writable sepanjang 8 byte.
    unsafe { out.write(1_000_000_000) };
    trace_named_call("kernel32.dll", "QueryPerformanceFrequency", 1_000_000_000);
    1
}

extern "win64" fn win64_sleep(milliseconds: u32) {
    let ns = u64::from(milliseconds).saturating_mul(1_000_000);
    let _ = sys_nanosleep(ns);
    trace_named_call("kernel32.dll", "Sleep", u64::from(milliseconds));
}

extern "win64" fn win64_get_tick_count_64() -> u64 {
    let ms = sys_clock_gettime_monotonic_ns().unwrap_or(0) / 1_000_000;
    trace_named_call("kernel32.dll", "GetTickCount64", ms);
    ms
}

extern "win64" fn win64_get_environment_variable_w(
    _name: *const u16,
    _buffer: *mut u16,
    _size: u32,
) -> u32 {
    let _ = with_runtime(|state| {
        state.thread_context.set_last_error(ERROR_ENVVAR_NOT_FOUND);
        trace_call(state, "GetEnvironmentVariableW", 0);
    });
    0
}

extern "win64" fn win64_multi_byte_to_wide_char(
    _code_page: u32,
    _flags: u32,
    input: *const u8,
    input_len: i32,
    output: *mut u16,
    output_cap: i32,
) -> i32 {
    if input.is_null() {
        return 0;
    }
    let slice = if input_len < 0 {
        let mut len = 0usize;
        // SAFETY: `input_len == -1` berarti input diakhiri byte null.
        while unsafe { input.add(len).read() } != 0 {
            len = len.saturating_add(1);
        }
        // SAFETY: Termasuk byte null terminator.
        unsafe { core::slice::from_raw_parts(input, len.saturating_add(1)) }
    } else {
        let Ok(len) = usize::try_from(input_len) else {
            return 0;
        };
        // SAFETY: Pemanggil menjamin `input` valid sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts(input, len) }
    };
    let text = core::str::from_utf8(slice).unwrap_or("");
    let wide = utf8_to_utf16le(text);
    let needed = i32::try_from(wide.len()).unwrap_or(0);
    if output_cap == 0 || output.is_null() {
        trace_named_call(
            "kernel32.dll",
            "MultiByteToWideChar",
            u64::try_from(needed).unwrap_or(0),
        );
        return needed;
    }
    let Ok(cap) = usize::try_from(output_cap) else {
        return 0;
    };
    if wide.len() > cap {
        let _ = with_runtime(|state| {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        });
        return 0;
    }
    // SAFETY: `output` writable sepanjang `cap >= wide.len()` elemen `u16`.
    unsafe {
        if !wide.is_empty() {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), output, wide.len());
        }
    }
    trace_named_call(
        "kernel32.dll",
        "MultiByteToWideChar",
        u64::try_from(needed).unwrap_or(0),
    );
    needed
}

// --- Wave 1A Handlers: Filesystem Minimal ---

fn create_file_common(
    path: &str,
    desired_access: u32,
    creation_disposition: u32,
    api_name: &str,
) -> u64 {
    let Some(disposition) = parse_win32_disposition(creation_disposition) else {
        let _ = with_runtime(|state| {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, api_name, Handle::INVALID_HANDLE_VALUE.0);
        });
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let access = parse_win32_access(desired_access);
    with_runtime(|state| {
        let Ok(fd) = state
            .module_loader
            .filesystem()
            .open_file(path, access, disposition)
        else {
            state.thread_context.set_last_error(ERROR_FILE_NOT_FOUND);
            trace_call(state, api_name, Handle::INVALID_HANDLE_VALUE.0);
            return Handle::INVALID_HANDLE_VALUE.0;
        };
        let Some(handle) = state
            .handles
            .insert(HandleEntry::File(FileDescriptorRaw(fd.as_raw())))
        else {
            let _ = sys_close(fd);
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_call(state, api_name, Handle::INVALID_HANDLE_VALUE.0);
            return Handle::INVALID_HANDLE_VALUE.0;
        };
        trace_call(state, api_name, handle.0);
        handle.0
    })
    .unwrap_or(Handle::INVALID_HANDLE_VALUE.0)
}

extern "win64" fn win64_create_file_a(
    file_name: *const u8,
    desired_access: u32,
    _share_mode: u32,
    _security_attrs: *mut u8,
    creation_disposition: u32,
    _flags: u32,
    _template: u64,
) -> u64 {
    let Some(path) = read_ansi_c_str(file_name) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    create_file_common(path, desired_access, creation_disposition, "CreateFileA")
}

extern "win64" fn win64_create_file_w(
    file_name: *const u16,
    desired_access: u32,
    _share_mode: u32,
    _security_attrs: *mut u8,
    creation_disposition: u32,
    _flags: u32,
    _template: u64,
) -> u64 {
    let Some(bytes) = read_wide_c_str(file_name) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let Ok(path) = core::str::from_utf8(&bytes) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    create_file_common(path, desired_access, creation_disposition, "CreateFileW")
}

extern "win64" fn win64_read_file(
    handle: u64,
    buffer: *mut u8,
    bytes_to_read: u32,
    bytes_read: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    with_runtime(|state| {
        let Some(fd) = readable_fd(state, Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "ReadFile", 0);
            return 0;
        };
        if buffer.is_null() && bytes_to_read > 0 {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            trace_call(state, "ReadFile", 0);
            return 0;
        }
        let len = usize::try_from(bytes_to_read).unwrap_or(0);
        let slice = if len == 0 {
            &mut []
        } else {
            // SAFETY: Pemanggil Win64 menjamin `buffer` writable sepanjang `len` byte.
            unsafe { core::slice::from_raw_parts_mut(buffer, len) }
        };
        let ok = match sys_read(fd, slice) {
            Ok(read_count) => {
                if !bytes_read.is_null() {
                    // SAFETY: Pemanggil Win64 menjamin `bytes_read` writable bila non-null.
                    unsafe { bytes_read.write(u32::try_from(read_count).unwrap_or(0)) };
                }
                1
            }
            Err(_) => 0,
        };
        trace_call(state, "ReadFile", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

extern "win64" fn win64_set_file_pointer_ex(
    handle: u64,
    distance_to_move: i64,
    new_file_pointer: *mut i64,
    move_method: u32,
) -> i32 {
    let whence = match move_method {
        0 => SEEK_SET,
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => return 0,
    };
    with_runtime(|state| {
        let Some(HandleEntry::File(raw_fd)) = state.handles.get(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "SetFilePointerEx", 0);
            return 0;
        };
        match sys_lseek(FileDescriptor::from_raw(raw_fd.0), distance_to_move, whence) {
            Ok(pos) => {
                if !new_file_pointer.is_null() {
                    let pos_i64 = i64::try_from(pos).unwrap_or(0);
                    // SAFETY: `new_file_pointer` dicek non-null dan writable 8 byte.
                    unsafe { new_file_pointer.write(pos_i64) };
                }
                trace_call(state, "SetFilePointerEx", 1);
                1
            }
            Err(_) => {
                trace_call(state, "SetFilePointerEx", 0);
                0
            }
        }
    })
    .unwrap_or(0)
}

extern "win64" fn win64_get_file_size_ex(handle: u64, out_size: *mut i64) -> i32 {
    if out_size.is_null() {
        return 0;
    }
    with_runtime(|state| {
        let Some(HandleEntry::File(raw_fd)) = state.handles.get(Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "GetFileSizeEx", 0);
            return 0;
        };
        match sys_fstat_size(FileDescriptor::from_raw(raw_fd.0)) {
            Ok(size) => {
                let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
                // SAFETY: `out_size` sudah dicek non-null dan writable 8 byte.
                unsafe { out_size.write(size_i64) };
                trace_call(state, "GetFileSizeEx", 1);
                1
            }
            Err(_) => {
                trace_call(state, "GetFileSizeEx", 0);
                0
            }
        }
    })
    .unwrap_or(0)
}

extern "win64" fn win64_create_directory_w(path_ptr: *const u16, _attrs: *mut u8) -> i32 {
    let Some(bytes) = read_wide_c_str(path_ptr) else {
        return 0;
    };
    let Ok(path) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    with_runtime(|state| match state.module_loader.filesystem().create_directory(path) {
        Ok(()) => {
            trace_call(state, "CreateDirectoryW", 1);
            1
        }
        Err(crate::HostError::SyscallFailed(Errno::EEXIST)) => {
            state.thread_context.set_last_error(ERROR_ALREADY_EXISTS);
            trace_call(state, "CreateDirectoryW", 0);
            0
        }
        Err(_) => {
            state.thread_context.set_last_error(ERROR_FILE_NOT_FOUND);
            trace_call(state, "CreateDirectoryW", 0);
            0
        }
    })
    .unwrap_or(0)
}

extern "win64" fn win64_flush_file_buffers(handle: u64) -> i32 {
    with_runtime(|state| {
        let Some(fd) = writable_fd(state, Handle(handle)) else {
            state
                .thread_context
                .set_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            trace_call(state, "FlushFileBuffers", 0);
            return 0;
        };
        let ok = if HandleTable::is_pseudo_console_handle(Handle(handle)).is_some()
            || sys_fsync(fd).is_ok()
        {
            1
        } else {
            0
        };
        trace_call(state, "FlushFileBuffers", u64::try_from(ok).unwrap_or(0));
        ok
    })
    .unwrap_or(0)
}

/// resolve_kernel32_symbol - Callback `BuiltinModuleRegistry` untuk `kernel32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada tabel `kernel32.dll`.
///
/// # Context
/// Dipakai oleh `ModuleLoader` saat resolusi impor maupun `GetProcAddress`.
pub fn resolve_kernel32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let id = SymbolRegistry::wave_one_a().resolve("kernel32.dll", name)?;
    Some(handler_address(id))
}

/// handler_address - Mengembalikan `VirtualAddress` handler `extern "win64"` untuk `id`.
///
/// # Parameters
/// - `id`: Varian `SymbolId` (Milestone 0 + Wave 1A).
///
/// # Returns
/// `VirtualAddress` alamat fungsi handler di binary host.
///
/// # Context
/// Melayani seluruh simbol `kernel32.dll` dan `msvcrt.dll` yang terdaftar.
pub fn handler_address(id: SymbolId) -> VirtualAddress {
    if let Some(addr) = crate::msvcrt_api::handler_address(id) {
        return addr;
    }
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
        SymbolId::LoadLibraryA => (win64_load_library_a as *const ()).addr(),
        SymbolId::LoadLibraryW => (win64_load_library_w as *const ()).addr(),
        SymbolId::FreeLibrary => (win64_free_library as *const ()).addr(),
        SymbolId::GetModuleHandleA => (win64_get_module_handle_a as *const ()).addr(),
        SymbolId::GetModuleHandleW => (win64_get_module_handle_w as *const ()).addr(),
        SymbolId::GetModuleHandleExA => (win64_get_module_handle_ex_a as *const ()).addr(),
        SymbolId::GetModuleHandleExW => (win64_get_module_handle_ex_w as *const ()).addr(),
        SymbolId::GetProcAddress => (win64_get_proc_address as *const ()).addr(),
        SymbolId::GetModuleFileNameW => (win64_get_module_file_name_w as *const ()).addr(),
        SymbolId::FlsAlloc => (win64_fls_alloc as *const ()).addr(),
        SymbolId::FlsGetValue => (win64_fls_get_value as *const ()).addr(),
        SymbolId::FlsSetValue => (win64_fls_set_value as *const ()).addr(),
        SymbolId::FlsFree => (win64_fls_free as *const ()).addr(),
        SymbolId::QueryPerformanceCounter => (win64_query_performance_counter as *const ()).addr(),
        SymbolId::QueryPerformanceFrequency => {
            (win64_query_performance_frequency as *const ()).addr()
        }
        SymbolId::Sleep => (win64_sleep as *const ()).addr(),
        SymbolId::GetTickCount64 => (win64_get_tick_count_64 as *const ()).addr(),
        SymbolId::GetEnvironmentVariableW => (win64_get_environment_variable_w as *const ()).addr(),
        SymbolId::MultiByteToWideChar => (win64_multi_byte_to_wide_char as *const ()).addr(),
        SymbolId::CreateFileA => (win64_create_file_a as *const ()).addr(),
        SymbolId::CreateFileW => (win64_create_file_w as *const ()).addr(),
        SymbolId::ReadFile => (win64_read_file as *const ()).addr(),
        SymbolId::SetFilePointerEx => (win64_set_file_pointer_ex as *const ()).addr(),
        SymbolId::GetFileSizeEx => (win64_get_file_size_ex as *const ()).addr(),
        SymbolId::CreateDirectoryW => (win64_create_directory_w as *const ()).addr(),
        SymbolId::FlushFileBuffers => (win64_flush_file_buffers as *const ()).addr(),
        _ => 0,
    };
    VirtualAddress::new(u64::try_from(raw).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::HostFilesystem;
    use windows_runtime::symbol_registry::WAVE_ONE_A_SYMBOLS;

    #[test]
    fn win64_api_handler_address_covers_all_registered_wave_one_a_symbols_uniquely() {
        let mut seen = SmallVec::<[VirtualAddress; 64]>::new();
        for entry in WAVE_ONE_A_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 69);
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
        let loader = ModuleLoader::new(HostFilesystem::new(b"/tmp"), common_trap_stub_address());
        let mut state = RuntimeState::new(
            ntsync,
            thread_context,
            trap_table,
            loader,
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
        let loader = ModuleLoader::new(HostFilesystem::new(b"/tmp"), common_trap_stub_address());
        let mut state = RuntimeState::new(
            ntsync,
            thread_context,
            trap_table,
            loader,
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

        assert_eq!(
            crate::syscall::sys_close(FileDescriptor::from_raw(
                i32::try_from(object_id.0).unwrap_or(-1)
            )),
            Err(Errno(9))
        );
    }
}
