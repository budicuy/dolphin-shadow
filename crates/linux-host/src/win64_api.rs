// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi handler API Win64 `extern "win64"` (M0 + Wave 1A), konteks runtime aktif, dan trace simbol.

extern crate alloc;

use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use portable_executable::{RuntimeFunction, SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::core::diagnostics::{format_missing_symbol, format_symbol_call};
use windows_runtime::core::handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
use windows_runtime::core::nt_types::{
    FileAccessMode, FileCreationDisposition, FileDescriptorRaw, Handle, MemoryProtection,
    ModuleHandle, ProcessId, ThreadId, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WaitMode,
    Win32Error,
};
use windows_runtime::sync::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncError, NtSyncObjectId,
    NtSyncWaitMultipleOutcome, NtSyncWaitOutcome,
};
use windows_runtime::symbols::{SymbolId, SymbolRegistry};
use windows_runtime::core::trace_filter::TraceFilter;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};
use windows_runtime::core::unwind::{
    CONTEXT_FULL, DispatcherContext, MAX_UNWIND_CHAIN_DEPTH, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER,
    UnwindHandlerKind, X64Context, parse_unwind_handler, parse_unwind_header,
    unwind_frame_at_offset,
};
use windows_runtime::core::virtual_memory::{
    MemoryBasicInformation, VirtualMemoryTracker, WIN64_MAX_USER_ADDRESS,
};

use crate::platform::allocator::MmapAllocator;
use crate::image_loader::SymbolTraceMode;
use crate::module_loader::{DllCallReason, ModuleLoader, PendingModuleCallback};
use crate::msvcrt_api::CrtFile;
use crate::process_heap::ProcessHeapPool;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::platform::seh_host::{
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_MAXIMUM_PARAMETERS, ExceptionPointers, ExceptionRecord,
    VectoredExceptionHandlerFn, VectoredHandlerOrder, VectoredHandlerTable,
    dispatch_vectored_handlers,
};
use crate::sync_primitives::{
    ConditionVariableLayout, CriticalSectionLayout, FutexLock, LockMode, SrwLockLayout,
};
use crate::platform::syscall::{
    Errno, FileDescriptor, MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, PROT_EXEC, PROT_NONE,
    PROT_READ, PROT_WRITE, SEEK_CUR, SEEK_END, SEEK_SET, sys_clock_gettime_monotonic_ns,
    sys_clock_gettime_realtime_ns, sys_close, sys_dup, sys_exit_group, sys_fstat_size, sys_fsync,
    sys_getpid, sys_gettid, sys_lseek, sys_madvise, sys_mmap, sys_mprotect, sys_munmap,
    sys_nanosleep, sys_read, sys_sched_yield, sys_unlinkat, sys_write,
};
use crate::thread_context::{FlsCallbackFn, ThreadContext};
use crate::thread_manager::{GuestThreadStart, ThreadControlBlock, ThreadManager};
use crate::platform::trap_thunk::TrapTable;

const FILE_TYPE_UNKNOWN: u32 = 0x0000;
const FILE_TYPE_DISK: u32 = 0x0001;
const FILE_TYPE_CHAR: u32 = 0x0002;
const FILE_TYPE_PIPE: u32 = 0x0003;
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const MEM_COMMIT: u32 = 0x0000_1000;
const MEM_RESERVE: u32 = 0x0000_2000;
const MEM_DECOMMIT: u32 = 0x0000_4000;
const MEM_RELEASE: u32 = 0x0000_8000;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
const FLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;
const PAGE_SIZE: usize = 4096;
const EXIT_CODE_MISSING_SYMBOL: i32 = 127;
const CURRENT_THREAD_PSEUDO_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFE;
const CONDITION_VARIABLE_LOCKMODE_SHARED: u32 = 0x0000_0001;
const DUPLICATE_CLOSE_SOURCE: u32 = 0x0000_0001;
const ERROR_NOT_OWNER: u32 = 288;
const ERROR_TOO_MANY_POSTS: u32 = 298;
const ERROR_TIMEOUT: u32 = 1460;
const MAXIMUM_WAIT_OBJECTS: usize = 64;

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

pub(crate) struct StackWriter {
    buffer: SmallVec<[u8; 256]>,
}

impl StackWriter {
    pub(crate) fn new() -> Self {
        Self {
            buffer: SmallVec::new(),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buffer
    }
}

impl core::fmt::Write for StackWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.buffer.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ProcessFlsEntry {
    allocated: bool,
    generation: u32,
    callback: FlsCallbackFn,
}

struct ProcessFlsTable {
    entries: [ProcessFlsEntry; 64],
}

impl ProcessFlsTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: [ProcessFlsEntry {
                allocated: false,
                generation: 0,
                callback: None,
            }; 64],
        }
    }

    fn alloc(&mut self, callback: FlsCallbackFn) -> Option<(u32, u32)> {
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if !entry.allocated {
                entry.allocated = true;
                entry.generation = entry.generation.wrapping_add(1);
                entry.callback = callback;
                return Some((u32::try_from(idx).ok()?, entry.generation));
            }
        }
        None
    }

    fn get_allocated(&self, index: u32) -> Option<(u32, FlsCallbackFn)> {
        let idx = usize::try_from(index).ok()?;
        let entry = self.entries.get(idx)?;
        if !entry.allocated {
            return None;
        }
        Some((entry.generation, entry.callback))
    }

    fn free(&mut self, index: u32) -> Option<(u32, FlsCallbackFn)> {
        let idx = usize::try_from(index).ok()?;
        let entry = self.entries.get_mut(idx)?;
        if !entry.allocated {
            return None;
        }
        let slot_gen = entry.generation;
        let cb = entry.callback.take();
        entry.allocated = false;
        entry.generation = entry.generation.wrapping_add(1);
        Some((slot_gen, cb))
    }
}

/// RuntimeState - State global proses yang dilindungi `FutexLock` lintas seluruh thread Win64.
///
/// `ThreadContext` setiap thread (termasuk main thread) dimiliki secara eksklusif oleh thread
/// tersebut dan diakses melalui `gs:[0x30]` tanpa menyentuh `FutexLock`, mencegah aliasing UB.
pub struct RuntimeState {
    pub(crate) ntsync: LinuxNtSyncDevice,
    pub(crate) handles: HandleTable,
    trap_table: TrapTable,
    pub(crate) module_loader: ModuleLoader,
    pub(crate) main_module: ModuleHandle,
    peb_image_base: u64,
    main_thread_tls_array_ptr: u64,
    propagated_tls_blocks: SmallVec<[(NonNull<u8>, usize); 32]>,
    trace_mode: SymbolTraceMode,
    thread_spawner: Option<&'static dyn crate::thread_manager::ThreadSpawner>,
    pub(crate) service_table: windows_runtime::sync::service_table::ServiceTable,
    pub(crate) device_namespace: windows_runtime::sync::device_namespace::DeviceNamespace,
    pub(crate) iocp_table: crate::iocp_threadpool_api::IocpTable,
    pub(crate) driver_mode: windows_runtime::core::compat_config::DriverMode,
    pub(crate) process_manager: crate::process_manager::ProcessManager,
    pub(crate) virtual_memory: VirtualMemoryTracker,
    pub(crate) thread_manager: ThreadManager,
    vectored_handlers: VectoredHandlerTable,
    fls_table: ProcessFlsTable,
    pub(crate) crt_files: SmallVec<[NonNull<CrtFile>; 16]>,
    pub(crate) allocator: MmapAllocator,
}

pub(crate) struct CloseOutcome {
    pub(crate) ok: i32,
    pub(crate) thread_ref: Option<NonNull<ThreadControlBlock>>,
    pub(crate) pipe_ref: Option<windows_runtime::core::nt_types::NamedPipeId>,
    pub(crate) job_ref: Option<windows_runtime::core::nt_types::JobObjectId>,
    pub(crate) timer_stop: Option<crate::iocp_threadpool_api::WaitableTimerStop>,
}

impl CloseOutcome {
    const fn simple(ok: i32) -> Self {
        Self {
            ok,
            thread_ref: None,
            pipe_ref: None,
            job_ref: None,
            timer_stop: None,
        }
    }
}

impl RuntimeState {
    /// new - Menyusun `RuntimeState` baru untuk satu sesi eksekusi PE32+.
    ///
    /// # Parameters
    /// - `ntsync`: Driver `/dev/ntsync` aktif.
    /// - `trap_table`: Tabel stub simbol hilang `RX` tambahan.
    /// - `module_loader`: Pengelola multi-DLL beserta `BuiltinModuleRegistry`.
    /// - `trace_mode`: Pilihan pencatatan `[CALL]` pada `stderr`.
    /// - `peb_image_base`: Alamat basis image executable utama untuk thread baru.
    ///
    /// # Returns
    /// Instance `RuntimeState` siap dibungkus `FutexLock` dan dipasang sebagai runtime aktif.
    ///
    /// # Context
    /// Tidak melakukan alokasi heap sebelum runtime berjalan.
    pub fn new(
        ntsync: LinuxNtSyncDevice,
        trap_table: TrapTable,
        module_loader: ModuleLoader,
        trace_mode: SymbolTraceMode,
        peb_image_base: u64,
    ) -> Self {
        Self {
            ntsync,
            handles: HandleTable::new(),
            trap_table,
            module_loader,
            main_module: ModuleHandle(0),
            peb_image_base,
            main_thread_tls_array_ptr: 0,
            propagated_tls_blocks: SmallVec::new(),
            trace_mode,
            thread_spawner: None,
            service_table: windows_runtime::sync::service_table::ServiceTable::new(),
            device_namespace: windows_runtime::sync::device_namespace::DeviceNamespace::new(),
            iocp_table: crate::iocp_threadpool_api::IocpTable::new(),
            driver_mode: windows_runtime::core::compat_config::DriverMode::Safe,
            process_manager: crate::process_manager::ProcessManager::new(
                windows_runtime::core::compat_config::CompatOptions::default(),
            ),
            virtual_memory: VirtualMemoryTracker::new(),
            thread_manager: ThreadManager::new(),
            vectored_handlers: VectoredHandlerTable::new(),
            fls_table: ProcessFlsTable::new(),
            crt_files: SmallVec::new(),
            allocator: MmapAllocator::new(),
        }
    }

    /// set_main_thread_tls_array_ptr - Mencatat array `gs:[0x58]` main thread untuk propagasi TLS dinamis.
    ///
    /// # Parameters
    /// - `ptr`: Alamat tabel `static_tls_array_mapping` milik main thread.
    ///
    /// # Context
    /// Dipanggil sekali oleh `image_loader` sebelum menjalankan entry point guest.
    pub fn set_main_thread_tls_array_ptr(&mut self, ptr: u64) {
        self.main_thread_tls_array_ptr = ptr;
    }

    pub(crate) fn propagate_all_static_tls_to(&mut self, arr_ptr: u64) {
        if arr_ptr == 0 {
            return;
        }
        let templates = self.module_loader.snapshot_tls_templates();
        for tpl in &templates {
            // SAFETY: Pemanggil memegang lock `RuntimeState`, dan `arr_ptr` milik thread yang belum keluar.
            if let Ok(Some(block)) = unsafe {
                ThreadContext::try_populate_static_tls_slot(
                    arr_ptr,
                    tpl.slot,
                    &tpl.data,
                    tpl.zero_fill,
                )
            } {
                self.propagated_tls_blocks.push(block);
            }
        }
    }

    pub(crate) fn propagate_pending_static_tls(&mut self) {
        let pending = self.module_loader.take_pending_tls_templates();
        if pending.is_empty() {
            return;
        }
        let mut arrays = self.thread_manager.live_static_tls_array_ptrs();
        if self.main_thread_tls_array_ptr != 0 {
            arrays.push(self.main_thread_tls_array_ptr);
        }
        for tpl in &pending {
            for &arr_ptr in &arrays {
                // SAFETY: `propagate_pending_static_tls` berjalan di bawah lock `RuntimeState`,
                // dan setiap thread menghapus `tls_array_ptr` di bawah lock yang sama sebelum `drop`.
                if let Ok(Some(block)) = unsafe {
                    ThreadContext::try_populate_static_tls_slot(
                        arr_ptr,
                        tpl.slot,
                        &tpl.data,
                        tpl.zero_fill,
                    )
                } {
                    self.propagated_tls_blocks.push(block);
                }
            }
        }
    }

    /// set_peb_image_base - Memperbarui alamat basis image executable untuk `CreateThread`.
    ///
    /// # Parameters
    /// - `base`: Alamat basis image executable utama.
    ///
    /// # Context
    /// Dipanggil setelah `load_executable_bytes` berhasil memetakan executable.
    pub fn set_peb_image_base(&mut self, base: u64) {
        self.peb_image_base = base;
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

    /// set_thread_spawner - Mengonfigurasi backend pembuatan thread OS aktif.
    ///
    /// # Parameters
    /// - `spawner`: Referensi statis ke implementasi `ThreadSpawner` (mis. `PosixThreadSpawner`).
    ///
    /// # Context
    /// Jika `None`, `CreateThread` memakai `RAW_CLONE_SPAWNER`.
    pub fn set_thread_spawner(
        &mut self,
        spawner: Option<&'static dyn crate::thread_manager::ThreadSpawner>,
    ) {
        self.thread_spawner = spawner;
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

    /// shutdown_gracefully - Menjalankan `DLL_PROCESS_DETACH` LIFO.
    ///
    /// # Context
    /// Dipanggil di luar borrow `ACTIVE_RUNTIME` atau pada unit test.
    pub fn shutdown_gracefully(&mut self) {
        self.module_loader.detach_all_modules();
    }

    pub(crate) fn close_handle_inner(&mut self, handle: Handle) -> CloseOutcome {
        if HandleTable::is_pseudo_console_handle(handle).is_some() {
            return CloseOutcome::simple(1);
        }
        if crate::token_crypto_wave5c::is_token_handle(handle.0) {
            return CloseOutcome::simple(i32::from(crate::token_crypto_wave5c::close_token_handle(
                handle.0,
            )));
        }
        let Some(entry) = self.handles.remove(handle) else {
            return CloseOutcome::simple(0);
        };
        match entry {
            HandleEntry::ConsoleStream(_) | HandleEntry::RemoteProcess(_) => CloseOutcome::simple(1),
            HandleEntry::NtSyncEvent(id) => {
                let timer_stop =
                    crate::iocp_threadpool_api::evict_waitable_timer_for_handle(handle.0, id);
                let ok = i32::from(self.ntsync.close_object(id).is_ok());
                CloseOutcome {
                    ok,
                    thread_ref: None,
                    pipe_ref: None,
                    job_ref: None,
                    timer_stop,
                }
            }
            HandleEntry::NtSyncMutex(id) | HandleEntry::NtSyncSemaphore(id) => {
                match self.ntsync.close_object(id) {
                    Ok(()) => CloseOutcome::simple(1),
                    Err(_) => CloseOutcome::simple(0),
                }
            }
            HandleEntry::Thread(thread_obj_id) => {
                crate::thread_suspend::clear_cached_handle(handle.0);
                CloseOutcome {
                    ok: 1,
                    thread_ref: self.thread_manager.get(thread_obj_id),
                    pipe_ref: None,
                    job_ref: None,
                    timer_stop: None,
                }
            }
            HandleEntry::File(raw_fd) => {
                crate::iocp_threadpool_api::clear_iocp_assoc(handle.0);
                match sys_close(FileDescriptor::from_raw(raw_fd.0)) {
                    Ok(()) => CloseOutcome::simple(1),
                    Err(_) => CloseOutcome::simple(0),
                }
            }
            HandleEntry::ChildProcess(proc_id) => {
                self.process_manager.release_handle(proc_id, &mut self.ntsync);
                CloseOutcome::simple(1)
            }
            HandleEntry::FindSearch(fid) => {
                crate::kernel32_wave3a::release_find_or_snap_session(fid.0);
                CloseOutcome::simple(1)
            }
            HandleEntry::FileMapping(mid) => {
                crate::kernel32_wave3a::release_file_mapping(mid.0);
                CloseOutcome::simple(1)
            }
            HandleEntry::VirtualDevice(dev_id) => {
                self.device_namespace.close(dev_id);
                CloseOutcome::simple(1)
            }
            HandleEntry::IoCompletionPort(iocp_id) => {
                self.iocp_table.close_port(iocp_id, &mut self.ntsync);
                CloseOutcome::simple(1)
            }
            HandleEntry::NamedPipe(pipe_id) => CloseOutcome {
                ok: 1,
                thread_ref: None,
                pipe_ref: Some(pipe_id),
                job_ref: None,
                timer_stop: None,
            },
            HandleEntry::JobObject(job_id) => CloseOutcome {
                ok: 1,
                thread_ref: None,
                pipe_ref: None,
                job_ref: Some(job_id),
                timer_stop: None,
            },
        }
    }
}

impl Drop for RuntimeState {
    fn drop(&mut self) {
        let mut thread_refs = SmallVec::<[NonNull<ThreadControlBlock>; 16]>::new();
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
                HandleEntry::Thread(thread_obj_id) => {
                    if let Some(cb) = self.thread_manager.get(thread_obj_id) {
                        thread_refs.push(cb);
                    }
                }
                HandleEntry::ChildProcess(proc_id) => {
                    self.process_manager.release_handle(proc_id, &mut self.ntsync);
                }
                HandleEntry::FindSearch(fid) => {
                    crate::kernel32_wave3a::release_find_or_snap_session(fid.0);
                }
                HandleEntry::FileMapping(mid) => {
                    crate::kernel32_wave3a::release_file_mapping(mid.0);
                }
                HandleEntry::ConsoleStream(_) => {}
                HandleEntry::VirtualDevice(dev_id) => {
                    self.device_namespace.close(dev_id);
                }
                HandleEntry::IoCompletionPort(iocp_id) => {
                    self.iocp_table.close_port(iocp_id, &mut self.ntsync);
                }
                HandleEntry::NamedPipe(_)
                | HandleEntry::JobObject(_)
                | HandleEntry::RemoteProcess(_) => {}
            }
        }
        // Batalkan timer, named pipe, & socket reactor milik runtime ini lalu tunggu seluruh worker keluar.
        crate::iocp_threadpool_api::cancel_all_timers();
        crate::cef_os_wave5b::cancel_named_pipes_for_device(self.ntsync.device_fd());
        crate::ws2_32_api::shutdown_socket_reactors_for_device(self.ntsync.device_fd());
        self.thread_manager.reap_all();
        for (ptr, size) in self.propagated_tls_blocks.drain(..) {
            if let Ok(layout) = Layout::from_size_align(size, 16) {
                // SAFETY: Seluruh thread sudah di-reap dan setiap blok dialokasikan lewat `MmapAllocator`.
                unsafe { self.allocator.dealloc(ptr.as_ptr(), layout) };
            }
        }
        for cb in thread_refs {
            // SAFETY: Referensi handle masih hidup sampai `release_raw` dipanggil di sini.
            unsafe { ThreadControlBlock::release_raw(cb, true) };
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
        for (base_u64, total_u64) in self.virtual_memory.allocations_bases() {
            if let (Ok(base_usize), Ok(len_usize)) =
                (usize::try_from(base_u64), usize::try_from(total_u64))
                && let Some(base_ptr) =
                    NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize))
                && let Some(len) = NonZeroUsize::new(len_usize)
            {
                let _ = sys_munmap(base_ptr, len);
            }
        }
    }
}

static ACTIVE_RUNTIME: AtomicPtr<FutexLock<RuntimeState>> = AtomicPtr::new(core::ptr::null_mut());
// Pool heap proses dipisahkan dari kunci `ACTIVE_RUNTIME` agar `HeapAlloc`/`HeapFree`/`malloc`/`free`
// tidak pernah memblokir handle table, NTSync, atau I/O streaming aset lintas thread.
static ACTIVE_PROCESS_HEAP: AtomicPtr<FutexLock<ProcessHeapPool>> =
    AtomicPtr::new(core::ptr::null_mut());
static TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
// Indeks TLS (`TlsAlloc`/`TlsFree`) bersifat proses-wide di Windows; nilainya tetap per-thread di `TEB`.
static PROCESS_TLS_ALLOCATED_MASK: AtomicU64 = AtomicU64::new(0);
// Generasi per-slot mencegah nilai basi terlihat oleh worker thread setelah `TlsFree` + `TlsAlloc`.
static PROCESS_TLS_GENERATIONS: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];

/// ActiveRuntimeGuard - Guard RAII yang menjaga `ACTIVE_RUNTIME` dan `ACTIVE_PROCESS_HEAP` selalu bersih saat keluar.
pub struct ActiveRuntimeGuard {
    heap_box: *mut FutexLock<ProcessHeapPool>,
}

impl ActiveRuntimeGuard {
    /// install - Memasang pointer `FutexLock<RuntimeState>` sebagai runtime aktif proses.
    ///
    /// # Parameters
    /// - `state`: Referensi ke `FutexLock<RuntimeState>` yang hidup selama eksekusi PE64.
    ///
    /// # Returns
    /// Guard RAII yang mereset `ACTIVE_RUNTIME` dan melepaskan `ACTIVE_PROCESS_HEAP` saat di-drop.
    ///
    /// # Context
    /// Aman digunakan oleh multi-thread karena seluruh akses disinkronkan melalui `FutexLock` terpisah.
    pub fn install(state: &FutexLock<RuntimeState>) -> Self {
        let trace = state.lock().trace_mode == SymbolTraceMode::Enabled;
        TRACE_ENABLED.store(trace, Ordering::Release);
        PROCESS_TLS_ALLOCATED_MASK.store(0, Ordering::Release);
        let heap_box = Box::into_raw(Box::new(FutexLock::new(ProcessHeapPool::new())));
        ACTIVE_PROCESS_HEAP.store(heap_box, Ordering::Release);
        ACTIVE_RUNTIME.store(
            core::ptr::from_ref(state).cast_mut(),
            Ordering::Release,
        );
        Self { heap_box }
    }
}

impl Drop for ActiveRuntimeGuard {
    fn drop(&mut self) {
        TRACE_ENABLED.store(false, Ordering::Release);
        PROCESS_TLS_ALLOCATED_MASK.store(0, Ordering::Release);
        ACTIVE_RUNTIME.store(core::ptr::null_mut(), Ordering::Release);
        ACTIVE_PROCESS_HEAP.store(core::ptr::null_mut(), Ordering::Release);
        if !self.heap_box.is_null() {
            // SAFETY: `self.heap_box` dialokasikan via `Box::into_raw` di `install` dan sudah dilepas dari `ACTIVE_PROCESS_HEAP`.
            unsafe { drop(Box::from_raw(self.heap_box)) };
            self.heap_box = core::ptr::null_mut();
        }
    }
}

fn with_active_heap<R>(f: impl FnOnce(&mut ProcessHeapPool) -> R) -> Option<R> {
    let ptr = ACTIVE_PROCESS_HEAP.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_PROCESS_HEAP` menunjuk `FutexLock<ProcessHeapPool>` hidup selama `ActiveRuntimeGuard` aktif.
    let lock = unsafe { &*ptr };
    let mut guard = lock.lock();
    Some(f(&mut guard))
}

/// active_heap_alloc - Mengalokasikan memori dari heap proses terpisah (O(1) slab s/d 256 KiB; `mmap` di luar kunci untuk > 256 KiB).
pub(crate) fn active_heap_alloc(size: usize, zero_init: bool) -> *mut u8 {
    let alloc_size = size.max(1);
    if !ProcessHeapPool::is_slab_size(alloc_size) {
        if ACTIVE_PROCESS_HEAP.load(Ordering::Acquire).is_null() {
            return core::ptr::null_mut();
        }
        // `sys_mmap` dijalankan di luar kunci heap agar blok besar tidak menghambat thread lain.
        let Some((hdr, payload)) = ProcessHeapPool::alloc_large_detached(alloc_size) else {
            return core::ptr::null_mut();
        };
        let linked = with_active_heap(|pool| {
            // SAFETY: `hdr` unik dan baru dialokasikan oleh `alloc_large_detached`.
            unsafe { pool.attach_large(hdr) };
        })
        .is_some();
        if linked {
            return payload.as_ptr();
        }
        let mut temp = ProcessHeapPool::new();
        // SAFETY: Bersihkan pemetaan jika runtime sudah shutdown sebelum ditautkan.
        unsafe {
            temp.attach_large(hdr);
        }
        return core::ptr::null_mut();
    }
    with_active_heap(|pool| pool.alloc(alloc_size, zero_init))
        .flatten()
        .map_or(core::ptr::null_mut(), NonNull::as_ptr)
}

/// active_heap_free - Membebaskan blok heap proses (`sys_munmap` blok besar dilakukan di luar kunci).
///
/// # Safety
/// `mem` harus null atau berasal dari `active_heap_alloc`/`active_heap_realloc`.
pub(crate) unsafe fn active_heap_free(mem: *mut u8) -> bool {
    if mem.is_null() {
        return true;
    }
    let Some((ok, pending_unmap)) = with_active_heap(|pool| {
        // SAFETY: Kontrak diteruskan dari pemanggil.
        unsafe { pool.free_detached(mem) }
    }) else {
        return false;
    };
    if let Some((base_nn, map_len)) = pending_unmap {
        let _ = sys_munmap(base_nn, map_len);
    }
    ok
}

/// active_heap_realloc - Mengubah ukuran blok heap proses (in-place O(1) atau copy + free di luar kunci).
///
/// # Safety
/// `mem` harus berasal dari `active_heap_alloc`/`active_heap_realloc`.
pub(crate) unsafe fn active_heap_realloc(mem: *mut u8, new_size: usize, zero_new: bool) -> *mut u8 {
    if mem.is_null() {
        return active_heap_alloc(new_size, zero_new);
    }
    let target_size = new_size.max(1);
    let in_place = with_active_heap(|pool| {
        // SAFETY: Pemanggil menjamin `mem` valid milik pool aktif.
        let old_size = unsafe { pool.size(mem) }?;
        if ProcessHeapPool::is_slab_size(target_size) && ProcessHeapPool::is_slab_size(old_size) {
            // SAFETY: Kedua ukuran di dalam slab; `realloc` in-place atau slab->slab bebas syscall TLB.
            return Some(Ok(unsafe { pool.realloc(mem, target_size, zero_new) }));
        }
        Some(Err(old_size))
    })
    .flatten();
    match in_place {
        Some(Ok(ptr)) => ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr),
        Some(Err(old_size)) => {
            let new_ptr = active_heap_alloc(target_size, zero_new);
            if new_ptr.is_null() {
                return core::ptr::null_mut();
            }
            let copy_len = old_size.min(target_size);
            // SAFETY: `mem` dan `new_ptr` tidak saling tumpang tindih dan berukuran minimal `copy_len`.
            unsafe {
                core::ptr::copy_nonoverlapping(mem, new_ptr, copy_len);
                let _ = active_heap_free(mem);
            }
            new_ptr
        }
        None => core::ptr::null_mut(),
    }
}

/// with_active_runtime - Mengunci `FutexLock<RuntimeState>` singkat untuk menjalankan `f`.
///
/// # Parameters
/// - `f`: Closure yang menerima `&mut RuntimeState`.
///
/// # Returns
/// `Some(R)` bila runtime terpasang, atau `None` selain itu.
///
/// # Context
/// Jangan panggil syscall blocking panjang atau kode guest di dalam closure `f`.
pub(crate) fn with_active_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    let ptr = ACTIVE_RUNTIME.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_RUNTIME` menunjuk `FutexLock<RuntimeState>` hidup selama `ActiveRuntimeGuard` aktif.
    let lock = unsafe { &*ptr };
    let mut guard = lock.lock();
    Some(f(&mut guard))
}

pub(crate) fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
    with_active_runtime(f)
}

fn with_current_thread<R>(f: impl FnOnce(&mut ThreadContext) -> R) -> Option<R> {
    // SAFETY: Handler `extern "win64"` hanya dipanggil ketika `GS` thread aktif sudah dipasang.
    let ctx_ptr = unsafe { ThreadContext::current_thread_context() }?;
    // SAFETY: `ctx_ptr` unik dan eksklusif dimiliki oleh thread aktif ini.
    let ctx = unsafe { &mut *ctx_ptr };
    Some(f(ctx))
}

/// set_last_error_code - Menetapkan nilai `LastError` thread aktif (wrapper publik lintas crate).
///
/// # Parameters
/// - `code`: Kode error Win32.
pub fn set_last_error_code(code: u32) {
    set_current_last_error(code);
}

pub(crate) fn set_current_last_error(code: u32) {
    let _ = with_current_thread(|ctx| ctx.set_last_error(code));
}

fn get_current_last_error() -> u32 {
    with_current_thread(|ctx| ctx.get_last_error()).unwrap_or(0)
}

pub(crate) fn set_current_last_nt_status(status: u32) {
    let _ = with_current_thread(|ctx| ctx.set_last_nt_status(status));
}

pub(crate) fn get_current_last_nt_status() -> u32 {
    with_current_thread(|ctx| ctx.get_last_nt_status()).unwrap_or(0)
}

static TRACE_ALL: AtomicBool = AtomicBool::new(false);
static LOADER_TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
static TRACE_MODULE_CSV_LEN: AtomicUsize = AtomicUsize::new(0);
static TRACE_MODULE_CSV: [AtomicU8; 256] = [const { AtomicU8::new(0) }; 256];

/// install_loader_trace_mode - Mengaktifkan atau mematikan log `[LOAD-MISS]`/`[PROC-MISS]`.
pub(crate) fn install_loader_trace_mode(mode: windows_runtime::core::trace_filter::LoaderTraceMode) {
    LOADER_TRACE_ENABLED.store(mode.is_enabled(), Ordering::Release);
}

fn loader_trace_enabled() -> bool {
    LOADER_TRACE_ENABLED.load(Ordering::Relaxed)
}

fn format_load_miss(writer: &mut StackWriter, name: &str) -> core::fmt::Result {
    use core::fmt::Write as _;
    writeln!(writer, "[LOAD-MISS] LoadLibrary(\"{name}\")")
}

fn format_proc_miss(
    writer: &mut StackWriter,
    module_name: &str,
    lookup: SymbolLookup<'_>,
) -> core::fmt::Result {
    use core::fmt::Write as _;
    match lookup {
        SymbolLookup::Name(sym) => {
            writeln!(writer, "[PROC-MISS] GetProcAddress({module_name}, \"{sym}\")")
        }
        SymbolLookup::Ordinal(ord) => {
            writeln!(writer, "[PROC-MISS] GetProcAddress({module_name}, #{ord})")
        }
    }
}

fn emit_load_miss(name: &str) {
    if !loader_trace_enabled() {
        return;
    }
    let mut writer = StackWriter::new();
    if format_load_miss(&mut writer, name).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

fn emit_proc_miss(module_handle: ModuleHandle, lookup: SymbolLookup<'_>) {
    if !loader_trace_enabled() {
        return;
    }
    let mut mod_name_buf = SmallVec::<[u8; 64]>::new();
    let _ = with_runtime(|state| {
        if let Some(name) = state.module_loader.module_name_for_handle(module_handle) {
            mod_name_buf.extend_from_slice(name.as_bytes());
        }
    });
    let mod_name = core::str::from_utf8(&mod_name_buf).unwrap_or("unknown");
    let mut writer = StackWriter::new();
    if format_proc_miss(&mut writer, mod_name, lookup).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

/// install_trace_filter - Mengonfigurasi kebijakan filter `[CALL]` lock-free sebelum eksekusi.
///
/// # Parameters
/// - `filter`: Kebijakan `TraceFilter` (`Disabled`, `All`, atau `Modules`).
///
/// # Context
/// Aman dipanggil sebelum thread sekunder aktif; tidak mengambil `FutexLock`.
pub(crate) fn install_trace_filter(filter: &TraceFilter) {
    match filter {
        TraceFilter::Disabled => {
            TRACE_ALL.store(false, Ordering::Release);
            TRACE_MODULE_CSV_LEN.store(0, Ordering::Release);
            TRACE_ENABLED.store(false, Ordering::Release);
        }
        TraceFilter::All => {
            TRACE_ALL.store(true, Ordering::Release);
            TRACE_MODULE_CSV_LEN.store(0, Ordering::Release);
            TRACE_ENABLED.store(true, Ordering::Release);
        }
        TraceFilter::Modules(list) => {
            let mut buf = [0u8; 256];
            let mut pos = 0usize;
            for (idx, item) in list.iter().enumerate() {
                if idx > 0 && pos < buf.len() {
                    buf[pos] = b',';
                    pos += 1;
                }
                let count = buf.len().saturating_sub(pos).min(item.len());
                buf[pos..pos + count].copy_from_slice(&item[..count]);
                pos += count;
            }
            for (idx, dst) in TRACE_MODULE_CSV.iter().enumerate().take(pos) {
                dst.store(buf[idx], Ordering::Relaxed);
            }
            TRACE_MODULE_CSV_LEN.store(pos, Ordering::Release);
            TRACE_ALL.store(false, Ordering::Release);
            TRACE_ENABLED.store(true, Ordering::Release);
        }
    }
}

fn trace_filter_matches_library(library: &str) -> bool {
    if TRACE_ALL.load(Ordering::Relaxed) {
        return true;
    }
    let csv_len = TRACE_MODULE_CSV_LEN.load(Ordering::Acquire).min(TRACE_MODULE_CSV.len());
    if csv_len == 0 {
        return false;
    }
    let mut csv_buf = [0u8; 256];
    for (idx, dst) in csv_buf.iter_mut().enumerate().take(csv_len) {
        *dst = TRACE_MODULE_CSV[idx].load(Ordering::Relaxed);
    }
    let target = windows_runtime::core::module_table::normalize_ascii_lower(library);
    let stem = target.strip_suffix(b".dll").unwrap_or(&target);
    csv_buf[..csv_len].split(|&b| b == b',').any(|entry| entry == stem)
}

/// trace_matches_module - Mengecek apakah filter pelacakan aktif mencakup modul `library`.
///
/// # Parameters
/// - `library`: Nama DLL kanonis (mis. `"wldap32.dll"`).
///
/// # Returns
/// `true` jika pelacakan `[CALL]`/`[STUB]` aktif untuk modul ini.
pub fn trace_matches_module(library: &str) -> bool {
    TRACE_ENABLED.load(Ordering::Relaxed) && trace_filter_matches_library(library)
}

/// trace_named_call - Mencetak baris `[CALL]` ke `stderr` bila `TraceFilter` mengizinkan (lock-free).
///
/// # Parameters
/// - `library`: Nama DLL kanonis.
/// - `name`: Nama simbol fungsi.
/// - `result_hex`: Nilai kembalian mentah 64-bit.
///
/// # Context
/// Aman dipanggil dari thread mana pun tanpa memegang `FutexLock<RuntimeState>`.
/// trace_named_call - Mencetak jejak `[CALL]` sesuai kebijakan `TRACE_FILTER` aktif.
///
/// # Parameters
/// - `library`: Nama DLL kanonis (mis. `"user32.dll"`).
/// - `name`: Nama fungsi Win64.
/// - `result_hex`: Nilai kembali 64-bit yang ditampilkan dalam heksadesimal.
pub fn trace_named_call(library: &str, name: &str, result_hex: u64) {
    let _ = with_current_thread(|ctx| ctx.record_api_call(library, name, result_hex));
    if !TRACE_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    if !trace_filter_matches_library(library) {
        return;
    }
    let mut writer = StackWriter::new();
    if format_symbol_call(&mut writer, library, name, result_hex).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

fn trace_call(_state: &RuntimeState, name: &str, result_hex: u64) {
    trace_named_call("kernel32.dll", name, result_hex);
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

pub(crate) fn file_fd_for_handle(handle: Handle) -> Option<FileDescriptor> {
    with_runtime(|state| match state.handles.get(handle)? {
        HandleEntry::File(raw_fd) => Some(FileDescriptor::from_raw(raw_fd.0)),
        _ => None,
    })
    .flatten()
}

pub(crate) fn module_info_for_handle_active(handle: ModuleHandle) -> Option<(u64, u32, u64)> {
    with_runtime(|state| state.module_loader.module_info_for_handle(handle)).flatten()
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

pub(crate) fn set_last_error_code_inner(code: u32) {
    set_current_last_error(code);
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
        PAGE_EXECUTE => PROT_EXEC,
        PAGE_EXECUTE_READ => PROT_READ | PROT_EXEC,
        PAGE_EXECUTE_READWRITE => PROT_READ | PROT_WRITE | PROT_EXEC,
        _ => PROT_READ | PROT_WRITE,
    }
}

fn parse_win32_access(desired_access: u32) -> FileAccessMode {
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

fn pwrite64_all(fd: FileDescriptor, data: &[u8], base_offset: i64) -> Result<usize, ()> {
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
        crate::iocp_threadpool_api::notify_iocp_for_overlapped_io(handle, transferred, ov_addr);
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
        crate::iocp_threadpool_api::notify_iocp_for_overlapped_io(handle, 0, ov_addr);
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
    overlapped: *mut u8,
) -> i32 {
    if buffer.is_null() && bytes_to_write > 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "WriteFile", 0);
        return 0;
    }
    if crate::hid_hook::is_hid_handle(handle) {
        // SAFETY: `WriteFile` menerima pointer buffer, `bytes_written`, dan `overlapped` valid dari pemanggil Win64.
        let ok = unsafe {
            crate::hid_hook::handle_hid_write_file(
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
        let ok = crate::cef_os_wave5b::write_named_pipe(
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

extern "win64" fn win64_write_console_w(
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

extern "win64" fn win64_get_file_type(handle: u64) -> u32 {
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
fn exit_stack_slot_in_bounds(addr: u64, stack_limit: u64, stack_base: u64) -> bool {
    stack_base > stack_limit
        && addr >= stack_limit
        && addr.checked_add(8).is_some_and(|end| end <= stack_base)
}

extern "win64" fn win64_exit_process(exit_code: u32) -> ! {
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
            }
        }
        msg.push(b'\n');
        let _ = sys_write(FileDescriptor::from_raw(2), &msg);
        let _ = with_current_thread(|ctx| ctx.dump_call_ring_to_stderr());
    }
    crate::dxvk_support_api::set_process_shutdown_in_progress(true);
    // Kumpulkan callback di dalam borrow singkat, lalu eksekusi DI LUAR `with_runtime`
    // agar `DllMain(DLL_PROCESS_DETACH)` / destructor FLS tidak memicu deadlock maupun aliasing.
    let detach_callbacks = with_runtime(|state| state.module_loader.take_detach_callbacks());
    trace_named_call("kernel32.dll", "ExitProcess", u64::from(exit_code));
    if let Some(cbs) = detach_callbacks {
        crate::module_loader::execute_pending_callbacks(&cbs);
    }
    let _ = with_current_thread(run_current_thread_fls_destructors);
    crate::job_object::terminate_kill_on_close_jobs_on_exit();
    crate::ipc_namespace::run_exit_cleanup_hook();
    sys_exit_group(i32::from_ne_bytes(exit_code.to_ne_bytes()));
}

extern "win64" fn win64_get_current_process_id() -> u32 {
    let pid = ProcessId(sys_getpid());
    trace_named_call("kernel32.dll", "GetCurrentProcessId", u64::from(pid.0));
    pid.0
}

extern "win64" fn win64_get_current_thread_id() -> u32 {
    let tid = ThreadId(ThreadContext::fast_current_tid());
    trace_named_call("kernel32.dll", "GetCurrentThreadId", u64::from(tid.0));
    tid.0
}

pub(crate) fn try_get_current_last_error() -> Option<u32> {
    with_current_thread(|ctx| ctx.get_last_error())
}

pub(crate) extern "win64" fn win64_get_last_error() -> u32 {
    let err = get_current_last_error();
    trace_named_call("kernel32.dll", "GetLastError", u64::from(err));
    err
}

extern "win64" fn win64_set_last_error(code: u32) {
    set_current_last_error(code);
    trace_named_call("kernel32.dll", "SetLastError", u64::from(code));
}

extern "win64" fn win64_get_process_heap() -> u64 {
    let handle = Handle::PROCESS_HEAP_HANDLE.0;
    trace_named_call("kernel32.dll", "GetProcessHeap", handle);
    handle
}

pub extern "win64" fn win64_heap_alloc(heap: u64, flags: u32, bytes: u64) -> *mut u8 {
    let ptr = if Handle(heap) != Handle::PROCESS_HEAP_HANDLE {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        core::ptr::null_mut()
    } else if let Ok(size) = usize::try_from(bytes) {
        let zero_init = (flags & HEAP_ZERO_MEMORY) != 0;
        let allocated = active_heap_alloc(size, zero_init);
        if allocated.is_null() {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        }
        allocated
    } else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        core::ptr::null_mut()
    };
    trace_named_call(
        "kernel32.dll",
        "HeapAlloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn win64_heap_realloc(
    heap: u64,
    flags: u32,
    mem: *mut u8,
    bytes: u64,
) -> *mut u8 {
    let ptr = if Handle(heap) != Handle::PROCESS_HEAP_HANDLE {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        core::ptr::null_mut()
    } else if let Ok(new_size) = usize::try_from(bytes) {
        let zero_new = (flags & HEAP_ZERO_MEMORY) != 0;
        // SAFETY: Kontrak `HeapReAlloc` Win32 mewajibkan `mem` berasal dari `HeapAlloc`/`HeapReAlloc`.
        let reallocated = unsafe { active_heap_realloc(mem, new_size, zero_new) };
        if reallocated.is_null() {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        }
        reallocated
    } else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        core::ptr::null_mut()
    };
    trace_named_call(
        "kernel32.dll",
        "HeapReAlloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

/// win64_heap_free - Membebaskan blok memori dari heap proses default.
///
/// # Safety
/// Pemanggil wajib meneruskan `mem` null atau pointer dari `win64_heap_alloc`/`win64_heap_realloc`.
pub unsafe extern "win64" fn win64_heap_free(heap: u64, _flags: u32, mem: *mut u8) -> i32 {
    let ok = if Handle(heap) != Handle::PROCESS_HEAP_HANDLE {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    } else if mem.is_null() {
        1
    } else {
        // SAFETY: Kontrak `HeapFree` Win32 mewajibkan `mem` null atau berasal dari `HeapAlloc`/`HeapReAlloc`.
        if unsafe { active_heap_free(mem) } {
            1
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "HeapFree", u64::try_from(ok).unwrap_or(0));
    ok
}

fn heap_size_inner(pool: &ProcessHeapPool, heap: u64, mem: *const u8) -> Option<usize> {
    if Handle(heap) != Handle::PROCESS_HEAP_HANDLE || mem.is_null() {
        return None;
    }
    if !pool.owns_pointer(mem) {
        return None;
    }
    // SAFETY: `owns_pointer` menjamin `mem` berada dalam blok terpetakan milik `pool`.
    unsafe { pool.size(mem) }
}

/// win64_heap_size - Mengembalikan ukuran alokasi blok heap proses (`(SIZE_T)-1` jika tidak valid).
pub(crate) extern "win64" fn win64_heap_size(heap: u64, _flags: u32, mem: *const u8) -> u64 {
    let size = with_active_heap(|pool| heap_size_inner(pool, heap, mem)).flatten();
    let result = match size {
        Some(n) => u64::try_from(n).unwrap_or(u64::MAX),
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            u64::MAX
        }
    };
    trace_named_call("kernel32.dll", "HeapSize", result);
    result
}

fn virtual_alloc_inner(
    state: &mut RuntimeState,
    address: *mut u8,
    size: u64,
    alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    let Some(prot_enum) = MemoryProtection::from_win32_flags(protect) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    };
    if size == 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }
    let Ok(raw_size) = usize::try_from(size) else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return core::ptr::null_mut();
    };
    let Some(len) = align_up_page(raw_size) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    };
    let len_u64 = u64::try_from(len.get()).unwrap_or(0);
    let wants_reserve = (alloc_type & MEM_RESERVE) != 0;
    let wants_commit = (alloc_type & MEM_COMMIT) != 0;
    const MEM_RESET: u32 = 0x0008_0000;
    const MEM_RESET_UNDO: u32 = 0x0100_0000;
    if !wants_reserve && !wants_commit {
        if (alloc_type & (MEM_RESET | MEM_RESET_UNDO)) != 0 {
            if address.is_null() {
                set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                return core::ptr::null_mut();
            }
            return address;
        }
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }

    if !address.is_null() && wants_commit && !wants_reserve {
        let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
        // Validasi dengan salinan `VirtualMemoryTracker` lalu terapkan syscall sebelum commit state.
        let mut preview = state.virtual_memory.clone();
        let Ok((aligned_base, aligned_size)) = preview.commit(addr_u64, size, prot_enum) else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return core::ptr::null_mut();
        };
        let Ok(base_usize) = usize::try_from(aligned_base) else {
            return core::ptr::null_mut();
        };
        let Ok(prot_len_usize) = usize::try_from(aligned_size) else {
            return core::ptr::null_mut();
        };
        let Some(base_ptr) = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize))
        else {
            return core::ptr::null_mut();
        };
        let Some(prot_len) = NonZeroUsize::new(prot_len_usize) else {
            return core::ptr::null_mut();
        };
        if sys_mprotect(base_ptr, prot_len, win32_protect_to_linux(protect)).is_err() {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return core::ptr::null_mut();
        }
        state.virtual_memory = preview;
        return base_ptr.as_ptr();
    }

    let hint = if address.is_null() {
        None
    } else {
        u64::try_from(address.addr()).ok().map(VirtualAddress::new)
    };
    let linux_prot = if wants_commit {
        win32_protect_to_linux(protect)
    } else {
        PROT_NONE
    };
    let Ok(base) = sys_mmap(hint, len, linux_prot, MAP_PRIVATE | MAP_ANONYMOUS, None, 0) else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return core::ptr::null_mut();
    };
    let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
    if state.virtual_memory.reserve(base_u64, len_u64, prot_enum).is_err() {
        let _ = sys_munmap(base, len);
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }
    if wants_commit && state.virtual_memory.commit(base_u64, len_u64, prot_enum).is_err() {
        let _ = state.virtual_memory.release(base_u64);
        let _ = sys_munmap(base, len);
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }
    base.as_ptr()
}

fn virtual_free_inner(state: &mut RuntimeState, address: *mut u8, size: u64, free_type: u32) -> i32 {
    if address.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
    if (free_type & MEM_DECOMMIT) != 0 {
        let mut preview = state.virtual_memory.clone();
        let Ok((aligned_base, aligned_size)) = preview.decommit(addr_u64, size) else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return 0;
        };
        let (Ok(base_usize), Ok(len_usize)) =
            (usize::try_from(aligned_base), usize::try_from(aligned_size))
        else {
            return 0;
        };
        let (Some(ptr), Some(len)) = (
            NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize)),
            NonZeroUsize::new(len_usize),
        ) else {
            return 0;
        };
        if sys_mprotect(ptr, len, PROT_NONE).is_err() {
            return 0;
        }
        // Lepas halaman fisik anonim agar re-commit `VirtualAlloc(MEM_COMMIT)` terisi nol seperti Windows.
        let _ = sys_madvise(ptr, len, MADV_DONTNEED);
        state.virtual_memory = preview;
        return 1;
    }
    if (free_type & MEM_RELEASE) != 0 {
        if size != 0 {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return 0;
        }
        let mut preview = state.virtual_memory.clone();
        let Ok(total_u64) = preview.release(addr_u64) else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return 0;
        };
        let Ok(len_usize) = usize::try_from(total_u64) else {
            return 0;
        };
        let (Some(ptr), Some(len)) = (NonNull::new(address), NonZeroUsize::new(len_usize)) else {
            return 0;
        };
        if sys_munmap(ptr, len).is_err() {
            return 0;
        }
        state.virtual_memory = preview;
        return 1;
    }
    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
    0
}

fn virtual_protect_inner(
    state: &mut RuntimeState,
    address: *mut u8,
    size: u64,
    new_protect: u32,
    old_protect_out: *mut u32,
) -> i32 {
    let Some(prot_enum) = MemoryProtection::from_win32_flags(new_protect) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    };
    let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
    let mut preview = state.virtual_memory.clone();
    let (aligned_base, aligned_size, old_prot_flags, tracked_module) =
        match preview.protect(addr_u64, size, prot_enum) {
            Ok((base, len, old_prot)) => (base, len, old_prot.to_win32_flags(), None),
            Err(_) if size > 0 => {
                // Izinkan VirtualProtect hanya bila kedua ujung rentang berada dalam modul PE YANG SAMA.
                let Some(end_u64) = addr_u64.checked_add(size) else {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                };
                let aligned_start = addr_u64 & !0xFFF;
                let Some(aligned_end) = end_u64.checked_add(0xFFF).map(|v| v & !0xFFF) else {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                };
                let aligned_len = aligned_end.saturating_sub(aligned_start);
                let (Some(start_h), Some(end_h)) = (
                    state
                        .module_loader
                        .get_module_handle_by_address(VirtualAddress::new(aligned_start)),
                    state
                        .module_loader
                        .get_module_handle_by_address(VirtualAddress::new(
                            aligned_end.saturating_sub(1),
                        )),
                ) else {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                };
                if start_h != end_h || aligned_len == 0 {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                }
                let prior = state
                    .module_loader
                    .lookup_module_page_protect(start_h, aligned_start)
                    .unwrap_or(PAGE_READONLY);
                (aligned_start, aligned_len, prior, Some(start_h))
            }
            Err(_) => {
                set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                return 0;
            }
        };
    let (Ok(base_usize), Ok(len_usize)) =
        (usize::try_from(aligned_base), usize::try_from(aligned_size))
    else {
        return 0;
    };
    let (Some(ptr), Some(len)) = (
        NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize)),
        NonZeroUsize::new(len_usize),
    ) else {
        return 0;
    };
    if sys_mprotect(ptr, len, win32_protect_to_linux(new_protect)).is_err() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    match tracked_module {
        None => state.virtual_memory = preview,
        Some(handle) => state.module_loader.set_module_page_protect(
            handle,
            aligned_base,
            aligned_base.saturating_add(aligned_size),
            new_protect,
        ),
    }
    if !old_protect_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `old_protect_out` writable bila non-null.
        unsafe { old_protect_out.write(old_prot_flags) };
    }
    1
}

pub(crate) extern "win64" fn win64_virtual_alloc(
    address: *mut u8,
    size: u64,
    alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    let ptr = with_runtime(|state| virtual_alloc_inner(state, address, size, alloc_type, protect))
        .unwrap_or(core::ptr::null_mut());
    trace_named_call(
        "kernel32.dll",
        "VirtualAlloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn win64_virtual_free(address: *mut u8, size: u64, free_type: u32) -> i32 {
    let ok = with_runtime(|state| virtual_free_inner(state, address, size, free_type)).unwrap_or(0);
    trace_named_call("kernel32.dll", "VirtualFree", u64::try_from(ok).unwrap_or(0));
    ok
}

extern "win64" fn win64_virtual_protect(
    address: *mut u8,
    size: u64,
    new_protect: u32,
    old_protect_out: *mut u32,
) -> i32 {
    let ok = with_runtime(|state| {
        virtual_protect_inner(state, address, size, new_protect, old_protect_out)
    })
    .unwrap_or(0);
    trace_named_call(
        "kernel32.dll",
        "VirtualProtect",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 16 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a') + 10,
            b'A'..=b'F' => u64::from(b - b'A') + 10,
            _ => return None,
        };
        acc = (acc << 4) | digit;
    }
    Some(acc)
}

fn parse_proc_maps_line(line: &[u8], page_addr: u64) -> Option<MemoryBasicInformation> {
    const MEM_MAPPED: u32 = 0x0004_0000;
    const MEM_PRIVATE_TYPE: u32 = 0x0002_0000;
    let dash_pos = line.iter().position(|&b| b == b'-')?;
    let start = parse_hex_u64(&line[..dash_pos])?;
    let after_dash = &line[dash_pos + 1..];
    let space_pos = after_dash.iter().position(|&b| b == b' ')?;
    let end = parse_hex_u64(&after_dash[..space_pos])?;
    if page_addr < start || page_addr >= end {
        return None;
    }
    let perms = after_dash.get(space_pos + 1..space_pos + 5)?;
    let readable = perms[0] == b'r';
    let writable = perms[1] == b'w';
    let executable = perms[2] == b'x';
    let shared = perms[3] == b's';
    let protect = match (readable, writable, executable) {
        (_, true, true) => PAGE_EXECUTE_READWRITE,
        (true, false, true) => PAGE_EXECUTE_READ,
        (false, false, true) => PAGE_EXECUTE,
        (_, true, false) => PAGE_READWRITE,
        (true, false, false) => PAGE_READONLY,
        (false, false, false) => PAGE_NOACCESS,
    };
    Some(MemoryBasicInformation {
        base_address: page_addr,
        allocation_base: start,
        allocation_protect: protect,
        partition_id: 0,
        padding0: 0,
        region_size: end.saturating_sub(page_addr),
        state: MEM_COMMIT,
        protect,
        memory_type: if shared { MEM_MAPPED } else { MEM_PRIVATE_TYPE },
        padding1: 0,
    })
}

fn parse_proc_maps_line_range(line: &[u8]) -> Option<(u64, u64)> {
    let dash_pos = line.iter().position(|&b| b == b'-')?;
    let start = parse_hex_u64(&line[..dash_pos])?;
    let after_dash = &line[dash_pos + 1..];
    let space_pos = after_dash.iter().position(|&b| b == b' ')?;
    let end = parse_hex_u64(&after_dash[..space_pos])?;
    Some((start, end))
}

enum ProcMapsLookup {
    Hit(MemoryBasicInformation),
    FreeUntil(u64),
}

/// query_proc_self_maps_region_or_next - Memindai `/proc/self/maps` untuk VMA yang mencakup
/// `page_addr` atau alamat awal VMA terdekat di atas `page_addr` agar celah `MEM_FREE` akurat.
fn query_proc_self_maps_region_or_next(page_addr: u64) -> ProcMapsLookup {
    let Ok(fd) = crate::platform::syscall::sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/proc/self/maps\0",
        crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
        0,
    ) else {
        return ProcMapsLookup::FreeUntil(WIN64_MAX_USER_ADDRESS);
    };
    let mut read_buf = [0u8; 4096];
    let mut line_buf = [0u8; 512];
    let mut line_len = 0usize;
    let mut hit: Option<MemoryBasicInformation> = None;
    let mut next_start = WIN64_MAX_USER_ADDRESS;
    loop {
        let n = match crate::platform::syscall::sys_read(fd, &mut read_buf) {
            Ok(bytes) => bytes,
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => break,
        };
        if n == 0 {
            if line_len > 0 {
                let slice = &line_buf[..line_len];
                if let Some(mbi) = parse_proc_maps_line(slice, page_addr) {
                    hit = Some(mbi);
                } else if let Some((start, _)) = parse_proc_maps_line_range(slice)
                    && start > page_addr
                    && start < next_start
                {
                    next_start = start;
                }
            }
            break;
        }
        for &byte in &read_buf[..n] {
            if byte == b'\n' {
                let slice = &line_buf[..line_len];
                if let Some(mbi) = parse_proc_maps_line(slice, page_addr) {
                    hit = Some(mbi);
                    break;
                }
                if let Some((start, _)) = parse_proc_maps_line_range(slice)
                    && start > page_addr
                {
                    if start < next_start {
                        next_start = start;
                    }
                    // `/proc/self/maps` terurut naik menurut alamat awal VMA.
                    break;
                }
                line_len = 0;
            } else if line_len < line_buf.len() {
                line_buf[line_len] = byte;
                line_len += 1;
            }
        }
        if hit.is_some() || next_start < WIN64_MAX_USER_ADDRESS {
            break;
        }
    }
    let _ = crate::platform::syscall::sys_close(fd);
    match hit {
        Some(mbi) => ProcMapsLookup::Hit(mbi),
        None => ProcMapsLookup::FreeUntil(next_start),
    }
}

/// query_proc_self_maps_region - Memindai `/proc/self/maps` secara `no_std` untuk region `page_addr`.
///
/// # Parameters
/// - `page_addr`: Alamat virtual yang telah diselaraskan halaman 4 KiB.
///
/// # Returns
/// `Some(MemoryBasicInformation)` bila ditemukan VMA Linux yang mencakup `page_addr`.
///
/// # Context
/// Wajib dipanggil di luar `FutexLock<RuntimeState>` agar syscall baca tidak menghalangi thread lain.
pub(crate) fn query_proc_self_maps_region(page_addr: u64) -> Option<MemoryBasicInformation> {
    match query_proc_self_maps_region_or_next(page_addr) {
        ProcMapsLookup::Hit(mbi) => Some(mbi),
        ProcMapsLookup::FreeUntil(_) => None,
    }
}

extern "win64" fn win64_virtual_query(
    address: *const u8,
    buffer: *mut MemoryBasicInformation,
    length: u64,
) -> u64 {
    let required = u64::try_from(core::mem::size_of::<MemoryBasicInformation>()).unwrap_or(48);
    if buffer.is_null() || length < required {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "VirtualQuery", 0);
        return 0;
    }
    const MEM_FREE_FLAG: u32 = 0x0001_0000;
    let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
    let page_addr = addr_u64 & !0xFFF;
    if page_addr >= WIN64_MAX_USER_ADDRESS {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "VirtualQuery", 0);
        return 0;
    }
    let Some(tracked) = with_runtime(|state| {
        let vm = state.virtual_memory.query(addr_u64);
        if vm.state != MEM_FREE_FLAG {
            return (vm, true);
        }
        if let Some(stack_mbi) = state.thread_manager.query_thread_stack_region(page_addr) {
            return (stack_mbi, true);
        }
        if let Some(mod_mbi) = state.module_loader.query_module_region(page_addr) {
            return (mod_mbi, true);
        }
        (vm, false)
    }) else {
        trace_named_call("kernel32.dll", "VirtualQuery", 0);
        return 0;
    };
    let info = if tracked.1 {
        tracked.0
    } else {
        match query_proc_self_maps_region_or_next(page_addr) {
            ProcMapsLookup::Hit(maps_mbi) => maps_mbi,
            ProcMapsLookup::FreeUntil(next_maps_start) => {
                let mut free_mbi = tracked.0;
                let tracked_end = page_addr.saturating_add(free_mbi.region_size);
                let gap_end = tracked_end
                    .min(next_maps_start)
                    .min(WIN64_MAX_USER_ADDRESS);
                free_mbi.base_address = page_addr;
                free_mbi.region_size = gap_end.saturating_sub(page_addr).max(0x1000);
                free_mbi
            }
        }
    };
    // SAFETY: `buffer` sudah dicek non-null dan `length >= size_of::<MemoryBasicInformation>()`.
    unsafe { buffer.write(info) };
    trace_named_call("kernel32.dll", "VirtualQuery", required);
    required
}

extern "win64" fn win64_tls_alloc() -> u32 {
    let mut allocated = TLS_OUT_OF_INDEXES;
    loop {
        let mask = PROCESS_TLS_ALLOCATED_MASK.load(Ordering::Acquire);
        let free_idx = (0u32..64).find(|&idx| (mask & (1u64 << idx)) == 0);
        let Some(idx) = free_idx else {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            break;
        };
        if PROCESS_TLS_ALLOCATED_MASK
            .compare_exchange_weak(
                mask,
                mask | (1u64 << idx),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            let slot_gen = PROCESS_TLS_GENERATIONS[usize::try_from(idx).unwrap_or(0)]
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            let _ = with_current_thread(|ctx| {
                ctx.tls_set_ptr_slot_gen(idx, core::ptr::null_mut(), slot_gen)
            });
            allocated = idx;
            break;
        }
    }
    trace_named_call("kernel32.dll", "TlsAlloc", u64::from(allocated));
    allocated
}

extern "win64" fn win64_tls_get_value(index: u32) -> *mut u8 {
    let valid =
        index < 64 && (PROCESS_TLS_ALLOCATED_MASK.load(Ordering::Acquire) & (1u64 << index)) != 0;
    let ptr = if valid {
        let slot_gen =
            PROCESS_TLS_GENERATIONS[usize::try_from(index).unwrap_or(0)].load(Ordering::Acquire);
        with_current_thread(|ctx| match ctx.tls_get_ptr_slot_gen(index, slot_gen) {
            Some(p) => {
                ctx.set_last_error(Win32Error::ERROR_SUCCESS.0);
                p
            }
            None => {
                ctx.set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                core::ptr::null_mut()
            }
        })
        .unwrap_or(core::ptr::null_mut())
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        core::ptr::null_mut()
    };
    trace_named_call(
        "kernel32.dll",
        "TlsGetValue",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn win64_tls_set_value(index: u32, value: *mut u8) -> i32 {
    let valid =
        index < 64 && (PROCESS_TLS_ALLOCATED_MASK.load(Ordering::Acquire) & (1u64 << index)) != 0;
    let ok = if valid {
        let slot_gen =
            PROCESS_TLS_GENERATIONS[usize::try_from(index).unwrap_or(0)].load(Ordering::Acquire);
        with_current_thread(|ctx| i32::from(ctx.tls_set_ptr_slot_gen(index, value, slot_gen)))
            .unwrap_or(0)
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        0
    };
    trace_named_call("kernel32.dll", "TlsSetValue", u64::try_from(ok).unwrap_or(0));
    ok
}

extern "win64" fn win64_tls_free(index: u32) -> i32 {
    let ok = if index < 64 {
        let bit = 1u64 << index;
        let prev = PROCESS_TLS_ALLOCATED_MASK.fetch_and(!bit, Ordering::AcqRel);
        if (prev & bit) != 0 {
            let slot_gen = PROCESS_TLS_GENERATIONS[usize::try_from(index).unwrap_or(0)]
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            let _ = with_current_thread(|ctx| {
                ctx.tls_set_ptr_slot_gen(index, core::ptr::null_mut(), slot_gen)
            });
            1
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        0
    };
    trace_named_call("kernel32.dll", "TlsFree", u64::try_from(ok).unwrap_or(0));
    ok
}

/// security_attributes_inheritable - Membaca `SECURITY_ATTRIBUTES.bInheritHandle` (offset 16 Win64).
pub(crate) fn security_attributes_inheritable(ptr: *const u8) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: `SECURITY_ATTRIBUTES` Win64 berukuran 24 byte dengan `bInheritHandle` di offset 16.
    let inherit = unsafe { ptr.byte_add(16).cast::<i32>().read_unaligned() };
    inherit != 0
}

pub(crate) extern "win64" fn win64_create_event_w(
    attrs: *mut u8,
    manual_reset: i32,
    initial_state: i32,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let reset_mode = EventResetMode::from_win32_flag(manual_reset);
    let init_state = InitialEventState::from_win32_flag(initial_state);
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_event(reset_mode, init_state).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncEvent(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateEventW", raw);
    raw
}

pub(crate) fn resolve_waitable_ntsync(state: &RuntimeState, handle: Handle) -> Option<NtSyncObjectId> {
    match state.handles.get(handle)? {
        HandleEntry::NtSyncEvent(id)
        | HandleEntry::NtSyncMutex(id)
        | HandleEntry::NtSyncSemaphore(id) => Some(id),
        HandleEntry::Thread(thread_obj_id) => {
            let cb = state.thread_manager.get(thread_obj_id)?;
            // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
            Some(unsafe { cb.as_ref().done_event() })
        }
        HandleEntry::ChildProcess(proc_id) => state.process_manager.ntsync_event_for(proc_id),
        HandleEntry::NamedPipe(pipe_id) => {
            crate::cef_os_wave5b::waitable_event_for_named_pipe(pipe_id)
        }
        HandleEntry::ConsoleStream(_)
        | HandleEntry::File(_)
        | HandleEntry::FindSearch(_)
        | HandleEntry::FileMapping(_)
        | HandleEntry::VirtualDevice(_)
        | HandleEntry::IoCompletionPort(_)
        | HandleEntry::JobObject(_)
        | HandleEntry::RemoteProcess(_) => None,
    }
}

/// signal_win32_event - Men-signal handle event Win32 `/dev/ntsync` dari crate runner grafis.
///
/// # Parameters
/// - `handle`: Handle event Win32 aktif.
///
/// # Returns
/// `1` bila event berhasil di-signal, `0` selain itu.
///
/// # Context
/// Aman dipanggil dari thread host (mis. thread pacer WASAPI) selama runtime aktif.
pub fn signal_win32_event(handle: u64) -> i32 {
    win64_set_event(handle)
}

/// dup_win32_event_handle - Menduplikasi handle event Win32 `/dev/ntsync` menjadi handle independen.
///
/// # Parameters
/// - `handle`: Handle event Win32 sumber yang dimiliki guest.
///
/// # Returns
/// `Some(new_handle)` berisi handle event baru dengan FD terduplikasi bila `handle` valid.
///
/// # Context
/// Digunakan oleh pemanggil host (mis. WASAPI event pacer) agar penutupan handle sumber oleh guest
/// tidak menyebabkan reuse FD atau sinyal keliru pada handle lain.
pub fn dup_win32_event_handle(handle: u64) -> Option<u64> {
    with_runtime(|state| {
        let HandleEntry::NtSyncEvent(orig_id) = state.handles.get(Handle(handle))? else {
            return None;
        };
        let raw = i32::try_from(orig_id.0).ok()?;
        let dup_fd = crate::platform::syscall::sys_dup(FileDescriptor::from_raw(raw)).ok()?;
        let new_id = NtSyncObjectId(u32::try_from(dup_fd.as_raw()).ok()?);
        let Some(new_handle) = state.handles.insert(HandleEntry::NtSyncEvent(new_id)) else {
            let _ = sys_close(dup_fd);
            return None;
        };
        Some(new_handle.0)
    })
    .flatten()
}

/// close_win32_event_handle - Menutup handle event Win32 yang sebelumnya diduplikasi oleh host.
///
/// # Parameters
/// - `handle`: Handle event Win32 hasil `dup_win32_event_handle`.
///
/// # Context
/// No-op bila `handle == 0`.
pub fn close_win32_event_handle(handle: u64) {
    if handle != 0 {
        let _ = win64_close_handle(handle);
    }
}

pub(crate) extern "win64" fn win64_set_event(handle: u64) -> i32 {
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncEvent(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SetEvent", 0);
        return 0;
    };
    let ok = if LinuxNtSyncDevice::set_event_raw(object_id).is_ok() {
        1
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    };
    trace_named_call("kernel32.dll", "SetEvent", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(crate) extern "win64" fn win64_reset_event(handle: u64) -> i32 {
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncEvent(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ResetEvent", 0);
        return 0;
    };
    let ok = if LinuxNtSyncDevice::reset_event_raw(object_id).is_ok() {
        1
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    };
    trace_named_call("kernel32.dll", "ResetEvent", u64::try_from(ok).unwrap_or(0));
    ok
}

/// win64_wait_for_single_object - Menunggu satu objek waitable (`/dev/ntsync`) dengan batas waktu milidetik.
///
/// # Parameters
/// - `handle`: Handle Win32 objek waitable (event, mutex, semaphore, thread, proses, timer).
/// - `timeout_ms`: Batas waktu tunggu dalam milidetik (`0xFFFF_FFFF` = `INFINITE`).
///
/// # Returns
/// `WAIT_OBJECT_0` (`0`), `WAIT_TIMEOUT` (`0x102`), atau `WAIT_FAILED` (`0xFFFF_FFFF`).
pub extern "win64" fn win64_wait_for_single_object(handle: u64, timeout_ms: u32) -> u32 {
    let Some((device_fd, object_id)) = with_runtime(|state| {
        let obj = resolve_waitable_ntsync(state, Handle(handle))?;
        Some((state.ntsync.device_fd(), obj))
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call(
            "kernel32.dll",
            "WaitForSingleObject",
            u64::from(WAIT_FAILED),
        );
        return WAIT_FAILED;
    };
    // Lock dilepas sebelum masuk blocking wait `/dev/ntsync` agar worker thread bebas memanggil `SetEvent`/`Release*`.
    let outcome = match LinuxNtSyncDevice::wait_single_raw(device_fd, object_id, timeout_ms) {
        Ok(NtSyncWaitOutcome::Signaled) => WAIT_OBJECT_0,
        Ok(NtSyncWaitOutcome::TimedOut) => WAIT_TIMEOUT,
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            WAIT_FAILED
        }
    };
    trace_named_call("kernel32.dll", "WaitForSingleObject", u64::from(outcome));
    outcome
}

pub(crate) extern "win64" fn win64_close_handle(handle: u64) -> i32 {
    if let Some(ok) = crate::hid_hook::close_hid_handle(handle) {
        trace_named_call("kernel32.dll", "CloseHandle", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let outcome = with_runtime(|state| state.close_handle_inner(Handle(handle)));
    let close_out = match outcome {
        Some(out) => {
            if out.ok == 1 {
                set_current_last_error(Win32Error::ERROR_SUCCESS.0);
            } else {
                set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            }
            out
        }
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            CloseOutcome::simple(0)
        }
    };
    let ok = close_out.ok;
    if let Some(stop) = close_out.timer_stop {
        // Bangunkan worker `SetWaitableTimer` di luar `FutexLock` runtime.
        crate::iocp_threadpool_api::signal_waitable_timer_stop(stop);
    }
    if let Some(job_id) = close_out.job_ref {
        // Lepas job (termasuk SIGTERM/poll/SIGKILL hingga 200 ms) di luar `FutexLock` runtime.
        crate::job_object::release_job_object(job_id);
    }
    if let Some(pipe_id) = close_out.pipe_ref {
        // Lepas pipe & tunggu worker `async_accept_worker` di luar `FutexLock` runtime agar bebas deadlock.
        crate::cef_os_wave5b::release_named_pipe(pipe_id);
    }
    if let Some(cb) = close_out.thread_ref {
        // Lepas referensi handle di luar `FutexLock` agar tidak deadlock bila ini referensi terakhir.
        // SAFETY: `HandleTable` memegang satu referensi `retain()` untuk entri ini.
        unsafe { ThreadControlBlock::release_raw(cb, true) };
    }
    trace_named_call("kernel32.dll", "CloseHandle", u64::try_from(ok).unwrap_or(0));
    ok
}

// --- Wave 1A Handlers: Modul & DLL ---

fn load_library_by_str(name: &str, api_name: &str) -> u64 {
    let outcome = with_current_thread(|ctx| {
        with_runtime(|state| {
            let res = state.module_loader.load_library_deferred(name, ctx);
            state.propagate_pending_static_tls();
            res
        })
    })
    .flatten();
    match outcome {
        Some(Ok((handle, pending))) => {
            trace_named_call("kernel32.dll", api_name, handle.0);
            crate::module_loader::execute_pending_callbacks(&pending);
            handle.0
        }
        _ => {
            emit_load_miss(name);
            set_current_last_error(ERROR_MOD_NOT_FOUND);
            trace_named_call("kernel32.dll", api_name, 0);
            0
        }
    }
}

pub(crate) extern "win64" fn win64_load_library_a(name_ptr: *const u8) -> u64 {
    let Some(name) = read_ansi_c_str(name_ptr) else {
        return 0;
    };
    load_library_by_str(name, "LoadLibraryA")
}

pub(crate) extern "win64" fn win64_load_library_w(name_ptr: *const u16) -> u64 {
    let Some(name_bytes) = read_wide_c_str(name_ptr) else {
        return 0;
    };
    let Ok(name) = core::str::from_utf8(&name_bytes) else {
        return 0;
    };
    load_library_by_str(name, "LoadLibraryW")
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

fn get_module_handle_by_opt_str(name: Option<&str>, api_name: &str) -> u64 {
    let handle = with_runtime(|state| match name {
        None => Some(state.main_module),
        Some(text) => state.module_loader.get_module_handle_by_name(text),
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

const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x2;

fn finish_get_module_handle_ex(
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

extern "win64" fn win64_get_module_handle_ex_a(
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
        with_runtime(|state| state.module_loader.get_module_handle_by_name(name)).flatten()
    };
    finish_get_module_handle_ex(flags, handle, out_module, "GetModuleHandleExA")
}

extern "win64" fn win64_get_module_handle_ex_w(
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
        with_runtime(|state| state.module_loader.get_module_handle_by_name(name)).flatten()
    };
    finish_get_module_handle_ex(flags, handle, out_module, "GetModuleHandleExW")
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
    let target = with_runtime(|state| {
        state
            .module_loader
            .get_proc_address(ModuleHandle(module), lookup)
    })
    .flatten();
    match target {
        Some(va) => {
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

extern "win64" fn win64_fls_alloc(callback: FlsCallbackFn) -> u32 {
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
    trace_named_call(
        "kernel32.dll",
        "FlsGetValue",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn win64_fls_set_value(index: u32, value: *mut u8) -> i32 {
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
    trace_named_call("kernel32.dll", "FlsSetValue", u64::try_from(ok).unwrap_or(0));
    ok
}

extern "win64" fn win64_fls_free(index: u32) -> i32 {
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

static KUSER_MAPPED: AtomicBool = AtomicBool::new(false);

/// mark_kuser_shared_data_mapped - Menandai halaman `0x7FFE_0000` aman diperbarui berkala.
///
/// # Context
/// Dipanggil oleh `map_kuser_shared_data` segera setelah `mmap(MAP_FIXED_NOREPLACE)` berhasil.
pub fn mark_kuser_shared_data_mapped() {
    KUSER_MAPPED.store(true, Ordering::Release);
}

/// refresh_kuser_shared_data - Memperbarui field waktu `KUSER_SHARED_DATA` secara tersinkronisasi.
///
/// # Context
/// Diserialisasi dengan `KUSER_UPDATE_LOCK` dan memakai store atomik `Ordering::Release` untuk
/// `InterruptTime` (`+0x008`), `SystemTime` (`+0x014`), dan `TickCountQuad` (`+0x320`) dengan urutan
/// `High2Time -> LowPart -> High1Time` agar bebas data race lintas thread.
static LAST_KUSER_REFRESH_NS: AtomicU64 = AtomicU64::new(0);

fn refresh_kuser_shared_data_with_mono(mono_ns: u64, force: bool) {
    if !KUSER_MAPPED.load(Ordering::Acquire) {
        return;
    }
    if !force {
        let prev = LAST_KUSER_REFRESH_NS.load(Ordering::Relaxed);
        if mono_ns.saturating_sub(prev) < 1_000_000 {
            return;
        }
        if LAST_KUSER_REFRESH_NS
            .compare_exchange(prev, mono_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
    } else {
        LAST_KUSER_REFRESH_NS.store(mono_ns, Ordering::Release);
    }
    const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
    let mono_100ns = mono_ns / 100;
    let real_ns = sys_clock_gettime_realtime_ns().unwrap_or(0);
    let sys_100ns = (u128::try_from(real_ns.max(0)).unwrap_or(0) / 100)
        .saturating_add(EPOCH_DIFF_100NS);
    let m_lo = u32::try_from(mono_100ns & 0xFFFF_FFFF).unwrap_or(0);
    let m_hi = u32::try_from((mono_100ns >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    let s_lo = u32::try_from(sys_100ns & 0xFFFF_FFFF).unwrap_or(0);
    let s_hi = u32::try_from((sys_100ns >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    let tick_ms = mono_100ns / 10_000;
    let base = core::ptr::with_exposed_provenance_mut::<u8>(0x7FFE_0000);
    // SAFETY: `KUSER_MAPPED` menjamin halaman `0x7FFE_0000` dipetakan RW 4096 byte dan seluruh offset
    // `0x008/0x00C/0x010/0x014/0x018/0x01C` ter-align 4 byte, serta `0x320` ter-align 8 byte.
    unsafe {
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x010).cast::<u32>())
            .store(m_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x008).cast::<u32>())
            .store(m_lo, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x00C).cast::<u32>())
            .store(m_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x01C).cast::<u32>())
            .store(s_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x014).cast::<u32>())
            .store(s_lo, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x018).cast::<u32>())
            .store(s_hi, Ordering::Release);
        core::sync::atomic::AtomicU64::from_ptr(base.add(0x320).cast::<u64>())
            .store(tick_ms, Ordering::Release);
    }
}

pub fn refresh_kuser_shared_data() {
    if !KUSER_MAPPED.load(Ordering::Acquire) {
        return;
    }
    let mono_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    refresh_kuser_shared_data_with_mono(mono_ns, true);
}

extern "win64" fn win64_query_performance_counter(out: *mut i64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Ok(ns) = sys_clock_gettime_monotonic_ns() else {
        return 0;
    };
    refresh_kuser_shared_data_with_mono(ns, false);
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

pub(crate) extern "win64" fn win64_sleep(milliseconds: u32) {
    let ns = u64::from(milliseconds).saturating_mul(1_000_000);
    let _ = sys_nanosleep(ns);
    trace_named_call("kernel32.dll", "Sleep", u64::from(milliseconds));
}

extern "win64" fn win64_get_tick_count_64() -> u64 {
    let mono_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    refresh_kuser_shared_data_with_mono(mono_ns, false);
    let ms = mono_ns / 1_000_000;
    trace_named_call("kernel32.dll", "GetTickCount64", ms);
    ms
}

extern "win64" fn win64_get_environment_variable_w(
    name: *const u16,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    let Some(key) = read_wide_c_str(name) else {
        set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
        trace_named_call("kernel32.dll", "GetEnvironmentVariableW", 0);
        return 0;
    };
    if let Some(val) = crate::kernel32_wave3a::lookup_env_value(&key)
        && let Ok(val_str) = core::str::from_utf8(&val)
    {
        let units = utf8_to_utf16le(val_str);
        let needed = u32::try_from(units.len().saturating_add(1)).unwrap_or(0);
        if buffer.is_null() || size < needed {
            set_current_last_error(Win32Error::ERROR_SUCCESS.0);
            trace_named_call("kernel32.dll", "GetEnvironmentVariableW", u64::from(needed));
            return needed;
        }
        // SAFETY: `buffer` writable sepanjang `size >= units.len() + 1` unit UTF-16LE.
        unsafe {
            if !units.is_empty() {
                core::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len());
            }
            buffer.add(units.len()).write(0);
        }
        let written = u32::try_from(units.len()).unwrap_or(0);
        set_current_last_error(Win32Error::ERROR_SUCCESS.0);
        trace_named_call("kernel32.dll", "GetEnvironmentVariableW", u64::from(written));
        return written;
    }
    set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
    trace_named_call("kernel32.dll", "GetEnvironmentVariableW", 0);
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
        set_current_last_error(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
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
    security_attrs: *mut u8,
    creation_disposition: u32,
    flags: u32,
    api_name: &str,
) -> u64 {
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    if let Some(hid_handle) =
        crate::hid_hook::open_hid_if_matching(path.as_bytes(), (flags & FILE_FLAG_OVERLAPPED) != 0)
    {
        set_current_last_error(Win32Error::ERROR_SUCCESS.0);
        trace_named_call("kernel32.dll", api_name, hid_handle);
        return hid_handle;
    }
    let inheritable = security_attributes_inheritable(security_attrs.cast_const());
    if let Some(pipe_handle) = crate::cef_os_wave5b::open_named_pipe_client_with_inherit(
        path,
        (flags & FILE_FLAG_OVERLAPPED) != 0,
        inheritable,
    ) {
        trace_named_call("kernel32.dll", api_name, pipe_handle);
        return pipe_handle;
    }
    if let Some(dev_name) = windows_runtime::sync::device_namespace::parse_device_path(path) {
        let dev_res = with_runtime(|state| {
            let dev_id = state
                .device_namespace
                .open(dev_name)
                .ok_or(ERROR_FILE_NOT_FOUND)?;
            state
                .handles
                .insert(HandleEntry::VirtualDevice(dev_id))
                .ok_or_else(|| {
                    state.device_namespace.close(dev_id);
                    Win32Error::ERROR_NOT_ENOUGH_MEMORY.0
                })
        });
        let raw = match dev_res {
            Some(Ok(h)) => {
                set_current_last_error(Win32Error::ERROR_SUCCESS.0);
                h.0
            }
            Some(Err(err)) => {
                set_current_last_error(err);
                Handle::INVALID_HANDLE_VALUE.0
            }
            None => Handle::INVALID_HANDLE_VALUE.0,
        };
        trace_named_call("kernel32.dll", api_name, raw);
        return raw;
    }
    let Some(disposition) = parse_win32_disposition(creation_disposition) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", api_name, Handle::INVALID_HANDLE_VALUE.0);
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let access = parse_win32_access(desired_access);
    // Lepas kunci global `ACTIVE_RUNTIME` sebelum syscall disk `open_file` agar streaming aset tidak memblokir thread lain.
    let fs_snapshot = with_runtime(|state| state.module_loader.filesystem().clone());
    let raw = match fs_snapshot {
        Some(fs) => match fs.open_file(path, access, disposition) {
            Ok(fd) => {
                let inserted = with_runtime(|state| {
                    state.handles.insert_with_inherit(
                        HandleEntry::File(FileDescriptorRaw(fd.as_raw())),
                        inheritable,
                    )
                })
                .flatten();
                match inserted {
                    Some(h) => h.0,
                    None => {
                        let _ = sys_close(fd);
                        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                        Handle::INVALID_HANDLE_VALUE.0
                    }
                }
            }
            Err(_) => {
                set_current_last_error(ERROR_FILE_NOT_FOUND);
                Handle::INVALID_HANDLE_VALUE.0
            }
        },
        None => Handle::INVALID_HANDLE_VALUE.0,
    };
    trace_named_call("kernel32.dll", api_name, raw);
    raw
}

extern "win64" fn win64_create_file_a(
    file_name: *const u8,
    desired_access: u32,
    _share_mode: u32,
    security_attrs: *mut u8,
    creation_disposition: u32,
    flags: u32,
    _template: u64,
) -> u64 {
    let Some(path) = read_ansi_c_str(file_name) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    create_file_common(
        path,
        desired_access,
        security_attrs,
        creation_disposition,
        flags,
        "CreateFileA",
    )
}

pub(crate) extern "win64" fn win64_create_file_w(
    file_name: *const u16,
    desired_access: u32,
    _share_mode: u32,
    security_attrs: *mut u8,
    creation_disposition: u32,
    flags: u32,
    _template: u64,
) -> u64 {
    let Some(bytes) = read_wide_c_str(file_name) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let Ok(path) = core::str::from_utf8(&bytes) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    create_file_common(
        path,
        desired_access,
        security_attrs,
        creation_disposition,
        flags,
        "CreateFileW",
    )
}

extern "win64" fn win64_read_file(
    handle: u64,
    buffer: *mut u8,
    bytes_to_read: u32,
    bytes_read: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    if buffer.is_null() && bytes_to_read > 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "ReadFile", 0);
        return 0;
    }
    if crate::hid_hook::is_hid_handle(handle) {
        // SAFETY: `ReadFile` menerima pointer buffer, `bytes_read`, dan `overlapped` valid dari pemanggil Win64.
        let ok = unsafe {
            crate::hid_hook::handle_hid_read_file(
                handle,
                buffer,
                bytes_to_read,
                bytes_read,
                overlapped.cast::<OverlappedLayout>(),
            )
        };
        trace_named_call("kernel32.dll", "ReadFile", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let pipe_id = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NamedPipe(id)) => Some(id),
        _ => None,
    })
    .flatten();
    if let Some(id) = pipe_id {
        let mut read_local = 0u32;
        let out_ptr = if bytes_read.is_null() {
            &mut read_local
        } else {
            bytes_read
        };
        let ok = crate::cef_os_wave5b::read_named_pipe(
            handle,
            id,
            buffer,
            bytes_to_read,
            out_ptr,
            overlapped.cast::<OverlappedLayout>(),
        );
        trace_named_call("kernel32.dll", "ReadFile", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let Some(fd) = with_runtime(|state| readable_fd(state, Handle(handle))).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ReadFile", 0);
        return 0;
    };
    let len = usize::try_from(bytes_to_read).unwrap_or(0);
    let slice = if len == 0 {
        &mut []
    } else {
        // SAFETY: Pemanggil Win64 menjamin `buffer` writable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts_mut(buffer, len) }
    };
    // Lock sudah dilepas sebelum syscall blocking `sys_pread64`/`sys_read`.
    let read_res = if !overlapped.is_null() {
        let ov = overlapped.cast::<OverlappedLayout>();
        // SAFETY: `overlapped` non-null dan menunjuk `OVERLAPPED` 32 byte valid.
        let (off_lo, off_hi) = unsafe { ((*ov).offset_low, (*ov).offset_high) };
        let offset_u64 = (u64::from(off_hi) << 32) | u64::from(off_lo);
        match i64::try_from(offset_u64) {
            Ok(off_i64) => crate::platform::syscall::sys_pread64(fd, slice, off_i64).map_err(|_| ()),
            Err(_) => Err(()),
        }
    } else {
        sys_read(fd, slice).map_err(|_| ())
    };
    let ok = match read_res {
        Ok(read_count) => {
            let count_u32 = u32::try_from(read_count).unwrap_or(0);
            if !bytes_read.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `bytes_read` writable bila non-null.
                unsafe { bytes_read.write(count_u32) };
            }
            if !overlapped.is_null() {
                complete_overlapped_io(handle, overlapped.cast::<OverlappedLayout>(), count_u32);
            }
            1
        }
        Err(()) => 0,
    };
    trace_named_call("kernel32.dll", "ReadFile", u64::try_from(ok).unwrap_or(0));
    ok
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
    let Some(raw_fd) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::File(fd)) => Some(fd),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SetFilePointerEx", 0);
        return 0;
    };
    let ok = match sys_lseek(FileDescriptor::from_raw(raw_fd.0), distance_to_move, whence) {
        Ok(pos) => {
            if !new_file_pointer.is_null() {
                let pos_i64 = i64::try_from(pos).unwrap_or(0);
                // SAFETY: `new_file_pointer` dicek non-null dan writable 8 byte.
                unsafe { new_file_pointer.write(pos_i64) };
            }
            1
        }
        Err(_) => 0,
    };
    trace_named_call(
        "kernel32.dll",
        "SetFilePointerEx",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn win64_get_file_size_ex(handle: u64, out_size: *mut i64) -> i32 {
    if out_size.is_null() {
        return 0;
    }
    let Some(raw_fd) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::File(fd)) => Some(fd),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetFileSizeEx", 0);
        return 0;
    };
    let ok = match sys_fstat_size(FileDescriptor::from_raw(raw_fd.0)) {
        Ok(size) => {
            let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
            // SAFETY: `out_size` sudah dicek non-null dan writable 8 byte.
            unsafe { out_size.write(size_i64) };
            1
        }
        Err(_) => 0,
    };
    trace_named_call(
        "kernel32.dll",
        "GetFileSizeEx",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn win64_create_directory_w(path_ptr: *const u16, _attrs: *mut u8) -> i32 {
    let Some(bytes) = read_wide_c_str(path_ptr) else {
        return 0;
    };
    let Ok(path) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let res = with_runtime(|state| state.module_loader.filesystem().create_directory(path));
    let ok = match res {
        Some(Ok(())) => 1,
        Some(Err(crate::HostError::SyscallFailed(Errno::EEXIST))) => {
            set_current_last_error(ERROR_ALREADY_EXISTS);
            0
        }
        _ => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            0
        }
    };
    trace_named_call(
        "kernel32.dll",
        "CreateDirectoryW",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn win64_flush_file_buffers(handle: u64) -> i32 {
    let is_console = HandleTable::is_pseudo_console_handle(Handle(handle)).is_some();
    if is_console {
        let ok = if console_output_fd(Handle(handle)).is_some() {
            1
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        };
        trace_named_call(
            "kernel32.dll",
            "FlushFileBuffers",
            u64::try_from(ok).unwrap_or(0),
        );
        return ok;
    }
    let Some(fd) = with_runtime(|state| writable_fd(state, Handle(handle))).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "FlushFileBuffers", 0);
        return 0;
    };
    // Lock sudah dilepas sebelum syscall blocking `sys_fsync`.
    let ok = i32::from(sys_fsync(fd).is_ok());
    trace_named_call(
        "kernel32.dll",
        "FlushFileBuffers",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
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
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("kernel32.dll", name) {
        return Some(handler_address(id));
    }
    crate::kernel32_wave3a::resolve_kernel32_wave3a_symbol(name)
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
    if let Some(addr) = crate::dxvk_support_api::handler_address(id) {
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
        SymbolId::CreateThread => (win64_create_thread as *const ()).addr(),
        SymbolId::ExitThread => (win64_exit_thread as *const ()).addr(),
        SymbolId::GetExitCodeThread => (win64_get_exit_code_thread as *const ()).addr(),
        SymbolId::GetThreadId => (win64_get_thread_id as *const ()).addr(),
        SymbolId::GetCurrentThread => (win64_get_current_thread as *const ()).addr(),
        SymbolId::GetCurrentProcess => (win64_get_current_process as *const ()).addr(),
        SymbolId::DuplicateHandle => (win64_duplicate_handle as *const ()).addr(),
        SymbolId::CreateEventA => (win64_create_event_a as *const ()).addr(),
        SymbolId::CreateMutexW => (win64_create_mutex_w as *const ()).addr(),
        SymbolId::ReleaseMutex => (win64_release_mutex as *const ()).addr(),
        SymbolId::CreateSemaphoreA => (win64_create_semaphore_a as *const ()).addr(),
        SymbolId::CreateSemaphoreW => (win64_create_semaphore_w as *const ()).addr(),
        SymbolId::ReleaseSemaphore => (win64_release_semaphore as *const ()).addr(),
        SymbolId::WaitForMultipleObjects => (win64_wait_for_multiple_objects as *const ()).addr(),
        SymbolId::InitializeCriticalSection => {
            (win64_initialize_critical_section as *const ()).addr()
        }
        SymbolId::EnterCriticalSection => (win64_enter_critical_section as *const ()).addr(),
        SymbolId::LeaveCriticalSection => (win64_leave_critical_section as *const ()).addr(),
        SymbolId::DeleteCriticalSection => (win64_delete_critical_section as *const ()).addr(),
        SymbolId::InitializeSRWLock => (win64_initialize_srw_lock as *const ()).addr(),
        SymbolId::AcquireSRWLockExclusive => (win64_acquire_srw_lock_exclusive as *const ()).addr(),
        SymbolId::ReleaseSRWLockExclusive => (win64_release_srw_lock_exclusive as *const ()).addr(),
        SymbolId::AcquireSRWLockShared => (win64_acquire_srw_lock_shared as *const ()).addr(),
        SymbolId::ReleaseSRWLockShared => (win64_release_srw_lock_shared as *const ()).addr(),
        SymbolId::InitializeConditionVariable => {
            (win64_initialize_condition_variable as *const ()).addr()
        }
        SymbolId::SleepConditionVariableSRW => {
            (win64_sleep_condition_variable_srw as *const ()).addr()
        }
        SymbolId::WakeConditionVariable => (win64_wake_condition_variable as *const ()).addr(),
        SymbolId::WakeAllConditionVariable => {
            (win64_wake_all_condition_variable as *const ()).addr()
        }
        SymbolId::VirtualProtect => (win64_virtual_protect as *const ()).addr(),
        SymbolId::VirtualQuery => (win64_virtual_query as *const ()).addr(),
        SymbolId::RtlLookupFunctionEntry => (win64_rtl_lookup_function_entry as *const ()).addr(),
        SymbolId::RtlVirtualUnwind => (win64_rtl_virtual_unwind as *const ()).addr(),
        SymbolId::RtlCaptureContext => (win64_rtl_capture_context as *const ()).addr(),
        SymbolId::AddVectoredExceptionHandler => {
            (win64_add_vectored_exception_handler as *const ()).addr()
        }
        SymbolId::RemoveVectoredExceptionHandler => {
            (win64_remove_vectored_exception_handler as *const ()).addr()
        }
        SymbolId::RaiseException => (win64_raise_exception as *const ()).addr(),
        SymbolId::DeleteFileW => (win64_delete_file_w as *const ()).addr(),
        SymbolId::DeviceIoControl => (win64_device_io_control as *const ()).addr(),
        SymbolId::FormatMessageA => (win64_format_message_a as *const ()).addr(),
        SymbolId::GetModuleFileNameA => (win64_get_module_file_name_a as *const ()).addr(),
        SymbolId::GetSystemDirectoryA => (win64_get_system_directory_a as *const ()).addr(),
        SymbolId::GetSystemInfo => (win64_get_system_info as *const ()).addr(),
        SymbolId::GetSystemTimeAsFileTime => (win64_get_system_time_as_file_time as *const ()).addr(),
        SymbolId::GetTempFileNameW => (win64_get_temp_file_name_w as *const ()).addr(),
        SymbolId::GetTempPathW => (win64_get_temp_path_w as *const ()).addr(),
        SymbolId::GetTimeZoneInformation => (win64_get_time_zone_information as *const ()).addr(),
        SymbolId::IsDBCSLeadByteEx => (win64_is_dbcs_lead_byte_ex as *const ()).addr(),
        SymbolId::LocalFree => (win64_local_free as *const ()).addr(),
        SymbolId::ProcessIdToSessionId => (win64_process_id_to_session_id as *const ()).addr(),
        SymbolId::ResumeThread => (crate::thread_suspend::k32_resume_thread as *const ()).addr(),
        SymbolId::RtlUnwindEx => (win64_rtl_unwind_ex as *const ()).addr(),
        SymbolId::SetThreadPriority => (win64_set_thread_priority as *const ()).addr(),
        SymbolId::SleepConditionVariableCS => {
            (win64_sleep_condition_variable_cs as *const ()).addr()
        }
        SymbolId::SwitchToThread => (win64_switch_to_thread as *const ()).addr(),
        SymbolId::TryEnterCriticalSection => (win64_try_enter_critical_section as *const ()).addr(),
        SymbolId::WaitForSingleObjectEx => (win64_wait_for_single_object_ex as *const ()).addr(),
        SymbolId::WideCharToMultiByte => (win64_wide_char_to_multi_byte as *const ()).addr(),
        _ => 0,
    };
    VirtualAddress::new(u64::try_from(raw).unwrap_or(0))
}

// --- Wave 1B Handlers: Threading & Process ---

fn snapshot_thread_callbacks(reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]> {
    let arr_ptr = if matches!(reason, DllCallReason::ThreadAttach) {
        with_current_thread(|ctx| ctx.static_tls_array_ptr()).unwrap_or(0)
    } else {
        0
    };
    with_runtime(|state| {
        if arr_ptr != 0 {
            state.propagate_all_static_tls_to(arr_ptr);
        }
        state.module_loader.take_thread_callbacks(reason)
    })
    .unwrap_or_default()
}

/// finalize_thread_exit_without_os_exit - Membersihkan state thread sekunder tanpa keluar OS.
///
/// # Parameters
/// - `exit_code`: Exit code 32-bit thread Win64.
///
/// # Returns
/// `true` jika thread adalah thread sekunder dan state telah dilepas;
/// `false` jika dipanggil dari main thread (yang tidak memiliki `ThreadControlBlock`).
pub fn finalize_thread_exit_without_os_exit(exit_code: u32) -> bool {
    let detach_cbs = snapshot_thread_callbacks(DllCallReason::ThreadDetach);
    crate::module_loader::execute_pending_callbacks(&detach_cbs);
    let _ = with_current_thread(run_current_thread_fls_destructors);
    // SAFETY: `GS` menunjuk `HostTebPage` milik thread aktif bila ada.
    let ctx_ptr_opt = unsafe { ThreadContext::current_thread_context() };
    let cb_raw = ctx_ptr_opt
        .map(|ctx_ptr| {
            // SAFETY: `ctx_ptr` eksklusif dimiliki thread aktif ini.
            unsafe { (*ctx_ptr).control_block_ptr() }
        })
        .unwrap_or(core::ptr::null_mut());

    if let Some(cb) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) {
        // SAFETY: `cb` tetap hidup di bawah referensi thread + `ThreadManager`.
        let done_event = unsafe {
            cb.as_ref().mark_exited(exit_code);
            cb.as_ref().done_event()
        };
        let _ = with_runtime(|_| {
            // SAFETY: Clearing `tls_array_ptr` di bawah lock runtime mencegah propagasi ke halaman yang di-drop.
            unsafe { cb.as_ref().clear_tls_array_ptr() };
        });
        let _ = LinuxNtSyncDevice::set_event_raw(done_event);
        // SAFETY: Melepas referensi milik thread tanpa me-`munmap` stack yang masih dipakai.
        unsafe { ThreadControlBlock::release_raw(cb, false) };
        if let Some(ctx_ptr) = ctx_ptr_opt {
            // SAFETY: Child `ThreadContext` dialokasikan via `MmapAllocator`.
            unsafe {
                (*ctx_ptr).clear_host_context_ptr();
                (*ctx_ptr).reset_gs();
                core::ptr::drop_in_place(ctx_ptr);
                let allocator = MmapAllocator::new();
                if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                    allocator.dealloc(ctx_ptr.cast::<u8>(), layout);
                }
            }
        }
        return true;
    }
    false
}

extern "C" fn guest_thread_exit_hook(exit_code: u32) -> ! {
    let spawner = with_runtime(|state| state.thread_spawner)
        .flatten()
        .unwrap_or(&crate::thread_manager::RAW_CLONE_SPAWNER);
    if finalize_thread_exit_without_os_exit(exit_code) {
        spawner.exit_current_thread(exit_code);
    }
    // Jika main thread memanggil `ExitThread`, akhiri proses dengan rapi.
    win64_exit_process(exit_code);
}

pub(crate) extern "win64" fn win64_create_thread(
    _attrs: *mut u8,
    stack_size: u64,
    start_address: Option<GuestThreadStart>,
    parameter: *mut u8,
    _creation_flags: u32,
    thread_id_out: *mut u32,
) -> u64 {
    let Some(start_routine) = start_address else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "CreateThread", 0);
        return 0;
    };
    let setup = with_runtime(|state| {
        if !state.handles.has_available_slot() {
            return None;
        }
        let peb_base = state.peb_image_base;
        let tls_templates = state.module_loader.snapshot_tls_templates();
        let obj_id = state.thread_manager.allocate_id();
        let done_event = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        let spawner = state
            .thread_spawner
            .unwrap_or(&crate::thread_manager::RAW_CLONE_SPAWNER);
        Some((peb_base, tls_templates, obj_id, done_event, spawner))
    })
    .flatten();
    let Some((peb_base, tls_templates, obj_id, done_event, spawner)) = setup else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", "CreateThread", 0);
        return 0;
    };

    let req_stack = usize::try_from(stack_size).unwrap_or(0);
    let spawned = spawner.spawn(crate::thread_manager::ThreadLaunchRequest {
        id: obj_id,
        done_event,
        peb_image_base: peb_base,
        tls_templates,
        stack_size_bytes: req_stack,
        start_routine,
        parameter,
        callbacks_provider: snapshot_thread_callbacks,
        exit_hook: guest_thread_exit_hook,
    });
    let (cb, tid) = match spawned {
        Ok(pair) => pair,
        Err(_) => {
            let _ = with_runtime(|state| state.ntsync.close_object(done_event));
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            trace_named_call("kernel32.dll", "CreateThread", 0);
            return 0;
        }
    };
    let handle = with_runtime(|state| {
        // Tambahkan 1 referensi khusus untuk entri `HandleTable` agar `CloseHandle` seimbang dengan `retain`.
        // SAFETY: `cb` hidup di bawah referensi registri + child thread.
        unsafe { cb.as_ref().retain() };
        state.thread_manager.register(cb);
        // SAFETY: `cb` baru diregistrasi dan dicek `!is_exited()` di bawah lock runtime.
        let child_tls_arr = unsafe {
            if cb.as_ref().is_exited() {
                0
            } else {
                cb.as_ref().static_tls_array_ptr()
            }
        };
        state.propagate_all_static_tls_to(child_tls_arr);
        state.handles.insert(HandleEntry::Thread(obj_id))
    })
    .flatten();
    let Some(handle) = handle else {
        // SAFETY: `HandleTable::insert` gagal sehingga referensi handle yang baru diambil dilepas.
        unsafe { ThreadControlBlock::release_raw(cb, true) };
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", "CreateThread", 0);
        return 0;
    };
    if !thread_id_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `thread_id_out` writable bila non-null.
        unsafe { thread_id_out.write(tid.0) };
    }
    trace_named_call("kernel32.dll", "CreateThread", handle.0);
    handle.0
}

pub(crate) extern "win64" fn win64_exit_thread(exit_code: u32) -> ! {
    trace_named_call("kernel32.dll", "ExitThread", u64::from(exit_code));
    guest_thread_exit_hook(exit_code);
}

extern "win64" fn win64_get_exit_code_thread(handle: u64, out_code: *mut u32) -> i32 {
    if out_code.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let code = with_runtime(|state| {
        let Some(HandleEntry::Thread(obj_id)) = state.handles.get(Handle(handle)) else {
            return None;
        };
        let cb = state.thread_manager.get(obj_id)?;
        // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
        Some(unsafe { cb.as_ref().exit_code() })
    })
    .flatten();
    let Some(code) = code else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetExitCodeThread", 0);
        return 0;
    };
    // SAFETY: `out_code` sudah dicek non-null.
    unsafe { out_code.write(code) };
    trace_named_call("kernel32.dll", "GetExitCodeThread", u64::from(code));
    1
}

extern "win64" fn win64_get_thread_id(handle: u64) -> u32 {
    if handle == CURRENT_THREAD_PSEUDO_HANDLE {
        let tid = sys_gettid();
        trace_named_call("kernel32.dll", "GetThreadId", u64::from(tid));
        return tid;
    }
    let tid = with_runtime(|state| {
        let Some(HandleEntry::Thread(obj_id)) = state.handles.get(Handle(handle)) else {
            return None;
        };
        let cb = state.thread_manager.get(obj_id)?;
        // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
        Some(unsafe { cb.as_ref().thread_id().0 })
    })
    .flatten()
    .unwrap_or(0);
    if tid == 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
    }
    trace_named_call("kernel32.dll", "GetThreadId", u64::from(tid));
    tid
}

extern "win64" fn win64_get_current_thread() -> u64 {
    trace_named_call(
        "kernel32.dll",
        "GetCurrentThread",
        CURRENT_THREAD_PSEUDO_HANDLE,
    );
    CURRENT_THREAD_PSEUDO_HANDLE
}

extern "win64" fn win64_get_current_process() -> u64 {
    trace_named_call("kernel32.dll", "GetCurrentProcess", Handle::CURRENT_PROCESS.0);
    Handle::CURRENT_PROCESS.0
}

fn duplicate_handle_inner(state: &mut RuntimeState, source: Handle) -> Option<Handle> {
    if source == Handle::CURRENT_PROCESS
        || HandleTable::is_pseudo_console_handle(source).is_some()
    {
        return Some(source);
    }
    if source.0 == CURRENT_THREAD_PSEUDO_HANDLE {
        let cb_raw =
            with_current_thread(|ctx| ctx.control_block_ptr()).unwrap_or(core::ptr::null_mut());
        if let Some(cb) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) {
            // SAFETY: `cb` dimiliki oleh thread aktif yang memanggil `DuplicateHandle`.
            let (obj_id, tid) = unsafe {
                cb.as_ref().retain();
                (cb.as_ref().id(), cb.as_ref().thread_id().0)
            };
            return match state.handles.insert(HandleEntry::Thread(obj_id)) {
                Some(h) => {
                    let effective_tid = if tid != 0 { tid } else { sys_gettid() };
                    crate::thread_suspend::cache_handle_tid(h.0, effective_tid);
                    Some(h)
                }
                None => {
                    // SAFETY: Lepas referensi ekstra bila tabel handle penuh.
                    unsafe { ThreadControlBlock::release_raw(cb, false) };
                    None
                }
            };
        }
        return Some(source);
    }
    let entry = state.handles.get(source)?;
    let mut duplicated_thread_tid: Option<u32> = None;
    let duplicated = match entry {
        HandleEntry::ConsoleStream(kind) => HandleEntry::ConsoleStream(kind),
        HandleEntry::NtSyncEvent(id) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            HandleEntry::NtSyncEvent(NtSyncObjectId(u32::try_from(new_fd.as_raw()).ok()?))
        }
        HandleEntry::NtSyncMutex(id) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            HandleEntry::NtSyncMutex(NtSyncObjectId(u32::try_from(new_fd.as_raw()).ok()?))
        }
        HandleEntry::NtSyncSemaphore(id) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(i32::try_from(id.0).ok()?)).ok()?;
            HandleEntry::NtSyncSemaphore(NtSyncObjectId(u32::try_from(new_fd.as_raw()).ok()?))
        }
        HandleEntry::File(raw_fd) => {
            let new_fd = sys_dup(FileDescriptor::from_raw(raw_fd.0)).ok()?;
            HandleEntry::File(FileDescriptorRaw(new_fd.as_raw()))
        }
        HandleEntry::Thread(obj_id) => {
            let cb = state.thread_manager.get(obj_id)?;
            // SAFETY: `cb` hidup di bawah referensi `ThreadManager`.
            let tid = unsafe {
                cb.as_ref().retain();
                cb.as_ref().thread_id().0
            };
            if tid != 0 {
                duplicated_thread_tid = Some(tid);
            }
            HandleEntry::Thread(obj_id)
        }
        HandleEntry::FileMapping(mid) => {
            let (dup_fd, size, src_writable) =
                crate::kernel32_wave3a::file_mapping_export_info(mid.0)?;
            let new_mid = crate::kernel32_wave3a::register_inherited_file_mapping(
                dup_fd,
                size,
                src_writable,
            );
            HandleEntry::FileMapping(windows_runtime::core::nt_types::FileMappingId(new_mid))
        }
        HandleEntry::RemoteProcess(pid) => HandleEntry::RemoteProcess(pid),
        HandleEntry::ChildProcess(proc_id) => {
            if !state.process_manager.retain_handle(proc_id) {
                return None;
            }
            HandleEntry::ChildProcess(proc_id)
        }
        HandleEntry::FindSearch(_)
        | HandleEntry::VirtualDevice(_)
        | HandleEntry::IoCompletionPort(_)
        | HandleEntry::NamedPipe(_)
        | HandleEntry::JobObject(_) => return None,
    };
    let Some(inserted) = state.handles.insert(duplicated) else {
        if let HandleEntry::ChildProcess(proc_id) = duplicated {
            state
                .process_manager
                .release_handle(proc_id, &mut state.ntsync);
        }
        return None;
    };
    if let Some(tid) = duplicated_thread_tid {
        crate::thread_suspend::cache_handle_tid(inserted.0, tid);
    }
    Some(inserted)
}

/// win64_open_thread - Handler Win64 `kernel32.dll!OpenThread`.
///
/// # Parameters
/// - `_desired_access`: Bitmask hak akses thread Win32.
/// - `_inherit_handle`: Bendera pewarisan handle.
/// - `thread_id`: Thread ID Linux/Win32 target.
///
/// # Returns
/// Handle thread baru yang valid di `HandleTable` serta tercatat di `HANDLE_TID_CACHE`,
/// atau `0` jika `thread_id` tidak ditemukan.
pub(crate) extern "win64" fn win64_open_thread(
    _desired_access: u32,
    _inherit_handle: i32,
    thread_id: u32,
) -> u64 {
    let handle = with_runtime(|state| {
        let cb = state.thread_manager.find_by_tid(ThreadId(thread_id))?;
        // SAFETY: `cb` hidup di bawah referensi registri `ThreadManager`.
        let obj_id = unsafe {
            cb.as_ref().retain();
            cb.as_ref().id()
        };
        match state.handles.insert(HandleEntry::Thread(obj_id)) {
            Some(h) => {
                crate::thread_suspend::cache_handle_tid(h.0, thread_id);
                Some(h.0)
            }
            None => {
                // SAFETY: Lepas referensi ekstra bila tabel handle penuh.
                unsafe { ThreadControlBlock::release_raw(cb, false) };
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h,
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "OpenThread", raw);
    raw
}

fn resolve_process_target_pid(handle: u64) -> Option<Option<u32>> {
    if handle == Handle::CURRENT_PROCESS.0 {
        return Some(None);
    }
    let self_pid = crate::platform::syscall::sys_getpid();
    with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::RemoteProcess(pid)) if pid.0 == self_pid => Some(None),
        Some(HandleEntry::RemoteProcess(pid)) => Some(Some(pid.0)),
        Some(HandleEntry::ChildProcess(cid)) => state.process_manager.pid_for(cid).map(Some),
        _ => None,
    })
    .flatten()
}

extern "win64" fn win64_duplicate_handle(
    source_process: u64,
    source_handle: u64,
    target_process: u64,
    target_handle_out: *mut u64,
    desired_access: u32,
    inherit_handle: i32,
    options: u32,
) -> i32 {
    const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    const ERROR_ACCESS_DENIED: u32 = 5;
    if target_handle_out.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    }
    let inheritable = inherit_handle != 0;
    let close_source = (options & DUPLICATE_CLOSE_SOURCE) != 0;
    let same_access = (options & DUPLICATE_SAME_ACCESS) != 0;
    let req_write =
        (desired_access & FILE_MAP_WRITE) != 0 || desired_access == FILE_MAP_ALL_ACCESS;
    let Some(src_kind) = resolve_process_target_pid(source_process) else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    };
    let Some(dst_kind) = resolve_process_target_pid(target_process) else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    };

    // Validasi akses tulis pada handle `FileMapping` lokal sebelum duplikasi.
    let mut local_fm_writable: Option<bool> = None;
    if src_kind.is_none() {
        let fm_id = with_runtime(|state| match state.handles.get(Handle(source_handle)) {
            Some(HandleEntry::FileMapping(mid)) => Some(mid.0),
            _ => None,
        })
        .flatten();
        if let Some(mid) = fm_id {
            let src_writable = crate::kernel32_wave3a::file_mapping_is_writable(mid).unwrap_or(true);
            if !same_access && req_write && !src_writable {
                set_current_last_error(ERROR_ACCESS_DENIED);
                trace_named_call("kernel32.dll", "DuplicateHandle", 0);
                return 0;
            }
            let new_writable = if same_access || desired_access == 0 {
                src_writable
            } else {
                src_writable && req_write
            };
            local_fm_writable = Some(new_writable);
        }
    }

    const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
    const STATUS_PROCESS_IS_TERMINATING: u32 = 0xC000_010A;
    let mut remote_fail_status: Option<(u32, u32)> = None;
    let is_peer_gone = |err: crate::platform::syscall::Errno| -> bool {
        matches!(
            err,
            crate::platform::syscall::Errno::ESRCH
                | crate::platform::syscall::Errno::ENOENT
                | crate::platform::syscall::Errno::ECONNREFUSED
                | crate::platform::syscall::Errno::EPIPE
                | crate::platform::syscall::Errno::ECONNRESET
        )
    };
    let new_handle_opt: Option<u64> = match (src_kind, dst_kind) {
        (None, None) => {
            // Khusus `NamedPipe` (memerlukan lock `NAMED_PIPES` + `ntsync`), lakukan di luar `FutexLock` runtime.
            let is_pipe = with_runtime(|state| match state.handles.get(Handle(source_handle)) {
                Some(HandleEntry::NamedPipe(pid)) => Some(pid),
                _ => None,
            })
            .flatten();
            if let Some(pipe_id) = is_pipe {
                crate::cef_os_wave5b::named_pipe_export_info(pipe_id).and_then(|(dup_fd, is_msg)| {
                    let h = crate::ipc_handle_passing::import_handle_fd(
                        crate::ipc_handle_passing::InheritedHandleKind::NamedPipe,
                        dup_fd,
                        u64::from(is_msg),
                        inheritable,
                    );
                    if h.is_some() && close_source {
                        let _ = win64_close_handle(source_handle);
                    }
                    h
                })
            } else {
                let result = with_runtime(|state| {
                    let new_h = duplicate_handle_inner(state, Handle(source_handle))?;
                    let _ = state.handles.set_inheritable(new_h, inheritable);
                    let new_fm_id = match state.handles.get(new_h) {
                        Some(HandleEntry::FileMapping(mid)) => Some(mid.0),
                        _ => None,
                    };
                    let close_out = if close_source {
                        state.close_handle_inner(Handle(source_handle))
                    } else {
                        CloseOutcome::simple(0)
                    };
                    Some((new_h, new_fm_id, close_out))
                })
                .flatten();
                result.map(|(new_h, new_fm_id, close_out)| {
                    if let (Some(mid), Some(writable)) = (new_fm_id, local_fm_writable) {
                        crate::kernel32_wave3a::set_file_mapping_writable(mid, writable);
                    }
                    if let Some(stop) = close_out.timer_stop {
                        crate::iocp_threadpool_api::signal_waitable_timer_stop(stop);
                    }
                    if let Some(job_id) = close_out.job_ref {
                        crate::job_object::release_job_object(job_id);
                    }
                    if let Some(pipe_id) = close_out.pipe_ref {
                        crate::cef_os_wave5b::release_named_pipe(pipe_id);
                    }
                    if let Some(cb) = close_out.thread_ref {
                        // SAFETY: Lepas referensi `DUPLICATE_CLOSE_SOURCE` di luar `FutexLock`.
                        unsafe { ThreadControlBlock::release_raw(cb, true) };
                    }
                    new_h.0
                })
            }
        }
        (None, Some(dst_pid)) => {
            let exported = crate::ipc_handle_passing::export_handle_fd(source_handle);
            exported.and_then(|(kind, dup_fd, mut meta)| {
                if kind == crate::ipc_handle_passing::InheritedHandleKind::FileMapping
                    && let Some(writable) = local_fm_writable
                {
                    meta &= !crate::ipc_handle_passing::SHM_READONLY_META_FLAG;
                    if !writable {
                        meta |= crate::ipc_handle_passing::SHM_READONLY_META_FLAG;
                    }
                }
                let res = match crate::ipc_handle_passing::push_handle_to_remote(
                    dst_pid,
                    kind,
                    dup_fd,
                    meta,
                    inheritable,
                ) {
                    Ok(h) => Some(h),
                    Err(err) => {
                        if is_peer_gone(err) {
                            remote_fail_status =
                                Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                        }
                        None
                    }
                };
                let _ = sys_close(dup_fd);
                if res.is_some() && close_source {
                    let _ = win64_close_handle(source_handle);
                }
                res
            })
        }
        (Some(src_pid), None) => {
            match crate::ipc_handle_passing::pull_handle_from_remote(
                src_pid,
                source_handle,
                close_source,
            ) {
                Ok((kind, fd, meta)) => {
                    crate::ipc_handle_passing::import_handle_fd(kind, fd, meta, inheritable)
                }
                Err(err) => {
                    if is_peer_gone(err) {
                        remote_fail_status =
                            Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                    }
                    None
                }
            }
        }
        (Some(src_pid), Some(dst_pid)) => {
            match crate::ipc_handle_passing::pull_handle_from_remote(
                src_pid,
                source_handle,
                close_source,
            ) {
                Ok((kind, fd, meta)) => {
                    let res = match crate::ipc_handle_passing::push_handle_to_remote(
                        dst_pid,
                        kind,
                        fd,
                        meta,
                        inheritable,
                    ) {
                        Ok(h) => Some(h),
                        Err(err) => {
                            if is_peer_gone(err) {
                                remote_fail_status =
                                    Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                            }
                            None
                        }
                    };
                    let _ = sys_close(fd);
                    res
                }
                Err(err) => {
                    if is_peer_gone(err) {
                        remote_fail_status =
                            Some((ERROR_ACCESS_DENIED, STATUS_PROCESS_IS_TERMINATING));
                    }
                    None
                }
            }
        }
    };

    let Some(new_handle) = new_handle_opt else {
        let (win32_err, nt_status) = remote_fail_status
            .unwrap_or((Win32Error::ERROR_INVALID_HANDLE.0, STATUS_INVALID_HANDLE));
        set_current_last_error(win32_err);
        set_current_last_nt_status(nt_status);
        trace_named_call("kernel32.dll", "DuplicateHandle", 0);
        return 0;
    };
    // SAFETY: `target_handle_out` sudah dicek non-null.
    unsafe { target_handle_out.write(new_handle) };
    trace_named_call("kernel32.dll", "DuplicateHandle", new_handle);
    1
}

// --- Wave 1B Handlers: NTSync Lengkap & ANSI ---

extern "win64" fn win64_create_event_a(
    attrs: *mut u8,
    manual_reset: i32,
    initial_state: i32,
    _name: *const u8,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let reset_mode = EventResetMode::from_win32_flag(manual_reset);
    let init_state = InitialEventState::from_win32_flag(initial_state);
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_event(reset_mode, init_state).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncEvent(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateEventA", raw);
    raw
}

extern "win64" fn win64_create_mutex_w(
    attrs: *mut u8,
    initial_owner: i32,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    let owner = if initial_owner != 0 {
        Some(ThreadId(sys_gettid()))
    } else {
        None
    };
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_mutex(owner).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncMutex(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "CreateMutexW", raw);
    raw
}

pub(crate) extern "win64" fn win64_release_mutex(handle: u64) -> i32 {
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncMutex(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ReleaseMutex", 0);
        return 0;
    };
    let ok = match LinuxNtSyncDevice::release_mutex_raw(object_id, ThreadId(sys_gettid())) {
        Ok(_) => 1,
        Err(NtSyncError::NotOwner) => {
            set_current_last_error(ERROR_NOT_OWNER);
            0
        }
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    };
    trace_named_call("kernel32.dll", "ReleaseMutex", u64::try_from(ok).unwrap_or(0));
    ok
}

fn create_semaphore_common(
    initial_count: i32,
    max_count: i32,
    inheritable: bool,
    api_name: &str,
) -> u64 {
    if initial_count < 0 || max_count <= 0 || initial_count > max_count {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", api_name, 0);
        return 0;
    }
    let (Ok(init_u32), Ok(max_u32)) = (u32::try_from(initial_count), u32::try_from(max_count))
    else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", api_name, 0);
        return 0;
    };
    let handle = with_runtime(|state| {
        let object_id = state.ntsync.create_semaphore(init_u32, max_u32).ok()?;
        match state
            .handles
            .insert_with_inherit(HandleEntry::NtSyncSemaphore(object_id), inheritable)
        {
            Some(h) => Some(h),
            None => {
                let _ = state.ntsync.close_object(object_id);
                None
            }
        }
    })
    .flatten();
    let raw = match handle {
        Some(h) => h.0,
        None => {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
            0
        }
    };
    trace_named_call("kernel32.dll", api_name, raw);
    raw
}

extern "win64" fn win64_create_semaphore_a(
    attrs: *mut u8,
    initial_count: i32,
    max_count: i32,
    _name: *const u8,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    create_semaphore_common(initial_count, max_count, inheritable, "CreateSemaphoreA")
}

extern "win64" fn win64_create_semaphore_w(
    attrs: *mut u8,
    initial_count: i32,
    max_count: i32,
    _name: *const u16,
) -> u64 {
    let inheritable = security_attributes_inheritable(attrs.cast_const());
    create_semaphore_common(initial_count, max_count, inheritable, "CreateSemaphoreW")
}

pub(crate) extern "win64" fn win64_release_semaphore(
    handle: u64,
    release_count: i32,
    previous_count_out: *mut i32,
) -> i32 {
    if release_count <= 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
        return 0;
    }
    let Ok(rel_u32) = u32::try_from(release_count) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
        return 0;
    };
    let Some(object_id) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NtSyncSemaphore(id)) => Some(id),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ReleaseSemaphore", 0);
        return 0;
    };
    let ok = match LinuxNtSyncDevice::release_semaphore_raw(object_id, rel_u32) {
        Ok(prev) => {
            if !previous_count_out.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `previous_count_out` writable bila non-null.
                unsafe { previous_count_out.write(i32::try_from(prev).unwrap_or(i32::MAX)) };
            }
            1
        }
        Err(NtSyncError::MaxCountExceeded) => {
            set_current_last_error(ERROR_TOO_MANY_POSTS);
            0
        }
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        }
    };
    trace_named_call(
        "kernel32.dll",
        "ReleaseSemaphore",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn win64_wait_for_multiple_objects(
    count: u32,
    handles_ptr: *const u64,
    wait_all: i32,
    timeout_ms: u32,
) -> u32 {
    let Ok(count_usize) = usize::try_from(count) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return WAIT_FAILED;
    };
    if count_usize == 0 || count_usize > MAXIMUM_WAIT_OBJECTS || handles_ptr.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call(
            "kernel32.dll",
            "WaitForMultipleObjects",
            u64::from(WAIT_FAILED),
        );
        return WAIT_FAILED;
    }
    // SAFETY: Pemanggil Win64 menjamin `handles_ptr` memuat `count` elemen `HANDLE` valid.
    let raw_handles = unsafe { core::slice::from_raw_parts(handles_ptr, count_usize) };
    let mode = WaitMode::from_win32_flag(wait_all);
    let extracted = with_runtime(|state| {
        let mut ids: SmallVec<[NtSyncObjectId; 64]> = SmallVec::new();
        for &raw in raw_handles {
            let obj_id = resolve_waitable_ntsync(state, Handle(raw))?;
            ids.push(obj_id);
        }
        Some((state.ntsync.device_fd(), ids))
    })
    .flatten();
    let Some((device_fd, ids)) = extracted else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call(
            "kernel32.dll",
            "WaitForMultipleObjects",
            u64::from(WAIT_FAILED),
        );
        return WAIT_FAILED;
    };
    // Lock sudah dilepas sebelum masuk blocking wait `/dev/ntsync`.
    let outcome = match LinuxNtSyncDevice::wait_multiple_raw(device_fd, &ids, mode, timeout_ms) {
        Ok(NtSyncWaitMultipleOutcome::Signaled(idx)) => WAIT_OBJECT_0.saturating_add(idx),
        Ok(NtSyncWaitMultipleOutcome::TimedOut) => WAIT_TIMEOUT,
        Err(_) => {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            WAIT_FAILED
        }
    };
    trace_named_call(
        "kernel32.dll",
        "WaitForMultipleObjects",
        u64::from(outcome),
    );
    outcome
}

// --- Wave 1B Handlers: Primitif Futex (`CriticalSection`, `SRWLock`, `ConditionVariable`) ---

pub(crate) extern "win64" fn win64_initialize_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    unsafe { CriticalSectionLayout::initialize(cs) };
    trace_named_call("kernel32.dll", "InitializeCriticalSection", 0);
}

extern "win64" fn win64_enter_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` menunjuk `CRITICAL_SECTION` aktif.
    unsafe { CriticalSectionLayout::enter(cs) };
    trace_named_call("kernel32.dll", "EnterCriticalSection", 0);
}

extern "win64" fn win64_leave_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cs` menunjuk `CRITICAL_SECTION` aktif.
    unsafe { CriticalSectionLayout::leave(cs) };
    trace_named_call("kernel32.dll", "LeaveCriticalSection", 0);
}

extern "win64" fn win64_delete_critical_section(cs: *mut CriticalSectionLayout) {
    // SAFETY: Pemanggil Win64 menjamin tidak ada thread lain mengakses `cs`.
    unsafe { CriticalSectionLayout::delete(cs) };
    trace_named_call("kernel32.dll", "DeleteCriticalSection", 0);
}

extern "win64" fn win64_initialize_srw_lock(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` valid 8 byte.
    unsafe { SrwLockLayout::initialize(srw) };
    trace_named_call("kernel32.dll", "InitializeSRWLock", 0);
}

extern "win64" fn win64_acquire_srw_lock_exclusive(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` menunjuk `SRWLOCK` aktif.
    unsafe { SrwLockLayout::acquire_exclusive(srw) };
    trace_named_call("kernel32.dll", "AcquireSRWLockExclusive", 0);
}

extern "win64" fn win64_release_srw_lock_exclusive(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` sedang dikunci eksklusif.
    unsafe { SrwLockLayout::release_exclusive(srw) };
    trace_named_call("kernel32.dll", "ReleaseSRWLockExclusive", 0);
}

extern "win64" fn win64_acquire_srw_lock_shared(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` menunjuk `SRWLOCK` aktif.
    unsafe { SrwLockLayout::acquire_shared(srw) };
    trace_named_call("kernel32.dll", "AcquireSRWLockShared", 0);
}

extern "win64" fn win64_release_srw_lock_shared(srw: *mut SrwLockLayout) {
    // SAFETY: Pemanggil Win64 menjamin `srw` sedang dikunci shared.
    unsafe { SrwLockLayout::release_shared(srw) };
    trace_named_call("kernel32.dll", "ReleaseSRWLockShared", 0);
}

extern "win64" fn win64_initialize_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` valid 8 byte.
    unsafe { ConditionVariableLayout::initialize(cv) };
    trace_named_call("kernel32.dll", "InitializeConditionVariable", 0);
}

extern "win64" fn win64_sleep_condition_variable_srw(
    cv: *mut ConditionVariableLayout,
    srw: *mut SrwLockLayout,
    timeout_ms: u32,
    flags: u32,
) -> i32 {
    let mode = if (flags & CONDITION_VARIABLE_LOCKMODE_SHARED) != 0 {
        LockMode::Shared
    } else {
        LockMode::Exclusive
    };
    // SAFETY: Pemanggil Win64 menjamin `cv` dan `srw` aktif serta `srw` sedang dipegang sesuai `mode`.
    let woken = unsafe { ConditionVariableLayout::sleep_srw(cv, srw, timeout_ms, mode) };
    if !woken {
        set_current_last_error(ERROR_TIMEOUT);
    }
    let ok = i32::from(woken);
    trace_named_call(
        "kernel32.dll",
        "SleepConditionVariableSRW",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn win64_wake_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` menunjuk `CONDITION_VARIABLE` aktif.
    unsafe { ConditionVariableLayout::wake_one(cv) };
    trace_named_call("kernel32.dll", "WakeConditionVariable", 0);
}

extern "win64" fn win64_wake_all_condition_variable(cv: *mut ConditionVariableLayout) {
    // SAFETY: Pemanggil Win64 menjamin `cv` menunjuk `CONDITION_VARIABLE` aktif.
    unsafe { ConditionVariableLayout::wake_all(cv) };
    trace_named_call("kernel32.dll", "WakeAllConditionVariable", 0);
}

// --- Wave 1C Handlers: SEH / Unwind x64 Ramping ---

extern "win64" fn win64_rtl_lookup_function_entry(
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

fn read_guest_stack_u64_in_bounds(address: u64, stack_limit: u64, stack_base: u64) -> Option<u64> {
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

fn read_guest_stack_u64(address: u64) -> Option<u64> {
    let (stack_limit, stack_base) = with_current_thread(|ctx| ctx.stack_bounds())?;
    read_guest_stack_u64_in_bounds(address, stack_limit, stack_base)
}

const EXCEPTION_UNWINDING: u32 = 0x0000_0002;
const EXCEPTION_TARGET_UNWIND: u32 = 0x0000_0020;
const EXCEPTION_DISPOSITION_CONTINUE_EXECUTION: u32 = 0;
const STATUS_UNWIND: u32 = 0xC000_0027;
const MAX_SEH_WALK_FRAMES: usize = 512;

type LanguageHandlerFn = extern "win64" fn(
    *mut ExceptionRecord,
    u64,
    *mut X64Context,
    *mut DispatcherContext,
) -> u32;

fn handler_kind_matches(kind: UnwindHandlerKind, handler_type: u32) -> bool {
    let want_e = (handler_type & u32::from(UNW_FLAG_EHANDLER)) != 0;
    let want_u = (handler_type & u32::from(UNW_FLAG_UHANDLER)) != 0;
    match kind {
        UnwindHandlerKind::Both => want_e || want_u,
        UnwindHandlerKind::ExceptionOnly => want_e,
        UnwindHandlerKind::UnwindOnly => want_u,
    }
}

extern "win64" fn win64_rtl_virtual_unwind(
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
unsafe extern "win64" fn restore_and_jump_x64_context(context_record: *const X64Context) -> ! {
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
        "mov rax, [rcx + 0x78]",
        "mov rsp, [rcx + 0x98]",
        "mov rcx, [rcx + 0x80]",
        "jmp r11",
    );
}

#[unsafe(naked)]
unsafe extern "win64" fn resume_full_x64_context(context_record: *const X64Context) -> ! {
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

fn lookup_function_entry_for_pc(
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

const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;
type ConsolidateCallbackFn = extern "win64" fn(*const ExceptionRecord) -> u64;

extern "win64" fn rtl_unwind_ex_impl(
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
        for _frame_idx in 0..MAX_SEH_WALK_FRAMES {
            let mut image_base = 0u64;
            let control_pc = ctx.rip;
            let fn_entry = lookup_function_entry_for_pc(
                control_pc,
                true,
                core::ptr::from_mut(&mut image_base),
                history_table,
            );
            if fn_entry.is_null() {
                // Jika walk menabrak frame Rust host (`raise_exception_impl`), jembatani kembali
                // ke `X64Context` guest yang disimpan sebelum dispatch language handler.
                let bridged =
                    with_current_thread(|tc| tc.pop_exception_dispatch_context_above(ctx.rsp))
                        .flatten();
                if let Some(guest_ctx) = bridged {
                    *ctx = guest_ctx;
                    continue;
                }
                break;
            }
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
            let at_target = target_frame != 0 && establisher >= target_frame;
            if handler_addr != 0 {
                if at_target {
                    unwind_record.exception_flags |= EXCEPTION_TARGET_UNWIND;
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
                let handler: LanguageHandlerFn = unsafe { core::mem::transmute(h_ptr) };
                let _ = handler(
                    core::ptr::from_mut(&mut unwind_record),
                    establisher,
                    core::ptr::from_mut(ctx),
                    core::ptr::from_mut(&mut dispatch_ctx),
                );
            }
            if at_target {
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
extern "win64" fn win64_rtl_unwind_ex(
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

const EXCEPTION_NONCONTINUABLE: u32 = 0x0000_0001;

extern "win64" fn raise_exception_impl(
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
    struct ExceptionDispatchGuard(bool);
    impl Drop for ExceptionDispatchGuard {
        fn drop(&mut self) {
            if self.0 {
                let _ = with_current_thread(|tc| {
                    let _ = tc.pop_exception_dispatch_context();
                });
            }
        }
    }
    let pushed = with_current_thread(|tc| tc.push_exception_dispatch_context(walk_ctx))
        .unwrap_or(false);
    let _dispatch_guard = ExceptionDispatchGuard(pushed);
    for _ in 0..MAX_SEH_WALK_FRAMES {
        let mut image_base = 0u64;
        let control_pc = walk_ctx.rip;
        let fn_entry = lookup_function_entry_for_pc(
            control_pc,
            true,
            core::ptr::from_mut(&mut image_base),
            core::ptr::null_mut(),
        );
        if fn_entry.is_null() {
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
            if h_disp == EXCEPTION_DISPOSITION_CONTINUE_EXECUTION
                && (exception_flags & EXCEPTION_NONCONTINUABLE) == 0
            {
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
    crate::job_object::terminate_kill_on_close_jobs_on_exit();
    crate::ipc_namespace::run_exit_cleanup_hook();
    sys_exit_group(1);
}

#[unsafe(naked)]
extern "win64" fn win64_raise_exception(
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

// --- Wave 2A Handlers: 20 Simbol KERNEL32.dll Baru untuk DXVK ---

/// SystemInfoLayout - Layout ABI `SYSTEM_INFO` Windows x64 (`48` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemInfoLayout {
    /// Arsitektur prosesor (`9` = AMD64).
    pub processor_architecture: u16,
    /// Field reserved.
    pub reserved: u16,
    /// Ukuran halaman memori (`4096`).
    pub page_size: u32,
    /// Alamat minimum ruang user.
    pub minimum_application_address: u64,
    /// Alamat maksimum ruang user.
    pub maximum_application_address: u64,
    /// Mask prosesor aktif.
    pub active_processor_mask: u64,
    /// Jumlah prosesor logis.
    pub number_of_processors: u32,
    /// Jenis prosesor (`8664`).
    pub processor_type: u32,
    /// Granularitas alokasi virtual (`65536`).
    pub allocation_granularity: u32,
    /// Level prosesor.
    pub processor_level: u16,
    /// Revisi prosesor.
    pub processor_revision: u16,
}

const _: () = assert!(core::mem::size_of::<SystemInfoLayout>() == 48);

/// FileTimeLayout - Layout ABI `FILETIME` Windows (8 byte, interval 100ns sejak 1601).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileTimeLayout {
    /// Bagian rendah 32-bit.
    pub low_date_time: u32,
    /// Bagian tinggi 32-bit.
    pub high_date_time: u32,
}

const _: () = assert!(core::mem::size_of::<FileTimeLayout>() == 8);

/// TimeZoneInformationLayout - Layout ABI `TIME_ZONE_INFORMATION` Windows (`172` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TimeZoneInformationLayout {
    /// Bias UTC dalam menit.
    pub bias: i32,
    /// Nama zona waktu standar UTF-16LE.
    pub standard_name: [u16; 32],
    /// Tanggal standar `SYSTEMTIME` (16 byte).
    pub standard_date: [u16; 8],
    /// Bias standar.
    pub standard_bias: i32,
    /// Nama daylight saving UTF-16LE.
    pub daylight_name: [u16; 32],
    /// Tanggal daylight `SYSTEMTIME` (16 byte).
    pub daylight_date: [u16; 8],
    /// Bias daylight.
    pub daylight_bias: i32,
}

const _: () = assert!(core::mem::size_of::<TimeZoneInformationLayout>() == 172);

pub(crate) extern "win64" fn win64_delete_file_w(path_ptr: *const u16) -> i32 {
    let Some(utf8_bytes) = read_wide_c_str(path_ptr) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    };
    let Ok(win_path) = core::str::from_utf8(&utf8_bytes) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    };
    let resolved =
        with_runtime(|state| state.module_loader.filesystem().resolve_existing_path(win_path));
    let ok = match resolved {
        Some(Ok(path_nul)) => {
            i32::from(sys_unlinkat(FileDescriptor::AT_FDCWD, &path_nul, 0).is_ok())
        }
        _ => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            0
        }
    };
    trace_named_call("kernel32.dll", "DeleteFileW", u64::try_from(ok).unwrap_or(0));
    ok
}

/// with_resolved_guest_path - Meresolusi path Windows guest dan meneruskan slice NUL-terminated host ke `f`.
///
/// # Parameters
/// - `win_path`: Path Windows UTF-8 (mis. `C:\windows\Fonts\DejaVuSans.ttf`).
/// - `f`: Callback yang menerima slice path host NUL-terminated tanpa alokasi tambahan.
///
/// # Returns
/// `Some(R)` bila runtime aktif dan berkas ditemukan, `None` selain itu.
pub(crate) fn with_resolved_guest_path<R>(win_path: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    match with_runtime(|state| state.module_loader.filesystem().resolve_existing_path(win_path)) {
        Some(Ok(path_nul)) => Some(f(&path_nul)),
        _ => None,
    }
}

pub(crate) extern "win64" fn win64_device_io_control(
    device: u64,
    io_control_code: u32,
    _in_buffer: *const u8,
    in_size: u32,
    _out_buffer: *mut u8,
    out_size: u32,
    bytes_returned: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    if let Some(dev_id) = with_runtime(|state| match state.handles.get(Handle(device)) {
        Some(HandleEntry::VirtualDevice(id)) => Some(id),
        _ => None,
    })
    .flatten()
    {
        return crate::scm_device_api::handle_virtual_device_ioctl(
            dev_id,
            io_control_code,
            in_size,
            out_size,
            bytes_returned,
        );
    }
    if !bytes_returned.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `bytes_returned` writable bila non-null.
        unsafe { bytes_returned.write(0) };
    }
    set_current_last_error(1); // ERROR_INVALID_FUNCTION
    trace_named_call("kernel32.dll", "DeviceIoControl", 0);
    0
}

extern "win64" fn win64_format_message_a(
    _flags: u32,
    _source: *const u8,
    _message_id: u32,
    _language_id: u32,
    buffer: *mut u8,
    size: u32,
    _args: *const u8,
) -> u32 {
    if !buffer.is_null() && size > 0 {
        // SAFETY: `buffer` writable minimal 1 byte.
        unsafe { buffer.write(0) };
    }
    trace_named_call("kernel32.dll", "FormatMessageA", 0);
    0
}

pub(crate) extern "win64" fn win64_get_module_file_name_a(
    module: u64,
    buffer: *mut u8,
    buffer_len: u32,
) -> u32 {
    if buffer.is_null() || buffer_len == 0 {
        return 0;
    }
    let target = if module == 0 {
        with_runtime(|state| state.main_module).unwrap_or(ModuleHandle(0))
    } else {
        ModuleHandle(module)
    };
    let Some(wide_path) = with_runtime(|state| {
        state
            .module_loader
            .get_module_file_name_w(target)
            .map(|slice| {
                let mut v = SmallVec::<[u16; 128]>::new();
                v.extend_from_slice(slice);
                v
            })
    })
    .flatten() else {
        set_current_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    };
    let utf8 = utf16le_to_utf8(&wide_path);
    let max_copy = usize::try_from(buffer_len.saturating_sub(1)).unwrap_or(0);
    let copy_len = utf8.len().min(max_copy);
    // SAFETY: `buffer` writable sepanjang `buffer_len` byte.
    unsafe {
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(utf8.as_ptr(), buffer, copy_len);
        }
        buffer.add(copy_len).write(0);
    }
    let written = u32::try_from(copy_len).unwrap_or(0);
    trace_named_call("kernel32.dll", "GetModuleFileNameA", u64::from(written));
    written
}

extern "win64" fn win64_get_system_directory_a(buffer: *mut u8, size: u32) -> u32 {
    const SYS_DIR: &[u8] = b"C:\\Windows\\System32";
    if buffer.is_null() || usize::try_from(size).unwrap_or(0) <= SYS_DIR.len() {
        return u32::try_from(SYS_DIR.len() + 1).unwrap_or(20);
    }
    // SAFETY: `buffer` writable minimal `SYS_DIR.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(SYS_DIR.as_ptr(), buffer, SYS_DIR.len());
        buffer.add(SYS_DIR.len()).write(0);
    }
    let len = u32::try_from(SYS_DIR.len()).unwrap_or(19);
    trace_named_call("kernel32.dll", "GetSystemDirectoryA", u64::from(len));
    len
}

pub(crate) extern "win64" fn win64_get_system_info(out: *mut SystemInfoLayout) {
    if out.is_null() {
        return;
    }
    // SAFETY: Pemanggil Win64 menjamin `out` valid 48 byte.
    unsafe {
        out.write(SystemInfoLayout {
            processor_architecture: 9, // PROCESSOR_ARCHITECTURE_AMD64
            reserved: 0,
            page_size: 4096,
            minimum_application_address: 0x0001_0000,
            maximum_application_address: 0x0000_7FFF_FFFE_FFFF,
            active_processor_mask: 0xFF,
            number_of_processors: 8,
            processor_type: 8664,
            allocation_granularity: 65536,
            processor_level: 6,
            processor_revision: 0,
        });
    }
    trace_named_call("kernel32.dll", "GetSystemInfo", 0);
}

pub(crate) extern "win64" fn win64_get_system_time_as_file_time(out: *mut FileTimeLayout) {
    if out.is_null() {
        return;
    }
    const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
    let unix_ns = sys_clock_gettime_realtime_ns().unwrap_or(0);
    let unix_100ns = u128::try_from(unix_ns.max(0)).unwrap_or(0) / 100;
    let ticks = unix_100ns.saturating_add(EPOCH_DIFF_100NS);
    let low = u32::try_from(ticks & 0xFFFF_FFFF).unwrap_or(0);
    let high = u32::try_from((ticks >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    // SAFETY: Pemanggil Win64 menjamin `out` valid 8 byte.
    unsafe {
        out.write(FileTimeLayout {
            low_date_time: low,
            high_date_time: high,
        });
    }
    trace_named_call("kernel32.dll", "GetSystemTimeAsFileTime", 0);
}

pub(crate) extern "win64" fn win64_get_temp_path_w(buffer_len: u32, buffer: *mut u16) -> u32 {
    let temp = utf8_to_utf16le("C:\\Windows\\Temp\\");
    if buffer.is_null() || usize::try_from(buffer_len).unwrap_or(0) <= temp.len() {
        return u32::try_from(temp.len() + 1).unwrap_or(17);
    }
    // SAFETY: `buffer` writable minimal `temp.len() + 1` code unit.
    unsafe {
        core::ptr::copy_nonoverlapping(temp.as_ptr(), buffer, temp.len());
        buffer.add(temp.len()).write(0);
    }
    let len = u32::try_from(temp.len()).unwrap_or(16);
    trace_named_call("kernel32.dll", "GetTempPathW", u64::from(len));
    len
}

extern "win64" fn win64_get_temp_file_name_w(
    _path: *const u16,
    _prefix: *const u16,
    unique: u32,
    out_buf: *mut u16,
) -> u32 {
    let id = if unique == 0 { 1 } else { unique };
    if !out_buf.is_null() {
        let name = utf8_to_utf16le("C:\\Windows\\Temp\\tmp1.tmp");
        // SAFETY: Kontrak Win32 menjamin `out_buf` minimal `MAX_PATH` (260) code unit.
        unsafe {
            core::ptr::copy_nonoverlapping(name.as_ptr(), out_buf, name.len());
            out_buf.add(name.len()).write(0);
        }
    }
    trace_named_call("kernel32.dll", "GetTempFileNameW", u64::from(id));
    id
}

extern "win64" fn win64_get_time_zone_information(out: *mut TimeZoneInformationLayout) -> u32 {
    if out.is_null() {
        return 0xFFFF_FFFF;
    }
    let mut name = [0u16; 32];
    name[0] = u16::from(b'U');
    name[1] = u16::from(b'T');
    name[2] = u16::from(b'C');
    // SAFETY: Pemanggil Win64 menjamin `out` valid 172 byte.
    unsafe {
        out.write(TimeZoneInformationLayout {
            bias: 0,
            standard_name: name,
            standard_date: [0; 8],
            standard_bias: 0,
            daylight_name: name,
            daylight_date: [0; 8],
            daylight_bias: 0,
        });
    }
    trace_named_call("kernel32.dll", "GetTimeZoneInformation", 0);
    0 // TIME_ZONE_ID_UNKNOWN (UTC)
}

extern "win64" fn win64_is_dbcs_lead_byte_ex(_code_page: u32, _test_char: u8) -> i32 {
    0
}

extern "win64" fn win64_local_free(ptr: *mut u8) -> *mut u8 {
    if ptr.is_null() {
        trace_named_call("kernel32.dll", "LocalFree", 0);
        return core::ptr::null_mut();
    }
    // SAFETY: Kontrak `LocalFree` Win32 mewajibkan `ptr` berasal dari `LocalAlloc`/`HeapAlloc`.
    let ok = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr) };
    let ret = if ok != 0 {
        core::ptr::null_mut()
    } else {
        ptr
    };
    trace_named_call(
        "kernel32.dll",
        "LocalFree",
        u64::try_from(ret.addr()).unwrap_or(0),
    );
    ret
}

extern "win64" fn win64_process_id_to_session_id(_pid: u32, session_id_out: *mut u32) -> i32 {
    if session_id_out.is_null() {
        return 0;
    }
    // SAFETY: `session_id_out` non-null dan writable 4 byte.
    unsafe { session_id_out.write(1) };
    trace_named_call("kernel32.dll", "ProcessIdToSessionId", 1);
    1
}

extern "win64" fn win64_set_thread_priority(_thread: u64, _priority: i32) -> i32 {
    trace_named_call("kernel32.dll", "SetThreadPriority", 1);
    1
}

extern "win64" fn win64_sleep_condition_variable_cs(
    cv: *mut ConditionVariableLayout,
    cs: *mut CriticalSectionLayout,
    timeout_ms: u32,
) -> i32 {
    // SAFETY: Pemanggil Win64 menjamin `cv` dan `cs` aktif serta `cs` sedang dipegang.
    let woken = unsafe { ConditionVariableLayout::sleep_cs(cv, cs, timeout_ms) };
    if !woken {
        set_current_last_error(ERROR_TIMEOUT);
    }
    i32::from(woken)
}

extern "win64" fn win64_switch_to_thread() -> i32 {
    let ok = i32::from(sys_sched_yield().is_ok());
    trace_named_call("kernel32.dll", "SwitchToThread", u64::try_from(ok).unwrap_or(0));
    ok
}

extern "win64" fn win64_try_enter_critical_section(cs: *mut CriticalSectionLayout) -> i32 {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    let ok = i32::from(unsafe { CriticalSectionLayout::try_enter(cs) });
    trace_named_call(
        "kernel32.dll",
        "TryEnterCriticalSection",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn win64_wait_for_single_object_ex(
    handle: u64,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    win64_wait_for_single_object(handle, timeout_ms)
}

extern "win64" fn win64_wide_char_to_multi_byte(
    _code_page: u32,
    _flags: u32,
    wide_ptr: *const u16,
    wide_len: i32,
    mb_ptr: *mut u8,
    mb_len: i32,
    _default_char: *const u8,
    _used_default: *mut i32,
) -> i32 {
    if wide_ptr.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let src_len = if wide_len < 0 {
        let mut n = 0usize;
        // SAFETY: String UTF-16LE berakhir nol bila `wide_len == -1`.
        while unsafe { wide_ptr.add(n).read() } != 0 {
            n = n.saturating_add(1);
        }
        n.saturating_add(1)
    } else {
        usize::try_from(wide_len).unwrap_or(0)
    };
    // SAFETY: `wide_ptr` valid sepanjang `src_len` code unit.
    let units = unsafe { core::slice::from_raw_parts(wide_ptr, src_len) };
    let utf8 = utf16le_to_utf8(units);
    if mb_ptr.is_null() || mb_len <= 0 {
        return i32::try_from(utf8.len()).unwrap_or(0);
    }
    let cap = usize::try_from(mb_len).unwrap_or(0);
    if utf8.len() > cap {
        set_current_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    // SAFETY: `mb_ptr` writable sepanjang `cap >= utf8.len()` byte.
    unsafe { core::ptr::copy_nonoverlapping(utf8.as_ptr(), mb_ptr, utf8.len()) };
    let written = i32::try_from(utf8.len()).unwrap_or(0);
    trace_named_call(
        "kernel32.dll",
        "WideCharToMultiByte",
        u64::from_ne_bytes(i64::from(written).to_ne_bytes()),
    );
    written
}

#[cfg(test)]
pub(crate) mod tests {
    /// Serializes unit tests that install global `ACTIVE_RUNTIME` or assert closed FD numbers.
    pub(crate) static ACTIVE_RUNTIME_TEST_LOCK: FutexLock<()> = FutexLock::new(());
    use super::*;
    use crate::platform::filesystem::HostFilesystem;
    use windows_runtime::symbols::CRT_CORE_SYMBOLS;

    #[test]
    fn win64_api_handler_address_covers_all_registered_wave_one_a_symbols_uniquely() {
        let mut seen = SmallVec::<[VirtualAddress; 64]>::new();
        for entry in CRT_CORE_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 69);
    }

    #[cfg(test)]
    pub(crate) fn make_test_state_for_sibling() -> RuntimeState {
        make_test_state()
    }

    fn make_test_state() -> RuntimeState {
        let ntsync = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync available: {err:?}"),
        };
        let trap_table = match TrapTable::build(SmallVec::new(), common_trap_stub_address()) {
            Ok(table) => table,
            Err(err) => panic!("expected empty trap table: {err:?}"),
        };
        let loader = ModuleLoader::new(HostFilesystem::new(b"/tmp"), common_trap_stub_address());
        RuntimeState::new(
            ntsync,
            trap_table,
            loader,
            SymbolTraceMode::Disabled,
            0x1_4000_0000,
        )
    }

    #[test]
    fn win64_api_close_pseudo_handle_and_double_close_event_behave_safely() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();

        assert_eq!(state.close_handle_inner(Handle::STD_OUTPUT_HANDLE).ok, 1);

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

        assert_eq!(state.close_handle_inner(handle).ok, 1);
        assert_eq!(state.close_handle_inner(handle).ok, 0);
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
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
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
            crate::platform::syscall::sys_close(FileDescriptor::from_raw(
                i32::try_from(object_id.0).unwrap_or(-1)
            )),
            Err(Errno(9))
        );
    }

    #[test]
    fn win64_api_handler_address_covers_all_ninety_eight_wave_one_b_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in windows_runtime::symbols::THREADS_VM_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 98);
    }

    #[test]
    fn win64_api_handler_address_covers_all_one_hundred_four_wave_one_c_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in windows_runtime::symbols::SEH_CORE_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}", entry.name);
            assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
            seen.push(addr);
        }
        assert_eq!(seen.len(), 104);
    }

    #[test]
    fn win64_api_virtual_alloc_protect_query_decommit_release_round_trip() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();

        // `size == 0` wajib ditolak sesuai kontrak Win32.
        assert!(
            virtual_alloc_inner(
                &mut state,
                core::ptr::null_mut(),
                0,
                MEM_RESERVE,
                PAGE_READWRITE
            )
            .is_null()
        );

        let base = virtual_alloc_inner(
            &mut state,
            core::ptr::null_mut(),
            0x4000,
            MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert!(!base.is_null());
        let base_u64 = u64::try_from(base.addr()).unwrap_or(0);
        assert_eq!(state.virtual_memory.query(base_u64).state, MEM_RESERVE);

        // Commit sub-rentang tidak selaras di akhir region tidak boleh melebar melewati batas reserve.
        // SAFETY: `base` baru di-reserve sepanjang `0x4000` byte.
        let tail_unaligned = unsafe { base.byte_add(0x3F00) };
        assert!(!virtual_alloc_inner(&mut state, tail_unaligned, 0x100, MEM_COMMIT, PAGE_READWRITE).is_null());

        let committed = virtual_alloc_inner(&mut state, base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(committed, base);
        let mut old_prot = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                base,
                0x1000,
                PAGE_READONLY,
                core::ptr::from_mut(&mut old_prot)
            ),
            1
        );
        assert_eq!(old_prot, PAGE_READWRITE);
        assert_eq!(state.virtual_memory.query(base_u64).protect, PAGE_READONLY);
        assert_eq!(virtual_free_inner(&mut state, base, 0x1000, MEM_DECOMMIT), 1);
        assert_eq!(state.virtual_memory.query(base_u64).state, MEM_RESERVE);
        assert_eq!(virtual_free_inner(&mut state, base, 0x1000, MEM_RELEASE), 0);
        assert_eq!(virtual_free_inner(&mut state, base, 0, MEM_RELEASE), 1);
    }

    #[test]
    fn win64_api_virtual_protect_allows_loaded_pe_module_page() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(page) = NonZeroUsize::new(4096) else {
            panic!("invalid page size");
        };
        let Ok(mapped) = sys_mmap(
            None,
            page,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(mapped.as_ptr().addr()).unwrap_or(0);
        // Daftarkan rentang halaman sebagai modul PE termuat sementara (tidak di `virtual_memory`).
        state.module_loader.register_test_module_range(
            ModuleHandle(base_u64),
            VirtualAddress::new(base_u64),
            4096,
        );
        let mut old_prot = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                PAGE_READONLY,
                core::ptr::from_mut(&mut old_prot),
            ),
            1
        );
        assert_ne!(old_prot, 0);
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                PAGE_READWRITE,
                core::ptr::from_mut(&mut old_prot),
            ),
            1
        );
        let _ = sys_munmap(mapped, page);
    }

    #[test]
    fn win64_api_heap_size_returns_real_allocation_size_or_max_on_invalid() {
        let mut pool = ProcessHeapPool::new();
        let Some(nn) = pool.alloc(128, false) else {
            panic!("alloc failed");
        };
        let raw = nn.as_ptr();
        assert_eq!(
            heap_size_inner(&pool, Handle::PROCESS_HEAP_HANDLE.0, raw),
            Some(128)
        );
        assert_eq!(heap_size_inner(&pool, 0, raw), None);
        assert_eq!(
            heap_size_inner(&pool, Handle::PROCESS_HEAP_HANDLE.0, core::ptr::null()),
            None
        );
    }

    #[test]
    fn win64_api_virtual_protect_rejects_cross_module_range_and_preserves_prior_protect() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(two_pages) = NonZeroUsize::new(8192) else {
            panic!("invalid page size");
        };
        let Ok(mapped) = sys_mmap(
            None,
            two_pages,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_a = u64::try_from(mapped.as_ptr().addr()).unwrap_or(0);
        let base_b = base_a.saturating_add(4096);
        state
            .module_loader
            .register_test_module_range_with_prot(ModuleHandle(base_a), 4096, PAGE_READONLY);
        state
            .module_loader
            .register_test_module_range_with_prot(ModuleHandle(base_b), 4096, PAGE_READWRITE);

        // Rentang lintas dua modul berbeda wajib ditolak.
        let mut old_prot = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                8192,
                PAGE_READWRITE,
                core::ptr::from_mut(&mut old_prot),
            ),
            0
        );

        // Protect-and-restore pada satu modul harus mengembalikan proteksi sebelumnya yang akurat.
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                PAGE_READWRITE,
                core::ptr::from_mut(&mut old_prot),
            ),
            1
        );
        assert_eq!(old_prot, PAGE_READONLY);
        let mut old_prot_second = 0u32;
        assert_eq!(
            virtual_protect_inner(
                &mut state,
                mapped.as_ptr(),
                4096,
                old_prot,
                core::ptr::from_mut(&mut old_prot_second),
            ),
            1
        );
        assert_eq!(old_prot_second, PAGE_READWRITE);
        let _ = sys_munmap(mapped, two_pages);
    }

    #[test]
    fn win64_api_duplicate_handle_for_event_has_independent_lifetime() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();

        let Ok(ev_id) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Signaled)
        else {
            panic!("expected event");
        };
        let Some(h1) = state.handles.insert(HandleEntry::NtSyncEvent(ev_id)) else {
            panic!("expected handle");
        };
        let Some(h2) = duplicate_handle_inner(&mut state, h1) else {
            panic!("expected duplicated handle");
        };
        assert_ne!(h1, h2);
        assert_eq!(state.close_handle_inner(h1).ok, 1);
        let Some(HandleEntry::NtSyncEvent(dup_id)) = state.handles.get(h2) else {
            panic!("expected dup event still live");
        };
        assert_eq!(
            LinuxNtSyncDevice::wait_single_raw(state.ntsync.device_fd(), dup_id, 0),
            Ok(NtSyncWaitOutcome::Signaled)
        );
        assert_eq!(state.close_handle_inner(h2).ok, 1);
    }

    #[test]
    fn win64_api_tls_and_fls_generation_reset_prevents_stale_values() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("expected ThreadContext: {err:?}"),
        };
        let mut sentinel: u32 = 42;
        let ptr = core::ptr::from_mut(&mut sentinel).cast::<u8>();
        assert!(ctx.tls_set_ptr_slot_gen(3, ptr, 1));
        assert_eq!(ctx.tls_get_ptr_slot_gen(3, 1), Some(ptr));
        assert_eq!(ctx.tls_get_ptr_slot_gen(3, 2), Some(core::ptr::null_mut()));

        let mut fls = ProcessFlsTable::new();
        let Some((idx, g1)) = fls.alloc(None) else {
            panic!("expected FLS slot");
        };
        assert!(ctx.fls_set_value_gen(idx, ptr, g1));
        assert_eq!(ctx.fls_get_value_gen(idx, g1), Some(ptr));
        assert!(fls.free(idx).is_some());
        let Some((idx2, g2)) = fls.alloc(None) else {
            panic!("expected reused FLS slot");
        };
        assert_eq!(idx, idx2);
        assert_ne!(g1, g2);
        assert_eq!(ctx.fls_get_value_gen(idx2, g2), Some(core::ptr::null_mut()));
    }

    #[test]
    fn win64_api_read_guest_stack_u64_rejects_address_outside_bounds() {
        let mut slot: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let addr = u64::try_from(core::ptr::from_mut(&mut slot).addr()).unwrap_or(0);
        assert_eq!(
            read_guest_stack_u64_in_bounds(addr, addr, addr + 8),
            Some(0xDEAD_BEEF_CAFE_BABE)
        );
        assert_eq!(
            read_guest_stack_u64_in_bounds(addr, addr + 8, addr + 64),
            None
        );
        assert_eq!(
            read_guest_stack_u64_in_bounds(addr, addr.saturating_sub(64), addr + 7),
            None
        );
        assert_eq!(read_guest_stack_u64_in_bounds(addr + 4, addr, addr + 64), None);
    }

    #[test]
    fn win64_api_handler_address_covers_all_one_hundred_ninety_five_wave_two_a_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in windows_runtime::symbols::DXVK_PREP_SYMBOLS {
            let addr = handler_address(entry.id);
            assert_ne!(addr.as_u64(), 0, "zero handler for {}!{}", entry.library, entry.name);
            assert!(
                !seen.contains(&addr),
                "duplicate handler for {}!{}",
                entry.library,
                entry.name
            );
            seen.push(addr);
        }
        assert_eq!(seen.len(), 195);
    }

    #[test]
    fn win64_api_get_system_info_and_filetime_and_wide_to_multibyte_succeed() {
        let mut info = SystemInfoLayout::default();
        win64_get_system_info(&mut info);
        assert_eq!(info.processor_architecture, 9);
        assert_eq!(info.page_size, 4096);

        let mut ft = FileTimeLayout::default();
        win64_get_system_time_as_file_time(&mut ft);
        let ticks = (u64::from(ft.high_date_time) << 32) | u64::from(ft.low_date_time);
        assert!(ticks > 130_000_000_000_000_000);

        let wide: [u16; 6] = [b'H'.into(), b'e'.into(), b'l'.into(), b'l'.into(), b'o'.into(), 0];
        let mut out = [0u8; 16];
        let n = win64_wide_char_to_multi_byte(
            65001,
            0,
            wide.as_ptr(),
            -1,
            out.as_mut_ptr(),
            16,
            core::ptr::null(),
            core::ptr::null_mut(),
        );
        assert_eq!(n, 6);
        assert_eq!(&out[..6], b"Hello\0");
    }

    #[test]
    fn win64_api_try_enter_critical_section_and_local_free_behave_safely() {
        let mut cs = CriticalSectionLayout {
            debug_info: 0,
            lock_count: AtomicU32::new(0),
            recursion_count: AtomicU32::new(0),
            owning_thread: AtomicU64::new(0),
            lock_semaphore: 0,
            spin_count: 0,
        };
        // SAFETY: `cs` valid 40 byte di stack.
        unsafe {
            CriticalSectionLayout::initialize(&mut cs);
            assert_eq!(win64_try_enter_critical_section(&mut cs), 1);
            assert_eq!(win64_try_enter_critical_section(&mut cs), 1);
            CriticalSectionLayout::leave(&mut cs);
            CriticalSectionLayout::leave(&mut cs);
        }
        assert!(win64_local_free(core::ptr::null_mut()).is_null());

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state();
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let block = win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 0, 64);
        assert!(!block.is_null());
        assert!(win64_local_free(block).is_null());
    }

    #[test]
    fn win64_api_format_loader_miss_handles_name_and_ordinal_safely() {
        let mut load_msg = StackWriter::new();
        assert!(format_load_miss(&mut load_msg, "missing_x.dll").is_ok());
        assert_eq!(
            load_msg.as_bytes(),
            b"[LOAD-MISS] LoadLibrary(\"missing_x.dll\")\n"
        );

        let mut proc_name_msg = StackWriter::new();
        assert!(
            format_proc_miss(
                &mut proc_name_msg,
                "advapi32.dll",
                SymbolLookup::Name("MissingFn")
            )
            .is_ok()
        );
        assert_eq!(
            proc_name_msg.as_bytes(),
            b"[PROC-MISS] GetProcAddress(advapi32.dll, \"MissingFn\")\n"
        );

        let mut proc_ord_msg = StackWriter::new();
        assert!(
            format_proc_miss(&mut proc_ord_msg, "xinput1_4.dll", SymbolLookup::Ordinal(42))
                .is_ok()
        );
        assert_eq!(
            proc_ord_msg.as_bytes(),
            b"[PROC-MISS] GetProcAddress(xinput1_4.dll, #42)\n"
        );

        install_loader_trace_mode(windows_runtime::core::trace_filter::LoaderTraceMode::Disabled);
        assert!(!loader_trace_enabled());
        install_loader_trace_mode(windows_runtime::core::trace_filter::LoaderTraceMode::MissesOnly);
        assert!(loader_trace_enabled());
        install_loader_trace_mode(windows_runtime::core::trace_filter::LoaderTraceMode::Disabled);
    }

    #[test]
    fn win64_api_rtl_virtual_unwind_returns_ehandler_and_handler_data_pointer() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        let rf = RuntimeFunction {
            begin_address: portable_executable::RelativeVirtualAddress::new(0x100),
            end_address: portable_executable::RelativeVirtualAddress::new(0x200),
            unwind_data: portable_executable::RelativeVirtualAddress::new(0x300),
        };
        let handler_rva = 0x0000_0450u32;
        let handler_data_magic = 0x1993_0522u32;
        // SAFETY: `base` berukuran 4096 byte writable dan anonim.
        unsafe {
            let p = base.byte_add(0x300).as_ptr();
            // v1 | (UNW_FLAG_EHANDLER << 3), prolog=0, codes=0, frame_reg=0
            p.write(0x01 | (windows_runtime::core::unwind::UNW_FLAG_EHANDLER << 3));
            p.add(1).write(0);
            p.add(2).write(0);
            p.add(3).write(0);
            core::ptr::copy_nonoverlapping(handler_rva.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(handler_data_magic.to_le_bytes().as_ptr(), p.add(8), 4);
        }
        let mut spans = SmallVec::new();
        spans.push((0x300u32, 0x800u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            None,
            spans,
        );

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let mut ctx = X64Context {
            rsp: base_u64 + 0xF00,
            ..X64Context::default()
        };
        let mut thread_ctx = match ThreadContext::allocate(base_u64, base_u64 + 0xFF0, base_u64 + 0xE00) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let mut handler_data = 0u64;
        let mut establisher = 0u64;
        let got_e = win64_rtl_virtual_unwind(
            u32::from(windows_runtime::core::unwind::UNW_FLAG_EHANDLER),
            base_u64,
            base_u64 + 0x120,
            core::ptr::from_ref(&rf),
            core::ptr::from_mut(&mut ctx),
            core::ptr::from_mut(&mut handler_data),
            core::ptr::from_mut(&mut establisher),
            core::ptr::null_mut(),
        );
        let handler_data_e = handler_data;
        let got_u = win64_rtl_virtual_unwind(
            u32::from(windows_runtime::core::unwind::UNW_FLAG_UHANDLER),
            base_u64,
            base_u64 + 0x120,
            core::ptr::from_ref(&rf),
            core::ptr::from_mut(&mut ctx),
            core::ptr::from_mut(&mut handler_data),
            core::ptr::from_mut(&mut establisher),
            core::ptr::null_mut(),
        );
        thread_ctx.clear_host_context_ptr();
        thread_ctx.reset_gs();

        assert_eq!(got_e, base_u64 + u64::from(handler_rva));
        assert_eq!(handler_data_e, base_u64 + 0x308);
        assert_eq!(got_u, 0);
        assert_eq!(handler_data, 0);
    }

    #[test]
    fn win64_api_lookup_function_entry_for_return_addr_hits_exact_end_address() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Some(page_len) = NonZeroUsize::new(4096) else {
            panic!("constant page size");
        };
        let Ok(base) = crate::platform::syscall::sys_mmap(
            None,
            page_len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_u64);
        // Tulis satu entri `.pdata` `[0x100, 0x200)` di offset `0x400`.
        // SAFETY: `base` berukuran 4096 byte writable.
        unsafe {
            let p = base.byte_add(0x400).as_ptr();
            core::ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), p, 4);
            core::ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(0x300u32.to_le_bytes().as_ptr(), p.add(8), 4);
        }
        let mut spans = SmallVec::new();
        spans.push((0x400u32, 0x800u32));
        state.module_loader.insert_mapped_image_for_test(
            handle,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x100),
            Some((portable_executable::RelativeVirtualAddress::new(0x400), 1)),
            spans,
        );
        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);
        let mut img_base = 0u64;
        assert!(
            lookup_function_entry_for_pc(base_u64 + 0x200, false, &mut img_base, core::ptr::null_mut())
                .is_null()
        );
        assert!(
            !lookup_function_entry_for_pc(base_u64 + 0x200, true, &mut img_base, core::ptr::null_mut())
                .is_null()
        );
        assert_eq!(img_base, base_u64);
    }

    #[test]
    fn win64_api_resume_full_x64_context_restores_volatile_regs_and_eflags() {
        #[repr(C)]
        struct CaptureOut {
            _return_slot: [u64; 2],
            rax: u64,
            rcx: u64,
            rdx: u64,
            r8: u64,
            r9: u64,
            r10: u64,
            r11: u64,
            eflags: u64,
        }
        // Trampoline simpan register hasil restore ke stack lalu kembali ke caller via `r12` (`jmp r12`).
        #[unsafe(naked)]
        extern "C" fn capture_and_return() {
            core::arch::naked_asm!(
                "mov [rsp], rax",
                "mov [rsp + 8], rcx",
                "mov [rsp + 16], rdx",
                "mov [rsp + 24], r8",
                "mov [rsp + 32], r9",
                "mov [rsp + 40], r10",
                "mov [rsp + 48], r11",
                "pushfq",
                "pop rax",
                "mov [rsp + 56], rax",
                "mov rsp, r13",
                "jmp r12",
            );
        }
        let mut out = CaptureOut {
            _return_slot: [0; 2],
            rax: 0,
            rcx: 0,
            rdx: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            eflags: 0,
        };
        let target_rsp = u64::try_from(core::ptr::from_mut(&mut out.rax).addr()).unwrap_or(0);
        let mut ctx = X64Context {
            rax: 0x1111_2222_3333_4444,
            rcx: 0x2222_3333_4444_5555,
            rdx: 0x3333_4444_5555_6666,
            r8: 0x4444_5555_6666_7777,
            r9: 0x5555_6666_7777_8888,
            r10: 0x6666_7777_8888_9999,
            r11: 0x7777_8888_9999_AAAA,
            rsp: target_rsp,
            rip: u64::try_from((capture_and_return as *const ()).addr()).unwrap_or(0),
            eflags: 0x0246,
            ..X64Context::default()
        };
        // SAFETY: Memanggil `resume_full_x64_context` lalu melompat kembali ke label lokal `2:`.
        // `ctx.r12` diisi alamat label `2:` dan `ctx.r13` diisi `rsp` host sebelum melompat.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "lea r12, [rip + 2f]",
                "mov [{ctx_ptr} + 0xD8], r12",
                "mov [{ctx_ptr} + 0xE0], rsp",
                "mov rcx, {ctx_ptr}",
                "call {resume}",
                "2:",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                ctx_ptr = in(reg) core::ptr::from_mut(&mut ctx),
                resume = sym resume_full_x64_context,
                out("rax") _, out("rcx") _, out("rdx") _,
                out("rsi") _, out("rdi") _,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            );
        }
        assert_eq!(out.rax, 0x1111_2222_3333_4444);
        assert_eq!(out.rcx, 0x2222_3333_4444_5555);
        assert_eq!(out.rdx, 0x3333_4444_5555_6666);
        assert_eq!(out.r8, 0x4444_5555_6666_7777);
        assert_eq!(out.r9, 0x5555_6666_7777_8888);
        assert_eq!(out.r10, 0x6666_7777_8888_9999);
        assert_eq!(out.r11, 0x7777_8888_9999_AAAA);
        assert_eq!(out.eflags & 0x0040, 0x0040); // ZF preserved
    }

    #[test]
    fn win64_api_exit_stack_slot_in_bounds_rejects_out_of_range_addresses() {
        assert!(exit_stack_slot_in_bounds(0x1000, 0x1000, 0x2000));
        assert!(exit_stack_slot_in_bounds(0x1FF8, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x1FF9, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x2000, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x0FF8, 0x1000, 0x2000));
        assert!(!exit_stack_slot_in_bounds(0x1000, 0, 0));
        assert!(!exit_stack_slot_in_bounds(u64::MAX - 2, 0x1000, u64::MAX));
    }

    #[test]
    fn win64_api_system_info_reports_eight_cores_and_kuser_shared_data_updates() {
        let mut info = SystemInfoLayout::default();
        win64_get_system_info(core::ptr::from_mut(&mut info));
        assert_eq!(info.number_of_processors, 8);
        assert_eq!(info.active_processor_mask, 0xFF);

        // Pemetaan KUSER_SHARED_DATA di 0x7FFE_0000 dan refresh clock live.
        assert!(crate::image_loader::map_kuser_shared_data().is_ok());
        refresh_kuser_shared_data();
        let base = core::ptr::with_exposed_provenance::<u8>(0x7FFE_0000);
        // SAFETY: `map_kuser_shared_data` memetakan 4096 byte RW pada `0x7FFE_0000`.
        unsafe {
            assert_eq!(base.add(0x260).cast::<u32>().read_unaligned(), 19045);
            assert_eq!(base.add(0x26C).cast::<u32>().read_unaligned(), 10);
            assert_eq!(base.add(0x3C0).cast::<u32>().read_unaligned(), 8);
            let mult = u128::from(base.add(0x004).cast::<u32>().read_unaligned());
            let tick_quad = u128::from(base.add(0x320).cast::<u64>().read_volatile());
            assert!(tick_quad > 0, "expected live monotonic TickCountQuad > 0");
            let win_tick_ms = u64::try_from((tick_quad * mult) >> 24).unwrap_or(0);
            let live_tick_ms = win64_get_tick_count_64();
            assert!(
                live_tick_ms.abs_diff(win_tick_ms) < 500,
                "KUSER_SHARED_DATA tick skew: win_tick_ms={win_tick_ms}, live_tick_ms={live_tick_ms}"
            );
            let sys_hi = base.add(0x018).cast::<u32>().read_volatile();
            assert!(sys_hi > 0, "expected live SystemTime high part > 0");
        }
    }

    #[test]
    fn win64_api_virtual_query_layers_stack_module_and_proc_maps() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Ok(ev) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let main_id = state.thread_manager.allocate_id();
        let tid = ThreadId(sys_gettid());
        let Ok(cb) = ThreadControlBlock::new_for_main_thread(
            main_id,
            ev,
            tid,
            0x7100_0000,
            0x7100_8000,
        ) else {
            panic!("new_for_main_thread failed");
        };
        state.thread_manager.register(cb);

        let Some(mod_len) = core::num::NonZeroUsize::new(0x2000) else {
            panic!("const size");
        };
        let Ok(mod_base) = crate::platform::syscall::sys_mmap(
            None,
            mod_len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let mod_addr = u64::try_from(mod_base.as_ptr().addr()).unwrap_or(0);
        let mod_h = ModuleHandle(mod_addr);
        state
            .module_loader
            .register_test_module_range(mod_h, VirtualAddress::new(mod_addr), 0x2000);
        state.module_loader.insert_mapped_image_for_test(
            mod_h,
            mod_base,
            mod_len,
            portable_executable::RelativeVirtualAddress::new(0x1000),
            None,
            SmallVec::new(),
        );
        state
            .module_loader
            .set_module_page_protect(mod_h, mod_addr + 0x1000, mod_addr + 0x2000, PAGE_EXECUTE_READ);

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut mbi = MemoryBasicInformation {
            base_address: 0,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            padding0: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            memory_type: 0,
            padding1: 0,
        };
        let mbi_size = u64::try_from(core::mem::size_of::<MemoryBasicInformation>()).unwrap_or(48);

        // 1. Thread stack range dari ThreadManager.
        let stack_probe = core::ptr::without_provenance::<u8>(0x7100_1234);
        assert_eq!(win64_virtual_query(stack_probe, &mut mbi, mbi_size), mbi_size);
        assert_eq!(mbi.state, MEM_COMMIT);
        assert_eq!(mbi.protect, PAGE_READWRITE);
        assert_eq!(mbi.allocation_base, 0x7100_0000);

        // 2. Halaman modul PE dari ModuleLoader (`MEM_IMAGE`).
        let mod_probe = core::ptr::with_exposed_provenance::<u8>(
            usize::try_from(mod_addr + 0x1080).unwrap_or(0),
        );
        assert_eq!(win64_virtual_query(mod_probe, &mut mbi, mbi_size), mbi_size);
        assert_eq!(mbi.state, MEM_COMMIT);
        assert_eq!(mbi.protect, PAGE_EXECUTE_READ);
        assert_eq!(mbi.memory_type, 0x0100_0000);

        // 3. Fallback `/proc/self/maps` untuk stack lokal nyata.
        let local_var = 42u64;
        assert_eq!(
            win64_virtual_query(core::ptr::from_ref(&local_var).cast::<u8>(), &mut mbi, mbi_size),
            mbi_size
        );
        assert_eq!(mbi.state, MEM_COMMIT);
        assert!(mbi.region_size >= 4096);
        assert_ne!(mbi.protect, 0);

        // 4. Error path: buffer null atau ukuran terlalu kecil.
        assert_eq!(win64_virtual_query(stack_probe, core::ptr::null_mut(), mbi_size), 0);
        assert_eq!(win64_virtual_query(stack_probe, &mut mbi, 16), 0);
    }

    #[test]
    fn win64_api_open_thread_and_duplicate_current_thread_cache_tid() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state();
        let Ok(ev) = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let main_id = state.thread_manager.allocate_id();
        let tid = ThreadId(sys_gettid());
        let Ok(cb) = ThreadControlBlock::new_for_main_thread(
            main_id,
            ev,
            tid,
            0x7000_0000,
            0x7001_0000,
        ) else {
            panic!("new_for_main_thread failed");
        };
        state.thread_manager.register(cb);

        let mut tc = match ThreadContext::allocate(0x1_4000_0000, 0x7001_0000, 0x7000_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let tc_ptr = core::ptr::from_mut(&mut tc);
        tc.set_host_context_ptr(tc_ptr);
        tc.set_control_block_ptr(cb.cast::<u8>().as_ptr());
        assert_eq!(tc.install_gs(), Ok(()));

        let lock = FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let Some(open_thread_va) =
            crate::kernel32_wave3a_stubs::resolve_kernel32_wave3a_stub("OpenThread")
        else {
            panic!("missing OpenThread");
        };
        let open_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(open_thread_va.as_u64()).unwrap_or(0),
        );
        // SAFETY: Signature `OpenThread(DWORD, BOOL, DWORD) -> HANDLE`.
        let open_thread: extern "win64" fn(u32, i32, u32) -> u64 =
            unsafe { core::mem::transmute(open_ptr) };

        let h_opened = open_thread(0x001F_FFFF, 0, tid.0);
        assert_ne!(h_opened, 0);
        assert_eq!(open_thread(0x001F_FFFF, 0, 0x7FFF_FFFE), 0);

        let mut ctx = X64Context::default();
        assert_eq!(crate::thread_suspend::k32_get_thread_context(h_opened, &mut ctx), 1);

        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                CURRENT_THREAD_PSEUDO_HANDLE,
                Handle::CURRENT_PROCESS.0,
                &mut h_dup,
                0,
                0,
                2,
            ),
            1
        );
        assert_ne!(h_dup, 0);
        assert_ne!(h_dup, CURRENT_THREAD_PSEUDO_HANDLE);
        assert_eq!(crate::thread_suspend::k32_get_thread_context(h_dup, &mut ctx), 1);

        assert_eq!(win64_close_handle(h_opened), 1);
        assert_eq!(win64_close_handle(h_dup), 1);
        tc.clear_host_context_ptr();
        tc.reset_gs();
    }

    #[test]
    fn win64_api_rtl_unwind_ex_runs_consolidate_callback_and_jumps_to_returned_ip() {
        static CONSOLIDATE_CALLED: AtomicU64 = AtomicU64::new(0);
        static LANDING_TARGET_IP: AtomicU64 = AtomicU64::new(0);
        CONSOLIDATE_CALLED.store(0, Ordering::Release);

        extern "win64" fn test_consolidate_cb(rec: *const ExceptionRecord) -> u64 {
            // SAFETY: `rec` valid selama panggilan `RtlUnwindEx`.
            let code = unsafe { (*rec).exception_code };
            CONSOLIDATE_CALLED.store(u64::from(code), Ordering::Release);
            LANDING_TARGET_IP.load(Ordering::Acquire)
        }

        let mut rec = ExceptionRecord {
            exception_code: 0x8000_0029, // STATUS_UNWIND_CONSOLIDATE
            exception_flags: 0,
            exception_record: 0,
            exception_address: 0,
            number_parameters: 1,
            padding0: 0,
            exception_information: [0; EXCEPTION_MAXIMUM_PARAMETERS],
        };
        rec.exception_information[0] =
            u64::try_from((test_consolidate_cb as *const ()).addr()).unwrap_or(0);

        let mut ctx = X64Context::default();
        let mut landed_rax = 0u64;
        // SAFETY: Memanggil `win64_rtl_unwind_ex` dengan `STATUS_UNWIND_CONSOLIDATE`;
        // callback mengembalikan label `2:` di dalam blok `asm!` sehingga eksekusi kembali utuh.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "lea rax, [rip + 2f]",
                "mov [rsi], rax",
                "sub rsp, 0x30",
                "xor rcx, rcx",
                "xor rdx, rdx",
                "mov r9, 0x1337",
                "mov [rsp + 0x20], rdi",
                "mov qword ptr [rsp + 0x28], 0",
                "call {unwind_ex}",
                "2:",
                "add rsp, 0x30",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("rsi") LANDING_TARGET_IP.as_ptr(),
                in("rdi") core::ptr::from_mut(&mut ctx),
                inout("r8") core::ptr::from_ref(&rec) => _,
                unwind_ex = sym win64_rtl_unwind_ex,
                lateout("rax") landed_rax,
                out("rcx") _, out("rdx") _,
                out("r9") _, out("r10") _, out("r11") _,
            );
        }
        assert_eq!(CONSOLIDATE_CALLED.load(Ordering::Acquire), 0x8000_0029);
        assert_eq!(landed_rax, 0x1337);
    }

    #[test]
    fn win64_api_rtl_unwind_ex_preserves_precaptured_context_when_targetless() {
        static SAVED_RSP: AtomicU64 = AtomicU64::new(0);
        let mut ctx = X64Context::default();
        win64_rtl_capture_context(core::ptr::from_mut(&mut ctx));
        assert_eq!(ctx.context_flags, CONTEXT_FULL);
        // Tambahkan bit ekstra (mis. CONTEXT_ALL / CONTEXT_XSTATE) untuk menguji pemeriksaan bitmask.
        ctx.context_flags |= 0x0010_0040;

        let mut landed_rax = 0u64;
        let mut landed_rbx = 0u64;
        let mut landed_rsp = 0u64;
        let mut expected_rsp = 0u64;
        // SAFETY: Memanggil `win64_rtl_unwind_ex(0, label_2, null, 0x12345678, &ctx, null)` dengan
        // `ctx` yang telah di-capture dan dimodifikasi `rsp`/`rbx`-nya; setelah mendarat di `2:`,
        // `rsp` dikembalikan dari `SAVED_RSP` dan seluruh register callee-saved dipulihkan.
        unsafe {
            core::arch::asm!(
                "push rbp",
                "push rbx",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "sub rsp, 0x50",
                "mov [rip + {saved_rsp}], rsp",
                // Siapkan rsp target ter-align `16n + 8` di bawah rsp saat ini dan sentinel rbx.
                "mov rax, rsp",
                "sub rax, 0x18",
                "mov [rdi + 0x98], rax",
                "mov [rsi], rax",
                "mov rax, 0x1122334455667788",
                "mov [rdi + 0x90], rax",
                "xor rcx, rcx",
                "lea rdx, [rip + 2f]",
                "xor r8, r8",
                "mov r9, 0x12345678",
                "mov [rsp + 0x20], rdi",
                "mov qword ptr [rsp + 0x28], 0",
                "call {unwind_ex}",
                "2:",
                "mov r11, rsp",
                "mov r9, rbx",
                "mov rsp, [rip + {saved_rsp}]",
                "add rsp, 0x50",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbx",
                "pop rbp",
                in("rdi") core::ptr::from_mut(&mut ctx),
                in("rsi") core::ptr::from_mut(&mut expected_rsp),
                saved_rsp = sym SAVED_RSP,
                unwind_ex = sym win64_rtl_unwind_ex,
                lateout("rax") landed_rax,
                lateout("r9") landed_rbx,
                lateout("r11") landed_rsp,
                lateout("rcx") _,
                lateout("rdx") _,
                lateout("r8") _,
                lateout("r10") _,
            );
        }
        assert_eq!(landed_rax, 0x1234_5678);
        assert_eq!(landed_rbx, 0x1122_3344_5566_7788);
        assert_eq!(landed_rsp, expected_rsp);
    }

    #[test]
    fn win64_duplicate_handle_preserves_inherit_flag_and_supports_remote_process_handle() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let cur_pid = crate::platform::syscall::sys_getpid();
        let h_self = crate::kernel32_wave3a::k32_open_process(0, 0, cur_pid);
        assert_ne!(h_self, 0);
        let h_ev = win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_ne!(h_ev, 0);
        let mut h_dup = 0u64;
        assert_eq!(win64_duplicate_handle(h_self, h_ev, h_self, &mut h_dup, 0, 1, 0), 1);
        assert_ne!(h_dup, 0);
        assert_eq!(
            with_runtime(|s| s.handles.is_inheritable(Handle(h_dup))).flatten(),
            Some(true)
        );
        let _ = win64_close_handle(h_dup);
        let _ = win64_close_handle(h_ev);

        let h_remote = with_runtime(|s| {
            s.handles
                .insert(HandleEntry::RemoteProcess(windows_runtime::core::nt_types::ProcessId(999_998)))
                .map(|h| h.0)
        })
        .flatten()
        .unwrap_or(0);
        assert_ne!(h_remote, 0);
        let h_ev2 = win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_eq!(win64_duplicate_handle(h_self, h_ev2, h_remote, &mut h_dup, 0, 0, 0), 0);
        let _ = win64_close_handle(h_ev2);
        let _ = win64_close_handle(h_remote);
        if h_self != Handle::CURRENT_PROCESS.0 {
            let _ = win64_close_handle(h_self);
        }
    }

    #[test]
    fn win64_get_module_handle_ex_increments_refcount_and_respects_unchanged_and_pin_flags() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        let fake_handle = ModuleHandle(0x7000_0000);
        let mut cname = smallvec::SmallVec::<[u8; 64]>::new();
        cname.extend_from_slice(b"hypass_test.dll");
        let mut wpath = smallvec::SmallVec::<[u16; 128]>::new();
        wpath.extend_from_slice(&windows_runtime::core::unicode::utf8_to_utf16le("C:\\hypass_test.dll"));
        state
            .module_loader
            .modules_mut()
            .insert(windows_runtime::ModuleEntry {
                handle: fake_handle,
                canonical_name: cname,
                full_path_utf16: wpath,
                image_size: 0x10000,
                ref_count: 1,
                tls_slot_index: None,
                origin: windows_runtime::ModuleOrigin::MappedImage,
                state: windows_runtime::ModuleInitState::Attached,
            });
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut out = 0u64;
        let addr_ptr = core::ptr::with_exposed_provenance::<u16>(0x7000_0100);
        // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS (0x4) tanpa UNCHANGED_REFCOUNT wajib menambah ref_count -> 2.
        assert_eq!(win64_get_module_handle_ex_w(0x4, addr_ptr, &mut out), 1);
        assert_eq!(out, fake_handle.0);
        let rc_after_ex = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| e.ref_count)
        })
        .flatten();
        assert_eq!(
            rc_after_ex,
            Some(2),
            "GetModuleHandleExW without UNCHANGED_REFCOUNT must increment module ref_count"
        );

        // Dengan UNCHANGED_REFCOUNT (0x2 | 0x4 = 0x6), ref_count tetap 2.
        assert_eq!(win64_get_module_handle_ex_w(0x6, addr_ptr, &mut out), 1);
        let rc_unchanged = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| e.ref_count)
        })
        .flatten();
        assert_eq!(rc_unchanged, Some(2));

        // Satu FreeLibrary menurunkan ref_count ke 1 (modul tetap Attached, belum Detached!).
        assert_eq!(win64_free_library(fake_handle.0), 1);
        let st_after_one_free = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| (e.ref_count, e.state))
        })
        .flatten();
        assert_eq!(
            st_after_one_free,
            Some((1, windows_runtime::ModuleInitState::Attached))
        );

        // GET_MODULE_HANDLE_EX_FLAG_PIN (0x1 | 0x4 = 0x5) membuat modul tidak pernah detach meski FreeLibrary dipanggil berulang.
        assert_eq!(win64_get_module_handle_ex_w(0x5, addr_ptr, &mut out), 1);
        assert_eq!(win64_free_library(fake_handle.0), 1);
        assert_eq!(win64_free_library(fake_handle.0), 1);
        let st_pinned = with_runtime(|s| {
            s.module_loader
                .modules()
                .find_by_handle(fake_handle)
                .map(|e| e.state)
        })
        .flatten();
        assert_eq!(st_pinned, Some(windows_runtime::ModuleInitState::Attached));

        // Error path: PIN | UNCHANGED_REFCOUNT sekaligus (0x3) dan out_module null wajib gagal.
        assert_eq!(win64_get_module_handle_ex_w(0x3 | 0x4, addr_ptr, &mut out), 0);
        assert_eq!(win64_get_module_handle_ex_w(0x4, addr_ptr, core::ptr::null_mut()), 0);
    }

    #[test]
    fn win64_duplicate_handle_terminated_remote_sets_access_denied_and_process_terminating_ntstatus() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext allocate failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let Some(rtl_status_va) = crate::dxvk_support_api::resolve_ntdll_symbol(
            portable_executable::SymbolLookup::Name("RtlGetLastNtStatus"),
        ) else {
            panic!("ntdll.dll!RtlGetLastNtStatus must resolve");
        };
        let rtl_status_ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(rtl_status_va.as_u64()).unwrap_or(0),
        );
        // SAFETY: `rtl_status_va` berasal dari resolver `ntdll.dll!RtlGetLastNtStatus` ber-ABI `extern "win64"`.
        let rtl_get_last_nt_status: extern "win64" fn() -> u32 =
            unsafe { core::mem::transmute(rtl_status_ptr) };

        let h_dead_remote = with_runtime(|s| {
            s.handles
                .insert(HandleEntry::RemoteProcess(windows_runtime::core::nt_types::ProcessId(
                    u32::try_from(i32::MAX).unwrap_or(0x7FFF_FFFF),
                )))
                .map(|h| h.0)
        })
        .flatten()
        .unwrap_or(0);
        assert_ne!(h_dead_remote, 0);
        let h_ev = win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        assert_ne!(h_ev, 0);
        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ev,
                h_dead_remote,
                &mut h_dup,
                0,
                0,
                0x2, // DUPLICATE_SAME_ACCESS
            ),
            0
        );
        assert_eq!(
            win64_get_last_error(),
            5,
            "DuplicateHandle to terminated target process must set ERROR_ACCESS_DENIED (5)"
        );
        assert_eq!(
            rtl_get_last_nt_status(),
            0xC000_010A,
            "RtlGetLastNtStatus must report STATUS_PROCESS_IS_TERMINATING (0xC000010A)"
        );
        let _ = win64_close_handle(h_ev);
        let _ = win64_close_handle(h_dead_remote);
    }

    #[test]
    fn win64_duplicate_handle_supports_self_file_mapping_and_semaphore_inherit() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        #[repr(C)]
        struct SecAttr {
            len: u32,
            pad: u32,
            sd: u64,
            inherit: i32,
            pad2: i32,
        }
        let sa = SecAttr { len: 24, pad: 0, sd: 0, inherit: 1, pad2: 0 };
        let h_sem = win64_create_semaphore_w(
            core::ptr::from_ref(&sa).cast::<u8>().cast_mut(),
            0,
            1,
            core::ptr::null(),
        );
        assert_ne!(h_sem, 0);
        assert_eq!(with_runtime(|s| s.handles.is_inheritable(Handle(h_sem))).flatten(), Some(true));
        let _ = win64_close_handle(h_sem);

        let h_shm = crate::kernel32_wave3a::k32_create_file_mapping_w(
            Handle::INVALID_HANDLE_VALUE.0,
            0,
            0x04,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_shm, 0);
        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_shm,
                Handle::CURRENT_PROCESS.0,
                &mut h_dup,
                0,
                1,
                0,
            ),
            1
        );
        assert_ne!(h_dup, 0);
        assert_eq!(with_runtime(|s| s.handles.is_inheritable(Handle(h_dup))).flatten(), Some(true));
        let _ = win64_close_handle(h_dup);
        let _ = win64_close_handle(h_shm);
    }

    #[test]
    fn duplicate_handle_enforces_file_mapping_readonly_for_write_access() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match ThreadContext::allocate(0, 0x1000, 0) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        const PAGE_READONLY: u32 = 0x02;
        const PAGE_READWRITE: u32 = 0x04;
        const SECTION_QUERY: u32 = 0x0001;
        const FILE_MAP_WRITE: u32 = 0x0002;
        const FILE_MAP_READ: u32 = 0x0004;
        const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
        const ERROR_ACCESS_DENIED: u32 = 5;

        let h_rw = crate::kernel32_wave3a::k32_create_file_mapping_w(
            u64::MAX,
            0,
            PAGE_READWRITE,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_rw, 0);

        // Downgrade RW mapping to read-only via DuplicateHandle(FILE_MAP_READ | SECTION_QUERY).
        let mut h_ro = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_rw,
                Handle::CURRENT_PROCESS.0,
                &mut h_ro,
                FILE_MAP_READ | SECTION_QUERY,
                0,
                0,
            ),
            1
        );
        assert_ne!(h_ro, 0);

        // Chromium's IsSectionSafeToMapAsWritable check: DuplicateHandle(FILE_MAP_WRITE) on RO MUST fail.
        let mut h_bad = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ro,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );
        assert_eq!(win64_get_last_error(), ERROR_ACCESS_DENIED);

        // DUPLICATE_SAME_ACCESS on RO succeeds and stays RO.
        let mut h_ro2 = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ro,
                Handle::CURRENT_PROCESS.0,
                &mut h_ro2,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ),
            1
        );
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_ro2,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );

        // Export/import round-trip preserves readonly flag.
        let Some((kind, dup_fd, meta)) = crate::ipc_handle_passing::export_handle_fd(h_ro) else {
            panic!("export_handle_fd failed for RO FileMapping");
        };
        let Some(h_imp) = crate::ipc_handle_passing::import_handle_fd(kind, dup_fd, meta, false)
        else {
            panic!("import_handle_fd failed for RO FileMapping");
        };
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_imp,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );

        // RW handle still allows DuplicateHandle(FILE_MAP_WRITE).
        let mut h_rw2 = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_rw,
                Handle::CURRENT_PROCESS.0,
                &mut h_rw2,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            1
        );

        // CreateFileMappingW(PAGE_READONLY) also rejects DuplicateHandle(FILE_MAP_WRITE).
        let h_created_ro = crate::kernel32_wave3a::k32_create_file_mapping_w(
            u64::MAX,
            0,
            PAGE_READONLY,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_created_ro, 0);
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_created_ro,
                Handle::CURRENT_PROCESS.0,
                &mut h_bad,
                FILE_MAP_WRITE,
                0,
                0,
            ),
            0
        );

        for h in [h_created_ro, h_rw2, h_imp, h_ro2, h_ro, h_rw] {
            let _ = win64_close_handle(h);
        }
    }

    #[test]
    fn virtual_alloc_mem_reset_and_reset_undo_succeed_without_unmapping() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_RESET: u32 = 0x0008_0000;
        const MEM_RESET_UNDO: u32 = 0x0100_0000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_READWRITE: u32 = 0x04;

        let base = win64_virtual_alloc(
            core::ptr::null_mut(),
            4096,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        );
        assert!(!base.is_null());
        let reset = win64_virtual_alloc(base, 4096, MEM_RESET, PAGE_READWRITE);
        assert_eq!(reset, base);
        let undo = win64_virtual_alloc(base, 4096, MEM_RESET_UNDO, PAGE_READWRITE);
        assert_eq!(undo, base);
        let bad = win64_virtual_alloc(core::ptr::null_mut(), 4096, MEM_RESET, PAGE_READWRITE);
        assert!(bad.is_null());
        assert_eq!(win64_virtual_free(base, 0, MEM_RELEASE), 1);
    }

    #[test]
    fn duplicate_child_process_handle_retains_and_closes_safely() {
        extern crate alloc;
        struct StubChildSpawner;
        impl crate::process_manager::ProcessSpawner for StubChildSpawner {
            fn spawn_child(
                &self,
                _request: &crate::process_manager::ProcessSpawnRequest<'_>,
                shared: alloc::sync::Arc<crate::process_manager::ChildExitShared>,
            ) -> Result<crate::process_manager::SpawnedProcessInfo, crate::HostError> {
                shared.exit_code.store(7, Ordering::Release);
                let _ = LinuxNtSyncDevice::set_event_raw_fd(shared.done_event_fd);
                Ok(crate::process_manager::SpawnedProcessInfo { child_pid: 42424 })
            }
        }

        static SPAWNER: StubChildSpawner = StubChildSpawner;
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = make_test_state_for_sibling();
        state.process_manager.set_spawner(Some(&SPAWNER));
        let req = crate::process_manager::ProcessSpawnRequest {
            executable_host_path: b"/bin/true",
            command_line_utf8: "true",
            current_dir_host_path: None,
            ntsync_device_fd: None,
            inherited_handles: &[],
        };
        let Ok((proc_id, pid)) = state.process_manager.spawn_child_with_refs(&mut state.ntsync, &req, 1)
        else {
            panic!("spawn_child_with_refs failed");
        };
        assert_eq!(pid, 42424);
        let Some(h_proc) = state.handles.insert(HandleEntry::ChildProcess(proc_id)) else {
            panic!("handle insert failed");
        };
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut h_dup = 0u64;
        assert_eq!(
            win64_duplicate_handle(
                Handle::CURRENT_PROCESS.0,
                h_proc.0,
                Handle::CURRENT_PROCESS.0,
                &mut h_dup,
                0,
                0,
                2, // DUPLICATE_SAME_ACCESS
            ),
            1,
            "DuplicateHandle must succeed for ChildProcess handles (needed by MojoSendInvitation)"
        );
        assert_ne!(h_dup, 0);
        assert_ne!(h_dup, h_proc.0);

        // Tutup handle asli; handle duplikat wajib tetap menunjuk ke PID yang sama.
        assert_eq!(win64_close_handle(h_proc.0), 1);
        let dup_pid = with_runtime(|st| match st.handles.get(Handle(h_dup)) {
            Some(HandleEntry::ChildProcess(id)) => st.process_manager.pid_for(id),
            _ => None,
        })
        .flatten();
        assert_eq!(dup_pid, Some(42424));
        assert_eq!(win64_close_handle(h_dup), 1);
    }

    #[test]
    fn virtual_free_decommit_zeroes_pages_before_recommit() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let base = win64_virtual_alloc(core::ptr::null_mut(), 0x2000, MEM_RESERVE, PAGE_NOACCESS);
        assert!(!base.is_null());
        let committed = win64_virtual_alloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(committed, base);
        // SAFETY: `committed` baru di-commit RW sepanjang 4 KiB.
        unsafe {
            core::ptr::write_bytes(committed, 0x5A, 0x1000);
        }
        assert_eq!(win64_virtual_free(base, 0x1000, MEM_DECOMMIT), 1);
        let recommitted = win64_virtual_alloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(recommitted, base);
        // SAFETY: `recommitted` baru di-commit ulang RW sepanjang 4 KiB.
        let bytes = unsafe { core::slice::from_raw_parts(recommitted, 0x1000) };
        assert!(
            bytes.iter().all(|&b| b == 0),
            "MEM_DECOMMIT + re-MEM_COMMIT must zero-fill physical pages (PartitionAlloc invariant)"
        );
        assert_eq!(win64_virtual_free(base, 0, MEM_RELEASE), 1);
    }

    #[test]
    fn win64_virtual_query_free_region_advances_and_stops_at_user_max() {
        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = ActiveRuntimeGuard::install(&lock);

        let mut mbi = MemoryBasicInformation {
            base_address: 0,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            padding0: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            memory_type: 0,
            padding1: 0,
        };
        let len = u64::try_from(core::mem::size_of::<MemoryBasicInformation>()).unwrap_or(48);
        // Alamat 0x1_0000 biasanya MEM_FREE; VirtualQuery wajib mengembalikan region_size > 0.
        let rc = win64_virtual_query(core::ptr::with_exposed_provenance(0x1_0000), &mut mbi, len);
        assert_eq!(rc, len);
        assert!(
            mbi.region_size >= 0x1000,
            "VirtualQuery must never return region_size == 0 (causes infinite address-space walk)"
        );

        // Di atas batas maksimum ruang pengguna Win64 (0x7FFF_FFFF_0000), VirtualQuery wajib mengembalikan 0.
        let top_rc = win64_virtual_query(
            core::ptr::with_exposed_provenance(0x0000_7FFF_FFFF_0000),
            &mut mbi,
            len,
        );
        assert_eq!(top_rc, 0);
    }
}
