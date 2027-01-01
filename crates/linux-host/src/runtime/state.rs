// Copyright (c) budicuy by dolphin developer 2026
//! State runtime global proses, pool heap terpisah, error/TLS per-thread, dan filter trace.

extern crate alloc;

use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use portable_executable::SymbolLookup;
use smallvec::SmallVec;
use windows_runtime::core::diagnostics::format_symbol_call;
use windows_runtime::core::handle_table::{ConsoleStreamKind, HandleEntry, HandleTable};
use windows_runtime::core::nt_types::{Handle, ModuleHandle};
use windows_runtime::core::trace_filter::{LoaderTraceMode, TraceFilter};
use windows_runtime::core::virtual_memory::VirtualMemoryTracker;
use windows_runtime::sync::ntsync::NtSyncBackend;

use crate::runtime::module_loader::ModuleLoader;
use crate::win32::msvcrt::CrtFile;
use crate::platform::allocator::MmapAllocator;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::platform::seh_host::VectoredHandlerTable;
use crate::platform::syscall::{FileDescriptor, sys_close, sys_munmap, sys_write};
use crate::platform::trap_thunk::TrapTable;
use crate::runtime::image_loader::SymbolTraceMode;
use crate::runtime::process_heap::ProcessHeapPool;
use crate::runtime::sync_primitives::FutexLock;
use crate::runtime::thread::{FlsCallbackFn, ThreadContext};
use crate::runtime::thread::{ThreadControlBlock, ThreadManager};

/// Serializes unit tests that install global `ACTIVE_RUNTIME` or assert closed FD numbers.
#[cfg(test)]
pub(crate) static ACTIVE_RUNTIME_TEST_LOCK: FutexLock<()> = FutexLock::new(());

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

pub(crate) struct ProcessFlsTable {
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

    pub(crate) fn alloc(&mut self, callback: FlsCallbackFn) -> Option<(u32, u32)> {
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

    pub(crate) fn get_allocated(&self, index: u32) -> Option<(u32, FlsCallbackFn)> {
        let idx = usize::try_from(index).ok()?;
        let entry = self.entries.get(idx)?;
        if !entry.allocated {
            return None;
        }
        Some((entry.generation, entry.callback))
    }

    pub(crate) fn free(&mut self, index: u32) -> Option<(u32, FlsCallbackFn)> {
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
    pub(crate) trap_table: TrapTable,
    pub(crate) module_loader: ModuleLoader,
    pub(crate) main_module: ModuleHandle,
    pub(crate) peb_image_base: u64,
    pub(crate) main_thread_tls_array_ptr: u64,
    pub(crate) propagated_tls_blocks: SmallVec<[(NonNull<u8>, usize); 32]>,
    pub(crate) trace_mode: SymbolTraceMode,
    pub(crate) thread_spawner: Option<&'static dyn crate::runtime::thread::ThreadSpawner>,
    pub(crate) service_table: windows_runtime::sync::service_table::ServiceTable,
    pub(crate) device_namespace: windows_runtime::sync::device_namespace::DeviceNamespace,
    pub(crate) iocp_table: crate::win32::kernel32::IocpTable,
    pub(crate) driver_mode: windows_runtime::core::compat_config::DriverMode,
    pub(crate) process_manager: crate::runtime::process_manager::ProcessManager,
    pub(crate) virtual_memory: VirtualMemoryTracker,
    pub(crate) thread_manager: ThreadManager,
    pub(crate) vectored_handlers: VectoredHandlerTable,
    pub(crate) fls_table: ProcessFlsTable,
    pub(crate) crt_files: SmallVec<[NonNull<CrtFile>; 16]>,
    pub(crate) allocator: MmapAllocator,
}

pub(crate) struct CloseOutcome {
    pub(crate) ok: i32,
    pub(crate) thread_ref: Option<NonNull<ThreadControlBlock>>,
    pub(crate) pipe_ref: Option<windows_runtime::core::nt_types::NamedPipeId>,
    pub(crate) job_ref: Option<windows_runtime::core::nt_types::JobObjectId>,
    pub(crate) timer_stop: Option<crate::win32::kernel32::WaitableTimerStop>,
}

impl CloseOutcome {
    pub(crate) const fn simple(ok: i32) -> Self {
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
            iocp_table: crate::win32::kernel32::IocpTable::new(),
            driver_mode: windows_runtime::core::compat_config::DriverMode::Safe,
            process_manager: crate::runtime::process_manager::ProcessManager::new(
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
        spawner: Option<&'static dyn crate::runtime::thread::ThreadSpawner>,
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
        if crate::win32::advapi32::token_crypto::is_token_handle(handle.0) {
            return CloseOutcome::simple(i32::from(crate::win32::advapi32::token_crypto::close_token_handle(
                handle.0,
            )));
        }
        let Some(entry) = self.handles.remove(handle) else {
            return CloseOutcome::simple(0);
        };
        match entry {
            HandleEntry::ConsoleStream(_)
            | HandleEntry::RemoteProcess(_)
            | HandleEntry::RegistryKey(_) => CloseOutcome::simple(1),
            HandleEntry::SharedEvent(id)
            | HandleEntry::SharedMutex(id)
            | HandleEntry::SharedSemaphore(id) => {
                crate::ipc::shared_sync::close_shared_sync(id);
                CloseOutcome::simple(1)
            }
            HandleEntry::NtSyncEvent(id) => {
                let timer_stop =
                    crate::win32::kernel32::evict_waitable_timer_for_handle(handle.0, id);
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
                crate::runtime::thread::suspend::clear_cached_handle(handle.0);
                CloseOutcome {
                    ok: 1,
                    thread_ref: self.thread_manager.get(thread_obj_id),
                    pipe_ref: None,
                    job_ref: None,
                    timer_stop: None,
                }
            }
            HandleEntry::File(raw_fd) => {
                crate::win32::kernel32::clear_iocp_assoc(handle.0);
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
                crate::win32::kernel32::release_find_or_snap_session(fid.0);
                CloseOutcome::simple(1)
            }
            HandleEntry::FileMapping(mid) => {
                crate::win32::kernel32::release_file_mapping(mid.0);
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
                    crate::win32::kernel32::release_find_or_snap_session(fid.0);
                }
                HandleEntry::FileMapping(mid) => {
                    crate::win32::kernel32::release_file_mapping(mid.0);
                }
                HandleEntry::ConsoleStream(_) => {}
                HandleEntry::VirtualDevice(dev_id) => {
                    self.device_namespace.close(dev_id);
                }
                HandleEntry::IoCompletionPort(iocp_id) => {
                    self.iocp_table.close_port(iocp_id, &mut self.ntsync);
                }
                HandleEntry::SharedEvent(id)
                | HandleEntry::SharedMutex(id)
                | HandleEntry::SharedSemaphore(id) => {
                    crate::ipc::shared_sync::close_shared_sync(id);
                }
                HandleEntry::NamedPipe(_)
                | HandleEntry::JobObject(_)
                | HandleEntry::RemoteProcess(_)
                | HandleEntry::RegistryKey(_) => {}
            }
        }
        // Batalkan timer, named pipe, & socket reactor milik runtime ini lalu tunggu seluruh worker keluar.
        crate::win32::kernel32::cancel_all_timers();
        crate::ipc::named_pipe::cancel_named_pipes_for_device(self.ntsync.device_fd());
        crate::win32::ws2_32::shutdown_socket_reactors_for_device(self.ntsync.device_fd());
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
// TID pemilik aktif `ACTIVE_RUNTIME` (`0` = bebas, bit 31 = ada waiter yang tidur di futex).
// Diset dan dibersihkan secara atomik bersama penguncian agar `SIGUSR2` `SuspendThread`
// tidak pernah menghentikan thread di tengah `RuntimeState` lock (menghindari deadlock dengan
// `VirtualQuery`/`VirtualAlloc`/dll. dari thread lain, mis. Chromium stack sampler).
const RUNTIME_LOCK_CONTENDED: u32 = 0x8000_0000;
const RUNTIME_LOCK_TID_MASK: u32 = 0x7FFF_FFFF;
static ACTIVE_RUNTIME_OWNER_STATE: AtomicU32 = AtomicU32::new(0);

/// is_tid_holding_runtime_lock - Mengecek secara async-signal-safe apakah `tid` memegang `ACTIVE_RUNTIME`.
pub(crate) fn is_tid_holding_runtime_lock(tid: u32) -> bool {
    tid != 0 && (ACTIVE_RUNTIME_OWNER_STATE.load(Ordering::Acquire) & RUNTIME_LOCK_TID_MASK) == tid
}

struct RuntimeOwnerGuard;

impl RuntimeOwnerGuard {
    fn lock() -> Self {
        let fast = crate::runtime::thread::ThreadContext::fast_current_tid();
        let tid = (if fast != 0 {
            fast
        } else {
            crate::platform::syscall::sys_gettid()
        }) & RUNTIME_LOCK_TID_MASK;
        if tid == 0 {
            return Self;
        }
        if ACTIVE_RUNTIME_OWNER_STATE
            .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Self;
        }
        loop {
            let cur = ACTIVE_RUNTIME_OWNER_STATE.load(Ordering::Relaxed);
            if cur == 0 {
                // Selalu set `RUNTIME_LOCK_CONTENDED` saat akuisisi dari jalur lambat agar
                // waiter lain yang masih tidur di futex pasti dibangunkan saat `drop()`.
                if ACTIVE_RUNTIME_OWNER_STATE
                    .compare_exchange_weak(
                        0,
                        tid | RUNTIME_LOCK_CONTENDED,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return Self;
                }
                continue;
            }
            let contended = cur | RUNTIME_LOCK_CONTENDED;
            if cur != contended
                && ACTIVE_RUNTIME_OWNER_STATE
                    .compare_exchange_weak(cur, contended, Ordering::Acquire, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            let _ = crate::platform::syscall::sys_futex_wait(
                &ACTIVE_RUNTIME_OWNER_STATE,
                contended,
                None,
            );
        }
    }
}

impl Drop for RuntimeOwnerGuard {
    fn drop(&mut self) {
        let prev = ACTIVE_RUNTIME_OWNER_STATE.swap(0, Ordering::Release);
        if (prev & RUNTIME_LOCK_CONTENDED) != 0 {
            let _ = crate::platform::syscall::sys_futex_wake(&ACTIVE_RUNTIME_OWNER_STATE, 1);
        }
    }
}
// Pool heap proses dipisahkan dari kunci `ACTIVE_RUNTIME` agar `HeapAlloc`/`HeapFree`/`malloc`/`free`
// tidak pernah memblokir handle table, NTSync, atau I/O streaming aset lintas thread.
static ACTIVE_PROCESS_HEAP: AtomicPtr<FutexLock<ProcessHeapPool>> =
    AtomicPtr::new(core::ptr::null_mut());
static ACTIVE_EXEC_HEAP: AtomicPtr<FutexLock<ProcessHeapPool>> =
    AtomicPtr::new(core::ptr::null_mut());
pub(crate) static TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
// Indeks TLS (`TlsAlloc`/`TlsFree`) bersifat proses-wide di Windows (64 inline + 1024 ekspansi = 1088).
pub(crate) const TLS_BITMAP_WORDS: usize = 17;
pub(crate) const TLS_TOTAL_SLOTS: usize = 1088;
pub(crate) static PROCESS_TLS_ALLOCATED_MASK: [AtomicU64; TLS_BITMAP_WORDS] =
    [const { AtomicU64::new(0) }; TLS_BITMAP_WORDS];
// Generasi per-slot mencegah nilai basi terlihat oleh worker thread setelah `TlsFree` + `TlsAlloc`.
pub(crate) static PROCESS_TLS_GENERATIONS: [AtomicU32; TLS_TOTAL_SLOTS] =
    [const { AtomicU32::new(0) }; TLS_TOTAL_SLOTS];

/// ActiveRuntimeGuard - Guard RAII yang menjaga `ACTIVE_RUNTIME` dan `ACTIVE_PROCESS_HEAP` selalu bersih saat keluar.
pub struct ActiveRuntimeGuard {
    heap_box: *mut FutexLock<ProcessHeapPool>,
    exec_heap_box: *mut FutexLock<ProcessHeapPool>,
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
        for word in &PROCESS_TLS_ALLOCATED_MASK {
            word.store(0, Ordering::Release);
        }
        let heap_box = Box::into_raw(Box::new(FutexLock::new(ProcessHeapPool::new())));
        let exec_heap_box =
            Box::into_raw(Box::new(FutexLock::new(ProcessHeapPool::new_executable())));
        ACTIVE_PROCESS_HEAP.store(heap_box, Ordering::Release);
        ACTIVE_EXEC_HEAP.store(exec_heap_box, Ordering::Release);
        ACTIVE_RUNTIME.store(
            core::ptr::from_ref(state).cast_mut(),
            Ordering::Release,
        );
        Self {
            heap_box,
            exec_heap_box,
        }
    }
}

impl Drop for ActiveRuntimeGuard {
    fn drop(&mut self) {
        TRACE_ENABLED.store(false, Ordering::Release);
        for word in &PROCESS_TLS_ALLOCATED_MASK {
            word.store(0, Ordering::Release);
        }
        ACTIVE_RUNTIME.store(core::ptr::null_mut(), Ordering::Release);
        ACTIVE_PROCESS_HEAP.store(core::ptr::null_mut(), Ordering::Release);
        ACTIVE_EXEC_HEAP.store(core::ptr::null_mut(), Ordering::Release);
        if !self.heap_box.is_null() {
            // SAFETY: `self.heap_box` dialokasikan via `Box::into_raw` di `install` dan sudah dilepas dari `ACTIVE_PROCESS_HEAP`.
            unsafe { drop(Box::from_raw(self.heap_box)) };
            self.heap_box = core::ptr::null_mut();
        }
        if !self.exec_heap_box.is_null() {
            // SAFETY: `self.exec_heap_box` dialokasikan via `Box::into_raw` di `install` dan sudah dilepas dari `ACTIVE_EXEC_HEAP`.
            unsafe { drop(Box::from_raw(self.exec_heap_box)) };
            self.exec_heap_box = core::ptr::null_mut();
        }
    }
}

pub(crate) fn with_active_heap<R>(f: impl FnOnce(&mut ProcessHeapPool) -> R) -> Option<R> {
    let ptr = ACTIVE_PROCESS_HEAP.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_PROCESS_HEAP` menunjuk `FutexLock<ProcessHeapPool>` hidup selama `ActiveRuntimeGuard` aktif.
    let lock = unsafe { &*ptr };
    let mut guard = lock.lock();
    Some(f(&mut guard))
}

pub(crate) fn with_active_exec_heap<R>(f: impl FnOnce(&mut ProcessHeapPool) -> R) -> Option<R> {
    let ptr = ACTIVE_EXEC_HEAP.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_EXEC_HEAP` menunjuk `FutexLock<ProcessHeapPool>` hidup selama `ActiveRuntimeGuard` aktif.
    let lock = unsafe { &*ptr };
    let mut guard = lock.lock();
    Some(f(&mut guard))
}

pub(crate) fn active_exec_heap_alloc(size: usize, zero_init: bool) -> *mut u8 {
    let alloc_size = size.max(1);
    if !ProcessHeapPool::is_slab_size(alloc_size) {
        if ACTIVE_EXEC_HEAP.load(Ordering::Acquire).is_null() {
            return core::ptr::null_mut();
        }
        let Some((hdr, payload)) = ProcessHeapPool::alloc_large_detached_with_exec(alloc_size, true) else {
            return core::ptr::null_mut();
        };
        let linked = with_active_exec_heap(|pool| {
            // SAFETY: `hdr` unik dan baru dialokasikan oleh `alloc_large_detached_with_exec`.
            unsafe { pool.attach_large(hdr) };
        })
        .is_some();
        if linked {
            return payload.as_ptr();
        }
        let mut temp = ProcessHeapPool::new_executable();
        // SAFETY: Bersihkan pemetaan jika runtime sudah shutdown sebelum ditautkan.
        unsafe {
            temp.attach_large(hdr);
        }
        return core::ptr::null_mut();
    }
    with_active_exec_heap(|pool| pool.alloc(alloc_size, zero_init))
        .flatten()
        .map_or(core::ptr::null_mut(), NonNull::as_ptr)
}

pub(crate) unsafe fn active_exec_heap_free(mem: *mut u8) -> bool {
    if mem.is_null() {
        return true;
    }
    let Some((ok, pending_unmap)) = with_active_exec_heap(|pool| {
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

pub(crate) unsafe fn active_exec_heap_realloc(mem: *mut u8, new_size: usize, zero_new: bool) -> *mut u8 {
    if mem.is_null() {
        return active_exec_heap_alloc(new_size, zero_new);
    }
    let target_size = new_size.max(1);
    let in_place = with_active_exec_heap(|pool| {
        // SAFETY: Pemanggil menjamin `mem` valid milik exec pool aktif.
        let old_size = unsafe { pool.size(mem) }?;
        if ProcessHeapPool::is_slab_size(target_size) && ProcessHeapPool::is_slab_size(old_size) {
            // SAFETY: Kedua ukuran di dalam slab exec pool.
            return Some(Ok(unsafe { pool.realloc(mem, target_size, zero_new) }));
        }
        Some(Err(old_size))
    })
    .flatten();
    match in_place {
        Some(Ok(ptr)) => ptr.map_or(core::ptr::null_mut(), NonNull::as_ptr),
        Some(Err(old_size)) => {
            let new_ptr = active_exec_heap_alloc(target_size, zero_new);
            if new_ptr.is_null() {
                return core::ptr::null_mut();
            }
            let copy_len = old_size.min(target_size);
            // SAFETY: `mem` valid sepanjang `old_size` dan `new_ptr` valid sepanjang `target_size`.
            unsafe {
                core::ptr::copy_nonoverlapping(mem, new_ptr, copy_len);
                let _ = active_exec_heap_free(mem);
            }
            new_ptr
        }
        None => core::ptr::null_mut(),
    }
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
    let _owner = RuntimeOwnerGuard::lock();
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

pub(crate) fn with_current_thread<R>(f: impl FnOnce(&mut ThreadContext) -> R) -> Option<R> {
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

pub(crate) fn get_current_last_error() -> u32 {
    with_current_thread(|ctx| ctx.get_last_error()).unwrap_or(0)
}

pub(crate) fn set_current_last_nt_status(status: u32) {
    let _ = with_current_thread(|ctx| ctx.set_last_nt_status(status));
}

pub(crate) fn get_current_last_nt_status() -> u32 {
    with_current_thread(|ctx| ctx.get_last_nt_status()).unwrap_or(0)
}

static TRACE_ALL: AtomicBool = AtomicBool::new(false);
pub(crate) static LOADER_TRACE_ENABLED: AtomicBool = AtomicBool::new(false);
static TRACE_MODULE_CSV_LEN: AtomicUsize = AtomicUsize::new(0);
static TRACE_MODULE_CSV: [AtomicU8; 256] = [const { AtomicU8::new(0) }; 256];

/// install_loader_trace_mode - Mengaktifkan atau mematikan log `[LOAD-MISS]`/`[PROC-MISS]`.
pub(crate) fn install_loader_trace_mode(mode: LoaderTraceMode) {
    LOADER_TRACE_ENABLED.store(mode.is_enabled(), Ordering::Release);
}

pub(crate) fn loader_trace_enabled() -> bool {
    LOADER_TRACE_ENABLED.load(Ordering::Relaxed)
}

pub(crate) fn format_load_miss(writer: &mut StackWriter, name: &str) -> core::fmt::Result {
    use core::fmt::Write as _;
    writeln!(writer, "[LOAD-MISS] LoadLibrary(\"{name}\")")
}

pub(crate) fn format_proc_miss(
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

pub(crate) fn emit_load_miss(name: &str) {
    if !loader_trace_enabled() {
        return;
    }
    let mut writer = StackWriter::new();
    if format_load_miss(&mut writer, name).is_ok() {
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, writer.as_bytes());
    }
}

pub(crate) fn emit_proc_miss(module_handle: ModuleHandle, lookup: SymbolLookup<'_>) {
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

/// trace_hot_call - Jalur cepat tracing untuk primitif ultra-panas yang tidak dicatat ke `call_ring`.
///
/// Ketika `TRACE_ENABLED` bernilai `false`, fungsi ini langsung kembali lewat satu load atomik `Relaxed`
/// tanpa membaca `rdgsbase` ataupun menjalankan pencocokan nama string.
#[inline]
pub fn trace_hot_call(library: &str, name: &str, result_hex: u64) {
    if !TRACE_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    trace_named_call(library, name, result_hex);
}

pub(crate) fn trace_call(_state: &RuntimeState, name: &str, result_hex: u64) {
    trace_named_call("kernel32.dll", name, result_hex);
}

pub(crate) fn console_output_fd(handle: Handle) -> Option<FileDescriptor> {
    match HandleTable::is_pseudo_console_handle(handle)? {
        ConsoleStreamKind::StandardOutput => Some(FileDescriptor::STANDARD_OUTPUT),
        ConsoleStreamKind::StandardError => Some(FileDescriptor::STANDARD_ERROR),
        ConsoleStreamKind::StandardInput => None,
    }
}

pub(crate) fn writable_fd(state: &RuntimeState, handle: Handle) -> Option<FileDescriptor> {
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

pub(crate) fn readable_fd(state: &RuntimeState, handle: Handle) -> Option<FileDescriptor> {
    if HandleTable::is_pseudo_console_handle(handle) == Some(ConsoleStreamKind::StandardInput) {
        return Some(FileDescriptor::STANDARD_INPUT);
    }
    match state.handles.get(handle)? {
        HandleEntry::File(raw_fd) => Some(FileDescriptor::from_raw(raw_fd.0)),
        _ => None,
    }
}


pub(crate) fn set_last_error_code_inner(code: u32) {
    set_current_last_error(code);
}
