// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen thread OS nyata berbasis Linux `clone`, stack guard-paged, dan `CLONE_CHILD_CLEARTID`.

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use smallvec::SmallVec;
use windows_runtime::core::nt_types::{ThreadId, ThreadObjectId};
use windows_runtime::sync::ntsync::NtSyncObjectId;

use crate::HostError;
use crate::platform::allocator::MmapAllocator;
use crate::runtime::module_loader::{
    DllCallReason, PendingModuleCallback, StaticTlsTemplate, execute_pending_callbacks,
};
use crate::platform::syscall::{
    CLONE_CHILD_CLEARTID, CLONE_FILES, CLONE_FS, CLONE_PARENT_SETTID, CLONE_SIGHAND,
    CLONE_SYSVSEM, CLONE_THREAD, CLONE_VM, MAP_ANONYMOUS, MAP_PRIVATE, PROT_NONE, PROT_READ,
    PROT_WRITE, sys_clone_thread, sys_close, sys_futex_wait_cleartid, sys_gettid, sys_mmap,
    sys_mprotect, sys_munmap,
};
use crate::thread_context::ThreadContext;

const PAGE_SIZE: usize = 4096;
const DEFAULT_STACK_SIZE: usize = 1024 * 1024;

/// Nilai `GetExitCodeThread` ketika thread masih berjalan (`STILL_ACTIVE`).
pub const STILL_ACTIVE: u32 = 259;

/// Signature entry point thread Win64 (`LPTHREAD_START_ROUTINE`).
pub type GuestThreadStart = extern "win64" fn(*mut u8) -> u32;
/// Penyedia snapshot callback `THREAD_ATTACH`/`THREAD_DETACH` dari shared runtime.
pub type ThreadCallbackProvider = fn(DllCallReason) -> SmallVec<[PendingModuleCallback; 16]>;
/// Hook keluar thread aktif yang membersihkan `TEB`/`FLS`/`done_event` lalu memanggil `sys_exit_thread`.
pub type ThreadExitHook = extern "C" fn(u32) -> !;

/// Signature callback join OS untuk thread eksternal (`pthread_join`).
pub type ThreadJoinFn = unsafe extern "C" fn(*mut u8);

/// SpawnedThreadHandle - Pasangan handle OS dan fungsi join opsional.
#[derive(Clone, Copy, Debug)]
pub struct SpawnedThreadHandle {
    /// Handle thread milik backend OS (mis. `pthread_t` ter-cast).
    pub os_handle: *mut u8,
    /// Fungsi join opsional yang dipanggil tepat sekali sebelum resource dilepas.
    pub join_fn: Option<ThreadJoinFn>,
}

/// ThreadLaunchRequest - Seluruh parameter pembuatan thread guest lintas backend OS.
pub struct ThreadLaunchRequest {
    /// Identifikator slot internal `ThreadManager`.
    pub id: ThreadObjectId,
    /// Event manual-reset `/dev/ntsync` penanda selesai thread.
    pub done_event: NtSyncObjectId,
    /// Alamat basis executable utama.
    pub peb_image_base: u64,
    /// Snapshot seluruh template Static TLS modul aktif.
    pub tls_templates: Vec<StaticTlsTemplate>,
    /// Ukuran stack yang diminta (`0` memakai default `1 MiB`).
    pub stack_size_bytes: usize,
    /// Entry point `LPTHREAD_START_ROUTINE`.
    pub start_routine: GuestThreadStart,
    /// Argumen pointer mentah ke `start_routine`.
    pub parameter: *mut u8,
    /// Penyedia snapshot callback `THREAD_ATTACH`/`THREAD_DETACH`.
    pub callbacks_provider: ThreadCallbackProvider,
    /// Hook pembersihan dan keluar thread.
    pub exit_hook: ThreadExitHook,
}

/// ThreadSpawner - Trait pluggable pembuat thread OS (`clone()` vs `pthread_create`).
pub trait ThreadSpawner: Send + Sync {
    /// spawn - Membuat thread OS baru dan memasang `ThreadContext` + TLS.
    ///
    /// # Parameters
    /// - `request`: Spesifikasi thread guest.
    ///
    /// # Returns
    /// Pasangan `(NonNull<ThreadControlBlock>, ThreadId)` dengan `ref_count == 2`.
    ///
    /// # Errors
    /// Mengembalikan `HostError` bila pembuatan stack, TLS, atau thread OS gagal.
    fn spawn(
        &self,
        request: ThreadLaunchRequest,
    ) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError>;

    /// exit_current_thread - Mengakhiri thread OS aktif setelah state guest dibersihkan.
    ///
    /// # Parameters
    /// - `code`: Exit code 32-bit thread Win64.
    fn exit_current_thread(&self, code: u32) -> !;
}

/// RawCloneSpawner - Implementasi default berbasis raw Linux `clone()` tanpa `libc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawCloneSpawner;

/// Instance statis `RawCloneSpawner` untuk runner statis `#![no_std]`.
pub static RAW_CLONE_SPAWNER: RawCloneSpawner = RawCloneSpawner;

impl ThreadSpawner for RawCloneSpawner {
    fn spawn(
        &self,
        request: ThreadLaunchRequest,
    ) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError> {
        spawn_guest_thread(
            request.id,
            request.done_event,
            request.peb_image_base,
            request.tls_templates,
            request.stack_size_bytes,
            request.start_routine,
            request.parameter,
            request.callbacks_provider,
            request.exit_hook,
        )
    }

    fn exit_current_thread(&self, _code: u32) -> ! {
        crate::platform::syscall::sys_exit_thread(0);
    }
}

/// ThreadControlBlock - Metadata bersama ref-counted untuk satu thread guest.
pub struct ThreadControlBlock {
    id: ThreadObjectId,
    tid: AtomicU32,
    exit_code: AtomicU32,
    done_event: NtSyncObjectId,
    child_tid_futex: AtomicU32,
    stack_base: Option<NonNull<u8>>,
    stack_total_len: Option<NonZeroUsize>,
    stack_range_low: AtomicU64,
    stack_range_high: AtomicU64,
    join_handle: AtomicPtr<u8>,
    join_fn_addr: AtomicUsize,
    tls_array_ptr: AtomicU64,
    ref_count: AtomicU32,
    has_exited: AtomicBool,
}

impl ThreadControlBlock {
    /// id - Mengembalikan `ThreadObjectId` internal.
    ///
    /// # Returns
    /// `ThreadObjectId` milik control block ini.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn id(&self) -> ThreadObjectId {
        self.id
    }

    /// set_tls_array_ptr - Mencatat alamat array `gs:[0x58]` thread ini untuk propagasi TLS dinamis.
    ///
    /// # Parameters
    /// - `ptr`: Alamat tabel `static_tls_array_mapping` dari `ThreadContext`.
    ///
    /// # Context
    /// Dipanggil saat thread dibuat sebelum dijalankan atau sebelum `LoadLibrary` mempropagasi slot baru.
    pub fn set_tls_array_ptr(&self, ptr: u64) {
        self.tls_array_ptr.store(ptr, Ordering::Release);
    }

    /// clear_tls_array_ptr - Menghapus alamat array `gs:[0x58]` sebelum `ThreadContext` di-drop.
    ///
    /// # Context
    /// Dipanggil di dalam lock runtime agar propagasi TLS lintas thread tidak pernah menyentuh halaman yang sudah di-unmap.
    pub fn clear_tls_array_ptr(&self) {
        self.tls_array_ptr.store(0, Ordering::Release);
    }

    /// static_tls_array_ptr - Mengembalikan alamat array `gs:[0x58]` aktif, atau `0` bila sudah dilepas.
    pub fn static_tls_array_ptr(&self) -> u64 {
        self.tls_array_ptr.load(Ordering::Acquire)
    }

    /// set_stack_range - Mencatat rentang alamat stack aktif `[low, high)` untuk `VirtualQuery`.
    ///
    /// # Parameters
    /// - `low`: Batas bawah stack thread (`TEB.StackLimit`).
    /// - `high`: Batas atas stack thread (`TEB.StackBase`).
    pub fn set_stack_range(&self, low: u64, high: u64) {
        self.stack_range_low.store(low, Ordering::Release);
        self.stack_range_high.store(high, Ordering::Release);
    }

    /// stack_range - Mengembalikan rentang stack thread `(low, high)` yang terakhir dicatat.
    pub fn stack_range(&self) -> (u64, u64) {
        (
            self.stack_range_low.load(Ordering::Acquire),
            self.stack_range_high.load(Ordering::Acquire),
        )
    }

    /// done_event - Mengembalikan event manual-reset `/dev/ntsync` penanda selesai thread.
    ///
    /// # Returns
    /// `NtSyncObjectId` milik event selesai.
    ///
    /// # Context
    /// Dipakai `WaitForSingleObject` dan `WaitForMultipleObjects` pada handle thread.
    pub fn done_event(&self) -> NtSyncObjectId {
        self.done_event
    }

    /// thread_id - Mengembalikan `ThreadId` Linux/Win32 thread target.
    ///
    /// # Returns
    /// `ThreadId` aktif.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn thread_id(&self) -> ThreadId {
        ThreadId(self.tid.load(Ordering::Acquire))
    }

    /// set_thread_id - Memperbarui `ThreadId` setelah thread child mulai berjalan.
    ///
    /// # Parameters
    /// - `tid`: Thread ID hasil `sys_gettid()`.
    ///
    /// # Context
    /// Dipanggil dari thread child sebelum mengeksekusi callback atau `start_routine`.
    pub fn set_thread_id(&self, tid: ThreadId) {
        self.tid.store(tid.0, Ordering::Release);
    }

    /// exit_code - Membaca exit code thread atau `STILL_ACTIVE` bila belum selesai.
    ///
    /// # Returns
    /// Exit code 32-bit atau `STILL_ACTIVE` (`259`).
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn exit_code(&self) -> u32 {
        if self.has_exited.load(Ordering::Acquire) {
            self.exit_code.load(Ordering::Acquire)
        } else {
            STILL_ACTIVE
        }
    }

    /// mark_exited - Menyimpan exit code akhir thread sebelum `done_event` di-signal.
    ///
    /// # Parameters
    /// - `code`: Exit code Win32 thread.
    ///
    /// # Context
    /// Wajib dipanggil tepat sebelum `LinuxNtSyncDevice::set_event_raw(done_event)`.
    pub fn mark_exited(&self, code: u32) {
        self.exit_code.store(code, Ordering::Release);
        self.has_exited.store(true, Ordering::Release);
    }

    /// retain - Menaikkan referensi `ThreadControlBlock` secara atomik (mis. `DuplicateHandle`).
    ///
    /// # Context
    /// Menjamin stack dan metadata thread tetap hidup selama masih ada pemegang referensi.
    pub fn retain(&self) {
        self.ref_count.fetch_add(1, Ordering::AcqRel);
    }

    /// is_exited - Mengembalikan apakah thread sudah memasuki jalur exit.
    ///
    /// # Returns
    /// `true` bila `mark_exited` sudah dipanggil.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn is_exited(&self) -> bool {
        self.has_exited.load(Ordering::Acquire)
    }

    /// new_for_external - Membuat `ThreadControlBlock` untuk backend OS pemilik stack (mis. `pthread`).
    ///
    /// # Parameters
    /// - `id`: `ThreadObjectId` baru dari `ThreadManager::allocate_id`.
    /// - `done_event`: Event `/dev/ntsync` manual-reset penanda selesai.
    ///
    /// # Returns
    /// Pointer unik `NonNull<ThreadControlBlock>` dengan `ref_count == 2`.
    ///
    /// # Errors
    /// Mengembalikan `HostError::IoError` bila alokasi gagal.
    pub fn new_for_external(
        id: ThreadObjectId,
        done_event: NtSyncObjectId,
    ) -> Result<NonNull<Self>, HostError> {
        let allocator = MmapAllocator::new();
        let cb_layout = Layout::new::<Self>()
            .align_to(16)
            .map_err(|_| HostError::IoError("invalid ThreadControlBlock layout"))?;
        // SAFETY: `cb_layout` valid dan non-nol.
        let cb_raw = unsafe { allocator.alloc(cb_layout) };
        let Some(control_block) = NonNull::new(cb_raw.cast::<Self>()) else {
            return Err(HostError::IoError("failed to allocate ThreadControlBlock"));
        };
        // SAFETY: `control_block` baru dialokasikan dan unik.
        unsafe {
            control_block.as_ptr().write(Self {
                id,
                tid: AtomicU32::new(0),
                exit_code: AtomicU32::new(STILL_ACTIVE),
                done_event,
                child_tid_futex: AtomicU32::new(0),
                stack_base: None,
                stack_total_len: None,
                stack_range_low: AtomicU64::new(0),
                stack_range_high: AtomicU64::new(0),
                join_handle: AtomicPtr::new(core::ptr::null_mut()),
                join_fn_addr: AtomicUsize::new(0),
                tls_array_ptr: AtomicU64::new(0),
                ref_count: AtomicU32::new(2),
                has_exited: AtomicBool::new(false),
            });
        }
        Ok(control_block)
    }

    /// new_for_main_thread - Membuat `ThreadControlBlock` untuk main thread proses OS.
    ///
    /// # Parameters
    /// - `id`: `ThreadObjectId` dari `ThreadManager::allocate_id`.
    /// - `done_event`: Event `/dev/ntsync` manual-reset penanda selesai.
    /// - `tid`: `ThreadId` milik main thread aktif.
    /// - `stack_low`: Batas bawah stack main thread.
    /// - `stack_high`: Batas atas stack main thread.
    ///
    /// # Returns
    /// `NonNull<ThreadControlBlock>` dengan `ref_count == 1` (dimiliki oleh `ThreadManager`,
    /// tanpa `munmap` stack maupun blokir `child_tid_futex` saat `reap_all`).
    ///
    /// # Errors
    /// Mengembalikan `HostError::IoError` jika alokasi gagal.
    pub fn new_for_main_thread(
        id: ThreadObjectId,
        done_event: NtSyncObjectId,
        tid: ThreadId,
        stack_low: u64,
        stack_high: u64,
    ) -> Result<NonNull<Self>, HostError> {
        let allocator = MmapAllocator::new();
        let cb_layout = Layout::new::<Self>()
            .align_to(16)
            .map_err(|_| HostError::IoError("invalid ThreadControlBlock layout"))?;
        // SAFETY: `cb_layout` valid dan non-nol.
        let cb_raw = unsafe { allocator.alloc(cb_layout) };
        let Some(control_block) = NonNull::new(cb_raw.cast::<Self>()) else {
            return Err(HostError::IoError("failed to allocate main ThreadControlBlock"));
        };
        // SAFETY: `control_block` baru dialokasikan dan unik.
        unsafe {
            control_block.as_ptr().write(Self {
                id,
                tid: AtomicU32::new(tid.0),
                exit_code: AtomicU32::new(STILL_ACTIVE),
                done_event,
                child_tid_futex: AtomicU32::new(0),
                stack_base: None,
                stack_total_len: None,
                stack_range_low: AtomicU64::new(stack_low),
                stack_range_high: AtomicU64::new(stack_high),
                join_handle: AtomicPtr::new(core::ptr::null_mut()),
                join_fn_addr: AtomicUsize::new(0),
                tls_array_ptr: AtomicU64::new(0),
                ref_count: AtomicU32::new(1),
                has_exited: AtomicBool::new(false),
            });
        }
        Ok(control_block)
    }

    /// set_join_handle - Mendaftarkan `os_handle` dan `join_fn` yang dipanggil tepat sekali.
    ///
    /// # Parameters
    /// - `os_handle`: Handle opaque OS (mis. `pthread_t`).
    /// - `join_fn`: Callback `unsafe extern "C" fn(*mut u8)`.
    pub fn set_join_handle(&self, os_handle: *mut u8, join_fn: ThreadJoinFn) {
        self.join_handle.store(os_handle, Ordering::Release);
        self.join_fn_addr.store(join_fn as usize, Ordering::Release);
    }

    fn run_join_if_needed(&self) -> bool {
        let fn_addr = self.join_fn_addr.swap(0, Ordering::AcqRel);
        if fn_addr == 0 {
            return false;
        }
        let handle = self.join_handle.swap(core::ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: `fn_addr` hanya diisi melalui `set_join_handle` dengan tipe `ThreadJoinFn`.
        let join_fn: ThreadJoinFn = unsafe { core::mem::transmute(fn_addr) };
        // SAFETY: Kontrak `set_join_handle` menjamin `handle` valid untuk satu panggilan `join_fn`.
        unsafe { join_fn(handle) };
        true
    }

    /// wait_for_exit - Menunggu thread benar-benar keluar (`join_fn` atau `CLONE_CHILD_CLEARTID`).
    ///
    /// # Parameters
    /// - `cb`: Pointer valid ke `ThreadControlBlock`.
    ///
    /// # Safety
    /// Pemanggil wajib memegang referensi hidup ke `cb` dan tidak memanggil dari thread milik `cb` sendiri.
    pub unsafe fn wait_for_exit(cb: NonNull<Self>) {
        // SAFETY: Kontrak fungsi menjamin `cb` tetap hidup selama proses tunggu.
        let block = unsafe { cb.as_ref() };
        if block.run_join_if_needed() {
            return;
        }
        loop {
            let val = block.child_tid_futex.load(Ordering::Acquire);
            if val == 0 {
                break;
            }
            let _ = sys_futex_wait_cleartid(&block.child_tid_futex, val, None);
        }
    }

    /// release_raw - Menurunkan `ref_count` dan menunggu thread keluar sebelum melepas resource.
    ///
    /// # Parameters
    /// - `cb`: Pointer unik dari `ThreadControlBlock` yang valid.
    /// - `wait_for_exit`: `true` bila dipanggil dari thread lain (aman menunggu join/cleartid & `munmap`),
    ///   `false` bila dipanggil oleh thread itu sendiri tepat sebelum keluar OS.
    ///
    /// # Safety
    /// Pemanggil menjamin `cb` dialokasikan via `MmapAllocator` dan setiap panggilan cocok dengan satu `retain`.
    pub unsafe fn release_raw(cb: NonNull<Self>, wait_for_exit: bool) {
        // SAFETY: `cb` valid karena pemanggil masih memegang satu referensi hidup.
        let prev = unsafe { cb.as_ref().ref_count.fetch_sub(1, Ordering::AcqRel) };
        if prev != 1 {
            return;
        }
        if wait_for_exit {
            // SAFETY: `cb` sekarang dimiliki eksklusif (`ref_count == 0`).
            let block = unsafe { cb.as_ref() };
            if !block.run_join_if_needed() {
                loop {
                    let val = block.child_tid_futex.load(Ordering::Acquire);
                    if val == 0 {
                        break;
                    }
                    let _ = sys_futex_wait_cleartid(&block.child_tid_futex, val, None);
                }
            }
            if let (Some(stack_base), Some(stack_total_len)) =
                (block.stack_base, block.stack_total_len)
            {
                let _ = sys_munmap(stack_base, stack_total_len);
            }
            if let Ok(fd) = i32::try_from(block.done_event.0) {
                let _ = sys_close(crate::platform::syscall::FileDescriptor::from_raw(fd));
            }
            let allocator = MmapAllocator::new();
            if let Ok(layout) = Layout::new::<Self>().align_to(16) {
                // SAFETY: Tidak ada lagi referensi ke `cb`; semua resource stack & event sudah ditutup.
                unsafe {
                    core::ptr::drop_in_place(cb.as_ptr());
                    allocator.dealloc(cb.cast::<u8>().as_ptr(), layout);
                }
            }
        }
    }
}

/// ThreadManager - Registri seluruh `ThreadControlBlock` aktif dan tertunda reap.
#[derive(Default)]
pub struct ThreadManager {
    next_id: u32,
    entries: SmallVec<[NonNull<ThreadControlBlock>; 16]>,
}

// SAFETY: `ThreadControlBlock` memakai atomik untuk seluruh field lintas-thread dan `ThreadManager`
// hanya diakses di bawah `FutexLock<SharedRuntimeState>`.
unsafe impl Send for ThreadManager {}

impl ThreadManager {
    /// new - Membuat `ThreadManager` kosong.
    ///
    /// # Returns
    /// Instance `ThreadManager`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap hingga >16 thread.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            entries: SmallVec::new(),
        }
    }

    /// allocate_id - Menghasilkan `ThreadObjectId` unik baru.
    ///
    /// # Returns
    /// `ThreadObjectId` non-nol.
    ///
    /// # Context
    /// Dipanggil saat membuat thread baru di bawah `FutexLock`.
    pub fn allocate_id(&mut self) -> ThreadObjectId {
        let id = ThreadObjectId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// register - Menyimpan pointer `ThreadControlBlock` ke dalam registri.
    ///
    /// # Parameters
    /// - `cb`: Pointer `NonNull<ThreadControlBlock>` yang baru dibuat.
    ///
    /// # Context
    /// Registri menyimpan satu referensi manajemen agar `reap_all` aman membersihkan stack.
    pub fn register(&mut self, cb: NonNull<ThreadControlBlock>) {
        self.entries.push(cb);
    }

    /// get - Mencari `ThreadControlBlock` berdasarkan `ThreadObjectId`.
    ///
    /// # Parameters
    /// - `id`: Identifikator slot thread.
    ///
    /// # Returns
    /// `Some(NonNull<ThreadControlBlock>)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get(&self, id: ThreadObjectId) -> Option<NonNull<ThreadControlBlock>> {
        for entry in &self.entries {
            // SAFETY: Setiap entri dalam `self.entries` dijaga hidup oleh referensi registri.
            if unsafe { entry.as_ref().id() } == id {
                return Some(*entry);
            }
        }
        None
    }

    /// find_by_tid - Mencari `ThreadControlBlock` berdasarkan `ThreadId` Linux/Win32.
    ///
    /// # Parameters
    /// - `tid`: Identifikator thread non-nol.
    ///
    /// # Returns
    /// `Some(NonNull<ThreadControlBlock>)` bila thread masih terdaftar.
    pub fn find_by_tid(&self, tid: ThreadId) -> Option<NonNull<ThreadControlBlock>> {
        if tid.0 == 0 {
            return None;
        }
        for entry in &self.entries {
            // SAFETY: Setiap entri dalam `self.entries` dijaga hidup oleh referensi registri.
            if unsafe { entry.as_ref().thread_id() } == tid {
                return Some(*entry);
            }
        }
        None
    }

    /// query_thread_stack_region - Mengembalikan `MemoryBasicInformation` untuk halaman stack thread aktif.
    ///
    /// # Parameters
    /// - `page_addr`: Alamat virtual yang telah diselaraskan ke batas halaman 4 KiB.
    ///
    /// # Returns
    /// `Some(MemoryBasicInformation)` (`MEM_COMMIT`, `PAGE_READWRITE`, `MEM_PRIVATE`) bila berada
    /// di dalam rentang stack salah satu thread aktif.
    ///
    /// # Context
    /// Melindungi pemindai stack (seperti Boehm GC) dari perbedaan layout guard page `MADV_GUARD_INSTALL`.
    pub fn query_thread_stack_region(
        &self,
        page_addr: u64,
    ) -> Option<windows_runtime::core::virtual_memory::MemoryBasicInformation> {
        const PAGE_SIZE_U64: u64 = 0x1000;
        const PAGE_MASK_U64: u64 = PAGE_SIZE_U64 - 1;
        const MEM_COMMIT_FLAG: u32 = 0x1000;
        const PAGE_READWRITE_FLAG: u32 = 0x04;
        const MEM_PRIVATE_FLAG: u32 = 0x0002_0000;

        for entry in &self.entries {
            // SAFETY: Entri dijaga hidup oleh referensi registri `ThreadManager`.
            let block = unsafe { entry.as_ref() };
            if block.is_exited() {
                continue;
            }
            let (low, high) = block.stack_range();
            if high <= low {
                continue;
            }
            let low_aligned = low & !PAGE_MASK_U64;
            let high_aligned = high
                .checked_add(PAGE_MASK_U64)
                .map_or(high, |v| v & !PAGE_MASK_U64);
            if page_addr >= low_aligned && page_addr < high_aligned {
                return Some(windows_runtime::core::virtual_memory::MemoryBasicInformation {
                    base_address: page_addr,
                    allocation_base: low_aligned,
                    allocation_protect: PAGE_READWRITE_FLAG,
                    partition_id: 0,
                    padding0: 0,
                    region_size: high_aligned.saturating_sub(page_addr),
                    state: MEM_COMMIT_FLAG,
                    protect: PAGE_READWRITE_FLAG,
                    memory_type: MEM_PRIVATE_FLAG,
                    padding1: 0,
                });
            }
        }
        None
    }

    /// live_static_tls_array_ptrs - Mengembalikan snapshot alamat `gs:[0x58]` seluruh thread aktif.
    ///
    /// # Returns
    /// Daftar non-nol alamat array TLS milik thread sekunder yang belum keluar.
    ///
    /// # Context
    /// Dipanggil di bawah lock runtime oleh `RuntimeState::propagate_pending_static_tls`.
    pub fn live_static_tls_array_ptrs(&self) -> SmallVec<[u64; 32]> {
        let mut ptrs = SmallVec::new();
        for entry in &self.entries {
            // SAFETY: Entri dijaga hidup oleh referensi registri `ThreadManager`.
            let block = unsafe { entry.as_ref() };
            if !block.is_exited() {
                let p = block.static_tls_array_ptr();
                if p != 0 {
                    ptrs.push(p);
                }
            }
        }
        ptrs
    }

    /// take_finished - Mengeluarkan seluruh thread yang sudah keluar untuk di-reap di luar lock.
    ///
    /// # Returns
    /// `SmallVec<[NonNull<ThreadControlBlock>; 16]>` berisi thread siap dilepas.
    ///
    /// # Context
    /// Dipanggil agar penungguan `cleartid` dan `munmap` terjadi di luar `FutexLock`.
    pub fn take_finished(&mut self) -> SmallVec<[NonNull<ThreadControlBlock>; 16]> {
        let mut finished = SmallVec::new();
        let mut idx = 0usize;
        while idx < self.entries.len() {
            let cb = self.entries[idx];
            // SAFETY: `cb` hidup di bawah referensi registri.
            if unsafe { cb.as_ref().is_exited() } {
                let _ = self.entries.swap_remove(idx);
                finished.push(cb);
            } else {
                idx = idx.saturating_add(1);
            }
        }
        finished
    }

    /// reap_all - Menunggu seluruh thread tersisa benar-benar keluar lalu melepas referensinya.
    ///
    /// # Context
    /// Dipanggil saat shutdown proses sehingga tidak ada thread worker yang masih mengeksekusi
    /// kode/stack saat `RuntimeState` me-`munmap` image PE dan stack.
    pub fn reap_all(&mut self) {
        let drained: SmallVec<[NonNull<ThreadControlBlock>; 16]> = self.entries.drain(..).collect();
        for cb in &drained {
            // SAFETY: Kita memegang referensi registri `ThreadManager` hingga `release_raw` di bawah.
            unsafe { ThreadControlBlock::wait_for_exit(*cb) };
        }
        for cb in drained {
            // SAFETY: Melepas referensi milik registri setelah `wait_for_exit` memastikan thread keluar.
            unsafe { ThreadControlBlock::release_raw(cb, true) };
        }
    }
}

fn align_up_page(value: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = value.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

struct ChildBootstrap {
    thread_context_ptr: NonNull<ThreadContext>,
    control_block: NonNull<ThreadControlBlock>,
    start_routine: GuestThreadStart,
    parameter: *mut u8,
    callbacks_provider: ThreadCallbackProvider,
    exit_hook: ThreadExitHook,
}

/// prepare_child_bootstrap - Menyiapkan `ThreadContext`, Static TLS, dan bootstrap thread eksternal.
///
/// # Parameters
/// - `request`: Spesifikasi thread guest.
/// - `control_block`: `ThreadControlBlock` yang sudah dialokasikan untuk thread ini.
/// - `stack_top`: Batas atas stack thread untuk `TEB.StackBase`.
/// - `stack_limit`: Batas bawah stack thread untuk `TEB.StackLimit`.
///
/// # Returns
/// Pointer opaque `ChildBootstrap` yang dikonsumsi oleh `run_child_bootstrap_and_return`.
///
/// # Errors
/// Mengembalikan `HostError` jika alokasi `ThreadContext`, TLS, atau bootstrap gagal.
pub fn prepare_child_bootstrap(
    request: &ThreadLaunchRequest,
    control_block: NonNull<ThreadControlBlock>,
    stack_top: u64,
    stack_limit: u64,
) -> Result<NonNull<u8>, HostError> {
    let mut thread_context =
        ThreadContext::allocate(request.peb_image_base, stack_top, stack_limit)?;
    for tpl in &request.tls_templates {
        thread_context.allocate_static_tls_block(tpl.slot, &tpl.data, tpl.zero_fill)?;
    }
    // SAFETY: `control_block` valid dan belum dieksekusi oleh thread child.
    unsafe {
        control_block
            .as_ref()
            .set_tls_array_ptr(thread_context.static_tls_array_ptr());
    }

    let allocator = MmapAllocator::new();
    let ctx_layout = Layout::new::<ThreadContext>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ThreadContext layout"))?;
    // SAFETY: `ctx_layout` valid dan non-nol.
    let ctx_raw = unsafe { allocator.alloc(ctx_layout) };
    let Some(thread_context_ptr) = NonNull::new(ctx_raw.cast::<ThreadContext>()) else {
        return Err(HostError::IoError("failed to allocate child ThreadContext"));
    };
    // SAFETY: `thread_context_ptr` baru dialokasikan dan unik.
    unsafe { thread_context_ptr.as_ptr().write(thread_context) };

    let boot_layout = Layout::new::<ChildBootstrap>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ChildBootstrap layout"))?;
    // SAFETY: `boot_layout` valid dan non-nol.
    let boot_raw = unsafe { allocator.alloc(boot_layout) };
    let Some(bootstrap_ptr) = NonNull::new(boot_raw.cast::<ChildBootstrap>()) else {
        // SAFETY: Bersihkan `thread_context_ptr` bila bootstrap gagal dialokasikan.
        unsafe {
            core::ptr::drop_in_place(thread_context_ptr.as_ptr());
            allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
        return Err(HostError::IoError("failed to allocate ChildBootstrap"));
    };
    // SAFETY: `bootstrap_ptr` baru dialokasikan dan unik.
    unsafe {
        bootstrap_ptr.as_ptr().write(ChildBootstrap {
            thread_context_ptr,
            control_block,
            start_routine: request.start_routine,
            parameter: request.parameter,
            callbacks_provider: request.callbacks_provider,
            exit_hook: request.exit_hook,
        });
    }
    Ok(bootstrap_ptr.cast::<u8>())
}

/// destroy_unused_child_bootstrap - Melepas bootstrap jika pembuatan thread OS gagal.
///
/// # Safety
/// `bootstrap_ptr` wajib berasal dari `prepare_child_bootstrap` dan belum pernah dijalankan.
pub unsafe fn destroy_unused_child_bootstrap(bootstrap_ptr: NonNull<u8>) {
    let allocator = MmapAllocator::new();
    let typed = bootstrap_ptr.cast::<ChildBootstrap>();
    // SAFETY: Pemanggil menjamin kepemilikan tunggal atas bootstrap yang batal dipakai.
    let boot = unsafe { core::ptr::read(typed.as_ptr()) };
    if let Ok(boot_layout) = Layout::new::<ChildBootstrap>().align_to(16) {
        // SAFETY: `typed` dialokasikan dengan `boot_layout`.
        unsafe { allocator.dealloc(bootstrap_ptr.as_ptr(), boot_layout) };
    }
    if let Ok(ctx_layout) = Layout::new::<ThreadContext>().align_to(16) {
        // SAFETY: `thread_context_ptr` dialokasikan dengan `ctx_layout`.
        unsafe {
            core::ptr::drop_in_place(boot.thread_context_ptr.as_ptr());
            allocator.dealloc(boot.thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
    }
}

/// BootstrapExit - Hasil eksekusi bootstrap thread eksternal (`PosixThreadSpawner`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapExit {
    /// `start_routine` selesai secara normal dan mengembalikan exit code.
    Returned(u32),
    /// Pemasangan `GS`/TEB gagal; seluruh resource sudah dibersihkan dan `done_event` di-signal.
    InitFailed,
}

/// run_child_bootstrap_and_return - Memasang `GS` + `sigaltstack`, menjalankan `THREAD_ATTACH` + `start_routine`.
///
/// # Parameters
/// - `arg`: Pointer opaque dari `prepare_child_bootstrap`.
/// - `stack_limit`: Batas bawah stack thread child (`0` memakai perkiraan dari `rsp` child).
/// - `stack_base`: Batas atas stack thread child (`0` memakai `rsp` child).
/// - `ready_tid`: Pointer atomik opsional tempat child menulis `sys_gettid()` aslinya.
///
/// # Returns
/// `BootstrapExit::Returned(code)` jika `start_routine` kembali normal, atau
/// `BootstrapExit::InitFailed` jika `install_gs()` gagal (sudah dibersihkan seluruhnya).
///
/// # Safety
/// `arg` wajib berasal dari `prepare_child_bootstrap` dan dipanggil tepat satu kali di thread baru.
pub unsafe fn run_child_bootstrap_and_return(
    arg: *mut u8,
    stack_limit: u64,
    stack_base: u64,
    ready_tid: Option<&AtomicU32>,
) -> BootstrapExit {
    let allocator = MmapAllocator::new();
    let Some(bootstrap_ptr) = NonNull::new(arg.cast::<ChildBootstrap>()) else {
        return BootstrapExit::InitFailed;
    };
    // SAFETY: `bootstrap_ptr` dialokasikan khusus oleh `prepare_child_bootstrap` dan diambil alih tunggal.
    let mut bootstrap = unsafe {
        let value = core::ptr::read(bootstrap_ptr.as_ptr());
        if let Ok(layout) = Layout::new::<ChildBootstrap>().align_to(16) {
            allocator.dealloc(bootstrap_ptr.cast::<u8>().as_ptr(), layout);
        }
        value
    };

    let alt_stack = crate::platform::crash_handler::install_current_thread_sigaltstack().ok();
    let child_rsp: u64;
    // SAFETY: Membaca register `rsp` aktual milik thread child ini.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) child_rsp, options(nomem, nostack, preserves_flags));
    }
    let resolved_base = if stack_base != 0 { stack_base } else { child_rsp };
    let resolved_limit = if stack_limit != 0 {
        stack_limit
    } else {
        child_rsp.saturating_sub(DEFAULT_STACK_SIZE as u64)
    };

    let tid = sys_gettid();
    // SAFETY: `thread_context_ptr` dimiliki tunggal oleh thread baru ini.
    unsafe {
        let ctx = bootstrap.thread_context_ptr.as_mut();
        ctx.set_host_context_ptr(bootstrap.thread_context_ptr.as_ptr());
        ctx.set_control_block_ptr(bootstrap.control_block.cast::<u8>().as_ptr());
        ctx.set_stack_bounds(resolved_limit, resolved_base);
        ctx.set_alt_stack_guard(alt_stack);
        if ctx.install_gs().is_err() {
            let done_event = {
                bootstrap.control_block.as_ref().mark_exited(1);
                bootstrap.control_block.as_ref().done_event()
            };
            if let Some(slot) = ready_tid {
                slot.store(tid, Ordering::Release);
            }
            let _ = crate::win64_api::with_active_runtime(|_| {
                bootstrap.control_block.as_ref().clear_tls_array_ptr();
            });
            let _ = crate::platform::ntsync_device::LinuxNtSyncDevice::set_event_raw(done_event);
            ThreadControlBlock::release_raw(bootstrap.control_block, false);
            core::ptr::drop_in_place(bootstrap.thread_context_ptr.as_ptr());
            if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                allocator.dealloc(bootstrap.thread_context_ptr.cast::<u8>().as_ptr(), layout);
            }
            return BootstrapExit::InitFailed;
        }
        ctx.refresh_thread_id();
        bootstrap.control_block.as_ref().set_thread_id(ThreadId(tid));
        bootstrap
            .control_block
            .as_ref()
            .set_stack_range(resolved_limit, resolved_base);
    }
    if let Some(slot) = ready_tid {
        slot.store(tid, Ordering::Release);
    }

    let attach_callbacks = (bootstrap.callbacks_provider)(DllCallReason::ThreadAttach);
    execute_pending_callbacks(&attach_callbacks);

    BootstrapExit::Returned((bootstrap.start_routine)(bootstrap.parameter))
}

extern "C" fn child_thread_trampoline(arg: *mut u8) -> ! {
    let allocator = MmapAllocator::new();
    let Some(bootstrap_ptr) = NonNull::new(arg.cast::<ChildBootstrap>()) else {
        crate::platform::syscall::sys_exit_thread(1);
    };
    // SAFETY: `bootstrap_ptr` dialokasikan khusus oleh `spawn_guest_thread` dan diambil alih tunggal di sini.
    let mut bootstrap = unsafe {
        let value = core::ptr::read(bootstrap_ptr.as_ptr());
        if let Ok(layout) = Layout::new::<ChildBootstrap>().align_to(16) {
            allocator.dealloc(bootstrap_ptr.cast::<u8>().as_ptr(), layout);
        }
        value
    };

    let alt_stack = crate::platform::crash_handler::install_current_thread_sigaltstack().ok();
    // SAFETY: `thread_context_ptr` dimiliki tunggal oleh thread baru ini hingga `exit_hook` melepasnya.
    unsafe {
        let ctx = bootstrap.thread_context_ptr.as_mut();
        ctx.set_host_context_ptr(bootstrap.thread_context_ptr.as_ptr());
        ctx.set_control_block_ptr(bootstrap.control_block.cast::<u8>().as_ptr());
        ctx.set_alt_stack_guard(alt_stack);
        if ctx.install_gs().is_err() {
            let done_event = {
                bootstrap.control_block.as_ref().mark_exited(1);
                bootstrap.control_block.as_ref().done_event()
            };
            let _ = crate::win64_api::with_active_runtime(|_| {
                bootstrap.control_block.as_ref().clear_tls_array_ptr();
            });
            let _ = crate::platform::ntsync_device::LinuxNtSyncDevice::set_event_raw(done_event);
            ThreadControlBlock::release_raw(bootstrap.control_block, false);
            core::ptr::drop_in_place(bootstrap.thread_context_ptr.as_ptr());
            if let Ok(layout) = Layout::new::<ThreadContext>().align_to(16) {
                allocator.dealloc(bootstrap.thread_context_ptr.cast::<u8>().as_ptr(), layout);
            }
            crate::platform::syscall::sys_exit_thread(1);
        }
        ctx.refresh_thread_id();
        let tid = sys_gettid();
        bootstrap.control_block.as_ref().set_thread_id(ThreadId(tid));
    }

    let attach_callbacks = (bootstrap.callbacks_provider)(DllCallReason::ThreadAttach);
    execute_pending_callbacks(&attach_callbacks);

    let exit_code = (bootstrap.start_routine)(bootstrap.parameter);
    (bootstrap.exit_hook)(exit_code);
}

/// spawn_guest_thread - Mengalokasikan stack guard-paged + `ThreadContext` dan menjalankan `clone`.
///
/// # Parameters
/// - `id`: `ThreadObjectId` baru dari `ThreadManager::allocate_id`.
/// - `done_event`: Event `/dev/ntsync` manual-reset yang di-signal saat thread selesai.
/// - `peb_image_base`: Alamat basis executable utama.
/// - `tls_templates`: Snapshot seluruh template Static TLS modul aktif.
/// - `stack_size_bytes`: Ukuran stack yang diminta (`0` memakai default `1 MiB`).
/// - `start_routine`: Entry point `extern "win64" fn(*mut u8) -> u32`.
/// - `parameter`: Argumen pointer mentah ke `start_routine`.
/// - `callbacks_provider`: Fungsi snapshot callback `THREAD_ATTACH`/`THREAD_DETACH`.
/// - `exit_hook`: Fungsi pembersihan & `sys_exit_thread` ketika `start_routine` kembali.
///
/// # Returns
/// Pasangan `(NonNull<ThreadControlBlock>, ThreadId)` dengan `ref_count == 2`
/// (satu milik registri `ThreadManager`, satu milik thread itu sendiri).
///
/// # Errors
/// Mengembalikan `HostError` bila alokasi stack/TLS atau `clone` gagal.
///
/// # Context
/// Wajib dipanggil di luar `FutexLock<SharedRuntimeState>`.
pub fn spawn_guest_thread(
    id: ThreadObjectId,
    done_event: NtSyncObjectId,
    peb_image_base: u64,
    tls_templates: Vec<StaticTlsTemplate>,
    stack_size_bytes: usize,
    start_routine: GuestThreadStart,
    parameter: *mut u8,
    callbacks_provider: ThreadCallbackProvider,
    exit_hook: ThreadExitHook,
) -> Result<(NonNull<ThreadControlBlock>, ThreadId), HostError> {
    let usable_len = align_up_page(stack_size_bytes.max(DEFAULT_STACK_SIZE))
        .ok_or(HostError::IoError("invalid thread stack size"))?;
    let total_len = usable_len
        .get()
        .checked_add(PAGE_SIZE)
        .and_then(NonZeroUsize::new)
        .ok_or(HostError::IoError("thread stack size overflow"))?;
    let stack_base = sys_mmap(
        None,
        total_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    )
    .map_err(HostError::SyscallFailed)?;

    let Some(guard_len) = NonZeroUsize::new(PAGE_SIZE) else {
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("invalid guard page size"));
    };
    if let Err(err) = sys_mprotect(stack_base, guard_len, PROT_NONE) {
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::SyscallFailed(err));
    }

    // SAFETY: `stack_base` dipetakan sepanjang `total_len = PAGE_SIZE + usable_len`.
    let stack_limit_ptr = unsafe { stack_base.as_ptr().byte_add(PAGE_SIZE) };
    // SAFETY: `stack_top_ptr` menunjuk batas atas area writable ter-align 16 byte.
    let stack_top_ptr = unsafe { stack_base.as_ptr().byte_add(total_len.get()) };
    let stack_limit = u64::try_from(stack_limit_ptr.addr()).unwrap_or(0);
    let stack_top = u64::try_from(stack_top_ptr.addr()).unwrap_or(0);

    let mut thread_context = match ThreadContext::allocate(peb_image_base, stack_top, stack_limit) {
        Ok(ctx) => ctx,
        Err(err) => {
            let _ = sys_munmap(stack_base, total_len);
            return Err(err);
        }
    };
    for tpl in &tls_templates {
        if let Err(err) =
            thread_context.allocate_static_tls_block(tpl.slot, &tpl.data, tpl.zero_fill)
        {
            let _ = sys_munmap(stack_base, total_len);
            return Err(err);
        }
    }

    let tls_array_ptr = thread_context.static_tls_array_ptr();
    let allocator = MmapAllocator::new();
    let ctx_layout = Layout::new::<ThreadContext>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ThreadContext layout"))?;
    // SAFETY: `ctx_layout` valid dan non-nol.
    let ctx_raw = unsafe { allocator.alloc(ctx_layout) };
    let Some(thread_context_ptr) = NonNull::new(ctx_raw.cast::<ThreadContext>()) else {
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("failed to allocate child ThreadContext"));
    };
    // SAFETY: `thread_context_ptr` baru dialokasikan dan unik.
    unsafe { thread_context_ptr.as_ptr().write(thread_context) };

    let cb_layout = Layout::new::<ThreadControlBlock>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ThreadControlBlock layout"))?;
    // SAFETY: `cb_layout` valid dan non-nol.
    let cb_raw = unsafe { allocator.alloc(cb_layout) };
    let Some(control_block) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) else {
        // SAFETY: Bersihkan `thread_context_ptr` sebelum gagal.
        unsafe {
            core::ptr::drop_in_place(thread_context_ptr.as_ptr());
            allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("failed to allocate ThreadControlBlock"));
    };
    // SAFETY: `control_block` baru dialokasikan dan unik.
    unsafe {
        control_block.as_ptr().write(ThreadControlBlock {
            id,
            tid: AtomicU32::new(0),
            exit_code: AtomicU32::new(STILL_ACTIVE),
            done_event,
            child_tid_futex: AtomicU32::new(1),
            stack_base: Some(stack_base),
            stack_total_len: Some(total_len),
            stack_range_low: AtomicU64::new(stack_limit),
            stack_range_high: AtomicU64::new(stack_top),
            join_handle: AtomicPtr::new(core::ptr::null_mut()),
            join_fn_addr: AtomicUsize::new(0),
            tls_array_ptr: AtomicU64::new(tls_array_ptr),
            // 1 untuk registri `ThreadManager` + 1 untuk thread child itu sendiri.
            ref_count: AtomicU32::new(2),
            has_exited: AtomicBool::new(false),
        });
    }

    let boot_layout = Layout::new::<ChildBootstrap>()
        .align_to(16)
        .map_err(|_| HostError::IoError("invalid ChildBootstrap layout"))?;
    // SAFETY: `boot_layout` valid dan non-nol.
    let boot_raw = unsafe { allocator.alloc(boot_layout) };
    let Some(bootstrap_ptr) = NonNull::new(boot_raw.cast::<ChildBootstrap>()) else {
        // SAFETY: Bersihkan alokasi sebelumnya.
        unsafe {
            core::ptr::drop_in_place(control_block.as_ptr());
            allocator.dealloc(control_block.cast::<u8>().as_ptr(), cb_layout);
            core::ptr::drop_in_place(thread_context_ptr.as_ptr());
            allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
        }
        let _ = sys_munmap(stack_base, total_len);
        return Err(HostError::IoError("failed to allocate ChildBootstrap"));
    };
    // SAFETY: `bootstrap_ptr` baru dialokasikan dan unik.
    unsafe {
        bootstrap_ptr.as_ptr().write(ChildBootstrap {
            thread_context_ptr,
            control_block,
            start_routine,
            parameter,
            callbacks_provider,
            exit_hook,
        });
    }

    let flags = CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID;
    // SAFETY: `control_block` valid dan hidup sampai `release_raw`; `parent_tid` dan `child_tid`
    // menunjuk word atomik ter-align di dalam `control_block`.
    let tid_res = unsafe {
        let tid_ptr = control_block.as_ref().tid.as_ptr();
        let ctid_ptr = control_block.as_ref().child_tid_futex.as_ptr();
        sys_clone_thread(
            flags,
            stack_top_ptr,
            tid_ptr,
            ctid_ptr,
            child_thread_trampoline,
            bootstrap_ptr.cast::<u8>().as_ptr(),
        )
    };
    match tid_res {
        Ok(tid) => Ok((control_block, ThreadId(tid))),
        Err(err) => {
            // SAFETY: Child tidak pernah berjalan; bersihkan seluruh alokasi gagal secara eksklusif.
            unsafe {
                core::ptr::drop_in_place(bootstrap_ptr.as_ptr());
                allocator.dealloc(bootstrap_ptr.cast::<u8>().as_ptr(), boot_layout);
                core::ptr::drop_in_place(control_block.as_ptr());
                allocator.dealloc(control_block.cast::<u8>().as_ptr(), cb_layout);
                core::ptr::drop_in_place(thread_context_ptr.as_ptr());
                allocator.dealloc(thread_context_ptr.cast::<u8>().as_ptr(), ctx_layout);
            }
            let _ = sys_munmap(stack_base, total_len);
            Err(HostError::SyscallFailed(err))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::ntsync_device::LinuxNtSyncDevice;
    use crate::platform::syscall::sys_exit_thread;
    use crate::thread_context::ThreadContext;
    use windows_runtime::core::nt_types::WaitMode;
    use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend, NtSyncWaitMultipleOutcome};

    static THREAD_TLS_SLOT_0_A: AtomicU32 = AtomicU32::new(0);
    static THREAD_TLS_SLOT_0_B: AtomicU32 = AtomicU32::new(0);
    static THREAD_TID_A: AtomicU32 = AtomicU32::new(0);
    static THREAD_TID_B: AtomicU32 = AtomicU32::new(0);
    static THREAD_ERR_A: AtomicU32 = AtomicU32::new(0);
    static THREAD_ERR_B: AtomicU32 = AtomicU32::new(0);

    fn no_callbacks(_reason: DllCallReason) -> SmallVec<[PendingModuleCallback; 16]> {
        SmallVec::new()
    }

    extern "C" fn test_exit_hook(code: u32) -> ! {
        // SAFETY: `GS` sudah terpasang oleh trampoline `spawn_guest_thread`.
        if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
            // SAFETY: `ctx_ptr` menunjuk `ThreadContext` milik thread ini yang dialokasikan `MmapAllocator`.
            let cb_raw = unsafe { (*ctx_ptr).control_block_ptr() };
            if let Some(cb) = NonNull::new(cb_raw.cast::<ThreadControlBlock>()) {
                // SAFETY: `cb` masih hidup di bawah referensi thread + registri.
                let done_event = unsafe {
                    cb.as_ref().mark_exited(code);
                    cb.as_ref().done_event()
                };
                let _ = LinuxNtSyncDevice::set_event_raw(done_event);
                // SAFETY: Melepas referensi milik thread tanpa munmap stack sendiri.
                unsafe { ThreadControlBlock::release_raw(cb, false) };
            }
            // SAFETY: Bersihkan pointer `GS` lalu lepas `ThreadContext`.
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
        sys_exit_thread(0);
    }

    extern "win64" fn tls_worker(param: *mut u8) -> u32 {
        let marker = u32::try_from(param.addr()).unwrap_or(0);
        // SAFETY: `GS` sudah terpasang pada thread child ini.
        if let Some(ctx_ptr) = unsafe { ThreadContext::current_thread_context() } {
            // SAFETY: `ctx_ptr` eksklusif milik thread ini.
            let ctx = unsafe { &mut *ctx_ptr };
            ctx.set_last_error(marker.saturating_add(100));
            let tbl = core::ptr::with_exposed_provenance::<u64>(
                usize::try_from(ctx.static_tls_array_ptr()).unwrap_or(0),
            );
            // SAFETY: Slot 0 sudah dimaterialisasi dari template 4-byte.
            let slot0_addr = unsafe { tbl.read() };
            let slot0_ptr = core::ptr::with_exposed_provenance_mut::<u32>(
                usize::try_from(slot0_addr).unwrap_or(0),
            );
            // SAFETY: Blok TLS 0 berukuran minimal 4 byte.
            unsafe {
                slot0_ptr.write(slot0_ptr.read().saturating_add(marker));
                let val = slot0_ptr.read();
                if marker == 1 {
                    THREAD_TLS_SLOT_0_A.store(val, Ordering::Release);
                    THREAD_TID_A.store(ctx.teb_thread_id(), Ordering::Release);
                    THREAD_ERR_A.store(ctx.get_last_error(), Ordering::Release);
                } else {
                    THREAD_TLS_SLOT_0_B.store(val, Ordering::Release);
                    THREAD_TID_B.store(ctx.teb_thread_id(), Ordering::Release);
                    THREAD_ERR_B.store(ctx.get_last_error(), Ordering::Release);
                }
            }
        }
        marker.saturating_mul(10)
    }

    #[test]
    fn thread_manager_spawn_runs_isolated_teb_static_tls_and_signals_done_event() {
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev_a) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event a");
        };
        let Ok(ev_b) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event b");
        };
        let tpl = alloc::vec![StaticTlsTemplate {
            slot: 0,
            data: 40u32.to_le_bytes().to_vec(),
            zero_fill: 4,
        }];
        let (cb_a, tid_a) = match spawn_guest_thread(
            ThreadObjectId(1),
            ev_a,
            0x1_4000_0000,
            tpl.clone(),
            0,
            tls_worker,
            core::ptr::without_provenance_mut(1),
            no_callbacks,
            test_exit_hook,
        ) {
            Ok(res) => res,
            Err(err) => panic!("spawn a failed: {err:?}"),
        };
        let (cb_b, tid_b) = match spawn_guest_thread(
            ThreadObjectId(2),
            ev_b,
            0x1_4000_0000,
            tpl,
            0,
            tls_worker,
            core::ptr::without_provenance_mut(2),
            no_callbacks,
            test_exit_hook,
        ) {
            Ok(res) => res,
            Err(err) => panic!("spawn b failed: {err:?}"),
        };

        assert_ne!(tid_a, tid_b);
        assert_eq!(
            LinuxNtSyncDevice::wait_multiple_raw(
                device.device_fd(),
                &[ev_a, ev_b],
                WaitMode::All,
                5000
            ),
            Ok(NtSyncWaitMultipleOutcome::Signaled(0))
        );
        assert_eq!(THREAD_TLS_SLOT_0_A.load(Ordering::Acquire), 41);
        assert_eq!(THREAD_TLS_SLOT_0_B.load(Ordering::Acquire), 42);
        assert_eq!(THREAD_ERR_A.load(Ordering::Acquire), 101);
        assert_eq!(THREAD_ERR_B.load(Ordering::Acquire), 102);
        assert_ne!(
            THREAD_TID_A.load(Ordering::Acquire),
            THREAD_TID_B.load(Ordering::Acquire)
        );
        // SAFETY: Kedua thread sudah selesai dan kita memegang referensi registri.
        unsafe {
            assert_eq!(cb_a.as_ref().exit_code(), 10);
            assert_eq!(cb_b.as_ref().exit_code(), 20);
            ThreadControlBlock::release_raw(cb_a, true);
            ThreadControlBlock::release_raw(cb_b, true);
        }
    }

    static SLEEPING_WORKER_DONE: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn sleeping_worker(_param: *mut u8) -> u32 {
        let _ = crate::platform::syscall::sys_nanosleep(15_000_000);
        SLEEPING_WORKER_DONE.store(1, Ordering::Release);
        77
    }

    #[test]
    fn thread_manager_early_close_handle_does_not_unmap_running_stack() {
        SLEEPING_WORKER_DONE.store(0, Ordering::Release);
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let mut manager = ThreadManager::new();
        let id = manager.allocate_id();
        let (cb, _tid) = match spawn_guest_thread(
            id,
            ev,
            0x1_4000_0000,
            Vec::new(),
            0,
            sleeping_worker,
            core::ptr::null_mut(),
            no_callbacks,
            test_exit_hook,
        ) {
            Ok(res) => res,
            Err(err) => panic!("spawn failed: {err:?}"),
        };
        // Simulasi `CloseHandle` dini saat thread masih tidur: hanya menurunkan ref ekstra (retain/release).
        // SAFETY: `cb` hidup di bawah referensi thread + registri.
        unsafe {
            cb.as_ref().retain();
            ThreadControlBlock::release_raw(cb, true);
        }
        manager.register(cb);
        // `reap_all` wajib menunggu `CLONE_CHILD_CLEARTID == 0` sebelum me-`munmap` stack!
        manager.reap_all();
        assert_eq!(
            SLEEPING_WORKER_DONE.load(Ordering::Acquire),
            1,
            "reap_all returned before sleeping worker finished!"
        );
    }

    static CUSTOM_JOIN_CALLED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn mock_join_fn(handle: *mut u8) {
        assert_eq!(handle.addr(), 0x1234);
        CUSTOM_JOIN_CALLED.store(true, Ordering::Release);
    }

    #[test]
    fn thread_control_block_uses_custom_join_fn_before_releasing_resources() {
        CUSTOM_JOIN_CALLED.store(false, Ordering::Release);
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let mut manager = ThreadManager::new();
        let id = manager.allocate_id();
        let cb = match ThreadControlBlock::new_for_external(id, ev) {
            Ok(ptr) => ptr,
            Err(err) => panic!("new_for_external failed: {err:?}"),
        };
        // SAFETY: `cb` hidup di bawah referensi `manager` dan kita melepas ref ekstra thread.
        unsafe {
            cb.as_ref()
                .set_join_handle(core::ptr::without_provenance_mut(0x1234), mock_join_fn);
            cb.as_ref().mark_exited(42);
            ThreadControlBlock::release_raw(cb, false);
        }
        manager.register(cb);
        manager.reap_all();
        assert!(CUSTOM_JOIN_CALLED.load(Ordering::Acquire));
    }

    #[test]
    fn raw_clone_spawner_runs_with_per_thread_sigaltstack() {
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let req = ThreadLaunchRequest {
            id: ThreadObjectId(99),
            done_event: ev,
            peb_image_base: 0x1_4000_0000,
            tls_templates: alloc::vec![StaticTlsTemplate {
                slot: 0,
                data: 40u32.to_le_bytes().to_vec(),
                zero_fill: 4,
            }],
            stack_size_bytes: 0,
            start_routine: tls_worker,
            parameter: core::ptr::without_provenance_mut(1),
            callbacks_provider: no_callbacks,
            exit_hook: test_exit_hook,
        };
        let (cb, _tid) = match RawCloneSpawner.spawn(req) {
            Ok(pair) => pair,
            Err(err) => panic!("RawCloneSpawner failed: {err:?}"),
        };
        assert_eq!(
            LinuxNtSyncDevice::wait_multiple_raw(
                device.device_fd(),
                &[ev],
                WaitMode::Any,
                5000
            ),
            Ok(NtSyncWaitMultipleOutcome::Signaled(0))
        );
        // SAFETY: Thread telah selesai dan kita memegang referensi registri.
        unsafe {
            assert_eq!(cb.as_ref().exit_code(), 10);
            ThreadControlBlock::release_raw(cb, true);
        }
    }

    #[test]
    fn thread_manager_main_thread_stack_query_and_find_by_tid_succeed() {
        let mut device = match LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let Ok(ev) = device.create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
        else {
            panic!("expected event");
        };
        let mut manager = ThreadManager::new();
        let id = manager.allocate_id();
        let tid = ThreadId(sys_gettid());
        let cb = match ThreadControlBlock::new_for_main_thread(
            id,
            ev,
            tid,
            0x7000_0000,
            0x7001_0000,
        ) {
            Ok(ptr) => ptr,
            Err(err) => panic!("new_for_main_thread failed: {err:?}"),
        };
        manager.register(cb);

        assert_eq!(manager.find_by_tid(tid), Some(cb));
        assert_eq!(manager.find_by_tid(ThreadId(0)), None);

        let mbi = match manager.query_thread_stack_region(0x7000_2000) {
            Some(info) => info,
            None => panic!("expected stack MBI"),
        };
        assert_eq!(mbi.base_address, 0x7000_2000);
        assert_eq!(mbi.allocation_base, 0x7000_0000);
        assert_eq!(mbi.region_size, 0xE000);
        assert_eq!(mbi.state, 0x1000);
        assert_eq!(mbi.protect, 0x04);
        assert_eq!(mbi.memory_type, 0x0002_0000);
        assert!(manager.query_thread_stack_region(0x6FFF_F000).is_none());

        // `reap_all` pada main thread tidak boleh memblokir atau me-`munmap` alamat stack.
        manager.reap_all();
    }
}
