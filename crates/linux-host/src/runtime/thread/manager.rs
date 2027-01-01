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
use crate::runtime::module_loader::{DllCallReason, PendingModuleCallback, StaticTlsTemplate};
use crate::platform::syscall::{sys_close, sys_futex_wait_cleartid, sys_munmap};

pub(super) const PAGE_SIZE: usize = 4096;
pub(super) const DEFAULT_STACK_SIZE: usize = 1024 * 1024;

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
    /// `true` bila pemanggil menyertakan `CREATE_SUSPENDED` (`0x0000_0004`).
    pub create_suspended: bool,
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
        super::bootstrap::spawn_guest_thread_with_flags(request)
    }

    fn exit_current_thread(&self, _code: u32) -> ! {
        crate::platform::syscall::sys_exit_thread(0);
    }
}

/// ThreadControlBlock - Metadata bersama ref-counted untuk satu thread guest.
pub struct ThreadControlBlock {
    pub(super) id: ThreadObjectId,
    pub(super) tid: AtomicU32,
    pub(super) exit_code: AtomicU32,
    pub(super) done_event: NtSyncObjectId,
    pub(super) child_tid_futex: AtomicU32,
    pub(super) stack_base: Option<NonNull<u8>>,
    pub(super) stack_total_len: Option<NonZeroUsize>,
    pub(super) stack_range_low: AtomicU64,
    pub(super) stack_range_high: AtomicU64,
    pub(super) join_handle: AtomicPtr<u8>,
    pub(super) join_fn_addr: AtomicUsize,
    pub(super) tls_array_ptr: AtomicU64,
    pub(super) dbg_hidden: AtomicBool,
    pub(super) win32_start_address: AtomicU64,
    pub(super) teb_base: AtomicU64,
    pub(super) start_suspend_count: AtomicU32,
    pub(super) ref_count: AtomicU32,
    pub(super) has_exited: AtomicBool,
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

    /// set_dbg_hidden - Menandai thread ini tersembunyi dari debugger (`ThreadHideFromDebugger`).
    pub fn set_dbg_hidden(&self, hidden: bool) {
        self.dbg_hidden.store(hidden, Ordering::Release);
    }

    /// is_dbg_hidden - Mengecek status `ThreadHideFromDebugger` pada control block thread ini.
    pub fn is_dbg_hidden(&self) -> bool {
        self.dbg_hidden.load(Ordering::Acquire)
    }

    /// set_win32_start_address - Mencatat VA entry point Win64 thread ini.
    pub fn set_win32_start_address(&self, addr: u64) {
        self.win32_start_address.store(addr, Ordering::Release);
    }

    /// win32_start_address - Mengembalikan VA entry point Win64 thread ini.
    pub fn win32_start_address(&self) -> u64 {
        self.win32_start_address.load(Ordering::Acquire)
    }

    /// set_teb_base - Mencatat alamat basis `TEB` thread ini.
    pub fn set_teb_base(&self, teb: u64) {
        self.teb_base.store(teb, Ordering::Release);
    }

    /// teb_base - Mengembalikan alamat basis `TEB` thread ini.
    pub fn teb_base(&self) -> u64 {
        self.teb_base.load(Ordering::Acquire)
    }

    /// set_initial_suspended - Menandai thread dimulai dalam keadaan `CREATE_SUSPENDED` (count = 1).
    pub fn set_initial_suspended(&self) {
        self.start_suspend_count.store(1, Ordering::Release);
    }

    /// wait_while_initial_suspended - Memblokir thread baru di gerbang `CREATE_SUSPENDED` hingga `ResumeThread`.
    pub fn wait_while_initial_suspended(&self) {
        loop {
            let cur = self.start_suspend_count.load(Ordering::Acquire);
            if cur == 0 {
                break;
            }
            let _ = crate::platform::syscall::sys_futex_wait(&self.start_suspend_count, cur, None);
        }
    }

    /// try_resume_initial_suspend - Menurunkan suspend count awal; mengembalikan `Some(prev)` jika tertahan.
    pub fn try_resume_initial_suspend(&self) -> Option<u32> {
        loop {
            let cur = self.start_suspend_count.load(Ordering::Acquire);
            if cur == 0 {
                return None;
            }
            if self
                .start_suspend_count
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if cur == 1 {
                    let _ = crate::platform::syscall::sys_futex_wake(
                        &self.start_suspend_count,
                        i32::MAX,
                    );
                }
                return Some(cur);
            }
        }
    }

    /// try_increment_initial_suspend - Menaikkan suspend count awal jika thread masih tertahan di gerbang awal.
    pub fn try_increment_initial_suspend(&self) -> Option<u32> {
        loop {
            let cur = self.start_suspend_count.load(Ordering::Acquire);
            if cur == 0 {
                return None;
            }
            if self
                .start_suspend_count
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(cur);
            }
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
                dbg_hidden: AtomicBool::new(false),
                win32_start_address: AtomicU64::new(0),
                teb_base: AtomicU64::new(0),
                start_suspend_count: AtomicU32::new(0),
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
                dbg_hidden: AtomicBool::new(false),
                win32_start_address: AtomicU64::new(0),
                teb_base: AtomicU64::new(0),
                start_suspend_count: AtomicU32::new(0),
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

pub(super) fn align_up_page(value: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = value.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

