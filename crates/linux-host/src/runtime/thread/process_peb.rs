// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen `ProcessPeb` tunggal bersama lintas seluruh thread proses serta `RTL_USER_PROCESS_PARAMETERS` penuh.

use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::utf8_to_utf16le;

use super::ldr_list::LdrListManager;
use super::teb_peb::{
    ListEntry64, PEB_FAST_PEB_LOCK_OFFSET, PEB_LDR_DATA_OFFSET, PEB_LOADER_LOCK_OFFSET,
    PEB_NUMBER_OF_PROCESSORS_OFFSET, PEB_OS_BUILD_NUMBER_OFFSET, PEB_OS_MAJOR_VERSION_OFFSET,
    PEB_OS_MINOR_VERSION_OFFSET, PEB_OS_PLATFORM_ID_OFFSET, PEB_PAGE_SIZE,
    PEB_PROCESS_PARAMETERS_BLOCK_SIZE, PEB_PROCESS_PARAMETERS_OFFSET, PEB_SESSION_ID_OFFSET,
    PebLdrData, ProcessEnvironmentBlock, RtlUserProcessParametersFull,
};
use crate::HostError;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_mmap, sys_munmap,
};
use crate::runtime::process_manager::UnicodeStringLayout;
use crate::runtime::sync_primitives::{CriticalSectionLayout, FutexLock};

const PARAMS_ARENA_SIZE: usize = 0x1_0000;
const ARENA_FAST_PEB_LOCK_OFFSET: usize = 0x0000;
const ARENA_LOADER_LOCK_OFFSET: usize = 0x0040;
const ARENA_CURRENT_DIR_OFFSET: usize = 0x0100;
const ARENA_CURRENT_DIR_MAX_WORDS: usize = 512;
const ARENA_STRINGS_OFFSET: usize = 0x0500;
const ARENA_STRINGS_LIMIT: usize = 0x4500;
const ARENA_ENV_OFFSET: usize = 0x4500;
const ARENA_ENV_MAX_BYTES: usize = PARAMS_ARENA_SIZE - ARENA_ENV_OFFSET;

const PROCESS_PARAMS_FLAG_NORMALIZED: u32 = 0x0000_0001;
const DEFAULT_DESKTOP_INFO: &str = r"WinSta0\Default";
const DEFAULT_DLL_PATH: &str = r"C:\windows\system32;C:\windows";

static ACTIVE_PEB_ADDR: AtomicU64 = AtomicU64::new(0);
static ACTIVE_IMAGE_PATH_PTR: AtomicPtr<u16> = AtomicPtr::new(core::ptr::null_mut());
static ACTIVE_IMAGE_PATH_WORDS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_PEB_PTR: AtomicPtr<ProcessPeb> = AtomicPtr::new(core::ptr::null_mut());

/// ProcessPeb - Kepemilikan tunggal `PEB`, `PEB_LDR_DATA`, `RTL_USER_PROCESS_PARAMETERS`, dan arena string proses.
pub struct ProcessPeb {
    peb_mapping: NonNull<u8>,
    params_arena: NonNull<u8>,
    image_path_ptr: AtomicPtr<u16>,
    image_path_words: AtomicUsize,
    params_lock: FutexLock<()>,
    ldr_lock: FutexLock<LdrListManager>,
}

// SAFETY: `peb_mapping` dan `params_arena` dimiliki `ProcessPeb` sampai di-drop setelah seluruh thread berhenti.
unsafe impl Send for ProcessPeb {}
// SAFETY: Mutasi `ProcessParameters` dilindungi `params_lock`; field statis ditulis sebelum thread anak berjalan.
unsafe impl Sync for ProcessPeb {}

impl ProcessPeb {
    /// allocate - Mengalokasikan halaman `PEB` bersama dan arena `ProcessParameters`.
    ///
    /// # Parameters
    /// - `image_base`: Alamat basis image executable utama (`HMODULE`).
    /// - `cpu_count`: Jumlah prosesor logis yang dilaporkan pada `PEB.NumberOfProcessors`.
    ///
    /// # Returns
    /// Instance `ProcessPeb` siap dipakai oleh main thread dan seluruh worker thread.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila `mmap` gagal.
    pub fn allocate(image_base: u64, cpu_count: u32) -> Result<Self, HostError> {
        let peb_len = NonZeroUsize::new(PEB_PAGE_SIZE)
            .ok_or(HostError::IoError("invalid PEB mapping size"))?;
        let arena_len = NonZeroUsize::new(PARAMS_ARENA_SIZE)
            .ok_or(HostError::IoError("invalid PEB arena size"))?;

        let peb_mapping = sys_mmap(
            None,
            peb_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .map_err(HostError::SyscallFailed)?;

        let params_arena = match sys_mmap(
            None,
            arena_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => {
                let _ = sys_munmap(peb_mapping, peb_len);
                return Err(HostError::SyscallFailed(err));
            }
        };

        let peb_addr = u64::try_from(peb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("PEB address exceeds 64-bit"))?;
        let arena_addr = u64::try_from(params_arena.as_ptr().addr())
            .map_err(|_| HostError::IoError("PEB arena address exceeds 64-bit"))?;
        let ldr_addr = peb_addr
            .checked_add(u64::try_from(PEB_LDR_DATA_OFFSET).unwrap_or(0x700))
            .ok_or(HostError::IoError("PEB LDR address overflow"))?;
        let params_addr = peb_addr
            .checked_add(u64::try_from(PEB_PROCESS_PARAMETERS_OFFSET).unwrap_or(0x800))
            .ok_or(HostError::IoError("PEB params address overflow"))?;
        let fast_lock_addr = arena_addr
            .checked_add(u64::try_from(ARENA_FAST_PEB_LOCK_OFFSET).unwrap_or(0))
            .ok_or(HostError::IoError("FastPebLock address overflow"))?;
        let loader_lock_addr = arena_addr
            .checked_add(u64::try_from(ARENA_LOADER_LOCK_OFFSET).unwrap_or(0x40))
            .ok_or(HostError::IoError("LoaderLock address overflow"))?;
        let effective_cpus = cpu_count.max(1);

        // SAFETY: `peb_mapping` berukuran 4 KiB dan `params_arena` berukuran 64 KiB milik eksklusif `self`.
        unsafe {
            let arena_raw = params_arena.as_ptr();
            CriticalSectionLayout::initialize(
                arena_raw.add(ARENA_FAST_PEB_LOCK_OFFSET).cast::<CriticalSectionLayout>(),
            );
            CriticalSectionLayout::initialize(
                arena_raw.add(ARENA_LOADER_LOCK_OFFSET).cast::<CriticalSectionLayout>(),
            );

            let peb_raw = peb_mapping.as_ptr();
            peb_raw
                .add(PEB_FAST_PEB_LOCK_OFFSET)
                .cast::<u64>()
                .write_unaligned(fast_lock_addr);
            peb_raw
                .add(PEB_LOADER_LOCK_OFFSET)
                .cast::<u64>()
                .write_unaligned(loader_lock_addr);
            peb_raw
                .add(PEB_NUMBER_OF_PROCESSORS_OFFSET)
                .cast::<u32>()
                .write_unaligned(effective_cpus);
            peb_raw
                .add(PEB_OS_MAJOR_VERSION_OFFSET)
                .cast::<u32>()
                .write_unaligned(10);
            peb_raw
                .add(PEB_OS_MINOR_VERSION_OFFSET)
                .cast::<u32>()
                .write_unaligned(0);
            peb_raw
                .add(PEB_OS_BUILD_NUMBER_OFFSET)
                .cast::<u16>()
                .write_unaligned(19045);
            peb_raw
                .add(PEB_OS_PLATFORM_ID_OFFSET)
                .cast::<u32>()
                .write_unaligned(2);
            peb_raw
                .add(PEB_SESSION_ID_OFFSET)
                .cast::<u32>()
                .write_unaligned(1);

            let load_head = ldr_addr.wrapping_add(0x10);
            let mem_head = ldr_addr.wrapping_add(0x20);
            let init_head = ldr_addr.wrapping_add(0x30);
            peb_raw.add(PEB_LDR_DATA_OFFSET).cast::<PebLdrData>().write(PebLdrData {
                length: u32::try_from(core::mem::size_of::<PebLdrData>()).unwrap_or(0x58),
                initialized: 1,
                padding0: [0; 3],
                ss_handle: 0,
                in_load_order_module_list: ListEntry64 {
                    flink: load_head,
                    blink: load_head,
                },
                in_memory_order_module_list: ListEntry64 {
                    flink: mem_head,
                    blink: mem_head,
                },
                in_initialization_order_module_list: ListEntry64 {
                    flink: init_head,
                    blink: init_head,
                },
                entry_in_progress: 0,
                shutdown_in_progress: 0,
                padding1: [0; 7],
                shutdown_thread_id: 0,
            });

            let params_ptr = peb_raw
                .add(PEB_PROCESS_PARAMETERS_OFFSET)
                .cast::<RtlUserProcessParametersFull>();
            (*params_ptr).maximum_length = PEB_PROCESS_PARAMETERS_BLOCK_SIZE;
            (*params_ptr).length = PEB_PROCESS_PARAMETERS_BLOCK_SIZE;
            (*params_ptr).flags = PROCESS_PARAMS_FLAG_NORMALIZED;
            (*params_ptr).debug_flags = 0;

            let peb_ptr = peb_mapping.cast::<ProcessEnvironmentBlock>().as_ptr();
            (*peb_ptr).image_base_address = image_base;
            (*peb_ptr).loader_data = ldr_addr;
            (*peb_ptr).process_parameters = params_addr;
            (*peb_ptr).subsystem_data = 0;
            (*peb_ptr).process_heap = Handle::PROCESS_HEAP_HANDLE.0;
        }

        Ok(Self {
            peb_mapping,
            params_arena,
            image_path_ptr: AtomicPtr::new(core::ptr::null_mut()),
            image_path_words: AtomicUsize::new(0),
            params_lock: FutexLock::new(()),
            ldr_lock: FutexLock::new(LdrListManager::new(ldr_addr)),
        })
    }

    /// append_ldr_module - Menambahkan entri modul ke ekor `PEB->Ldr` secara thread-safe.
    pub fn append_ldr_module(
        &self,
        base: u64,
        entry_point: u64,
        size_of_image: u32,
        full_path_utf16: &[u16],
        base_name_utf16: &[u16],
        include_in_init_order: bool,
        flags: u32,
    ) -> Option<u64> {
        self.ldr_lock.lock().append_module(
            base,
            entry_point,
            size_of_image,
            full_path_utf16,
            base_name_utf16,
            include_in_init_order,
            flags,
        )
    }

    /// prepend_ldr_module - Menyisipkan modul (executable utama) ke kepala `InLoadOrder`/`InMemoryOrder`.
    pub fn prepend_ldr_module(
        &self,
        base: u64,
        entry_point: u64,
        size_of_image: u32,
        full_path_utf16: &[u16],
        base_name_utf16: &[u16],
        flags: u32,
    ) -> Option<u64> {
        self.ldr_lock.lock().prepend_module(
            base,
            entry_point,
            size_of_image,
            full_path_utf16,
            base_name_utf16,
            flags,
        )
    }

    /// enum_ldr_module_bases - Mengembalikan daftar `DllBase` di `PEB->Ldr->InLoadOrderModuleList`.
    pub fn enum_ldr_module_bases(&self) -> smallvec::SmallVec<[u64; 64]> {
        self.ldr_lock.lock().collect_in_load_order_bases()
    }

    /// unlink_ldr_module - Melepas modul dari ketiga list `PEB->Ldr` secara thread-safe.
    pub fn unlink_ldr_module(&self, base: u64) -> bool {
        self.ldr_lock.lock().unlink_module(base)
    }

    /// peb_addr - Mengembalikan alamat virtual 64-bit halaman `PEB`.
    pub fn peb_addr(&self) -> u64 {
        u64::try_from(self.peb_mapping.as_ptr().addr()).unwrap_or(0)
    }

    /// ldr_addr - Mengembalikan alamat virtual 64-bit struktur `PEB_LDR_DATA` (`PEB + 0x700`).
    pub fn ldr_addr(&self) -> u64 {
        self.peb_addr()
            .wrapping_add(u64::try_from(PEB_LDR_DATA_OFFSET).unwrap_or(0x700))
    }

    /// set_image_base - Memperbarui `PEB.ImageBaseAddress` setelah executable utama dipetakan.
    ///
    /// # Parameters
    /// - `base`: Alamat basis image executable utama (`HMODULE`).
    pub fn set_image_base(&self, base: u64) {
        // SAFETY: `peb_mapping` berukuran 4 KiB dan valid selama `self` hidup.
        unsafe {
            self.peb_mapping
                .cast::<ProcessEnvironmentBlock>()
                .as_mut()
                .image_base_address = base;
        }
    }

    /// populate_process_parameters - Mengisi seluruh field `UNICODE_STRING`, handle stdio, dan blok `Environment`.
    ///
    /// # Parameters
    /// - `image_path_dos`: Path DOS Windows executable utama (mis. `D:\App.exe`).
    /// - `command_line_dos`: Command line penuh dengan `argv[0]` DOS Windows.
    /// - `current_dir_dos`: Direktori kerja awal DOS Windows.
    /// - `window_title`: Judul window/proses awal.
    /// - `env_utf16`: Blok environment UTF-16LE berakhiran double-NUL.
    /// - `stdio`: Handle `[stdin, stdout, stderr]`.
    pub fn populate_process_parameters(
        &self,
        image_path_dos: &str,
        command_line_dos: &str,
        current_dir_dos: &str,
        window_title: &str,
        env_utf16: &[u16],
        stdio: [u64; 3],
    ) {
        let _guard = self.params_lock.lock();
        let arena_raw = self.params_arena.as_ptr();
        let mut cursor = ARENA_STRINGS_OFFSET;

        // SAFETY: Seluruh penulisan berada dalam batas `params_arena` (`PARAMS_ARENA_SIZE`) dan `peb_mapping`.
        unsafe {
            let params = self
                .peb_mapping
                .as_ptr()
                .add(PEB_PROCESS_PARAMETERS_OFFSET)
                .cast::<RtlUserProcessParametersFull>();
            (*params).maximum_length = PEB_PROCESS_PARAMETERS_BLOCK_SIZE;
            (*params).length = PEB_PROCESS_PARAMETERS_BLOCK_SIZE;
            (*params).flags = PROCESS_PARAMS_FLAG_NORMALIZED;
            (*params).debug_flags = 0;
            (*params).std_input = stdio[0];
            (*params).std_output = stdio[1];
            (*params).std_error = stdio[2];

            // Pre-allocate mutable CurrentDirectory buffer at fixed offset so updates preserve pointer.
            let cwd_buf = arena_raw.add(ARENA_CURRENT_DIR_OFFSET).cast::<u16>();
            let cwd_ustr = write_utf16_into_fixed_slot(
                cwd_buf,
                ARENA_CURRENT_DIR_MAX_WORDS,
                current_dir_dos,
            );
            (*params).current_dir_dos_path = cwd_ustr;

            (*params).dll_path =
                append_utf16_into_arena(arena_raw, &mut cursor, ARENA_STRINGS_LIMIT, DEFAULT_DLL_PATH);
            let img_ustr = append_utf16_into_arena(
                arena_raw,
                &mut cursor,
                ARENA_STRINGS_LIMIT,
                image_path_dos,
            );
            (*params).image_path_name = img_ustr;
            if img_ustr.buffer != 0 {
                let img_ptr = core::ptr::with_exposed_provenance_mut::<u16>(
                    usize::try_from(img_ustr.buffer).unwrap_or(0),
                );
                let words = usize::from(img_ustr.length) / 2;
                self.image_path_ptr.store(img_ptr, Ordering::Release);
                self.image_path_words.store(words, Ordering::Release);
                if ACTIVE_PEB_PTR.load(Ordering::Acquire) == core::ptr::from_ref(self).cast_mut() {
                    ACTIVE_IMAGE_PATH_PTR.store(img_ptr, Ordering::Release);
                    ACTIVE_IMAGE_PATH_WORDS.store(words, Ordering::Release);
                }
            }
            (*params).command_line = append_utf16_into_arena(
                arena_raw,
                &mut cursor,
                ARENA_STRINGS_LIMIT,
                command_line_dos,
            );
            (*params).window_title =
                append_utf16_into_arena(arena_raw, &mut cursor, ARENA_STRINGS_LIMIT, window_title);
            (*params).desktop_info = append_utf16_into_arena(
                arena_raw,
                &mut cursor,
                ARENA_STRINGS_LIMIT,
                DEFAULT_DESKTOP_INFO,
            );

            let env_dst = arena_raw.add(ARENA_ENV_OFFSET).cast::<u16>();
            let max_words = ARENA_ENV_MAX_BYTES / 2;
            let copy_words = env_utf16.len().min(max_words.saturating_sub(2));
            for (idx, &w) in env_utf16.iter().take(copy_words).enumerate() {
                env_dst.add(idx).write_unaligned(w);
            }
            let total_words = if copy_words >= 2
                && env_utf16[copy_words - 1] == 0
                && env_utf16[copy_words - 2] == 0
            {
                copy_words
            } else {
                env_dst.add(copy_words).write_unaligned(0);
                env_dst.add(copy_words + 1).write_unaligned(0);
                copy_words + 2
            };
            (*params).environment = u64::try_from(env_dst.addr()).unwrap_or(0);
            (*params).environment_size = u64::try_from(total_words.saturating_mul(2)).unwrap_or(0);
        }
    }

    /// update_current_directory - Memperbarui isi `CurrentDirectory.DosPath` di tempat tanpa memindahkan pointer.
    ///
    /// # Parameters
    /// - `new_dir_dos`: Path direktori DOS Windows baru.
    pub fn update_current_directory(&self, new_dir_dos: &str) {
        let _guard = self.params_lock.lock();
        // SAFETY: Buffer `ARENA_CURRENT_DIR_OFFSET` berukuran tetap `ARENA_CURRENT_DIR_MAX_WORDS` words.
        unsafe {
            let cwd_buf = self
                .params_arena
                .as_ptr()
                .add(ARENA_CURRENT_DIR_OFFSET)
                .cast::<u16>();
            let ustr = write_utf16_into_fixed_slot(cwd_buf, ARENA_CURRENT_DIR_MAX_WORDS, new_dir_dos);
            let params = self
                .peb_mapping
                .as_ptr()
                .add(PEB_PROCESS_PARAMETERS_OFFSET)
                .cast::<RtlUserProcessParametersFull>();
            (*params).current_dir_dos_path = ustr;
        }
    }

    /// image_path_utf16 - Mengembalikan irisan UTF-16LE `ImagePathName` tanpa terminator NUL.
    ///
    /// # Returns
    /// `Some(&[u16])` bila `populate_process_parameters` sudah mengisi `ImagePathName`.
    pub fn image_path_utf16(&self) -> Option<&[u16]> {
        let ptr = self.image_path_ptr.load(Ordering::Acquire);
        let words = self.image_path_words.load(Ordering::Acquire);
        if ptr.is_null() || words == 0 {
            return None;
        }
        // SAFETY: Buffer `ImagePathName` di dalam `params_arena` bersifat immutable setelah diisi.
        Some(unsafe { core::slice::from_raw_parts(ptr.cast_const(), words) })
    }

    /// register_as_active - Mendaftarkan `self` sebagai `PEB` aktif proses untuk worker thread & callback async.
    ///
    /// # Safety
    /// Pemanggil wajib memanggil `unregister_if_active` sebelum `self` di-drop.
    pub unsafe fn register_as_active(&self) {
        let ptr = core::ptr::from_ref(self).cast_mut();
        ACTIVE_PEB_PTR.store(ptr, Ordering::Release);
        ACTIVE_PEB_ADDR.store(self.peb_addr(), Ordering::Release);
        ACTIVE_IMAGE_PATH_PTR.store(self.image_path_ptr.load(Ordering::Acquire), Ordering::Release);
        ACTIVE_IMAGE_PATH_WORDS.store(
            self.image_path_words.load(Ordering::Acquire),
            Ordering::Release,
        );
    }

    /// unregister_if_active - Mengosongkan pointer global `ACTIVE_PEB_*` bila masih menunjuk `self`.
    pub fn unregister_if_active(&self) {
        let ptr = core::ptr::from_ref(self).cast_mut();
        if ACTIVE_PEB_PTR
            .compare_exchange(
                ptr,
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            ACTIVE_PEB_ADDR.store(0, Ordering::Release);
            ACTIVE_IMAGE_PATH_PTR.store(core::ptr::null_mut(), Ordering::Release);
            ACTIVE_IMAGE_PATH_WORDS.store(0, Ordering::Release);
        }
    }
}

impl Drop for ProcessPeb {
    fn drop(&mut self) {
        self.unregister_if_active();
        if let Some(peb_len) = NonZeroUsize::new(PEB_PAGE_SIZE) {
            let _ = sys_munmap(self.peb_mapping, peb_len);
        }
        if let Some(arena_len) = NonZeroUsize::new(PARAMS_ARENA_SIZE) {
            let _ = sys_munmap(self.params_arena, arena_len);
        }
    }
}

/// active_peb_addr - Mengembalikan alamat `ProcessPeb` aktif proses (`0` jika belum dipasang).
pub fn active_peb_addr() -> u64 {
    ACTIVE_PEB_ADDR.load(Ordering::Acquire)
}

/// update_active_current_directory - Memperbarui `PEB->ProcessParameters->CurrentDirectory` bila aktif.
///
/// # Parameters
/// - `new_dir_dos`: Path direktori DOS Windows baru.
pub fn update_active_current_directory(new_dir_dos: &str) {
    let ptr = ACTIVE_PEB_PTR.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: `ACTIVE_PEB_PTR` dijaga oleh `ActiveProcessPebGuard` sampai seluruh thread selesai.
        unsafe { (*ptr).update_current_directory(new_dir_dos) };
    }
}

/// active_peb_image_path_utf16 - Mengembalikan irisan UTF-16LE `ImagePathName` dari `ProcessPeb` aktif.
///
/// # Returns
/// `Some(&[u16])` bila proses aktif memiliki `ProcessPeb` dengan `ImagePathName` terisi.
pub fn active_peb_image_path_utf16() -> Option<&'static [u16]> {
    let ptr = ACTIVE_IMAGE_PATH_PTR.load(Ordering::Acquire);
    let words = ACTIVE_IMAGE_PATH_WORDS.load(Ordering::Acquire);
    if ptr.is_null() || words == 0 {
        return None;
    }
    // SAFETY: Buffer `ImagePathName` pada arena `ProcessPeb` bersifat immutable selama guard hidup.
    Some(unsafe { core::slice::from_raw_parts(ptr.cast_const(), words) })
}

/// active_peb_append_ldr_module - Menambahkan modul ke `PEB->Ldr` aktif jika terpasang.
pub fn active_peb_append_ldr_module(
    base: u64,
    entry_point: u64,
    size_of_image: u32,
    full_path_utf16: &[u16],
    base_name_utf16: &[u16],
    include_in_init_order: bool,
    flags: u32,
) {
    let ptr = ACTIVE_PEB_PTR.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: `ACTIVE_PEB_PTR` dijaga `ActiveProcessPebGuard`.
        unsafe {
            let _ = (*ptr).append_ldr_module(
                base,
                entry_point,
                size_of_image,
                full_path_utf16,
                base_name_utf16,
                include_in_init_order,
                flags,
            );
        }
    }
}

/// active_peb_prepend_ldr_module - Menyisipkan executable utama ke kepala `PEB->Ldr` aktif.
pub fn active_peb_prepend_ldr_module(
    base: u64,
    entry_point: u64,
    size_of_image: u32,
    full_path_utf16: &[u16],
    base_name_utf16: &[u16],
    flags: u32,
) {
    let ptr = ACTIVE_PEB_PTR.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: `ACTIVE_PEB_PTR` dijaga `ActiveProcessPebGuard`.
        unsafe {
            let _ = (*ptr).prepend_ldr_module(
                base,
                entry_point,
                size_of_image,
                full_path_utf16,
                base_name_utf16,
                flags,
            );
        }
    }
}

/// active_peb_enum_ldr_module_bases - Mengembalikan `DllBase` dari `PEB->Ldr` aktif jika terpasang.
pub fn active_peb_enum_ldr_module_bases() -> Option<smallvec::SmallVec<[u64; 64]>> {
    let ptr = ACTIVE_PEB_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ACTIVE_PEB_PTR` dijaga `ActiveProcessPebGuard`.
    Some(unsafe { (*ptr).enum_ldr_module_bases() })
}

/// active_peb_unlink_ldr_module - Melepas modul dari `PEB->Ldr` aktif jika terpasang.
pub fn active_peb_unlink_ldr_module(base: u64) {
    let ptr = ACTIVE_PEB_PTR.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: `ACTIVE_PEB_PTR` dijaga `ActiveProcessPebGuard`.
        unsafe {
            let _ = (*ptr).unlink_ldr_module(base);
        }
    }
}

/// ActiveProcessPebGuard - Guard RAII yang menjaga `ACTIVE_PEB_*` terpasang selama proses berjalan.
pub struct ActiveProcessPebGuard<'a> {
    peb: &'a ProcessPeb,
}

impl<'a> ActiveProcessPebGuard<'a> {
    /// install - Memasang referensi `ProcessPeb` sebagai PEB aktif proses.
    ///
    /// # Parameters
    /// - `peb`: Referensi `ProcessPeb` yang hidup melampaui seluruh thread worker.
    pub fn install(peb: &'a ProcessPeb) -> Self {
        // SAFETY: `Drop` memanggil `unregister_if_active()` sebelum borrow `'a` berakhir.
        unsafe { peb.register_as_active() };
        Self { peb }
    }
}

impl Drop for ActiveProcessPebGuard<'_> {
    fn drop(&mut self) {
        self.peb.unregister_if_active();
    }
}

unsafe fn write_utf16_into_fixed_slot(
    dst: *mut u16,
    max_words: usize,
    text: &str,
) -> UnicodeStringLayout {
    if max_words == 0 {
        return UnicodeStringLayout::default();
    }
    let wide = utf8_to_utf16le(text);
    let copy_words = wide.len().min(max_words.saturating_sub(1));
    // SAFETY: Pemanggil menjamin `dst` writable sepanjang `max_words` elemen `u16`.
    unsafe {
        for (idx, &w) in wide.iter().take(copy_words).enumerate() {
            dst.add(idx).write_unaligned(w);
        }
        dst.add(copy_words).write_unaligned(0);
    }
    let byte_len = u16::try_from(copy_words.saturating_mul(2)).unwrap_or(u16::MAX);
    let max_bytes = u16::try_from(max_words.saturating_mul(2)).unwrap_or(u16::MAX);
    UnicodeStringLayout {
        length: byte_len,
        maximum_length: max_bytes,
        padding0: 0,
        buffer: u64::try_from(dst.addr()).unwrap_or(0),
    }
}

unsafe fn append_utf16_into_arena(
    arena_raw: *mut u8,
    cursor: &mut usize,
    limit: usize,
    text: &str,
) -> UnicodeStringLayout {
    // Pastikan alignment 2 byte untuk UTF-16LE.
    let aligned = (*cursor + 1) & !1;
    if aligned + 2 > limit {
        return UnicodeStringLayout::default();
    }
    let wide = utf8_to_utf16le(text);
    let avail_words = (limit - aligned) / 2;
    let copy_words = wide.len().min(avail_words.saturating_sub(1));
    // SAFETY: `aligned + (copy_words + 1) * 2 <= limit <= PARAMS_ARENA_SIZE`.
    let dst = unsafe { arena_raw.add(aligned).cast::<u16>() };
    // SAFETY: `dst` valid writable untuk `copy_words + 1` kata UTF-16LE.
    let ustr = unsafe { write_utf16_into_fixed_slot(dst, copy_words.saturating_add(1), text) };
    *cursor = aligned.saturating_add((copy_words.saturating_add(1)).saturating_mul(2));
    ustr
}
