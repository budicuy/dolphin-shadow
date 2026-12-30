// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi Wave 3A untuk `kernel32.dll` (hot-path fungsional + delegasi stub dingin).

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::VirtualAddress;
use smallvec::SmallVec;
use windows_runtime::core::nt_types::{FileDescriptorRaw, Handle};
use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend};
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use crate::platform::filesystem::DirectoryEntryKind;
use crate::runtime::process_manager::{
    ModuleEntry32WLayout, ProcessEntry32WLayout, ProcessInformationLayout, ProcessSpawnRequest,
    StartupInfoWLayout, ThreadEntry32Layout,
};
use crate::platform::syscall::{
    AT_REMOVEDIR, Errno, FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, MFD_CLOEXEC, O_CLOEXEC,
    O_CREAT, O_DIRECTORY, O_EXCL, O_PATH, O_RDONLY, O_RDWR, PROT_READ, PROT_WRITE, S_IFDIR,
    S_IFMT, SEEK_CUR, SEEK_END, SEEK_SET, sys_clock_gettime_monotonic_ns,
    sys_clock_gettime_realtime_ns, sys_close, sys_exit_group, sys_fstat_size, sys_ftruncate,
    sys_getpid, sys_lseek, sys_lstat, sys_memfd_create, sys_mmap, sys_munmap, sys_openat,
    sys_pipe2, sys_unlinkat,
};
use crate::runtime::sync_primitives::{CriticalSectionLayout, SrwLockLayout};
use crate::win64_api::{
    set_current_last_error, trace_named_call, win64_get_module_file_name_a,
    win64_get_module_file_name_w, win64_heap_alloc, win64_heap_free,
    win64_initialize_critical_section, win64_load_library_a, win64_load_library_w, win64_sleep,
    with_active_runtime,
};

const MAP_SHARED: i32 = 0x01;
const SNAP_HANDLE_TAG: u32 = 0x8000_0000;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const POINTER_ENCODE_KEY: usize = 0x5A3C_9E1B_74D2_6F81;
const EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;

static ERROR_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static CONSOLE_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(7);
static UNHANDLED_FILTER: AtomicU64 = AtomicU64::new(0);
static NEXT_FIND_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
static NEXT_MAP_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

// Penyimpanan ringan untuk sesi FindFirstFile/NextFile & snapshot Toolhelp32 (tanpa lock berat).
struct FindSession {
    id: u32,
    entries: SmallVec<[crate::platform::filesystem::DirectoryEntryInfo; 32]>,
    pattern_lower: SmallVec<[u8; 64]>,
    cursor: usize,
}

struct ProcessSnapSession {
    id: u32,
    items: SmallVec<[crate::runtime::process_manager::ProcessSnapshotItem; 4]>,
    cursor: usize,
}

struct FileMappingRecord {
    id: u32,
    fd: Option<FileDescriptor>,
    size: usize,
    writable: bool,
}

struct MappedViewRecord {
    addr: usize,
    len: usize,
}

static FIND_SESSIONS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<FindSession>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
static SNAP_SESSIONS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<ProcessSnapSession>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
static FILE_MAPPINGS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<FileMappingRecord>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
static MAPPED_VIEWS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<MappedViewRecord>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
static SLIST_LOCK: crate::runtime::sync_primitives::FutexLock<()> =
    crate::runtime::sync_primitives::FutexLock::new(());

/// release_find_or_snap_session - Membersihkan sesi `FindFirstFile*` atau `Toolhelp32` saat `CloseHandle`.
pub(crate) fn release_find_or_snap_session(id: u32) {
    if (id & SNAP_HANDLE_TAG) != 0 {
        SNAP_SESSIONS.lock().retain(|s| s.id != id);
    } else {
        FIND_SESSIONS.lock().retain(|s| s.id != id);
    }
}

/// register_inherited_file_mapping - Mendaftarkan fd `FileMapping` hasil pewarisan / `SCM_RIGHTS`.
pub(crate) fn register_inherited_file_mapping(
    fd: FileDescriptor,
    size: usize,
    writable: bool,
) -> u32 {
    let id = NEXT_MAP_ID.fetch_add(1, Ordering::Relaxed).max(1);
    FILE_MAPPINGS.lock().push(FileMappingRecord {
        id,
        fd: Some(fd),
        size,
        writable,
    });
    id
}

/// file_mapping_size_for_id - Mengembalikan ukuran byte mapping berdasarkan ID internal.
pub(crate) fn file_mapping_size_for_id(id: u32) -> Option<usize> {
    let guard = FILE_MAPPINGS.lock();
    guard.iter().find(|r| r.id == id).map(|r| r.size)
}

/// file_mapping_export_info - Mengekspor `(dup_fd, size, writable)` untuk pewarisan / `SCM_RIGHTS`.
pub(crate) fn file_mapping_export_info(id: u32) -> Option<(FileDescriptor, usize, bool)> {
    let (fd, size, writable) = {
        let guard = FILE_MAPPINGS.lock();
        let rec = guard.iter().find(|r| r.id == id)?;
        (rec.fd?, rec.size, rec.writable)
    };
    let dup_fd = crate::platform::syscall::sys_dup(fd).ok()?;
    Some((dup_fd, size, writable))
}

/// file_mapping_is_writable - Mengembalikan apakah handle `FileMapping` memiliki hak tulis.
pub(crate) fn file_mapping_is_writable(id: u32) -> Option<bool> {
    let guard = FILE_MAPPINGS.lock();
    guard.iter().find(|r| r.id == id).map(|r| r.writable)
}

/// set_file_mapping_writable - Memperbarui hak tulis handle `FileMapping` lokal hasil duplikasi.
pub(crate) fn set_file_mapping_writable(id: u32, writable: bool) {
    let mut guard = FILE_MAPPINGS.lock();
    if let Some(rec) = guard.iter_mut().find(|r| r.id == id) {
        rec.writable = writable;
    }
}

/// release_file_mapping - Menutup fd duplikat dan menghapus metadata `CreateFileMapping*`.
pub(crate) fn release_file_mapping(id: u32) {
    let removed = {
        let mut guard = FILE_MAPPINGS.lock();
        guard
            .iter()
            .position(|rec| rec.id == id)
            .map(|pos| guard.remove(pos))
    };
    if let Some(rec) = removed
        && let Some(fd) = rec.fd
    {
        let _ = sys_close(fd);
    }
}
static ENV_STORE: crate::runtime::sync_primitives::FutexLock<
    alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
> = crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
static CURRENT_DIR: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<u8>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
static CMD_LINE_UTF8_PTR: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static CMD_LINE_WIDE_PTR: core::sync::atomic::AtomicPtr<u16> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// SListEntryLayout - Node singly linked list Win64 (`SLIST_ENTRY`, 16 byte).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SListEntryLayout {
    /// Alamat node berikutnya.
    pub next: u64,
    /// Padding penyelarasan 16 byte.
    pub padding: u64,
}

const _: () = assert!(core::mem::size_of::<SListEntryLayout>() == 16);

/// SListHeaderLayout - Header singly linked list Win64 (`SLIST_HEADER`, 16 byte).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SListHeaderLayout {
    /// Alamat node kepala (ter-masking 64-bit).
    pub head: u64,
    /// Counter kedalaman dan sequence.
    pub depth_seq: u64,
}

const _: () = assert!(core::mem::size_of::<SListHeaderLayout>() == 16);

/// Win32FindDataWLayout - Layout ABI `WIN32_FIND_DATAW` (592 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Win32FindDataWLayout {
    /// Atribut berkas (`FILE_ATTRIBUTE_*`).
    pub dw_file_attributes: u32,
    /// Waktu pembuatan.
    pub ft_creation_time: [u32; 2],
    /// Waktu akses terakhir.
    pub ft_last_access_time: [u32; 2],
    /// Waktu modifikasi terakhir.
    pub ft_last_write_time: [u32; 2],
    /// Ukuran berkas 32-bit atas.
    pub n_file_size_high: u32,
    /// Ukuran berkas 32-bit bawah.
    pub n_file_size_low: u32,
    /// Cadangan (`0`).
    pub dw_reserved0: u32,
    /// Cadangan (`0`).
    pub dw_reserved1: u32,
    /// Nama berkas UTF-16LE (`MAX_PATH = 260`).
    pub c_file_name: [u16; 260],
    /// Nama alternatif 8.3 (kosong).
    pub c_alternate_file_name: [u16; 14],
}

impl Default for Win32FindDataWLayout {
    fn default() -> Self {
        Self {
            dw_file_attributes: 0,
            ft_creation_time: [0; 2],
            ft_last_access_time: [0; 2],
            ft_last_write_time: [0; 2],
            n_file_size_high: 0,
            n_file_size_low: 0,
            dw_reserved0: 0,
            dw_reserved1: 0,
            c_file_name: [0; 260],
            c_alternate_file_name: [0; 14],
        }
    }
}

const _: () = assert!(core::mem::size_of::<Win32FindDataWLayout>() == 592);
const _: () = assert!(core::mem::offset_of!(Win32FindDataWLayout, c_file_name) == 44);

/// Win32FindDataALayout - Layout ABI `WIN32_FIND_DATAA` (320 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Win32FindDataALayout {
    /// Atribut berkas (`FILE_ATTRIBUTE_*`).
    pub dw_file_attributes: u32,
    /// Waktu pembuatan.
    pub ft_creation_time: [u32; 2],
    /// Waktu akses terakhir.
    pub ft_last_access_time: [u32; 2],
    /// Waktu modifikasi terakhir.
    pub ft_last_write_time: [u32; 2],
    /// Ukuran berkas 32-bit atas.
    pub n_file_size_high: u32,
    /// Ukuran berkas 32-bit bawah.
    pub n_file_size_low: u32,
    /// Cadangan (`0`).
    pub dw_reserved0: u32,
    /// Cadangan (`0`).
    pub dw_reserved1: u32,
    /// Nama berkas ANSI (`MAX_PATH = 260`).
    pub c_file_name: [u8; 260],
    /// Nama alternatif 8.3 (kosong).
    pub c_alternate_file_name: [u8; 14],
}

impl Default for Win32FindDataALayout {
    fn default() -> Self {
        Self {
            dw_file_attributes: 0,
            ft_creation_time: [0; 2],
            ft_last_access_time: [0; 2],
            ft_last_write_time: [0; 2],
            n_file_size_high: 0,
            n_file_size_low: 0,
            dw_reserved0: 0,
            dw_reserved1: 0,
            c_file_name: [0; 260],
            c_alternate_file_name: [0; 14],
        }
    }
}

const _: () = assert!(core::mem::size_of::<Win32FindDataALayout>() == 320);

/// OsVersionInfoWLayout - Struct ABI `OSVERSIONINFOW` (276 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OsVersionInfoWLayout {
    /// Ukuran struct (`276`).
    pub dw_os_version_info_size: u32,
    /// Versi mayor (`10`).
    pub dw_major_version: u32,
    /// Versi minor (`0`).
    pub dw_minor_version: u32,
    /// Build number (`19045`).
    pub dw_build_number: u32,
    /// Platform ID (`VER_PLATFORM_WIN32_NT = 2`).
    pub dw_platform_id: u32,
    /// Deskripsi service pack (`[u16; 128]`).
    pub sz_csd_version: [u16; 128],
}

const _: () = assert!(core::mem::size_of::<OsVersionInfoWLayout>() == 276);

/// MemoryStatusExLayout - Struct ABI `MEMORYSTATUSEX` (64 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryStatusExLayout {
    /// Ukuran struct (`64`).
    pub dw_length: u32,
    /// Beban memori persen (`0..100`).
    pub dw_memory_load: u32,
    /// Total RAM fisik.
    pub ull_total_phys: u64,
    /// Sisa RAM fisik.
    pub ull_avail_phys: u64,
    /// Total pagefile.
    pub ull_total_page_file: u64,
    /// Sisa pagefile.
    pub ull_avail_page_file: u64,
    /// Total virtual memory.
    pub ull_total_virtual: u64,
    /// Sisa virtual memory.
    pub ull_avail_virtual: u64,
    /// Direservasi (`0`).
    pub ull_avail_extended_virtual: u64,
}

const _: () = assert!(core::mem::size_of::<MemoryStatusExLayout>() == 64);

fn read_wide_string(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut units = SmallVec::<[u16; 128]>::new();
    for idx in 0..4096usize {
        // SAFETY: Pemanggil Win64 menjamin string UTF-16LE null-terminated.
        let unit = unsafe { ptr.add(idx).read_unaligned() };
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    let utf8 = utf16le_to_utf8(&units);
    let mut out = SmallVec::<[u8; 256]>::new();
    out.extend_from_slice(&utf8);
    Some(out)
}

fn read_ansi_string(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = SmallVec::<[u8; 256]>::new();
    for idx in 0..4096usize {
        // SAFETY: Pemanggil Win64 menjamin string C null-terminated.
        let byte = unsafe { ptr.add(idx).read() };
        if byte == 0 {
            break;
        }
        out.push(byte);
    }
    Some(out)
}

fn write_wide_cstr(dst: *mut u16, cap: u32, text: &str) -> u32 {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let wide = utf8_to_utf16le(text);
    let max_copy = usize::try_from(cap.saturating_sub(1)).unwrap_or(0);
    let count = wide.len().min(max_copy);
    for (idx, unit) in wide.iter().take(count).enumerate() {
        // SAFETY: `idx < count < cap` berada di dalam buffer `dst`.
        unsafe { dst.add(idx).write_unaligned(*unit) };
    }
    // SAFETY: `count < cap`, ruang null terminator terjamin.
    unsafe { dst.add(count).write_unaligned(0) };
    u32::try_from(count).unwrap_or(0)
}

fn write_ansi_cstr(dst: *mut u8, cap: u32, text: &str) -> u32 {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let bytes = text.as_bytes();
    let max_copy = usize::try_from(cap.saturating_sub(1)).unwrap_or(0);
    let count = bytes.len().min(max_copy);
    // SAFETY: `count < cap`, buffer valid.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, count);
        dst.add(count).write(0);
    }
    u32::try_from(count).unwrap_or(0)
}

fn unix_sec_to_filetime(unix_sec: i64) -> [u32; 2] {
    let ft = i128::from(unix_sec)
        .saturating_mul(10_000_000)
        .saturating_add(EPOCH_DIFF_100NS)
        .max(0);
    let raw = u64::try_from(ft).unwrap_or(0);
    [
        u32::try_from(raw & 0xFFFF_FFFF).unwrap_or(0),
        u32::try_from(raw >> 32).unwrap_or(0),
    ]
}

fn wildcard_match_ci(pattern: &[u8], text: &[u8]) -> bool {
    if pattern == b"*" || pattern == b"*.*" {
        return true;
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < text.len() {
        if pi < pattern.len()
            && (pattern[pi] == b'?' || pattern[pi].eq_ignore_ascii_case(&text[ti]))
        {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn split_dir_and_pattern(win_path: &str) -> (&str, &str) {
    match win_path.rfind(['\\', '/']) {
        Some(pos) => {
            let dir = if pos == 2 && win_path.as_bytes().get(1) == Some(&b':') {
                win_path.get(..3).unwrap_or(win_path)
            } else {
                win_path.get(..pos).unwrap_or(".")
            };
            let pat = win_path.get(pos + 1..).unwrap_or("*");
            (dir, if pat.is_empty() { "*" } else { pat })
        }
        None => (".", if win_path.is_empty() { "*" } else { win_path }),
    }
}

/// k32_initialize_slist_head - Menginisialisasi `SLIST_HEADER`.
extern "win64" fn k32_initialize_slist_head(head: *mut SListHeaderLayout) {
    if !head.is_null() {
        // SAFETY: `head` non-null dan writable 16 byte.
        unsafe {
            head.write(SListHeaderLayout {
                head: 0,
                depth_seq: 0,
            });
        }
    }
}

/// k32_interlocked_push_entry_slist - Mendorong node baru ke kepala `SLIST`.
extern "win64" fn k32_interlocked_push_entry_slist(
    head: *mut SListHeaderLayout,
    entry: *mut SListEntryLayout,
) -> *mut SListEntryLayout {
    if head.is_null() || entry.is_null() {
        return core::ptr::null_mut();
    }
    let _guard = SLIST_LOCK.lock();
    // SAFETY: Dilindungi `SLIST_LOCK` untuk mencegah ABA; `expose_provenance` menjaga strict provenance.
    unsafe {
        let prev = (*head).head;
        (*entry).next = prev;
        (*head).head = u64::try_from(entry.expose_provenance()).unwrap_or(0);
        (*head).depth_seq = (*head).depth_seq.wrapping_add(1);
        core::ptr::with_exposed_provenance_mut(usize::try_from(prev).unwrap_or(0))
    }
}

/// k32_interlocked_pop_entry_slist - Mengeluarkan node teratas dari `SLIST`.
extern "win64" fn k32_interlocked_pop_entry_slist(
    head: *mut SListHeaderLayout,
) -> *mut SListEntryLayout {
    if head.is_null() {
        return core::ptr::null_mut();
    }
    let _guard = SLIST_LOCK.lock();
    // SAFETY: Dilindungi `SLIST_LOCK`; setiap node dorongan mengekspose provenance-nya.
    unsafe {
        let prev = (*head).head;
        if prev == 0 {
            return core::ptr::null_mut();
        }
        let prev_ptr: *mut SListEntryLayout =
            core::ptr::with_exposed_provenance_mut(usize::try_from(prev).unwrap_or(0));
        (*head).head = (*prev_ptr).next;
        (*head).depth_seq = (*head).depth_seq.wrapping_add(1);
        prev_ptr
    }
}

/// k32_interlocked_flush_slist - Mengosongkan seluruh `SLIST` secara atomik.
extern "win64" fn k32_interlocked_flush_slist(
    head: *mut SListHeaderLayout,
) -> *mut SListEntryLayout {
    if head.is_null() {
        return core::ptr::null_mut();
    }
    let _guard = SLIST_LOCK.lock();
    // SAFETY: Dilindungi `SLIST_LOCK`; mengosongkan head dan mengembalikan node teratas sebelumnya.
    unsafe {
        let prev = (*head).head;
        (*head).head = 0;
        (*head).depth_seq = (*head).depth_seq.wrapping_add(1);
        core::ptr::with_exposed_provenance_mut(usize::try_from(prev).unwrap_or(0))
    }
}

/// k32_encode_pointer - Mengodekan pointer dengan kunci proses tanpa melanggar strict provenance.
pub extern "win64" fn k32_encode_pointer(ptr: *mut u8) -> *mut u8 {
    ptr.map_addr(|addr| addr ^ POINTER_ENCODE_KEY)
}

/// k32_decode_pointer - Mengembalikan pointer asli hasil `EncodePointer`.
pub extern "win64" fn k32_decode_pointer(ptr: *mut u8) -> *mut u8 {
    ptr.map_addr(|addr| addr ^ POINTER_ENCODE_KEY)
}

/// k32_init_once_begin_initialize - Memulai inisialisasi satu kali (`INIT_ONCE`).
pub(crate) extern "win64" fn k32_init_once_begin_initialize(
    init_once: *mut u64,
    _flags: u32,
    pending_out: *mut i32,
    context_out: *mut *mut u8,
) -> i32 {
    if init_once.is_null() || pending_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `init_once` dan `pending_out` non-null writable.
    let state = unsafe { AtomicU64::from_ptr(init_once) };
    loop {
        let cur = state.load(Ordering::Acquire);
        if (cur & 3) == 2 {
            if !context_out.is_null() {
                let ctx_addr = usize::try_from(cur & !3u64).unwrap_or(0);
                // SAFETY: `context_out` non-null writable; pointer disimpan saat `InitOnceComplete`.
                unsafe { context_out.write(core::ptr::with_exposed_provenance_mut(ctx_addr)) };
            }
            // SAFETY: `pending_out` valid.
            unsafe { pending_out.write(0) };
            return 1;
        }
        if (cur & 3) == 0 {
            if state
                .compare_exchange_weak(cur, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // SAFETY: `pending_out` valid.
                unsafe { pending_out.write(1) };
                return 1;
            }
        } else {
            let _ = crate::platform::syscall::sys_sched_yield();
        }
    }
}

/// k32_init_once_complete - Menandai selesainya inisialisasi `INIT_ONCE`.
pub(crate) extern "win64" fn k32_init_once_complete(
    init_once: *mut u64,
    flags: u32,
    context: *mut u8,
) -> i32 {
    if init_once.is_null() {
        return 0;
    }
    // SAFETY: `init_once` non-null writable.
    let state = unsafe { AtomicU64::from_ptr(init_once) };
    if (flags & 1) != 0 {
        state.store(0, Ordering::Release);
    } else {
        let ctx_bits = u64::try_from(context.addr()).unwrap_or(0) & !3u64;
        state.store(ctx_bits | 2, Ordering::Release);
    }
    1
}

extern "win64" fn k32_init_cs_spin_count(cs: *mut CriticalSectionLayout, _spin: u32) -> i32 {
    win64_initialize_critical_section(cs);
    1
}

extern "win64" fn k32_init_cs_ex(
    cs: *mut CriticalSectionLayout,
    _spin: u32,
    _flags: u32,
) -> i32 {
    win64_initialize_critical_section(cs);
    1
}

extern "win64" fn k32_try_acquire_srw_exclusive(lock: *mut SrwLockLayout) -> u8 {
    if lock.is_null() {
        return 0;
    }
    // SAFETY: `lock` non-null dan valid 8 byte; memakai bit eksklusif `SRW_EXCLUSIVE_BIT = 0x8000_0000`.
    let state = unsafe { &(*lock).state };
    let cur = state.load(Ordering::Acquire);
    if (cur & 0xBFFF_FFFF) != 0 {
        return 0;
    }
    u8::from(
        state
            .compare_exchange(cur, cur | 0x8000_0000, Ordering::AcqRel, Ordering::Acquire)
            .is_ok(),
    )
}

extern "win64" fn k32_is_debugger_present() -> i32 {
    0
}

extern "win64" fn k32_is_processor_feature_present(feature: u32) -> i32 {
    // MMX(3), SSE(6), SSE2(10), PAE(9), RDTSC(8), CMPXCHG16B(14), XSAVE(17), RDRAND(28)
    let supported = matches!(feature, 3 | 6 | 8 | 9 | 10 | 12 | 13 | 14 | 17 | 23 | 28 | 39 | 40);
    i32::from(supported)
}

extern "win64" fn k32_set_unhandled_exception_filter(handler: u64) -> u64 {
    UNHANDLED_FILTER.swap(handler, Ordering::AcqRel)
}

extern "win64" fn k32_unhandled_exception_filter(_ptrs: u64) -> i32 {
    0 // EXCEPTION_CONTINUE_SEARCH
}

extern "win64" fn k32_rtl_pc_to_file_header(pc: u64, base_out: *mut u64) -> u64 {
    let base = with_active_runtime(|state| {
        state
            .module_loader
            .get_module_handle_by_address(VirtualAddress::new(pc))
            .map(|h| h.0)
            .unwrap_or(0)
    })
    .unwrap_or(0);
    if !base_out.is_null() {
        // SAFETY: `base_out` non-null writable 8 byte.
        unsafe { base_out.write(base) };
    }
    base
}

extern "win64" fn k32_load_library_ex_a(name: *const u8, _file: u64, _flags: u32) -> u64 {
    win64_load_library_a(name)
}

extern "win64" fn k32_load_library_ex_w(name: *const u16, _file: u64, _flags: u32) -> u64 {
    win64_load_library_w(name)
}

extern "win64" fn k32_terminate_process(process: u64, exit_code: u32) -> i32 {
    let self_pid = crate::platform::syscall::sys_getpid();
    let target_pid = if process == u64::MAX {
        Some(self_pid)
    } else {
        with_active_runtime(|state| match state.handles.get(Handle(process)) {
            Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(proc_id)) => {
                state.process_manager.pid_for(proc_id)
            }
            Some(windows_runtime::core::handle_table::HandleEntry::RemoteProcess(pid)) => Some(pid.0),
            _ => None,
        })
        .flatten()
    };
    let Some(tpid) = target_pid else {
        set_current_last_error(windows_runtime::core::nt_types::Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "TerminateProcess", 0);
        return 0;
    };
    if tpid == self_pid {
        if crate::win64_api::is_loader_trace_enabled() {
            let mut msg = SmallVec::<[u8; 96]>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut crate::win64_api::StackFmtBuf(&mut msg),
                format_args!("[EXIT pid={self_pid}] TerminateProcess(0x{exit_code:x})\n"),
            );
            let _ = crate::platform::syscall::sys_write(
                crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
                &msg,
            );
        }
        crate::runtime::job_object::terminate_kill_on_close_jobs_on_exit();
        crate::ipc::namespace::run_exit_cleanup_hook();
        sys_exit_group(i32::from_ne_bytes(exit_code.to_ne_bytes()));
    }
    if crate::win64_api::is_loader_trace_enabled() {
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win64_api::StackFmtBuf(&mut msg),
            format_args!(
                "[PROC pid={self_pid}] TerminateProcess(target_pid={tpid}, code=0x{exit_code:x})\n"
            ),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, &msg);
    }
    let ok = i32::from(
        i32::try_from(tpid)
            .ok()
            .filter(|&p| p > 0)
            .is_some_and(|p| crate::platform::syscall::sys_kill(p, crate::platform::syscall::SIGKILL).is_ok()),
    );
    trace_named_call("kernel32.dll", "TerminateProcess", u64::try_from(ok).unwrap_or(0));
    ok
}

/// set_initial_command_line - Menetapkan command line proses awal dari path executable Windows.
///
/// # Parameters
/// - `exe_windows_path`: Path Windows executable utama (mis. `D:\App\app.exe`).
///
/// # Context
/// Menyimpan salinan ANSI dan UTF-16LE dengan tanda kutip ganda agar `GetCommandLineA/W`
/// selalu mengembalikan pointer stabil selama proses hidup.
pub(crate) fn set_initial_command_line(exe_windows_path: &str) {
    let mut ansi = alloc::vec::Vec::with_capacity(exe_windows_path.len().saturating_add(4));
    ansi.push(b'"');
    ansi.extend_from_slice(exe_windows_path.as_bytes());
    ansi.push(b'"');
    let text = core::str::from_utf8(&ansi).unwrap_or("\"app.exe\"");
    let mut wide = utf8_to_utf16le(text);
    wide.push(0);
    ansi.push(0);
    // Alokasikan salinan imutabel yang tidak pernah direalokasi/dibebaskan agar pointer
    // yang sudah dikembalikan oleh `GetCommandLineA/W` selalu valid bebas UAF.
    let ansi_leaked = alloc::boxed::Box::leak(ansi.into_boxed_slice());
    let wide_leaked = alloc::boxed::Box::leak(wide.into_vec().into_boxed_slice());
    CMD_LINE_UTF8_PTR.store(ansi_leaked.as_mut_ptr(), Ordering::Release);
    CMD_LINE_WIDE_PTR.store(wide_leaked.as_mut_ptr(), Ordering::Release);
}

/// set_initial_command_line_raw - Menetapkan command line proses awal secara bit-exact tanpa quoting ulang.
///
/// # Parameters
/// - `full_cmdline`: String command line Windows penuh dari `CreateProcessW` atau rekonstruksi CLI.
///
/// # Context
/// Dipakai oleh runner saat `WIN64_GUEST_CMDLINE_UTF8` atau argumen guest diteruskan agar
/// `GetCommandLineA/W` menerima isi persis termasuk tanda kutip dan switch `--...`.
pub(crate) fn set_initial_command_line_raw(full_cmdline: &str) {
    let mut ansi = alloc::vec::Vec::with_capacity(full_cmdline.len().saturating_add(1));
    ansi.extend_from_slice(full_cmdline.as_bytes());
    let mut wide = utf8_to_utf16le(full_cmdline);
    wide.push(0);
    ansi.push(0);
    let ansi_leaked = alloc::boxed::Box::leak(ansi.into_boxed_slice());
    let wide_leaked = alloc::boxed::Box::leak(wide.into_vec().into_boxed_slice());
    CMD_LINE_UTF8_PTR.store(ansi_leaked.as_mut_ptr(), Ordering::Release);
    CMD_LINE_WIDE_PTR.store(wide_leaked.as_mut_ptr(), Ordering::Release);
}

/// set_initial_current_dir - Menetapkan direktori kerja awal proses saat executable dimuat.
///
/// # Parameters
/// - `dir`: Path direktori Windows awal.
///
/// # Context
/// Dipanggil sekali pada saat inisialisasi image utama untuk mengisi `CURRENT_DIR`.
pub(crate) fn set_initial_current_dir(dir: &str) {
    let mut guard = CURRENT_DIR.lock();
    guard.clear();
    guard.extend_from_slice(dir.as_bytes());
}

extern "win64" fn k32_get_command_line_w() -> *const u16 {
    static FALLBACK_W: [u16; 9] = [
        b'a' as u16,
        b'p' as u16,
        b'p' as u16,
        b'.' as u16,
        b'e' as u16,
        b'x' as u16,
        b'e' as u16,
        0,
        0,
    ];
    let ptr = CMD_LINE_WIDE_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        FALLBACK_W.as_ptr()
    } else {
        ptr.cast_const()
    }
}

extern "win64" fn k32_get_command_line_a() -> *const u8 {
    static FALLBACK_A: &[u8] = b"app.exe\0";
    let ptr = CMD_LINE_UTF8_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        FALLBACK_A.as_ptr()
    } else {
        ptr.cast_const()
    }
}

extern "win64" fn k32_get_startup_info_w(info: *mut StartupInfoWLayout) {
    if !info.is_null() {
        // SAFETY: `info` non-null writable 104 byte.
        unsafe {
            info.write(StartupInfoWLayout {
                cb: 104,
                ..StartupInfoWLayout::default()
            });
        }
    }
}

extern "win64" fn k32_get_startup_info_a(info: *mut StartupInfoWLayout) {
    k32_get_startup_info_w(info);
}

extern "win64" fn k32_get_environment_strings_w() -> *mut u16 {
    let raw = win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, 4).cast::<u16>();
    if !raw.is_null() {
        // SAFETY: Dialokasikan 4 byte nol (`\0\0`).
        unsafe {
            raw.write_unaligned(0);
            raw.add(1).write_unaligned(0);
        }
    }
    raw
}

extern "win64" fn k32_free_environment_strings_w(ptr: *mut u16) -> i32 {
    if !ptr.is_null() {
        // SAFETY: `ptr` berasal dari `GetEnvironmentStringsW` (`win64_heap_alloc`).
        let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr.cast::<u8>()) };
    }
    1
}

extern "win64" fn k32_set_env_a(name: *const u8, value: *const u8) -> i32 {
    let Some(k) = read_ansi_string(name) else {
        return 0;
    };
    let mut store = ENV_STORE.lock();
    store.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&k));
    if let Some(v) = read_ansi_string(value) {
        store.push((k.to_vec(), v.to_vec()));
    }
    1
}

extern "win64" fn k32_set_env_w(name: *const u16, value: *const u16) -> i32 {
    let Some(k) = read_wide_string(name) else {
        return 0;
    };
    let mut store = ENV_STORE.lock();
    store.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&k));
    if let Some(v) = read_wide_string(value) {
        store.push((k.to_vec(), v.to_vec()));
    }
    1
}

/// lookup_env_value - Membaca variabel lingkungan dari `ENV_STORE` lalu `/proc/self/environ`.
///
static PROC_ENVIRON_CACHE: crate::runtime::sync_primitives::FutexLock<Option<alloc::vec::Vec<u8>>> =
    crate::runtime::sync_primitives::FutexLock::new(None);

/// set_env_value - Menetapkan/menimpa variabel lingkungan guest di `ENV_STORE` agar terbaca `GetEnvironmentVariable*`.
///
/// # Parameters
/// - `key`: Nama variabel ASCII (perbandingan tidak sensitif huruf besar/kecil).
/// - `val`: Nilai variabel dalam UTF-8/ASCII.
///
/// # Context
/// Dipakai oleh runner sebelum eksekusi PE64 agar variabel seperti `DXVK_STATE_CACHE_PATH`
/// terbaca DLL guest tanpa bergantung pada `/proc/self/environ` yang statis sejak `execve`.
pub fn set_env_value(key: &[u8], val: &[u8]) {
    if key.is_empty() {
        return;
    }
    let mut store = ENV_STORE.lock();
    if let Some(slot) = store
        .iter_mut()
        .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
    {
        slot.1 = val.to_vec();
    } else {
        store.push((key.to_vec(), val.to_vec()));
    }
}

fn load_proc_environ_once() -> alloc::vec::Vec<u8> {
    let mut raw = alloc::vec::Vec::new();
    let Ok(fd) = crate::platform::syscall::sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/proc/self/environ\0",
        crate::platform::syscall::O_RDONLY | O_CLOEXEC,
        0,
    ) else {
        return raw;
    };
    let mut chunk = [0u8; 4096];
    loop {
        match crate::platform::syscall::sys_read(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 256 * 1024 {
                    break;
                }
            }
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
    let _ = sys_close(fd);
    raw
}

/// # Parameters
/// - `key`: Nama variabel ASCII (perbandingan tidak sensitif huruf besar/kecil).
///
/// # Returns
/// `Some(Vec<u8>)` nilai variabel jika ditemukan.
///
/// # Context
/// Memungkinkan DLL guest (seperti DXVK) membaca variabel lingkungan host tanpa `libc`.
pub(crate) fn lookup_env_value(key: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    if key.is_empty() {
        return None;
    }
    {
        let store = ENV_STORE.lock();
        if let Some((_, val)) = store
            .iter()
            .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
        {
            return Some(val.clone());
        }
    }
    let mut cache = PROC_ENVIRON_CACHE.lock();
    let raw = cache.get_or_insert_with(load_proc_environ_once);
    for entry in raw.split(|&b| b == 0) {
        if let Some(eq_pos) = entry.iter().position(|&b| b == b'=') {
            let (k, rest) = entry.split_at(eq_pos);
            if k.eq_ignore_ascii_case(key)
                && let Some(val) = rest.get(1..)
            {
                return Some(val.to_vec());
            }
        }
    }
    None
}

extern "win64" fn k32_get_env_a(name: *const u8, buf: *mut u8, size: u32) -> u32 {
    let Some(k) = read_ansi_string(name) else {
        set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    };
    if let Some(val) = lookup_env_value(&k)
        && let Ok(val_str) = core::str::from_utf8(&val)
    {
        let needed = u32::try_from(val_str.len().saturating_add(1)).unwrap_or(0);
        if buf.is_null() || size < needed {
            return needed;
        }
        return write_ansi_cstr(buf, size, val_str);
    }
    set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
    0
}

extern "win64" fn k32_expand_env_a(src: *const u8, dst: *mut u8, size: u32) -> u32 {
    let Some(s) = read_ansi_string(src) else {
        return 0;
    };
    let text = core::str::from_utf8(&s).unwrap_or("");
    let needed = u32::try_from(text.len().saturating_add(1)).unwrap_or(0);
    if !dst.is_null() && size >= needed {
        let _ = write_ansi_cstr(dst, size, text);
    }
    needed
}

extern "win64" fn k32_expand_env_w(src: *const u16, dst: *mut u16, size: u32) -> u32 {
    let Some(s) = read_wide_string(src) else {
        return 0;
    };
    let text = core::str::from_utf8(&s).unwrap_or("");
    let wide = utf8_to_utf16le(text);
    let needed = u32::try_from(wide.len().saturating_add(1)).unwrap_or(0);
    if !dst.is_null() && size >= needed {
        let _ = write_wide_cstr(dst, size, text);
    }
    needed
}

extern "win64" fn k32_get_windows_dir_w(buf: *mut u16, size: u32) -> u32 {
    write_wide_cstr(buf, size, r"C:\windows")
}

extern "win64" fn k32_get_windows_dir_a(buf: *mut u8, size: u32) -> u32 {
    write_ansi_cstr(buf, size, r"C:\windows")
}

extern "win64" fn k32_get_system_dir_w(buf: *mut u16, size: u32) -> u32 {
    write_wide_cstr(buf, size, r"C:\windows\system32")
}

extern "win64" fn k32_get_computer_name_w(buf: *mut u16, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` non-null readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let written = write_wide_cstr(buf, cap, "LINUXHOST");
    // SAFETY: `size_ptr` telah divalidasi non-null dan writable 4 byte.
    unsafe { size_ptr.write(written) };
    1
}

extern "win64" fn k32_get_computer_name_a(buf: *mut u8, size_ptr: *mut u32) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` non-null readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let written = write_ansi_cstr(buf, cap, "LINUXHOST");
    // SAFETY: `size_ptr` telah divalidasi non-null dan writable 4 byte.
    unsafe { size_ptr.write(written) };
    1
}

extern "win64" fn k32_get_current_dir_w(len: u32, buf: *mut u16) -> u32 {
    let guard = CURRENT_DIR.lock();
    let s = if guard.is_empty() {
        r"C:\"
    } else {
        core::str::from_utf8(&guard).unwrap_or(r"C:\")
    };
    write_wide_cstr(buf, len, s)
}

extern "win64" fn k32_get_current_dir_a(len: u32, buf: *mut u8) -> u32 {
    let guard = CURRENT_DIR.lock();
    let s = if guard.is_empty() {
        r"C:\"
    } else {
        core::str::from_utf8(&guard).unwrap_or(r"C:\")
    };
    write_ansi_cstr(buf, len, s)
}

extern "win64" fn k32_set_current_dir_w(path: *const u16) -> i32 {
    let Some(bytes) = read_wide_string(path) else {
        return 0;
    };
    let mut guard = CURRENT_DIR.lock();
    guard.clear();
    guard.extend_from_slice(&bytes);
    1
}

extern "win64" fn k32_set_dll_dir_w(path: *const u16) -> i32 {
    let dir_opt = if path.is_null() {
        None
    } else {
        read_wide_string(path)
    };
    with_active_runtime(|state| {
        let s = dir_opt
            .as_ref()
            .and_then(|b| core::str::from_utf8(b).ok());
        state.module_loader.set_dll_directory(s);
    });
    1
}

extern "win64" fn k32_get_logical_drives() -> u32 {
    with_active_runtime(|state| state.module_loader.filesystem().drive_map().logical_drives_bitmask())
        .unwrap_or(1u32 << 2)
}

extern "win64" fn k32_get_logical_drive_strings_w(len: u32, buf: *mut u16) -> u32 {
    let mask = k32_get_logical_drives();
    let mut units = SmallVec::<[u16; 64]>::new();
    for bit in 0..25u32 {
        if (mask & (1u32 << bit)) != 0 {
            let letter = u16::from(b'A') + u16::try_from(bit).unwrap_or(0);
            units.extend_from_slice(&[letter, u16::from(b':'), u16::from(b'\\'), 0]);
        }
    }
    units.push(0);
    let total = u32::try_from(units.len()).unwrap_or(0);
    if !buf.is_null() && len >= total {
        for (i, &u) in units.iter().enumerate() {
            // SAFETY: `i < total <= len`.
            unsafe { buf.add(i).write_unaligned(u) };
        }
    }
    total.saturating_sub(1)
}

extern "win64" fn k32_get_logical_drive_strings_a(len: u32, buf: *mut u8) -> u32 {
    let mask = k32_get_logical_drives();
    let mut bytes = SmallVec::<[u8; 64]>::new();
    for bit in 0..25u32 {
        if (mask & (1u32 << bit)) != 0 {
            let letter = b'A' + u8::try_from(bit).unwrap_or(0);
            bytes.extend_from_slice(&[letter, b':', b'\\', 0]);
        }
    }
    bytes.push(0);
    let total = u32::try_from(bytes.len()).unwrap_or(0);
    if !buf.is_null() && len >= total {
        // SAFETY: `total <= len`.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
    }
    total.saturating_sub(1)
}

extern "win64" fn k32_get_drive_type_w(_root: *const u16) -> u32 {
    3 // DRIVE_FIXED
}

extern "win64" fn k32_get_volume_info_w(
    _root: *const u16,
    vol_name: *mut u16,
    vol_size: u32,
    serial: *mut u32,
    max_comp: *mut u32,
    fs_flags: *mut u32,
    fs_name: *mut u16,
    fs_size: u32,
) -> i32 {
    if !vol_name.is_null() {
        let _ = write_wide_cstr(vol_name, vol_size, "LocalDisk");
    }
    if !serial.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { serial.write(0x1234_5678) };
    }
    if !max_comp.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { max_comp.write(255) };
    }
    if !fs_flags.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { fs_flags.write(0x0000_0006) };
    }
    if !fs_name.is_null() {
        let _ = write_wide_cstr(fs_name, fs_size, "NTFS");
    }
    1
}

extern "win64" fn k32_get_volume_path_name_w(
    src: *const u16,
    dst: *mut u16,
    len: u32,
) -> i32 {
    let Some(bytes) = read_wide_string(src) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or(r"C:\");
    let root = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s.get(..3).unwrap_or(r"C:\")
    } else {
        r"C:\"
    };
    let _ = write_wide_cstr(dst, len, root);
    1
}

extern "win64" fn k32_get_disk_free_space_ex_w(
    _dir: *const u16,
    avail: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    let big = 100u64 * 1024 * 1024 * 1024;
    if !avail.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { avail.write(big) };
    }
    if !total.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { total.write(big) };
    }
    if !free.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { free.write(big) };
    }
    1
}

extern "win64" fn k32_get_disk_free_space_ex_a(
    _dir: *const u8,
    avail: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    k32_get_disk_free_space_ex_w(core::ptr::null(), avail, total, free)
}

fn fill_find_data_w(dst: *mut Win32FindDataWLayout, entry: &crate::platform::filesystem::DirectoryEntryInfo) {
    let ft = unix_sec_to_filetime(entry.mtime_sec);
    let mut data = Win32FindDataWLayout {
        dw_file_attributes: match entry.kind {
            DirectoryEntryKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            DirectoryEntryKind::File => FILE_ATTRIBUTE_NORMAL,
        },
        ft_creation_time: ft,
        ft_last_access_time: ft,
        ft_last_write_time: ft,
        n_file_size_low: u32::try_from(entry.size & 0xFFFF_FFFF).unwrap_or(0),
        n_file_size_high: u32::try_from(entry.size >> 32).unwrap_or(0),
        ..Win32FindDataWLayout::default()
    };
    let name_str = core::str::from_utf8(&entry.name).unwrap_or("");
    let wide = utf8_to_utf16le(name_str);
    let copy_len = wide.len().min(259);
    data.c_file_name[..copy_len].copy_from_slice(&wide[..copy_len]);
    // SAFETY: Pemanggil Win64 menjamin `dst` writable 592 byte.
    unsafe { dst.write(data) };
}

fn fill_find_data_a(dst: *mut Win32FindDataALayout, entry: &crate::platform::filesystem::DirectoryEntryInfo) {
    let ft = unix_sec_to_filetime(entry.mtime_sec);
    let mut data = Win32FindDataALayout {
        dw_file_attributes: match entry.kind {
            DirectoryEntryKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            DirectoryEntryKind::File => FILE_ATTRIBUTE_NORMAL,
        },
        ft_creation_time: ft,
        ft_last_access_time: ft,
        ft_last_write_time: ft,
        n_file_size_low: u32::try_from(entry.size & 0xFFFF_FFFF).unwrap_or(0),
        n_file_size_high: u32::try_from(entry.size >> 32).unwrap_or(0),
        ..Win32FindDataALayout::default()
    };
    let copy_len = entry.name.len().min(259);
    data.c_file_name[..copy_len].copy_from_slice(&entry.name[..copy_len]);
    // SAFETY: Pemanggil Win64 menjamin `dst` writable 320 byte.
    unsafe { dst.write(data) };
}

fn begin_find_session(win_path: &str) -> Option<(u64, crate::platform::filesystem::DirectoryEntryInfo)> {
    let (dir, pat) = split_dir_and_pattern(win_path);
    let fs = with_active_runtime(|state| state.module_loader.filesystem().clone())?;
    let pat_bytes = pat.as_bytes();
    let has_wildcard = pat_bytes.contains(&b'*') || pat_bytes.contains(&b'?');
    let entries = if !has_wildcard && !pat_bytes.is_empty() {
        // Jalur cepat O(1) tanpa scan direktori: `File.Exists`/`FindFirstFile` nama berkas tunggal.
        let single = fs.stat_entry(win_path).ok()?;
        let mut one = SmallVec::<[crate::platform::filesystem::DirectoryEntryInfo; 32]>::new();
        one.push(single);
        one
    } else {
        fs.list_directory_entries_filtered(dir, |name| wildcard_match_ci(pat_bytes, name))
            .ok()?
    };
    let first_entry = entries.first()?.clone();
    let id = NEXT_FIND_ID.fetch_add(1, Ordering::Relaxed).max(1);
    let mut pattern_lower = SmallVec::<[u8; 64]>::new();
    pattern_lower.extend_from_slice(pat_bytes);
    FIND_SESSIONS.lock().push(FindSession {
        id,
        entries,
        pattern_lower,
        cursor: 1,
    });
    let handle = with_active_runtime(|state| {
        state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::FindSearch(
                windows_runtime::core::nt_types::FindSearchId(id),
            ))
            .map(|h| h.0)
    })
    .flatten()?;
    Some((handle, first_entry))
}

fn next_find_entry(handle: u64) -> Option<crate::platform::filesystem::DirectoryEntryInfo> {
    let id = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid)) => Some(fid.0),
        _ => None,
    })
    .flatten()?;
    let mut guard = FIND_SESSIONS.lock();
    let session = guard.iter_mut().find(|s| s.id == id)?;
    while session.cursor < session.entries.len() {
        let entry = &session.entries[session.cursor];
        session.cursor += 1;
        if wildcard_match_ci(&session.pattern_lower, &entry.name) {
            return Some(entry.clone());
        }
    }
    None
}

extern "win64" fn k32_find_first_file_w(path: *const u16, data: *mut Win32FindDataWLayout) -> u64 {
    if data.is_null() {
        return INVALID_HANDLE_VALUE;
    }
    let Some(bytes) = read_wide_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match begin_find_session(s) {
        Some((h, first)) => {
            fill_find_data_w(data, &first);
            trace_named_call("kernel32.dll", "FindFirstFileW", h);
            h
        }
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_HANDLE_VALUE
        }
    }
}

extern "win64" fn k32_find_first_file_ex_w(
    path: *const u16,
    _info_level: u32,
    data: *mut Win32FindDataWLayout,
    _search_op: u32,
    _filter: u64,
    _flags: u32,
) -> u64 {
    k32_find_first_file_w(path, data)
}

extern "win64" fn k32_find_first_file_a(path: *const u8, data: *mut Win32FindDataALayout) -> u64 {
    if data.is_null() {
        return INVALID_HANDLE_VALUE;
    }
    let Some(bytes) = read_ansi_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match begin_find_session(s) {
        Some((h, first)) => {
            fill_find_data_a(data, &first);
            h
        }
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_HANDLE_VALUE
        }
    }
}

extern "win64" fn k32_find_first_file_ex_a(
    path: *const u8,
    _info_level: u32,
    data: *mut Win32FindDataALayout,
    _search_op: u32,
    _filter: u64,
    _flags: u32,
) -> u64 {
    k32_find_first_file_a(path, data)
}

extern "win64" fn k32_find_next_file_w(handle: u64, data: *mut Win32FindDataWLayout) -> i32 {
    if data.is_null() {
        return 0;
    }
    match next_find_entry(handle) {
        Some(entry) => {
            fill_find_data_w(data, &entry);
            1
        }
        None => {
            set_current_last_error(ERROR_NO_MORE_FILES);
            0
        }
    }
}

extern "win64" fn k32_find_next_file_a(handle: u64, data: *mut Win32FindDataALayout) -> i32 {
    if data.is_null() {
        return 0;
    }
    match next_find_entry(handle) {
        Some(entry) => {
            fill_find_data_a(data, &entry);
            1
        }
        None => {
            set_current_last_error(ERROR_NO_MORE_FILES);
            0
        }
    }
}

extern "win64" fn k32_find_close(handle: u64) -> i32 {
    let removed = with_active_runtime(|state| {
        if matches!(
            state.handles.get(Handle(handle)),
            Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid))
                if (fid.0 & SNAP_HANDLE_TAG) == 0
        ) && let Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid)) =
            state.handles.remove(Handle(handle))
        {
            Some(fid.0)
        } else {
            None
        }
    })
    .flatten();
    if let Some(id) = removed {
        FIND_SESSIONS.lock().retain(|s| s.id != id);
        return 1;
    }
    set_current_last_error(ERROR_INVALID_HANDLE);
    0
}

fn stat_windows_path_lockfree(win_path: &str) -> Option<(u32, u64)> {
    let fs = with_active_runtime(|state| state.module_loader.filesystem().clone())?;
    let nul = fs.resolve_existing_path(win_path).ok()?;
    let st = sys_lstat(&nul).ok()?;
    let attrs = if (st.st_mode & S_IFMT) == S_IFDIR {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let size = u64::try_from(st.st_size.max(0)).unwrap_or(0);
    Some((attrs, size))
}

extern "win64" fn k32_get_file_attributes_w(path: *const u16) -> u32 {
    let Some(bytes) = read_wide_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match stat_windows_path_lockfree(s) {
        Some((attrs, _)) => attrs,
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_FILE_ATTRIBUTES
        }
    }
}

extern "win64" fn k32_get_file_attributes_a(path: *const u8) -> u32 {
    let Some(bytes) = read_ansi_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    match stat_windows_path_lockfree(s) {
        Some((attrs, _)) => attrs,
        None => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            INVALID_FILE_ATTRIBUTES
        }
    }
}

extern "win64" fn k32_get_file_attributes_ex_w(path: *const u16, _level: u32, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Some(bytes) = read_wide_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    let Some((attrs, size)) = stat_windows_path_lockfree(s) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    // SAFETY: `WIN32_FILE_ATTRIBUTE_DATA` berukuran 36 byte (offset 28 = High, offset 32 = Low).
    unsafe {
        core::ptr::write_bytes(out, 0, 36);
        out.cast::<u32>().write_unaligned(attrs);
        out.add(28)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size >> 32).unwrap_or(0));
        out.add(32)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0));
    }
    1
}

extern "win64" fn k32_get_file_attributes_ex_a(path: *const u8, _level: u32, out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Some(bytes) = read_ansi_string(path) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    let Some((attrs, size)) = stat_windows_path_lockfree(s) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    // SAFETY: `WIN32_FILE_ATTRIBUTE_DATA` berukuran 36 byte.
    unsafe {
        core::ptr::write_bytes(out, 0, 36);
        out.cast::<u32>().write_unaligned(attrs);
        out.add(28)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size >> 32).unwrap_or(0));
        out.add(32)
            .cast::<u32>()
            .write_unaligned(u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0));
    }
    1
}

extern "win64" fn k32_get_file_size(handle: u64, high_out: *mut u32) -> u32 {
    let fd_opt = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => Some(FileDescriptor::from_raw(fd.0)),
        _ => None,
    })
    .flatten();
    let Some(fd) = fd_opt else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return u32::MAX;
    };
    match sys_fstat_size(fd) {
        Ok(size) => {
            if !high_out.is_null() {
                // SAFETY: `high_out` writable 4 byte.
                unsafe { high_out.write(u32::try_from(size >> 32).unwrap_or(0)) };
            }
            u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0)
        }
        Err(_) => u32::MAX,
    }
}

extern "win64" fn k32_set_file_pointer(
    handle: u64,
    dist_low: i32,
    dist_high: *mut i32,
    move_method: u32,
) -> u32 {
    let fd_opt = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => Some(FileDescriptor::from_raw(fd.0)),
        _ => None,
    })
    .flatten();
    let Some(fd) = fd_opt else {
        return u32::MAX;
    };
    let offset = if dist_high.is_null() {
        i64::from(dist_low)
    } else {
        // SAFETY: `dist_high` readable 4 byte.
        let hi = i64::from(unsafe { dist_high.read() });
        let lo = i64::from(u32::from_ne_bytes(dist_low.to_ne_bytes()));
        (hi << 32) | lo
    };
    let whence = match move_method {
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => SEEK_SET,
    };
    match sys_lseek(fd, offset, whence) {
        Ok(pos) => {
            if !dist_high.is_null() {
                let pos_hi = i32::from_ne_bytes(u32::try_from(pos >> 32).unwrap_or(0).to_ne_bytes());
                // SAFETY: `dist_high` writable 4 byte.
                unsafe { dist_high.write(pos_hi) };
            }
            u32::try_from(pos & 0xFFFF_FFFF).unwrap_or(0)
        }
        Err(_) => u32::MAX,
    }
}

extern "win64" fn k32_set_end_of_file(handle: u64) -> i32 {
    let fd_opt = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => Some(FileDescriptor::from_raw(fd.0)),
        _ => None,
    })
    .flatten();
    let Some(fd) = fd_opt else {
        return 0;
    };
    let Ok(cur) = sys_lseek(fd, 0, SEEK_CUR) else {
        return 0;
    };
    let Ok(len) = i64::try_from(cur) else {
        return 0;
    };
    i32::from(sys_ftruncate(fd, len).is_ok())
}

extern "win64" fn k32_remove_directory_w(path: *const u16) -> i32 {
    let Some(bytes) = read_wide_string(path) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    let Some(Ok(nul)) = with_active_runtime(|state| state.module_loader.filesystem().resolve_existing_path(s)) else {
        return 0;
    };
    i32::from(sys_unlinkat(FileDescriptor::AT_FDCWD, &nul, AT_REMOVEDIR).is_ok())
}

extern "win64" fn k32_create_directory_a(path: *const u8, _sec: u64) -> i32 {
    let Some(bytes) = read_ansi_string(path) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    i32::from(
        with_active_runtime(|state| state.module_loader.filesystem().create_directory(s))
            .is_some_and(|r| r.is_ok()),
    )
}

const ERROR_ALREADY_EXISTS: u32 = 183;

fn resolve_shm_dir_nul() -> SmallVec<[u8; 256]> {
    let mut root = crate::ipc::namespace::active_ipc_root();
    if root.is_empty() {
        root.extend_from_slice(b"/tmp/win64-ipc-");
        let mut digits = [0u8; 12];
        let mut n = sys_getpid();
        let mut pos = 0usize;
        if n == 0 {
            digits[0] = b'0';
            pos = 1;
        } else {
            while n > 0 {
                let d = (n % 10) as u8;
                digits[pos] = b'0'.saturating_add(d);
                n /= 10;
                pos += 1;
            }
        }
        while pos > 0 {
            pos -= 1;
            root.push(digits[pos]);
        }
    }
    let _ = crate::ipc::namespace::ensure_ipc_subdirs(&root);
    root.extend_from_slice(b"/shm\0");
    root
}

fn wait_for_nonzero_shm_size(fd: FileDescriptor) -> u64 {
    for _ in 0..50u32 {
        let cur = sys_fstat_size(fd).unwrap_or(0);
        if cur > 0 {
            return cur;
        }
        let _ = crate::platform::syscall::sys_poll(&mut [], 1);
    }
    0
}

fn is_writable_page_protect(protect: u32) -> bool {
    let base = protect & 0xFF;
    matches!(base, 0x04 | 0x08 | 0x40 | 0x80)
}

fn create_file_mapping_inner(
    file_handle: u64,
    size: u64,
    name_utf8: Option<&str>,
    inheritable: bool,
    writable: bool,
) -> u64 {
    let (fd_opt, effective_size, already_exists) =
        if file_handle == INVALID_HANDLE_VALUE || file_handle == 0 {
            if let Some(name) = name_utf8.filter(|s| !s.is_empty()) {
                let shm_dir = resolve_shm_dir_nul();
                let Ok(dir_fd) = sys_openat(
                    FileDescriptor::AT_FDCWD,
                    &shm_dir,
                    O_DIRECTORY | O_PATH | O_CLOEXEC,
                    0,
                ) else {
                    set_current_last_error(ERROR_FILE_NOT_FOUND);
                    return 0;
                };
                let shm_file = crate::ipc::namespace::format_shm_filename(name);
                let open_res = sys_openat(
                    dir_fd,
                    &shm_file,
                    O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                    0o600,
                );
                let (fd, exists) = match open_res {
                    Ok(fd) => (fd, false),
                    Err(Errno::EEXIST) => match sys_openat(dir_fd, &shm_file, O_RDWR | O_CLOEXEC, 0)
                    {
                        Ok(fd) => (fd, true),
                        Err(_) => {
                            let _ = sys_close(dir_fd);
                            set_current_last_error(ERROR_FILE_NOT_FOUND);
                            return 0;
                        }
                    },
                    Err(_) => {
                        let _ = sys_close(dir_fd);
                        set_current_last_error(ERROR_FILE_NOT_FOUND);
                        return 0;
                    }
                };
                let _ = sys_close(dir_fd);
                let eff = if exists {
                    let cur = wait_for_nonzero_shm_size(fd);
                    let chosen = if cur > 0 { cur } else { size };
                    usize::try_from(chosen).unwrap_or(0)
                } else {
                    if size == 0 {
                        let _ = sys_close(fd);
                        set_current_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    }
                    let Ok(size_i64) = i64::try_from(size) else {
                        let _ = sys_close(fd);
                        set_current_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    };
                    if sys_ftruncate(fd, size_i64).is_err() {
                        let _ = sys_close(fd);
                        set_current_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    }
                    usize::try_from(size).unwrap_or(0)
                };
                if eff == 0 {
                    let _ = sys_close(fd);
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                (Some(fd), eff, exists)
            } else {
                if size == 0 {
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                let Ok(size_i64) = i64::try_from(size) else {
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                };
                let Ok(fd) = sys_memfd_create(b"win64-shm\0", MFD_CLOEXEC) else {
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                };
                if sys_ftruncate(fd, size_i64).is_err() {
                    let _ = sys_close(fd);
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                (Some(fd), usize::try_from(size).unwrap_or(0), false)
            }
        } else {
            let orig_fd = with_active_runtime(|state| match state.handles.get(Handle(file_handle)) {
                Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => {
                    Some(FileDescriptor::from_raw(fd.0))
                }
                _ => None,
            })
            .flatten();
            let fd = match orig_fd {
                Some(fd) => match crate::platform::syscall::sys_dup(fd) {
                    Ok(dup_fd) => dup_fd,
                    Err(_) => {
                        set_current_last_error(ERROR_INVALID_HANDLE);
                        return 0;
                    }
                },
                None => {
                    set_current_last_error(ERROR_INVALID_HANDLE);
                    return 0;
                }
            };
            let eff = if size > 0 {
                usize::try_from(size).unwrap_or(0)
            } else {
                usize::try_from(sys_fstat_size(fd).unwrap_or(4096)).unwrap_or(4096)
            };
            (Some(fd), eff, false)
        };
    let id = NEXT_MAP_ID.fetch_add(1, Ordering::Relaxed).max(1);
    FILE_MAPPINGS.lock().push(FileMappingRecord {
        id,
        fd: fd_opt,
        size: effective_size,
        writable,
    });
    let inserted = with_active_runtime(|state| {
        state
            .handles
            .insert_with_inherit(
                windows_runtime::core::handle_table::HandleEntry::FileMapping(
                    windows_runtime::core::nt_types::FileMappingId(id),
                ),
                inheritable,
            )
            .map(|h| h.0)
    })
    .flatten();
    match inserted {
        Some(h) => {
            set_current_last_error(if already_exists {
                ERROR_ALREADY_EXISTS
            } else {
                0
            });
            h
        }
        None => {
            release_file_mapping(id);
            0
        }
    }
}

pub(crate) extern "win64" fn k32_create_file_mapping_w(
    file_handle: u64,
    sec: u64,
    protect: u32,
    max_size_high: u32,
    max_size_low: u32,
    name: *const u16,
) -> u64 {
    let size = (u64::from(max_size_high) << 32) | u64::from(max_size_low);
    let name_bytes = read_wide_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let inheritable = crate::win64_api::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    create_file_mapping_inner(
        file_handle,
        size,
        name_str,
        inheritable,
        is_writable_page_protect(protect),
    )
}

extern "win64" fn k32_create_file_mapping_a(
    file_handle: u64,
    sec: u64,
    protect: u32,
    max_size_high: u32,
    max_size_low: u32,
    name: *const u8,
) -> u64 {
    let size = (u64::from(max_size_high) << 32) | u64::from(max_size_low);
    let name_bytes = read_ansi_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let inheritable = crate::win64_api::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    create_file_mapping_inner(
        file_handle,
        size,
        name_str,
        inheritable,
        is_writable_page_protect(protect),
    )
}

fn open_file_mapping_inner(desired_access: u32, name_utf8: Option<&str>, inheritable: bool) -> u64 {
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    let Some(name) = name_utf8.filter(|s| !s.is_empty()) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let shm_dir = resolve_shm_dir_nul();
    let Ok(dir_fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &shm_dir,
        O_DIRECTORY | O_PATH | O_CLOEXEC,
        0,
    ) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let shm_file = crate::ipc::namespace::format_shm_filename(name);
    let needs_write =
        (desired_access & (FILE_MAP_COPY | FILE_MAP_WRITE)) != 0 || desired_access == FILE_MAP_ALL_ACCESS;
    let open_flags = if needs_write {
        O_RDWR | O_CLOEXEC
    } else {
        O_RDONLY | O_CLOEXEC
    };
    let fd = match sys_openat(dir_fd, &shm_file, open_flags, 0) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = sys_close(dir_fd);
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            return 0;
        }
    };
    let _ = sys_close(dir_fd);
    let size = usize::try_from(wait_for_nonzero_shm_size(fd)).unwrap_or(0);
    if size == 0 {
        let _ = sys_close(fd);
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    let id = NEXT_MAP_ID.fetch_add(1, Ordering::Relaxed).max(1);
    FILE_MAPPINGS.lock().push(FileMappingRecord {
        id,
        fd: Some(fd),
        size,
        writable: needs_write,
    });
    let inserted = with_active_runtime(|state| {
        state
            .handles
            .insert_with_inherit(
                windows_runtime::core::handle_table::HandleEntry::FileMapping(
                    windows_runtime::core::nt_types::FileMappingId(id),
                ),
                inheritable,
            )
            .map(|h| h.0)
    })
    .flatten();
    match inserted {
        Some(h) => {
            set_current_last_error(0);
            h
        }
        None => {
            release_file_mapping(id);
            0
        }
    }
}

/// k32_open_file_mapping_w - Membuka objek pemetaan memori bernama lintas proses (UTF-16).
///
/// # Parameters
/// - `desired_access`: Bitmask akses `FILE_MAP_*`.
/// - `_inherit_handle`: Flag pewarisan (ditangani pada Wave B).
/// - `name`: Nama objek UTF-16 berakhiran NUL.
///
/// # Returns
/// Handle `FileMapping` valid bila ditemukan, atau `0` dengan `GetLastError()` disetel.
///
/// # Context
/// Membuka berkas backing `<ipc>/shm/s_<16hex>` dengan hash case-insensitive yang sama dengan `CreateFileMapping*`.
pub(crate) extern "win64" fn k32_open_file_mapping_w(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> u64 {
    let name_bytes = read_wide_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let h = open_file_mapping_inner(desired_access, name_str, inherit_handle != 0);
    trace_named_call("kernel32.dll", "OpenFileMappingW", h);
    h
}

/// k32_open_file_mapping_a - Membuka objek pemetaan memori bernama lintas proses (ANSI/UTF-8).
///
/// # Parameters
/// - `desired_access`: Bitmask akses `FILE_MAP_*`.
/// - `inherit_handle`: Flag pewarisan (`bInheritHandle`).
/// - `name`: Nama objek ANSI/UTF-8 berakhiran NUL.
///
/// # Returns
/// Handle `FileMapping` valid bila ditemukan, atau `0` dengan `GetLastError()` disetel.
///
/// # Context
/// Membuka berkas backing `<ipc>/shm/s_<16hex>` dengan hash case-insensitive yang sama dengan `CreateFileMapping*`.
pub(crate) extern "win64" fn k32_open_file_mapping_a(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u8,
) -> u64 {
    let name_bytes = read_ansi_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let h = open_file_mapping_inner(desired_access, name_str, inherit_handle != 0);
    trace_named_call("kernel32.dll", "OpenFileMappingA", h);
    h
}

pub(crate) extern "win64" fn k32_map_view_of_file(
    mapping_handle: u64,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes_to_map: u64,
) -> *mut u8 {
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    let map_id = with_active_runtime(|state| match state.handles.get(Handle(mapping_handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::FileMapping(mid)) => Some(mid.0),
        _ => None,
    })
    .flatten();
    let Some(id) = map_id else {
        return core::ptr::null_mut();
    };
    let (fd_opt, total_size) = {
        let guard = FILE_MAPPINGS.lock();
        let Some(rec) = guard.iter().find(|r| r.id == id) else {
            return core::ptr::null_mut();
        };
        (rec.fd, rec.size)
    };
    let offset_u64 = (u64::from(offset_high) << 32) | u64::from(offset_low);
    let off = i64::from_ne_bytes(offset_u64.to_ne_bytes());
    let off_usize = usize::try_from(offset_u64).unwrap_or(0);
    let default_len = total_size.saturating_sub(off_usize);
    let req_len = if bytes_to_map == 0 {
        default_len
    } else {
        usize::try_from(bytes_to_map).unwrap_or(default_len)
    };
    let page_len = ((req_len.max(1) + 4095) & !4095).max(4096);
    let Some(nz) = core::num::NonZeroUsize::new(page_len) else {
        return core::ptr::null_mut();
    };
    // `FILE_MAP_ALL_ACCESS` (0x000F_001F) mengandung bit 0 (`SECTION_QUERY`), sehingga
    // copy-on-write (`MAP_PRIVATE`) hanya aktif jika `FILE_MAP_COPY` diminta tanpa `FILE_MAP_WRITE`.
    let is_write = (desired_access & FILE_MAP_WRITE) != 0 || desired_access == FILE_MAP_ALL_ACCESS;
    let is_copy = (desired_access & FILE_MAP_COPY) != 0 && !is_write;
    let prot = if is_copy || is_write || fd_opt.is_none() {
        PROT_READ | PROT_WRITE
    } else {
        PROT_READ
    };
    let flags = match (fd_opt.is_some(), is_copy) {
        (true, true) => MAP_PRIVATE,
        (true, false) => MAP_SHARED,
        (false, _) => MAP_PRIVATE | MAP_ANONYMOUS,
    };
    let Ok(ptr) = sys_mmap(None, nz, prot, flags, fd_opt, off) else {
        return core::ptr::null_mut();
    };
    MAPPED_VIEWS.lock().push(MappedViewRecord {
        addr: ptr.as_ptr().addr(),
        len: page_len,
    });
    ptr.as_ptr()
}

extern "win64" fn k32_unmap_view_of_file(addr: *const u8) -> i32 {
    if addr.is_null() {
        return 0;
    }
    let key = addr.addr();
    let len = {
        let mut guard = MAPPED_VIEWS.lock();
        guard
            .iter()
            .position(|v| v.addr == key)
            .map(|pos| guard.remove(pos).len)
            .unwrap_or(4096)
    };
    if let Some(nn) = core::ptr::NonNull::new(addr.cast_mut())
        && let Some(nz) = core::num::NonZeroUsize::new(len)
    {
        let _ = sys_munmap(nn, nz);
    }
    1
}

extern "win64" fn k32_create_pipe(
    read_out: *mut u64,
    write_out: *mut u64,
    sec: u64,
    _size: u32,
) -> i32 {
    if read_out.is_null() || write_out.is_null() {
        return 0;
    }
    let inheritable = crate::win64_api::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    let Ok((r_fd, w_fd)) = sys_pipe2(O_CLOEXEC) else {
        return 0;
    };
    let handles = with_active_runtime(|state| {
        let r = state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::File(FileDescriptorRaw(r_fd.as_raw())),
            inheritable,
        )?;
        let Some(w) = state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::File(FileDescriptorRaw(w_fd.as_raw())),
            inheritable,
        ) else {
            let _ = state.handles.remove(r);
            return None;
        };
        Some((r.0, w.0))
    })
    .flatten();
    match handles {
        Some((rh, wh)) => {
            // SAFETY: Kedua pointer non-null writable 8 byte.
            unsafe {
                read_out.write(rh);
                write_out.write(wh);
            }
            1
        }
        None => {
            let _ = sys_close(r_fd);
            let _ = sys_close(w_fd);
            0
        }
    }
}

fn export_entry_as_inherited_spec(
    win32_handle: u64,
    entry: windows_runtime::core::handle_table::HandleEntry,
) -> Option<crate::ipc::handle_passing::InheritedHandleSpec> {
    use crate::ipc::handle_passing::{InheritedHandleKind, InheritedHandleSpec};
    use windows_runtime::core::handle_table::HandleEntry;
    match entry {
        HandleEntry::File(raw_fd) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::File,
            fd: FileDescriptor::from_raw(raw_fd.0),
            meta: 0,
        }),
        HandleEntry::NamedPipe(pipe_id) => {
            let (fd, is_msg) = crate::ipc::named_pipe::named_pipe_export_info(pipe_id)?;
            Some(InheritedHandleSpec {
                win32_handle,
                kind: InheritedHandleKind::NamedPipe,
                fd,
                meta: u64::from(is_msg),
            })
        }
        HandleEntry::FileMapping(mid) => {
            let (fd, size, writable) = file_mapping_export_info(mid.0)?;
            let mut meta = u64::try_from(size).unwrap_or(0)
                & !crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
            if !writable {
                meta |= crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
            }
            Some(InheritedHandleSpec {
                win32_handle,
                kind: InheritedHandleKind::FileMapping,
                fd,
                meta,
            })
        }
        HandleEntry::NtSyncEvent(id) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::NtSyncEvent,
            fd: FileDescriptor::from_raw(i32::try_from(id.0).ok()?),
            meta: 0,
        }),
        HandleEntry::NtSyncMutex(id) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::NtSyncMutex,
            fd: FileDescriptor::from_raw(i32::try_from(id.0).ok()?),
            meta: 0,
        }),
        HandleEntry::NtSyncSemaphore(id) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::NtSyncSemaphore,
            fd: FileDescriptor::from_raw(i32::try_from(id.0).ok()?),
            meta: 0,
        }),
        _ => None,
    }
}

/// collect_inheritable_specs - Mengumpulkan `InheritedHandleSpec` untuk `CreateProcessW`.
pub(crate) fn collect_inheritable_specs(
    handle_list_filter: Option<&[u64]>,
) -> SmallVec<[crate::ipc::handle_passing::InheritedHandleSpec; 16]> {
    let mut raw_entries = SmallVec::<[(Handle, windows_runtime::core::handle_table::HandleEntry); 32]>::new();
    with_active_runtime(|state| {
        if let Some(filter) = handle_list_filter {
            for &h_val in filter {
                let h = Handle(h_val);
                if let Some(entry) = state.handles.get(h) {
                    raw_entries.push((h, entry));
                }
            }
        } else {
            raw_entries = state.handles.collect_inheritable();
        }
    });
    let mut specs = SmallVec::new();
    for (h, entry) in raw_entries {
        if let Some(spec) = export_entry_as_inherited_spec(h.0, entry) {
            specs.push(spec);
        }
    }
    specs
}

fn release_exported_dup_fds(specs: &[crate::ipc::handle_passing::InheritedHandleSpec]) {
    use crate::ipc::handle_passing::InheritedHandleKind;
    for spec in specs {
        if matches!(
            spec.kind,
            InheritedHandleKind::NamedPipe | InheritedHandleKind::FileMapping
        ) {
            let _ = sys_close(spec.fd);
        }
    }
}

fn truncate_utf8_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn log_proc_spawn_trace(inherit: bool, child_pid: Option<u32>, cmd: &str, err_code: u32) {
    if !crate::win64_api::is_loader_trace_enabled() {
        return;
    }
    let pid = crate::platform::syscall::sys_getpid();
    let short_cmd = truncate_utf8_boundary(cmd, 256);
    let mut buf = alloc::string::String::with_capacity(short_cmd.len().saturating_add(96));
    let _ = match child_pid {
        Some(cpid) => core::fmt::Write::write_fmt(
            &mut buf,
            format_args!(
                "[PROC pid={pid}] CreateProcessW(inherit={inherit}, child_pid={cpid}, cmd=\"{short_cmd}\")\n"
            ),
        ),
        None => core::fmt::Write::write_fmt(
            &mut buf,
            format_args!(
                "[PROC pid={pid}] CreateProcessW(inherit={inherit}, FAILED err={err_code}, cmd=\"{short_cmd}\")\n"
            ),
        ),
    };
    let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, buf.as_bytes());
}

pub(crate) extern "win64" fn k32_create_process_w(
    app_name: *const u16,
    cmd_line: *mut u16,
    _proc_attr: u64,
    _thread_attr: u64,
    inherit_handles: i32,
    flags: u32,
    _env: u64,
    current_dir: *const u16,
    startup_info: *const StartupInfoWLayout,
    proc_info: *mut ProcessInformationLayout,
) -> i32 {
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    if proc_info.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let handle_list_opt = if (flags & EXTENDED_STARTUPINFO_PRESENT) != 0 && !startup_info.is_null() {
        // SAFETY: Bila `EXTENDED_STARTUPINFO_PRESENT`, `startup_info` menunjuk `STARTUPINFOEXW` (112 byte)
        // dengan `lpAttributeList` di offset 104.
        let attr_list_ptr = unsafe {
            let base = startup_info.cast::<u8>();
            let cb = base.cast::<u32>().read_unaligned();
            if cb >= 112 {
                base.byte_add(104).cast::<u64>().read_unaligned()
            } else {
                0
            }
        };
        crate::win32::kernel32::ext_a::read_handle_list_from_attr_list(attr_list_ptr)
    } else {
        None
    };
    let target_wide = if !app_name.is_null() {
        read_wide_string(app_name)
    } else {
        read_wide_string(cmd_line.cast_const())
    };
    let Some(target_bytes) = target_wide else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let inherited_specs = if inherit_handles != 0 {
        collect_inheritable_specs(handle_list_opt.as_deref())
    } else {
        SmallVec::new()
    };
    let cmd_bytes = read_wide_string(cmd_line.cast_const()).unwrap_or_else(|| target_bytes.clone());
    let target_str = core::str::from_utf8(&target_bytes).unwrap_or("");
    let cmd_str = core::str::from_utf8(&cmd_bytes).unwrap_or(target_str);
    let trimmed_target = target_str.trim();
    let first_token = if !app_name.is_null() {
        trimmed_target.trim_matches('"')
    } else if let Some(rest) = trimmed_target.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        trimmed_target
            .split_whitespace()
            .next()
            .unwrap_or(trimmed_target)
    };
    let cur_dir_buf = read_wide_string(current_dir);

    let spawn_res: Option<Result<(u64, u64, u32), crate::HostError>> = with_active_runtime(|state| {
        let host_exe = state
            .module_loader
            .filesystem()
            .resolve_existing_path(first_token)?;
        let host_exe_trimmed = host_exe.strip_suffix(&[0]).unwrap_or(&host_exe);
        let cur_dir_host = cur_dir_buf
            .as_ref()
            .and_then(|b| core::str::from_utf8(b).ok())
            .and_then(|s| state.module_loader.filesystem().resolve_existing_path(s).ok());
        let cur_dir_slice = cur_dir_host
            .as_ref()
            .map(|b| b.strip_suffix(&[0]).unwrap_or(b));
        let req = ProcessSpawnRequest {
            executable_host_path: host_exe_trimmed,
            command_line_utf8: cmd_str,
            current_dir_host_path: cur_dir_slice,
            ntsync_device_fd: Some(state.ntsync.device_fd()),
            inherited_handles: &inherited_specs,
        };
        let (proc_id, pid) = state.process_manager.spawn_child_with_refs(&mut state.ntsync, &req, 2)?;
        let Some(h_proc) = state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::ChildProcess(proc_id))
        else {
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            return Err(crate::HostError::IoError("handle table full"));
        };
        let Some(h_thread) = state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::ChildProcess(proc_id))
        else {
            let _ = state.handles.remove(h_proc);
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            state.process_manager.release_handle(proc_id, &mut state.ntsync);
            return Err(crate::HostError::IoError("handle table full"));
        };
        Ok((h_proc.0, h_thread.0, pid))
    });
    release_exported_dup_fds(&inherited_specs);
    match spawn_res {
        Some(Ok((proc_handle, thread_handle, pid))) => {
            // SAFETY: `proc_info` non-null writable 24 byte.
            unsafe {
                proc_info.write(ProcessInformationLayout {
                    process_handle: proc_handle,
                    thread_handle,
                    process_id: pid,
                    thread_id: pid,
                });
            }
            log_proc_spawn_trace(inherit_handles != 0, Some(pid), cmd_str, 0);
            trace_named_call("kernel32.dll", "CreateProcessW", u64::from(pid));
            1
        }
        _ => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            log_proc_spawn_trace(inherit_handles != 0, None, cmd_str, ERROR_FILE_NOT_FOUND);
            trace_named_call("kernel32.dll", "CreateProcessW", 0);
            0
        }
    }
}

extern "win64" fn k32_get_exit_code_process(handle: u64, code_out: *mut u32) -> i32 {
    if code_out.is_null() {
        return 0;
    }
    if handle == u64::MAX {
        // SAFETY: writable 4 byte.
        unsafe { code_out.write(crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE) };
        return 1;
    }
    let code = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(id)) => {
            state.process_manager.get_exit_code(id)
        }
        Some(windows_runtime::core::handle_table::HandleEntry::RemoteProcess(pid)) => {
            let self_pid = crate::platform::syscall::sys_getpid();
            if pid.0 == self_pid
                || (pid.0 == crate::runtime::process_manager::SYNTHETIC_PARENT_PID
                    && state
                        .process_manager
                        .compat_options()
                        .parent_process_str()
                        .is_some())
            {
                Some(crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE)
            } else if let Ok(raw_pid) = i32::try_from(pid.0)
                && raw_pid > 0
            {
                match crate::platform::syscall::sys_kill(raw_pid, 0) {
                    Ok(()) | Err(crate::platform::syscall::Errno::EPERM) => {
                        Some(crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE)
                    }
                    Err(crate::platform::syscall::Errno::ESRCH) => Some(0),
                    Err(_) => None,
                }
            } else {
                None
            }
        }
        _ => None,
    })
    .flatten();
    match code {
        Some(c) => {
            // SAFETY: writable 4 byte.
            unsafe { code_out.write(c) };
            1
        }
        None => {
            set_current_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }
}

extern "win64" fn k32_create_toolhelp32_snapshot(_flags: u32, _pid: u32) -> u64 {
    let pid = crate::platform::syscall::sys_getpid();
    let items = with_active_runtime(|state| {
        state.process_manager.build_process_snapshot(pid, "app.exe")
    })
    .unwrap_or_default();
    let id = SNAP_HANDLE_TAG | (NEXT_FIND_ID.fetch_add(1, Ordering::Relaxed) & 0x7FFF_FFFF).max(1);
    SNAP_SESSIONS.lock().push(ProcessSnapSession {
        id,
        items,
        cursor: 0,
    });
    with_active_runtime(|state| {
        state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::FindSearch(
                windows_runtime::core::nt_types::FindSearchId(id),
            ))
            .map(|h| h.0)
    })
    .flatten()
    .unwrap_or_else(|| {
        SNAP_SESSIONS.lock().retain(|s| s.id != id);
        INVALID_HANDLE_VALUE
    })
}

fn snap_session_id(handle: u64) -> Option<u32> {
    with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::FindSearch(fid))
            if (fid.0 & SNAP_HANDLE_TAG) != 0 =>
        {
            Some(fid.0)
        }
        _ => None,
    })
    .flatten()
}

extern "win64" fn k32_process32_first_w(handle: u64, entry: *mut ProcessEntry32WLayout) -> i32 {
    if entry.is_null() {
        return 0;
    }
    let Some(snap_id) = snap_session_id(handle) else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut guard = SNAP_SESSIONS.lock();
    let Some(session) = guard.iter_mut().find(|s| s.id == snap_id) else {
        return 0;
    };
    session.cursor = 0;
    let Some(item) = session.items.first() else {
        return 0;
    };
    session.cursor = 1;
    let mut out = ProcessEntry32WLayout {
        th32_process_id: item.pid,
        th32_parent_process_id: item.parent_pid,
        ..ProcessEntry32WLayout::default()
    };
    let wide = utf8_to_utf16le(item.exe_name_str());
    let copy_len = wide.len().min(259);
    out.sz_exe_file[..copy_len].copy_from_slice(&wide[..copy_len]);
    // SAFETY: `entry` non-null writable 568 byte.
    unsafe { entry.write(out) };
    1
}

extern "win64" fn k32_process32_next_w(handle: u64, entry: *mut ProcessEntry32WLayout) -> i32 {
    if entry.is_null() {
        return 0;
    }
    let Some(snap_id) = snap_session_id(handle) else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut guard = SNAP_SESSIONS.lock();
    let Some(session) = guard.iter_mut().find(|s| s.id == snap_id) else {
        return 0;
    };
    let Some(item) = session.items.get(session.cursor) else {
        set_current_last_error(ERROR_NO_MORE_FILES);
        return 0;
    };
    session.cursor += 1;
    let mut out = ProcessEntry32WLayout {
        th32_process_id: item.pid,
        th32_parent_process_id: item.parent_pid,
        ..ProcessEntry32WLayout::default()
    };
    let wide = utf8_to_utf16le(item.exe_name_str());
    let copy_len = wide.len().min(259);
    out.sz_exe_file[..copy_len].copy_from_slice(&wide[..copy_len]);
    // SAFETY: `entry` non-null writable 568 byte.
    unsafe { entry.write(out) };
    1
}

extern "win64" fn k32_module32_first_w(_handle: u64, _entry: *mut ModuleEntry32WLayout) -> i32 {
    0
}

extern "win64" fn k32_thread32_first(_handle: u64, _entry: *mut ThreadEntry32Layout) -> i32 {
    0
}

extern "win64" fn k32_create_event_ex_w(
    _sec: u64,
    _name: *const u16,
    flags: u32,
    _access: u32,
) -> u64 {
    let reset = if (flags & 1) != 0 {
        EventResetMode::Manual
    } else {
        EventResetMode::Automatic
    };
    let init = if (flags & 2) != 0 {
        InitialEventState::Signaled
    } else {
        InitialEventState::Nonsignaled
    };
    with_active_runtime(|state| {
        let obj = state.ntsync.create_event(reset, init).ok()?;
        match state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(obj))
        {
            Some(h) => Some(h.0),
            None => {
                let _ = state.ntsync.close_object(obj);
                None
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

extern "win64" fn k32_create_semaphore_ex_w(
    sec: u64,
    initial: i32,
    maximum: i32,
    _name: *const u16,
    _flags: u32,
    _access: u32,
) -> u64 {
    let inheritable = crate::win64_api::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    let init = u32::try_from(initial.max(0)).unwrap_or(0);
    let max_v = u32::try_from(maximum.max(1)).unwrap_or(1);
    with_active_runtime(|state| {
        let obj = state.ntsync.create_semaphore(init, max_v).ok()?;
        match state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::NtSyncSemaphore(obj),
            inheritable,
        ) {
            Some(h) => Some(h.0),
            None => {
                let _ = state.ntsync.close_object(obj);
                None
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

extern "win64" fn k32_create_mutex_a(sec: u64, initial_owner: i32, _name: *const u8) -> u64 {
    let inheritable = crate::win64_api::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    let owner = if initial_owner != 0 {
        Some(windows_runtime::core::nt_types::ThreadId(crate::platform::syscall::sys_gettid()))
    } else {
        None
    };
    with_active_runtime(|state| {
        let obj = state.ntsync.create_mutex(owner).ok()?;
        match state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::NtSyncMutex(obj),
            inheritable,
        ) {
            Some(h) => Some(h.0),
            None => {
                let _ = state.ntsync.close_object(obj);
                None
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

extern "win64" fn k32_sleep_ex(ms: u32, _alertable: i32) -> u32 {
    win64_sleep(ms);
    0
}

extern "win64" fn k32_wait_multiple_ex(
    count: u32,
    handles: *const u64,
    wait_all: i32,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    if count == 0 || count > 64 || handles.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return u32::MAX;
    }
    let count_usize = usize::try_from(count).unwrap_or(0);
    let ids_opt: Option<SmallVec<[windows_runtime::sync::ntsync::NtSyncObjectId; 16]>> =
        with_active_runtime(|state| {
            let mut out = SmallVec::new();
            for idx in 0..count_usize {
                // SAFETY: Pemanggil menjamin array `handles` berisi `count` entri.
                let h = unsafe { handles.add(idx).read() };
                let id = match state.handles.get(Handle(h)) {
                    Some(windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(i))
                    | Some(windows_runtime::core::handle_table::HandleEntry::NtSyncMutex(i))
                    | Some(windows_runtime::core::handle_table::HandleEntry::NtSyncSemaphore(i)) => Some(i),
                    Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(pid)) => {
                        state.process_manager.ntsync_event_for(pid)
                    }
                    _ => None,
                }?;
                out.push(id);
            }
            Some(out)
        })
        .flatten();
    let Some(ids) = ids_opt else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        return u32::MAX;
    };
    let dev_fd = with_active_runtime(|state| state.ntsync.device_fd());
    let Some(fd) = dev_fd else {
        return u32::MAX;
    };
    let mode = windows_runtime::core::nt_types::WaitMode::from_win32_flag(wait_all);
    match crate::platform::ntsync_device::LinuxNtSyncDevice::wait_multiple_raw(fd, &ids, mode, timeout_ms) {
        Ok(windows_runtime::sync::ntsync::NtSyncWaitMultipleOutcome::Signaled(idx)) => idx,
        Ok(windows_runtime::sync::ntsync::NtSyncWaitMultipleOutcome::TimedOut) => 0x0000_0102,
        Err(_) => u32::MAX,
    }
}

extern "win64" fn k32_free_library_and_exit_thread(_module: u64, exit_code: u32) -> ! {
    crate::win64_api::win64_exit_thread(exit_code);
}

extern "win64" fn k32_get_tick_count() -> u32 {
    let ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    u32::try_from((ns / 1_000_000) & 0xFFFF_FFFF).unwrap_or(0)
}

/// filetime_to_system_time_fields - Mengonversi `FILETIME` (100ns sejak 1601-01-01 UTC) ke `SYSTEMTIME`.
///
/// # Parameters
/// - `ft_100ns`: Jumlah tick 100-nanodetik sejak 1 Januari 1601 UTC.
///
/// # Returns
/// Array `[year, month, day_of_week, day, hour, minute, second, millisecond]` fixed-width.
///
/// # Context
/// Memakai algoritma sipil-dari-hari murni integer bebas `std` dengan dukungan tahun kabisat Gregorian.
pub(crate) fn filetime_to_system_time_fields(ft_100ns: u64) -> [u16; 8] {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_ms = ft_100ns / 10_000;
    let ms = u16::try_from(total_ms % 1000).unwrap_or(0);
    let total_secs = i64::try_from(total_ms / 1000).unwrap_or(0);
    let unix_secs = total_secs.saturating_sub(EPOCH_DIFF_SECS);
    let days = unix_secs.div_euclid(86_400);
    let sec_of_day = unix_secs.rem_euclid(86_400);
    let hour = u16::try_from(sec_of_day / 3600).unwrap_or(0);
    let minute = u16::try_from((sec_of_day % 3600) / 60).unwrap_or(0);
    let second = u16::try_from(sec_of_day % 60).unwrap_or(0);
    // 1970-01-01 adalah Kamis (4; Minggu = 0 .. Sabtu = 6).
    let dow = u16::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    // Algoritma Howard Hinnant `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    [
        u16::try_from(year.clamp(1601, 30827)).unwrap_or(1970),
        u16::try_from(m).unwrap_or(1),
        dow,
        u16::try_from(d).unwrap_or(1),
        hour,
        minute,
        second,
        ms,
    ]
}

/// system_time_fields_to_filetime - Mengonversi 8 field `SYSTEMTIME` ke `FILETIME` (100ns sejak 1601-01-01).
///
/// # Parameters
/// - `st`: Array `[year, month, day_of_week, day, hour, minute, second, milliseconds]`.
///
/// # Returns
/// `Some(ft_100ns)` bila tanggal dan waktu kalender valid, atau `None` bila di luar rentang.
pub(crate) fn system_time_fields_to_filetime(st: [u16; 8]) -> Option<u64> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let year = i64::from(st[0]);
    let month = i64::from(st[1]);
    let day = i64::from(st[3]);
    let hour = i64::from(st[4]);
    let minute = i64::from(st[5]);
    let second = i64::from(st[6]);
    let ms = u64::from(st[7]);
    if !(1601..=30827).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
        || ms >= 1000
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return None;
    }
    // Algoritma Howard Hinnant `days_from_civil` (invers tepat `civil_from_days`).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix_days = era * 146_097 + doe - 719_468;
    let total_secs = unix_days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_add(EPOCH_DIFF_SECS)?;
    let secs_u64 = u64::try_from(total_secs).ok()?;
    secs_u64.checked_mul(10_000_000)?.checked_add(ms.checked_mul(10_000)?)
}

extern "win64" fn k32_get_system_time(out: *mut [u16; 8]) {
    if !out.is_null() {
        const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
        let unix_ns = crate::platform::syscall::sys_clock_gettime_realtime_ns().unwrap_or(0);
        let unix_100ns = u128::try_from(unix_ns.max(0)).unwrap_or(0) / 100;
        let ft = u64::try_from(unix_100ns.saturating_add(EPOCH_DIFF_100NS)).unwrap_or(0);
        let fields = filetime_to_system_time_fields(ft);
        // SAFETY: `SYSTEMTIME` = 16 byte dan `out` diverifikasi non-null.
        unsafe { out.write(fields) };
    }
}

extern "win64" fn k32_compare_file_time(a: *const [u32; 2], b: *const [u32; 2]) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `FILETIME` 8 byte.
    let (av, bv) = unsafe { (a.read(), b.read()) };
    let au = (u64::from(av[1]) << 32) | u64::from(av[0]);
    let bu = (u64::from(bv[1]) << 32) | u64::from(bv[0]);
    if au < bu {
        -1
    } else if au > bu {
        1
    } else {
        0
    }
}

extern "win64" fn k32_get_version_ex_w(info: *mut OsVersionInfoWLayout) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: `info` writable 276 byte.
    unsafe {
        (*info).dw_major_version = 10;
        (*info).dw_minor_version = 0;
        (*info).dw_build_number = 19045;
        (*info).dw_platform_id = 2;
        (*info).sz_csd_version = [0; 128];
    }
    1
}

extern "win64" fn k32_get_version_ex_a(info: *mut u32) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: `OSVERSIONINFOA` diawali 5 `u32` (20 byte).
    unsafe {
        info.add(1).write(10);
        info.add(2).write(0);
        info.add(3).write(19045);
        info.add(4).write(2);
    }
    1
}

extern "win64" fn k32_global_alloc(_flags: u32, bytes: u64) -> *mut u8 {
    win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, bytes.max(1))
}

extern "win64" fn k32_global_free(mem: *mut u8) -> *mut u8 {
    // SAFETY: Kontrak `GlobalFree` Win32 mewajibkan `mem` null atau berasal dari `GlobalAlloc`/`HeapAlloc`.
    let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, mem) };
    core::ptr::null_mut()
}

extern "win64" fn k32_global_lock(mem: *mut u8) -> *mut u8 {
    mem
}

extern "win64" fn k32_global_unlock(_mem: *mut u8) -> i32 {
    1
}

extern "win64" fn k32_local_alloc(_flags: u32, bytes: u64) -> *mut u8 {
    win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, bytes.max(1))
}

extern "win64" fn k32_heap_create(_opts: u32, _init: u64, _max: u64) -> u64 {
    Handle::PROCESS_HEAP_HANDLE.0
}

extern "win64" fn k32_global_memory_status_ex(out: *mut MemoryStatusExLayout) -> i32 {
    if out.is_null() {
        return 0;
    }
    let total = 16u64 * 1024 * 1024 * 1024;
    let avail = 12u64 * 1024 * 1024 * 1024;
    // SAFETY: `out` writable 64 byte.
    unsafe {
        out.write(MemoryStatusExLayout {
            dw_length: 64,
            dw_memory_load: 25,
            ull_total_phys: total,
            ull_avail_phys: avail,
            ull_total_page_file: total * 2,
            ull_avail_page_file: avail * 2,
            ull_total_virtual: 128u64 * 1024 * 1024 * 1024 * 1024,
            ull_avail_virtual: 120u64 * 1024 * 1024 * 1024 * 1024,
            ull_avail_extended_virtual: 0,
        });
    }
    1
}

extern "win64" fn k32_get_acp() -> u32 {
    65001
}

extern "win64" fn k32_get_oem_cp() -> u32 {
    65001
}

extern "win64" fn k32_is_valid_code_page(_cp: u32) -> i32 {
    1
}

extern "win64" fn k32_get_cp_info(_cp: u32, out: *mut [u8; 20]) -> i32 {
    if out.is_null() {
        return 0;
    }
    let mut info = [0u8; 20];
    info[0] = 1; // MaxCharSize = 1
    info[4] = b'?';
    // SAFETY: `CPINFO` = 20 byte.
    unsafe { out.write(info) };
    1
}

extern "win64" fn k32_get_user_default_lcid() -> u32 {
    0x0409
}

extern "win64" fn k32_get_user_default_locale_name(buf: *mut u16, cap: i32) -> i32 {
    let cap_u = u32::try_from(cap.max(0)).unwrap_or(0);
    i32::try_from(write_wide_cstr(buf, cap_u, "en-US").saturating_add(1)).unwrap_or(0)
}

extern "win64" fn k32_lstrlen_w(s: *const u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 65536 {
        // SAFETY: String UTF-16LE null-terminated.
        if unsafe { s.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    i32::try_from(len).unwrap_or(0)
}

extern "win64" fn k32_lstrcpy_w(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    for i in 0..65536usize {
        // SAFETY: Buffer `dst` cukup menampung `src`.
        let unit = unsafe { src.add(i).read_unaligned() };
        // SAFETY: `dst` writable pada indeks `i`.
        unsafe { dst.add(i).write_unaligned(unit) };
        if unit == 0 {
            break;
        }
    }
    dst
}

extern "win64" fn k32_lstrcpyn_w(dst: *mut u16, src: *const u16, max: i32) -> *mut u16 {
    if dst.is_null() || src.is_null() || max <= 0 {
        return dst;
    }
    let limit = usize::try_from(max - 1).unwrap_or(0);
    let mut i = 0usize;
    while i < limit {
        // SAFETY: `i < limit < max`.
        let unit = unsafe { src.add(i).read_unaligned() };
        // SAFETY: `dst` writable pada indeks `i < limit < max`.
        unsafe { dst.add(i).write_unaligned(unit) };
        if unit == 0 {
            return dst;
        }
        i += 1;
    }
    // SAFETY: Null terminator di indeks `limit`.
    unsafe { dst.add(i).write_unaligned(0) };
    dst
}

extern "win64" fn k32_lstrcat_w(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let start = usize::try_from(k32_lstrlen_w(dst).max(0)).unwrap_or(0);
    // SAFETY: Melanjutkan penulisan tepat di akhir string `dst`.
    let _ = k32_lstrcpy_w(unsafe { dst.add(start) }, src);
    dst
}

extern "win64" fn k32_lstrcmp_a(a: *const u8, b: *const u8) -> i32 {
    let sa = read_ansi_string(a).unwrap_or_default();
    let sb = read_ansi_string(b).unwrap_or_default();
    match sa.as_slice().cmp(sb.as_slice()) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

extern "win64" fn k32_lstrcmpi_w(a: *const u16, b: *const u16) -> i32 {
    let sa = read_wide_string(a).unwrap_or_default();
    let sb = read_wide_string(b).unwrap_or_default();
    for (&ca, &cb) in sa.iter().zip(sb.iter()) {
        let la = ca.to_ascii_lowercase();
        let lb = cb.to_ascii_lowercase();
        if la < lb {
            return -1;
        }
        if la > lb {
            return 1;
        }
    }
    match sa.len().cmp(&sb.len()) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

extern "win64" fn k32_compare_string_w(
    _locale: u32,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
) -> i32 {
    let mut a = SmallVec::<[u16; 64]>::new();
    let mut b = SmallVec::<[u16; 64]>::new();
    if !s1.is_null() {
        let n = if c1 < 0 {
            usize::try_from(k32_lstrlen_w(s1).max(0)).unwrap_or(0)
        } else {
            usize::try_from(c1).unwrap_or(0)
        };
        for i in 0..n {
            // SAFETY: `i < n`.
            a.push(unsafe { s1.add(i).read_unaligned() });
        }
    }
    if !s2.is_null() {
        let n = if c2 < 0 {
            usize::try_from(k32_lstrlen_w(s2).max(0)).unwrap_or(0)
        } else {
            usize::try_from(c2).unwrap_or(0)
        };
        for i in 0..n {
            // SAFETY: `i < n`.
            b.push(unsafe { s2.add(i).read_unaligned() });
        }
    }
    let ci = (flags & 1) != 0;
    for (&ua, &ub) in a.iter().zip(b.iter()) {
        let (xa, xb) = if ci {
            (
                windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(ua),
                windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(ub),
            )
        } else {
            (ua, ub)
        };
        if xa < xb {
            return 1; // CSTR_LESS_THAN
        }
        if xa > xb {
            return 3; // CSTR_GREATER_THAN
        }
    }
    match a.len().cmp(&b.len()) {
        core::cmp::Ordering::Less => 1,
        core::cmp::Ordering::Equal => 2, // CSTR_EQUAL
        core::cmp::Ordering::Greater => 3,
    }
}

extern "win64" fn k32_compare_string_ex(
    _locale_name: *const u16,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
    _ver: u64,
    _res: u64,
    _lparam: u64,
) -> i32 {
    k32_compare_string_w(0, flags, s1, c1, s2, c2)
}

extern "win64" fn k32_lc_map_string_w(
    _locale: u32,
    flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
) -> i32 {
    if src.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        usize::try_from(k32_lstrlen_w(src).max(0)).unwrap_or(0) + 1
    } else {
        usize::try_from(cch_src).unwrap_or(0)
    };
    let n_i32 = i32::try_from(n).unwrap_or(0);
    if dst.is_null() || cch_dst == 0 {
        return n_i32;
    }
    let out_len = n.min(usize::try_from(cch_dst.max(0)).unwrap_or(0));
    let to_lower = (flags & 0x100) != 0;
    let to_upper = (flags & 0x200) != 0;
    for i in 0..out_len {
        // SAFETY: `i < out_len`.
        let unit = unsafe { src.add(i).read_unaligned() };
        let mapped = if to_lower {
            windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(unit)
        } else if to_upper {
            windows_runtime::net_crypto::crt_helpers::ascii_to_upper_u16(unit)
        } else {
            unit
        };
        // SAFETY: `i < out_len <= cch_dst`.
        unsafe { dst.add(i).write_unaligned(mapped) };
    }
    i32::try_from(out_len).unwrap_or(0)
}

extern "win64" fn k32_lc_map_string_ex(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
    _ver: u64,
    _res: u64,
    _sort: u64,
) -> i32 {
    k32_lc_map_string_w(0, flags, src, cch_src, dst, cch_dst)
}

extern "win64" fn k32_get_string_type_w(
    _info_type: u32,
    src: *const u16,
    cch_src: i32,
    char_type: *mut u16,
) -> i32 {
    if src.is_null() || char_type.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        usize::try_from(k32_lstrlen_w(src).max(0)).unwrap_or(0) + 1
    } else {
        usize::try_from(cch_src).unwrap_or(0)
    };
    for i in 0..n {
        // SAFETY: `i < n`.
        let ch = unsafe { src.add(i).read_unaligned() };
        let mut bits = 0u16;
        if ch.is_multiple_of(1) && ch < 128 {
            let b = u8::try_from(ch).unwrap_or(0);
            if b.is_ascii_uppercase() {
                bits |= 0x0001;
            }
            if b.is_ascii_lowercase() {
                bits |= 0x0002;
            }
            if b.is_ascii_digit() {
                bits |= 0x0004;
            }
            if b.is_ascii_whitespace() {
                bits |= 0x0008;
            }
            if b.is_ascii_punctuation() {
                bits |= 0x0010;
            }
            if b.is_ascii_control() {
                bits |= 0x0020;
            }
            if b == b' ' || b == b'\t' {
                bits |= 0x0040;
            }
            if b.is_ascii_hexdigit() {
                bits |= 0x0080;
            }
            if b.is_ascii_alphabetic() {
                bits |= 0x0100;
            }
        }
        // SAFETY: `char_type` writable `n` elemen.
        unsafe { char_type.add(i).write_unaligned(bits) };
    }
    1
}

extern "win64" fn k32_get_error_mode() -> u32 {
    ERROR_MODE.load(Ordering::Relaxed)
}

extern "win64" fn k32_set_error_mode(mode: u32) -> u32 {
    ERROR_MODE.swap(mode, Ordering::Relaxed)
}

extern "win64" fn k32_get_console_mode(_h: u64, mode_out: *mut u32) -> i32 {
    if !mode_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { mode_out.write(CONSOLE_MODE.load(Ordering::Relaxed)) };
    }
    1
}

extern "win64" fn k32_set_console_mode(_h: u64, mode: u32) -> i32 {
    CONSOLE_MODE.store(mode, Ordering::Relaxed);
    1
}

extern "win64" fn k32_get_console_cp() -> u32 {
    65001
}

extern "win64" fn k32_get_process_id(handle: u64) -> u32 {
    if handle == Handle::CURRENT_PROCESS.0 {
        set_current_last_error(0);
        return crate::platform::syscall::sys_getpid();
    }
    let pid = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(id)) => {
            state.process_manager.pid_for(id)
        }
        Some(windows_runtime::core::handle_table::HandleEntry::RemoteProcess(pid)) => Some(pid.0),
        _ => None,
    })
    .flatten();
    match pid {
        Some(p) => {
            set_current_last_error(0);
            p
        }
        None => {
            set_current_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }
}

pub(crate) extern "win64" fn k32_open_process(_access: u32, inherit: i32, pid: u32) -> u64 {
    if pid == 0 {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let inserted = with_active_runtime(|state| {
        let entry = if let Some(cid) = state.process_manager.find_id_by_pid(pid)
            && state.process_manager.retain_handle(cid)
        {
            windows_runtime::core::handle_table::HandleEntry::ChildProcess(cid)
        } else {
            windows_runtime::core::handle_table::HandleEntry::RemoteProcess(
                windows_runtime::core::nt_types::ProcessId(pid),
            )
        };
        let handle = state.handles.insert_with_inherit(entry, inherit != 0);
        if handle.is_none()
            && let windows_runtime::core::handle_table::HandleEntry::ChildProcess(cid) = entry
        {
            state.process_manager.release_handle(cid, &mut state.ntsync);
        }
        handle
    })
    .flatten()
    .map(|h| h.0);
    match inserted {
        Some(h) => {
            set_current_last_error(0);
            h
        }
        None => {
            set_current_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

extern "win64" fn k32_output_debug_string_a(msg: *const u8) {
    if let Some(bytes) = read_ansi_string(msg) {
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, &bytes);
    }
}

extern "win64" fn k32_output_debug_string_w(msg: *const u16) {
    if let Some(bytes) = read_wide_string(msg) {
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, &bytes);
    }
}

extern "win64" fn k32_get_process_affinity_mask(_proc: u64, proc_mask: *mut u64, sys_mask: *mut u64) -> i32 {
    if !proc_mask.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { proc_mask.write(0x00FF) };
    }
    if !sys_mask.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { sys_mask.write(0x00FF) };
    }
    1
}

extern "win64" fn k32_k32_get_module_file_name_ex_w(
    _proc: u64,
    module: u64,
    buf: *mut u16,
    cap: u32,
) -> u32 {
    win64_get_module_file_name_w(module, buf, cap)
}

extern "win64" fn k32_k32_get_module_file_name_ex_a(
    _proc: u64,
    module: u64,
    buf: *mut u8,
    cap: u32,
) -> u32 {
    win64_get_module_file_name_a(module, buf, cap)
}

extern "win64" fn k32_query_full_process_image_name_w(
    _proc: u64,
    _flags: u32,
    buf: *mut u16,
    size_ptr: *mut u32,
) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let written = win64_get_module_file_name_w(0, buf, cap);
    // SAFETY: `size_ptr` telah divalidasi non-null dan writable 4 byte.
    unsafe { size_ptr.write(written) };
    i32::from(written > 0)
}

extern "win64" fn k32_get_large_page_minimum() -> u64 {
    2 * 1024 * 1024
}

extern "win64" fn k32_get_native_system_info(out: *mut u8) {
    crate::win64_api::win64_get_system_info(out.cast::<crate::win64_api::SystemInfoLayout>());
}

const VER_MINORVERSION: u32 = 0x0000_0001;
const VER_MAJORVERSION: u32 = 0x0000_0002;
const VER_BUILDNUMBER: u32 = 0x0000_0004;
const VER_PLATFORMID: u32 = 0x0000_0008;
const VER_SERVICEPACKMINOR: u32 = 0x0000_0010;
const VER_SERVICEPACKMAJOR: u32 = 0x0000_0020;
const VER_SUITENAME: u32 = 0x0000_0040;
const VER_PRODUCT_TYPE: u32 = 0x0000_0080;

const VER_EQUAL: u8 = 1;
const VER_GREATER: u8 = 2;
const VER_GREATER_EQUAL: u8 = 3;
const VER_LESS: u8 = 4;
const VER_LESS_EQUAL: u8 = 5;
const VER_AND: u8 = 6;
const VER_OR: u8 = 7;

const ERROR_OLD_WIN_VERSION: u32 = 1150;

fn extract_ver_cond(cond_mask: u64, bit_index: u32) -> u8 {
    u8::try_from((cond_mask >> (bit_index * 3)) & 0x7).unwrap_or(0)
}

fn eval_u32_ver_cond(actual: u32, required: u32, cond: u8) -> bool {
    match cond {
        VER_EQUAL => actual == required,
        VER_GREATER => actual > required,
        VER_GREATER_EQUAL => actual >= required,
        VER_LESS => actual < required,
        VER_LESS_EQUAL => actual <= required,
        _ => false,
    }
}

/// verify_windows_version_info - Membandingkan `OSVERSIONINFOEX{A,W}` terhadap Windows 10.0.19045.
///
/// # Parameters
/// - `info_ptr`: Pointer ke struktur `OSVERSIONINFOEXA` (156B) atau `OSVERSIONINFOEXW` (284B).
/// - `type_mask`: Bitmask `VER_*` komponen yang diminta.
/// - `cond_mask`: Masker kondisi 3-bit per flag dari `VerSetConditionMask`.
///
/// # Returns
/// `true` bila versi sintetis Windows 10.0.19045 memenuhi seluruh kondisi, `false` bila tidak.
///
/// # Context
/// Dipakai bersama oleh `kernel32.dll!VerifyVersionInfo{A,W}` dan `ntdll.dll!RtlVerifyVersionInfo`.
pub(crate) fn verify_windows_version_info(
    info_ptr: *const u8,
    type_mask: u32,
    cond_mask: u64,
) -> bool {
    if info_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win32 menjamin `info_ptr` readable minimal 20 byte (`OSVERSIONINFO` header).
    let (dw_size, req_major, req_minor, req_build, req_platform) = unsafe {
        (
            info_ptr.cast::<u32>().read_unaligned(),
            info_ptr.add(4).cast::<u32>().read_unaligned(),
            info_ptr.add(8).cast::<u32>().read_unaligned(),
            info_ptr.add(12).cast::<u32>().read_unaligned(),
            info_ptr.add(16).cast::<u32>().read_unaligned(),
        )
    };
    let (req_sp_major, req_sp_minor, req_suite, req_product) = if dw_size >= 284 {
        // OSVERSIONINFOEXW: szCSDVersion[128] u16 berakhir di +0x114.
        // SAFETY: `dw_size >= 284` menandakan buffer `OSVERSIONINFOEXW` lengkap.
        unsafe {
            (
                u32::from(info_ptr.add(0x114).cast::<u16>().read_unaligned()),
                u32::from(info_ptr.add(0x116).cast::<u16>().read_unaligned()),
                info_ptr.add(0x118).cast::<u16>().read_unaligned(),
                u32::from(info_ptr.add(0x11A).read()),
            )
        }
    } else if dw_size >= 156 {
        // OSVERSIONINFOEXA: szCSDVersion[128] u8 berakhir di +0x94.
        // SAFETY: `dw_size >= 156` menandakan buffer `OSVERSIONINFOEXA` lengkap.
        unsafe {
            (
                u32::from(info_ptr.add(0x94).cast::<u16>().read_unaligned()),
                u32::from(info_ptr.add(0x96).cast::<u16>().read_unaligned()),
                info_ptr.add(0x98).cast::<u16>().read_unaligned(),
                u32::from(info_ptr.add(0x9A).read()),
            )
        }
    } else {
        (0, 0, 0, 1)
    };

    const HOST_MAJOR: u32 = 10;
    const HOST_MINOR: u32 = 0;
    const HOST_BUILD: u32 = 19045;
    const HOST_PLATFORM: u32 = 2; // VER_PLATFORM_WIN32_NT
    const HOST_SP_MAJOR: u32 = 0;
    const HOST_SP_MINOR: u32 = 0;
    const HOST_SUITE: u16 = 0x0100; // VER_SUITE_SINGLEUSERTS
    const HOST_PRODUCT: u32 = 1; // VER_NT_WORKSTATION

    // Perbandingan hierarkis tuple (major, minor, sp_major, sp_minor) sesuai semantik `RtlVerifyVersionInfo`.
    let tuple_fields: [(u32, u32, u32, u32); 4] = [
        (VER_MAJORVERSION, 1, HOST_MAJOR, req_major),
        (VER_MINORVERSION, 0, HOST_MINOR, req_minor),
        (VER_SERVICEPACKMAJOR, 5, HOST_SP_MAJOR, req_sp_major),
        (VER_SERVICEPACKMINOR, 4, HOST_SP_MINOR, req_sp_minor),
    ];
    let mut primary_cond = 0u8;
    for &(flag, bit, _, _) in &tuple_fields {
        if (type_mask & flag) != 0 {
            primary_cond = extract_ver_cond(cond_mask, bit);
            break;
        }
    }
    if primary_cond != 0 {
        let mut decided = false;
        let mut ok = true;
        for &(flag, bit, actual, req) in &tuple_fields {
            if (type_mask & flag) == 0 {
                continue;
            }
            let cond = extract_ver_cond(cond_mask, bit);
            match cond {
                VER_GREATER | VER_GREATER_EQUAL => {
                    if actual > req {
                        decided = true;
                        ok = true;
                        break;
                    }
                    if actual < req {
                        decided = true;
                        ok = false;
                        break;
                    }
                }
                VER_LESS | VER_LESS_EQUAL => {
                    if actual < req {
                        decided = true;
                        ok = true;
                        break;
                    }
                    if actual > req {
                        decided = true;
                        ok = false;
                        break;
                    }
                }
                _ => {
                    if !eval_u32_ver_cond(actual, req, cond) {
                        return false;
                    }
                    decided = true;
                }
            }
        }
        if !decided {
            ok = !matches!(primary_cond, VER_GREATER | VER_LESS);
        }
        if !ok {
            return false;
        }
    }

    if (type_mask & VER_BUILDNUMBER) != 0 {
        let cond = extract_ver_cond(cond_mask, 2);
        if !eval_u32_ver_cond(HOST_BUILD, req_build, cond) {
            return false;
        }
    }
    if (type_mask & VER_PLATFORMID) != 0 {
        let cond = extract_ver_cond(cond_mask, 3);
        if !eval_u32_ver_cond(HOST_PLATFORM, req_platform, cond) {
            return false;
        }
    }
    if (type_mask & VER_PRODUCT_TYPE) != 0 {
        let cond = extract_ver_cond(cond_mask, 7);
        if !eval_u32_ver_cond(HOST_PRODUCT, req_product, cond) {
            return false;
        }
    }
    if (type_mask & VER_SUITENAME) != 0 {
        let cond = extract_ver_cond(cond_mask, 6);
        let suite_ok = match cond {
            VER_AND => (HOST_SUITE & req_suite) == req_suite,
            VER_OR => (HOST_SUITE & req_suite) != 0,
            _ => false,
        };
        if !suite_ok {
            return false;
        }
    }
    true
}

extern "win64" fn k32_verify_version_info(info: u64, mask: u32, cond: u64) -> i32 {
    let ptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(info).unwrap_or(0));
    if verify_windows_version_info(ptr, mask, cond) {
        1
    } else {
        set_last_error_code(ERROR_OLD_WIN_VERSION);
        0
    }
}

extern "win64" fn k32_ver_set_condition_mask(mut mask: u64, type_mask: u32, cond: u8) -> u64 {
    let cond_bits = u64::from(cond & 0x7);
    let mut bit = 0u32;
    while bit < 8 {
        if (type_mask & (1u32 << bit)) != 0 {
            let shift = bit * 3;
            mask = (mask & !(0x7u64 << shift)) | (cond_bits << shift);
        }
        bit += 1;
    }
    mask
}

extern "win64" fn k32_write_console_a(
    _handle: u64,
    buf: *const u8,
    count: u32,
    written: *mut u32,
    _reserved: u64,
) -> i32 {
    if buf.is_null() {
        return 0;
    }
    let len = usize::try_from(count).unwrap_or(0);
    // SAFETY: `buf` readable sepanjang `len`.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let ok = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_OUTPUT, slice).unwrap_or(0);
    if !written.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { written.write(u32::try_from(ok).unwrap_or(0)) };
    }
    1
}

extern "win64" fn k32_are_file_apis_ansi() -> i32 {
    1
}

extern "win64" fn k32_flush_instruction_cache(_proc: u64, _base: u64, _size: u64) -> i32 {
    1
}

extern "win64" fn k32_set_handle_information(h: u64, mask: u32, flags: u32) -> i32 {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    let ok = with_active_runtime(|state| {
        if (mask & HANDLE_FLAG_INHERIT) != 0 {
            state
                .handles
                .set_inheritable(Handle(h), (flags & HANDLE_FLAG_INHERIT) != 0)
        } else {
            state.handles.get(Handle(h)).is_some()
        }
    })
    .unwrap_or(false);
    if ok {
        1
    } else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        0
    }
}

extern "win64" fn k32_set_console_ctrl_handler(_handler: u64, _add: i32) -> i32 {
    1
}

extern "win64" fn k32_set_std_handle(_kind: u32, _handle: u64) -> i32 {
    1
}

extern "win64" fn k32_set_file_attributes_w(_path: *const u16, _attrs: u32) -> i32 {
    1
}

extern "win64" fn k32_set_file_time(_h: u64, _c: u64, _a: u64, _w: u64) -> i32 {
    1
}

extern "win64" fn k32_get_file_time(_h: u64, c: *mut [u32; 2], a: *mut [u32; 2], w: *mut [u32; 2]) -> i32 {
    let sec = i64::try_from(sys_clock_gettime_realtime_ns().unwrap_or(0) / 1_000_000_000).unwrap_or(0);
    let ft = unix_sec_to_filetime(sec);
    for ptr in [c, a, w] {
        if !ptr.is_null() {
            // SAFETY: writable 8 byte.
            unsafe { ptr.write(ft) };
        }
    }
    1
}

extern "win64" fn k32_get_thread_priority(_h: u64) -> i32 {
    0 // THREAD_PRIORITY_NORMAL
}

extern "win64" fn k32_is_bad_read_ptr(ptr: *const u8, _len: u64) -> i32 {
    i32::from(ptr.is_null())
}

extern "win64" fn k32_is_bad_write_ptr(ptr: *mut u8, _len: u64) -> i32 {
    i32::from(ptr.is_null())
}

extern "win64" fn k32_is_valid_locale(_locale: u32, _flags: u32) -> i32 {
    1
}

pub(crate) extern "win64" fn k32_get_full_path_name_w(
    src: *const u16,
    cap: u32,
    dst: *mut u16,
    _file_part: *mut *mut u16,
) -> u32 {
    let Some(bytes) = read_wide_string(src) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    write_wide_cstr(dst, cap, s)
}

extern "win64" fn k32_get_long_path_name_w(src: *const u16, dst: *mut u16, cap: u32) -> u32 {
    k32_get_full_path_name_w(src, cap, dst, core::ptr::null_mut())
}

extern "win64" fn k32_flush_view_of_file(_addr: *const u8, _bytes: u64) -> i32 {
    1
}

/// k32_set_thread_affinity_mask - Mengembalikan affinity mask sebelumnya (`1`) bila mask non-nol.
extern "win64" fn k32_set_thread_affinity_mask(_thread: u64, mask: u64) -> u64 {
    if mask == 0 {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        0
    } else {
        1
    }
}

/// k32_set_handle_count - No-op Win32 modern yang mengembalikan jumlah handle permintaan.
extern "win64" fn k32_set_handle_count(number: u32) -> u32 {
    number
}

/// k32_heap_set_information - Menerima konfigurasi heap (LFH/termination) tanpa kegagalan.
extern "win64" fn k32_heap_set_information(
    _heap: u64,
    _info_class: u32,
    _info: *const u8,
    _len: u64,
) -> i32 {
    1
}

/// k32_get_version - Mengembalikan versi Windows 10 build 19045 (`0x4A65_000A`).
extern "win64" fn k32_get_version() -> u32 {
    0x4A65_000A
}

/// k32_heap_destroy - Menolak penghancuran heap proses default, selain itu sukses.
extern "win64" fn k32_heap_destroy(heap: u64) -> i32 {
    if heap == 0 || heap == Handle::PROCESS_HEAP_HANDLE.0 {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        0
    } else {
        1
    }
}

use crate::set_last_error_code;
use windows_runtime::Win32Error;

/// FileBasicInfoLayout - Layout ABI `FILE_BASIC_INFO` Windows (`40` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileBasicInfoLayout {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
    padding0: u32,
}

const _: () = assert!(core::mem::size_of::<FileBasicInfoLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(FileBasicInfoLayout, file_attributes) == 32);

/// FileStandardInfoLayout - Layout ABI `FILE_STANDARD_INFO` Windows (`24` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileStandardInfoLayout {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
    padding0: u16,
}

const _: () = assert!(core::mem::size_of::<FileStandardInfoLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(FileStandardInfoLayout, end_of_file) == 8);
const _: () = assert!(core::mem::offset_of!(FileStandardInfoLayout, directory) == 21);

/// FileAttributeTagInfoLayout - Layout ABI `FILE_ATTRIBUTE_TAG_INFO` Windows (`8` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FileAttributeTagInfoLayout {
    file_attributes: u32,
    reparse_tag: u32,
}

const _: () = assert!(core::mem::size_of::<FileAttributeTagInfoLayout>() == 8);

/// ModuleInfoLayout - Layout ABI `MODULEINFO` Windows x64 (`24` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ModuleInfoLayout {
    lp_base_of_dll: u64,
    size_of_image: u32,
    padding0: u32,
    entry_point: u64,
}

const _: () = assert!(core::mem::size_of::<ModuleInfoLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(ModuleInfoLayout, size_of_image) == 8);
const _: () = assert!(core::mem::offset_of!(ModuleInfoLayout, entry_point) == 16);

fn unix_to_filetime_i64(sec: i64, nsec: i64) -> i64 {
    const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
    sec.saturating_mul(10_000_000)
        .saturating_add(nsec / 100)
        .saturating_add(EPOCH_DIFF_100NS)
}

extern "win64" fn k32_get_file_information_by_handle_ex(
    file: u64,
    info_class: u32,
    info_ptr: *mut u8,
    buffer_size: u32,
) -> i32 {
    const ERROR_BAD_LENGTH: u32 = 24;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const S_IFMT: u32 = 0o170000;
    const S_IFDIR: u32 = 0o040000;

    if info_ptr.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "GetFileInformationByHandleEx", 0);
        return 0;
    }
    let Some(fd) = crate::win64_api::file_fd_for_handle(Handle(file)) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetFileInformationByHandleEx", 0);
        return 0;
    };
    let Ok(stat) = crate::platform::syscall::sys_fstat_info(fd) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetFileInformationByHandleEx", 0);
        return 0;
    };
    let is_dir = (stat.st_mode & S_IFMT) == S_IFDIR;
    let attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let ok = match info_class {
        0 => {
            if buffer_size < 40 {
                set_last_error_code(ERROR_BAD_LENGTH);
                0
            } else {
                let out = FileBasicInfoLayout {
                    creation_time: unix_to_filetime_i64(stat.st_ctime_sec, stat.st_ctime_nsec),
                    last_access_time: unix_to_filetime_i64(stat.st_atime_sec, stat.st_atime_nsec),
                    last_write_time: unix_to_filetime_i64(stat.st_mtime_sec, stat.st_mtime_nsec),
                    change_time: unix_to_filetime_i64(stat.st_ctime_sec, stat.st_ctime_nsec),
                    file_attributes: attrs,
                    padding0: 0,
                };
                // SAFETY: `info_ptr` non-null dan `buffer_size >= 40`.
                unsafe { core::ptr::write_unaligned(info_ptr.cast::<FileBasicInfoLayout>(), out) };
                1
            }
        }
        1 => {
            if buffer_size < 24 {
                set_last_error_code(ERROR_BAD_LENGTH);
                0
            } else {
                let alloc = stat.st_blocks.saturating_mul(512).max(stat.st_size);
                let out = FileStandardInfoLayout {
                    allocation_size: alloc,
                    end_of_file: stat.st_size.max(0),
                    number_of_links: u32::try_from(stat.st_nlink).unwrap_or(1).max(1),
                    delete_pending: 0,
                    directory: u8::from(is_dir),
                    padding0: 0,
                };
                // SAFETY: `info_ptr` non-null dan `buffer_size >= 24`.
                unsafe { core::ptr::write_unaligned(info_ptr.cast::<FileStandardInfoLayout>(), out) };
                1
            }
        }
        9 => {
            if buffer_size < 8 {
                set_last_error_code(ERROR_BAD_LENGTH);
                0
            } else {
                let out = FileAttributeTagInfoLayout {
                    file_attributes: attrs,
                    reparse_tag: 0,
                };
                // SAFETY: `info_ptr` non-null dan `buffer_size >= 8`.
                unsafe {
                    core::ptr::write_unaligned(info_ptr.cast::<FileAttributeTagInfoLayout>(), out)
                };
                1
            }
        }
        _ => {
            set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    trace_named_call(
        "kernel32.dll",
        "GetFileInformationByHandleEx",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

extern "win64" fn k32_get_locale_info_ex(
    _locale_name: *const u16,
    lc_type: u32,
    lc_data: *mut u16,
    cch_data: i32,
) -> i32 {
    let base_type = lc_type & 0x0FFF_FFFF;
    let value = match base_type {
        0x59 => "en",    // LOCALE_SISO639LANGNAME
        0x5A => "US",    // LOCALE_SISO3166CTRYNAME
        0x5C => "en-US", // LOCALE_SNAME
        0x0B | 0x1004 => "0",
        _ => "en-US",
    };
    let mut wide = [0u16; 16];
    let mut len = 0usize;
    for b in value.bytes() {
        if len + 1 >= wide.len() {
            break;
        }
        wide[len] = u16::from(b);
        len += 1;
    }
    wide[len] = 0;
    let needed = i32::try_from(len + 1).unwrap_or(0);
    if cch_data == 0 || lc_data.is_null() {
        trace_named_call("kernel32.dll", "GetLocaleInfoEx", u64::try_from(needed).unwrap_or(0));
        return needed;
    }
    if cch_data < needed {
        set_last_error_code(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        trace_named_call("kernel32.dll", "GetLocaleInfoEx", 0);
        return 0;
    }
    // SAFETY: `lc_data` non-null dan memiliki kapasitas `>= needed` elemen `u16`.
    unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), lc_data, len + 1) };
    trace_named_call("kernel32.dll", "GetLocaleInfoEx", u64::try_from(needed).unwrap_or(0));
    needed
}

extern "win64" fn k32_get_module_information(
    _process: u64,
    module: u64,
    modinfo: *mut u8,
    cb: u32,
) -> i32 {
    if modinfo.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "K32GetModuleInformation", 0);
        return 0;
    }
    if cb < 24 {
        set_last_error_code(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        trace_named_call("kernel32.dll", "K32GetModuleInformation", 0);
        return 0;
    }
    let Some((base, size_of_image, entry_point)) =
        crate::win64_api::module_info_for_handle_active(windows_runtime::core::nt_types::ModuleHandle(module))
    else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "K32GetModuleInformation", 0);
        return 0;
    };
    let out = ModuleInfoLayout {
        lp_base_of_dll: base,
        size_of_image,
        padding0: 0,
        entry_point,
    };
    // SAFETY: `modinfo` non-null dan `cb >= 24`.
    unsafe { core::ptr::write_unaligned(modinfo.cast::<ModuleInfoLayout>(), out) };
    trace_named_call("kernel32.dll", "K32GetModuleInformation", 1);
    1
}

/// resolve_kernel32_wave3a_symbol - Meresolusi 247 simbol tambahan `kernel32.dll` Wave 3A.
pub fn resolve_kernel32_wave3a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "InitializeSListHead" => (k32_initialize_slist_head as *const ()).addr(),
        "InterlockedPushEntrySList" => (k32_interlocked_push_entry_slist as *const ()).addr(),
        "InterlockedPopEntrySList" => (k32_interlocked_pop_entry_slist as *const ()).addr(),
        "InterlockedFlushSList" => (k32_interlocked_flush_slist as *const ()).addr(),
        "EncodePointer" => (k32_encode_pointer as *const ()).addr(),
        "DecodePointer" => (k32_decode_pointer as *const ()).addr(),
        "InitOnceBeginInitialize" => (k32_init_once_begin_initialize as *const ()).addr(),
        "InitOnceComplete" => (k32_init_once_complete as *const ()).addr(),
        "InitializeCriticalSectionAndSpinCount" => (k32_init_cs_spin_count as *const ()).addr(),
        "InitializeCriticalSectionEx" => (k32_init_cs_ex as *const ()).addr(),
        "TryAcquireSRWLockExclusive" => (k32_try_acquire_srw_exclusive as *const ()).addr(),
        "IsDebuggerPresent" => (k32_is_debugger_present as *const ()).addr(),
        "IsProcessorFeaturePresent" => (k32_is_processor_feature_present as *const ()).addr(),
        "SetUnhandledExceptionFilter" => (k32_set_unhandled_exception_filter as *const ()).addr(),
        "UnhandledExceptionFilter" => (k32_unhandled_exception_filter as *const ()).addr(),
        "RtlPcToFileHeader" => (k32_rtl_pc_to_file_header as *const ()).addr(),
        "LoadLibraryExA" => (k32_load_library_ex_a as *const ()).addr(),
        "LoadLibraryExW" => (k32_load_library_ex_w as *const ()).addr(),
        "TerminateProcess" => (k32_terminate_process as *const ()).addr(),
        "GetCommandLineW" => (k32_get_command_line_w as *const ()).addr(),
        "GetCommandLineA" => (k32_get_command_line_a as *const ()).addr(),
        "GetStartupInfoW" => (k32_get_startup_info_w as *const ()).addr(),
        "GetStartupInfoA" => (k32_get_startup_info_a as *const ()).addr(),
        "GetEnvironmentStringsW" => (k32_get_environment_strings_w as *const ()).addr(),
        "FreeEnvironmentStringsW" => (k32_free_environment_strings_w as *const ()).addr(),
        "SetEnvironmentVariableA" => (k32_set_env_a as *const ()).addr(),
        "SetEnvironmentVariableW" => (k32_set_env_w as *const ()).addr(),
        "GetEnvironmentVariableA" => (k32_get_env_a as *const ()).addr(),
        "ExpandEnvironmentStringsA" => (k32_expand_env_a as *const ()).addr(),
        "ExpandEnvironmentStringsW" => (k32_expand_env_w as *const ()).addr(),
        "GetWindowsDirectoryW" => (k32_get_windows_dir_w as *const ()).addr(),
        "GetWindowsDirectoryA" => (k32_get_windows_dir_a as *const ()).addr(),
        "GetSystemDirectoryW" => (k32_get_system_dir_w as *const ()).addr(),
        "GetComputerNameW" => (k32_get_computer_name_w as *const ()).addr(),
        "GetComputerNameA" => (k32_get_computer_name_a as *const ()).addr(),
        "GetCurrentDirectoryW" => (k32_get_current_dir_w as *const ()).addr(),
        "GetCurrentDirectoryA" => (k32_get_current_dir_a as *const ()).addr(),
        "SetCurrentDirectoryW" => (k32_set_current_dir_w as *const ()).addr(),
        "SetDllDirectoryW" => (k32_set_dll_dir_w as *const ()).addr(),
        "GetLogicalDrives" => (k32_get_logical_drives as *const ()).addr(),
        "GetLogicalDriveStringsW" => (k32_get_logical_drive_strings_w as *const ()).addr(),
        "GetLogicalDriveStringsA" => (k32_get_logical_drive_strings_a as *const ()).addr(),
        "GetDriveTypeW" => (k32_get_drive_type_w as *const ()).addr(),
        "GetVolumeInformationW" => (k32_get_volume_info_w as *const ()).addr(),
        "GetVolumePathNameW" => (k32_get_volume_path_name_w as *const ()).addr(),
        "GetDiskFreeSpaceExW" => (k32_get_disk_free_space_ex_w as *const ()).addr(),
        "GetDiskFreeSpaceExA" => (k32_get_disk_free_space_ex_a as *const ()).addr(),
        "FindFirstFileW" => (k32_find_first_file_w as *const ()).addr(),
        "FindFirstFileExW" => (k32_find_first_file_ex_w as *const ()).addr(),
        "FindFirstFileA" => (k32_find_first_file_a as *const ()).addr(),
        "FindFirstFileExA" => (k32_find_first_file_ex_a as *const ()).addr(),
        "FindNextFileW" => (k32_find_next_file_w as *const ()).addr(),
        "FindNextFileA" => (k32_find_next_file_a as *const ()).addr(),
        "FindClose" => (k32_find_close as *const ()).addr(),
        "GetFileAttributesW" => (k32_get_file_attributes_w as *const ()).addr(),
        "GetFileAttributesA" => (k32_get_file_attributes_a as *const ()).addr(),
        "GetFileAttributesExW" => (k32_get_file_attributes_ex_w as *const ()).addr(),
        "GetFileAttributesExA" => (k32_get_file_attributes_ex_a as *const ()).addr(),
        "GetFileSize" => (k32_get_file_size as *const ()).addr(),
        "SetFilePointer" => (k32_set_file_pointer as *const ()).addr(),
        "SetEndOfFile" => (k32_set_end_of_file as *const ()).addr(),
        "RemoveDirectoryW" => (k32_remove_directory_w as *const ()).addr(),
        "CreateDirectoryA" => (k32_create_directory_a as *const ()).addr(),
        "CreateFileMappingW" => (k32_create_file_mapping_w as *const ()).addr(),
        "CreateFileMappingA" => (k32_create_file_mapping_a as *const ()).addr(),
        "MapViewOfFile" => (k32_map_view_of_file as *const ()).addr(),
        "UnmapViewOfFile" => (k32_unmap_view_of_file as *const ()).addr(),
        "CreatePipe" => (k32_create_pipe as *const ()).addr(),
        "CreateProcessW" => (k32_create_process_w as *const ()).addr(),
        "GetExitCodeProcess" => (k32_get_exit_code_process as *const ()).addr(),
        "CreateToolhelp32Snapshot" => (k32_create_toolhelp32_snapshot as *const ()).addr(),
        "Process32FirstW" => (k32_process32_first_w as *const ()).addr(),
        "Process32NextW" => (k32_process32_next_w as *const ()).addr(),
        "Module32FirstW" => (k32_module32_first_w as *const ()).addr(),
        "Thread32First" => (k32_thread32_first as *const ()).addr(),
        "CreateEventExW" => (k32_create_event_ex_w as *const ()).addr(),
        "CreateSemaphoreExW" => (k32_create_semaphore_ex_w as *const ()).addr(),
        "CreateMutexA" => (k32_create_mutex_a as *const ()).addr(),
        "SleepEx" => (k32_sleep_ex as *const ()).addr(),
        "WaitForMultipleObjectsEx" => (k32_wait_multiple_ex as *const ()).addr(),
        "FreeLibraryAndExitThread" => (k32_free_library_and_exit_thread as *const ()).addr(),
        "GetTickCount" => (k32_get_tick_count as *const ()).addr(),
        "GetSystemTime" | "GetLocalTime" => (k32_get_system_time as *const ()).addr(),
        "CompareFileTime" => (k32_compare_file_time as *const ()).addr(),
        "GetVersionExW" => (k32_get_version_ex_w as *const ()).addr(),
        "GetVersionExA" => (k32_get_version_ex_a as *const ()).addr(),
        "GlobalAlloc" => (k32_global_alloc as *const ()).addr(),
        "GlobalFree" => (k32_global_free as *const ()).addr(),
        "GlobalLock" => (k32_global_lock as *const ()).addr(),
        "GlobalUnlock" => (k32_global_unlock as *const ()).addr(),
        "LocalAlloc" => (k32_local_alloc as *const ()).addr(),
        "HeapCreate" => (k32_heap_create as *const ()).addr(),
        "GlobalMemoryStatusEx" => (k32_global_memory_status_ex as *const ()).addr(),
        "GetACP" => (k32_get_acp as *const ()).addr(),
        "GetOEMCP" => (k32_get_oem_cp as *const ()).addr(),
        "IsValidCodePage" => (k32_is_valid_code_page as *const ()).addr(),
        "GetCPInfo" => (k32_get_cp_info as *const ()).addr(),
        "GetUserDefaultLCID" | "GetThreadLocale" => (k32_get_user_default_lcid as *const ()).addr(),
        "GetUserDefaultLocaleName" => (k32_get_user_default_locale_name as *const ()).addr(),
        "lstrlenW" => (k32_lstrlen_w as *const ()).addr(),
        "lstrcpyW" => (k32_lstrcpy_w as *const ()).addr(),
        "lstrcpynW" => (k32_lstrcpyn_w as *const ()).addr(),
        "lstrcatW" => (k32_lstrcat_w as *const ()).addr(),
        "lstrcmpA" => (k32_lstrcmp_a as *const ()).addr(),
        "lstrcmpiW" => (k32_lstrcmpi_w as *const ()).addr(),
        "CompareStringW" => (k32_compare_string_w as *const ()).addr(),
        "CompareStringEx" => (k32_compare_string_ex as *const ()).addr(),
        "LCMapStringW" => (k32_lc_map_string_w as *const ()).addr(),
        "LCMapStringEx" => (k32_lc_map_string_ex as *const ()).addr(),
        "GetStringTypeW" => (k32_get_string_type_w as *const ()).addr(),
        "GetErrorMode" => (k32_get_error_mode as *const ()).addr(),
        "SetErrorMode" => (k32_set_error_mode as *const ()).addr(),
        "GetConsoleMode" => (k32_get_console_mode as *const ()).addr(),
        "SetConsoleMode" => (k32_set_console_mode as *const ()).addr(),
        "GetConsoleCP" | "GetConsoleOutputCP" => (k32_get_console_cp as *const ()).addr(),
        "GetProcessId" => (k32_get_process_id as *const ()).addr(),
        "OpenProcess" => (k32_open_process as *const ()).addr(),
        "OutputDebugStringA" => (k32_output_debug_string_a as *const ()).addr(),
        "OutputDebugStringW" => (k32_output_debug_string_w as *const ()).addr(),
        "GetProcessAffinityMask" => (k32_get_process_affinity_mask as *const ()).addr(),
        "K32GetModuleFileNameExW" => (k32_k32_get_module_file_name_ex_w as *const ()).addr(),
        "K32GetModuleFileNameExA" => (k32_k32_get_module_file_name_ex_a as *const ()).addr(),
        "QueryFullProcessImageNameW" => (k32_query_full_process_image_name_w as *const ()).addr(),
        "GetLargePageMinimum" => (k32_get_large_page_minimum as *const ()).addr(),
        "GetNativeSystemInfo" => (k32_get_native_system_info as *const ()).addr(),
        "VerifyVersionInfoA" | "VerifyVersionInfoW" => (k32_verify_version_info as *const ()).addr(),
        "VerSetConditionMask" => (k32_ver_set_condition_mask as *const ()).addr(),
        "WriteConsoleA" => (k32_write_console_a as *const ()).addr(),
        "AreFileApisANSI" => (k32_are_file_apis_ansi as *const ()).addr(),
        "FlushInstructionCache" => (k32_flush_instruction_cache as *const ()).addr(),
        "SetHandleInformation" => (k32_set_handle_information as *const ()).addr(),
        "SetConsoleCtrlHandler" => (k32_set_console_ctrl_handler as *const ()).addr(),
        "SetStdHandle" => (k32_set_std_handle as *const ()).addr(),
        "SetFileAttributesW" => (k32_set_file_attributes_w as *const ()).addr(),
        "SetFileTime" => (k32_set_file_time as *const ()).addr(),
        "GetFileTime" => (k32_get_file_time as *const ()).addr(),
        "GetThreadPriority" => (k32_get_thread_priority as *const ()).addr(),
        "IsBadReadPtr" => (k32_is_bad_read_ptr as *const ()).addr(),
        "IsBadWritePtr" => (k32_is_bad_write_ptr as *const ()).addr(),
        "IsValidLocale" => (k32_is_valid_locale as *const ()).addr(),
        "GetFullPathNameW" => (k32_get_full_path_name_w as *const ()).addr(),
        "GetLongPathNameW" => (k32_get_long_path_name_w as *const ()).addr(),
        "FlushViewOfFile" => (k32_flush_view_of_file as *const ()).addr(),
        "SetThreadAffinityMask" => (k32_set_thread_affinity_mask as *const ()).addr(),
        "SetHandleCount" => (k32_set_handle_count as *const ()).addr(),
        "HeapSetInformation" => (k32_heap_set_information as *const ()).addr(),
        "GetVersion" => (k32_get_version as *const ()).addr(),
        "HeapDestroy" => (k32_heap_destroy as *const ()).addr(),
        "HeapSize" => (crate::win64_api::win64_heap_size as *const ()).addr(),
        "GetFileInformationByHandleEx" => (k32_get_file_information_by_handle_ex as *const ()).addr(),
        "GetLocaleInfoEx" => (k32_get_locale_info_ex as *const ()).addr(),
        "K32GetModuleInformation" => (k32_get_module_information as *const ()).addr(),
        _ => {
            if let Some(va) = crate::iocp_threadpool_api::resolve_kernel32_wave4c_symbol(name) {
                return Some(va);
            }
            if let Some(va) = crate::win32::kernel32::ext_a::resolve_kernel32_wave5a_symbol(name) {
                return Some(va);
            }
            if let Some(va) = crate::cef_os_wave5b::resolve_kernel32_wave5b_symbol(name) {
                return Some(va);
            }
            return crate::kernel32_wave3a_stubs::resolve_kernel32_wave3a_stub(name);
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    #[test]
    fn kernel32_and_ntdll_resolve_every_wave_three_a_registry_symbol() {
        let registry = SymbolRegistry::os_core();
        let mut checked_k32 = 0usize;
        let mut checked_nt = 0usize;
        for entry in registry.entries() {
            if entry.library == "kernel32.dll" {
                assert!(
                    crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name(entry.name))
                        .is_some(),
                    "missing kernel32.dll!{}",
                    entry.name
                );
                checked_k32 += 1;
            } else if entry.library == "ntdll.dll" {
                assert!(
                    crate::win32::ntdll::resolve_ntdll_symbol(SymbolLookup::Name(entry.name))
                        .is_some(),
                    "missing ntdll.dll!{}",
                    entry.name
                );
                checked_nt += 1;
            }
        }
        assert!(checked_k32 >= 300);
        assert_eq!(checked_nt, 5);
    }

    #[test]
    fn kernel32_wave3a_slist_init_once_pointer_codec_and_find_file_succeed() {
        let mut slist = SListHeaderLayout::default();
        k32_initialize_slist_head(&mut slist);
        let mut item_a = SListEntryLayout::default();
        let mut item_b = SListEntryLayout::default();
        assert!(k32_interlocked_push_entry_slist(&mut slist, &mut item_a).is_null());
        assert_eq!(
            k32_interlocked_push_entry_slist(&mut slist, &mut item_b),
            core::ptr::from_mut(&mut item_a)
        );
        assert_eq!(
            k32_interlocked_pop_entry_slist(&mut slist),
            core::ptr::from_mut(&mut item_b)
        );
        assert_eq!(
            k32_interlocked_flush_slist(&mut slist),
            core::ptr::from_mut(&mut item_a)
        );
        assert!(k32_interlocked_pop_entry_slist(&mut slist).is_null());

        let ptr = core::ptr::from_mut(&mut item_a).cast::<u8>();
        let encoded = k32_encode_pointer(ptr);
        assert_ne!(encoded, ptr);
        assert_eq!(k32_decode_pointer(encoded), ptr);

        let mut init_once = 0u64;
        let mut pending = 0i32;
        assert_eq!(
            k32_init_once_begin_initialize(&mut init_once, 0, &mut pending, core::ptr::null_mut()),
            1
        );
        assert_eq!(pending, 1);
        assert_eq!(
            k32_init_once_complete(&mut init_once, 0, core::ptr::null_mut()),
            1
        );
        pending = 99;
        assert_eq!(
            k32_init_once_begin_initialize(&mut init_once, 0, &mut pending, core::ptr::null_mut()),
            1
        );
        assert_eq!(pending, 0);
    }

    #[test]
    fn wave3c_kernel32_and_setupapi_extras_resolve_and_behave_safely() {
        let lookup_k32 = |name: &str| {
            let Some(va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name(name))
            else {
                panic!("missing kernel32.dll!{name}");
            };
            assert_ne!(va.as_u64(), 0);
            va.as_u64()
        };

        let affinity_addr = lookup_k32("SetThreadAffinityMask");
        let handle_cnt_addr = lookup_k32("SetHandleCount");
        let heap_info_addr = lookup_k32("HeapSetInformation");
        let get_ver_addr = lookup_k32("GetVersion");
        let heap_destroy_addr = lookup_k32("HeapDestroy");

        let setup_inst_w = match crate::win32::advapi32::dxvk_base::resolve_setupapi_symbol(
            SymbolLookup::Name("SetupDiGetDeviceInstanceIdW"),
        ) {
            Some(va) => {
                assert_ne!(va.as_u64(), 0);
                va.as_u64()
            }
            None => panic!("missing setupapi.dll!SetupDiGetDeviceInstanceIdW"),
        };

        let to_ptr = |addr: u64| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(addr).unwrap_or(0))
        };

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32.
        unsafe {
            let set_affinity: extern "win64" fn(u64, u64) -> u64 =
                core::mem::transmute(to_ptr(affinity_addr));
            assert_eq!(set_affinity(0, 0x3), 1);
            assert_eq!(set_affinity(0, 0), 0);

            let set_handle_count: extern "win64" fn(u32) -> u32 =
                core::mem::transmute(to_ptr(handle_cnt_addr));
            assert_eq!(set_handle_count(512), 512);

            let heap_set_info: extern "win64" fn(u64, u32, *const u8, u64) -> i32 =
                core::mem::transmute(to_ptr(heap_info_addr));
            assert_eq!(heap_set_info(0, 0, core::ptr::null(), 0), 1);

            let get_version: extern "win64" fn() -> u32 =
                core::mem::transmute(to_ptr(get_ver_addr));
            let ver = get_version();
            assert_eq!(ver & 0xFF, 10);
            assert_eq!(ver, 0x4A65_000A);

            let heap_destroy: extern "win64" fn(u64) -> i32 =
                core::mem::transmute(to_ptr(heap_destroy_addr));
            assert_eq!(heap_destroy(Handle::PROCESS_HEAP_HANDLE.0), 0);
            assert_eq!(heap_destroy(0x9000_0000), 1);

            let setup_id_w: extern "win64" fn(u64, u64, *mut u16, u32, *mut u32) -> i32 =
                core::mem::transmute(to_ptr(setup_inst_w));
            assert_eq!(setup_id_w(0, 0, core::ptr::null_mut(), 0, core::ptr::null_mut()), 0);
        }
    }

    #[test]
    fn kernel32_wave3a_file_info_ex_locale_ex_and_module_info_validate_abi_and_buffers() {
        let Some(file_info_va) = resolve_kernel32_wave3a_symbol("GetFileInformationByHandleEx") else {
            panic!("missing GetFileInformationByHandleEx");
        };
        let Some(locale_va) = resolve_kernel32_wave3a_symbol("GetLocaleInfoEx") else {
            panic!("missing GetLocaleInfoEx");
        };
        let Some(mod_info_va) = resolve_kernel32_wave3a_symbol("K32GetModuleInformation") else {
            panic!("missing K32GetModuleInformation");
        };

        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut state = crate::win64_api::tests::make_test_state_for_sibling();
        let path_nul = b"/tmp/win64_w4b_file_info_ex_test.bin\0";
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
        let Ok(fd) = crate::platform::syscall::sys_openat(
            FileDescriptor::AT_FDCWD,
            path_nul,
            crate::platform::syscall::O_RDWR | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_CLOEXEC,
            0o600,
        ) else {
            panic!("openat temp file failed");
        };
        let _ = crate::platform::syscall::sys_write(fd, b"hello-wave4b-data");
        let Some(file_handle) = state
            .handles
            .insert(windows_runtime::core::handle_table::HandleEntry::File(windows_runtime::core::nt_types::FileDescriptorRaw(fd.as_raw())))
        else {
            panic!("handle insert failed");
        };

        let Some(page_len) = core::num::NonZeroUsize::new(4096) else {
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
        let mod_h = windows_runtime::core::nt_types::ModuleHandle(
            u64::try_from(base.as_ptr().addr()).unwrap_or(0),
        );
        state.module_loader.insert_mapped_image_for_test(
            mod_h,
            base,
            page_len,
            portable_executable::RelativeVirtualAddress::new(0x120),
            None,
            smallvec::SmallVec::new(),
        );

        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);
        let to_ptr = |va: VirtualAddress| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Memanggil fungsi ABI `extern "win64"` yang diresolusi di atas.
        unsafe {
            let get_file_info_ex: extern "win64" fn(u64, u32, *mut u8, u32) -> i32 =
                core::mem::transmute(to_ptr(file_info_va));
            let get_locale_info_ex: extern "win64" fn(*const u16, u32, *mut u16, i32) -> i32 =
                core::mem::transmute(to_ptr(locale_va));
            let get_mod_info: extern "win64" fn(u64, u64, *mut u8, u32) -> i32 =
                core::mem::transmute(to_ptr(mod_info_va));

            let mut basic = [0u8; 40];
            assert_eq!(get_file_info_ex(file_handle.0, 0, basic.as_mut_ptr(), 40), 1);
            let mut std_info = [0u8; 24];
            assert_eq!(get_file_info_ex(file_handle.0, 1, std_info.as_mut_ptr(), 24), 1);
            let end_of_file = i64::from_le_bytes([
                std_info[8], std_info[9], std_info[10], std_info[11],
                std_info[12], std_info[13], std_info[14], std_info[15],
            ]);
            assert_eq!(end_of_file, 17);
            let mut attr_tag = [0u8; 8];
            assert_eq!(get_file_info_ex(file_handle.0, 9, attr_tag.as_mut_ptr(), 8), 1);
            // Error cases: buffer kecil, null, handle invalid, class tak dikenal.
            assert_eq!(get_file_info_ex(file_handle.0, 1, std_info.as_mut_ptr(), 8), 0);
            assert_eq!(get_file_info_ex(file_handle.0, 1, core::ptr::null_mut(), 24), 0);
            assert_eq!(get_file_info_ex(0, 1, std_info.as_mut_ptr(), 24), 0);
            assert_eq!(get_file_info_ex(file_handle.0, 99, basic.as_mut_ptr(), 40), 0);

            // GetLocaleInfoEx: query size + value.
            let en_us: [u16; 6] = [b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into(), 0];
            let needed = get_locale_info_ex(en_us.as_ptr(), 0x5C, core::ptr::null_mut(), 0);
            assert_eq!(needed, 6);
            let mut lbuf = [0u16; 16];
            assert_eq!(get_locale_info_ex(en_us.as_ptr(), 0x5C, lbuf.as_mut_ptr(), 16), 6);
            assert_eq!(&lbuf[..6], &en_us);
            assert_eq!(get_locale_info_ex(core::ptr::null(), 0x59, lbuf.as_mut_ptr(), 16), 3);
            assert_eq!(&lbuf[..3], &[b'e'.into(), b'n'.into(), 0]);
            assert_eq!(get_locale_info_ex(core::ptr::null(), 0x5A, lbuf.as_mut_ptr(), 16), 3);
            assert_eq!(&lbuf[..3], &[b'U'.into(), b'S'.into(), 0]);

            // K32GetModuleInformation: valid + buffer kecil + handle invalid.
            let mut minfo = [0u8; 24];
            assert_eq!(get_mod_info(Handle::CURRENT_PROCESS.0, mod_h.0, minfo.as_mut_ptr(), 24), 1);
            let out_base = u64::from_le_bytes([
                minfo[0], minfo[1], minfo[2], minfo[3],
                minfo[4], minfo[5], minfo[6], minfo[7],
            ]);
            let out_size = u32::from_le_bytes([minfo[8], minfo[9], minfo[10], minfo[11]]);
            let out_entry = u64::from_le_bytes([
                minfo[16], minfo[17], minfo[18], minfo[19],
                minfo[20], minfo[21], minfo[22], minfo[23],
            ]);
            assert_eq!(out_base, mod_h.0);
            assert_eq!(out_size, 4096);
            assert_eq!(out_entry, mod_h.0 + 0x120);
            assert_eq!(get_mod_info(Handle::CURRENT_PROCESS.0, mod_h.0, minfo.as_mut_ptr(), 12), 0);
            assert_eq!(get_mod_info(Handle::CURRENT_PROCESS.0, 0xDEAD, minfo.as_mut_ptr(), 24), 0);
        }
        let _ = crate::platform::syscall::sys_unlinkat(FileDescriptor::AT_FDCWD, path_nul, 0);
    }

    #[test]
    fn kernel32_wave3a_env_cwd_cmdline_and_k32_enum_process_modules_work() {
        // Environment lookup membaca variabel host dari `/proc/self/environ` (`PATH` selalu ada).
        let path_env = lookup_env_value(b"PATH");
        assert!(path_env.is_some_and(|v| !v.is_empty()));

        // CWD & CommandLine awal terpropagasi ke GetCurrentDirectoryW & GetCommandLineW/A.
        set_initial_current_dir(r"D:\SampleApp");
        let mut cwd_buf = [0u16; 64];
        let cwd_len = k32_get_current_dir_w(64, cwd_buf.as_mut_ptr());
        let cwd_utf8 = windows_runtime::core::unicode::utf16le_to_utf8(&cwd_buf[..usize::try_from(cwd_len).unwrap_or(0)]);
        assert_eq!(core::str::from_utf8(&cwd_utf8).ok(), Some(r"D:\SampleApp"));

        set_initial_command_line(r"D:\SampleApp\sample.exe");
        let cmd_a = k32_get_command_line_a();
        let cmd_a_bytes = read_ansi_string(cmd_a).unwrap_or_default();
        assert_eq!(
            core::str::from_utf8(&cmd_a_bytes).ok(),
            Some("\"D:\\SampleApp\\sample.exe\"")
        );

        // K32EnumProcessModules & K32EnumProcessModulesEx mencacah modul & builtin aktif.
        let Some(enum_va) = resolve_kernel32_wave3a_symbol("K32EnumProcessModules") else {
            panic!("missing K32EnumProcessModules");
        };
        let Some(enum_ex_va) = resolve_kernel32_wave3a_symbol("K32EnumProcessModulesEx") else {
            panic!("missing K32EnumProcessModulesEx");
        };
        let Ok(ntsync) = crate::platform::ntsync_device::LinuxNtSyncDevice::open() else {
            return;
        };
        let common_trap = crate::win64_api::common_trap_stub_address();
        let Ok(trap_table) = crate::platform::trap_thunk::TrapTable::build(smallvec::SmallVec::new(), common_trap) else {
            panic!("trap table failed");
        };
        let fs = crate::platform::filesystem::HostFilesystem::new(b"/tmp");
        let mut loader = crate::runtime::module_loader::ModuleLoader::new(fs, common_trap);
        loader.builtins_mut().register(
            "kernel32.dll",
            crate::win64_api::BUILTIN_KERNEL32_HANDLE,
            crate::win64_api::resolve_kernel32_symbol,
        );
        let state = crate::win64_api::RuntimeState::new(
            ntsync,
            trap_table,
            loader,
            crate::SymbolTraceMode::Disabled,
            0,
        );
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);
        let to_ptr = |va: VirtualAddress| {
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Signature cocok dengan `K32EnumProcessModules` / `K32EnumProcessModulesEx`.
        unsafe {
            let enum_fn: extern "win64" fn(u64, *mut u64, u32, *mut u32) -> i32 =
                core::mem::transmute(to_ptr(enum_va));
            let enum_ex_fn: extern "win64" fn(u64, *mut u64, u32, *mut u32, u32) -> i32 =
                core::mem::transmute(to_ptr(enum_ex_va));
            let mut needed = 0u32;
            let mut out = [0u64; 4];
            assert_eq!(enum_fn(u64::MAX, out.as_mut_ptr(), 32, &mut needed), 1);
            assert!(needed >= 8);
            assert_eq!(out[0], crate::win64_api::BUILTIN_KERNEL32_HANDLE.0);
            assert_eq!(enum_ex_fn(u64::MAX, out.as_mut_ptr(), 32, &mut needed, 3), 1);
            assert_eq!(enum_fn(u64::MAX, out.as_mut_ptr(), 32, core::ptr::null_mut()), 0);
        }
    }

    #[test]
    fn kernel32_cpu_topology_file_info_time_map_view_and_modern_apis_succeed() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let resolve_k32 = |name: &str| {
            let Some(va) =
                crate::win64_api::resolve_kernel32_symbol(portable_executable::SymbolLookup::Name(name))
            else {
                panic!("missing kernel32!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Memanggil handler `extern "win64"` yang baru diresolusi.
        unsafe {
            // 1. GetLogicalProcessorInformationEx (RelationGroup=4, RelationProcessorCore=0, RelationAll=0xFFFF)
            let get_lpi_ex: extern "win64" fn(u32, *mut u8, *mut u32) -> i32 =
                core::mem::transmute(resolve_k32("GetLogicalProcessorInformationEx"));
            let mut len = 0u32;
            assert_eq!(get_lpi_ex(4, core::ptr::null_mut(), &mut len), 0);
            assert_eq!(len, 80);
            let mut grp_buf = [0u8; 80];
            assert_eq!(get_lpi_ex(4, grp_buf.as_mut_ptr(), &mut len), 1);
            assert_eq!(u32::from_le_bytes([grp_buf[0], grp_buf[1], grp_buf[2], grp_buf[3]]), 4);
            assert_eq!(u32::from_le_bytes([grp_buf[4], grp_buf[5], grp_buf[6], grp_buf[7]]), 80);
            assert_eq!(grp_buf[33], 8); // ActiveProcessorCount == 8
            assert_eq!(u64::from_le_bytes([grp_buf[72], grp_buf[73], grp_buf[74], grp_buf[75], grp_buf[76], grp_buf[77], grp_buf[78], grp_buf[79]]), 0xFF);

            let mut core_len = 0u32;
            assert_eq!(get_lpi_ex(0, core::ptr::null_mut(), &mut core_len), 0);
            assert_eq!(core_len, 8 * 48);
            let mut core_buf = [0u8; 8 * 48];
            assert_eq!(get_lpi_ex(0, core_buf.as_mut_ptr(), &mut core_len), 1);

            let mut all_len = 0u32;
            assert_eq!(get_lpi_ex(0xFFFF, core::ptr::null_mut(), &mut all_len), 0);
            assert!(all_len >= 8 * 48 + 48 + 48 + 80);

            // 2. FileTimeToSystemTime + GetSystemTime live UTC + GetDynamicTimeZoneInformation
            let ft_to_st: extern "win64" fn(*const [u32; 2], *mut [u16; 8]) -> i32 =
                core::mem::transmute(resolve_k32("FileTimeToSystemTime"));
            let unix_epoch_ft: u64 = 116_444_736_000_000_000;
            let ft_in = [
                u32::try_from(unix_epoch_ft & 0xFFFF_FFFF).unwrap_or(0),
                u32::try_from(unix_epoch_ft >> 32).unwrap_or(0),
            ];
            let mut st = [0u16; 8];
            assert_eq!(ft_to_st(&ft_in, &mut st), 1);
            assert_eq!((st[0], st[1], st[2], st[3], st[4], st[5], st[6]), (1970, 1, 4, 1, 0, 0, 0));

            let mut live_st = [0u16; 8];
            k32_get_system_time(&mut live_st);
            assert!(live_st[0] >= 2024 && (1..=12).contains(&live_st[1]));

            let get_dtzi: extern "win64" fn(*mut u8) -> u32 =
                core::mem::transmute(resolve_k32("GetDynamicTimeZoneInformation"));
            let mut tz = [0xFFu8; 432];
            assert_eq!(get_dtzi(tz.as_mut_ptr()), 0);
            assert_eq!(i32::from_le_bytes([tz[0], tz[1], tz[2], tz[3]]), 0); // Bias == 0 (UTC)

            // 3. GlobalMemoryStatus (56 byte) + GetDiskFreeSpaceExA + modern helpers
            let global_mem: extern "win64" fn(*mut u8) =
                core::mem::transmute(resolve_k32("GlobalMemoryStatus"));
            let mut ms = [0u8; 56];
            global_mem(ms.as_mut_ptr());
            assert_eq!(u32::from_le_bytes([ms[0], ms[1], ms[2], ms[3]]), 56);
            let total_phys = u64::from_le_bytes([ms[8], ms[9], ms[10], ms[11], ms[12], ms[13], ms[14], ms[15]]);
            assert!(total_phys > 0);

            let disk_ex_a: extern "win64" fn(*const u8, *mut u64, *mut u64, *mut u64) -> i32 =
                core::mem::transmute(resolve_k32("GetDiskFreeSpaceExA"));
            let (mut av, mut tot, mut fr) = (0u64, 0u64, 0u64);
            assert_eq!(disk_ex_a(c"C:\\".as_ptr().cast::<u8>(), &mut av, &mut tot, &mut fr), 1);
            assert!(av > 0 && tot > 0 && fr > 0);

            // 4. Threadpool/Thread/Process modern symbols resolve dan berfungsi.
            for sym in [
                "CreateThreadpool",
                "CreateThreadpoolCleanupGroup",
                "SetThreadpoolThreadMinimum",
                "SetThreadInformation",
                "GetThreadInformation",
                "SetProcessInformation",
                "GetProcessInformation",
                "SetThreadDescription",
                "GetThreadDescription",
                "FlsGetValue2",
                "GetSystemTimePreciseAsFileTime",
                "GetTempPath2W",
                "GetFileInformationByHandle",
                "FileTimeToLocalFileTime",
            ] {
                let _ = resolve_k32(sym);
            }
            let set_tp_min: extern "win64" fn(u64, u32) -> i32 =
                core::mem::transmute(resolve_k32("SetThreadpoolThreadMinimum"));
            assert_eq!(set_tp_min(1, 2), 1);

            // 5. GetOverlappedResult wajib menolak STATUS_PENDING (ERROR_IO_INCOMPLETE=996)
            //    dan melakukan saturasi >4 GiB (bukan truncation ke 0).
            let get_ov_res: extern "win64" fn(
                u64,
                *const crate::win64_api::OverlappedLayout,
                *mut u32,
                i32,
            ) -> i32 = core::mem::transmute(resolve_k32("GetOverlappedResult"));
            let pending_ov = crate::win64_api::OverlappedLayout {
                internal: 0x0000_0103, // STATUS_PENDING
                internal_high: 42,
                offset_low: 0,
                offset_high: 0,
                h_event: 0,
            };
            let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
                0x1_4000_0000,
                0x7FFF_1000,
                0x7FFF_0000,
            ) {
                Ok(c) => c,
                Err(err) => panic!("ThreadContext failed: {err:?}"),
            };
            let self_ptr = core::ptr::from_mut(&mut thread_ctx);
            thread_ctx.set_host_context_ptr(self_ptr);
            assert_eq!(thread_ctx.install_gs(), Ok(()));
            let mut xfer = 0xDEADu32;
            assert_eq!(get_ov_res(0, &pending_ov, &mut xfer, 0), 0);
            assert_eq!(crate::win64_api::try_get_current_last_error(), Some(996));

            let huge_ov = crate::win64_api::OverlappedLayout {
                internal: 0,
                internal_high: u64::from(u32::MAX) + 100,
                offset_low: 0,
                offset_high: 0,
                h_event: 0,
            };
            assert_eq!(get_ov_res(0, &huge_ov, &mut xfer, 0), 1);
            assert_eq!(xfer, u32::MAX);

            // 6. GetCommandLineW/A mengembalikan pointer imutabel yang tetap utuh setelah update.
            set_initial_command_line("C:\\first_path\\alpha.exe");
            let first_w = k32_get_command_line_w();
            let first_a = k32_get_command_line_a();
            set_initial_command_line(
                "D:\\second_much_longer_path_forcing_reallocation\\beta_program_name.exe",
            );
            let second_w = k32_get_command_line_w();
            let second_a = k32_get_command_line_a();
            assert_ne!(first_w, second_w);
            assert_ne!(first_a, second_a);
            assert_eq!(first_a.read(), b'"');
            assert_eq!(first_a.add(1).read(), b'C');
            assert_eq!(first_w.read(), u16::from(b'"'));
            assert_eq!(first_w.add(1).read(), u16::from(b'C'));
        }
    }

    #[test]
    fn kernel32_named_and_anonymous_file_mapping_share_memory_across_handles() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let pid = crate::platform::syscall::sys_getpid();
        let mut root = SmallVec::<[u8; 128]>::new();
        root.extend_from_slice(b"/tmp/win64_shm_test_");
        let mut digits = [0u8; 12];
        let mut n = pid;
        let mut pos = 0usize;
        if n == 0 {
            digits[0] = b'0';
            pos = 1;
        } else {
            while n > 0 {
                let d = (n % 10) as u8;
                digits[pos] = b'0'.saturating_add(d);
                n /= 10;
                pos += 1;
            }
        }
        while pos > 0 {
            pos -= 1;
            root.push(digits[pos]);
        }
        let prev_root = crate::ipc::namespace::active_ipc_root();
        crate::ipc::namespace::set_active_ipc_root(&root);
        if let Err(err) = crate::ipc::namespace::ensure_ipc_subdirs(&root) {
            panic!("ensure_ipc_subdirs failed: {err:?}");
        }

        let shm_file = crate::ipc::namespace::format_shm_filename(r"Local\ZfbTex_Test");
        let mut shm_dir = root.clone();
        shm_dir.extend_from_slice(b"/shm\0");
        let _ = crate::ipc::namespace::unlink_in_dir(&shm_dir, &shm_file);

        let h1 = k32_create_file_mapping_a(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            4096,
            c"Local\\ZfbTex_Test".as_ptr().cast(),
        );
        assert_ne!(h1, 0);
        assert_eq!(crate::win64_api::try_get_current_last_error(), Some(0));

        let mut wide_name = utf8_to_utf16le(r"global\zfbtex_test");
        wide_name.push(0);
        let h2 = k32_create_file_mapping_w(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            0,
            wide_name.as_ptr(),
        );
        assert_ne!(h2, 0);
        assert_eq!(crate::win64_api::try_get_current_last_error(), Some(183));

        let h3 = k32_open_file_mapping_a(0x0002, 0, c"Local\\ZfbTex_Test".as_ptr().cast());
        assert_ne!(h3, 0);

        let v1 = k32_map_view_of_file(h1, 0x0002, 0, 0, 4096);
        let v3 = k32_map_view_of_file(h3, 0x0004, 0, 0, 4096);
        assert!(!v1.is_null());
        assert!(!v3.is_null());
        // SAFETY: `v1` dan `v3` dipetakan `MAP_SHARED` sepanjang 4096 byte.
        unsafe {
            core::ptr::copy_nonoverlapping([0xDEu8, 0xAD, 0xBE, 0xEF].as_ptr(), v1, 4);
            let mut readback = [0u8; 4];
            core::ptr::copy_nonoverlapping(v3, readback.as_mut_ptr(), 4);
            assert_eq!(readback, [0xDE, 0xAD, 0xBE, 0xEF]);
        }
        assert_eq!(k32_unmap_view_of_file(v1), 1);
        assert_eq!(k32_unmap_view_of_file(v3), 1);

        let mut missing_w = utf8_to_utf16le(r"Global\DoesNotExist_999");
        missing_w.push(0);
        assert_eq!(k32_open_file_mapping_w(0x0004, 0, missing_w.as_ptr()), 0);
        assert_eq!(crate::win64_api::try_get_current_last_error(), Some(2));

        // Mapping anonim wajib memakai memfd (`fd.is_some()`).
        let h_anon = k32_create_file_mapping_w(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_anon, 0);
        let anon_id = with_active_runtime(|s| match s.handles.get(Handle(h_anon)) {
            Some(windows_runtime::core::handle_table::HandleEntry::FileMapping(mid)) => Some(mid.0),
            _ => None,
        })
        .flatten();
        let Some(anon_mid) = anon_id else {
            panic!("expected FileMapping handle for anonymous mapping");
        };
        assert!(
            FILE_MAPPINGS
                .lock()
                .iter()
                .any(|r| r.id == anon_mid && r.fd.is_some())
        );
        let va = k32_map_view_of_file(h_anon, 0x0002, 0, 0, 4096);
        assert!(!va.is_null());
        // SAFETY: `va` dipetakan `PROT_READ | PROT_WRITE` sepanjang 4096 byte.
        unsafe {
            va.write(0x77);
            assert_eq!(va.read(), 0x77);
        }
        assert_eq!(k32_unmap_view_of_file(va), 1);

        let _ = crate::win64_api::win64_close_handle(h_anon);
        let _ = crate::win64_api::win64_close_handle(h3);
        let _ = crate::win64_api::win64_close_handle(h2);
        let _ = crate::win64_api::win64_close_handle(h1);
        let _ = crate::ipc::namespace::unlink_in_dir(&shm_dir, &shm_file);
        let mut pipes_dir = root.clone();
        pipes_dir.extend_from_slice(b"/pipes\0");
        let mut proc_dir = root.clone();
        proc_dir.extend_from_slice(b"/proc\0");
        let mut root_nul = root.clone();
        root_nul.push(0);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &pipes_dir, AT_REMOVEDIR);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &shm_dir, AT_REMOVEDIR);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &proc_dir, AT_REMOVEDIR);
        let _ = sys_unlinkat(FileDescriptor::AT_FDCWD, &root_nul, AT_REMOVEDIR);
        crate::ipc::namespace::set_active_ipc_root(&prev_root);
    }

    #[test]
    fn kernel32_set_handle_information_and_create_process_handle_list_collects_exact_specs() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        #[repr(C)]
        struct SecAttr {
            len: u32,
            pad: u32,
            sec_desc: u64,
            inherit: i32,
            pad2: i32,
        }
        let sa_inh = SecAttr {
            len: 24,
            pad: 0,
            sec_desc: 0,
            inherit: 1,
            pad2: 0,
        };
        let sa_ptr = core::ptr::from_ref(&sa_inh).cast::<u8>().cast_mut();
        let h_ev1 = crate::win64_api::win64_create_event_w(sa_ptr, 1, 0, core::ptr::null());
        let h_ev2 =
            crate::win64_api::win64_create_event_w(core::ptr::null_mut(), 1, 0, core::ptr::null());
        let h_shm = k32_create_file_mapping_w(
            INVALID_HANDLE_VALUE,
            0,
            0x04,
            0,
            4096,
            core::ptr::null(),
        );
        assert_ne!(h_ev1, 0);
        assert_ne!(h_ev2, 0);
        assert_ne!(h_shm, 0);
        assert_eq!(k32_set_handle_information(h_shm, 1, 1), 1);

        let all_specs = collect_inheritable_specs(None);
        assert!(all_specs.iter().any(|s| s.win32_handle == h_ev1));
        assert!(all_specs.iter().any(|s| s.win32_handle == h_shm));
        assert!(!all_specs.iter().any(|s| s.win32_handle == h_ev2));

        let filtered = collect_inheritable_specs(Some(&[h_ev1]));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].win32_handle, h_ev1);

        let _ = crate::win64_api::win64_close_handle(h_shm);
        let _ = crate::win64_api::win64_close_handle(h_ev2);
        let _ = crate::win64_api::win64_close_handle(h_ev1);
    }

    #[test]
    fn k32_terminate_process_rejects_invalid_handle_instead_of_killing_self() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);
        assert_eq!(k32_terminate_process(0, 7), 0);
        assert_eq!(
            crate::win64_api::try_get_current_last_error(),
            Some(windows_runtime::core::nt_types::Win32Error::ERROR_INVALID_HANDLE.0)
        );
    }

    #[test]
    fn k32_get_native_system_info_sets_allocation_granularity_at_offset_40() {
        let mut info = [0xAAu8; 48];
        k32_get_native_system_info(info.as_mut_ptr());
        assert_eq!(u16::from_le_bytes([info[0], info[1]]), 9);
        assert_eq!(u32::from_le_bytes([info[4], info[5], info[6], info[7]]), 4096);
        assert_eq!(u32::from_le_bytes([info[32], info[33], info[34], info[35]]), 8);
        assert_eq!(u32::from_le_bytes([info[36], info[37], info[38], info[39]]), 8664);
        assert_eq!(u32::from_le_bytes([info[40], info[41], info[42], info[43]]), 65536);
    }

    #[test]
    fn k32_get_process_id_and_open_process_return_real_handles_and_target_pids() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let cur_pid = crate::platform::syscall::sys_getpid();
        assert_eq!(k32_get_process_id(Handle::CURRENT_PROCESS.0), cur_pid);
        assert_eq!(k32_get_process_id(0), 0);

        // OpenProcess(pid=0) wajib gagal (0), bukan pseudo-handle -1.
        assert_eq!(k32_open_process(0x0010_0451, 0, 0), 0);

        // OpenProcess(cur_pid) wajib mengembalikan handle asli != -1 agar CHECK_NE Chromium lulus.
        let h_self = k32_open_process(0x0010_0451, 0, cur_pid);
        assert_ne!(h_self, 0);
        assert_ne!(h_self, Handle::CURRENT_PROCESS.0);
        assert_eq!(k32_get_process_id(h_self), cur_pid);
        let mut exit_code = 0u32;
        assert_eq!(k32_get_exit_code_process(h_self, &mut exit_code), 1);
        assert_eq!(exit_code, crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE);
        assert_eq!(crate::win64_api::win64_close_handle(h_self), 1);

        // GetProcessId pada RemoteProcess handle wajib mengembalikan PID target, bukan PID sendiri.
        let remote_pid = cur_pid.wrapping_add(777);
        let h_remote = k32_open_process(0x0010_0451, 0, remote_pid);
        assert_ne!(h_remote, 0);
        assert_ne!(h_remote, Handle::CURRENT_PROCESS.0);
        assert_eq!(k32_get_process_id(h_remote), remote_pid);
        assert_eq!(crate::win64_api::win64_close_handle(h_remote), 1);
    }

    #[test]
    fn k32_get_exit_code_process_reports_still_active_for_synthetic_parent_and_live_remote_pid() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let mut state = crate::win64_api::tests::make_test_state_for_sibling();
        let mut parent_name = smallvec::SmallVec::<[u8; 64]>::new();
        parent_name.extend_from_slice(b"steam.exe");
        state.process_manager = crate::runtime::process_manager::ProcessManager::new(
            windows_runtime::CompatOptions {
                parent_process_name: Some(parent_name),
                ..windows_runtime::CompatOptions::default()
            },
        );
        let lock = crate::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        // Happy path 1: synthetic parent PID wajib melaporkan STILL_ACTIVE (259) agar watchdog anak tidak langsung keluar.
        let h_parent = k32_open_process(0x1000, 0, crate::runtime::process_manager::SYNTHETIC_PARENT_PID);
        assert_ne!(h_parent, 0);
        let mut code = 0u32;
        assert_eq!(
            k32_get_exit_code_process(h_parent, &mut code),
            1,
            "GetExitCodeProcess on synthetic parent must succeed"
        );
        assert_eq!(code, crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE);
        assert_eq!(crate::win64_api::win64_close_handle(h_parent), 1);

        // Happy path 2: PID sistem hidup (PID 1 / init) -> sys_kill(1, 0) Ok/EPERM -> STILL_ACTIVE.
        let h_init = k32_open_process(0x1000, 0, 1);
        assert_ne!(h_init, 0);
        code = 0;
        assert_eq!(k32_get_exit_code_process(h_init, &mut code), 1);
        assert_eq!(code, crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE);
        assert_eq!(crate::win64_api::win64_close_handle(h_init), 1);

        // Boundary path: PID yang sudah tidak ada (ESRCH) -> berhasil dengan exit code 0 (bukan STILL_ACTIVE).
        let h_dead = k32_open_process(0x1000, 0, u32::try_from(i32::MAX).unwrap_or(0x7FFF_FFFF));
        assert_ne!(h_dead, 0);
        code = crate::runtime::process_manager::STILL_ACTIVE_EXIT_CODE;
        assert_eq!(k32_get_exit_code_process(h_dead, &mut code), 1);
        assert_eq!(code, 0);
        assert_eq!(crate::win64_api::win64_close_handle(h_dead), 1);

        // Error path: pointer null dan handle tidak valid gagal.
        assert_eq!(k32_get_exit_code_process(u64::MAX, core::ptr::null_mut()), 0);
        assert_eq!(k32_get_exit_code_process(0xDEAD_BEEF, &mut code), 0);
    }

    #[test]
    fn k32_map_view_of_file_all_access_is_shared_while_copy_is_private() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        const FILE_MAP_COPY: u32 = 0x0001;
        const FILE_MAP_READ: u32 = 0x0004;
        const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;

        let h_map = k32_create_file_mapping_w(INVALID_HANDLE_VALUE, 0, 0x04, 0, 4096, core::ptr::null());
        assert_ne!(h_map, 0);

        let view_all = k32_map_view_of_file(h_map, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        let view_ro = k32_map_view_of_file(h_map, FILE_MAP_READ, 0, 0, 4096);
        let view_cow = k32_map_view_of_file(h_map, FILE_MAP_COPY, 0, 0, 4096);
        assert!(!view_all.is_null());
        assert!(!view_ro.is_null());
        assert!(!view_cow.is_null());

        // Menulis melalui FILE_MAP_ALL_ACCESS wajib tampak di view MAP_SHARED lain.
        // SAFETY: Ketiga view baru dipetakan sepanjang 4096 byte dari mapping yang sama.
        unsafe {
            view_all.cast::<u32>().write(0xCAFE_BABE);
            assert_eq!(
                view_ro.cast::<u32>().read(),
                0xCAFE_BABE,
                "FILE_MAP_ALL_ACCESS (0xF001F) must use MAP_SHARED, not MAP_PRIVATE"
            );
            // Menulis melalui FILE_MAP_COPY wajib bersifat copy-on-write (MAP_PRIVATE).
            view_cow.cast::<u32>().write(0x1122_3344);
            assert_eq!(view_cow.cast::<u32>().read(), 0x1122_3344);
            assert_eq!(view_ro.cast::<u32>().read(), 0xCAFE_BABE);
        }

        assert_eq!(k32_unmap_view_of_file(view_cow), 1);
        assert_eq!(k32_unmap_view_of_file(view_ro), 1);
        assert_eq!(k32_unmap_view_of_file(view_all), 1);
        assert_eq!(crate::win64_api::win64_close_handle(h_map), 1);
    }

    #[test]
    fn kernel32_system_time_to_file_time_and_tz_round_trip() {
        let Some(va_st2ft) = resolve_kernel32_wave3a_symbol("SystemTimeToFileTime") else {
            panic!("missing SystemTimeToFileTime");
        };
        let Some(va_ft2st) = resolve_kernel32_wave3a_symbol("FileTimeToSystemTime") else {
            panic!("missing FileTimeToSystemTime");
        };
        let Some(va_tz) = resolve_kernel32_wave3a_symbol("SystemTimeToTzSpecificLocalTime") else {
            panic!("missing SystemTimeToTzSpecificLocalTime");
        };
        // SAFETY: Ketiga alamat berasal dari `resolve_kernel32_wave3a_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let st2ft: extern "win64" fn(*const [u16; 8], *mut [u32; 2]) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va_st2ft.as_u64()).unwrap_or(0),
                ));
            let ft2st: extern "win64" fn(*const [u32; 2], *mut [u16; 8]) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va_ft2st.as_u64()).unwrap_or(0),
                ));
            let st2tz: extern "win64" fn(*const u8, *const [u16; 8], *mut [u16; 8]) -> i32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va_tz.as_u64()).unwrap_or(0),
                ));

            // 1970-01-01 00:00:00.000 UTC == 116444736000000000 (100ns)
            let epoch = [1970u16, 1, 4, 1, 0, 0, 0, 0];
            let mut ft = [0u32; 2];
            assert_eq!(st2ft(&epoch, &mut ft), 1);
            let ft_u64 = (u64::from(ft[1]) << 32) | u64::from(ft[0]);
            assert_eq!(ft_u64, 116_444_736_000_000_000);

            // Leap day 2024-02-29 12:34:56.789 round-trips cleanly.
            let leap = [2024u16, 2, 0, 29, 12, 34, 56, 789];
            assert_eq!(st2ft(&leap, &mut ft), 1);
            let mut back = [0u16; 8];
            assert_eq!(ft2st(&ft, &mut back), 1);
            assert_eq!((back[0], back[1], back[3], back[4], back[5], back[6], back[7]), (2024, 2, 29, 12, 34, 56, 789));

            // Invalid non-leap 2025-02-29 must fail with 0.
            let bad = [2025u16, 2, 0, 29, 0, 0, 0, 0];
            assert_eq!(st2ft(&bad, &mut ft), 0);

            // TZ conversion with NULL tz_info copies UTC cleanly.
            let mut local = [0u16; 8];
            assert_eq!(st2tz(core::ptr::null(), &leap, &mut local), 1);
            assert_eq!((local[0], local[1], local[3], local[4]), (2024, 2, 29, 12));
        }
    }

    #[test]
    fn kernel32_verify_version_info_evaluates_win10_hierarchical_and_rejects_nt4() {
        // VER_MINORVERSION=0x01, VER_MAJORVERSION=0x02, VER_BUILDNUMBER=0x04, VER_PLATFORMID=0x08
        // VER_EQUAL=1, VER_GREATER=2, VER_GREATER_EQUAL=3, VER_LESS_EQUAL=5
        let nt4_cond = k32_ver_set_condition_mask(
            k32_ver_set_condition_mask(
                k32_ver_set_condition_mask(0, 0x02, 1),
                0x01,
                1,
            ),
            0x08,
            1,
        );
        assert_ne!(nt4_cond, 0, "VerSetConditionMask must encode condition bits");

        // OSVERSIONINFOEXA: size=156, major=4, minor=0, build=0, platform=2 (NT 4.0)
        let mut nt4_info = [0u8; 156];
        nt4_info[0..4].copy_from_slice(&156u32.to_le_bytes());
        nt4_info[4..8].copy_from_slice(&4u32.to_le_bytes());
        nt4_info[8..12].copy_from_slice(&0u32.to_le_bytes());
        nt4_info[16..20].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            k32_verify_version_info(
                nt4_info.as_ptr().addr() as u64,
                0x02 | 0x01 | 0x08,
                nt4_cond,
            ),
            0,
            "Windows 10.0 must NOT match Windows NT 4.0 equality check"
        );

        // Windows 7+ check: >= (6, 1) on Windows 10.0 must succeed hierarchically (10 > 6 even though 0 < 1).
        let win7_cond = k32_ver_set_condition_mask(
            k32_ver_set_condition_mask(0, 0x02, 3),
            0x01,
            3,
        );
        let mut win7_info = [0u8; 284];
        win7_info[0..4].copy_from_slice(&284u32.to_le_bytes());
        win7_info[4..8].copy_from_slice(&6u32.to_le_bytes());
        win7_info[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            k32_verify_version_info(
                win7_info.as_ptr().addr() as u64,
                0x02 | 0x01,
                win7_cond,
            ),
            1,
            "Windows 10.0 must satisfy >= 6.1"
        );

        // Windows 11 build check: >= (10, 0, build 22000) must return 0 on build 19045.
        let win11_cond = k32_ver_set_condition_mask(win7_cond, 0x04, 3);
        let mut win11_info = [0u8; 284];
        win11_info[0..4].copy_from_slice(&284u32.to_le_bytes());
        win11_info[4..8].copy_from_slice(&10u32.to_le_bytes());
        win11_info[8..12].copy_from_slice(&0u32.to_le_bytes());
        win11_info[12..16].copy_from_slice(&22000u32.to_le_bytes());
        assert_eq!(
            k32_verify_version_info(
                win11_info.as_ptr().addr() as u64,
                0x02 | 0x01 | 0x04,
                win11_cond,
            ),
            0,
            "Windows 10.0.19045 must NOT satisfy build >= 22000"
        );
    }

    #[test]
    fn kernel32_set_env_value_overrides_and_returns_via_lookup_env_value() {
        set_env_value(b"DXVK_STATE_CACHE_PATH", br"C:\dxvk_cache");
        assert_eq!(
            lookup_env_value(b"dxvk_state_cache_path").as_deref(),
            Some(br"C:\dxvk_cache".as_slice())
        );
        set_env_value(b"DXVK_STATE_CACHE_PATH", br"C:\dxvk_cache_v2");
        assert_eq!(
            lookup_env_value(b"DXVK_STATE_CACHE_PATH").as_deref(),
            Some(br"C:\dxvk_cache_v2".as_slice())
        );
    }
}
