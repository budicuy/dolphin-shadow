// Copyright (c) budicuy by dolphin developer 2026
//! Struktur ABI, konstanta, SList, InitOnce, encoding pointer, dan helper string `kernel32.dll`.

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::VirtualAddress;
use smallvec::SmallVec;
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use super::*;
use crate::platform::syscall::{
    FileDescriptor, sys_close, sys_exit_group,
};
use crate::runtime::sync_primitives::{CriticalSectionLayout, SrwLockLayout};

pub(super) const MAP_SHARED: i32 = 0x01;
pub(super) const SNAP_HANDLE_TAG: u32 = 0x8000_0000;
pub(super) const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub(super) const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
pub(super) const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
pub(super) const POINTER_ENCODE_KEY: usize = 0x5A3C_9E1B_74D2_6F81;
pub(super) const EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;

pub(super) static ERROR_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
pub(super) static CONSOLE_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(7);
pub(super) static UNHANDLED_FILTER: AtomicU64 = AtomicU64::new(0);
pub(super) static NEXT_FIND_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
pub(super) static NEXT_MAP_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

// Penyimpanan ringan untuk sesi FindFirstFile/NextFile & snapshot Toolhelp32 (tanpa lock berat).
pub(super) struct FindSession {
    pub(super) id: u32,
    pub(super) entries: SmallVec<[crate::platform::filesystem::DirectoryEntryInfo; 32]>,
    pub(super) pattern_lower: SmallVec<[u8; 64]>,
    pub(super) cursor: usize,
}

pub(super) struct ProcessSnapSession {
    pub(super) id: u32,
    pub(super) items: SmallVec<[crate::runtime::process_manager::ProcessSnapshotItem; 4]>,
    pub(super) cursor: usize,
}

pub(super) struct FileMappingRecord {
    pub(super) fd: Option<FileDescriptor>,
    pub(super) size: usize,
    pub(super) writable: bool,
}

pub(super) static FIND_SESSIONS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<FindSession>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
pub(super) static SNAP_SESSIONS: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<ProcessSnapSession>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
pub(super) static FILE_MAPPINGS: crate::runtime::sync_primitives::FutexLock<
    alloc::collections::BTreeMap<u32, FileMappingRecord>,
> = crate::runtime::sync_primitives::FutexLock::new(alloc::collections::BTreeMap::new());
pub(super) static MAPPED_VIEWS: crate::runtime::sync_primitives::FutexLock<
    alloc::collections::BTreeMap<usize, usize>,
> = crate::runtime::sync_primitives::FutexLock::new(alloc::collections::BTreeMap::new());
pub(super) static SLIST_LOCK: crate::runtime::sync_primitives::FutexLock<()> =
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
    FILE_MAPPINGS.lock().insert(
        id,
        FileMappingRecord {
            fd: Some(fd),
            size,
            writable,
        },
    );
    id
}

/// file_mapping_size_for_id - Mengembalikan ukuran byte mapping berdasarkan ID internal.
pub(crate) fn file_mapping_size_for_id(id: u32) -> Option<usize> {
    FILE_MAPPINGS.lock().get(&id).map(|r| r.size)
}

/// file_mapping_export_info - Mengekspor `(dup_fd, size, writable)` untuk pewarisan / `SCM_RIGHTS`.
pub(crate) fn file_mapping_export_info(id: u32) -> Option<(FileDescriptor, usize, bool)> {
    let (fd, size, writable) = {
        let guard = FILE_MAPPINGS.lock();
        let rec = guard.get(&id)?;
        (rec.fd?, rec.size, rec.writable)
    };
    let dup_fd = crate::platform::syscall::sys_dup(fd).ok()?;
    Some((dup_fd, size, writable))
}

/// file_mapping_is_writable - Mengembalikan apakah handle `FileMapping` memiliki hak tulis.
pub(crate) fn file_mapping_is_writable(id: u32) -> Option<bool> {
    FILE_MAPPINGS.lock().get(&id).map(|r| r.writable)
}

/// set_file_mapping_writable - Memperbarui hak tulis handle `FileMapping` lokal hasil duplikasi.
pub(crate) fn set_file_mapping_writable(id: u32, writable: bool) {
    if let Some(rec) = FILE_MAPPINGS.lock().get_mut(&id) {
        rec.writable = writable;
    }
}

/// release_file_mapping - Menutup fd duplikat dan menghapus metadata `CreateFileMapping*`.
pub(crate) fn release_file_mapping(id: u32) {
    let removed = FILE_MAPPINGS.lock().remove(&id);
    if let Some(rec) = removed
        && let Some(fd) = rec.fd
    {
        let _ = sys_close(fd);
    }
}
pub(super) static ENV_STORE: crate::runtime::sync_primitives::FutexLock<
    alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)>,
> = crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
pub(super) static CURRENT_DIR: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<u8>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());
pub(super) static CMD_LINE_UTF8_PTR: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
pub(super) static CMD_LINE_WIDE_PTR: core::sync::atomic::AtomicPtr<u16> =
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

pub(super) fn read_wide_string(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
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

pub(super) fn read_ansi_string(ptr: *const u8) -> Option<SmallVec<[u8; 256]>> {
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

pub(super) fn write_wide_cstr(dst: *mut u16, cap: u32, text: &str) -> u32 {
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

pub(super) fn write_ansi_cstr(dst: *mut u8, cap: u32, text: &str) -> u32 {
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

pub(super) fn unix_sec_to_filetime(unix_sec: i64) -> [u32; 2] {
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

pub(super) fn wildcard_match_ci(pattern: &[u8], text: &[u8]) -> bool {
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

pub(super) fn split_dir_and_pattern(win_path: &str) -> (&str, &str) {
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
pub(super) extern "win64" fn k32_initialize_slist_head(head: *mut SListHeaderLayout) {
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
pub(super) extern "win64" fn k32_interlocked_push_entry_slist(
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
pub(super) extern "win64" fn k32_interlocked_pop_entry_slist(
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
pub(super) extern "win64" fn k32_interlocked_flush_slist(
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

#[repr(C, align(64))]
struct CsDebugSlot([AtomicU64; 8]);

const CS_DEBUG_SLOT_COUNT: usize = 512;
static CS_DEBUG_SLOTS: [CsDebugSlot; CS_DEBUG_SLOT_COUNT] = [const {
    CsDebugSlot([
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ])
}; CS_DEBUG_SLOT_COUNT];
static CS_DEBUG_NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CS_DEBUG_FREELIST: crate::runtime::sync_primitives::FutexLock<alloc::vec::Vec<usize>> =
    crate::runtime::sync_primitives::FutexLock::new(alloc::vec::Vec::new());

fn allocate_cs_debug_slot() -> *mut CsDebugSlot {
    let idx = CS_DEBUG_NEXT.fetch_add(1, Ordering::Relaxed);
    if idx < CS_DEBUG_SLOT_COUNT {
        return core::ptr::addr_of!(CS_DEBUG_SLOTS[idx]).cast_mut();
    }
    if let Some(addr) = CS_DEBUG_FREELIST.lock().pop() {
        return core::ptr::with_exposed_provenance_mut::<CsDebugSlot>(addr);
    }
    let boxed = alloc::boxed::Box::new(CsDebugSlot([const { AtomicU64::new(0) }; 8]));
    let raw = alloc::boxed::Box::into_raw(boxed);
    let _ = raw.expose_provenance();
    raw
}

pub(crate) fn assign_cs_debug_info(cs: *mut CriticalSectionLayout, spin: u32, flags: u32) {
    if cs.is_null() {
        return;
    }
    const CRITICAL_SECTION_NO_DEBUG_INFO: u32 = 0x0100_0000;
    const RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO: u32 = 0x1000_0000;
    let want_debug = (flags & RTL_CRITICAL_SECTION_FLAG_FORCE_DEBUG_INFO) != 0
        || (flags & CRITICAL_SECTION_NO_DEBUG_INFO) == 0;
    // SAFETY: `cs` non-null dan baru saja diinisialisasi oleh `CriticalSectionLayout::initialize`.
    unsafe {
        (*cs).spin_count = u64::from(spin & 0x00FF_FFFF);
        if want_debug {
            let slot_ptr = allocate_cs_debug_slot();
            for word in &(*slot_ptr).0 {
                word.store(0, Ordering::Relaxed);
            }
            (*slot_ptr).0[1].store(u64::try_from(cs.addr()).unwrap_or(0), Ordering::Relaxed);
            (*cs).debug_info = u64::try_from(slot_ptr.expose_provenance()).unwrap_or(0);
        } else {
            (*cs).debug_info = 0;
        }
    }
}

pub(crate) fn release_cs_debug_info(cs: *mut CriticalSectionLayout) {
    if cs.is_null() {
        return;
    }
    // SAFETY: `cs` non-null dan sedang dihapus di `DeleteCriticalSection`.
    let dbg_u64 = unsafe { (*cs).debug_info };
    if dbg_u64 == 0 {
        return;
    }
    let Ok(dbg_addr) = usize::try_from(dbg_u64) else {
        return;
    };
    let slot_ptr = core::ptr::with_exposed_provenance_mut::<CsDebugSlot>(dbg_addr);
    // SAFETY: Slot dialokasikan oleh `allocate_cs_debug_slot` dengan pemilik tunggal `cs`.
    unsafe {
        let owner = (*slot_ptr).0[1].load(Ordering::Relaxed);
        if owner != u64::try_from(cs.addr()).unwrap_or(0) {
            return;
        }
        (*slot_ptr).0[1].store(0, Ordering::Relaxed);
        (*cs).debug_info = 0;
    }
    CS_DEBUG_FREELIST.lock().push(dbg_addr);
}

pub(super) extern "win64" fn k32_init_cs_spin_count(cs: *mut CriticalSectionLayout, spin: u32) -> i32 {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    unsafe { CriticalSectionLayout::initialize(cs) };
    assign_cs_debug_info(cs, spin, 0);
    trace_named_call("kernel32.dll", "InitializeCriticalSectionAndSpinCount", 1);
    1
}

pub(super) extern "win64" fn k32_init_cs_ex(
    cs: *mut CriticalSectionLayout,
    spin: u32,
    flags: u32,
) -> i32 {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    unsafe { CriticalSectionLayout::initialize(cs) };
    assign_cs_debug_info(cs, spin, flags);
    trace_named_call("kernel32.dll", "InitializeCriticalSectionEx", 1);
    1
}

pub(super) extern "win64" fn k32_try_acquire_srw_exclusive(lock: *mut SrwLockLayout) -> u8 {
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

pub(super) extern "win64" fn k32_is_debugger_present() -> i32 {
    0
}

pub(super) extern "win64" fn k32_is_processor_feature_present(feature: u32) -> i32 {
    // MMX(3), SSE(6), SSE2(10), PAE(9), RDTSC(8), CMPXCHG16B(14), XSAVE(17), RDRAND(28)
    let supported = matches!(feature, 3 | 6 | 8 | 9 | 10 | 12 | 13 | 14 | 17 | 23 | 28 | 39 | 40);
    i32::from(supported)
}

pub(super) extern "win64" fn k32_set_unhandled_exception_filter(handler: u64) -> u64 {
    UNHANDLED_FILTER.swap(handler, Ordering::AcqRel)
}

pub(super) extern "win64" fn k32_unhandled_exception_filter(_ptrs: u64) -> i32 {
    0 // EXCEPTION_CONTINUE_SEARCH
}

pub(super) extern "win64" fn k32_rtl_pc_to_file_header(pc: u64, base_out: *mut u64) -> u64 {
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

const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;
const LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE: u32 = 0x0000_0040;
const LOAD_LIBRARY_DATAFILE_MASK: u32 =
    LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE;

fn load_datafile_readonly(name: &str) -> u64 {
    let resolved = with_active_runtime(|state| {
        let base = windows_runtime::core::module_table::extract_module_basename(name);
        state.module_loader.filesystem().resolve_existing_path(name).ok().or_else(|| {
            let mut sys32 = SmallVec::<[u8; 128]>::new();
            sys32.extend_from_slice(br"C:\windows\system32\");
            sys32.extend_from_slice(base.as_bytes());
            let s = core::str::from_utf8(&sys32).ok()?;
            state.module_loader.filesystem().resolve_existing_path(s).ok()
        })
    })
    .flatten();
    let Some(path_nul) = resolved else {
        set_current_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    };
    let Ok(fd) = crate::platform::syscall::sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &path_nul,
        crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
        0,
    ) else {
        set_current_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    };
    let size = crate::platform::syscall::sys_fstat_size(fd).unwrap_or(0);
    let len = usize::try_from(size)
        .ok()
        .filter(|&n| n > 0)
        .and_then(core::num::NonZeroUsize::new);
    let mapped = len.and_then(|n| {
        crate::platform::syscall::sys_mmap(
            None,
            n,
            crate::platform::syscall::PROT_READ,
            crate::platform::syscall::MAP_PRIVATE,
            Some(fd),
            0,
        )
        .ok()
    });
    let _ = crate::platform::syscall::sys_close(fd);
    let Some(ptr) = mapped else {
        set_current_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    };
    // Penanda ABI Windows: handle `LOAD_LIBRARY_AS_DATAFILE` memakai bit 1 (`addr | 2`).
    u64::try_from(ptr.as_ptr().addr()).unwrap_or(0) | 2
}

pub(super) extern "win64" fn k32_load_library_ex_a(name: *const u8, _file: u64, flags: u32) -> u64 {
    if (flags & LOAD_LIBRARY_DATAFILE_MASK) != 0 {
        let Some(text) = read_ansi_c_str(name) else {
            return 0;
        };
        return load_datafile_readonly(text);
    }
    win64_load_library_a(name)
}

pub(super) extern "win64" fn k32_load_library_ex_w(name: *const u16, _file: u64, flags: u32) -> u64 {
    if (flags & LOAD_LIBRARY_DATAFILE_MASK) != 0 {
        let Some(bytes) = read_wide_c_str(name) else {
            return 0;
        };
        let Ok(text) = core::str::from_utf8(&bytes) else {
            return 0;
        };
        return load_datafile_readonly(text);
    }
    win64_load_library_w(name)
}

pub(super) extern "win64" fn k32_terminate_process(process: u64, exit_code: u32) -> i32 {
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
        if super::is_loader_trace_enabled() {
            let mut msg = SmallVec::<[u8; 96]>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut super::StackFmtBuf(&mut msg),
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
    if super::is_loader_trace_enabled() {
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut super::StackFmtBuf(&mut msg),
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
