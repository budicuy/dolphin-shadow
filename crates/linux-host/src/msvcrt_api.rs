// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi 19 handler `extern "win64"` subset `msvcrt.dll` Wave 1A (pure Rust `no_std`).

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::nt_types::{FileAccessMode, FileCreationDisposition};
use windows_runtime::symbol_registry::{SymbolId, SymbolRegistry};
use windows_runtime::unicode::utf16le_to_utf8;

use crate::syscall::{FileDescriptor, sys_close, sys_fstat_size, sys_fsync, sys_read, sys_write};
use crate::win64_api::{trace_named_call, with_active_runtime};

const CRT_ENOENT: i32 = 2;
const CRT_EBADF: i32 = 9;
const CRT_ENOMEM: i32 = 12;
const CRT_EINVAL: i32 = 22;
const S_IFREG: u16 = 0x8000;

/// Storage statis `errno` CRT agar pointer dari `_errno()` tidak pernah alias dengan `&mut RuntimeState`.
static CRT_ERRNO: AtomicI32 = AtomicI32::new(0);

fn set_crt_errno(code: i32) {
    CRT_ERRNO.store(code, Ordering::Relaxed);
}

/// MsvcrtStat64 - Layout ABI `struct _stat64` Windows x64 (`56` byte, `st_size` di offset `24`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MsvcrtStat64 {
    /// Device identifier (`0x00`).
    pub st_dev: u32,
    /// Inode (`0x04`).
    pub st_ino: u16,
    /// Mode bit (`0x06`, mis. `0x8000` untuk berkas reguler `_S_IFREG`).
    pub st_mode: u16,
    /// Hard link count (`0x08`).
    pub st_nlink: i16,
    /// User ID (`0x0A`).
    pub st_uid: i16,
    /// Group ID (`0x0C`).
    pub st_gid: i16,
    /// Padding penyelarasan (`0x0E`).
    pub padding0: u16,
    /// Special device identifier (`0x10`).
    pub st_rdev: u32,
    /// Padding penyelarasan sebelum `st_size` (`0x14`).
    pub padding1: u32,
    /// Ukuran berkas 64-bit (`0x18` = offset 24).
    pub st_size: i64,
    /// Waktu akses terakhir (`0x20`).
    pub st_atime: i64,
    /// Waktu modifikasi terakhir (`0x28`).
    pub st_mtime: i64,
    /// Waktu pembuatan (`0x30`).
    pub st_ctime: i64,
}

const _: () = assert!(core::mem::size_of::<MsvcrtStat64>() == 56);
const _: () = assert!(core::mem::offset_of!(MsvcrtStat64, st_size) == 24);

/// CrtAllocation - Metadata blok memori yang dialokasikan lewat `msvcrt.dll`.
pub struct CrtAllocation {
    /// Pointer blok hasil alokasi dengan strict provenance.
    pub ptr: NonNull<u8>,
    /// Ukuran byte blok.
    pub size: usize,
    /// Alignment blok (minimal 16 atau nilai `_aligned_malloc`).
    pub align: usize,
}

/// CrtFile - State stream `FILE*` minimal pada host.
pub struct CrtFile {
    /// File descriptor Linux yang dimiliki stream ini.
    pub fd: FileDescriptor,
    /// Penanda status terbuka (`false` bila sudah ditutup).
    pub open: bool,
}

fn read_c_str<'a>(ptr: *const u8) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Pemanggil Win64 menjamin string C berakhir dengan byte null.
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
    // SAFETY: Pemanggil Win64 menjamin string UTF-16LE berakhir dengan `0u16`.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Rentang `len` code unit valid dan immutable.
    let units = unsafe { core::slice::from_raw_parts(ptr, len) };
    Some(utf16le_to_utf8(units))
}

fn parse_fopen_mode(mode: &str) -> (FileAccessMode, FileCreationDisposition, bool) {
    let has_plus = mode.contains('+');
    if mode.starts_with('w') {
        let access = if has_plus {
            FileAccessMode::ReadWrite
        } else {
            FileAccessMode::WriteOnly
        };
        (access, FileCreationDisposition::CreateAlways, false)
    } else if mode.starts_with('a') {
        let access = if has_plus {
            FileAccessMode::ReadWrite
        } else {
            FileAccessMode::WriteOnly
        };
        (access, FileCreationDisposition::OpenAlways, true)
    } else {
        let access = if has_plus {
            FileAccessMode::ReadWrite
        } else {
            FileAccessMode::ReadOnly
        };
        (access, FileCreationDisposition::OpenExisting, false)
    }
}

fn alloc_crt_bytes(size: usize, align: usize, zeroed: bool) -> *mut u8 {
    if align == 0 || !align.is_power_of_two() {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    }
    let actual_size = size.max(1);
    let actual_align = align.max(16);
    with_active_runtime(|state| {
        let Ok(layout) = Layout::from_size_align(actual_size, actual_align) else {
            set_crt_errno(CRT_EINVAL);
            return core::ptr::null_mut();
        };
        // SAFETY: `layout` valid dan non-nol.
        let raw = unsafe { state.allocator.alloc(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            set_crt_errno(CRT_ENOMEM);
            return core::ptr::null_mut();
        };
        if zeroed {
            // SAFETY: `ptr` writable sepanjang `actual_size` byte.
            unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0, actual_size) };
        }
        state.crt_allocs.push(CrtAllocation {
            ptr,
            size: actual_size,
            align: actual_align,
        });
        ptr.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut())
}

fn free_crt_bytes(mem: *mut u8) {
    if mem.is_null() {
        return;
    }
    let _ = with_active_runtime(|state| {
        let Some(pos) = state
            .crt_allocs
            .iter()
            .position(|entry| entry.ptr.as_ptr() == mem)
        else {
            return;
        };
        let entry = state.crt_allocs.swap_remove(pos);
        if let Ok(layout) = Layout::from_size_align(entry.size, entry.align) {
            // SAFETY: Pointer berasal dari `state.allocator` dan dilepas tepat sekali.
            unsafe { state.allocator.dealloc(entry.ptr.as_ptr(), layout) };
        }
    });
}

fn open_crt_stream(path: &str, mode: &str) -> *mut CrtFile {
    let (access, disposition, append) = parse_fopen_mode(mode);
    with_active_runtime(|state| {
        let fs = state.module_loader.filesystem();
        let opened = if append {
            fs.open_file_append(path, access, disposition)
        } else {
            fs.open_file(path, access, disposition)
        };
        let Ok(fd) = opened else {
            set_crt_errno(CRT_ENOENT);
            return core::ptr::null_mut();
        };
        let Ok(layout) = Layout::new::<CrtFile>().align_to(16) else {
            let _ = sys_close(fd);
            set_crt_errno(CRT_ENOMEM);
            return core::ptr::null_mut();
        };
        // SAFETY: `layout` valid dan non-nol untuk satu `CrtFile`.
        let raw = unsafe { state.allocator.alloc(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            let _ = sys_close(fd);
            set_crt_errno(CRT_ENOMEM);
            return core::ptr::null_mut();
        };
        let typed = ptr.cast::<CrtFile>();
        // SAFETY: `typed` unik dan writable.
        unsafe {
            typed.as_ptr().write(CrtFile { fd, open: true });
        }
        state.crt_files.push(typed);
        typed.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut())
}

fn lookup_open_crt_fd(stream: *mut CrtFile) -> Option<FileDescriptor> {
    if stream.is_null() {
        return None;
    }
    with_active_runtime(|state| {
        let entry = state
            .crt_files
            .iter()
            .find(|ptr| ptr.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
        let file = unsafe { entry.as_ref() };
        if file.open { Some(file.fd) } else { None }
    })
    .flatten()
}

extern "win64" fn msvcrt_malloc(size: u64) -> *mut u8 {
    let Ok(bytes) = usize::try_from(size) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_bytes(bytes, 16, false);
    trace_named_call(
        "msvcrt.dll",
        "malloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn msvcrt_calloc(count: u64, size: u64) -> *mut u8 {
    let Some(total_u64) = count.checked_mul(size) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let Ok(total) = usize::try_from(total_u64) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_bytes(total, 16, true);
    trace_named_call(
        "msvcrt.dll",
        "calloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn msvcrt_realloc(mem: *mut u8, size: u64) -> *mut u8 {
    let Ok(new_size) = usize::try_from(size) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    if mem.is_null() {
        let ptr = alloc_crt_bytes(new_size, 16, false);
        trace_named_call(
            "msvcrt.dll",
            "realloc",
            u64::try_from(ptr.addr()).unwrap_or(0),
        );
        return ptr;
    }
    if new_size == 0 {
        free_crt_bytes(mem);
        trace_named_call("msvcrt.dll", "realloc", 0);
        return core::ptr::null_mut();
    }
    let ptr = with_active_runtime(|state| {
        let Some(pos) = state
            .crt_allocs
            .iter()
            .position(|entry| entry.ptr.as_ptr() == mem)
        else {
            set_crt_errno(CRT_EINVAL);
            return core::ptr::null_mut();
        };
        let old_size = state.crt_allocs[pos].size;
        let align = state.crt_allocs[pos].align;
        let Ok(old_layout) = Layout::from_size_align(old_size, align) else {
            set_crt_errno(CRT_EINVAL);
            return core::ptr::null_mut();
        };
        // SAFETY: `mem` berasal dari `state.allocator` dengan `old_layout`.
        let raw = unsafe { state.allocator.realloc(mem, old_layout, new_size) };
        let Some(new_ptr) = NonNull::new(raw) else {
            set_crt_errno(CRT_ENOMEM);
            return core::ptr::null_mut();
        };
        state.crt_allocs[pos] = CrtAllocation {
            ptr: new_ptr,
            size: new_size,
            align,
        };
        new_ptr.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut());
    trace_named_call(
        "msvcrt.dll",
        "realloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn msvcrt_free(mem: *mut u8) {
    free_crt_bytes(mem);
    trace_named_call("msvcrt.dll", "free", 0);
}

extern "win64" fn msvcrt_aligned_malloc(size: u64, alignment: u64) -> *mut u8 {
    let (Ok(bytes), Ok(align)) = (usize::try_from(size), usize::try_from(alignment)) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_bytes(bytes, align, false);
    trace_named_call(
        "msvcrt.dll",
        "_aligned_malloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn msvcrt_aligned_free(mem: *mut u8) {
    free_crt_bytes(mem);
    trace_named_call("msvcrt.dll", "_aligned_free", 0);
}

extern "win64" fn msvcrt_fopen(path: *const u8, mode: *const u8) -> *mut CrtFile {
    let (Some(path_str), Some(mode_str)) = (read_c_str(path), read_c_str(mode)) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let stream = open_crt_stream(path_str, mode_str);
    trace_named_call(
        "msvcrt.dll",
        "fopen",
        u64::try_from(stream.addr()).unwrap_or(0),
    );
    stream
}

extern "win64" fn msvcrt_wfopen(path: *const u16, mode: *const u16) -> *mut CrtFile {
    let (Some(path_bytes), Some(mode_bytes)) = (read_wide_c_str(path), read_wide_c_str(mode)) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let (Ok(path_str), Ok(mode_str)) = (
        core::str::from_utf8(&path_bytes),
        core::str::from_utf8(&mode_bytes),
    ) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let stream = open_crt_stream(path_str, mode_str);
    trace_named_call(
        "msvcrt.dll",
        "_wfopen",
        u64::try_from(stream.addr()).unwrap_or(0),
    );
    stream
}

extern "win64" fn msvcrt_fread(
    buffer: *mut u8,
    elem_size: u64,
    elem_count: u64,
    stream: *mut CrtFile,
) -> u64 {
    if buffer.is_null() || elem_size == 0 || elem_count == 0 {
        return 0;
    }
    let Some(fd) = lookup_open_crt_fd(stream) else {
        set_crt_errno(CRT_EBADF);
        return 0;
    };
    let Some(total_u64) = elem_size.checked_mul(elem_count) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    let Ok(total) = usize::try_from(total_u64) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    // SAFETY: Pemanggil Win64 menjamin `buffer` writable sepanjang `total` byte.
    let slice = unsafe { core::slice::from_raw_parts_mut(buffer, total) };
    let mut read_total = 0usize;
    while read_total < total {
        match sys_read(fd, &mut slice[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total = read_total.saturating_add(n),
            Err(err) => {
                set_crt_errno(err.0);
                break;
            }
        }
    }
    let items = u64::try_from(read_total).unwrap_or(0) / elem_size;
    trace_named_call("msvcrt.dll", "fread", items);
    items
}

extern "win64" fn msvcrt_fwrite(
    buffer: *const u8,
    elem_size: u64,
    elem_count: u64,
    stream: *mut CrtFile,
) -> u64 {
    if buffer.is_null() || elem_size == 0 || elem_count == 0 {
        return 0;
    }
    let Some(fd) = lookup_open_crt_fd(stream) else {
        set_crt_errno(CRT_EBADF);
        return 0;
    };
    let Some(total_u64) = elem_size.checked_mul(elem_count) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    let Ok(total) = usize::try_from(total_u64) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    // SAFETY: Pemanggil Win64 menjamin `buffer` readable sepanjang `total` byte.
    let slice = unsafe { core::slice::from_raw_parts(buffer, total) };
    let mut written_total = 0usize;
    while written_total < total {
        match sys_write(fd, &slice[written_total..]) {
            Ok(0) => break,
            Ok(n) => written_total = written_total.saturating_add(n),
            Err(err) => {
                set_crt_errno(err.0);
                break;
            }
        }
    }
    let items = u64::try_from(written_total).unwrap_or(0) / elem_size;
    trace_named_call("msvcrt.dll", "fwrite", items);
    items
}

extern "win64" fn msvcrt_fflush(stream: *mut CrtFile) -> i32 {
    if stream.is_null() {
        trace_named_call("msvcrt.dll", "fflush", 0);
        return 0;
    }
    let Some(fd) = lookup_open_crt_fd(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let rc = if sys_fsync(fd).is_ok() {
        0
    } else {
        set_crt_errno(CRT_EINVAL);
        -1
    };
    trace_named_call(
        "msvcrt.dll",
        "fflush",
        u64::from_ne_bytes(i64::from(rc).to_ne_bytes()),
    );
    rc
}

extern "win64" fn msvcrt_fclose(stream: *mut CrtFile) -> i32 {
    if stream.is_null() {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let closed_fd = with_active_runtime(|state| {
        let entry = state
            .crt_files
            .iter_mut()
            .find(|ptr| ptr.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if !file.open {
            return None;
        }
        file.open = false;
        Some(file.fd)
    })
    .flatten();
    let Some(fd) = closed_fd else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let rc = if sys_close(fd).is_ok() { 0 } else { -1 };
    trace_named_call(
        "msvcrt.dll",
        "fclose",
        u64::from_ne_bytes(i64::from(rc).to_ne_bytes()),
    );
    rc
}

extern "win64" fn msvcrt_fstat64(fd_raw: i32, out: *mut MsvcrtStat64) -> i32 {
    if out.is_null() || fd_raw < 0 {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let fd = FileDescriptor::from_raw(fd_raw);
    let size_u64 = match sys_fstat_size(fd) {
        Ok(sz) => sz,
        Err(err) => {
            set_crt_errno(err.0);
            return -1;
        }
    };
    let Ok(size_i64) = i64::try_from(size_u64) else {
        set_crt_errno(CRT_EINVAL);
        return -1;
    };
    // SAFETY: Pemanggil menjamin `out` valid dan writable sepanjang 56 byte.
    unsafe {
        out.write(MsvcrtStat64 {
            st_mode: S_IFREG,
            st_size: size_i64,
            ..MsvcrtStat64::default()
        });
    }
    trace_named_call("msvcrt.dll", "_fstat64", 0);
    0
}

extern "win64" fn msvcrt_initterm(start: *const u64, end: *const u64) {
    if start.is_null() || end.is_null() || start.addr() >= end.addr() {
        trace_named_call("msvcrt.dll", "_initterm", 0);
        return;
    }
    let mut cursor = start;
    while cursor.addr() < end.addr() {
        // SAFETY: Array pointer fungsi CRT dijamin valid antara `start` dan `end`.
        let fn_va = unsafe { cursor.read() };
        if fn_va != 0 {
            let addr = usize::try_from(fn_va).unwrap_or(0);
            if addr != 0 {
                let ptr = core::ptr::with_exposed_provenance::<()>(addr);
                // SAFETY: Setiap entri non-null di `.CRT$XCU` adalah initializer `extern "win64" fn()`.
                let func: extern "win64" fn() = unsafe { core::mem::transmute(ptr) };
                func();
            }
        }
        // SAFETY: Maju satu slot `u64` (8 byte) menuju `end`.
        cursor = unsafe { cursor.add(1) };
    }
    trace_named_call("msvcrt.dll", "_initterm", 0);
}

extern "win64" fn msvcrt_lock(_lock_id: i32) {
    trace_named_call("msvcrt.dll", "_lock", 0);
}

extern "win64" fn msvcrt_unlock(_lock_id: i32) {
    trace_named_call("msvcrt.dll", "_unlock", 0);
}

extern "win64" fn msvcrt_errno() -> *mut i32 {
    CRT_ERRNO.as_ptr()
}

fn compare_wcsicmp(left: *const u16, right: *const u16) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    let mut index = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE diakhiri `0u16`.
        let (a, b) = unsafe { (left.add(index).read(), right.add(index).read()) };
        let la = if (0x0041..=0x005A).contains(&a) {
            a + 0x20
        } else {
            a
        };
        let lb = if (0x0041..=0x005A).contains(&b) {
            b + 0x20
        } else {
            b
        };
        if la != lb || a == 0 || b == 0 {
            return i32::from(la) - i32::from(lb);
        }
        index = index.saturating_add(1);
    }
}

extern "win64" fn msvcrt_wcsicmp(left: *const u16, right: *const u16) -> i32 {
    let result = compare_wcsicmp(left, right);
    trace_named_call(
        "msvcrt.dll",
        "_wcsicmp",
        u64::from_ne_bytes(i64::from(result).to_ne_bytes()),
    );
    result
}

extern "win64" fn msvcrt_abort() -> ! {
    trace_named_call("msvcrt.dll", "abort", 134);
    crate::syscall::sys_exit_group(134)
}

/// handler_address - Mengembalikan `VirtualAddress` handler `msvcrt.dll` untuk `id`.
///
/// # Parameters
/// - `id`: Varian `SymbolId` milik `msvcrt.dll`.
///
/// # Returns
/// `Some(VirtualAddress)` bila `id` merupakan fungsi `msvcrt.dll`.
///
/// # Context
/// Dipakai oleh `BuiltinModuleRegistry` dan `win64_api::handler_address`.
pub fn handler_address(id: SymbolId) -> Option<VirtualAddress> {
    let raw = match id {
        SymbolId::MsvcrtMalloc => (msvcrt_malloc as *const ()).addr(),
        SymbolId::MsvcrtCalloc => (msvcrt_calloc as *const ()).addr(),
        SymbolId::MsvcrtRealloc => (msvcrt_realloc as *const ()).addr(),
        SymbolId::MsvcrtFree => (msvcrt_free as *const ()).addr(),
        SymbolId::MsvcrtAlignedMalloc => (msvcrt_aligned_malloc as *const ()).addr(),
        SymbolId::MsvcrtAlignedFree => (msvcrt_aligned_free as *const ()).addr(),
        SymbolId::MsvcrtFopen => (msvcrt_fopen as *const ()).addr(),
        SymbolId::MsvcrtWfopen => (msvcrt_wfopen as *const ()).addr(),
        SymbolId::MsvcrtFread => (msvcrt_fread as *const ()).addr(),
        SymbolId::MsvcrtFwrite => (msvcrt_fwrite as *const ()).addr(),
        SymbolId::MsvcrtFflush => (msvcrt_fflush as *const ()).addr(),
        SymbolId::MsvcrtFclose => (msvcrt_fclose as *const ()).addr(),
        SymbolId::MsvcrtFstat64 => (msvcrt_fstat64 as *const ()).addr(),
        SymbolId::MsvcrtInitterm => (msvcrt_initterm as *const ()).addr(),
        SymbolId::MsvcrtLock => (msvcrt_lock as *const ()).addr(),
        SymbolId::MsvcrtUnlock => (msvcrt_unlock as *const ()).addr(),
        SymbolId::MsvcrtErrno => (msvcrt_errno as *const ()).addr(),
        SymbolId::MsvcrtWcsicmp => (msvcrt_wcsicmp as *const ()).addr(),
        SymbolId::MsvcrtAbort => (msvcrt_abort as *const ()).addr(),
        _ => return None,
    };
    u64::try_from(raw).ok().map(VirtualAddress::new)
}

/// resolve_msvcrt_symbol - Callback `BuiltinModuleRegistry` untuk `msvcrt.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika tersedia pada subset `msvcrt.dll` Wave 1A.
///
/// # Context
/// Dipakai oleh `ModuleLoader` untuk resolusi impor `msvcrt.dll` dan `GetProcAddress`.
pub fn resolve_msvcrt_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let id = SymbolRegistry::wave_one_a().resolve("msvcrt.dll", name)?;
    handler_address(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msvcrt_wcsicmp_compares_ascii_case_insensitively() {
        let a: [u16; 6] = [b'H'.into(), b'e'.into(), b'L'.into(), b'l'.into(), b'o'.into(), 0];
        let b: [u16; 6] = [b'h'.into(), b'E'.into(), b'l'.into(), b'L'.into(), b'O'.into(), 0];
        let c: [u16; 6] = [b'w'.into(), b'o'.into(), b'r'.into(), b'l'.into(), b'd'.into(), 0];
        assert_eq!(compare_wcsicmp(a.as_ptr(), b.as_ptr()), 0);
        assert!(compare_wcsicmp(a.as_ptr(), c.as_ptr()) < 0);
    }

    #[test]
    fn msvcrt_aligned_malloc_rejects_zero_and_non_power_of_two_alignment() {
        set_crt_errno(0);
        assert!(msvcrt_aligned_malloc(64, 0).is_null());
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), CRT_EINVAL);
        set_crt_errno(0);
        assert!(msvcrt_aligned_malloc(64, 48).is_null());
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), CRT_EINVAL);
    }

    #[test]
    fn msvcrt_aligned_malloc_and_free_honors_sixty_four_byte_alignment() {
        let ntsync = match crate::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let ctx = match crate::thread_context::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("expected ThreadContext: {err:?}"),
        };
        let trap = match crate::trap_thunk::TrapTable::build(
            SmallVec::new(),
            crate::win64_api::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::module_loader::ModuleLoader::new(
            crate::filesystem::HostFilesystem::new(b"/tmp"),
            crate::win64_api::common_trap_stub_address(),
        );
        let state = crate::win64_api::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let _ = ctx;
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let ptr = msvcrt_aligned_malloc(128, 64);
        assert!(!ptr.is_null());
        assert_eq!(ptr.addr() % 64, 0);
        msvcrt_aligned_free(ptr);
    }
}
