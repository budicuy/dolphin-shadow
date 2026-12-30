// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi 19 handler `extern "win64"` subset `msvcrt.dll` Wave 1A (pure Rust `no_std`).

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::net_crypto::crt_helpers::{
    ascii_to_lower_u16, ascii_to_upper_u16, is_wctype_match, ldexp_f64, parse_u64_base,
};
use windows_runtime::core::nt_types::{FileAccessMode, FileCreationDisposition};
use windows_runtime::symbols::{SymbolId, SymbolRegistry};
use windows_runtime::core::unicode::utf16le_to_utf8;

use crate::platform::syscall::{
    FileDescriptor, SEEK_CUR, SEEK_END, SEEK_SET, sys_close, sys_fstat_size, sys_fsync, sys_lseek,
    sys_read, sys_write,
};
use crate::win64_api::{trace_named_call, with_active_runtime};

const CRT_ENOENT: i32 = 2;
const CRT_EBADF: i32 = 9;
const CRT_ENOMEM: i32 = 12;
const CRT_EINVAL: i32 = 22;
const S_IFREG: u16 = 0x8000;

/// Storage statis `errno` CRT agar pointer dari `_errno()` tidak pernah alias dengan `&mut RuntimeState`.
static CRT_ERRNO: AtomicI32 = AtomicI32::new(0);

pub(crate) fn set_crt_errno(code: i32) {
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

const ALIGNED_CRT_MAGIC: u64 = 0x414C_4947_4E45_4431;

/// CrtFile - State stream `FILE*` minimal pada host (48 byte selaras ukuran `_iobuf` Windows x64).
#[repr(C)]
pub struct CrtFile {
    /// File descriptor Linux yang dimiliki stream ini (`0x00`).
    pub fd: FileDescriptor,
    /// Penanda status terbuka (`true` bila masih aktif).
    pub open: bool,
    /// Slot pushback byte untuk `ungetc` (`-1` bila kosong).
    pub pushback: i32,
    /// Slot pushback wide char untuk `ungetwc` (`-1` bila kosong).
    pub pushback_w: i32,
    /// Padding penyelarasan hingga 48 byte sesuai `sizeof(FILE)` x64.
    pub reserved: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<CrtFile>() == 48);

static mut STANDARD_IOB: [CrtFile; 3] = [
    CrtFile {
        fd: FileDescriptor::STANDARD_INPUT,
        open: true,
        pushback: -1,
        pushback_w: -1,
        reserved: [0; 32],
    },
    CrtFile {
        fd: FileDescriptor::STANDARD_OUTPUT,
        open: true,
        pushback: -1,
        pushback_w: -1,
        reserved: [0; 32],
    },
    CrtFile {
        fd: FileDescriptor::STANDARD_ERROR,
        open: true,
        pushback: -1,
        pushback_w: -1,
        reserved: [0; 32],
    },
];

const C_WIDE_DOT: [u16; 2] = [b'.' as u16, 0];
const C_WIDE_EMPTY: [u16; 1] = [0];
const CHAR_MAX: i8 = 127;

/// CrtLconv - Layout lengkap `struct lconv` `msvcrt.dll` Windows x64 (`152` byte fixed-width).
#[repr(C)]
pub struct CrtLconv {
    /// Pemisah desimal (`"."`).
    pub decimal_point: *const u8,
    /// Pemisah ribuan (`""`).
    pub thousands_sep: *const u8,
    /// Aturan grouping (`""`).
    pub grouping: *const u8,
    /// Simbol mata uang internasional (`""`).
    pub int_curr_symbol: *const u8,
    /// Simbol mata uang lokal (`""`).
    pub currency_symbol: *const u8,
    /// Pemisah desimal mata uang (`""`).
    pub mon_decimal_point: *const u8,
    /// Pemisah ribuan mata uang (`""`).
    pub mon_thousands_sep: *const u8,
    /// Grouping mata uang (`""`).
    pub mon_grouping: *const u8,
    /// Tanda positif (`""`).
    pub positive_sign: *const u8,
    /// Tanda negatif (`""`).
    pub negative_sign: *const u8,
    /// Digit pecahan internasional (`CHAR_MAX`).
    pub int_frac_digits: i8,
    /// Digit pecahan lokal (`CHAR_MAX`).
    pub frac_digits: i8,
    /// Posisi simbol positif (`CHAR_MAX`).
    pub p_cs_precedes: i8,
    /// Pemisahan spasi positif (`CHAR_MAX`).
    pub p_sep_by_space: i8,
    /// Posisi simbol negatif (`CHAR_MAX`).
    pub n_cs_precedes: i8,
    /// Pemisahan spasi negatif (`CHAR_MAX`).
    pub n_sep_by_space: i8,
    /// Posisi tanda positif (`CHAR_MAX`).
    pub p_sign_posn: i8,
    /// Posisi tanda negatif (`CHAR_MAX`).
    pub n_sign_posn: i8,
    /// Pemisah desimal UTF-16LE (`L"."`).
    pub w_decimal_point: *const u16,
    /// Pemisah ribuan UTF-16LE (`L""`).
    pub w_thousands_sep: *const u16,
    /// Simbol mata uang internasional UTF-16LE (`L""`).
    pub w_int_curr_symbol: *const u16,
    /// Simbol mata uang lokal UTF-16LE (`L""`).
    pub w_currency_symbol: *const u16,
    /// Pemisah desimal mata uang UTF-16LE (`L""`).
    pub w_mon_decimal_point: *const u16,
    /// Pemisah ribuan mata uang UTF-16LE (`L""`).
    pub w_mon_thousands_sep: *const u16,
    /// Tanda positif UTF-16LE (`L""`).
    pub w_positive_sign: *const u16,
    /// Tanda negatif UTF-16LE (`L""`).
    pub w_negative_sign: *const u16,
}

const _: () = assert!(core::mem::size_of::<CrtLconv>() == 152);
const _: () = assert!(core::mem::offset_of!(CrtLconv, int_frac_digits) == 0x50);
const _: () = assert!(core::mem::offset_of!(CrtLconv, w_decimal_point) == 0x58);

// SAFETY: Seluruh pointer di `C_LOCALE_LCONV` menunjuk literal `'static` immutable.
unsafe impl Sync for CrtLconv {}

static C_LOCALE_LCONV: CrtLconv = CrtLconv {
    decimal_point: c".".as_ptr().cast::<u8>(),
    thousands_sep: c"".as_ptr().cast::<u8>(),
    grouping: c"".as_ptr().cast::<u8>(),
    int_curr_symbol: c"".as_ptr().cast::<u8>(),
    currency_symbol: c"".as_ptr().cast::<u8>(),
    mon_decimal_point: c"".as_ptr().cast::<u8>(),
    mon_thousands_sep: c"".as_ptr().cast::<u8>(),
    mon_grouping: c"".as_ptr().cast::<u8>(),
    positive_sign: c"".as_ptr().cast::<u8>(),
    negative_sign: c"".as_ptr().cast::<u8>(),
    int_frac_digits: CHAR_MAX,
    frac_digits: CHAR_MAX,
    p_cs_precedes: CHAR_MAX,
    p_sep_by_space: CHAR_MAX,
    n_cs_precedes: CHAR_MAX,
    n_sep_by_space: CHAR_MAX,
    p_sign_posn: CHAR_MAX,
    n_sign_posn: CHAR_MAX,
    w_decimal_point: C_WIDE_DOT.as_ptr(),
    w_thousands_sep: C_WIDE_EMPTY.as_ptr(),
    w_int_curr_symbol: C_WIDE_EMPTY.as_ptr(),
    w_currency_symbol: C_WIDE_EMPTY.as_ptr(),
    w_mon_decimal_point: C_WIDE_EMPTY.as_ptr(),
    w_mon_thousands_sep: C_WIDE_EMPTY.as_ptr(),
    w_positive_sign: C_WIDE_EMPTY.as_ptr(),
    w_negative_sign: C_WIDE_EMPTY.as_ptr(),
};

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
    if align <= 16 {
        let ptr = crate::win64_api::active_heap_alloc(actual_size, zeroed);
        if ptr.is_null() {
            set_crt_errno(CRT_ENOMEM);
        }
        return ptr;
    }
    let Some(total) = actual_size
        .checked_add(align)
        .and_then(|v| v.checked_add(16))
    else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let base = crate::win64_api::active_heap_alloc(total, zeroed);
    if base.is_null() {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    }
    let base_addr = base.addr();
    let Some(aligned_addr) = base_addr
        .checked_add(16)
        .and_then(|v| v.checked_add(align - 1))
        .map(|v| v & !(align - 1))
    else {
        // SAFETY: `base` baru dialokasikan dari `active_heap_alloc`.
        let _ = unsafe { crate::win64_api::active_heap_free(base) };
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let offset = aligned_addr.saturating_sub(base_addr);
    // SAFETY: `offset >= 16` dan `offset + actual_size <= total`, sehingga 16 byte tepat sebelum
    // `aligned` berada di dalam blok `base` yang baru dialokasikan.
    unsafe {
        let aligned = base.add(offset);
        let hdr = aligned.sub(16).cast::<u64>();
        hdr.write(ALIGNED_CRT_MAGIC);
        hdr.add(1).write(u64::try_from(base_addr).unwrap_or(0));
        aligned
    }
}

fn free_crt_bytes(mem: *mut u8) {
    if mem.is_null() {
        return;
    }
    // SAFETY: Blok hasil `_aligned_malloc` (> 16B) maupun `active_heap_alloc` selalu memiliki
    // header 16 byte valid tepat sebelum `mem` (`ALIGNED_CRT_MAGIC` atau `SlabHeader`/`LargeHeader`).
    let magic = unsafe { mem.sub(16).cast::<u64>().read() };
    if magic == ALIGNED_CRT_MAGIC {
        // SAFETY: Header aligned menyimpan pointer `base` asli di `mem - 8`.
        unsafe {
            let hdr = mem.sub(16).cast::<u64>();
            let orig_addr = usize::try_from(hdr.add(1).read()).unwrap_or(0);
            hdr.write(0);
            let orig_ptr = core::ptr::with_exposed_provenance_mut::<u8>(orig_addr);
            let _ = crate::win64_api::active_heap_free(orig_ptr);
        }
        return;
    }
    // SAFETY: `mem` dialokasikan langsung melalui `active_heap_alloc` (`align <= 16`).
    let _ = unsafe { crate::win64_api::active_heap_free(mem) };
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
            typed.as_ptr().write(CrtFile {
                fd,
                open: true,
                pushback: -1,
                pushback_w: -1,
                reserved: [0; 32],
            });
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
    // SAFETY: `mem` non-null dan berasal dari `malloc`/`calloc`/`realloc` (`active_heap_alloc`).
    let ptr = unsafe { crate::win64_api::active_heap_realloc(mem, new_size, false) };
    if ptr.is_null() {
        set_crt_errno(CRT_ENOMEM);
    }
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
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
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
    let pushed = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if file.pushback >= 0 {
            let b = file.pushback;
            file.pushback = -1;
            Some(b)
        } else {
            None
        }
    })
    .flatten();
    if let Some(b) = pushed {
        slice[0] = u8::try_from(b & 0xFF).unwrap_or(0);
        read_total = 1;
    }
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
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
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
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    if is_standard_iob(stream).is_some() {
        trace_named_call("msvcrt.dll", "fflush", 0);
        return 0;
    }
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

pub(crate) extern "win64" fn msvcrt_abort() -> ! {
    trace_named_call("msvcrt.dll", "abort", 134);
    if crate::win64_api::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win64_api::StackFmtBuf(&mut msg),
            format_args!("[ABORT pid={pid}] msvcrt!abort() (134)\n"),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, &msg);
        // SAFETY: Membaca `ThreadContext` thread aktif hanya untuk dump diagnostik sebelum `exit_group`.
        if let Some(ctx) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
        {
            // SAFETY: Eksklusif pada thread yang sedang abort.
            unsafe { (*ctx).dump_call_ring_to_stderr() };
        }
    }
    crate::platform::syscall::sys_exit_group(134)
}

/// # Safety
/// `stream` tidak boleh null dan tidak boleh digunakan bersamaan dari luar kontrak CRT.
fn is_standard_iob(stream: *mut CrtFile) -> Option<usize> {
    let base = core::ptr::addr_of!(STANDARD_IOB).addr();
    let target = stream.addr();
    let stride = core::mem::size_of::<CrtFile>();
    let delta = target.checked_sub(base)?;
    if delta.is_multiple_of(stride) {
        let idx = delta / stride;
        if idx < 3 {
            return Some(idx);
        }
    }
    None
}

fn alloc_crt_file_for_fd(fd: FileDescriptor) -> *mut CrtFile {
    with_active_runtime(|state| {
        let layout = Layout::new::<CrtFile>();
        // SAFETY: `MmapAllocator` mengembalikan blok valid untuk `Layout::new::<CrtFile>()`.
        let raw = unsafe { state.allocator.alloc(layout) };
        let nn = NonNull::new(raw)?;
        let typed = nn.cast::<CrtFile>();
        // SAFETY: `typed` unik dan berukuran tepat `size_of::<CrtFile>()`.
        unsafe {
            typed.as_ptr().write(CrtFile {
                fd,
                open: true,
                pushback: -1,
                pushback_w: -1,
                reserved: [0; 32],
            });
        }
        state.crt_files.push(typed);
        Some(typed.as_ptr())
    })
    .flatten()
    .unwrap_or(core::ptr::null_mut())
}

pub(crate) fn lookup_open_crt_fd_any(stream: *mut CrtFile) -> Option<FileDescriptor> {
    if let Some(idx) = is_standard_iob(stream) {
        return match idx {
            0 => Some(FileDescriptor::STANDARD_INPUT),
            1 => Some(FileDescriptor::STANDARD_OUTPUT),
            _ => Some(FileDescriptor::STANDARD_ERROR),
        };
    }
    lookup_open_crt_fd(stream)
}

extern "win64" fn msvcrt_lc_codepage_func() -> u32 {
    trace_named_call("msvcrt.dll", "___lc_codepage_func", 65001);
    65001
}

extern "win64" fn msvcrt_mb_cur_max_func() -> i32 {
    trace_named_call("msvcrt.dll", "___mb_cur_max_func", 1);
    1
}

pub(crate) extern "win64" fn msvcrt_iob_func() -> *mut CrtFile {
    let ptr = core::ptr::addr_of_mut!(STANDARD_IOB).cast::<CrtFile>();
    trace_named_call(
        "msvcrt.dll",
        "__iob_func",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn msvcrt_setusermatherr(_handler: *const u8) {
    trace_named_call("msvcrt.dll", "__setusermatherr", 0);
}

extern "win64" fn msvcrt_amsg_exit(code: i32) -> ! {
    trace_named_call(
        "msvcrt.dll",
        "_amsg_exit",
        u64::from_ne_bytes(i64::from(code).to_ne_bytes()),
    );
    if crate::win64_api::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win64_api::StackFmtBuf(&mut msg),
            format_args!("[ABORT pid={pid}] msvcrt!_amsg_exit({code})\n"),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, &msg);
        // SAFETY: Membaca `ThreadContext` thread aktif hanya untuk dump diagnostik sebelum `exit_group`.
        if let Some(ctx) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
        {
            // SAFETY: Eksklusif pada thread yang sedang abort.
            unsafe { (*ctx).dump_call_ring_to_stderr() };
        }
    }
    crate::platform::syscall::sys_exit_group(if code == 0 { 3 } else { code })
}

extern "win64" fn msvcrt_fdopen(fd_raw: i32, _mode: *const u8) -> *mut CrtFile {
    if fd_raw < 0 {
        set_crt_errno(CRT_EBADF);
        return core::ptr::null_mut();
    }
    let ptr = alloc_crt_file_for_fd(FileDescriptor::from_raw(fd_raw));
    trace_named_call(
        "msvcrt.dll",
        "_fdopen",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

extern "win64" fn msvcrt_filelengthi64(fd_raw: i32) -> i64 {
    if fd_raw < 0 {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let result = match sys_fstat_size(FileDescriptor::from_raw(fd_raw)) {
        Ok(sz) => i64::try_from(sz).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_filelengthi64",
        u64::from_ne_bytes(result.to_ne_bytes()),
    );
    result
}

extern "win64" fn msvcrt_fileno(stream: *mut CrtFile) -> i32 {
    if stream.is_null() {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let fd_val = lookup_open_crt_fd_any(stream)
        .map(FileDescriptor::as_raw)
        .unwrap_or(-1);
    if fd_val < 0 {
        set_crt_errno(CRT_EBADF);
    }
    trace_named_call(
        "msvcrt.dll",
        "_fileno",
        u64::from_ne_bytes(i64::from(fd_val).to_ne_bytes()),
    );
    fd_val
}

extern "win64" fn msvcrt_get_osfhandle(fd_raw: i32) -> i64 {
    let val = if fd_raw < 0 {
        set_crt_errno(CRT_EBADF);
        -1
    } else {
        i64::from(fd_raw)
    };
    trace_named_call(
        "msvcrt.dll",
        "_get_osfhandle",
        u64::from_ne_bytes(val.to_ne_bytes()),
    );
    val
}

extern "win64" fn msvcrt_lseeki64(fd_raw: i32, offset: i64, origin: i32) -> i64 {
    if fd_raw < 0 {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let whence = match origin {
        0 => SEEK_SET,
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => {
            set_crt_errno(CRT_EINVAL);
            return -1;
        }
    };
    let pos = match sys_lseek(FileDescriptor::from_raw(fd_raw), offset, whence) {
        Ok(p) => i64::try_from(p).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_lseeki64",
        u64::from_ne_bytes(pos.to_ne_bytes()),
    );
    pos
}

extern "win64" fn msvcrt_read(fd_raw: i32, buf: *mut u8, count: u32) -> i32 {
    if fd_raw < 0 || (buf.is_null() && count > 0) {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    if count == 0 {
        return 0;
    }
    let Ok(len) = usize::try_from(count) else {
        return -1;
    };
    // SAFETY: Pemanggil Win64 menjamin `buf` writable sepanjang `count` byte.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let res = match sys_read(FileDescriptor::from_raw(fd_raw), slice) {
        Ok(n) => i32::try_from(n).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_read",
        u64::from_ne_bytes(i64::from(res).to_ne_bytes()),
    );
    res
}

extern "win64" fn msvcrt_write(fd_raw: i32, buf: *const u8, count: u32) -> i32 {
    if fd_raw < 0 || (buf.is_null() && count > 0) {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    if count == 0 {
        return 0;
    }
    let Ok(len) = usize::try_from(count) else {
        return -1;
    };
    // SAFETY: Pemanggil Win64 menjamin `buf` readable sepanjang `count` byte.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let res = match sys_write(FileDescriptor::from_raw(fd_raw), slice) {
        Ok(n) => i32::try_from(n).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_write",
        u64::from_ne_bytes(i64::from(res).to_ne_bytes()),
    );
    res
}

extern "win64" fn msvcrt_wfopen_s(
    out_file: *mut *mut CrtFile,
    path: *const u16,
    mode: *const u16,
) -> i32 {
    if out_file.is_null() || path.is_null() || mode.is_null() {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let opened = msvcrt_wfopen(path, mode);
    // SAFETY: `out_file` sudah dicek non-null.
    unsafe { out_file.write(opened) };
    if opened.is_null() { CRT_ENOENT } else { 0 }
}

pub(crate) fn c_str_bytes<'a>(ptr: *const u8) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Pemanggil Win64 menjamin C-string null-terminated.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Rentang `len` byte valid dan immutable.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

extern "win64" fn msvcrt_strtoui64(nptr: *const u8, endptr: *mut *const u8, base: i32) -> u64 {
    if !(base == 0 || (2..=36).contains(&base)) {
        set_crt_errno(CRT_EINVAL);
        if !endptr.is_null() {
            // SAFETY: `endptr` non-null dan writable.
            unsafe { endptr.write(nptr) };
        }
        return 0;
    }
    let Some(bytes) = c_str_bytes(nptr) else {
        if !endptr.is_null() {
            // SAFETY: `endptr` non-null dan writable.
            unsafe { endptr.write(nptr) };
        }
        return 0;
    };
    let radix = u32::try_from(base).unwrap_or(0);
    let (val, consumed, overflow) = parse_u64_base(bytes, radix);
    if overflow {
        set_crt_errno(34);
    }
    if !endptr.is_null() {
        // SAFETY: `consumed <= bytes.len()` berada di dalam string input.
        let end = unsafe { nptr.add(consumed) };
        // SAFETY: `endptr` non-null dan writable.
        unsafe { endptr.write(end) };
    }
    trace_named_call("msvcrt.dll", "_strtoui64", val);
    val
}

extern "win64" fn msvcrt_strtoul(nptr: *const u8, endptr: *mut *const u8, base: i32) -> u32 {
    if !(base == 0 || (2..=36).contains(&base)) {
        set_crt_errno(CRT_EINVAL);
        if !endptr.is_null() {
            // SAFETY: `endptr` non-null dan writable.
            unsafe { endptr.write(nptr) };
        }
        return 0;
    }
    let Some(bytes) = c_str_bytes(nptr) else {
        if !endptr.is_null() {
            // SAFETY: `endptr` non-null dan writable.
            unsafe { endptr.write(nptr) };
        }
        return 0;
    };
    let radix = u32::try_from(base).unwrap_or(0);
    let (val, consumed, overflow) = parse_u64_base(bytes, radix);
    if !endptr.is_null() {
        // SAFETY: `consumed <= bytes.len()` berada di dalam string input.
        let end = unsafe { nptr.add(consumed) };
        // SAFETY: `endptr` non-null dan writable.
        unsafe { endptr.write(end) };
    }
    // Deteksi apakah hasil 64-bit berada di rentang u32 atau merupakan negasi 32-bit (`-1`, `-2`, ...).
    let truncated = if overflow || (val > u64::from(u32::MAX) && val < (u64::MAX - u64::from(u32::MAX))) {
        set_crt_errno(34);
        u32::MAX
    } else {
        u32::try_from(val & 0xFFFF_FFFF).unwrap_or(u32::MAX)
    };
    trace_named_call("msvcrt.dll", "strtoul", u64::from(truncated));
    truncated
}

extern "win64" fn msvcrt_fputc(ch: i32, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let byte = [u8::try_from(ch & 0xFF).unwrap_or(0)];
    let rc = match sys_write(fd, &byte) {
        Ok(1) => i32::from(byte[0]),
        _ => -1,
    };
    trace_named_call(
        "msvcrt.dll",
        "fputc",
        u64::from_ne_bytes(i64::from(rc).to_ne_bytes()),
    );
    rc
}

extern "win64" fn msvcrt_putc(ch: i32, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let byte = [u8::try_from(ch & 0xFF).unwrap_or(0)];
    match sys_write(fd, &byte) {
        Ok(1) => i32::from(byte[0]),
        _ => -1,
    }
}

extern "win64" fn msvcrt_fputs(text: *const u8, stream: *mut CrtFile) -> i32 {
    let Some(bytes) = c_str_bytes(text) else {
        return -1;
    };
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let mut off = 0usize;
    while off < bytes.len() {
        match sys_write(fd, &bytes[off..]) {
            Ok(0) | Err(_) => return -1,
            Ok(n) => off = off.saturating_add(n),
        }
    }
    0
}

extern "win64" fn msvcrt_fputwc(ch: u16, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let units = [ch];
    let utf8 = utf16le_to_utf8(&units);
    if sys_write(fd, &utf8).is_ok() {
        i32::from(ch)
    } else {
        -1
    }
}

extern "win64" fn msvcrt_putwc(ch: u16, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let utf8 = utf16le_to_utf8(&[ch]);
    if sys_write(fd, &utf8).is_ok() {
        i32::from(ch)
    } else {
        -1
    }
}

extern "win64" fn msvcrt_fseek(stream: *mut CrtFile, offset: i32, origin: i32) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let whence = match origin {
        0 => SEEK_SET,
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => {
            set_crt_errno(CRT_EINVAL);
            return -1;
        }
    };
    let clear_pushback = with_active_runtime(|state| {
        if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
            // SAFETY: `entry` dimiliki oleh `state.crt_files`.
            unsafe {
                entry.as_mut().pushback = -1;
                entry.as_mut().pushback_w = -1;
            }
        }
    });
    let _ = clear_pushback;
    if sys_lseek(fd, i64::from(offset), whence).is_ok() {
        0
    } else {
        -1
    }
}

extern "win64" fn msvcrt_ftell(stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let pos = match sys_lseek(fd, 0, SEEK_CUR) {
        Ok(p) => i32::try_from(p).unwrap_or(-1),
        Err(_) => -1,
    };
    trace_named_call(
        "msvcrt.dll",
        "ftell",
        u64::from_ne_bytes(i64::from(pos).to_ne_bytes()),
    );
    pos
}

extern "win64" fn msvcrt_fgetpos(stream: *mut CrtFile, pos_out: *mut i64) -> i32 {
    if pos_out.is_null() {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    match sys_lseek(fd, 0, SEEK_CUR) {
        Ok(p) => {
            // SAFETY: `pos_out` non-null dan writable 8 byte.
            unsafe { pos_out.write(i64::try_from(p).unwrap_or(0)) };
            0
        }
        Err(_) => -1,
    }
}

extern "win64" fn msvcrt_fsetpos(stream: *mut CrtFile, pos_in: *const i64) -> i32 {
    if pos_in.is_null() {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    // SAFETY: `pos_in` non-null dan readable 8 byte.
    let target = unsafe { pos_in.read() };
    let _ = with_active_runtime(|state| {
        if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
            // SAFETY: `entry` dimiliki oleh `state.crt_files`.
            unsafe {
                entry.as_mut().pushback = -1;
                entry.as_mut().pushback_w = -1;
            }
        }
    });
    if sys_lseek(fd, target, SEEK_SET).is_ok() {
        0
    } else {
        -1
    }
}

pub(crate) extern "win64" fn msvcrt_getc(stream: *mut CrtFile) -> i32 {
    let pushed = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if file.pushback >= 0 {
            let b = file.pushback;
            file.pushback = -1;
            Some(b)
        } else {
            None
        }
    })
    .flatten();
    if let Some(b) = pushed {
        return b;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        return -1;
    };
    let mut byte = [0u8; 1];
    match sys_read(fd, &mut byte) {
        Ok(1) => i32::from(byte[0]),
        _ => -1,
    }
}

extern "win64" fn msvcrt_getwc(stream: *mut CrtFile) -> i32 {
    let pushed = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if file.pushback_w >= 0 {
            let w = file.pushback_w;
            file.pushback_w = -1;
            Some(w)
        } else {
            None
        }
    })
    .flatten();
    if let Some(w) = pushed {
        return w;
    }
    msvcrt_getc(stream)
}

extern "win64" fn msvcrt_ungetc(ch: i32, stream: *mut CrtFile) -> i32 {
    if ch < 0 || stream.is_null() {
        return -1;
    }
    let byte = ch & 0xFF;
    let stored = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        unsafe { entry.as_mut().pushback = byte };
        Some(byte)
    })
    .flatten();
    stored.unwrap_or(-1)
}

extern "win64" fn msvcrt_ungetwc(ch: i32, stream: *mut CrtFile) -> i32 {
    if ch < 0 || stream.is_null() {
        return -1;
    }
    let val = ch & 0xFFFF;
    let stored = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        unsafe { entry.as_mut().pushback_w = val };
        Some(val)
    })
    .flatten();
    stored.unwrap_or(-1)
}

extern "win64" fn msvcrt_setvbuf(
    _stream: *mut CrtFile,
    _buf: *mut u8,
    _mode: i32,
    _size: u64,
) -> i32 {
    0
}

fn write_all_fd(fd: FileDescriptor, bytes: &[u8]) -> bool {
    let mut off = 0usize;
    while off < bytes.len() {
        match sys_write(fd, &bytes[off..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => off = off.saturating_add(n),
        }
    }
    true
}

struct FmtBytes(SmallVec<[u8; 256]>);

impl core::fmt::Write for FmtBytes {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// count_format_args - Menghitung jumlah slot argumen variadik (maks 16) yang dikonsumsi `fmt`.
///
/// # Parameters
/// - `fmt`: Byte format string gaya `printf` minimal.
///
/// # Returns
/// Jumlah slot argumen `u64` yang aman dibaca dari `va_list` (`0..=16`).
///
/// # Context
/// Mencegah over-read 128 byte ke luar `va_list` ketika format memiliki sedikit/nol specifier.
pub(crate) fn count_format_args(fmt: &[u8]) -> usize {
    let mut i = 0usize;
    let mut count = 0usize;
    while i < fmt.len() && count < 16 {
        if fmt[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            break;
        }
        if fmt[i] == b'%' {
            i += 1;
            continue;
        }
        while i < fmt.len() && fmt[i] == b'l' {
            i += 1;
        }
        if i >= fmt.len() {
            break;
        }
        i += 1;
        count += 1;
    }
    count
}

pub(crate) fn format_minimal_bytes(fmt: &[u8], args: &[u64]) -> SmallVec<[u8; 256]> {
    let mut out = FmtBytes(SmallVec::<[u8; 256]>::new());
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.0.push(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            break;
        }
        if fmt[i] == b'%' {
            out.0.push(b'%');
            i += 1;
            continue;
        }
        let mut is_long_long = false;
        while i < fmt.len() && fmt[i] == b'l' {
            is_long_long = true;
            i += 1;
        }
        if i >= fmt.len() {
            break;
        }
        let spec = fmt[i];
        i += 1;
        let raw_arg = args.get(arg_idx).copied().unwrap_or(0);
        arg_idx = arg_idx.saturating_add(1);
        match spec {
            b's' => {
                let ptr = core::ptr::with_exposed_provenance::<u8>(
                    usize::try_from(raw_arg).unwrap_or(0),
                );
                if let Some(s) = c_str_bytes(ptr) {
                    out.0.extend_from_slice(s);
                } else {
                    out.0.extend_from_slice(b"(null)");
                }
            }
            b'S' => {
                let ptr = core::ptr::with_exposed_provenance::<u16>(
                    usize::try_from(raw_arg).unwrap_or(0),
                );
                if let Some(s) = read_wide_c_str(ptr) {
                    out.0.extend_from_slice(&s);
                } else {
                    out.0.extend_from_slice(b"(null)");
                }
            }
            b'c' => {
                out.0.push(u8::try_from(raw_arg & 0xFF).unwrap_or(0));
            }
            b'd' | b'i' => {
                let signed = if is_long_long {
                    i64::from_ne_bytes(raw_arg.to_ne_bytes())
                } else {
                    i64::from(i32::from_ne_bytes(
                        u32::try_from(raw_arg & 0xFFFF_FFFF)
                            .unwrap_or(0)
                            .to_ne_bytes(),
                    ))
                };
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{signed}"));
            }
            b'u' => {
                let val = if is_long_long {
                    raw_arg
                } else {
                    raw_arg & 0xFFFF_FFFF
                };
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{val}"));
            }
            b'x' => {
                let val = if is_long_long {
                    raw_arg
                } else {
                    raw_arg & 0xFFFF_FFFF
                };
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{val:x}"));
            }
            b'X' => {
                let val = if is_long_long {
                    raw_arg
                } else {
                    raw_arg & 0xFFFF_FFFF
                };
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{val:X}"));
            }
            b'p' => {
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("0x{raw_arg:x}"));
            }
            _ => {
                out.0.push(b'%');
                out.0.push(spec);
            }
        }
    }
    out.0
}

pub(crate) extern "win64" fn msvcrt_vfprintf(
    stream: *mut CrtFile,
    format: *const u8,
    va_list: *const u64,
) -> i32 {
    let Some(fmt_bytes) = c_str_bytes(format) else {
        return -1;
    };
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        return -1;
    };
    let needed = count_format_args(fmt_bytes);
    let mut args = [0u64; 16];
    if !va_list.is_null() {
        for (idx, dst) in args.iter_mut().take(needed).enumerate() {
            // SAFETY: Pemanggil Win64 menyediakan minimal `needed` slot argumen variadik 8-byte.
            *dst = unsafe { va_list.add(idx).read() };
        }
    }
    let formatted = format_minimal_bytes(fmt_bytes, &args[..needed]);
    if !write_all_fd(fd, &formatted) {
        return -1;
    }
    i32::try_from(formatted.len()).unwrap_or(0)
}

extern "win64" fn msvcrt_fwprintf(
    stream: *mut CrtFile,
    format: *const u16,
    a0: u64,
    a1: u64,
) -> i32 {
    let Some(fmt_utf8) = read_wide_c_str(format) else {
        return -1;
    };
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        return -1;
    };
    let formatted = format_minimal_bytes(&fmt_utf8, &[a0, a1]);
    if !write_all_fd(fd, &formatted) {
        return -1;
    }
    let ok_str = core::str::from_utf8(&formatted).unwrap_or("");
    let wide_count = ok_str.encode_utf16().count();
    i32::try_from(wide_count).unwrap_or(0)
}

extern "win64" fn msvcrt_getenv(_name: *const u8) -> *const u8 {
    trace_named_call("msvcrt.dll", "getenv", 0);
    core::ptr::null()
}

extern "win64" fn msvcrt_iswctype(ch: u16, desc: u16) -> i32 {
    i32::from(is_wctype_match(ch, desc))
}

extern "win64" fn msvcrt_ldexp(value: f64, exp: i32) -> f64 {
    ldexp_f64(value, exp)
}

extern "win64" fn msvcrt_localeconv() -> *const CrtLconv {
    core::ptr::addr_of!(C_LOCALE_LCONV)
}

extern "win64" fn msvcrt_setlocale(_category: i32, _locale: *const u8) -> *const u8 {
    c"C".as_ptr().cast::<u8>()
}

pub(crate) extern "win64" fn msvcrt_memchr(ptr: *const u8, value: i32, num: u64) -> *const u8 {
    if ptr.is_null() {
        return core::ptr::null();
    }
    let target = u8::try_from(value & 0xFF).unwrap_or(0);
    let len = usize::try_from(num).unwrap_or(0);
    // SAFETY: Pemanggil menjamin `ptr` readable sepanjang `len` byte.
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    match slice.iter().position(|&b| b == target) {
        // SAFETY: `pos < len` berada di dalam slice sumber.
        Some(pos) => unsafe { ptr.add(pos) },
        None => core::ptr::null(),
    }
}

pub(crate) extern "win64" fn msvcrt_memcmp(left: *const u8, right: *const u8, num: u64) -> i32 {
    if left.is_null() || right.is_null() || num == 0 {
        return 0;
    }
    let len = usize::try_from(num).unwrap_or(0);
    // SAFETY: Pemanggil menjamin kedua buffer readable sepanjang `len` byte.
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts(left, len),
            core::slice::from_raw_parts(right, len),
        )
    };
    for idx in 0..len {
        if a[idx] != b[idx] {
            return i32::from(a[idx]) - i32::from(b[idx]);
        }
    }
    0
}

pub(crate) extern "win64" fn msvcrt_memcpy(dst: *mut u8, src: *const u8, num: u64) -> *mut u8 {
    if dst.is_null() || src.is_null() || num == 0 {
        return dst;
    }
    let len = usize::try_from(num).unwrap_or(0);
    // SAFETY: Kontrak `memcpy` menjamin sumber/tujuan tidak tumpang tindih sepanjang `len` byte.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
    dst
}

pub(crate) extern "win64" fn msvcrt_memmove(dst: *mut u8, src: *const u8, num: u64) -> *mut u8 {
    if dst.is_null() || src.is_null() || num == 0 {
        return dst;
    }
    let len = usize::try_from(num).unwrap_or(0);
    // SAFETY: `core::ptr::copy` aman untuk rentang sumber dan tujuan yang saling tumpang tindih.
    unsafe { core::ptr::copy(src, dst, len) };
    dst
}

pub(crate) extern "win64" fn msvcrt_memset(dst: *mut u8, value: i32, num: u64) -> *mut u8 {
    if dst.is_null() || num == 0 {
        return dst;
    }
    let byte = u8::try_from(value & 0xFF).unwrap_or(0);
    let len = usize::try_from(num).unwrap_or(0);
    // SAFETY: Pemanggil menjamin `dst` writable sepanjang `len` byte.
    unsafe { core::ptr::write_bytes(dst, byte, len) };
    dst
}

extern "win64" fn msvcrt_strchr(text: *const u8, ch: i32) -> *const u8 {
    if text.is_null() {
        return core::ptr::null();
    }
    let target = u8::try_from(ch & 0xFF).unwrap_or(0);
    let mut idx = 0usize;
    loop {
        // SAFETY: String C berakhir nol.
        let b = unsafe { text.add(idx).read() };
        if b == target {
            // SAFETY: `idx` masih berada di dalam string input.
            return unsafe { text.add(idx) };
        }
        if b == 0 {
            return core::ptr::null();
        }
        idx = idx.saturating_add(1);
    }
}

extern "win64" fn msvcrt_strcmp(left: *const u8, right: *const u8) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua string C berakhir nol.
        let (a, b) = unsafe { (left.add(idx).read(), right.add(idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

extern "win64" fn msvcrt_strcoll(left: *const u8, right: *const u8) -> i32 {
    msvcrt_strcmp(left, right)
}

extern "win64" fn msvcrt_strerror(errnum: i32) -> *const u8 {
    match errnum {
        0 => c"No error".as_ptr().cast::<u8>(),
        CRT_ENOENT => c"No such file or directory".as_ptr().cast::<u8>(),
        CRT_EBADF => c"Bad file descriptor".as_ptr().cast::<u8>(),
        CRT_ENOMEM => c"Not enough memory".as_ptr().cast::<u8>(),
        CRT_EINVAL => c"Invalid argument".as_ptr().cast::<u8>(),
        _ => c"Unknown error".as_ptr().cast::<u8>(),
    }
}

extern "win64" fn msvcrt_strftime(
    buf: *mut u8,
    max_size: u64,
    _fmt: *const u8,
    _tm: *const u8,
) -> u64 {
    if !buf.is_null() && max_size > 0 {
        // SAFETY: `buf` writable minimal 1 byte.
        unsafe { buf.write(0) };
    }
    0
}

extern "win64" fn msvcrt_strlen(text: *const u8) -> u64 {
    if text.is_null() {
        return 0;
    }
    let mut len = 0usize;
    // SAFETY: String C berakhir nol.
    while unsafe { text.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    u64::try_from(len).unwrap_or(0)
}

extern "win64" fn msvcrt_strncmp(left: *const u8, right: *const u8, count: u64) -> i32 {
    if left.is_null() || right.is_null() || count == 0 {
        return 0;
    }
    let max_len = usize::try_from(count).unwrap_or(0);
    for idx in 0..max_len {
        // SAFETY: Kedua string valid hingga `max_len` atau byte nol pertama.
        let (a, b) = unsafe { (left.add(idx).read(), right.add(idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
    }
    0
}

extern "win64" fn msvcrt_strncpy(dst: *mut u8, src: *const u8, count: u64) -> *mut u8 {
    if dst.is_null() || src.is_null() || count == 0 {
        return dst;
    }
    let max_len = usize::try_from(count).unwrap_or(0);
    let mut ended = false;
    for idx in 0..max_len {
        let b = if ended {
            0
        } else {
            // SAFETY: `src` valid hingga null terminator.
            let ch = unsafe { src.add(idx).read() };
            if ch == 0 {
                ended = true;
            }
            ch
        };
        // SAFETY: `dst` writable sepanjang `max_len` byte.
        unsafe { dst.add(idx).write(b) };
    }
    dst
}

extern "win64" fn msvcrt_strxfrm(dst: *mut u8, src: *const u8, count: u64) -> u64 {
    let len = msvcrt_strlen(src);
    if !dst.is_null() && count > 0 {
        let copy = count.min(len.saturating_add(1));
        msvcrt_strncpy(dst, src, copy);
    }
    len
}

extern "win64" fn msvcrt_towlower(ch: u16) -> u16 {
    ascii_to_lower_u16(ch)
}

extern "win64" fn msvcrt_towupper(ch: u16) -> u16 {
    ascii_to_upper_u16(ch)
}

extern "win64" fn msvcrt_wcscmp(left: *const u16, right: *const u16) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua wide string berakhir `0u16`.
        let (a, b) = unsafe { (left.add(idx).read(), right.add(idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

extern "win64" fn msvcrt_wcscoll(left: *const u16, right: *const u16) -> i32 {
    msvcrt_wcscmp(left, right)
}

extern "win64" fn msvcrt_wcsftime(
    buf: *mut u16,
    max_size: u64,
    _fmt: *const u16,
    _tm: *const u8,
) -> u64 {
    if !buf.is_null() && max_size > 0 {
        // SAFETY: `buf` writable minimal 1 code unit.
        unsafe { buf.write(0) };
    }
    0
}

extern "win64" fn msvcrt_wcslen(text: *const u16) -> u64 {
    if text.is_null() {
        return 0;
    }
    let mut len = 0usize;
    // SAFETY: Wide string berakhir `0u16`.
    while unsafe { text.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    u64::try_from(len).unwrap_or(0)
}

extern "win64" fn msvcrt_wcsxfrm(dst: *mut u16, src: *const u16, count: u64) -> u64 {
    let len = msvcrt_wcslen(src);
    if !dst.is_null() && count > 0 {
        let max_len = usize::try_from(count).unwrap_or(0);
        let mut ended = false;
        for idx in 0..max_len {
            let ch = if ended {
                0
            } else {
                // SAFETY: `src` valid hingga `0u16`.
                let c = unsafe { src.add(idx).read() };
                if c == 0 {
                    ended = true;
                }
                c
            };
            // SAFETY: `dst` writable sepanjang `max_len` code unit.
            unsafe { dst.add(idx).write(ch) };
        }
    }
    len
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
        SymbolId::MsvcrtLcCodepageFunc => (msvcrt_lc_codepage_func as *const ()).addr(),
        SymbolId::MsvcrtMbCurMaxFunc => (msvcrt_mb_cur_max_func as *const ()).addr(),
        SymbolId::MsvcrtIobFunc => (msvcrt_iob_func as *const ()).addr(),
        SymbolId::MsvcrtSetusermatherr => (msvcrt_setusermatherr as *const ()).addr(),
        SymbolId::MsvcrtAmsgExit => (msvcrt_amsg_exit as *const ()).addr(),
        SymbolId::MsvcrtFdopen => (msvcrt_fdopen as *const ()).addr(),
        SymbolId::MsvcrtFilelengthi64 => (msvcrt_filelengthi64 as *const ()).addr(),
        SymbolId::MsvcrtFileno => (msvcrt_fileno as *const ()).addr(),
        SymbolId::MsvcrtGetOsfhandle => (msvcrt_get_osfhandle as *const ()).addr(),
        SymbolId::MsvcrtLseeki64 => (msvcrt_lseeki64 as *const ()).addr(),
        SymbolId::MsvcrtRead => (msvcrt_read as *const ()).addr(),
        SymbolId::MsvcrtStrtoui64 => (msvcrt_strtoui64 as *const ()).addr(),
        SymbolId::MsvcrtWfopenS => (msvcrt_wfopen_s as *const ()).addr(),
        SymbolId::MsvcrtWrite => (msvcrt_write as *const ()).addr(),
        SymbolId::MsvcrtFgetpos => (msvcrt_fgetpos as *const ()).addr(),
        SymbolId::MsvcrtFputc => (msvcrt_fputc as *const ()).addr(),
        SymbolId::MsvcrtFputs => (msvcrt_fputs as *const ()).addr(),
        SymbolId::MsvcrtFputwc => (msvcrt_fputwc as *const ()).addr(),
        SymbolId::MsvcrtFseek => (msvcrt_fseek as *const ()).addr(),
        SymbolId::MsvcrtFsetpos => (msvcrt_fsetpos as *const ()).addr(),
        SymbolId::MsvcrtFtell => (msvcrt_ftell as *const ()).addr(),
        SymbolId::MsvcrtFwprintf => (msvcrt_fwprintf as *const ()).addr(),
        SymbolId::MsvcrtGetc => (msvcrt_getc as *const ()).addr(),
        SymbolId::MsvcrtGetenv => (msvcrt_getenv as *const ()).addr(),
        SymbolId::MsvcrtGetwc => (msvcrt_getwc as *const ()).addr(),
        SymbolId::MsvcrtIswctype => (msvcrt_iswctype as *const ()).addr(),
        SymbolId::MsvcrtLdexp => (msvcrt_ldexp as *const ()).addr(),
        SymbolId::MsvcrtLocaleconv => (msvcrt_localeconv as *const ()).addr(),
        SymbolId::MsvcrtMemchr => (msvcrt_memchr as *const ()).addr(),
        SymbolId::MsvcrtMemcmp => (msvcrt_memcmp as *const ()).addr(),
        SymbolId::MsvcrtMemcpy => (msvcrt_memcpy as *const ()).addr(),
        SymbolId::MsvcrtMemmove => (msvcrt_memmove as *const ()).addr(),
        SymbolId::MsvcrtMemset => (msvcrt_memset as *const ()).addr(),
        SymbolId::MsvcrtPutc => (msvcrt_putc as *const ()).addr(),
        SymbolId::MsvcrtPutwc => (msvcrt_putwc as *const ()).addr(),
        SymbolId::MsvcrtSetlocale => (msvcrt_setlocale as *const ()).addr(),
        SymbolId::MsvcrtSetvbuf => (msvcrt_setvbuf as *const ()).addr(),
        SymbolId::MsvcrtStrchr => (msvcrt_strchr as *const ()).addr(),
        SymbolId::MsvcrtStrcmp => (msvcrt_strcmp as *const ()).addr(),
        SymbolId::MsvcrtStrcoll => (msvcrt_strcoll as *const ()).addr(),
        SymbolId::MsvcrtStrerror => (msvcrt_strerror as *const ()).addr(),
        SymbolId::MsvcrtStrftime => (msvcrt_strftime as *const ()).addr(),
        SymbolId::MsvcrtStrlen => (msvcrt_strlen as *const ()).addr(),
        SymbolId::MsvcrtStrncmp => (msvcrt_strncmp as *const ()).addr(),
        SymbolId::MsvcrtStrncpy => (msvcrt_strncpy as *const ()).addr(),
        SymbolId::MsvcrtStrtoul => (msvcrt_strtoul as *const ()).addr(),
        SymbolId::MsvcrtStrxfrm => (msvcrt_strxfrm as *const ()).addr(),
        SymbolId::MsvcrtTowlower => (msvcrt_towlower as *const ()).addr(),
        SymbolId::MsvcrtTowupper => (msvcrt_towupper as *const ()).addr(),
        SymbolId::MsvcrtUngetc => (msvcrt_ungetc as *const ()).addr(),
        SymbolId::MsvcrtUngetwc => (msvcrt_ungetwc as *const ()).addr(),
        SymbolId::MsvcrtVfprintf => (msvcrt_vfprintf as *const ()).addr(),
        SymbolId::MsvcrtWcscmp => (msvcrt_wcscmp as *const ()).addr(),
        SymbolId::MsvcrtWcscoll => (msvcrt_wcscoll as *const ()).addr(),
        SymbolId::MsvcrtWcsftime => (msvcrt_wcsftime as *const ()).addr(),
        SymbolId::MsvcrtWcslen => (msvcrt_wcslen as *const ()).addr(),
        SymbolId::MsvcrtWcsxfrm => (msvcrt_wcsxfrm as *const ()).addr(),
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
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("msvcrt.dll", name) {
        return handler_address(id);
    }
    crate::crt_wave5a::resolve_ucrt_wave5a_symbol(name)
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
        let ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("expected ThreadContext: {err:?}"),
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            SmallVec::new(),
            crate::win64_api::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            crate::platform::filesystem::HostFilesystem::new(b"/tmp"),
            crate::win64_api::common_trap_stub_address(),
        );
        let state = crate::win64_api::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::runtime::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let _ = ctx;
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let ptr = msvcrt_aligned_malloc(128, 64);
        assert!(!ptr.is_null());
        assert_eq!(ptr.addr() % 64, 0);
        msvcrt_aligned_free(ptr);
    }

    #[test]
    fn msvcrt_api_handler_address_covers_all_seventy_six_msvcrt_symbols_uniquely() {
        extern crate alloc;
        let mut seen = alloc::vec::Vec::new();
        for entry in SymbolRegistry::dxvk_prep().entries() {
            if entry.library == "msvcrt.dll" {
                let Some(addr) = handler_address(entry.id) else {
                    panic!("missing msvcrt handler for {}", entry.name);
                };
                assert_ne!(addr.as_u64(), 0);
                assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
                seen.push(addr);
            }
        }
        assert_eq!(seen.len(), 76);
    }

    #[test]
    fn msvcrt_api_memmove_handles_overlapping_buffers_and_strtoul_parses_hex_and_overflow() {
        let mut buf = *b"abcdefg\0";
        // SAFETY: Rentang sumber [0..5] dan tujuan [2..7] tumpang tindih di dalam `buf`.
        unsafe {
            msvcrt_memmove(buf.as_mut_ptr().add(2), buf.as_ptr(), 5);
        }
        assert_eq!(&buf[..7], b"ababcde");

        let mut end = core::ptr::null::<u8>();
        assert_eq!(
            msvcrt_strtoul(c"0x2A!".as_ptr().cast::<u8>(), &mut end, 0),
            42
        );
        // SAFETY: `end` menunjuk ke byte `'!'` di dalam string literal input.
        assert_eq!(unsafe { *end }, b'!');
        assert_eq!(
            msvcrt_strtoui64(
                c"999999999999999999999999".as_ptr().cast::<u8>(),
                core::ptr::null_mut(),
                10
            ),
            u64::MAX
        );
        set_crt_errno(0);
        assert_eq!(
            msvcrt_strtoul(c"0x100000000".as_ptr().cast::<u8>(), core::ptr::null_mut(), 0),
            u32::MAX
        );
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), 34);
        assert_eq!(
            msvcrt_strtoul(c"-2".as_ptr().cast::<u8>(), core::ptr::null_mut(), 10),
            u32::MAX - 1
        );
        set_crt_errno(0);
        assert_eq!(
            msvcrt_strtoul(c"10".as_ptr().cast::<u8>(), core::ptr::null_mut(), -5),
            0
        );
        assert_eq!(CRT_ERRNO.load(Ordering::Relaxed), CRT_EINVAL);

        let formatted = format_minimal_bytes(b"val=%d hex=0x%x %%", &[42, 0xAB]);
        assert_eq!(formatted.as_slice(), b"val=42 hex=0xab %");
        assert_eq!(core::mem::size_of::<CrtLconv>(), 152);
    }

    #[test]
    fn msvcrt_api_malloc_realloc_aligned_64_roundtrip_on_slab_heap() {
        use crate::runtime::sync_primitives::FutexLock;
        use crate::win64_api::ActiveRuntimeGuard;
        use crate::win64_api::tests::{ACTIVE_RUNTIME_TEST_LOCK, make_test_state_for_sibling};

        let _serial = ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = FutexLock::new(make_test_state_for_sibling());
        let _guard = ActiveRuntimeGuard::install(&state);

        // Uji malloc + realloc + free pada slab heap terpisah (O(1) tanpa crt_allocs).
        let p = msvcrt_malloc(100);
        assert!(!p.is_null());
        // SAFETY: `p` valid sepanjang 100 byte.
        unsafe {
            core::ptr::write_bytes(p, 0x3C, 100);
        }
        let p2 = msvcrt_realloc(p, 512);
        assert!(!p2.is_null());
        // SAFETY: 100 byte awal wajib terpelihara setelah realloc.
        unsafe {
            assert_eq!(p2.read(), 0x3C);
            assert_eq!(p2.add(99).read(), 0x3C);
        }
        msvcrt_free(p2);

        // Uji _aligned_malloc(128, 64) dan _aligned_free O(1).
        let pa = msvcrt_aligned_malloc(128, 64);
        assert!(!pa.is_null());
        assert_eq!(pa.addr() % 64, 0, "_aligned_malloc must honor 64-byte alignment");
        // SAFETY: `pa` writable sepanjang 128 byte.
        unsafe {
            core::ptr::write_bytes(pa, 0xAB, 128);
            assert_eq!(pa.add(127).read(), 0xAB);
        }
        msvcrt_aligned_free(pa);

        // Pastikan pool heap aktif mencatat reuse O(1) dan tidak bergantung pada `crt_allocs`.
        let r1 = msvcrt_malloc(48);
        msvcrt_free(r1);
        let r2 = msvcrt_malloc(48);
        assert_eq!(r2, r1, "msvcrt malloc/free must reuse O(1) slab slot");
        msvcrt_free(r2);
    }
}
