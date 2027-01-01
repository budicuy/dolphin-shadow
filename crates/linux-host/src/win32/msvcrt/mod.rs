// Copyright (c) budicuy by dolphin developer 2026
//! Keluarga CRT Microsoft: `msvcrt.dll` (termasuk UCRT), `vcruntime140.dll`, `msvcp140.dll`, dan `concrt140.dll`.

mod convert_locale;
mod ctype_mb;
mod memory_io;
mod setjmp_math_ext;
mod stdio_str_ext;
mod stl_stubs;
mod string_math;
#[cfg(test)]
mod tests;
pub(crate) mod ucrt;
pub(crate) mod ucrt_eh_rtti;
pub(crate) mod ucrt_ext;
mod ucrt_ext_io;
mod ucrt_sdk_ext;
mod ucrt_sdk_scanf;
mod ucrt_startup_math;
pub(crate) mod ucrt_wine_compat;
mod ucrt_wine_math;
mod vcruntime;

pub use crate::win32::handles::{
    BUILTIN_CONCRT140_HANDLE, BUILTIN_MSVCP140_HANDLE, BUILTIN_MSVCRT_HANDLE,
    BUILTIN_VCRUNTIME140_HANDLE,
};
pub(crate) use memory_io::*;
pub use stl_stubs::{resolve_concrt140_symbol, resolve_msvcp140_symbol};
pub(crate) use string_math::*;
pub use vcruntime::resolve_vcruntime140_symbol;
pub(crate) use vcruntime::vcr_c_specific_handler;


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
use crate::win32::kernel32::{trace_named_call, with_active_runtime};

pub(super) const CRT_ENOENT: i32 = 2;
pub(super) const CRT_EBADF: i32 = 9;
pub(super) const CRT_ENOMEM: i32 = 12;
pub(super) const CRT_EINVAL: i32 = 22;
pub(super) const S_IFREG: u16 = 0x8000;

/// Storage statis `errno` CRT agar pointer dari `_errno()` tidak pernah alias dengan `&mut RuntimeState`.
pub(super) static CRT_ERRNO: AtomicI32 = AtomicI32::new(0);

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
    /// Pointer posisi buffer stream (`_ptr`, selalu null pada mode unbuffered).
    pub buf_ptr: *mut u8,
    /// Pointer awal buffer stream (`_base`, selalu null pada mode unbuffered).
    pub buf_base: *mut u8,
    /// Sisa byte di buffer stream (`_cnt`, selalu 0 pada mode unbuffered).
    pub buf_cnt: i32,
    /// Padding penyelarasan hingga 48 byte sesuai `sizeof(FILE)` x64.
    pub reserved: [u8; 12],
}

const _: () = assert!(core::mem::size_of::<CrtFile>() == 48);

pub(super) const CRT_FLAG_EOF: u8 = 0x01;
pub(super) const CRT_FLAG_ERR: u8 = 0x02;

pub(super) fn crt_file_set_flag(stream: *mut CrtFile, flag: u8) {
    if stream.is_null() {
        return;
    }
    let _ = with_active_runtime(|state| {
        if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
            // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
            unsafe { entry.as_mut().reserved[0] |= flag };
        }
    });
}

pub(super) fn crt_file_clear_flags(stream: *mut CrtFile, mask: u8) {
    if stream.is_null() {
        return;
    }
    let _ = with_active_runtime(|state| {
        if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
            // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
            unsafe { entry.as_mut().reserved[0] &= !mask };
        }
    });
}

pub(super) fn crt_file_has_flag(stream: *mut CrtFile, flag: u8) -> bool {
    if stream.is_null() {
        return false;
    }
    with_active_runtime(|state| {
        let entry = state.crt_files.iter().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
        Some((unsafe { entry.as_ref().reserved[0] } & flag) != 0)
    })
    .flatten()
    .unwrap_or(false)
}

static mut STANDARD_IOB: [CrtFile; 3] = [
    CrtFile {
        fd: FileDescriptor::STANDARD_INPUT,
        open: true,
        pushback: -1,
        pushback_w: -1,
        buf_ptr: core::ptr::null_mut(),
        buf_base: core::ptr::null_mut(),
        buf_cnt: 0,
        reserved: [0; 12],
    },
    CrtFile {
        fd: FileDescriptor::STANDARD_OUTPUT,
        open: true,
        pushback: -1,
        pushback_w: -1,
        buf_ptr: core::ptr::null_mut(),
        buf_base: core::ptr::null_mut(),
        buf_cnt: 0,
        reserved: [0; 12],
    },
    CrtFile {
        fd: FileDescriptor::STANDARD_ERROR,
        open: true,
        pushback: -1,
        pushback_w: -1,
        buf_ptr: core::ptr::null_mut(),
        buf_base: core::ptr::null_mut(),
        buf_cnt: 0,
        reserved: [0; 12],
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

pub(super) fn read_wide_c_str(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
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

pub(super) fn parse_fopen_mode(mode: &str) -> (FileAccessMode, FileCreationDisposition, bool) {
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

pub(super) fn alloc_crt_bytes(size: usize, align: usize, zeroed: bool) -> *mut u8 {
    if align == 0 || !align.is_power_of_two() {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    }
    let actual_size = size.max(1);
    if align <= 16 {
        let ptr = crate::win32::kernel32::active_heap_alloc(actual_size, zeroed);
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
    let base = crate::win32::kernel32::active_heap_alloc(total, zeroed);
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
        let _ = unsafe { crate::win32::kernel32::active_heap_free(base) };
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

pub(super) fn read_aligned_crt_base(mem: *const u8) -> Option<*mut u8> {
    if mem.is_null() || mem.addr() < 16 {
        return None;
    }
    let hdr_ptr = mem.wrapping_sub(16);
    let owned = crate::runtime::state::with_active_heap(|pool| pool.contains_pointer(hdr_ptr))
        .unwrap_or(false);
    if !owned {
        return None;
    }
    // SAFETY: `contains_pointer(hdr_ptr)` menjamin `[mem - 16, mem)` berada di dalam blok hidup heap proses.
    let magic = unsafe { hdr_ptr.cast::<u64>().read() };
    if magic != ALIGNED_CRT_MAGIC {
        return None;
    }
    // SAFETY: Header aligned menyimpan pointer `base` asli di `mem - 8`.
    let orig_addr = unsafe { usize::try_from(hdr_ptr.cast::<u64>().add(1).read()).unwrap_or(0) };
    Some(core::ptr::with_exposed_provenance_mut::<u8>(orig_addr))
}

pub(super) fn free_crt_bytes(mem: *mut u8) {
    if mem.is_null() {
        return;
    }
    let pending_unmap = crate::runtime::state::with_active_heap(|pool| {
        if mem.addr() >= 16 {
            let hdr_ptr = mem.wrapping_sub(16);
            if pool.contains_pointer(hdr_ptr) {
                // SAFETY: `contains_pointer(hdr_ptr)` menjamin `[mem - 16, mem)` berada di dalam blok hidup heap proses.
                let magic = unsafe { hdr_ptr.cast::<u64>().read() };
                if magic == ALIGNED_CRT_MAGIC {
                    // SAFETY: Header aligned menyimpan pointer `base` asli di `mem - 8`.
                    let orig_addr = unsafe {
                        usize::try_from(hdr_ptr.cast::<u64>().add(1).read()).unwrap_or(0)
                    };
                    // SAFETY: Bersihkan magic sebelum melepas blok dasar di dalam kunci yang sama.
                    unsafe { hdr_ptr.cast::<u64>().write(0) };
                    let orig_ptr = core::ptr::with_exposed_provenance_mut::<u8>(orig_addr);
                    // SAFETY: `orig_ptr` divalidasi oleh `free_detached`.
                    return unsafe { pool.free_detached(orig_ptr).1 };
                }
            }
        }
        // SAFETY: `free_detached` memvalidasi kepemilikan `mem` di dalam pool heap proses.
        unsafe { pool.free_detached(mem).1 }
    })
    .flatten();
    if let Some((base_nn, map_len)) = pending_unmap {
        let _ = crate::platform::syscall::sys_munmap(base_nn, map_len);
    }
}

pub(super) fn open_crt_stream(path: &str, mode: &str) -> *mut CrtFile {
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
                buf_ptr: core::ptr::null_mut(),
                buf_base: core::ptr::null_mut(),
                buf_cnt: 0,
                reserved: [0; 12],
            });
        }
        state.crt_files.push(typed);
        typed.as_ptr()
    })
    .unwrap_or(core::ptr::null_mut())
}

pub(super) fn lookup_open_crt_fd(stream: *mut CrtFile) -> Option<FileDescriptor> {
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
    ucrt::resolve_ucrt_symbol(name)
}

