// Copyright (c) budicuy by dolphin developer 2026
//! Tambahan simbol UCRT/MSVCRT untuk Wine 10.0 CRT (`vcruntime140`/`msvcp140`/`concrt140`) & media DLL.

pub(super) use portable_executable::VirtualAddress;
extern crate alloc;


pub(super) use alloc::string::String;
pub(super) use alloc::vec::Vec;
pub(super) use super::ucrt::{hw_sqrt_f32, hw_sqrt_f64, ucrt_stdio_common_vsprintf};
pub(super) use super::{msvcrt_getenv, set_crt_errno};
pub(super) use crate::platform::syscall::{FileDescriptor, sys_clock_gettime_realtime_ns, sys_write};
pub(super) use crate::runtime::state::with_active_runtime;
pub(super) use crate::win32::kernel32::{
    k32_move_file_ex_w, k32_remove_directory_w, win64_create_directory_w, win64_delete_file_w,
    win64_get_environment_variable_w,
};

pub(super) const CRT_EINVAL: i32 = 22;
pub(super) const CRT_ERANGE: i32 = 34;

pub const UCRT_WINE_COMPAT_EXPORTS: &[&str] = &[
    "__daylight",
    "__p__commode",
    "__processing_throw",
    "__stdio_common_vfprintf_s",
    "__stdio_common_vfscanf",
    "__stdio_common_vsnprintf_s",
    "__stdio_common_vsprintf_s",
    "__stdio_common_vsscanf",
    "__stdio_common_vswprintf",
    "__stdio_common_vswprintf_s",
    "__timezone",
    "__tzname",
    "__uncaught_exception",
    "_atoi64",
    "_c_exit",
    "_clearfp",
    "_controlfp",
    "_cputs",
    "_ctime64",
    "_dclass",
    "_dsign",
    "_dtest",
    "_dup",
    "_dup2",
    "_fdclass",
    "_fdsign",
    "_finite",
    "_fpclass",
    "_fstat64i32",
    "_get_heap_handle",
    "_get_narrow_winmain_command_line",
    "_getpid",
    "_gmtime64",
    "_gmtime64_s",
    "_heapchk",
    "_hypot",
    "_hypotf",
    "_invalid_parameter_noinfo",
    "_invoke_watson",
    "_isatty",
    "_ismbblead",
    "_isnan",
    "_ldsign",
    "_localtime64",
    "_localtime64_s",
    "_mkdir",
    "_mktime64",
    "_msize",
    "_register_thread_local_exe_atexit_callback",
    "_rmdir",
    "_seh_filter_exe",
    "_set_abort_behavior",
    "_set_app_type",
    "_set_fmode",
    "_set_invalid_parameter_handler",
    "_set_new_mode",
    "_setjmp",
    "_sopen",
    "_splitpath_s",
    "_stat32i64",
    "_stat64",
    "_stat64i32",
    "_stricmp",
    "_strnicmp",
    "_strtoi64",
    "_time32",
    "_time64",
    "_tzset",
    "_vscprintf",
    "_waccess",
    "_wassert",
    "_wcsdup",
    "_wcsnicmp",
    "_wcstoi64",
    "_wcstoui64",
    "_wfsopen",
    "_wgetenv",
    "_wgetenv_s",
    "_wmkdir",
    "_wremove",
    "_wrename",
    "_wrmdir",
    "_wsopen",
    "_wsopen_dispatch",
    "_wstat64",
    "_wstat64i32",
    "_wtof",
    "_wtoi",
    "_wtoi64",
    "_wunlink",
    "acos",
    "asctime",
    "asin",
    "asinf",
    "atan",
    "atan2f",
    "atanf",
    "atoll",
    "cbrt",
    "ceil",
    "ceilf",
    "clearerr",
    "copysign",
    "copysignf",
    "coshf",
    "div",
    "exit",
    "exp",
    "exp2",
    "exp2f",
    "expf",
    "feof",
    "ferror",
    "fgetws",
    "floor",
    "floorf",
    "fmax",
    "fmin",
    "fmod",
    "fmodf",
    "fprintf",
    "frexp",
    "hypot",
    "isgraph",
    "islower",
    "isupper",
    "iswalnum",
    "iswalpha",
    "iswdigit",
    "iswlower",
    "iswpunct",
    "iswspace",
    "iswupper",
    "iswxdigit",
    "log",
    "log10",
    "log10f",
    "log2f",
    "logf",
    "lrint",
    "mbstowcs_s",
    "memcpy_s",
    "memmove_s",
    "modff",
    "nearbyint",
    "nearbyintf",
    "nextafter",
    "nextafterf",
    "pow",
    "putchar",
    "puts",
    "raise",
    "rand",
    "remove",
    "remquo",
    "rename",
    "round",
    "scalbn",
    "signal",
    "srand",
    "strcat_s",
    "strcpy_s",
    "strcspn",
    "strncpy_s",
    "strpbrk",
    "strspn",
    "strtod",
    "strtof",
    "tan",
    "tanf",
    "trunc",
    "truncf",
    "wcscat_s",
    "wcscpy_s",
    "wcsncat_s",
    "wcsncmp",
    "wcsncpy",
    "wcsncpy_s",
    "wcstok_s",
    "sinhf",
    "strtok",
    "tanhf",
    "wcstombs_s",
    "wmemcpy_s",
    "wmemmove_s",
];

pub(super) fn ansi_to_wide_nul(ptr: *const u8) -> Vec<u16> {
    if ptr.is_null() {
        return alloc::vec![0u16];
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < 4096 {
        // SAFETY: Buffer ANSI readable hingga NUL atau batas 4096.
        let b = unsafe { ptr.add(i).read() };
        out.push(u16::from(b));
        if b == 0 {
            return out;
        }
        i += 1;
    }
    out.push(0);
    out
}

pub(super) extern "win64" fn crt_memcpy_s(dst: *mut u8, dst_sz: usize, src: *const u8, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    if dst.is_null() {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    if src.is_null() || count > dst_sz {
        // SAFETY: `dst` non-null dengan kapasitas `dst_sz`.
        unsafe { core::ptr::write_bytes(dst, 0, dst_sz) };
        let err = if src.is_null() { CRT_EINVAL } else { CRT_ERANGE };
        set_crt_errno(err);
        return err;
    }
    // SAFETY: `count <= dst_sz`, `src` & `dst` valid.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, count) };
    0
}

pub(super) extern "win64" fn crt_memmove_s(dst: *mut u8, dst_sz: usize, src: *const u8, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    if dst.is_null() || src.is_null() {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    if count > dst_sz {
        set_crt_errno(CRT_ERANGE);
        return CRT_ERANGE;
    }
    // SAFETY: `count <= dst_sz`, `copy` mendukung overlap.
    unsafe { core::ptr::copy(src, dst, count) };
    0
}

pub(super) extern "win64" fn crt_wmemcpy_s(
    dst: *mut u16,
    dst_cnt: usize,
    src: *const u16,
    count: usize,
) -> i32 {
    crt_memcpy_s(
        dst.cast::<u8>(),
        dst_cnt.saturating_mul(2),
        src.cast::<u8>(),
        count.saturating_mul(2),
    )
}

pub(super) extern "win64" fn crt_wmemmove_s(
    dst: *mut u16,
    dst_cnt: usize,
    src: *const u16,
    count: usize,
) -> i32 {
    crt_memmove_s(
        dst.cast::<u8>(),
        dst_cnt.saturating_mul(2),
        src.cast::<u8>(),
        count.saturating_mul(2),
    )
}

pub(super) extern "win64" fn crt_mbstowcs_s(
    out_converted: *mut usize,
    dst: *mut u16,
    dst_cnt: usize,
    src: *const u8,
    max_count: usize,
) -> i32 {
    if !out_converted.is_null() {
        // SAFETY: `out_converted` non-null.
        unsafe { out_converted.write_unaligned(0) };
    }
    if src.is_null() || (dst.is_null() && dst_cnt != 0) {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let mut len = 0usize;
    while len < 65536 {
        // SAFETY: `src` C-string NUL-terminated.
        if unsafe { src.add(len).read() } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` berada dalam `src`.
    let raw = unsafe { core::slice::from_raw_parts(src, len) };
    let mut wide = Vec::with_capacity(len);
    if let Ok(text) = core::str::from_utf8(raw) {
        wide.extend(text.encode_utf16());
    } else {
        wide.extend(raw.iter().map(|&b| u16::from(b)));
    }
    let limit = if max_count == usize::MAX {
        wide.len()
    } else {
        wide.len().min(max_count)
    };
    if dst.is_null() {
        if !out_converted.is_null() {
            // SAFETY: `out_converted` non-null.
            unsafe { out_converted.write_unaligned(limit + 1) };
        }
        return 0;
    }
    if dst_cnt == 0 {
        set_crt_errno(CRT_ERANGE);
        return CRT_ERANGE;
    }
    let copy_n = limit.min(dst_cnt - 1);
    for (i, &u) in wide.iter().take(copy_n).enumerate() {
        // SAFETY: `i < copy_n < dst_cnt`.
        unsafe { dst.add(i).write_unaligned(u) };
    }
    // SAFETY: `copy_n < dst_cnt`.
    unsafe { dst.add(copy_n).write_unaligned(0) };
    if !out_converted.is_null() {
        // SAFETY: `out_converted` non-null.
        unsafe { out_converted.write_unaligned(copy_n + 1) };
    }
    if copy_n < limit && max_count != usize::MAX {
        set_crt_errno(CRT_ERANGE);
        return CRT_ERANGE;
    }
    0
}

pub(super) extern "win64" fn crt_wcstombs_s(
    out_converted: *mut usize,
    dst: *mut u8,
    dst_sz: usize,
    src: *const u16,
    max_count: usize,
) -> i32 {
    if !out_converted.is_null() {
        // SAFETY: `out_converted` non-null.
        unsafe { out_converted.write_unaligned(0) };
    }
    if src.is_null() || (dst.is_null() && dst_sz != 0) {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let mut len = 0usize;
    while len < 65536 {
        // SAFETY: `src` UTF-16LE NUL-terminated.
        if unsafe { src.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` berada dalam `src`.
    let units = unsafe { core::slice::from_raw_parts(src, len) };
    let mut text = String::with_capacity(len);
    for ch in core::char::decode_utf16(units.iter().copied()) {
        text.push(ch.unwrap_or('\u{FFFD}'));
    }
    let bytes = text.as_bytes();
    let limit = if max_count == usize::MAX {
        bytes.len()
    } else {
        bytes.len().min(max_count)
    };
    if dst.is_null() {
        if !out_converted.is_null() {
            // SAFETY: `out_converted` non-null.
            unsafe { out_converted.write_unaligned(limit + 1) };
        }
        return 0;
    }
    if dst_sz == 0 {
        set_crt_errno(CRT_ERANGE);
        return CRT_ERANGE;
    }
    let copy_n = limit.min(dst_sz - 1);
    // SAFETY: `copy_n < dst_sz`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, copy_n);
        dst.add(copy_n).write(0);
    }
    if !out_converted.is_null() {
        // SAFETY: `out_converted` non-null.
        unsafe { out_converted.write_unaligned(copy_n + 1) };
    }
    0
}

pub(super) extern "win64" fn crt_hypot(x: f64, y: f64) -> f64 {
    let ax = if x < 0.0 { -x } else { x };
    let ay = if y < 0.0 { -y } else { y };
    let (hi, lo) = if ax >= ay { (ax, ay) } else { (ay, ax) };
    if hi == 0.0 {
        return 0.0;
    }
    let r = lo / hi;
    hi * hw_sqrt_f64(1.0 + r * r)
}

pub(super) extern "win64" fn crt_hypotf(x: f32, y: f32) -> f32 {
    let ax = if x < 0.0 { -x } else { x };
    let ay = if y < 0.0 { -y } else { y };
    let (hi, lo) = if ax >= ay { (ax, ay) } else { (ay, ax) };
    if hi == 0.0 {
        return 0.0;
    }
    let r = lo / hi;
    hi * hw_sqrt_f32(1.0 + r * r)
}

pub(super) extern "win64" fn crt_cbrt(x: f64) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let neg = x < 0.0;
    let a = if neg { -x } else { x };
    // Aproksimasi awal + 8 iterasi Newton `y = (2y + a/(y*y))/3`.
    let bits = a.to_bits();
    let exp = i32::try_from((bits >> 52) & 0x7FF).unwrap_or(1023) - 1023;
    let est_exp = u64::try_from((exp / 3 + 1023).clamp(1, 2046)).unwrap_or(1023);
    let mut y = f64::from_bits(est_exp << 52);
    for _ in 0..8 {
        y = (2.0 * y + a / (y * y)) / 3.0;
    }
    if neg { -y } else { y }
}


pub(crate) fn resolve_ucrt_wine_compat_symbol(name: &str) -> Option<VirtualAddress> {
    super::ucrt_wine_math::resolve_ucrt_wine_math_symbol(name)
}
