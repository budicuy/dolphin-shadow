// Copyright (c) budicuy by dolphin developer 2026
//! Startup MSVC UCRT (`__p__*`, `_get_*_winmain_command_line`, env/argv) serta string/math/heap umum UE4.

use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use portable_executable::VirtualAddress;

use super::memory_io::{msvcrt_calloc, msvcrt_malloc, msvcrt_realloc};
use super::ucrt::ucrt_stdio_common_vsprintf;
use super::ucrt_ext::ext_stdio_common_vswprintf_s;
use crate::runtime::sync_primitives::FutexLock;
use crate::runtime::thread::ThreadContext;
use crate::win32::kernel32::{k32_get_command_line_a, k32_get_command_line_w};

const _: () = assert!(core::mem::size_of::<AtomicPtr<u8>>() == 8);
const _: () = assert!(core::mem::size_of::<AtomicPtr<*mut u8>>() == 8);

#[repr(transparent)]
struct SyncConstPtr(*const u8);

// SAFETY: `SyncConstPtr` hanya menyimpan pointer read-only ke literal statis `'static`.
unsafe impl Sync for SyncConstPtr {}

const ARGV_UNINIT: u32 = 0;
const ARGV_INITING: u32 = 1;
const ARGV_READY: u32 = 2;

static CRT_COMMODE: AtomicI32 = AtomicI32::new(0);
static CRT_FMODE: AtomicI32 = AtomicI32::new(0x4000);
static CRT_TIMEZONE: AtomicI32 = AtomicI32::new(0);
static CRT_DAYLIGHT: AtomicI32 = AtomicI32::new(0);
static CRT_DSTBIAS: AtomicI32 = AtomicI32::new(0);
static CRT_MB_CUR_MAX: AtomicI32 = AtomicI32::new(1);
static TZ_UTC: &[u8] = b"UTC\0";
static CRT_TZNAME: [AtomicPtr<u8>; 2] = [
    AtomicPtr::new(TZ_UTC.as_ptr().cast_mut()),
    AtomicPtr::new(TZ_UTC.as_ptr().cast_mut()),
];
static FALLBACK_TM: FutexLock<[i32; 9]> = FutexLock::new([0; 9]);
static CRT_DOSERRNO: AtomicU32 = AtomicU32::new(0);
static CRT_ARGC: AtomicI32 = AtomicI32::new(1);
static CRT_NEW_MODE: AtomicI32 = AtomicI32::new(0);
static CRT_INV_HANDLER: AtomicUsize = AtomicUsize::new(0);
static CRT_PURE_HANDLER: AtomicUsize = AtomicUsize::new(0);

static EMPTY_CHAR_PTRS: [AtomicPtr<u8>; 2] = [
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
];
static EMPTY_WCHAR_PTRS: [AtomicPtr<u16>; 2] = [
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
];
static CRT_ENVIRON_PTR: AtomicPtr<*mut u8> = AtomicPtr::new(core::ptr::null_mut());
static CRT_WENVIRON_PTR: AtomicPtr<*mut u16> = AtomicPtr::new(core::ptr::null_mut());
static CRT_PGMPTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static CRT_WPGMPTR: AtomicPtr<u16> = AtomicPtr::new(core::ptr::null_mut());
static CRT_ARGV_ARR: [AtomicPtr<u8>; 64] = [const { AtomicPtr::new(core::ptr::null_mut()) }; 64];
static CRT_WARGV_ARR: [AtomicPtr<u16>; 64] = [const { AtomicPtr::new(core::ptr::null_mut()) }; 64];
static CRT_ARGV_PTR: AtomicPtr<*mut u8> = AtomicPtr::new(core::ptr::null_mut());
static CRT_WARGV_PTR: AtomicPtr<*mut u16> = AtomicPtr::new(core::ptr::null_mut());
static ARGV_INIT: AtomicU32 = AtomicU32::new(ARGV_UNINIT);

static SYS_ERRLIST_STR: &[u8] = b"No error\0";
static SYS_ERRLIST_ARR: [SyncConstPtr; 1] = [SyncConstPtr(SYS_ERRLIST_STR.as_ptr())];

fn ensure_env_ptrs_initialized() {
    if CRT_ENVIRON_PTR.load(Ordering::Acquire).is_null() {
        let _ = CRT_ENVIRON_PTR.compare_exchange(
            core::ptr::null_mut(),
            EMPTY_CHAR_PTRS.as_ptr().cast::<*mut u8>().cast_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    if CRT_WENVIRON_PTR.load(Ordering::Acquire).is_null() {
        let _ = CRT_WENVIRON_PTR.compare_exchange(
            core::ptr::null_mut(),
            EMPTY_WCHAR_PTRS.as_ptr().cast::<*mut u16>().cast_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

fn ensure_argv_initialized() {
    if ARGV_INIT.load(Ordering::Acquire) == ARGV_READY {
        return;
    }
    if ARGV_INIT
        .compare_exchange(ARGV_UNINIT, ARGV_INITING, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        while ARGV_INIT.load(Ordering::Acquire) != ARGV_READY {
            core::hint::spin_loop();
        }
        return;
    }
    let _ = CRT_ARGV_PTR.compare_exchange(
        core::ptr::null_mut(),
        CRT_ARGV_ARR.as_ptr().cast::<*mut u8>().cast_mut(),
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    let _ = CRT_WARGV_PTR.compare_exchange(
        core::ptr::null_mut(),
        CRT_WARGV_ARR.as_ptr().cast::<*mut u16>().cast_mut(),
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    let cmd_a = k32_get_command_line_a();
    let cmd_w = k32_get_command_line_w();
    // SAFETY: `ARGV_INIT` CAS 3-state menjamin hanya satu thread yang mengisi `CRT_ARGV_ARR` dan
    // `CRT_WARGV_ARR` sebelum mempublikasikan `ARGV_READY` dengan urutan `Release`.
    unsafe {
        if !cmd_a.is_null() {
            let mut len = 0usize;
            while cmd_a.add(len).read() != 0 && len < 4095 {
                len += 1;
            }
            let buf = msvcrt_malloc(u64::try_from(len + 1).unwrap_or(1));
            if !buf.is_null() {
                core::ptr::copy_nonoverlapping(cmd_a, buf, len + 1);
                let mut argc = 0usize;
                let mut i = 0usize;
                while i < len && argc < 63 {
                    while i < len && matches!(buf.add(i).read(), b' ' | b'\t') {
                        i += 1;
                    }
                    if i >= len { break; }
                    let in_q = buf.add(i).read() == b'"';
                    if in_q { i += 1; }
                    CRT_ARGV_ARR[argc].store(buf.add(i), Ordering::Release);
                    argc += 1;
                    while i < len {
                        let c = buf.add(i).read();
                        if (in_q && c == b'"') || (!in_q && matches!(c, b' ' | b'\t')) {
                            buf.add(i).write(0);
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                CRT_ARGV_ARR[argc].store(core::ptr::null_mut(), Ordering::Release);
                CRT_PGMPTR.store(CRT_ARGV_ARR[0].load(Ordering::Acquire), Ordering::Release);
                CRT_ARGC.store(i32::try_from(argc.max(1)).unwrap_or(1), Ordering::Release);
            }
        }
        if !cmd_w.is_null() {
            let mut len = 0usize;
            while cmd_w.add(len).read_unaligned() != 0 && len < 4095 {
                len += 1;
            }
            let buf = msvcrt_malloc(u64::try_from((len + 1) * 2).unwrap_or(2)).cast::<u16>();
            if !buf.is_null() {
                core::ptr::copy_nonoverlapping(cmd_w, buf, len + 1);
                let mut argc = 0usize;
                let mut i = 0usize;
                while i < len && argc < 63 {
                    while i < len && matches!(buf.add(i).read_unaligned(), 0x20 | 0x09) {
                        i += 1;
                    }
                    if i >= len { break; }
                    let in_q = buf.add(i).read_unaligned() == u16::from(b'"');
                    if in_q { i += 1; }
                    CRT_WARGV_ARR[argc].store(buf.add(i), Ordering::Release);
                    argc += 1;
                    while i < len {
                        let c = buf.add(i).read_unaligned();
                        if (in_q && c == u16::from(b'"')) || (!in_q && matches!(c, 0x20 | 0x09)) {
                            buf.add(i).write_unaligned(0);
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                CRT_WARGV_ARR[argc].store(core::ptr::null_mut(), Ordering::Release);
                CRT_WPGMPTR.store(CRT_WARGV_ARR[0].load(Ordering::Acquire), Ordering::Release);
                if argc > 0 {
                    CRT_ARGC.store(i32::try_from(argc).unwrap_or(1), Ordering::Release);
                }
            }
        }
    }
    ARGV_INIT.store(ARGV_READY, Ordering::Release);
}

#[cfg(test)]
pub(super) fn argv_init_state_for_test() -> u32 {
    ARGV_INIT.load(Ordering::Acquire)
}

extern "win64" fn crt_p_commode() -> *mut i32 {
    core::ptr::addr_of!(CRT_COMMODE).cast::<i32>().cast_mut()
}
extern "win64" fn crt_p_fmode() -> *mut i32 {
    core::ptr::addr_of!(CRT_FMODE).cast::<i32>().cast_mut()
}
extern "win64" fn crt_doserrno() -> *mut u32 {
    core::ptr::addr_of!(CRT_DOSERRNO).cast::<u32>().cast_mut()
}
pub(super) extern "win64" fn crt_sys_errlist() -> *const *const u8 {
    SYS_ERRLIST_ARR.as_ptr().cast()
}
pub(super) extern "win64" fn crt_p_argc() -> *mut i32 {
    ensure_argv_initialized();
    core::ptr::addr_of!(CRT_ARGC).cast::<i32>().cast_mut()
}
pub(super) extern "win64" fn crt_p_argv() -> *mut *mut *mut u8 {
    ensure_argv_initialized();
    CRT_ARGV_PTR.as_ptr()
}
pub(super) extern "win64" fn crt_p_wargv() -> *mut *mut *mut u16 {
    ensure_argv_initialized();
    CRT_WARGV_PTR.as_ptr()
}
pub(super) extern "win64" fn crt_p_environ() -> *mut *mut *mut u8 {
    ensure_env_ptrs_initialized();
    CRT_ENVIRON_PTR.as_ptr()
}
pub(super) extern "win64" fn crt_p_wenviron() -> *mut *mut *mut u16 {
    ensure_env_ptrs_initialized();
    CRT_WENVIRON_PTR.as_ptr()
}
pub(super) extern "win64" fn crt_p_pgmptr() -> *mut *mut u8 {
    ensure_argv_initialized();
    CRT_PGMPTR.as_ptr()
}
pub(super) extern "win64" fn crt_p_wpgmptr() -> *mut *mut u16 {
    ensure_argv_initialized();
    CRT_WPGMPTR.as_ptr()
}
extern "win64" fn crt_configure_wide_argv(_mode: i32) -> i32 {
    ensure_argv_initialized();
    0
}
extern "win64" fn crt_initialize_wide_environment() -> i32 { 0 }
extern "win64" fn crt_get_initial_narrow_env() -> *mut *mut u8 {
    EMPTY_CHAR_PTRS.as_ptr().cast::<*mut u8>().cast_mut()
}
extern "win64" fn crt_get_initial_wide_env() -> *mut *mut u16 {
    EMPTY_WCHAR_PTRS.as_ptr().cast::<*mut u16>().cast_mut()
}

extern "win64" fn crt_get_wide_winmain_cmdline() -> *const u16 {
    let mut p = k32_get_command_line_w();
    if p.is_null() {
        static EMPTY_W: [u16; 1] = [0];
        return EMPTY_W.as_ptr();
    }
    // SAFETY: `p` adalah UTF-16 NUL-terminated dari `GetCommandLineW`.
    unsafe {
        let mut in_quote = false;
        while *p != 0 {
            let c = *p;
            if c == u16::from(b'"') {
                in_quote = !in_quote;
            } else if !in_quote && c <= 0x20 {
                break;
            }
            p = p.add(1);
        }
        while *p != 0 && *p <= 0x20 {
            p = p.add(1);
        }
    }
    p
}

extern "win64" fn crt_get_narrow_winmain_cmdline() -> *const u8 {
    let mut p = k32_get_command_line_a();
    if p.is_null() {
        static EMPTY_A: [u8; 1] = [0];
        return EMPTY_A.as_ptr();
    }
    // SAFETY: `p` adalah C-string dari `GetCommandLineA`.
    unsafe {
        let mut in_quote = false;
        while *p != 0 {
            let c = *p;
            if c == b'"' {
                in_quote = !in_quote;
            } else if !in_quote && c <= b' ' {
                break;
            }
            p = p.add(1);
        }
        while *p != 0 && *p <= b' ' {
            p = p.add(1);
        }
    }
    p
}

extern "win64" fn crt_set_app_type(_app_type: i32) {}
extern "win64" fn crt_set_fmode(mode: i32) -> i32 {
    CRT_FMODE.store(mode, Ordering::Release);
    0
}
extern "win64" fn crt_set_new_mode(mode: i32) -> i32 {
    CRT_NEW_MODE.swap(mode, Ordering::AcqRel)
}
extern "win64" fn crt_controlfp_s(current: *mut u32, _newval: u32, _mask: u32) -> i32 {
    if !current.is_null() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { current.write_unaligned(0) };
    }
    0
}
extern "win64" fn crt_reg_tls_atexit(_cb: usize) {}
extern "win64" fn crt_c_exit() {}
extern "win64" fn crt_exit(code: i32) -> ! {
    crate::platform::syscall::sys_exit_group(code)
}
extern "win64" fn crt_set_inv_handler(h: usize) -> usize {
    CRT_INV_HANDLER.swap(h, Ordering::AcqRel)
}
extern "win64" fn crt_set_pure_handler(h: usize) -> usize {
    CRT_PURE_HANDLER.swap(h, Ordering::AcqRel)
}

// --- Common UE4 String / Heap / Stdio ---

extern "win64" fn crt_wcscpy(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() { return dst; }
    let mut i = 0usize;
    loop {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { src.add(i).read_unaligned() };
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(i).write_unaligned(c) };
        if c == 0 { break; }
        i += 1;
    }
    dst
}

extern "win64" fn crt_wcsncpy(dst: *mut u16, src: *const u16, n: usize) -> *mut u16 {
    if dst.is_null() || src.is_null() { return dst; }
    let mut i = 0usize;
    while i < n {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { src.add(i).read_unaligned() };
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(i).write_unaligned(c) };
        i += 1;
        if c == 0 { break; }
    }
    while i < n {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(i).write_unaligned(0) };
        i += 1;
    }
    dst
}

extern "win64" fn crt_wcscat(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() { return dst; }
    let mut end = 0usize;
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    while unsafe { dst.add(end).read_unaligned() } != 0 {
        end += 1;
    }
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    let _ = crt_wcscpy(unsafe { dst.add(end) }, src);
    dst
}

extern "win64" fn crt_wcschr(s: *const u16, ch: u16) -> *const u16 {
    if s.is_null() { return core::ptr::null(); }
    let mut i = 0usize;
    loop {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { s.add(i).read_unaligned() };
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        if c == ch { return unsafe { s.add(i) }; }
        if c == 0 { return core::ptr::null(); }
        i += 1;
    }
}

pub(super) extern "win64" fn crt_wcsnicmp(a: *const u16, b: *const u16, n: usize) -> i32 {
    if a.is_null() || b.is_null() || n == 0 { return 0; }
    for i in 0..n {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let ca = unsafe { a.add(i).read_unaligned() };
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let cb = unsafe { b.add(i).read_unaligned() };
        let la = if (0x41..=0x5A).contains(&ca) { ca + 32 } else { ca };
        let lb = if (0x41..=0x5A).contains(&cb) { cb + 32 } else { cb };
        if la != lb { return i32::from(la) - i32::from(lb); }
        if ca == 0 { return 0; }
    }
    0
}

pub(super) extern "win64" fn crt_stricmp(a: *const u8, b: *const u8) -> i32 {
    if a.is_null() || b.is_null() { return 0; }
    let mut i = 0usize;
    loop {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let ca = unsafe { a.add(i).read() }.to_ascii_lowercase();
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let cb = unsafe { b.add(i).read() }.to_ascii_lowercase();
        if ca != cb { return i32::from(ca) - i32::from(cb); }
        if ca == 0 { return 0; }
        i += 1;
    }
}

extern "win64" fn crt_strnicmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    if a.is_null() || b.is_null() || n == 0 { return 0; }
    for i in 0..n {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let ca = unsafe { a.add(i).read() }.to_ascii_lowercase();
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let cb = unsafe { b.add(i).read() }.to_ascii_lowercase();
        if ca != cb { return i32::from(ca) - i32::from(cb); }
        if ca == 0 { return 0; }
    }
    0
}

pub(super) extern "win64" fn crt_strpbrk(s: *const u8, accept: *const u8) -> *const u8 {
    if s.is_null() || accept.is_null() { return core::ptr::null(); }
    let mut i = 0usize;
    loop {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let c = unsafe { s.add(i).read() };
        if c == 0 { return core::ptr::null(); }
        let mut j = 0usize;
        loop {
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            let a = unsafe { accept.add(j).read() };
            if a == 0 { break; }
            // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
            if a == c { return unsafe { s.add(i) }; }
            j += 1;
        }
        i += 1;
    }
}

pub(super) extern "win64" fn crt_strspn(s: *const u8, accept: *const u8) -> usize {
    if s.is_null() || accept.is_null() { return 0; }
    let mut i = 0usize;
    loop {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let c = unsafe { s.add(i).read() };
        if c == 0 { return i; }
        let mut found = false;
        let mut j = 0usize;
        loop {
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            let a = unsafe { accept.add(j).read() };
            if a == 0 { break; }
            if a == c { found = true; break; }
            j += 1;
        }
        if !found { return i; }
        i += 1;
    }
}

extern "win64" fn crt_stdio_common_vswprintf(
    options: u64,
    buffer: *mut u16,
    buffer_count: u64,
    format: *const u16,
    locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    ext_stdio_common_vswprintf_s(options, buffer, buffer_count, format, locale, arg_list)
}

extern "win64" fn crt_stdio_common_vsnprintf_s(
    options: u64,
    buffer: *mut u8,
    buffer_count: u64,
    max_count: u64,
    format: *const u8,
    locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    let cap = if max_count == u64::MAX { buffer_count } else { buffer_count.min(max_count.saturating_add(1)) };
    ucrt_stdio_common_vsprintf(options, buffer, cap, format, locale, arg_list)
}

extern "win64" fn crt_stdio_common_vsnwprintf_s(
    options: u64,
    buffer: *mut u16,
    buffer_count: u64,
    max_count: u64,
    format: *const u16,
    locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    let cap = if max_count == u64::MAX { buffer_count } else { buffer_count.min(max_count.saturating_add(1)) };
    ext_stdio_common_vswprintf_s(options, buffer, cap, format, locale, arg_list)
}

extern "win64" fn crt_recalloc(ptr: *mut u8, count: u64, size: u64) -> *mut u8 {
    let total = count.saturating_mul(size);
    if ptr.is_null() {
        return msvcrt_calloc(count, size);
    }
    msvcrt_realloc(ptr, total)
}

extern "win64" fn crt_aligned_realloc(ptr: *mut u8, size: u64, _align: u64) -> *mut u8 {
    msvcrt_realloc(ptr, size)
}

// --- Math helpers ---
extern "win64" fn crt_floor(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() { return x; }
    let t = (x as i64) as f64;
    if x < t { t - 1.0 } else { t }
}
extern "win64" fn crt_floorf(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() { return x; }
    let t = (x as i64) as f32;
    if x < t { t - 1.0 } else { t }
}
extern "win64" fn crt_ceil(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() { return x; }
    let t = (x as i64) as f64;
    if x > t { t + 1.0 } else { t }
}
extern "win64" fn crt_trunc(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() { return x; }
    (x as i64) as f64
}
extern "win64" fn crt_truncf(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() { return x; }
    (x as i64) as f32
}
extern "win64" fn crt_round(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() { return x; }
    if x >= 0.0 { crt_floor(x + 0.5) } else { crt_ceil(x - 0.5) }
}
extern "win64" fn crt_fmod(x: f64, y: f64) -> f64 {
    if y == 0.0 || x.is_nan() || y.is_nan() || x.is_infinite() { return f64::NAN; }
    x - crt_trunc(x / y) * y
}
extern "win64" fn crt_fmodf(x: f32, y: f32) -> f32 {
    crt_fmod(f64::from(x), f64::from(y)) as f32
}
extern "win64" fn crt_copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & !(1u32 << 31)) | (y.to_bits() & (1u32 << 31)))
}
extern "win64" fn crt_isnan(x: f64) -> i32 { i32::from(x.is_nan()) }
extern "win64" fn crt_finite(x: f64) -> i32 { i32::from(x.is_finite()) }
extern "win64" fn crt_fdclass(x: f32) -> i16 {
    if x.is_nan() { 2 } else if x.is_infinite() { 1 } else if x == 0.0 { 0 } else if x.is_subnormal() { -2 } else { -1 }
}
extern "win64" fn crt_fdsign(x: f32) -> i32 { i32::from((x.to_bits() >> 31) != 0) }
extern "win64" fn crt_dsign(x: f64) -> i32 { i32::from((x.to_bits() >> 63) != 0) }
extern "win64" fn crt_chgsign(x: f64) -> f64 { -x }
extern "win64" fn crt_chgsignf(x: f32) -> f32 { -x }
extern "win64" fn crt_expf(x: f32) -> f32 { super::ucrt_ext::ext_exp(f64::from(x)) as f32 }
extern "win64" fn crt_log10(x: f64) -> f64 { super::ucrt_ext::ext_log(x) / core::f64::consts::LN_10 }
extern "win64" fn crt_log10f(x: f32) -> f32 { (super::ucrt_ext::ext_log(f64::from(x)) / core::f64::consts::LN_10) as f32 }
extern "win64" fn crt_log2(x: f64) -> f64 { super::ucrt_ext::ext_log(x) / core::f64::consts::LN_2 }
extern "win64" fn crt_log2f(x: f32) -> f32 { (super::ucrt_ext::ext_log(f64::from(x)) / core::f64::consts::LN_2) as f32 }
pub(super) extern "win64" fn crt_pow(base: f64, exp: f64) -> f64 {
    if exp == 0.0 { return 1.0; }
    if base == 0.0 { return if exp > 0.0 { 0.0 } else { f64::INFINITY }; }
    if base < 0.0 {
        let ei = exp as i64;
        if (ei as f64) == exp {
            let v = super::ucrt_ext::ext_exp(exp * super::ucrt_ext::ext_log(-base));
            return if (ei & 1) != 0 { -v } else { v };
        }
        return f64::NAN;
    }
    super::ucrt_ext::ext_exp(exp * super::ucrt_ext::ext_log(base))
}
extern "win64" fn crt_tan(x: f64) -> f64 {
    let s = super::ucrt::ucrt_sin(x);
    let c = super::ucrt::ucrt_cos(x);
    s / c
}
extern "win64" fn crt_tanf(x: f32) -> f32 { crt_tan(f64::from(x)) as f32 }
extern "win64" fn crt_atan(x: f64) -> f64 { super::ucrt::ucrt_atan2(x, 1.0) }
extern "win64" fn crt_atanf(x: f32) -> f32 { super::ucrt::ucrt_atan2(f64::from(x), 1.0) as f32 }
extern "win64" fn crt_atan2f(y: f32, x: f32) -> f32 { super::ucrt::ucrt_atan2(f64::from(y), f64::from(x)) as f32 }
extern "win64" fn crt_asin(x: f64) -> f64 {
    if !(-1.0..=1.0).contains(&x) { return f64::NAN; }
    super::ucrt::ucrt_atan2(x, super::ucrt::ucrt_sqrt(1.0 - x * x))
}
extern "win64" fn crt_asinf(x: f32) -> f32 { crt_asin(f64::from(x)) as f32 }
extern "win64" fn crt_acos(x: f64) -> f64 {
    if !(-1.0..=1.0).contains(&x) { return f64::NAN; }
    super::ucrt::ucrt_atan2(super::ucrt::ucrt_sqrt(1.0 - x * x), x)
}
pub(super) fn crt_sinh_f64(x: f64) -> f64 {
    0.5 * (super::ucrt_ext::ext_exp(x) - super::ucrt_ext::ext_exp(-x))
}
pub(super) fn crt_cosh_f64(x: f64) -> f64 {
    0.5 * (super::ucrt_ext::ext_exp(x) + super::ucrt_ext::ext_exp(-x))
}
pub(super) fn crt_tanh_f64(x: f64) -> f64 {
    let ep = super::ucrt_ext::ext_exp(x);
    let em = super::ucrt_ext::ext_exp(-x);
    (ep - em) / (ep + em)
}
extern "win64" fn crt_sinh(x: f64) -> f64 {
    crt_sinh_f64(x)
}
extern "win64" fn crt_cosh(x: f64) -> f64 {
    crt_cosh_f64(x)
}
extern "win64" fn crt_tanh(x: f64) -> f64 {
    crt_tanh_f64(x)
}
extern "win64" fn crt_ldexpf(x: f32, exp: i32) -> f32 {
    (f64::from(x) * crt_pow(2.0, f64::from(exp))) as f32
}

// --- Timezone & UCRT 64-bit time/locale pointer functions ---

extern "win64" fn crt_timezone() -> *mut i32 {
    core::ptr::addr_of!(CRT_TIMEZONE).cast::<i32>().cast_mut()
}
extern "win64" fn crt_daylight() -> *mut i32 {
    core::ptr::addr_of!(CRT_DAYLIGHT).cast::<i32>().cast_mut()
}
extern "win64" fn crt_dstbias() -> *mut i32 {
    core::ptr::addr_of!(CRT_DSTBIAS).cast::<i32>().cast_mut()
}
extern "win64" fn crt_tzname() -> *mut *mut u8 {
    CRT_TZNAME.as_ptr().cast::<*mut u8>().cast_mut()
}
extern "win64" fn crt_tzset() {}
extern "win64" fn crt_get_timezone(out: *mut i32) -> i32 {
    if out.is_null() { return 22; }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out.write_unaligned(CRT_TIMEZONE.load(Ordering::Acquire)) };
    0
}
extern "win64" fn crt_get_daylight(out: *mut i32) -> i32 {
    if out.is_null() { return 22; }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out.write_unaligned(CRT_DAYLIGHT.load(Ordering::Acquire)) };
    0
}
extern "win64" fn crt_get_dstbias(out: *mut i32) -> i32 {
    if out.is_null() { return 22; }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out.write_unaligned(CRT_DSTBIAS.load(Ordering::Acquire)) };
    0
}
extern "win64" fn crt_get_tzname(
    ret_sz: *mut usize,
    buf: *mut u8,
    buf_sz: usize,
    _idx: i32,
) -> i32 {
    let s = b"UTC\0";
    if !ret_sz.is_null() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { ret_sz.write_unaligned(s.len()) };
    }
    if !buf.is_null() && buf_sz >= s.len() {
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), buf, s.len()) };
    }
    0
}
extern "win64" fn crt_p_mb_cur_max() -> *mut i32 {
    core::ptr::addr_of!(CRT_MB_CUR_MAX).cast::<i32>().cast_mut()
}
extern "win64" fn crt_mb_cur_max_l(_loc: *const u8) -> i32 { 1 }
extern "win64" fn crt_pwctype_func() -> *const u16 {
    super::convert_locale::pctype_table_ptr()
}
extern "win64" fn crt_wcserror(_errnum: i32) -> *const u16 {
    static ERR_W: [u16; 6] = [b'E' as u16, b'r' as u16, b'r' as u16, b'o' as u16, b'r' as u16, 0];
    ERR_W.as_ptr()
}
extern "win64" fn crt_get_pgmptr(out: *mut *mut u8) -> i32 {
    ensure_argv_initialized();
    if out.is_null() { return 22; }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out.write_unaligned(CRT_PGMPTR.load(Ordering::Acquire)) };
    0
}
extern "win64" fn crt_get_wpgmptr(out: *mut *mut u16) -> i32 {
    ensure_argv_initialized();
    if out.is_null() { return 22; }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out.write_unaligned(CRT_WPGMPTR.load(Ordering::Acquire)) };
    0
}
extern "win64" fn crt_get_fmode(out: *mut i32) -> i32 {
    if out.is_null() { return 22; }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { out.write_unaligned(CRT_FMODE.load(Ordering::Acquire)) };
    0
}
extern "win64" fn crt_p_iob() -> *mut u8 {
    super::ucrt::ucrt_acrt_iob_func(0).cast::<u8>()
}

fn unix_secs_to_tm(secs: i64) -> [i32; 9] {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as i32;
    let min = ((rem % 3600) / 60) as i32;
    let sec = (rem % 60) as i32;
    let wday = ((days + 4).rem_euclid(7)) as i32;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as i32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as i32;
    if m <= 2 { y += 1; }
    let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    const MDAYS: [i32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let yday = MDAYS[(m - 1).clamp(0, 11) as usize] + (d - 1) + i32::from(is_leap && m > 2);
    [sec, min, hour, d, m - 1, (y - 1900) as i32, wday, yday, 0]
}

fn tm_to_unix_secs(tm: &[i32; 9]) -> i64 {
    let mut y = i64::from(tm[5]) + 1900;
    let mut m = i64::from(tm[4]) + 1;
    let d = i64::from(tm[3]);
    if m <= 2 { y -= 1; m += 12; }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (m - 3) as u64 + 2) / 5 + (d.max(1) as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days * 86_400 + i64::from(tm[2]) * 3600 + i64::from(tm[1]) * 60 + i64::from(tm[0])
}

extern "win64" fn crt_time64(out: *mut i64) -> i64 {
    let ns = crate::platform::syscall::sys_clock_gettime_realtime_ns().unwrap_or(0);
    let secs = i64::try_from(ns / 1_000_000_000).unwrap_or(0);
    if !out.is_null() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { out.write_unaligned(secs) };
    }
    secs
}

extern "win64" fn crt_ftime64_s(tp: *mut u8) -> i32 {
    if tp.is_null() { return 22; }
    let ns = crate::platform::syscall::sys_clock_gettime_realtime_ns().unwrap_or(0);
    let secs = i64::try_from(ns / 1_000_000_000).unwrap_or(0);
    let ms = u16::try_from((ns % 1_000_000_000) / 1_000_000).unwrap_or(0);
    // struct __timeb64: time (i64 @ 0), millitm (u16 @ 8), timezone (i16 @ 10), dstflag (i16 @ 12)
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    unsafe {
        tp.cast::<i64>().write_unaligned(secs);
        tp.add(8).cast::<u16>().write_unaligned(ms);
        tp.add(10).cast::<i16>().write_unaligned(0);
        tp.add(12).cast::<i16>().write_unaligned(0);
    }
    0
}

extern "win64" fn crt_ftime64(tp: *mut u8) {
    let _ = crt_ftime64_s(tp);
}

extern "win64" fn crt_gmtime64_s(out_tm: *mut i32, timer: *const i64) -> i32 {
    if out_tm.is_null() || timer.is_null() { return 22; }
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    let secs = unsafe { timer.read_unaligned() };
    let tm = unix_secs_to_tm(secs);
    for (i, &v) in tm.iter().enumerate() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { out_tm.add(i).write_unaligned(v) };
    }
    0
}

pub(super) extern "win64" fn crt_gmtime64(timer: *const i64) -> *mut i32 {
    if timer.is_null() { return core::ptr::null_mut(); }
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    let secs = unsafe { timer.read_unaligned() };
    let tm = unix_secs_to_tm(secs);
    // SAFETY: `current_thread_context` mengembalikan `None` bila `GS` belum terpasang.
    if let Some(ctx) = unsafe { ThreadContext::current_thread_context() } {
        // SAFETY: `ctx` valid selama thread aktif berjalan sehingga `crt_tm_buf` eksklusif.
        let buf = unsafe { (*ctx).crt_tm_buf_mut_ptr() };
        for (i, &v) in tm.iter().enumerate() {
            // SAFETY: `buf` menunjuk `[i32; 9]` milik eksklusif `ThreadContext` thread ini.
            unsafe { buf.add(i).write_unaligned(v) };
        }
        return buf;
    }
    let mut guard = FALLBACK_TM.lock();
    *guard = tm;
    guard.as_mut_ptr()
}

extern "win64" fn crt_mktime64(tm_ptr: *mut i32) -> i64 {
    if tm_ptr.is_null() { return -1; }
    let mut tm = [0i32; 9];
    for (i, slot) in tm.iter_mut().enumerate() {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        *slot = unsafe { tm_ptr.add(i).read_unaligned() };
    }
    let secs = tm_to_unix_secs(&tm);
    let norm = unix_secs_to_tm(secs);
    for (i, &v) in norm.iter().enumerate() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { tm_ptr.add(i).write_unaligned(v) };
    }
    secs
}

/// resolve_ucrt_startup_math_symbol - Resolver simbol startup MSVC UCRT dan math/string UE4.
pub(super) fn resolve_ucrt_startup_math_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "__p__commode" => (crt_p_commode as *const ()).addr(),
        "__p__fmode" => (crt_p_fmode as *const ()).addr(),
        "__p___argc" => (crt_p_argc as *const ()).addr(),
        "__p___argv" => (crt_p_argv as *const ()).addr(),
        "__p___wargv" => (crt_p_wargv as *const ()).addr(),
        "__p__environ" => (crt_p_environ as *const ()).addr(),
        "__p__wenviron" => (crt_p_wenviron as *const ()).addr(),
        "__p__pgmptr" => (crt_p_pgmptr as *const ()).addr(),
        "__p__wpgmptr" => (crt_p_wpgmptr as *const ()).addr(),
        "_configure_wide_argv" => (crt_configure_wide_argv as *const ()).addr(),
        "_initialize_wide_environment" => (crt_initialize_wide_environment as *const ()).addr(),
        "_get_initial_narrow_environment" => (crt_get_initial_narrow_env as *const ()).addr(),
        "_get_initial_wide_environment" => (crt_get_initial_wide_env as *const ()).addr(),
        "_get_wide_winmain_command_line" => (crt_get_wide_winmain_cmdline as *const ()).addr(),
        "_get_narrow_winmain_command_line" => (crt_get_narrow_winmain_cmdline as *const ()).addr(),
        "_set_app_type" => (crt_set_app_type as *const ()).addr(),
        "_set_fmode" => (crt_set_fmode as *const ()).addr(),
        "_set_new_mode" => (crt_set_new_mode as *const ()).addr(),
        "_controlfp_s" => (crt_controlfp_s as *const ()).addr(),
        "_register_thread_local_exe_atexit_callback" => (crt_reg_tls_atexit as *const ()).addr(),
        "_c_exit" => (crt_c_exit as *const ()).addr(),
        "exit" => (crt_exit as *const ()).addr(),
        "_set_invalid_parameter_handler" => (crt_set_inv_handler as *const ()).addr(),
        "_set_purecall_handler" => (crt_set_pure_handler as *const ()).addr(),
        "__doserrno" => (crt_doserrno as *const ()).addr(),
        "__sys_errlist" => (crt_sys_errlist as *const ()).addr(),
        "wcscpy" => (crt_wcscpy as *const ()).addr(),
        "wcsncpy" => (crt_wcsncpy as *const ()).addr(),
        "wcscat" => (crt_wcscat as *const ()).addr(),
        "wcschr" => (crt_wcschr as *const ()).addr(),
        "_wcsnicmp" => (crt_wcsnicmp as *const ()).addr(),
        "_stricmp" => (crt_stricmp as *const ()).addr(),
        "_strnicmp" => (crt_strnicmp as *const ()).addr(),
        "strpbrk" => (crt_strpbrk as *const ()).addr(),
        "strspn" => (crt_strspn as *const ()).addr(),
        "__stdio_common_vswprintf" => (crt_stdio_common_vswprintf as *const ()).addr(),
        "__stdio_common_vsnprintf_s" => (crt_stdio_common_vsnprintf_s as *const ()).addr(),
        "__stdio_common_vsnwprintf_s" => (crt_stdio_common_vsnwprintf_s as *const ()).addr(),
        "_recalloc" => (crt_recalloc as *const ()).addr(),
        "_aligned_realloc" => (crt_aligned_realloc as *const ()).addr(),
        "floor" => (crt_floor as *const ()).addr(),
        "floorf" => (crt_floorf as *const ()).addr(),
        "ceil" => (crt_ceil as *const ()).addr(),
        "trunc" => (crt_trunc as *const ()).addr(),
        "truncf" => (crt_truncf as *const ()).addr(),
        "round" => (crt_round as *const ()).addr(),
        "fmod" => (crt_fmod as *const ()).addr(),
        "fmodf" => (crt_fmodf as *const ()).addr(),
        "copysignf" => (crt_copysignf as *const ()).addr(),
        "_isnan" => (crt_isnan as *const ()).addr(),
        "_finite" => (crt_finite as *const ()).addr(),
        "_fdclass" => (crt_fdclass as *const ()).addr(),
        "_fdsign" => (crt_fdsign as *const ()).addr(),
        "_dsign" => (crt_dsign as *const ()).addr(),
        "_chgsign" => (crt_chgsign as *const ()).addr(),
        "_chgsignf" => (crt_chgsignf as *const ()).addr(),
        "expf" => (crt_expf as *const ()).addr(),
        "log10" => (crt_log10 as *const ()).addr(),
        "log10f" => (crt_log10f as *const ()).addr(),
        "log2" => (crt_log2 as *const ()).addr(),
        "log2f" => (crt_log2f as *const ()).addr(),
        "pow" => (crt_pow as *const ()).addr(),
        "tan" => (crt_tan as *const ()).addr(),
        "tanf" => (crt_tanf as *const ()).addr(),
        "atan" => (crt_atan as *const ()).addr(),
        "atanf" => (crt_atanf as *const ()).addr(),
        "atan2f" => (crt_atan2f as *const ()).addr(),
        "asin" => (crt_asin as *const ()).addr(),
        "asinf" => (crt_asinf as *const ()).addr(),
        "acos" => (crt_acos as *const ()).addr(),
        "sinh" => (crt_sinh as *const ()).addr(),
        "cosh" => (crt_cosh as *const ()).addr(),
        "tanh" => (crt_tanh as *const ()).addr(),
        "ldexpf" => (crt_ldexpf as *const ()).addr(),
        "__timezone" | "__p__timezone" => (crt_timezone as *const ()).addr(),
        "__daylight" | "__p__daylight" => (crt_daylight as *const ()).addr(),
        "__dstbias" | "__p__dstbias" => (crt_dstbias as *const ()).addr(),
        "__tzname" | "__p__tzname" => (crt_tzname as *const ()).addr(),
        "_tzset" | "tzset" => (crt_tzset as *const ()).addr(),
        "_get_timezone" => (crt_get_timezone as *const ()).addr(),
        "_get_daylight" => (crt_get_daylight as *const ()).addr(),
        "_get_dstbias" => (crt_get_dstbias as *const ()).addr(),
        "_get_tzname" => (crt_get_tzname as *const ()).addr(),
        "__p___mb_cur_max" => (crt_p_mb_cur_max as *const ()).addr(),
        "___mb_cur_max_l_func" => (crt_mb_cur_max_l as *const ()).addr(),
        "__pwctype_func" => (crt_pwctype_func as *const ()).addr(),
        "__wcserror" => (crt_wcserror as *const ()).addr(),
        "_get_pgmptr" => (crt_get_pgmptr as *const ()).addr(),
        "_get_wpgmptr" => (crt_get_wpgmptr as *const ()).addr(),
        "_get_fmode" => (crt_get_fmode as *const ()).addr(),
        "__p__iob" | "__iob_func" => (crt_p_iob as *const ()).addr(),
        "_time64" => (crt_time64 as *const ()).addr(),
        "_ftime64" => (crt_ftime64 as *const ()).addr(),
        "_ftime64_s" => (crt_ftime64_s as *const ()).addr(),
        "_gmtime64" | "_localtime64" => (crt_gmtime64 as *const ()).addr(),
        "_gmtime64_s" | "_localtime64_s" => (crt_gmtime64_s as *const ()).addr(),
        "_mktime64" | "_mkgmtime64" => (crt_mktime64 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
