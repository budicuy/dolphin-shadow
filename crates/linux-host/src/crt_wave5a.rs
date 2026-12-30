// Copyright (c) budicuy by dolphin developer 2026
//! 36 simbol UCRT tambahan untuk `msvcrt.dll`, 15 simbol `vcruntime140.dll`, dan fallback `msvcp140.dll` / `concrt140.dll`.

use core::arch::asm;
use core::sync::atomic::{AtomicI32, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::core::nt_types::ModuleHandle;

use crate::define_traced_stub;
use crate::msvcrt_api::{
    CrtFile, c_str_bytes, count_format_args, format_minimal_bytes, lookup_open_crt_fd_any,
    msvcrt_abort, msvcrt_getc, msvcrt_iob_func, msvcrt_memchr, msvcrt_memcmp, msvcrt_memcpy,
    msvcrt_memmove, msvcrt_memset, msvcrt_vfprintf, set_crt_errno,
};
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{FileDescriptor, SEEK_CUR, SEEK_END, SEEK_SET, sys_close, sys_lseek};
use crate::runtime::traced_stub::{StubReturnKind, log_traced_stub_once};
use crate::win64_api::{trace_named_call, with_active_runtime};

/// Handle sintetis modul builtin `vcruntime140.dll` (`FallbackAfterDisk`).
pub const BUILTIN_VCRUNTIME140_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0027);
/// Handle sintetis modul builtin `msvcp140.dll` (`FallbackAfterDisk`).
pub const BUILTIN_MSVCP140_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0028);
/// Handle sintetis modul builtin `concrt140.dll` (`FallbackAfterDisk`).
pub const BUILTIN_CONCRT140_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0029);

const CRT_EBADF: i32 = 9;
const CRT_EINVAL: i32 = 22;
const CRT_ENOENT: i32 = 2;

type OnexitList = SmallVec<[(u64, u64); 32]>;
type CrtOwnedFdList = SmallVec<[(i32, FileDescriptor); 16]>;

static MAX_STDIO_LIMIT: AtomicI32 = AtomicI32::new(512);
static ONEXIT_ENTRIES: FutexLock<Option<OnexitList>> = FutexLock::new(None);
static NEXT_CRT_FD: AtomicI32 = AtomicI32::new(3);
static CRT_OWNED_FDS: FutexLock<Option<CrtOwnedFdList>> = FutexLock::new(None);

/// OnexitTableLayout - Layout ABI `_onexit_table_t` Windows x64 (`24` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnexitTableLayout {
    /// Awal tabel (`_first`).
    pub first: u64,
    /// Akhir entri terpakai (`_last`).
    pub last: u64,
    /// Kapasitas akhir tabel (`_end`).
    pub end: u64,
}

const _: () = assert!(core::mem::size_of::<OnexitTableLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(OnexitTableLayout, last) == 8);
const _: () = assert!(core::mem::offset_of!(OnexitTableLayout, end) == 16);

fn hw_sqrt_f64(value: f64) -> f64 {
    if value.is_nan() || value < 0.0 {
        return f64::NAN;
    }
    let out: f64;
    // SAFETY: Instruksi SSE2 `sqrtsd` selalu tersedia di x86-64 tanpa efek memori samping.
    unsafe {
        asm!("sqrtsd {out}, {val}", val = in(xmm_reg) value, out = out(xmm_reg) out, options(nomem, nostack, pure));
    }
    out
}

fn hw_sqrt_f32(value: f32) -> f32 {
    if value.is_nan() || value < 0.0 {
        return f32::NAN;
    }
    let out: f32;
    // SAFETY: Instruksi SSE `sqrtss` selalu tersedia di x86-64 tanpa efek memori samping.
    unsafe {
        asm!("sqrtss {out}, {val}", val = in(xmm_reg) value, out = out(xmm_reg) out, options(nomem, nostack, pure));
    }
    out
}

fn trunc_f64(value: f64) -> f64 {
    if !value.is_finite() || value == 0.0 {
        return value;
    }
    let bits = value.to_bits();
    let sign = bits & (1u64 << 63);
    let exp = i32::try_from((bits >> 52) & 0x7FF).unwrap_or(0) - 1023;
    if exp < 0 {
        return f64::from_bits(sign);
    }
    if exp >= 52 {
        return value;
    }
    let frac_mask = (1u64 << (52 - exp)) - 1;
    f64::from_bits(bits & !frac_mask)
}

fn sin_cos_reduced(x: f64) -> (f64, f64) {
    if !x.is_finite() {
        return (f64::NAN, f64::NAN);
    }
    let half_pi = core::f64::consts::FRAC_PI_2;
    let inv_half_pi = 1.0 / half_pi;
    let k_float = trunc_f64(x * inv_half_pi + if x >= 0.0 { 0.5 } else { -0.5 });
    let r = x - k_float * half_pi;
    let r2 = r * r;
    // Polinomial Taylor hingga orde 13 di [-pi/4, pi/4].
    let sin_r = r * (1.0 - r2 * (1.0 / 6.0 - r2 * (1.0 / 120.0 - r2 * (1.0 / 5_040.0 - r2 * (1.0 / 362_880.0 - r2 / 39_916_800.0)))));
    let cos_r = 1.0 - r2 * (0.5 - r2 * (1.0 / 24.0 - r2 * (1.0 / 720.0 - r2 * (1.0 / 40_320.0 - r2 / 3_628_800.0))));
    let quad = ((k_float as i64).rem_euclid(4)) as u8;
    match quad {
        0 => (sin_r, cos_r),
        1 => (cos_r, -sin_r),
        2 => (-sin_r, -cos_r),
        _ => (-cos_r, sin_r),
    }
}

fn atan_unit(z: f64) -> f64 {
    // Gunakan identitas tan(pi/6) = 1/sqrt(3) agar argumen polinomial sangat kecil.
    let abs_z = z.abs();
    let sign = if z < 0.0 { -1.0 } else { 1.0 };
    if abs_z > 1.0 {
        return sign * (core::f64::consts::FRAC_PI_2 - atan_unit(1.0 / abs_z));
    }
    let threshold = 0.267_949_192_431_122_7; // tan(pi/12)
    if abs_z > threshold {
        let sqrt3 = 1.732_050_807_568_877_2;
        let t = (abs_z * sqrt3 - 1.0) / (sqrt3 + abs_z);
        return sign * (core::f64::consts::FRAC_PI_6 + atan_unit(t));
    }
    let t2 = abs_z * abs_z;
    let poly = abs_z
        * (1.0
            - t2 * (1.0 / 3.0
                - t2 * (1.0 / 5.0
                    - t2 * (1.0 / 7.0 - t2 * (1.0 / 9.0 - t2 / 11.0)))));
    sign * poly
}

fn parse_atoi_bytes(bytes: &[u8]) -> i32 {
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    let mut negative = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            negative = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    let mut acc: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        let digit = i64::from(bytes[i] - b'0');
        acc = acc.saturating_mul(10).saturating_add(digit);
        i += 1;
    }
    let signed = if negative { acc.saturating_neg() } else { acc };
    i32::try_from(signed.clamp(i64::from(i32::MIN), i64::from(i32::MAX))).unwrap_or(0)
}

fn parse_atof_bytes(bytes: &[u8]) -> f64 {
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    let mut negative = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            negative = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    let mut value = 0.0f64;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value * 10.0 + f64::from(bytes[i] - b'0');
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let mut scale = 0.1f64;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            value += f64::from(bytes[i] - b'0') * scale;
            scale *= 0.1;
            i += 1;
        }
    }
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        i += 1;
        let mut exp_neg = false;
        if i < bytes.len() {
            if bytes[i] == b'-' {
                exp_neg = true;
                i += 1;
            } else if bytes[i] == b'+' {
                i += 1;
            }
        }
        let mut exp: i32 = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            exp = exp.saturating_mul(10).saturating_add(i32::from(bytes[i] - b'0')).min(308);
            i += 1;
        }
        let mut pow10 = 1.0f64;
        for _ in 0..exp {
            pow10 *= 10.0;
        }
        if exp_neg {
            value /= pow10;
        } else {
            value *= pow10;
        }
    }
    if negative { -value } else { value }
}

// --- 36 handler UCRT tambahan untuk `msvcrt.dll` ---

extern "win64" fn ucrt_acrt_iob_func(index: u32) -> *mut CrtFile {
    let base = msvcrt_iob_func();
    if index >= 3 {
        return core::ptr::null_mut();
    }
    // SAFETY: `STANDARD_IOB` memiliki tepat 3 entri (`stdin`/`stdout`/`stderr`).
    unsafe { base.add(usize::try_from(index).unwrap_or(0)) }
}

extern "win64" fn ucrt_stdio_common_vfprintf(
    _options: u64,
    stream: *mut CrtFile,
    format: *const u8,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    msvcrt_vfprintf(stream, format, arg_list)
}

extern "win64" fn ucrt_stdio_common_vsprintf(
    _options: u64,
    buffer: *mut u8,
    buffer_count: u64,
    format: *const u8,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    let Some(fmt_bytes) = c_str_bytes(format) else {
        return -1;
    };
    let needed = count_format_args(fmt_bytes);
    let mut args = [0u64; 16];
    if !arg_list.is_null() {
        for (idx, dst) in args.iter_mut().take(needed).enumerate() {
            // SAFETY: Pemanggil Win64 menyediakan minimal `needed` slot argumen variadik 8-byte.
            *dst = unsafe { arg_list.add(idx).read() };
        }
    }
    let formatted = format_minimal_bytes(fmt_bytes, &args[..needed]);
    let total_len = i32::try_from(formatted.len()).unwrap_or(0);
    if !buffer.is_null() && buffer_count > 0 {
        let cap = usize::try_from(buffer_count).unwrap_or(0);
        let copy_len = formatted.len().min(cap.saturating_sub(1));
        // SAFETY: `buffer` writable sepanjang `buffer_count` byte.
        unsafe {
            core::ptr::copy_nonoverlapping(formatted.as_ptr(), buffer, copy_len);
            buffer.add(copy_len).write(0);
        }
    }
    total_len
}

extern "win64" fn ucrt_callnewh(_size: u64) -> i32 {
    0
}

extern "win64" fn ucrt_cexit() {
    trace_named_call("msvcrt.dll", "_cexit", 0);
}

extern "win64" fn ucrt_close(fd_num: i32) -> i32 {
    let real_fd = {
        let mut guard = CRT_OWNED_FDS.lock();
        guard.as_mut().and_then(|list| {
            let pos = list.iter().position(|(id, _)| *id == fd_num)?;
            Some(list.remove(pos).1)
        })
    };
    let Some(fd) = real_fd else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    match sys_close(fd) {
        Ok(()) => 0,
        Err(_) => {
            set_crt_errno(CRT_EBADF);
            -1
        }
    }
}

extern "win64" fn ucrt_configure_narrow_argv(_mode: i32) -> i32 {
    0
}

extern "win64" fn ucrt_crt_atexit(_func: u64) -> i32 {
    0
}

extern "win64" fn ucrt_initialize_onexit_table(table: *mut OnexitTableLayout) -> i32 {
    if table.is_null() {
        return -1;
    }
    let key = u64::try_from(table.addr()).unwrap_or(0);
    if let Some(entries) = ONEXIT_ENTRIES.lock().as_mut() {
        entries.retain(|(k, _)| *k != key);
    }
    // SAFETY: `table` non-null dan writable 24 byte.
    unsafe {
        table.write_unaligned(OnexitTableLayout {
            first: 0,
            last: 0,
            end: 0,
        });
    }
    0
}

extern "win64" fn ucrt_register_onexit_function(
    table: *mut OnexitTableLayout,
    func: u64,
) -> i32 {
    if table.is_null() {
        return -1;
    }
    if func == 0 {
        return 0;
    }
    let key = u64::try_from(table.addr()).unwrap_or(0);
    let mut guard = ONEXIT_ENTRIES.lock();
    let entries = guard.get_or_insert_with(SmallVec::new);
    entries.push((key, func));
    0
}

extern "win64" fn ucrt_execute_onexit_table(table: *mut OnexitTableLayout) -> i32 {
    if table.is_null() {
        return -1;
    }
    let key = u64::try_from(table.addr()).unwrap_or(0);
    let mut callbacks = SmallVec::<[u64; 16]>::new();
    {
        let mut guard = ONEXIT_ENTRIES.lock();
        if let Some(entries) = guard.as_mut() {
            let mut i = entries.len();
            while i > 0 {
                i -= 1;
                if entries[i].0 == key {
                    callbacks.push(entries.remove(i).1);
                }
            }
        }
    }
    for fn_addr in callbacks {
        let Ok(addr_usize) = usize::try_from(fn_addr) else {
            continue;
        };
        let ptr = core::ptr::with_exposed_provenance::<()>(addr_usize);
        // SAFETY: `fn_addr` didaftarkan pemanggil melalui `_register_onexit_function`.
        let cb: extern "win64" fn() -> i32 = unsafe { core::mem::transmute(ptr) };
        let _ = cb();
    }
    0
}

extern "win64" fn ucrt_fseeki64(stream: *mut CrtFile, offset: i64, origin: i32) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EINVAL);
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
    match sys_lseek(fd, offset, whence) {
        Ok(_) => {
            let _ = with_active_runtime(|state| {
                if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
                    // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
                    unsafe {
                        entry.as_mut().pushback = -1;
                        entry.as_mut().pushback_w = -1;
                    }
                }
            });
            0
        }
        Err(_) => -1,
    }
}

extern "win64" fn ucrt_get_stream_buffer_pointers(
    _stream: *mut CrtFile,
    base: *mut *mut u8,
    ptr: *mut *mut u8,
    cnt: *mut i32,
) -> i32 {
    if !base.is_null() {
        // SAFETY: `base` non-null dan writable 8 byte.
        unsafe { base.write(core::ptr::null_mut()) };
    }
    if !ptr.is_null() {
        // SAFETY: `ptr` non-null dan writable 8 byte.
        unsafe { ptr.write(core::ptr::null_mut()) };
    }
    if !cnt.is_null() {
        // SAFETY: `cnt` non-null dan writable 4 byte.
        unsafe { cnt.write(0) };
    }
    0
}

extern "win64" fn ucrt_getmaxstdio() -> i32 {
    MAX_STDIO_LIMIT.load(Ordering::Relaxed)
}

extern "win64" fn ucrt_setmaxstdio(new_max: i32) -> i32 {
    let clamped = new_max.clamp(20, 8192);
    MAX_STDIO_LIMIT.store(clamped, Ordering::Relaxed);
    clamped
}

extern "win64" fn ucrt_initialize_narrow_environment() -> i32 {
    0
}

extern "win64" fn ucrt_initterm_e(begin: *const u64, end: *const u64) -> i32 {
    if begin.is_null() || end.is_null() || begin >= end {
        return 0;
    }
    let mut cursor = begin;
    while cursor < end {
        // SAFETY: `cursor` berada di antara `begin` dan `end` sesuai kontrak `_initterm_e`.
        let raw_fn = unsafe { cursor.read() };
        if raw_fn != 0
            && let Ok(addr) = usize::try_from(raw_fn)
        {
            let ptr = core::ptr::with_exposed_provenance::<()>(addr);
            // SAFETY: Tabel `_initterm_e` berisi pointer fungsi `extern "win64" fn() -> i32`.
            let init_fn: extern "win64" fn() -> i32 = unsafe { core::mem::transmute(ptr) };
            let rc = init_fn();
            if rc != 0 {
                return rc;
            }
        }
        // SAFETY: `cursor < end` sehingga maju 1 elemen tetap di dalam rentang tabel.
        cursor = unsafe { cursor.add(1) };
    }
    0
}

extern "win64" fn ucrt_invalid_parameter_noinfo_noreturn() -> ! {
    trace_named_call("msvcrt.dll", "_invalid_parameter_noinfo_noreturn", 0);
    msvcrt_abort()
}

extern "win64" fn ucrt_lock_file(_stream: *mut CrtFile) {}
extern "win64" fn ucrt_unlock_file(_stream: *mut CrtFile) {}

extern "win64" fn ucrt_open_osfhandle(osfhandle: i64, _flags: i32) -> i32 {
    if osfhandle <= 0 {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let handle = windows_runtime::core::nt_types::Handle(u64::from_ne_bytes(osfhandle.to_ne_bytes()));
    let owned_fd = with_active_runtime(|state| {
        let windows_runtime::core::handle_table::HandleEntry::File(raw_fd) = state.handles.get(handle)?
        else {
            return None;
        };
        let _ = state.handles.remove(handle);
        Some(FileDescriptor::from_raw(raw_fd.0))
    })
    .flatten();
    let Some(real_fd) = owned_fd else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let crt_fd = NEXT_CRT_FD.fetch_add(1, Ordering::Relaxed);
    if crt_fd < 3 {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let mut guard = CRT_OWNED_FDS.lock();
    guard.get_or_insert_with(SmallVec::new).push((crt_fd, real_fd));
    crt_fd
}

extern "win64" fn ucrt_seh_filter_dll(_exception_num: u32, _info: *const u8) -> i32 {
    0
}

extern "win64" fn ucrt_sopen_s(
    pfh: *mut i32,
    _filename: *const u8,
    _oflag: i32,
    _shflag: i32,
    _pmode: i32,
) -> i32 {
    if !pfh.is_null() {
        // SAFETY: `pfh` non-null dan writable 4 byte.
        unsafe { pfh.write(-1) };
    }
    set_crt_errno(CRT_ENOENT);
    CRT_ENOENT
}

extern "win64" fn ucrt_acosf(x: f32) -> f32 {
    let xd = f64::from(x);
    if !xd.is_finite() || !(-1.0..=1.0).contains(&xd) {
        return f32::NAN;
    }
    (core::f64::consts::FRAC_PI_2 - atan_unit(xd / hw_sqrt_f64((1.0 - xd * xd).max(0.0)))) as f32
}

extern "win64" fn ucrt_atan2(y: f64, x: f64) -> f64 {
    if y.is_nan() || x.is_nan() {
        return f64::NAN;
    }
    if x > 0.0 {
        atan_unit(y / x)
    } else if x < 0.0 {
        if y >= 0.0 {
            atan_unit(y / x) + core::f64::consts::PI
        } else {
            atan_unit(y / x) - core::f64::consts::PI
        }
    } else if y > 0.0 {
        core::f64::consts::FRAC_PI_2
    } else if y < 0.0 {
        -core::f64::consts::FRAC_PI_2
    } else {
        0.0
    }
}

extern "win64" fn ucrt_atof(s: *const u8) -> f64 {
    let Some(bytes) = c_str_bytes(s) else {
        return 0.0;
    };
    parse_atof_bytes(bytes)
}

extern "win64" fn ucrt_atoi(s: *const u8) -> i32 {
    let Some(bytes) = c_str_bytes(s) else {
        return 0;
    };
    parse_atoi_bytes(bytes)
}

extern "win64" fn ucrt_cos(x: f64) -> f64 {
    sin_cos_reduced(x).1
}

extern "win64" fn ucrt_cosf(x: f32) -> f32 {
    sin_cos_reduced(f64::from(x)).1 as f32
}

extern "win64" fn ucrt_fgetc(stream: *mut CrtFile) -> i32 {
    msvcrt_getc(stream)
}

extern "win64" fn ucrt_modf(x: f64, iptr: *mut f64) -> f64 {
    let int_part = trunc_f64(x);
    if !iptr.is_null() {
        // SAFETY: `iptr` non-null dan writable 8 byte.
        unsafe { iptr.write(int_part) };
    }
    if x.is_infinite() {
        0.0f64.copysign(x)
    } else {
        x - int_part
    }
}

extern "win64" fn ucrt_sin(x: f64) -> f64 {
    sin_cos_reduced(x).0
}

extern "win64" fn ucrt_sinf(x: f32) -> f32 {
    sin_cos_reduced(f64::from(x)).0 as f32
}

extern "win64" fn ucrt_sqrt(x: f64) -> f64 {
    hw_sqrt_f64(x)
}

extern "win64" fn ucrt_sqrtf(x: f32) -> f32 {
    hw_sqrt_f32(x)
}

extern "win64" fn ucrt_terminate() -> ! {
    msvcrt_abort()
}

/// resolve_ucrt_wave5a_symbol - Resolver 36 simbol UCRT tambahan untuk `msvcrt.dll`.
pub fn resolve_ucrt_wave5a_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "__acrt_iob_func" => (ucrt_acrt_iob_func as *const ()).addr(),
        "__stdio_common_vfprintf" => (ucrt_stdio_common_vfprintf as *const ()).addr(),
        "__stdio_common_vsprintf" => (ucrt_stdio_common_vsprintf as *const ()).addr(),
        "_callnewh" => (ucrt_callnewh as *const ()).addr(),
        "_cexit" => (ucrt_cexit as *const ()).addr(),
        "_close" => (ucrt_close as *const ()).addr(),
        "_configure_narrow_argv" => (ucrt_configure_narrow_argv as *const ()).addr(),
        "_crt_atexit" => (ucrt_crt_atexit as *const ()).addr(),
        "_execute_onexit_table" => (ucrt_execute_onexit_table as *const ()).addr(),
        "_fseeki64" => (ucrt_fseeki64 as *const ()).addr(),
        "_get_stream_buffer_pointers" => (ucrt_get_stream_buffer_pointers as *const ()).addr(),
        "_getmaxstdio" => (ucrt_getmaxstdio as *const ()).addr(),
        "_initialize_narrow_environment" => (ucrt_initialize_narrow_environment as *const ()).addr(),
        "_initialize_onexit_table" => (ucrt_initialize_onexit_table as *const ()).addr(),
        "_initterm_e" => (ucrt_initterm_e as *const ()).addr(),
        "_invalid_parameter_noinfo_noreturn" => {
            (ucrt_invalid_parameter_noinfo_noreturn as *const ()).addr()
        }
        "_lock_file" => (ucrt_lock_file as *const ()).addr(),
        "_open_osfhandle" => (ucrt_open_osfhandle as *const ()).addr(),
        "_register_onexit_function" => (ucrt_register_onexit_function as *const ()).addr(),
        "_seh_filter_dll" => (ucrt_seh_filter_dll as *const ()).addr(),
        "_setmaxstdio" => (ucrt_setmaxstdio as *const ()).addr(),
        "_sopen_s" => (ucrt_sopen_s as *const ()).addr(),
        "_unlock_file" => (ucrt_unlock_file as *const ()).addr(),
        "acosf" => (ucrt_acosf as *const ()).addr(),
        "atan2" => (ucrt_atan2 as *const ()).addr(),
        "atof" => (ucrt_atof as *const ()).addr(),
        "atoi" => (ucrt_atoi as *const ()).addr(),
        "cos" => (ucrt_cos as *const ()).addr(),
        "cosf" => (ucrt_cosf as *const ()).addr(),
        "fgetc" => (ucrt_fgetc as *const ()).addr(),
        "modf" => (ucrt_modf as *const ()).addr(),
        "sin" => (ucrt_sin as *const ()).addr(),
        "sinf" => (ucrt_sinf as *const ()).addr(),
        "sqrt" => (ucrt_sqrt as *const ()).addr(),
        "sqrtf" => (ucrt_sqrtf as *const ()).addr(),
        "terminate" => (ucrt_terminate as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- 15 handler `vcruntime140.dll` (`FallbackAfterDisk`) ---

pub(crate) extern "win64" fn vcr_c_specific_handler(
    _record: *const u8,
    _frame: u64,
    _ctx: *mut u8,
    _dispatcher: *mut u8,
) -> i32 {
    1 // ExceptionContinueSearch
}

extern "win64" fn vcr_cxx_frame_handler3(
    _record: *const u8,
    _frame: u64,
    _ctx: *mut u8,
    _dispatcher: *mut u8,
) -> i32 {
    1 // ExceptionContinueSearch
}

extern "win64" fn vcr_cxx_throw_exception(_object: *const u8, _throw_info: *const u8) -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("vcruntime140.dll", "_CxxThrowException", 0, &SEEN);
    msvcrt_abort()
}

extern "win64" fn vcr_purecall() -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("vcruntime140.dll", "_purecall", 0, &SEEN);
    msvcrt_abort()
}

extern "win64" fn vcr_rt_dynamic_cast(
    _inptr: *const u8,
    _vfdelta: i32,
    _srctype: *const u8,
    _targettype: *const u8,
    _is_ref: i32,
) -> *const u8 {
    core::ptr::null()
}

extern "win64" fn vcr_std_exception_copy(_src: *const u8, dst: *mut u8) {
    if !dst.is_null() && !_src.is_null() {
        // SAFETY: `__std_exception_data` berukuran 16 byte (`_What`, `_DoFree`).
        unsafe {
            core::ptr::copy_nonoverlapping(_src, dst, 16);
        }
    }
}

extern "win64" fn vcr_std_exception_destroy(data: *mut u8) {
    if !data.is_null() {
        // SAFETY: `__std_exception_data` berukuran 16 byte.
        unsafe {
            core::ptr::write_bytes(data, 0, 16);
        }
    }
}

extern "win64" fn vcr_std_terminate() -> ! {
    msvcrt_abort()
}

extern "win64" fn vcr_std_type_info_compare(lhs: *const u8, rhs: *const u8) -> i32 {
    if lhs == rhs {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    // Layout `__std_type_info_data` MSVC x64: `_UndecoratedName` (8 byte @ +0), `_DecoratedName` dimulai `?` @ +8.
    let mut idx = 0usize;
    loop {
        // SAFETY: Pemanggil `vcruntime140` menjamin `lhs`/`rhs` adalah `__std_type_info_data` valid berakhiran nol.
        let (a, b) = unsafe { (lhs.byte_add(9 + idx).read(), rhs.byte_add(9 + idx).read()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

extern "win64" fn vcr_std_type_info_destroy_list(_list: *mut u8) {}

/// resolve_vcruntime140_symbol - Resolver modul builtin `vcruntime140.dll` (15 simbol).
pub fn resolve_vcruntime140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "_CxxThrowException" => (vcr_cxx_throw_exception as *const ()).addr(),
        "__C_specific_handler" => (vcr_c_specific_handler as *const ()).addr(),
        "__CxxFrameHandler3" => (vcr_cxx_frame_handler3 as *const ()).addr(),
        "__RTDynamicCast" => (vcr_rt_dynamic_cast as *const ()).addr(),
        "__std_exception_copy" => (vcr_std_exception_copy as *const ()).addr(),
        "__std_exception_destroy" => (vcr_std_exception_destroy as *const ()).addr(),
        "__std_terminate" => (vcr_std_terminate as *const ()).addr(),
        "__std_type_info_compare" => (vcr_std_type_info_compare as *const ()).addr(),
        "__std_type_info_destroy_list" => (vcr_std_type_info_destroy_list as *const ()).addr(),
        "_purecall" => (vcr_purecall as *const ()).addr(),
        "memchr" => (msvcrt_memchr as *const ()).addr(),
        "memcmp" => (msvcrt_memcmp as *const ()).addr(),
        "memcpy" => (msvcrt_memcpy as *const ()).addr(),
        "memmove" => (msvcrt_memmove as *const ()).addr(),
        "memset" => (msvcrt_memset as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


// --- 118 fallback traced stubs `msvcp140.dll` (`FallbackAfterDisk`) ---
define_traced_stub!(msvcp140_stub_000, "msvcp140.dll", "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_001, "msvcp140.dll", "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_002, "msvcp140.dll", "??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_003, "msvcp140.dll", "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_004, "msvcp140.dll", "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_005, "msvcp140.dll", "??0?$codecvt@_WDU_Mbstatet@@@std@@QEAA@_K@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_006, "msvcp140.dll", "??0_Lockit@std@@QEAA@H@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_007, "msvcp140.dll", "??0task_continuation_context@Concurrency@@AEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_008, "msvcp140.dll", "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_009, "msvcp140.dll", "??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_010, "msvcp140.dll", "??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_011, "msvcp140.dll", "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_012, "msvcp140.dll", "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_013, "msvcp140.dll", "??1_Lockit@std@@QEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_014, "msvcp140.dll", "??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_015, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_016, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_017, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_018, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_019, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_020, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_021, "msvcp140.dll", "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_022, "msvcp140.dll", "??Bid@locale@std@@QEAA_KXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_023, "msvcp140.dll", "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_024, "msvcp140.dll", "??_7?$codecvt@_WDU_Mbstatet@@@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_025, "msvcp140.dll", "??_7_Facet_base@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_026, "msvcp140.dll", "??_7codecvt_base@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_027, "msvcp140.dll", "??_7facet@locale@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_028, "msvcp140.dll", "??_7ios_base@std@@6B@", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_029, "msvcp140.dll", "?GetCurrentThreadId@platform@details@Concurrency@@YAJXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_030, "msvcp140.dll", "?ReportUnhandledError@_ExceptionHolder@details@Concurrency@@AEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_031, "msvcp140.dll", "?_CallInContext@_ContextCallback@details@Concurrency@@QEBAXV?$function@$$A6AXXZ@std@@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_032, "msvcp140.dll", "?_Capture@_ContextCallback@details@Concurrency@@AEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_033, "msvcp140.dll", "?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_034, "msvcp140.dll", "?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_035, "msvcp140.dll", "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_036, "msvcp140.dll", "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_037, "msvcp140.dll", "?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_038, "msvcp140.dll", "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_039, "msvcp140.dll", "?_Gninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_040, "msvcp140.dll", "?_Incref@facet@locale@std@@UEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_041, "msvcp140.dll", "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_042, "msvcp140.dll", "?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_043, "msvcp140.dll", "?_Ios_base_dtor@ios_base@std@@CAXPEAV12@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_044, "msvcp140.dll", "?_Locimp_Addfac@_Locimp@locale@std@@CAXPEAV123@PEAVfacet@23@_K@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_045, "msvcp140.dll", "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_046, "msvcp140.dll", "?_LogCancelTask@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_047, "msvcp140.dll", "?_LogScheduleTask@_TaskEventLogger@details@Concurrency@@QEAAX_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_048, "msvcp140.dll", "?_LogTaskCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_049, "msvcp140.dll", "?_LogTaskExecutionCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_050, "msvcp140.dll", "?_LogWorkItemCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_051, "msvcp140.dll", "?_LogWorkItemStarted@_TaskEventLogger@details@Concurrency@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_052, "msvcp140.dll", "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@AEBV123@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_053, "msvcp140.dll", "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_054, "msvcp140.dll", "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_055, "msvcp140.dll", "?_Release_chore@details@Concurrency@@YAXPEAU_Threadpool_chore@12@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_056, "msvcp140.dll", "?_ReportUnobservedException@details@Concurrency@@YAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_057, "msvcp140.dll", "?_Reset@_ContextCallback@details@Concurrency@@AEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_058, "msvcp140.dll", "?_Rethrow_future_exception@std@@YAXVexception_ptr@1@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_059, "msvcp140.dll", "?_Schedule_chore@details@Concurrency@@YAHPEAU_Threadpool_chore@12@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_060, "msvcp140.dll", "?_Syserror_map@std@@YAPEBDH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_061, "msvcp140.dll", "?_Throw_C_error@std@@YAXH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_062, "msvcp140.dll", "?_Throw_future_error@std@@YAXAEBVerror_code@1@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_063, "msvcp140.dll", "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_064, "msvcp140.dll", "?_XGetLastError@std@@YAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_065, "msvcp140.dll", "?_Xbad_function_call@std@@YAXXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_066, "msvcp140.dll", "?_Xlength_error@std@@YAXPEBD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_067, "msvcp140.dll", "?_Xout_of_range@std@@YAXPEBD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_068, "msvcp140.dll", "?__ExceptionPtrAssign@@YAXPEAXPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_069, "msvcp140.dll", "?__ExceptionPtrCopy@@YAXPEAXPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_070, "msvcp140.dll", "?__ExceptionPtrCreate@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_071, "msvcp140.dll", "?__ExceptionPtrCurrentException@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_072, "msvcp140.dll", "?__ExceptionPtrDestroy@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_073, "msvcp140.dll", "?__ExceptionPtrRethrow@@YAXPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_074, "msvcp140.dll", "?__ExceptionPtrToBool@@YA_NPEBX@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_075, "msvcp140.dll", "?always_noconv@codecvt_base@std@@QEBA_NXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_076, "msvcp140.dll", "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_077, "msvcp140.dll", "?classic@locale@std@@SAAEBV12@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_078, "msvcp140.dll", "?exceptions@ios_base@std@@QEAAXH@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_079, "msvcp140.dll", "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_080, "msvcp140.dll", "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_081, "msvcp140.dll", "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_082, "msvcp140.dll", "?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_083, "msvcp140.dll", "?id@?$ctype@D@std@@2V0locale@2@A", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_084, "msvcp140.dll", "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_085, "msvcp140.dll", "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_086, "msvcp140.dll", "?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_087, "msvcp140.dll", "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_088, "msvcp140.dll", "?out@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEB_W1AEAPEB_WPEAD3AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_089, "msvcp140.dll", "?pubsetbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAPEAV12@PEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_090, "msvcp140.dll", "?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_091, "msvcp140.dll", "?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_092, "msvcp140.dll", "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_093, "msvcp140.dll", "?seekp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_094, "msvcp140.dll", "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_095, "msvcp140.dll", "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_096, "msvcp140.dll", "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_097, "msvcp140.dll", "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_098, "msvcp140.dll", "?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_099, "msvcp140.dll", "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_100, "msvcp140.dll", "?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_101, "msvcp140.dll", "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_102, "msvcp140.dll", "?uncaught_exception@std@@YA_NXZ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_103, "msvcp140.dll", "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_104, "msvcp140.dll", "?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_105, "msvcp140.dll", "?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_106, "msvcp140.dll", "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_107, "msvcp140.dll", "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_108, "msvcp140.dll", "_Cnd_broadcast", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_109, "msvcp140.dll", "_Cnd_destroy_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_110, "msvcp140.dll", "_Cnd_init_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_111, "msvcp140.dll", "_Cnd_register_at_thread_exit", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_112, "msvcp140.dll", "_Cnd_unregister_at_thread_exit", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_113, "msvcp140.dll", "_Cnd_wait", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_114, "msvcp140.dll", "_Mtx_destroy_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_115, "msvcp140.dll", "_Mtx_init_in_situ", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_116, "msvcp140.dll", "_Mtx_lock", StubReturnKind::Zero);
define_traced_stub!(msvcp140_stub_117, "msvcp140.dll", "_Mtx_unlock", StubReturnKind::Zero);

/// resolve_msvcp140_symbol - Resolver fallback `msvcp140.dll` (118 simbol C++ STL).
pub fn resolve_msvcp140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ" => (msvcp140_stub_000 as *const ()).addr(),
        "??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z" => (msvcp140_stub_001 as *const ()).addr(),
        "??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z" => (msvcp140_stub_002 as *const ()).addr(),
        "??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z" => (msvcp140_stub_003 as *const ()).addr(),
        "??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ" => (msvcp140_stub_004 as *const ()).addr(),
        "??0?$codecvt@_WDU_Mbstatet@@@std@@QEAA@_K@Z" => (msvcp140_stub_005 as *const ()).addr(),
        "??0_Lockit@std@@QEAA@H@Z" => (msvcp140_stub_006 as *const ()).addr(),
        "??0task_continuation_context@Concurrency@@AEAA@XZ" => (msvcp140_stub_007 as *const ()).addr(),
        "??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_008 as *const ()).addr(),
        "??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_009 as *const ()).addr(),
        "??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_010 as *const ()).addr(),
        "??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_011 as *const ()).addr(),
        "??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ" => (msvcp140_stub_012 as *const ()).addr(),
        "??1_Lockit@std@@QEAA@XZ" => (msvcp140_stub_013 as *const ()).addr(),
        "??4?$_Yarn@D@std@@QEAAAEAV01@PEBD@Z" => (msvcp140_stub_014 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z" => (msvcp140_stub_015 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z" => (msvcp140_stub_016 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z" => (msvcp140_stub_017 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z" => (msvcp140_stub_018 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z" => (msvcp140_stub_019 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_J@Z" => (msvcp140_stub_020 as *const ()).addr(),
        "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z" => (msvcp140_stub_021 as *const ()).addr(),
        "??Bid@locale@std@@QEAA_KXZ" => (msvcp140_stub_022 as *const ()).addr(),
        "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@" => (msvcp140_stub_023 as *const ()).addr(),
        "??_7?$codecvt@_WDU_Mbstatet@@@std@@6B@" => (msvcp140_stub_024 as *const ()).addr(),
        "??_7_Facet_base@std@@6B@" => (msvcp140_stub_025 as *const ()).addr(),
        "??_7codecvt_base@std@@6B@" => (msvcp140_stub_026 as *const ()).addr(),
        "??_7facet@locale@std@@6B@" => (msvcp140_stub_027 as *const ()).addr(),
        "??_7ios_base@std@@6B@" => (msvcp140_stub_028 as *const ()).addr(),
        "?GetCurrentThreadId@platform@details@Concurrency@@YAJXZ" => (msvcp140_stub_029 as *const ()).addr(),
        "?ReportUnhandledError@_ExceptionHolder@details@Concurrency@@AEAAXXZ" => (msvcp140_stub_030 as *const ()).addr(),
        "?_CallInContext@_ContextCallback@details@Concurrency@@QEBAXV?$function@$$A6AXXZ@std@@_N@Z" => (msvcp140_stub_031 as *const ()).addr(),
        "?_Capture@_ContextCallback@details@Concurrency@@AEAAXXZ" => (msvcp140_stub_032 as *const ()).addr(),
        "?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ" => (msvcp140_stub_033 as *const ()).addr(),
        "?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z" => (msvcp140_stub_034 as *const ()).addr(),
        "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z" => (msvcp140_stub_035 as *const ()).addr(),
        "?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z" => (msvcp140_stub_036 as *const ()).addr(),
        "?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z" => (msvcp140_stub_037 as *const ()).addr(),
        "?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ" => (msvcp140_stub_038 as *const ()).addr(),
        "?_Gninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ" => (msvcp140_stub_039 as *const ()).addr(),
        "?_Incref@facet@locale@std@@UEAAXXZ" => (msvcp140_stub_040 as *const ()).addr(),
        "?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ" => (msvcp140_stub_041 as *const ()).addr(),
        "?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z" => (msvcp140_stub_042 as *const ()).addr(),
        "?_Ios_base_dtor@ios_base@std@@CAXPEAV12@@Z" => (msvcp140_stub_043 as *const ()).addr(),
        "?_Locimp_Addfac@_Locimp@locale@std@@CAXPEAV123@PEAVfacet@23@_K@Z" => (msvcp140_stub_044 as *const ()).addr(),
        "?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ" => (msvcp140_stub_045 as *const ()).addr(),
        "?_LogCancelTask@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_046 as *const ()).addr(),
        "?_LogScheduleTask@_TaskEventLogger@details@Concurrency@@QEAAX_N@Z" => (msvcp140_stub_047 as *const ()).addr(),
        "?_LogTaskCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_048 as *const ()).addr(),
        "?_LogTaskExecutionCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_049 as *const ()).addr(),
        "?_LogWorkItemCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_050 as *const ()).addr(),
        "?_LogWorkItemStarted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" => (msvcp140_stub_051 as *const ()).addr(),
        "?_New_Locimp@_Locimp@locale@std@@CAPEAV123@AEBV123@@Z" => (msvcp140_stub_052 as *const ()).addr(),
        "?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ" => (msvcp140_stub_053 as *const ()).addr(),
        "?_Pninc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAPEADXZ" => (msvcp140_stub_054 as *const ()).addr(),
        "?_Release_chore@details@Concurrency@@YAXPEAU_Threadpool_chore@12@@Z" => (msvcp140_stub_055 as *const ()).addr(),
        "?_ReportUnobservedException@details@Concurrency@@YAXXZ" => (msvcp140_stub_056 as *const ()).addr(),
        "?_Reset@_ContextCallback@details@Concurrency@@AEAAXXZ" => (msvcp140_stub_057 as *const ()).addr(),
        "?_Rethrow_future_exception@std@@YAXVexception_ptr@1@@Z" => (msvcp140_stub_058 as *const ()).addr(),
        "?_Schedule_chore@details@Concurrency@@YAHPEAU_Threadpool_chore@12@@Z" => (msvcp140_stub_059 as *const ()).addr(),
        "?_Syserror_map@std@@YAPEBDH@Z" => (msvcp140_stub_060 as *const ()).addr(),
        "?_Throw_C_error@std@@YAXH@Z" => (msvcp140_stub_061 as *const ()).addr(),
        "?_Throw_future_error@std@@YAXAEBVerror_code@1@@Z" => (msvcp140_stub_062 as *const ()).addr(),
        "?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ" => (msvcp140_stub_063 as *const ()).addr(),
        "?_XGetLastError@std@@YAXXZ" => (msvcp140_stub_064 as *const ()).addr(),
        "?_Xbad_function_call@std@@YAXXZ" => (msvcp140_stub_065 as *const ()).addr(),
        "?_Xlength_error@std@@YAXPEBD@Z" => (msvcp140_stub_066 as *const ()).addr(),
        "?_Xout_of_range@std@@YAXPEBD@Z" => (msvcp140_stub_067 as *const ()).addr(),
        "?__ExceptionPtrAssign@@YAXPEAXPEBX@Z" => (msvcp140_stub_068 as *const ()).addr(),
        "?__ExceptionPtrCopy@@YAXPEAXPEBX@Z" => (msvcp140_stub_069 as *const ()).addr(),
        "?__ExceptionPtrCreate@@YAXPEAX@Z" => (msvcp140_stub_070 as *const ()).addr(),
        "?__ExceptionPtrCurrentException@@YAXPEAX@Z" => (msvcp140_stub_071 as *const ()).addr(),
        "?__ExceptionPtrDestroy@@YAXPEAX@Z" => (msvcp140_stub_072 as *const ()).addr(),
        "?__ExceptionPtrRethrow@@YAXPEBX@Z" => (msvcp140_stub_073 as *const ()).addr(),
        "?__ExceptionPtrToBool@@YA_NPEBX@Z" => (msvcp140_stub_074 as *const ()).addr(),
        "?always_noconv@codecvt_base@std@@QEBA_NXZ" => (msvcp140_stub_075 as *const ()).addr(),
        "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A" => (msvcp140_stub_076 as *const ()).addr(),
        "?classic@locale@std@@SAAEBV12@XZ" => (msvcp140_stub_077 as *const ()).addr(),
        "?exceptions@ios_base@std@@QEAAXH@Z" => (msvcp140_stub_078 as *const ()).addr(),
        "?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ" => (msvcp140_stub_079 as *const ()).addr(),
        "?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ" => (msvcp140_stub_080 as *const ()).addr(),
        "?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A" => (msvcp140_stub_081 as *const ()).addr(),
        "?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A" => (msvcp140_stub_082 as *const ()).addr(),
        "?id@?$ctype@D@std@@2V0locale@2@A" => (msvcp140_stub_083 as *const ()).addr(),
        "?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z" => (msvcp140_stub_084 as *const ()).addr(),
        "?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z" => (msvcp140_stub_085 as *const ()).addr(),
        "?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z" => (msvcp140_stub_086 as *const ()).addr(),
        "?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z" => (msvcp140_stub_087 as *const ()).addr(),
        "?out@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEB_W1AEAPEB_WPEAD3AEAPEAD@Z" => (msvcp140_stub_088 as *const ()).addr(),
        "?pubsetbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAPEAV12@PEAD_J@Z" => (msvcp140_stub_089 as *const ()).addr(),
        "?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z" => (msvcp140_stub_090 as *const ()).addr(),
        "?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z" => (msvcp140_stub_091 as *const ()).addr(),
        "?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z" => (msvcp140_stub_092 as *const ()).addr(),
        "?seekp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z" => (msvcp140_stub_093 as *const ()).addr(),
        "?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z" => (msvcp140_stub_094 as *const ()).addr(),
        "?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z" => (msvcp140_stub_095 as *const ()).addr(),
        "?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ" => (msvcp140_stub_096 as *const ()).addr(),
        "?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z" => (msvcp140_stub_097 as *const ()).addr(),
        "?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z" => (msvcp140_stub_098 as *const ()).addr(),
        "?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ" => (msvcp140_stub_099 as *const ()).addr(),
        "?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ" => (msvcp140_stub_100 as *const ()).addr(),
        "?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ" => (msvcp140_stub_101 as *const ()).addr(),
        "?uncaught_exception@std@@YA_NXZ" => (msvcp140_stub_102 as *const ()).addr(),
        "?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z" => (msvcp140_stub_103 as *const ()).addr(),
        "?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z" => (msvcp140_stub_104 as *const ()).addr(),
        "?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z" => (msvcp140_stub_105 as *const ()).addr(),
        "?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z" => (msvcp140_stub_106 as *const ()).addr(),
        "?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z" => (msvcp140_stub_107 as *const ()).addr(),
        "_Cnd_broadcast" => (msvcp140_stub_108 as *const ()).addr(),
        "_Cnd_destroy_in_situ" => (msvcp140_stub_109 as *const ()).addr(),
        "_Cnd_init_in_situ" => (msvcp140_stub_110 as *const ()).addr(),
        "_Cnd_register_at_thread_exit" => (msvcp140_stub_111 as *const ()).addr(),
        "_Cnd_unregister_at_thread_exit" => (msvcp140_stub_112 as *const ()).addr(),
        "_Cnd_wait" => (msvcp140_stub_113 as *const ()).addr(),
        "_Mtx_destroy_in_situ" => (msvcp140_stub_114 as *const ()).addr(),
        "_Mtx_init_in_situ" => (msvcp140_stub_115 as *const ()).addr(),
        "_Mtx_lock" => (msvcp140_stub_116 as *const ()).addr(),
        "_Mtx_unlock" => (msvcp140_stub_117 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- 6 fallback traced stubs `concrt140.dll` (`FallbackAfterDisk`) ---
define_traced_stub!(concrt140_stub_00, "concrt140.dll", "??1_StructuredTaskCollection@details@Concurrency@@QEAA@XZ", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_01, "concrt140.dll", "?Free@Concurrency@@YAXPEAX@Z", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_02, "concrt140.dll", "?_CheckTaskCollection@_UnrealizedChore@details@Concurrency@@IEAAXXZ", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_03, "concrt140.dll", "?_GetNumberOfVirtualProcessors@_CurrentScheduler@details@Concurrency@@SAIXZ", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_04, "concrt140.dll", "?_RunAndWait@_StructuredTaskCollection@details@Concurrency@@QEAA?AW4_TaskCollectionStatus@23@PEAV_UnrealizedChore@23@@Z", StubReturnKind::Zero);
define_traced_stub!(concrt140_stub_05, "concrt140.dll", "?_Schedule@_StructuredTaskCollection@details@Concurrency@@QEAAXPEAV_UnrealizedChore@23@@Z", StubReturnKind::Zero);

/// resolve_concrt140_symbol - Resolver fallback `concrt140.dll` (6 simbol Concurrency).
pub fn resolve_concrt140_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "??1_StructuredTaskCollection@details@Concurrency@@QEAA@XZ" => (concrt140_stub_00 as *const ()).addr(),
        "?Free@Concurrency@@YAXPEAX@Z" => (concrt140_stub_01 as *const ()).addr(),
        "?_CheckTaskCollection@_UnrealizedChore@details@Concurrency@@IEAAXXZ" => (concrt140_stub_02 as *const ()).addr(),
        "?_GetNumberOfVirtualProcessors@_CurrentScheduler@details@Concurrency@@SAIXZ" => (concrt140_stub_03 as *const ()).addr(),
        "?_RunAndWait@_StructuredTaskCollection@details@Concurrency@@QEAA?AW4_TaskCollectionStatus@23@PEAV_UnrealizedChore@23@@Z" => (concrt140_stub_04 as *const ()).addr(),
        "?_Schedule@_StructuredTaskCollection@details@Concurrency@@QEAAXPEAV_UnrealizedChore@23@@Z" => (concrt140_stub_05 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicU32, Ordering};
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    static ONEXIT_HIT: AtomicU32 = AtomicU32::new(0);

    extern "win64" fn onexit_probe_a() -> i32 {
        ONEXIT_HIT.store(ONEXIT_HIT.load(Ordering::Relaxed) * 10 + 1, Ordering::Relaxed);
        0
    }

    extern "win64" fn onexit_probe_b() -> i32 {
        ONEXIT_HIT.store(ONEXIT_HIT.load(Ordering::Relaxed) * 10 + 2, Ordering::Relaxed);
        0
    }

    #[test]
    fn crt_wave5a_resolves_all_ucrt_vcruntime_msvcp_concrt_and_executes_math_onexit() {
        let reg = SymbolRegistry::crt_plugins();
        let mut ucrt_count = 0usize;
        let mut vcr_count = 0usize;
        let mut msvcp_count = 0usize;
        let mut concrt_count = 0usize;
        for entry in reg.entries() {
            match entry.library {
                "msvcrt.dll" => {
                    if let Some(addr) = resolve_ucrt_wave5a_symbol(entry.name) {
                        assert_ne!(addr.as_u64(), 0);
                        ucrt_count += 1;
                    }
                }
                "vcruntime140.dll" => {
                    let Some(addr) = resolve_vcruntime140_symbol(SymbolLookup::Name(entry.name)) else {
                        panic!("missing vcruntime140 symbol {}", entry.name);
                    };
                    assert_ne!(addr.as_u64(), 0);
                    vcr_count += 1;
                }
                "msvcp140.dll" => {
                    let Some(addr) = resolve_msvcp140_symbol(SymbolLookup::Name(entry.name)) else {
                        panic!("missing msvcp140 symbol {}", entry.name);
                    };
                    assert_ne!(addr.as_u64(), 0);
                    msvcp_count += 1;
                }
                "concrt140.dll" => {
                    let Some(addr) = resolve_concrt140_symbol(SymbolLookup::Name(entry.name)) else {
                        panic!("missing concrt140 symbol {}", entry.name);
                    };
                    assert_ne!(addr.as_u64(), 0);
                    concrt_count += 1;
                }
                _ => {}
            }
        }
        assert_eq!(ucrt_count, 36);
        assert_eq!(vcr_count, 15);
        assert_eq!(msvcp_count, 118);
        assert_eq!(concrt_count, 6);

        assert_eq!(ucrt_atoi(c"  -42abc".as_ptr().cast::<u8>()), -42);
        assert_eq!(ucrt_atoi(core::ptr::null()), 0);
        assert!((ucrt_atof(c"3.5".as_ptr().cast::<u8>()) - 3.5).abs() < 1e-9);
        assert!((ucrt_atof(c"-1.25e2".as_ptr().cast::<u8>()) + 125.0).abs() < 1e-9);
        assert_eq!(ucrt_sqrt(9.0), 3.0);
        assert_eq!(ucrt_sqrtf(16.0), 4.0);
        assert!(ucrt_sin(0.0).abs() < 1e-9);
        assert!((ucrt_cos(0.0) - 1.0).abs() < 1e-9);
        assert!((ucrt_atan2(1.0, 1.0) - core::f64::consts::FRAC_PI_4).abs() < 1e-6);
        assert!((ucrt_acosf(1.0)).abs() < 1e-5);
        let mut ipart = 0.0f64;
        let frac = ucrt_modf(-3.75, &mut ipart);
        assert_eq!(ipart, -3.0);
        assert!((frac + 0.75).abs() < 1e-9);

        // Uji null-safety & urutan LIFO onexit table.
        assert_eq!(ucrt_initialize_onexit_table(core::ptr::null_mut()), -1);
        assert_eq!(ucrt_register_onexit_function(core::ptr::null_mut(), 0), -1);
        assert_eq!(ucrt_execute_onexit_table(core::ptr::null_mut()), -1);
        ONEXIT_HIT.store(0, Ordering::Relaxed);
        let mut table = OnexitTableLayout::default();
        assert_eq!(ucrt_initialize_onexit_table(&mut table), 0);
        assert_eq!(
            ucrt_register_onexit_function(
                &mut table,
                u64::try_from((onexit_probe_a as *const ()).addr()).unwrap_or(0)
            ),
            0
        );
        assert_eq!(
            ucrt_register_onexit_function(
                &mut table,
                u64::try_from((onexit_probe_b as *const ()).addr()).unwrap_or(0)
            ),
            0
        );
        assert_eq!(ucrt_execute_onexit_table(&mut table), 0);
        assert_eq!(ONEXIT_HIT.load(Ordering::Relaxed), 21);

        // Uji resolusi melalui `resolve_vcruntime140_symbol` (termasuk `noreturn` & `_DecoratedName`).
        let mut buf = [0u8; 8];
        msvcrt_memset(buf.as_mut_ptr(), 0x5A, 8);
        assert_eq!(buf, [0x5Au8; 8]);
        let src = [1u8, 2, 3, 4];
        msvcrt_memcpy(buf.as_mut_ptr(), src.as_ptr(), 4);
        assert_eq!(msvcrt_memcmp(buf.as_ptr(), src.as_ptr(), 4), 0);
    }

    #[test]
    fn crt_wave5a_review_fixes_fd_isolation_vsprintf_bound_type_info_and_fseek_pushback() {
        // Finding #1: `_close(4)` tidak boleh menutup FD host arbitrer; `_open_osfhandle` hanya menerima HandleEntry::File valid.
        let (read_fd, write_fd) = match crate::platform::syscall::sys_pipe2(crate::platform::syscall::O_CLOEXEC) {
            Ok(fds) => fds,
            Err(err) => panic!("pipe2 failed: {err:?}"),
        };
        assert_eq!(ucrt_close(read_fd.as_raw()), -1);
        assert_eq!(crate::platform::syscall::sys_write(write_fd, b"x"), Ok(1));
        let mut probe = [0u8; 1];
        assert_eq!(crate::platform::syscall::sys_read(read_fd, &mut probe), Ok(1));
        assert_eq!(probe[0], b'x');
        let _ = crate::platform::syscall::sys_close(read_fd);
        let _ = crate::platform::syscall::sys_close(write_fd);
        assert_eq!(ucrt_open_osfhandle(-1, 0), -1);
        assert_eq!(ucrt_open_osfhandle(0, 0), -1);

        // Finding #1 (jalur kepemilikan sah): `_open_osfhandle` memindahkan kepemilikan dari HandleTable ke tabel CRT.
        let ntsync = match crate::platform::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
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
        let lock = FutexLock::new(state);
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let (p_read, p_write) = match crate::platform::syscall::sys_pipe2(crate::platform::syscall::O_CLOEXEC) {
            Ok(fds) => fds,
            Err(err) => panic!("pipe2 failed: {err:?}"),
        };
        let Some(win_handle) = lock.lock().handles.insert(
            windows_runtime::core::handle_table::HandleEntry::File(
                windows_runtime::core::nt_types::FileDescriptorRaw(p_read.as_raw()),
            ),
        ) else {
            panic!("failed to insert test handle");
        };
        let crt_fd = ucrt_open_osfhandle(i64::from_ne_bytes(win_handle.0.to_ne_bytes()), 0);
        assert!(crt_fd >= 3);
        assert!(lock.lock().handles.get(win_handle).is_none());
        assert_eq!(ucrt_close(crt_fd), 0);
        // Double-close wajib gagal aman dengan -1.
        assert_eq!(ucrt_close(crt_fd), -1);
        let _ = crate::platform::syscall::sys_close(p_write);

        // Finding #4: `count_format_args` hanya menghitung argumen yang benar-benar dikonsumsi.
        assert_eq!(crate::msvcrt_api::count_format_args(b"hello %% world"), 0);
        assert_eq!(crate::msvcrt_api::count_format_args(b"a=%d b=%lld c=%s"), 3);
        let mut out = [0u8; 32];
        assert_eq!(
            ucrt_stdio_common_vsprintf(
                0,
                out.as_mut_ptr(),
                32,
                c"literal %%".as_ptr().cast::<u8>(),
                core::ptr::null(),
                core::ptr::null(),
            ),
            9
        );
        assert_eq!(&out[..9], b"literal %");

        // Finding #6: `__std_type_info_compare` membandingkan `_DecoratedName + 1` (offset 9).
        #[repr(C)]
        struct FakeTypeInfo {
            undecorated: u64,
            decorated: [u8; 16],
        }
        let t1 = FakeTypeInfo {
            undecorated: 0,
            decorated: *b"?AVFoo@@\0\0\0\0\0\0\0\0",
        };
        let t2 = FakeTypeInfo {
            undecorated: 0,
            decorated: *b"?AVFoo@@\0\0\0\0\0\0\0\0",
        };
        let t3 = FakeTypeInfo {
            undecorated: 0,
            decorated: *b"?AVBar@@\0\0\0\0\0\0\0\0",
        };
        assert_eq!(
            vcr_std_type_info_compare(
                core::ptr::addr_of!(t1).cast::<u8>(),
                core::ptr::addr_of!(t2).cast::<u8>(),
            ),
            0
        );
        assert!(
            vcr_std_type_info_compare(
                core::ptr::addr_of!(t1).cast::<u8>(),
                core::ptr::addr_of!(t3).cast::<u8>(),
            ) > 0
        );

        // Finding #7: `ucrt_fseeki64` wajib mereset `pushback`/`pushback_w`.
        let tmp_path = c"/tmp/win64_ucrt_fseek_probe.bin";
        let fd = match crate::platform::syscall::sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            tmp_path.to_bytes_with_nul(),
            crate::platform::syscall::O_CLOEXEC
                | crate::platform::syscall::O_RDWR
                | crate::platform::syscall::O_CREAT
                | crate::platform::syscall::O_TRUNC,
            0o644,
        ) {
            Ok(f) => f,
            Err(err) => panic!("open temp file failed: {err:?}"),
        };
        assert_eq!(crate::platform::syscall::sys_write(fd, b"ABC"), Ok(3));
        let mut fake_file = CrtFile {
            fd,
            open: true,
            pushback: i32::from(b'Z'),
            pushback_w: i32::from(b'Z'),
            reserved: [0; 32],
        };
        let file_ptr = core::ptr::from_mut(&mut fake_file);
        let nn = match core::ptr::NonNull::new(file_ptr) {
            Some(p) => p,
            None => panic!("non-null stack pointer"),
        };
        lock.lock().crt_files.push(nn);
        assert_eq!(ucrt_fseeki64(file_ptr, 0, 0), 0);
        assert_eq!(fake_file.pushback, -1);
        assert_eq!(fake_file.pushback_w, -1);
        assert_eq!(ucrt_fgetc(file_ptr), i32::from(b'A'));
        lock.lock().crt_files.retain(|p| p.as_ptr() != file_ptr);
        let _ = crate::platform::syscall::sys_close(fd);
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            tmp_path.to_bytes_with_nul(),
            0,
        );
    }
}
