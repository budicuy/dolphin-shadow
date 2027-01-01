// Copyright (c) budicuy by dolphin developer 2026
//! Ekstensi 36 handler UCRT untuk `msvcrt.dll` (`onexit`, `initterm`, stdio/format varargs, `_aligned_*`, dll.).

use core::arch::asm;
use core::sync::atomic::{AtomicI32, Ordering};
use portable_executable::VirtualAddress;
use smallvec::SmallVec;

use crate::platform::syscall::{FileDescriptor, SEEK_CUR, SEEK_END, SEEK_SET, sys_close, sys_lseek};
use crate::runtime::sync_primitives::FutexLock;
use crate::win32::kernel32::{trace_named_call, with_active_runtime};
use super::*;

const CRT_EINVAL: i32 = 22;
const CRT_ENOENT: i32 = 2;

type OnexitList = SmallVec<[(u64, u64); 32]>;
type CrtOwnedFdList = SmallVec<[(i32, FileDescriptor); 16]>;

static MAX_STDIO_LIMIT: AtomicI32 = AtomicI32::new(512);
static ONEXIT_ENTRIES: FutexLock<Option<OnexitList>> = FutexLock::new(None);
pub(super) static NEXT_CRT_FD: AtomicI32 = AtomicI32::new(3);
pub(super) static CRT_OWNED_FDS: FutexLock<Option<CrtOwnedFdList>> = FutexLock::new(None);

/// resolve_crt_fd - Memetakan CRT fd (`0..=2` langsung, `>= 3` lewat tabel `CRT_OWNED_FDS`).
pub(super) fn resolve_crt_fd(fd_raw: i32) -> Option<FileDescriptor> {
    if fd_raw < 0 {
        return None;
    }
    if fd_raw <= 2 {
        return Some(FileDescriptor::from_raw(fd_raw));
    }
    let guard = CRT_OWNED_FDS.lock();
    guard
        .as_ref()
        .and_then(|list| list.iter().find(|(id, _)| *id == fd_raw).map(|(_, fd)| *fd))
}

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

pub(super) fn hw_sqrt_f64(value: f64) -> f64 {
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

pub(super) fn hw_sqrt_f32(value: f32) -> f32 {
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

pub(super) fn trunc_f64(value: f64) -> f64 {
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

pub(super) fn sin_cos_reduced(x: f64) -> (f64, f64) {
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

pub(super) fn atan_unit(z: f64) -> f64 {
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

pub(super) fn parse_atoi_bytes(bytes: &[u8]) -> i32 {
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

pub(super) fn parse_atof_bytes(bytes: &[u8]) -> f64 {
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

pub(crate) extern "win64" fn ucrt_acrt_iob_func(index: u32) -> *mut CrtFile {
    let base = msvcrt_iob_func();
    if index >= 3 {
        return core::ptr::null_mut();
    }
    // SAFETY: `STANDARD_IOB` memiliki tepat 3 entri (`stdin`/`stdout`/`stderr`).
    unsafe { base.add(usize::try_from(index).unwrap_or(0)) }
}

pub(crate) extern "win64" fn ucrt_stdio_common_vfprintf(
    _options: u64,
    stream: *mut CrtFile,
    format: *const u8,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    msvcrt_vfprintf(stream, format, arg_list)
}

pub(crate) extern "win64" fn ucrt_stdio_common_vsprintf(
    options: u64,
    buffer: *mut u8,
    buffer_count: u64,
    format: *const u8,
    locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    super::ucrt_ext::ext_stdio_common_vsprintf_full(
        options,
        buffer,
        buffer_count,
        format,
        locale,
        arg_list,
    )
}

pub(crate) extern "win64" fn ucrt_callnewh(_size: u64) -> i32 {
    0
}

pub(crate) extern "win64" fn ucrt_cexit() {
    trace_named_call("msvcrt.dll", "_cexit", 0);
}

pub(crate) extern "win64" fn ucrt_close(fd_num: i32) -> i32 {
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

pub(crate) extern "win64" fn ucrt_configure_narrow_argv(_mode: i32) -> i32 {
    0
}

pub(crate) extern "win64" fn ucrt_crt_atexit(_func: u64) -> i32 {
    0
}

pub(crate) extern "win64" fn ucrt_initialize_onexit_table(table: *mut OnexitTableLayout) -> i32 {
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

pub(crate) extern "win64" fn ucrt_register_onexit_function(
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

pub(crate) extern "win64" fn ucrt_execute_onexit_table(table: *mut OnexitTableLayout) -> i32 {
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

pub(crate) extern "win64" fn ucrt_fseeki64(stream: *mut CrtFile, offset: i64, origin: i32) -> i32 {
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
                        let f = entry.as_mut();
                        f.pushback = -1;
                        f.pushback_w = -1;
                        f.reserved[0] &= !CRT_FLAG_EOF;
                    }
                }
            });
            0
        }
        Err(_) => -1,
    }
}

pub(crate) extern "win64" fn ucrt_get_stream_buffer_pointers(
    stream: *mut CrtFile,
    base: *mut *mut *mut u8,
    ptr: *mut *mut *mut u8,
    cnt: *mut *mut i32,
) -> i32 {
    if stream.is_null() {
        return 22;
    }
    if !base.is_null() {
        // SAFETY: `stream` dan `base` pointer valid dari UCRT/msvcp140 `basic_filebuf::_Init`.
        unsafe { base.write(core::ptr::addr_of_mut!((*stream).buf_base)) };
    }
    if !ptr.is_null() {
        // SAFETY: `stream` dan `ptr` pointer valid dari UCRT/msvcp140 `basic_filebuf::_Init`.
        unsafe { ptr.write(core::ptr::addr_of_mut!((*stream).buf_ptr)) };
    }
    if !cnt.is_null() {
        // SAFETY: `stream` dan `cnt` pointer valid dari UCRT/msvcp140 `basic_filebuf::_Init`.
        unsafe { cnt.write(core::ptr::addr_of_mut!((*stream).buf_cnt)) };
    }
    0
}

pub(crate) extern "win64" fn ucrt_getmaxstdio() -> i32 {
    MAX_STDIO_LIMIT.load(Ordering::Relaxed)
}

pub(crate) extern "win64" fn ucrt_setmaxstdio(new_max: i32) -> i32 {
    let clamped = new_max.clamp(20, 8192);
    MAX_STDIO_LIMIT.store(clamped, Ordering::Relaxed);
    clamped
}

pub(crate) extern "win64" fn ucrt_initialize_narrow_environment() -> i32 {
    0
}

pub(crate) extern "win64" fn ucrt_initterm_e(begin: *const u64, end: *const u64) -> i32 {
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

pub(crate) extern "win64" fn ucrt_invalid_parameter_noinfo_noreturn() -> ! {
    trace_named_call("msvcrt.dll", "_invalid_parameter_noinfo_noreturn", 0);
    msvcrt_abort()
}

pub(crate) extern "win64" fn ucrt_lock_file(_stream: *mut CrtFile) {}
pub(crate) extern "win64" fn ucrt_unlock_file(_stream: *mut CrtFile) {}

pub(crate) extern "win64" fn ucrt_open_osfhandle(osfhandle: i64, _flags: i32) -> i32 {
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

pub(crate) extern "win64" fn ucrt_seh_filter_dll(_exception_num: u32, _info: *const u8) -> i32 {
    0
}

pub(crate) extern "win64" fn ucrt_sopen_s(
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

pub(crate) extern "win64" fn ucrt_acosf(x: f32) -> f32 {
    let xd = f64::from(x);
    if !xd.is_finite() || !(-1.0..=1.0).contains(&xd) {
        return f32::NAN;
    }
    (core::f64::consts::FRAC_PI_2 - atan_unit(xd / hw_sqrt_f64((1.0 - xd * xd).max(0.0)))) as f32
}

pub(crate) extern "win64" fn ucrt_atan2(y: f64, x: f64) -> f64 {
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

pub(crate) extern "win64" fn ucrt_atof(s: *const u8) -> f64 {
    let Some(bytes) = c_str_bytes(s) else {
        return 0.0;
    };
    parse_atof_bytes(bytes)
}

pub(crate) extern "win64" fn ucrt_atoi(s: *const u8) -> i32 {
    let Some(bytes) = c_str_bytes(s) else {
        return 0;
    };
    parse_atoi_bytes(bytes)
}

pub(crate) extern "win64" fn ucrt_cos(x: f64) -> f64 {
    sin_cos_reduced(x).1
}

pub(crate) extern "win64" fn ucrt_cosf(x: f32) -> f32 {
    sin_cos_reduced(f64::from(x)).1 as f32
}

pub(crate) extern "win64" fn ucrt_fgetc(stream: *mut CrtFile) -> i32 {
    msvcrt_getc(stream)
}

pub(crate) extern "win64" fn ucrt_modf(x: f64, iptr: *mut f64) -> f64 {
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

pub(crate) extern "win64" fn ucrt_sin(x: f64) -> f64 {
    sin_cos_reduced(x).0
}

pub(crate) extern "win64" fn ucrt_sinf(x: f32) -> f32 {
    sin_cos_reduced(f64::from(x)).0 as f32
}

pub(crate) extern "win64" fn ucrt_sqrt(x: f64) -> f64 {
    hw_sqrt_f64(x)
}

pub(crate) extern "win64" fn ucrt_sqrtf(x: f32) -> f32 {
    hw_sqrt_f32(x)
}

pub(crate) extern "win64" fn ucrt_terminate() -> ! {
    msvcrt_abort()
}

extern "win64" fn ucrt_std_type_info_name(data: *const u8, _root_node: *mut u8) -> *const u8 {
    static EMPTY: [u8; 1] = [0];
    if data.is_null() {
        return EMPTY.as_ptr();
    }
    // SAFETY: `__std_type_info_data` MSVC x64: `_UndecoratedName` (+0), `_DecoratedName` (+8).
    unsafe {
        let undecorated = data.cast::<*const u8>().read_unaligned();
        if !undecorated.is_null() {
            undecorated
        } else {
            data.byte_add(8)
        }
    }
}

/// resolve_ucrt_symbol - Resolver 36 simbol UCRT tambahan untuk `msvcrt.dll`.
pub(super) fn resolve_ucrt_symbol(name: &str) -> Option<VirtualAddress> {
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
        "__std_type_info_name" | "_o___std_type_info_name" => {
            (ucrt_std_type_info_name as *const ()).addr()
        }
        "terminate" => (ucrt_terminate as *const ()).addr(),
        _ => {
            if let Some(va) = super::convert_locale::resolve_convert_locale_symbol(name) {
                return Some(va);
            }
            if let Some(va) = super::ctype_mb::resolve_ctype_mb_symbol(name) {
                return Some(va);
            }
            if let Some(va) = super::setjmp_math_ext::resolve_setjmp_math_ext_symbol(name) {
                return Some(va);
            }
            if let Some(va) = super::stdio_str_ext::resolve_stdio_str_ext_symbol(name) {
                return Some(va);
            }
            if let Some(va) = super::ucrt_ext::resolve_ucrt_ext_symbol(name) {
                return Some(va);
            }
            if let Some(va) = super::ucrt_startup_math::resolve_ucrt_startup_math_symbol(name) {
                return Some(va);
            }
            return super::ucrt_sdk_ext::resolve_ucrt_sdk_ext_symbol(name)
                .or_else(|| super::ucrt_wine_compat::resolve_ucrt_wine_compat_symbol(name))
                .or_else(|| super::ucrt_eh_rtti::resolve_ucrt_eh_rtti_symbol(name));
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

