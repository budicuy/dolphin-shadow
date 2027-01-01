// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi math C99 dan file/string UCRT tambahan untuk Wine 10.0 CRT.

use super::ucrt_wine_compat::*;

extern "win64" fn crt_sinhf(x: f32) -> f32 {
    super::ucrt_startup_math::crt_sinh_f64(f64::from(x)) as f32
}

extern "win64" fn crt_coshf(x: f32) -> f32 {
    super::ucrt_startup_math::crt_cosh_f64(f64::from(x)) as f32
}

extern "win64" fn crt_tanhf(x: f32) -> f32 {
    super::ucrt_startup_math::crt_tanh_f64(f64::from(x)) as f32
}

extern "win64" fn crt_dtest(px: *const f64) -> i16 {
    if px.is_null() {
        return 0;
    }
    // SAFETY: `px` non-null.
    let x = unsafe { px.read_unaligned() };
    if x.is_nan() {
        2 // FP_NAN
    } else if x.is_infinite() {
        1 // FP_INFINITE
    } else if x == 0.0 {
        0 // FP_ZERO
    } else {
        -1 // FP_NORMAL
    }
}

extern "win64" fn crt_ldsign(px: *const f64) -> i32 {
    if px.is_null() {
        return 0;
    }
    // SAFETY: `px` non-null.
    i32::from(unsafe { px.read_unaligned() }.is_sign_negative())
}

extern "win64" fn crt_atoi64(s: *const u8) -> i64 {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while i < 64 {
        // SAFETY: C-string readable.
        let b = unsafe { s.add(i).read() };
        if !b.is_ascii_whitespace() {
            break;
        }
        i += 1;
    }
    // SAFETY: membaca tanda.
    let sign = match unsafe { s.add(i).read() } {
        b'-' => {
            i += 1;
            -1i64
        }
        b'+' => {
            i += 1;
            1i64
        }
        _ => 1i64,
    };
    let mut acc = 0i64;
    while i < 64 {
        // SAFETY: membaca digit.
        let b = unsafe { s.add(i).read() };
        if !b.is_ascii_digit() {
            break;
        }
        acc = acc.saturating_mul(10).saturating_add(i64::from(b - b'0'));
        i += 1;
    }
    acc.saturating_mul(sign)
}

extern "win64" fn crt_mkdir(path: *const u8) -> i32 {
    let w = ansi_to_wide_nul(path);
    if win64_create_directory_w(w.as_ptr(), core::ptr::null_mut()) != 0 {
        0
    } else {
        -1
    }
}

extern "win64" fn crt_wmkdir(path: *const u16) -> i32 {
    if win64_create_directory_w(path, core::ptr::null_mut()) != 0 {
        0
    } else {
        -1
    }
}

extern "win64" fn crt_rmdir(path: *const u8) -> i32 {
    let w = ansi_to_wide_nul(path);
    if k32_remove_directory_w(w.as_ptr()) != 0 {
        0
    } else {
        -1
    }
}

extern "win64" fn crt_remove(path: *const u8) -> i32 {
    let w = ansi_to_wide_nul(path);
    if win64_delete_file_w(w.as_ptr()) != 0 {
        0
    } else {
        -1
    }
}

extern "win64" fn crt_wunlink(path: *const u16) -> i32 {
    if win64_delete_file_w(path) != 0 { 0 } else { -1 }
}

extern "win64" fn crt_rename(old: *const u8, new: *const u8) -> i32 {
    let ow = ansi_to_wide_nul(old);
    let nw = ansi_to_wide_nul(new);
    if k32_move_file_ex_w(ow.as_ptr(), nw.as_ptr(), 1) != 0 {
        0
    } else {
        -1
    }
}

extern "win64" fn crt_wgetenv_s(
    req_size: *mut usize,
    buf: *mut u16,
    buf_cnt: usize,
    name: *const u16,
) -> i32 {
    if req_size.is_null() || name.is_null() {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let cap = u32::try_from(buf_cnt).unwrap_or(u32::MAX);
    let got = usize::try_from(win64_get_environment_variable_w(name, buf, cap)).unwrap_or(0);
    if got == 0 {
        // SAFETY: `req_size` non-null.
        unsafe { req_size.write_unaligned(0) };
        if !buf.is_null() && buf_cnt > 0 {
            // SAFETY: `buf` non-null dan `buf_cnt > 0`.
            unsafe { buf.write_unaligned(0) };
        }
        return 0;
    }
    if got >= buf_cnt {
        // SAFETY: `req_size` non-null.
        unsafe { req_size.write_unaligned(got) };
        return CRT_ERANGE;
    }
    // SAFETY: `req_size` non-null.
    unsafe { req_size.write_unaligned(got + 1) };
    0
}

extern "win64" fn crt_wgetenv(_name: *const u16) -> *const u16 {
    let _ = msvcrt_getenv;
    core::ptr::null()
}

extern "win64" fn crt_wstat64i32(path: *const u16, out: *mut u8) -> i32 {
    if path.is_null() || out.is_null() {
        return -1;
    }
    let mut len = 0usize;
    while len < 4096 {
        // SAFETY: `path` UTF-16LE NUL-terminated.
        if unsafe { path.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` berada dalam `path`.
    let units = unsafe { core::slice::from_raw_parts(path, len) };
    let mut text = String::with_capacity(len);
    for ch in core::char::decode_utf16(units.iter().copied()) {
        text.push(ch.unwrap_or('\u{FFFD}'));
    }
    let info = with_active_runtime(|s| s.module_loader.filesystem().stat_entry(&text).ok()).flatten();
    let Some(meta) = info else {
        return -1;
    };
    // SAFETY: `struct _stat64i32` berukuran 48 byte.
    unsafe {
        core::ptr::write_bytes(out, 0, 48);
        let mode: u16 = match meta.kind {
            crate::platform::filesystem::DirectoryEntryKind::Directory => 0o040_755,
            crate::platform::filesystem::DirectoryEntryKind::File => 0o100_644,
        };
        out.add(6).cast::<u16>().write_unaligned(mode);
        out.add(20)
            .cast::<i32>()
            .write_unaligned(i32::try_from(meta.size).unwrap_or(i32::MAX));
    }
    0
}

extern "win64" fn crt_putchar(ch: i32) -> i32 {
    let byte = [u8::try_from(ch & 0xFF).unwrap_or(0)];
    let _ = sys_write(FileDescriptor::STANDARD_OUTPUT, &byte);
    ch & 0xFF
}

extern "win64" fn crt_puts(s: *const u8) -> i32 {
    if s.is_null() {
        return -1;
    }
    let mut len = 0usize;
    while len < 4096 {
        // SAFETY: `s` C-string NUL-terminated.
        if unsafe { s.add(len).read() } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` berada dalam `s`.
    let _ = sys_write(FileDescriptor::STANDARD_OUTPUT, unsafe {
        core::slice::from_raw_parts(s, len)
    });
    let _ = sys_write(FileDescriptor::STANDARD_OUTPUT, b"\n");
    0
}

extern "win64" fn crt_vscprintf(fmt: *const u8, args: *const u64) -> i32 {
    ucrt_stdio_common_vsprintf(0, core::ptr::null_mut(), 0, fmt, core::ptr::null(), args)
}

extern "win64" fn crt_strtok(s: *mut u8, delim: *const u8) -> *mut u8 {
    static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    if delim.is_null() {
        return core::ptr::null_mut();
    }
    let mut cur = if !s.is_null() {
        s
    } else {
        let saved = NEXT.load(core::sync::atomic::Ordering::Acquire);
        if saved == 0 {
            return core::ptr::null_mut();
        }
        core::ptr::with_exposed_provenance_mut::<u8>(saved)
    };
    let is_delim = |c: u8| -> bool {
        let mut i = 0usize;
        while i < 256 {
            // SAFETY: `delim` C-string NUL-terminated.
            let d = unsafe { delim.add(i).read() };
            if d == 0 {
                return false;
            }
            if d == c {
                return true;
            }
            i += 1;
        }
        false
    };
    // SAFETY: menelusuri C-string NUL-terminated `cur`.
    unsafe {
        while cur.read() != 0 && is_delim(cur.read()) {
            cur = cur.add(1);
        }
        if cur.read() == 0 {
            NEXT.store(0, core::sync::atomic::Ordering::Release);
            return core::ptr::null_mut();
        }
        let tok = cur;
        while cur.read() != 0 && !is_delim(cur.read()) {
            cur = cur.add(1);
        }
        if cur.read() != 0 {
            cur.write(0);
            NEXT.store(cur.add(1).addr(), core::sync::atomic::Ordering::Release);
        } else {
            NEXT.store(0, core::sync::atomic::Ordering::Release);
        }
        tok
    }
}

extern "win64" fn crt_time32(out: *mut i32) -> i32 {
    let ns = sys_clock_gettime_realtime_ns().unwrap_or(0);
    let secs = i32::try_from(ns / 1_000_000_000).unwrap_or(0);
    if !out.is_null() {
        // SAFETY: `out` non-null.
        unsafe { out.write_unaligned(secs) };
    }
    secs
}

extern "win64" fn crt_ctime_stub() -> *const u8 {
    c"Thu Jan 01 00:00:00 1970\n".as_ptr().cast::<u8>()
}

extern "win64" fn crt_ret_zero() -> i32 {
    0
}

static PROCESSING_THROW: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

extern "win64" fn crt_processing_throw() -> *mut i32 {
    PROCESSING_THROW.as_ptr()
}

extern "win64" fn crt_ret_neg_one() -> i32 {
    -1
}

extern "win64" fn crt_fmax(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        y
    } else if y.is_nan() || x >= y {
        x
    } else {
        y
    }
}

extern "win64" fn crt_fmin(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        y
    } else if y.is_nan() || x <= y {
        x
    } else {
        y
    }
}

fn trunc_f64_nostd(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    let abs_x = f64::from_bits(x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF);
    if abs_x >= 4_503_599_627_370_496.0 {
        return x;
    }
    let n = abs_x as u64 as f64;
    if x.is_sign_negative() { -n } else { n }
}

extern "win64" fn crt_nearbyint(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    let t = trunc_f64_nostd(x);
    let diff = x - t;
    let abs_diff = f64::from_bits(diff.to_bits() & 0x7FFF_FFFF_FFFF_FFFF);
    if abs_diff > 0.5 || (abs_diff == 0.5 && ((t as i64) & 1) != 0) {
        if x.is_sign_negative() { t - 1.0 } else { t + 1.0 }
    } else {
        t
    }
}

extern "win64" fn crt_nearbyintf(x: f32) -> f32 {
    crt_nearbyint(f64::from(x)) as f32
}

extern "win64" fn crt_lrint(x: f64) -> i32 {
    let r = crt_nearbyint(x);
    r as i32
}

extern "win64" fn crt_modff(x: f32, iptr: *mut f32) -> f32 {
    let ip = trunc_f64_nostd(f64::from(x)) as f32;
    if !iptr.is_null() {
        // SAFETY: `iptr` non-null dan writable 4 byte.
        unsafe { iptr.write_unaligned(ip) };
    }
    if x.is_infinite() {
        if x.is_sign_negative() { -0.0 } else { 0.0 }
    } else {
        x - ip
    }
}

extern "win64" fn crt_nextafter(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if x == y {
        return y;
    }
    if x == 0.0 {
        let min_sub = f64::from_bits(1);
        return if y < 0.0 { -min_sub } else { min_sub };
    }
    let bits = x.to_bits();
    let next = if (x > 0.0 && y > x) || (x < 0.0 && y < x) {
        bits.wrapping_add(1)
    } else {
        bits.wrapping_sub(1)
    };
    f64::from_bits(next)
}

extern "win64" fn crt_nextafterf(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return f32::NAN;
    }
    if x == y {
        return y;
    }
    if x == 0.0 {
        let min_sub = f32::from_bits(1);
        return if y < 0.0 { -min_sub } else { min_sub };
    }
    let bits = x.to_bits();
    let next = if (x > 0.0 && y > x) || (x < 0.0 && y < x) {
        bits.wrapping_add(1)
    } else {
        bits.wrapping_sub(1)
    };
    f32::from_bits(next)
}

extern "win64" fn crt_scalbn(mut x: f64, mut n: i32) -> f64 {
    if !x.is_finite() || x == 0.0 || n == 0 {
        return x;
    }
    while n > 0 {
        let step = n.min(512);
        x *= f64::from_bits(u64::try_from(1023 + step).unwrap_or(1023) << 52);
        n -= step;
    }
    while n < 0 {
        let step = (-n).min(512);
        x *= f64::from_bits(u64::try_from(1023 - step).unwrap_or(1023) << 52);
        n += step;
    }
    x
}

extern "win64" fn crt_remquo(x: f64, y: f64, quo: *mut i32) -> f64 {
    if !x.is_finite() || y.is_nan() || y == 0.0 {
        if !quo.is_null() {
            // SAFETY: `quo` non-null.
            unsafe { quo.write_unaligned(0) };
        }
        return f64::NAN;
    }
    let q = crt_nearbyint(x / y);
    if !quo.is_null() {
        // SAFETY: `quo` non-null.
        unsafe { quo.write_unaligned(q as i32) };
    }
    x - q * y
}

extern "win64" fn crt_div(numer: i32, denom: i32) -> u64 {
    if denom == 0 {
        return 0;
    }
    let q = numer.wrapping_div(denom).cast_unsigned();
    let r = numer.wrapping_rem(denom).cast_unsigned();
    u64::from(q) | (u64::from(r) << 32)
}

extern "win64" fn crt_isgraph(c: i32) -> i32 {
    i32::from((0x21..=0x7E).contains(&c))
}

extern "win64" fn crt_iswpunct(c: u16) -> i32 {
    let ch = u32::from(c);
    let is_p = (0x21..=0x2F).contains(&ch)
        || (0x3A..=0x40).contains(&ch)
        || (0x5B..=0x60).contains(&ch)
        || (0x7B..=0x7E).contains(&ch);
    i32::from(is_p)
}

extern "win64" fn crt_wcstok_s(
    mut s: *mut u16,
    delim: *const u16,
    ctx: *mut *mut u16,
) -> *mut u16 {
    if delim.is_null() || ctx.is_null() {
        return core::ptr::null_mut();
    }
    if s.is_null() {
        // SAFETY: `ctx` non-null.
        s = unsafe { ctx.read_unaligned() };
        if s.is_null() {
            return core::ptr::null_mut();
        }
    }
    let is_delim = |c: u16| -> bool {
        let mut i = 0usize;
        while i < 256 {
            // SAFETY: `delim` NUL-terminated UTF-16LE.
            let d = unsafe { delim.add(i).read_unaligned() };
            if d == 0 {
                return false;
            }
            if d == c {
                return true;
            }
            i += 1;
        }
        false
    };
    // SAFETY: `s` pointer UTF-16LE valid milik pemanggil.
    unsafe {
        while s.read_unaligned() != 0 && is_delim(s.read_unaligned()) {
            s = s.add(1);
        }
        if s.read_unaligned() == 0 {
            ctx.write_unaligned(core::ptr::null_mut());
            return core::ptr::null_mut();
        }
        let tok = s;
        while s.read_unaligned() != 0 && !is_delim(s.read_unaligned()) {
            s = s.add(1);
        }
        if s.read_unaligned() != 0 {
            s.write_unaligned(0);
            ctx.write_unaligned(s.add(1));
        } else {
            ctx.write_unaligned(core::ptr::null_mut());
        }
        tok
    }
}

extern "win64" fn crt_wcstoi64(s: *const u16, endptr: *mut *const u16, mut base: i32) -> i64 {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    // SAFETY: `s` UTF-16LE NUL-terminated.
    unsafe {
        while i < 128 && matches!(s.add(i).read_unaligned(), 0x20 | 0x09..=0x0D) {
            i += 1;
        }
        let neg = match s.add(i).read_unaligned() {
            0x2D => {
                i += 1;
                true
            }
            0x2B => {
                i += 1;
                false
            }
            _ => false,
        };
        if base == 0 {
            if s.add(i).read_unaligned() == u16::from(b'0') {
                let nxt = s.add(i + 1).read_unaligned();
                if nxt == u16::from(b'x') || nxt == u16::from(b'X') {
                    base = 16;
                    i += 2;
                } else {
                    base = 8;
                }
            } else {
                base = 10;
            }
        } else if base == 16 && s.add(i).read_unaligned() == u16::from(b'0') {
            let nxt = s.add(i + 1).read_unaligned();
            if nxt == u16::from(b'x') || nxt == u16::from(b'X') {
                i += 2;
            }
        }
        let b_u64 = u64::try_from(base.clamp(2, 36)).unwrap_or(10);
        let mut acc = 0u64;
        while i < 128 {
            let ch = s.add(i).read_unaligned();
            let d = match ch {
                0x30..=0x39 => u64::from(ch - 0x30),
                0x41..=0x5A => u64::from(ch - 0x41 + 10),
                0x61..=0x7A => u64::from(ch - 0x61 + 10),
                _ => break,
            };
            if d >= b_u64 {
                break;
            }
            acc = acc.saturating_mul(b_u64).saturating_add(d);
            i += 1;
        }
        if !endptr.is_null() {
            endptr.write_unaligned(s.add(i));
        }
        if neg {
            (acc.cast_signed()).wrapping_neg()
        } else {
            acc.cast_signed()
        }
    }
}

extern "win64" fn crt_stat32i64(path: *const u8, st: *mut u8) -> i32 {
    let w = ansi_to_wide_nul(path);
    crt_wstat64i32(w.as_ptr(), st)
}

extern "win64" fn crt_heapchk() -> i32 {
    -2 // _HEAPOK
}

extern "win64" fn crt_wassert(_expr: *const u16, _file: *const u16, _line: u32) {}

pub(super) fn resolve_ucrt_wine_math_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "memcpy_s" => (crt_memcpy_s as *const ()).addr(),
        "memmove_s" => (crt_memmove_s as *const ()).addr(),
        "wmemcpy_s" => (crt_wmemcpy_s as *const ()).addr(),
        "wmemmove_s" => (crt_wmemmove_s as *const ()).addr(),
        "mbstowcs_s" => (crt_mbstowcs_s as *const ()).addr(),
        "wcstombs_s" => (crt_wcstombs_s as *const ()).addr(),
        "_hypot" | "hypot" => (crt_hypot as *const ()).addr(),
        "_hypotf" => (crt_hypotf as *const ()).addr(),
        "cbrt" => (crt_cbrt as *const ()).addr(),
        "sinhf" => (crt_sinhf as *const ()).addr(),
        "coshf" => (crt_coshf as *const ()).addr(),
        "tanhf" => (crt_tanhf as *const ()).addr(),
        "fmax" => (crt_fmax as *const ()).addr(),
        "fmin" => (crt_fmin as *const ()).addr(),
        "lrint" => (crt_lrint as *const ()).addr(),
        "modff" => (crt_modff as *const ()).addr(),
        "nearbyint" => (crt_nearbyint as *const ()).addr(),
        "nearbyintf" => (crt_nearbyintf as *const ()).addr(),
        "nextafter" => (crt_nextafter as *const ()).addr(),
        "nextafterf" => (crt_nextafterf as *const ()).addr(),
        "remquo" => (crt_remquo as *const ()).addr(),
        "scalbn" => (crt_scalbn as *const ()).addr(),
        "div" => (crt_div as *const ()).addr(),
        "isgraph" => (crt_isgraph as *const ()).addr(),
        "iswpunct" => (crt_iswpunct as *const ()).addr(),
        "wcstok_s" => (crt_wcstok_s as *const ()).addr(),
        "_wcstoi64" => (crt_wcstoi64 as *const ()).addr(),
        "_dtest" => (crt_dtest as *const ()).addr(),
        "_ldsign" => (crt_ldsign as *const ()).addr(),
        "_atoi64" => (crt_atoi64 as *const ()).addr(),
        "_mkdir" => (crt_mkdir as *const ()).addr(),
        "_wmkdir" => (crt_wmkdir as *const ()).addr(),
        "_rmdir" => (crt_rmdir as *const ()).addr(),
        "remove" => (crt_remove as *const ()).addr(),
        "_wunlink" => (crt_wunlink as *const ()).addr(),
        "rename" => (crt_rename as *const ()).addr(),
        "_wgetenv_s" => (crt_wgetenv_s as *const ()).addr(),
        "_wgetenv" => (crt_wgetenv as *const ()).addr(),
        "_wstat64i32" | "_wstat64" => (crt_wstat64i32 as *const ()).addr(),
        "_stat32i64" => (crt_stat32i64 as *const ()).addr(),
        "_heapchk" => (crt_heapchk as *const ()).addr(),
        "_wassert" => (crt_wassert as *const ()).addr(),
        "putchar" => (crt_putchar as *const ()).addr(),
        "puts" | "_cputs" => (crt_puts as *const ()).addr(),
        "_vscprintf" => (crt_vscprintf as *const ()).addr(),
        "strtok" => (crt_strtok as *const ()).addr(),
        "_time32" => (crt_time32 as *const ()).addr(),
        "_ctime64" | "asctime" => (crt_ctime_stub as *const ()).addr(),
        "__processing_throw" => (crt_processing_throw as *const ()).addr(),
        "__uncaught_exception"
        | "_ismbblead"
        | "_clearfp"
        | "_controlfp"
        | "_seh_filter_exe"
        | "_set_abort_behavior"
        | "_isatty"
        | "_setjmp"
        | "_splitpath_s"
        | "fprintf"
        | "__stdio_common_vfprintf_s"
        | "__stdio_common_vfscanf" => (crt_ret_zero as *const ()).addr(),
        "_dup" | "_dup2" | "_sopen" | "_wsopen" | "_wsopen_dispatch" => {
            (crt_ret_neg_one as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
