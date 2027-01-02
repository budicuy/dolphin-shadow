// Copyright (c) budicuy by dolphin developer 2026
//! Ekstensi stdio/time/resolver UCRT (`_vswprintf_s`, `_Getdays`, dll.).

use super::*;
use super::ucrt_ext::*;
use crate::win32::guest_mem;

unsafe fn read_w_at(ptr: *const u16, idx: usize) -> u16 {
    // SAFETY: Caller menjamin `ptr.add(idx)` berada di dalam string UTF-16 valid.
    unsafe { guest_mem::read_opt(ptr.add(idx)) }.unwrap_or(0)
}

unsafe fn read_b_at(ptr: *const u8, idx: usize) -> u8 {
    // SAFETY: Caller menjamin `ptr.add(idx)` berada di dalam string byte valid.
    unsafe { guest_mem::read_opt(ptr.add(idx)) }.unwrap_or(0)
}

unsafe fn write_w_at(ptr: *mut u16, idx: usize, val: u16) {
    // SAFETY: Caller menjamin `ptr.add(idx)` writable.
    unsafe { guest_mem::write_opt(ptr.add(idx), val) };
}

unsafe fn write_b_at(ptr: *mut u8, idx: usize, val: u8) {
    // SAFETY: Caller menjamin `ptr.add(idx)` writable.
    unsafe { guest_mem::write_opt(ptr.add(idx), val) };
}

pub(crate) extern "win64" fn ext_stdio_common_vswprintf_s(
    options: u64,
    buffer: *mut u16,
    buffer_count: u64,
    format: *const u16,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    if format.is_null() {
        return -1;
    }
    let cap = usize::try_from(buffer_count).unwrap_or(0);
    let mut out = WideFmtOut { buf: buffer, cap, total: 0 };
    let mut fi = 0usize;
    let mut ai = 0usize;

    let next_arg = |idx: &mut usize| -> u64 {
        if arg_list.is_null() {
            return 0;
        }
        // SAFETY: `arg_list` adalah Win64 `va_list` (array slot 8-byte).
        let v = unsafe { guest_mem::read_opt(arg_list.add(*idx)) }.unwrap_or(0);
        *idx += 1;
        v
    };

    loop {
        // SAFETY: `format` pointer UTF-16 NUL-terminated.
        let ch = unsafe { read_w_at(format, fi) };
        if ch == 0 {
            break;
        }
        fi += 1;
        if ch != u16::from(b'%') {
            out.push(ch);
            continue;
        }
        // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
        let next = unsafe { read_w_at(format, fi) };
        if next == u16::from(b'%') {
            out.push(next);
            fi += 1;
            continue;
        }
        let mut left_align = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut zero_pad = false;
        let mut alt_form = false;
        loop {
            // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
            let fc = unsafe { read_w_at(format, fi) };
            match fc {
                0x2D => left_align = true,  // '-'
                0x2B => plus_sign = true,   // '+'
                0x20 => space_sign = true,  // ' '
                0x30 => zero_pad = true,    // '0'
                0x23 => alt_form = true,    // '#'
                _ => break,
            }
            fi += 1;
        }
        let mut width = 0usize;
        // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
        let wc = unsafe { read_w_at(format, fi) };
        if wc == u16::from(b'*') {
            fi += 1;
            let wv = next_arg(&mut ai) as i32;
            if wv < 0 {
                left_align = true;
                width = usize::try_from(wv.unsigned_abs()).unwrap_or(0);
            } else {
                width = usize::try_from(wv).unwrap_or(0);
            }
        } else {
            while let Some(d) = {
                // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
                let dch = unsafe { read_w_at(format, fi) };
                if (0x30..=0x39).contains(&dch) { Some(usize::from(dch - 0x30)) } else { None }
            } {
                width = width.saturating_mul(10).saturating_add(d);
                fi += 1;
            }
        }
        let mut precision: Option<usize> = None;
        // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
        if unsafe { read_w_at(format, fi) } == u16::from(b'.') {
            fi += 1;
            // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
            if unsafe { read_w_at(format, fi) } == u16::from(b'*') {
                fi += 1;
                let pv = next_arg(&mut ai) as i32;
                if pv >= 0 {
                    precision = Some(usize::try_from(pv).unwrap_or(0));
                }
            } else {
                let mut pv = 0usize;
                while let Some(d) = {
                    // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
                    let dch = unsafe { read_w_at(format, fi) };
                    if (0x30..=0x39).contains(&dch) { Some(usize::from(dch - 0x30)) } else { None }
                } {
                    pv = pv.saturating_mul(10).saturating_add(d);
                    fi += 1;
                }
                precision = Some(pv);
            }
        }
        // Length modifier: h, hh, l, ll, I64, I32, I, z, j, t, w
        let mut is_64 = false;
        let mut is_narrow_override = false;
        let mut is_wide_override = false;
        // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
        let lm = unsafe { read_w_at(format, fi) };
        match lm {
            0x68 => { // 'h'
                is_narrow_override = true;
                fi += 1;
                // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
                if unsafe { read_w_at(format, fi) } == 0x68 { fi += 1; }
            }
            0x6C => { // 'l'
                is_wide_override = true;
                fi += 1;
                // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
                if unsafe { read_w_at(format, fi) } == 0x6C {
                    is_64 = true;
                    fi += 1;
                }
            }
            0x77 => { // 'w'
                is_wide_override = true;
                fi += 1;
            }
            0x49 => { // 'I' / 'I64' / 'I32'
                fi += 1;
                // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
                let c1 = unsafe { read_w_at(format, fi) };
                // SAFETY: `format` belum mencapai NUL sehingga `fi + 1` readable bila `c1 != 0`.
                let c2 = if c1 == 0 { 0 } else { unsafe { read_w_at(format, fi + 1) } };
                if c1 == u16::from(b'6') && c2 == u16::from(b'4') {
                    is_64 = true;
                    fi += 2;
                } else if c1 == u16::from(b'3') && c2 == u16::from(b'2') {
                    fi += 2;
                } else {
                    is_64 = true;
                }
            }
            0x7A | 0x6A | 0x74 => { // 'z', 'j', 't'
                is_64 = true;
                fi += 1;
            }
            _ => {}
        }
        // SAFETY: `format` belum mencapai NUL sehingga `fi` readable.
        let spec = unsafe { read_w_at(format, fi) };
        if spec == 0 {
            break;
        }
        fi += 1;
        let pad_ch = if zero_pad && !left_align { u16::from(b'0') } else { u16::from(b' ') };
        match spec {
            0x73 | 0x53 => { // 's' (wide by default in wprintf unless %hs) / 'S' (narrow unless %lS)
                let ptr_raw = next_arg(&mut ai);
                let use_narrow = (spec == 0x53 && !is_wide_override) || (spec == 0x73 && is_narrow_override);
                if use_narrow {
                    let sptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(ptr_raw).unwrap_or(0));
                    let max_len = precision.unwrap_or(usize::MAX);
                    if sptr.is_null() {
                        let nul = b"(null)";
                        let slen = nul.len().min(max_len);
                        if !left_align { for _ in slen..width { out.push(0x20); } }
                        out.push_ascii(&nul[..slen]);
                        if left_align { for _ in slen..width { out.push(0x20); } }
                    } else {
                        let mut slen = 0usize;
                        // SAFETY: `sptr` non-null readable hingga terminator NUL atau `max_len`.
                        while slen < max_len && unsafe { read_b_at(sptr, slen) } != 0 {
                            slen += 1;
                        }
                        if !left_align { for _ in slen..width { out.push(0x20); } }
                        for i in 0..slen {
                            // SAFETY: `i < slen`, dalam batas string `sptr`.
                            out.push(u16::from(unsafe { read_b_at(sptr, i) }));
                        }
                        if left_align { for _ in slen..width { out.push(0x20); } }
                    }
                } else {
                    let wptr = core::ptr::with_exposed_provenance::<u16>(usize::try_from(ptr_raw).unwrap_or(0));
                    let max_len = precision.unwrap_or(usize::MAX);
                    if wptr.is_null() {
                        let nul = b"(null)";
                        let slen = nul.len().min(max_len);
                        if !left_align { for _ in slen..width { out.push(0x20); } }
                        out.push_ascii(&nul[..slen]);
                        if left_align { for _ in slen..width { out.push(0x20); } }
                    } else {
                        let mut slen = 0usize;
                        // SAFETY: `wptr` non-null readable hingga terminator NUL atau `max_len`.
                        while slen < max_len && unsafe { read_w_at(wptr, slen) } != 0 {
                            slen += 1;
                        }
                        if !left_align { for _ in slen..width { out.push(0x20); } }
                        for i in 0..slen {
                            // SAFETY: `i < slen`, dalam batas string `wptr`.
                            out.push(unsafe { read_w_at(wptr, i) });
                        }
                        if left_align { for _ in slen..width { out.push(0x20); } }
                    }
                }
            }
            0x63 | 0x43 => { // 'c' / 'C'
                let cv = (next_arg(&mut ai) & 0xFFFF) as u16;
                if !left_align { for _ in 1..width { out.push(0x20); } }
                out.push(cv);
                if left_align { for _ in 1..width { out.push(0x20); } }
            }
            0x64 | 0x69 => { // 'd' / 'i'
                let raw = next_arg(&mut ai);
                let signed: i64 = if is_64 { raw as i64 } else { i64::from(raw as i32) };
                let neg = signed < 0;
                let mag = signed.unsigned_abs();
                let mut dbuf = [0u8; 32];
                let dlen = if precision == Some(0) && mag == 0 {
                    0
                } else {
                    format_u64_digits(mag, 10, false, &mut dbuf)
                };
                let prec_zeros = precision.unwrap_or(0).saturating_sub(dlen);
                let eff_pad = if precision.is_some() { u16::from(b' ') } else { pad_ch };
                let sign_ch = if neg { Some(b'-') } else if plus_sign { Some(b'+') } else if space_sign { Some(b' ') } else { None };
                let total_len = dlen + prec_zeros + usize::from(sign_ch.is_some());
                if !left_align && eff_pad == 0x20 { for _ in total_len..width { out.push(0x20); } }
                if let Some(sc) = sign_ch { out.push(u16::from(sc)); }
                if !left_align && eff_pad != 0x20 { for _ in total_len..width { out.push(eff_pad); } }
                for _ in 0..prec_zeros { out.push(u16::from(b'0')); }
                out.push_ascii(&dbuf[..dlen]);
                if left_align { for _ in total_len..width { out.push(0x20); } }
            }
            0x75 | 0x78 | 0x58 | 0x6F | 0x70 => { // 'u', 'x', 'X', 'o', 'p'
                let raw = next_arg(&mut ai);
                let val = if is_64 || spec == 0x70 { raw } else { u64::from(raw as u32) };
                let (base, upper) = match spec {
                    0x75 => (10, false),
                    0x6F => (8, false),
                    0x78 => (16, false),
                    _ => (16, true),
                };
                let mut dbuf = [0u8; 32];
                let dlen = if precision == Some(0) && val == 0 && spec != 0x70 {
                    0
                } else {
                    format_u64_digits(val, base, upper, &mut dbuf)
                };
                let prec_zeros = precision.unwrap_or(0).saturating_sub(dlen);
                let eff_width = if spec == 0x70 && width == 0 { 16 } else { width };
                let eff_pad = if spec == 0x70 { u16::from(b'0') } else if precision.is_some() { u16::from(b' ') } else { pad_ch };
                let prefix: &[u8] = if alt_form && val != 0 {
                    match spec {
                        0x78 => b"0x",
                        0x58 => b"0X",
                        0x6F => b"0",
                        _ => b"",
                    }
                } else {
                    b""
                };
                let total_len = prefix.len() + prec_zeros + dlen;
                if !left_align && eff_pad == 0x20 { for _ in total_len..eff_width { out.push(0x20); } }
                out.push_ascii(prefix);
                if !left_align && eff_pad != 0x20 { for _ in total_len..eff_width { out.push(eff_pad); } }
                for _ in 0..prec_zeros { out.push(u16::from(b'0')); }
                out.push_ascii(&dbuf[..dlen]);
                if left_align { for _ in total_len..eff_width { out.push(0x20); } }
            }
            0x66 | 0x46 | 0x65 | 0x45 | 0x67 | 0x47 => {
                let fval = f64::from_bits(next_arg(&mut ai));
                let mut fbuf = [0u8; 96];
                let flen = format_f64_basic(fval, precision.unwrap_or(6), &mut fbuf);
                if !left_align { for _ in flen..width { out.push(pad_ch); } }
                out.push_ascii(&fbuf[..flen]);
                if left_align { for _ in flen..width { out.push(0x20); } }
            }
            _ => {
                out.push(u16::from(b'%'));
                out.push(spec);
            }
        }
    }
    out.finish();
    let standard_snprintf = (options & 2) != 0;
    if !buffer.is_null() && cap > 0 && out.total >= cap && !standard_snprintf {
        return -1;
    }
    i32::try_from(out.total).unwrap_or(-1)
}

extern "win64" fn ext_strncnt(s: *const u8, count: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while i < count {
        // SAFETY: Membaca hingga `count` byte atau terminator NUL.
        if unsafe { read_b_at(s, i) } == 0 {
            break;
        }
        i += 1;
    }
    i
}

extern "win64" fn ext_crt_at_quick_exit(_func: u64) -> i32 { 0 }

extern "win64" fn ext_set_new_handler(handler: usize) -> usize {
    NEW_HANDLER.swap(handler, Ordering::AcqRel)
}

extern "win64" fn ext_invoke_watson(
    _expr: *const u16,
    _func: *const u16,
    _file: *const u16,
    _line: u32,
    _reserved: usize,
) -> ! {
    crate::platform::syscall::sys_exit_group(1)
}

extern "win64" fn ext_dclass(x: f64) -> i16 {
    if x.is_nan() {
        2 // FP_NAN
    } else if x.is_infinite() {
        1 // FP_INFINITE
    } else if x == 0.0 {
        0 // FP_ZERO
    } else if x.is_subnormal() {
        -2 // FP_SUBNORMAL
    } else {
        -1 // FP_NORMAL
    }
}

extern "win64" fn ext_dupenv_s(buf_out: *mut *mut u8, len_out: *mut usize, _name: *const u8) -> i32 {
    // SAFETY: `buf_out` dan `len_out` dicek null oleh `guest_mem::write_opt`.
    unsafe {
        guest_mem::write_opt(buf_out, core::ptr::null_mut());
        guest_mem::write_opt(len_out, 0usize);
    }
    0
}

extern "win64" fn ext_fsopen(path: *const u8, mode: *const u8, _shflag: i32) -> *mut CrtFile {
    msvcrt_fopen(path, mode)
}

extern "win64" fn ext_wfsopen(path: *const u16, mode: *const u16, _shflag: i32) -> *mut CrtFile {
    if path.is_null() || mode.is_null() {
        return core::ptr::null_mut();
    }
    let mut pbuf = [0u8; 512];
    let mut plen = 0usize;
    while plen + 1 < pbuf.len() {
        // SAFETY: `path` non-null UTF-16 NUL-terminated.
        let c = unsafe { read_w_at(path, plen) };
        if c == 0 { break; }
        pbuf[plen] = u8::try_from(c).unwrap_or(b'?');
        plen += 1;
    }
    pbuf[plen] = 0;
    let mut mbuf = [0u8; 32];
    let mut mlen = 0usize;
    while mlen + 1 < mbuf.len() {
        // SAFETY: `mode` non-null UTF-16 NUL-terminated.
        let c = unsafe { read_w_at(mode, mlen) };
        if c == 0 { break; }
        mbuf[mlen] = u8::try_from(c).unwrap_or(b'?');
        mlen += 1;
    }
    mbuf[mlen] = 0;
    msvcrt_fopen(pbuf.as_ptr(), mbuf.as_ptr())
}

extern "win64" fn ext_wcsdup(s: *const u16) -> *mut u16 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    // SAFETY: `s` non-null UTF-16 NUL-terminated.
    while unsafe { read_w_at(s, len) } != 0 {
        len += 1;
    }
    let count = len + 1;
    let Some(bytes) = count.checked_mul(2) else {
        return core::ptr::null_mut();
    };
    let dst = msvcrt_malloc(u64::try_from(bytes).unwrap_or(0)).cast::<u16>();
    if !dst.is_null() {
        // SAFETY: `s` readable sepanjang `bytes` byte.
        if let Some(src_bytes) = unsafe { guest_mem::guest_bytes(s.cast::<u8>(), bytes) } {
            // SAFETY: `dst` baru dialokasikan unik sepanjang `bytes` byte.
            unsafe { guest_mem::copy_to_guest(dst.cast::<u8>(), bytes, src_bytes) };
        }
    }
    dst
}

extern "win64" fn ext_wchdir(_dir: *const u16) -> i32 { 0 }
extern "win64" fn ext_wgetcwd(buf: *mut u16, maxlen: i32) -> *mut u16 {
    let cwd = b"D:\\\0";
    if buf.is_null() {
        return alloc_c_wide_ascii(cwd);
    }
    let cap = usize::try_from(maxlen).unwrap_or(0);
    if cap < cwd.len() {
        return core::ptr::null_mut();
    }
    for (i, &b) in cwd.iter().enumerate() {
        // SAFETY: `i < cwd.len() <= cap` pada buffer writable.
        unsafe { write_w_at(buf, i, u16::from(b)) };
    }
    buf
}
extern "win64" fn ext_wremove(_path: *const u16) -> i32 { 0 }
extern "win64" fn ext_wrename(_old: *const u16, _new: *const u16) -> i32 { 0 }
extern "win64" fn ext_wrmdir(_path: *const u16) -> i32 { 0 }

extern "win64" fn ext_atol(s: *const u8) -> i32 {
    ucrt_strtol(s, core::ptr::null_mut(), 10)
}

extern "win64" fn ext_btowc(c: i32) -> u16 {
    if (0..=127).contains(&c) {
        u16::try_from(c).unwrap_or(0xFFFF)
    } else {
        0xFFFF
    }
}

extern "win64" fn ext_ceilf(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() {
        return x;
    }
    let trunc = (x as i64) as f32;
    if x > trunc { trunc + 1.0 } else { trunc }
}

extern "win64" fn ext_copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & !(1u64 << 63)) | (y.to_bits() & (1u64 << 63)))
}

extern "win64" fn ext_frexp(x: f64, exp_out: *mut i32) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() {
        // SAFETY: `exp_out` dicek null oleh `guest_mem::write_opt`.
        unsafe { guest_mem::write_opt(exp_out, 0i32) };
        return x;
    }
    let bits = x.to_bits();
    let sign = bits & (1u64 << 63);
    let biased = i32::try_from((bits >> 52) & 0x7FF).unwrap_or(0);
    let mant = bits & ((1u64 << 52) - 1);
    if biased == 0 {
        let scaled = x * f64::from_bits(0x4350_0000_0000_0000); // 2^54
        let sb = scaled.to_bits();
        let e = i32::try_from((sb >> 52) & 0x7FF).unwrap_or(0) - 1022 - 54;
        // SAFETY: `exp_out` dicek null oleh `guest_mem::write_opt`.
        unsafe { guest_mem::write_opt(exp_out, e) };
        return f64::from_bits(sign | (0x3FEu64 << 52) | (sb & ((1u64 << 52) - 1)));
    }
    let e = biased - 1022;
    // SAFETY: `exp_out` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(exp_out, e) };
    f64::from_bits(sign | (0x3FEu64 << 52) | mant)
}

fn fast_ln(x: f64) -> f64 {
    if x <= 0.0 {
        return if x == 0.0 { f64::NEG_INFINITY } else { f64::NAN };
    }
    if x.is_nan() || x.is_infinite() {
        return x;
    }
    let mut e = 0i32;
    let m = ext_frexp(x, &mut e);
    // m in [0.5, 1.0); scale to [sqrt(0.5), sqrt(2))
    let (m, e) = if m < core::f64::consts::FRAC_1_SQRT_2 {
        (m * 2.0, e - 1)
    } else {
        (m, e)
    };
    let y = (m - 1.0) / (m + 1.0);
    let y2 = y * y;
    let mut term = y;
    let mut sum = 0.0;
    for k in 0..12u32 {
        sum += term / f64::from(2 * k + 1);
        term *= y2;
    }
    2.0 * sum + f64::from(e) * core::f64::consts::LN_2
}

fn fast_exp(x: f64) -> f64 {
    if x.is_nan() { return x; }
    if x > 709.78 { return f64::INFINITY; }
    if x < -745.0 { return 0.0; }
    let kf = (x / core::f64::consts::LN_2 + if x >= 0.0 { 0.5 } else { -0.5 }) as i32;
    let r = x - f64::from(kf) * core::f64::consts::LN_2;
    let mut term = 1.0;
    let mut sum = 1.0;
    for i in 1..18u32 {
        term *= r / f64::from(i);
        sum += term;
    }
    // Scale by 2^kf
    let exp_bits = u64::try_from((kf + 1023).clamp(1, 2046)).unwrap_or(1023) << 52;
    sum * f64::from_bits(exp_bits)
}

pub(super) extern "win64" fn ext_exp(x: f64) -> f64 { fast_exp(x) }
extern "win64" fn ext_exp2f(x: f32) -> f32 { fast_exp(f64::from(x) * core::f64::consts::LN_2) as f32 }
pub(super) extern "win64" fn ext_log(x: f64) -> f64 { fast_ln(x) }
extern "win64" fn ext_logf(x: f32) -> f32 { fast_ln(f64::from(x)) as f32 }

extern "win64" fn ext_islower(c: i32) -> i32 { i32::from((b'a' as i32..=b'z' as i32).contains(&c)) }
extern "win64" fn ext_isupper(c: i32) -> i32 { i32::from((b'A' as i32..=b'Z' as i32).contains(&c)) }
extern "win64" fn ext_iswalnum(c: u16) -> i32 {
    i32::from(u8::try_from(c).is_ok_and(|b| b.is_ascii_alphanumeric()))
}
extern "win64" fn ext_iswdigit(c: u16) -> i32 {
    i32::from(u8::try_from(c).is_ok_and(|b| b.is_ascii_digit()))
}
extern "win64" fn ext_iswspace(c: u16) -> i32 {
    i32::from(matches!(c, 0x09..=0x0D | 0x20))
}
extern "win64" fn ext_iswxdigit(c: u16) -> i32 {
    i32::from(u8::try_from(c).is_ok_and(|b| b.is_ascii_hexdigit()))
}

extern "win64" fn ext_strcpy_s(dst: *mut u8, dst_sz: usize, src: *const u8) -> i32 {
    if dst.is_null() || src.is_null() || dst_sz == 0 {
        return 22;
    }
    for i in 0..dst_sz {
        // SAFETY: `src` readable hingga terminator NUL dan `i < dst_sz`.
        let b = unsafe { read_b_at(src, i) };
        // SAFETY: `i < dst_sz` pada `dst` writable.
        unsafe { write_b_at(dst, i, b) };
        if b == 0 {
            return 0;
        }
    }
    // SAFETY: `dst` non-null writable pada indeks 0.
    unsafe { write_b_at(dst, 0, 0) };
    34
}

extern "win64" fn ext_strncpy_s(dst: *mut u8, dst_sz: usize, src: *const u8, count: usize) -> i32 {
    if dst.is_null() || dst_sz == 0 {
        return 22;
    }
    if src.is_null() {
        // SAFETY: `dst` non-null writable pada indeks 0.
        unsafe { write_b_at(dst, 0, 0) };
        return if count == 0 { 0 } else { 22 };
    }
    let truncate = count == usize::MAX;
    let limit = if truncate { dst_sz - 1 } else { count.min(dst_sz - 1) };
    let mut i = 0usize;
    while i < limit {
        // SAFETY: `src` readable hingga terminator NUL dan `i < limit`.
        let b = unsafe { read_b_at(src, i) };
        // SAFETY: `i < limit < dst_sz` pada `dst` writable.
        unsafe { write_b_at(dst, i, b) };
        if b == 0 {
            return 0;
        }
        i += 1;
    }
    // SAFETY: `i < dst_sz` pada `dst` writable.
    unsafe { write_b_at(dst, i, 0) };
    // SAFETY: `src` belum mencapai terminator NUL saat loop selesai karena `i == limit`.
    if !truncate && count >= dst_sz && unsafe { read_b_at(src, i) } != 0 {
        return 34;
    }
    0
}

extern "win64" fn ext_wcscpy_s(dst: *mut u16, dst_sz: usize, src: *const u16) -> i32 {
    if dst.is_null() || src.is_null() || dst_sz == 0 {
        return 22;
    }
    for i in 0..dst_sz {
        // SAFETY: `src` readable hingga terminator NUL dan `i < dst_sz`.
        let c = unsafe { read_w_at(src, i) };
        // SAFETY: `i < dst_sz` pada `dst` writable.
        unsafe { write_w_at(dst, i, c) };
        if c == 0 {
            return 0;
        }
    }
    // SAFETY: `dst` non-null writable pada indeks 0.
    unsafe { write_w_at(dst, 0, 0) };
    34
}

extern "win64" fn ext_wcsncpy_s(dst: *mut u16, dst_sz: usize, src: *const u16, count: usize) -> i32 {
    if dst.is_null() || dst_sz == 0 {
        return 22;
    }
    if src.is_null() {
        // SAFETY: `dst` non-null writable pada indeks 0.
        unsafe { write_w_at(dst, 0, 0) };
        return if count == 0 { 0 } else { 22 };
    }
    let truncate = count == usize::MAX;
    let limit = if truncate { dst_sz - 1 } else { count.min(dst_sz - 1) };
    let mut i = 0usize;
    while i < limit {
        // SAFETY: `src` readable hingga terminator NUL dan `i < limit`.
        let c = unsafe { read_w_at(src, i) };
        // SAFETY: `i < limit < dst_sz` pada `dst` writable.
        unsafe { write_w_at(dst, i, c) };
        if c == 0 {
            return 0;
        }
        i += 1;
    }
    // SAFETY: `i < dst_sz` pada `dst` writable.
    unsafe { write_w_at(dst, i, 0) };
    0
}

extern "win64" fn ext_wcsncmp(a: *const u16, b: *const u16, count: usize) -> i32 {
    if a.is_null() || b.is_null() || count == 0 {
        return 0;
    }
    for i in 0..count {
        // SAFETY: `a` dan `b` non-null readable hingga `count` atau terminator NUL.
        let ca = unsafe { read_w_at(a, i) };
        // SAFETY: `a` dan `b` non-null readable hingga `count` atau terminator NUL.
        let cb = unsafe { read_w_at(b, i) };
        if ca != cb {
            return i32::from(ca) - i32::from(cb);
        }
        if ca == 0 {
            return 0;
        }
    }
    0
}

pub(super) extern "win64" fn ext_strcspn(s: *const u8, reject: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `s` non-null C-string NUL-terminated.
        let c = unsafe { read_b_at(s, i) };
        if c == 0 {
            return i;
        }
        if !reject.is_null() {
            let mut j = 0usize;
            loop {
                // SAFETY: `reject` non-null C-string NUL-terminated.
                let r = unsafe { read_b_at(reject, j) };
                if r == 0 {
                    break;
                }
                if r == c {
                    return i;
                }
                j += 1;
            }
        }
        i += 1;
    }
}

extern "win64" fn ext_strtod(s: *const u8, endptr: *mut *const u8) -> f64 {
    ucrt_strtod_l(s, endptr, core::ptr::null())
}

extern "win64" fn ext_strtof(s: *const u8, endptr: *mut *const u8) -> f32 {
    ucrt_strtod_l(s, endptr, core::ptr::null()) as f32
}

/// resolve_ucrt_ext_symbol - Resolver 52 simbol UCRT tambahan untuk DLL C++ native.
pub(super) fn resolve_ucrt_ext_io_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "_Getdays" => (ext_getdays as *const ()).addr(),
        "_Getmonths" => (ext_getmonths as *const ()).addr(),
        "_Gettnames" => (ext_gettnames as *const ()).addr(),
        "_Strftime" => (ext_ucrt_strftime as *const ()).addr(),
        "_W_Getdays" => (ext_w_getdays as *const ()).addr(),
        "_W_Getmonths" => (ext_w_getmonths as *const ()).addr(),
        "_W_Gettnames" => (ext_w_gettnames as *const ()).addr(),
        "_Wcsftime" => (ext_ucrt_wcsftime as *const ()).addr(),
        "___lc_collate_cp_func" => (ext_lc_collate_cp as *const ()).addr(),
        "___lc_locale_name_func" => (ext_lc_locale_name as *const ()).addr(),
        "__stdio_common_vsprintf_s" => (ext_stdio_common_vsprintf_s as *const ()).addr(),
        "__stdio_common_vswprintf_s" => (ext_stdio_common_vswprintf_s as *const ()).addr(),
        "__strncnt" => (ext_strncnt as *const ()).addr(),
        "_crt_at_quick_exit" => (ext_crt_at_quick_exit as *const ()).addr(),
        "_dclass" | "_ldclass" => (ext_dclass as *const ()).addr(),
        "_dupenv_s" => (ext_dupenv_s as *const ()).addr(),
        "_fsopen" => (ext_fsopen as *const ()).addr(),
        "_invoke_watson" => (ext_invoke_watson as *const ()).addr(),
        "_lock_locales" => (ext_lock_locales as *const ()).addr(),
        "_set_new_handler" => (ext_set_new_handler as *const ()).addr(),
        "_unlock_locales" => (ext_unlock_locales as *const ()).addr(),
        "_wchdir" => (ext_wchdir as *const ()).addr(),
        "_wcsdup" => (ext_wcsdup as *const ()).addr(),
        "_wfsopen" => (ext_wfsopen as *const ()).addr(),
        "_wgetcwd" => (ext_wgetcwd as *const ()).addr(),
        "_wremove" => (ext_wremove as *const ()).addr(),
        "_wrename" => (ext_wrename as *const ()).addr(),
        "_wrmdir" => (ext_wrmdir as *const ()).addr(),
        "atol" => (ext_atol as *const ()).addr(),
        "btowc" => (ext_btowc as *const ()).addr(),
        "ceilf" => (ext_ceilf as *const ()).addr(),
        "copysign" => (ext_copysign as *const ()).addr(),
        "exp" => (ext_exp as *const ()).addr(),
        "exp2f" => (ext_exp2f as *const ()).addr(),
        "frexp" => (ext_frexp as *const ()).addr(),
        "islower" => (ext_islower as *const ()).addr(),
        "isupper" => (ext_isupper as *const ()).addr(),
        "iswalnum" => (ext_iswalnum as *const ()).addr(),
        "iswdigit" => (ext_iswdigit as *const ()).addr(),
        "iswspace" => (ext_iswspace as *const ()).addr(),
        "iswxdigit" => (ext_iswxdigit as *const ()).addr(),
        "log" => (ext_log as *const ()).addr(),
        "logf" => (ext_logf as *const ()).addr(),
        "strcpy_s" => (ext_strcpy_s as *const ()).addr(),
        "strcspn" => (ext_strcspn as *const ()).addr(),
        "strncpy_s" => (ext_strncpy_s as *const ()).addr(),
        "strtod" => (ext_strtod as *const ()).addr(),
        "strtof" => (ext_strtof as *const ()).addr(),
        "wcscpy_s" => (ext_wcscpy_s as *const ()).addr(),
        "wcsncmp" => (ext_wcsncmp as *const ()).addr(),
        "wcsncpy_s" => (ext_wcsncpy_s as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
