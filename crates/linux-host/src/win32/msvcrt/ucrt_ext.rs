// Copyright (c) budicuy by dolphin developer 2026
//! Ekstensi fungsi UCRT (`api-ms-win-crt-*` / `ucrtbase.dll`) untuk DLL C++ native (`msvcp140`, `concrt140`, `coreclr`).

use core::sync::atomic::AtomicUsize;
use portable_executable::VirtualAddress;

pub(super) use crate::win32::msvcrt::convert_locale::{ucrt_strtod_l, ucrt_strtol};
pub(super) use crate::win32::msvcrt::memory_io::{msvcrt_fopen, msvcrt_malloc};
use crate::win32::msvcrt::string_math::{msvcrt_strftime, msvcrt_wcsftime};

pub(super) static LOCALE_NAMES_C: [usize; 6] = [0; 6];
pub(super) static NEW_HANDLER: AtomicUsize = AtomicUsize::new(0);

pub(super) fn alloc_c_bytes(src: &[u8]) -> *mut u8 {
    let ptr = msvcrt_malloc(u64::try_from(src.len()).unwrap_or(0));
    if !ptr.is_null() {
        // SAFETY: `ptr` dialokasikan sebesar `src.len()` byte oleh `msvcrt_malloc`.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len()) };
    }
    ptr
}

pub(super) fn alloc_c_wide_ascii(src: &[u8]) -> *mut u16 {
    let bytes = src.len().saturating_mul(2);
    let ptr = msvcrt_malloc(u64::try_from(bytes).unwrap_or(0)).cast::<u16>();
    if !ptr.is_null() {
        for (i, &b) in src.iter().enumerate() {
            // SAFETY: `ptr` memiliki kapasitas `src.len()` elemen `u16`.
            unsafe { ptr.add(i).write_unaligned(u16::from(b)) };
        }
    }
    ptr
}

pub(super) const DAYS_C: &[u8] = b":Sun:Sunday:Mon:Monday:Tue:Tuesday:Wed:Wednesday:Thu:Thursday:Fri:Friday:Sat:Saturday\0";
pub(super) const MONTHS_C: &[u8] = b":Jan:January:Feb:February:Mar:March:Apr:April:May:May:Jun:June:Jul:July:Aug:August:Sep:September:Oct:October:Nov:November:Dec:December\0";

pub(super) extern "win64" fn ext_lock_locales() {}
pub(super) extern "win64" fn ext_unlock_locales() {}
pub(super) extern "win64" fn ext_lc_collate_cp() -> u32 { 0 }
pub(super) extern "win64" fn ext_lc_locale_name() -> *const usize { LOCALE_NAMES_C.as_ptr() }
pub(super) extern "win64" fn ext_getdays() -> *mut u8 { alloc_c_bytes(DAYS_C) }
pub(super) extern "win64" fn ext_getmonths() -> *mut u8 { alloc_c_bytes(MONTHS_C) }
pub(super) extern "win64" fn ext_gettnames() -> *mut u8 { msvcrt_malloc(64) }
pub(super) extern "win64" fn ext_w_getdays() -> *mut u16 { alloc_c_wide_ascii(DAYS_C) }
pub(super) extern "win64" fn ext_w_getmonths() -> *mut u16 { alloc_c_wide_ascii(MONTHS_C) }
pub(super) extern "win64" fn ext_w_gettnames() -> *mut u8 { msvcrt_malloc(64) }

pub(super) extern "win64" fn ext_ucrt_strftime(
    buf: *mut u8,
    max_size: u64,
    fmt: *const u8,
    tm: *const u8,
    _lc_time: *const u8,
) -> u64 {
    msvcrt_strftime(buf, max_size, fmt, tm)
}

pub(super) extern "win64" fn ext_ucrt_wcsftime(
    buf: *mut u16,
    max_size: u64,
    fmt: *const u16,
    tm: *const u8,
    _lc_time: *const u8,
) -> u64 {
    msvcrt_wcsftime(buf, max_size, fmt, tm)
}

pub(super) extern "win64" fn ext_stdio_common_vsprintf_s(
    options: u64,
    buffer: *mut u8,
    buffer_count: u64,
    format: *const u8,
    locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    ext_stdio_common_vsprintf_full(options, buffer, buffer_count, format, locale, arg_list)
}

pub(super) struct NarrowFmtOut {
    buf: *mut u8,
    cap: usize,
    pub(super) total: usize,
}

impl NarrowFmtOut {
    pub(super) fn push(&mut self, b: u8) {
        if !self.buf.is_null() && self.cap > 0 && self.total + 1 < self.cap {
            // SAFETY: `self.total + 1 < self.cap` dan `self.buf` writable.
            unsafe { self.buf.add(self.total).write(b) };
        }
        self.total += 1;
    }

    fn push_slice(&mut self, s: &[u8]) {
        for &b in s {
            self.push(b);
        }
    }

    pub(super) fn finish(&self) {
        if !self.buf.is_null() && self.cap > 0 {
            let term = self.total.min(self.cap - 1);
            // SAFETY: `term < self.cap`.
            unsafe { self.buf.add(term).write(0) };
        }
    }
}

pub(super) extern "win64" fn ext_stdio_common_vsprintf_full(
    options: u64,
    buffer: *mut u8,
    buffer_count: u64,
    format: *const u8,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    if format.is_null() {
        return -1;
    }
    let cap = usize::try_from(buffer_count).unwrap_or(0);
    let mut out = NarrowFmtOut { buf: buffer, cap, total: 0 };
    let mut fi = 0usize;
    let mut ai = 0usize;

    let next_arg = |idx: &mut usize| -> u64 {
        if arg_list.is_null() {
            return 0;
        }
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let v = unsafe { arg_list.add(*idx).read_unaligned() };
        *idx += 1;
        v
    };

    loop {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let ch = unsafe { format.add(fi).read() };
        if ch == 0 {
            break;
        }
        fi += 1;
        if ch != b'%' {
            out.push(ch);
            continue;
        }
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let next = unsafe { format.add(fi).read() };
        if next == b'%' {
            out.push(b'%');
            fi += 1;
            continue;
        }
        let mut left_align = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut zero_pad = false;
        let mut alt_form = false;
        loop {
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            match unsafe { format.add(fi).read() } {
                b'-' => left_align = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                b'0' => zero_pad = true,
                b'#' => alt_form = true,
                _ => break,
            }
            fi += 1;
        }
        let mut width = 0usize;
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        if unsafe { format.add(fi).read() } == b'*' {
            fi += 1;
            let wv = next_arg(&mut ai) as i32;
            if wv < 0 {
                left_align = true;
                width = usize::try_from(wv.unsigned_abs()).unwrap_or(0);
            } else {
                width = usize::try_from(wv).unwrap_or(0);
            }
        } else {
            while {
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                let dch = unsafe { format.add(fi).read() };
                dch.is_ascii_digit()
            } {
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                let dch = unsafe { format.add(fi).read() };
                width = width.saturating_mul(10).saturating_add(usize::from(dch - b'0'));
                fi += 1;
            }
        }
        let mut precision: Option<usize> = None;
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        if unsafe { format.add(fi).read() } == b'.' {
            fi += 1;
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            if unsafe { format.add(fi).read() } == b'*' {
                fi += 1;
                let pv = next_arg(&mut ai) as i32;
                if pv >= 0 {
                    precision = Some(usize::try_from(pv).unwrap_or(0));
                }
            } else {
                let mut pv = 0usize;
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                while unsafe { format.add(fi).read() }.is_ascii_digit() {
                    // SAFETY: Pointer was validated non-null and readable for the accessed element.
                    let dch = unsafe { format.add(fi).read() };
                    pv = pv.saturating_mul(10).saturating_add(usize::from(dch - b'0'));
                    fi += 1;
                }
                precision = Some(pv);
            }
        }
        let mut is_64 = false;
        let mut is_wide_override = false;
        let mut is_narrow_override = false;
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        match unsafe { format.add(fi).read() } {
            b'h' => {
                is_narrow_override = true;
                fi += 1;
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                if unsafe { format.add(fi).read() } == b'h' { fi += 1; }
            }
            b'l' => {
                is_wide_override = true;
                fi += 1;
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                if unsafe { format.add(fi).read() } == b'l' {
                    is_64 = true;
                    fi += 1;
                }
            }
            b'w' => {
                is_wide_override = true;
                fi += 1;
            }
            b'I' => {
                fi += 1;
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                let c1 = unsafe { format.add(fi).read() };
                // SAFETY: Pointer was validated non-null and readable for the accessed element.
                let c2 = unsafe { format.add(fi + 1).read() };
                if c1 == b'6' && c2 == b'4' {
                    is_64 = true;
                    fi += 2;
                } else if c1 == b'3' && c2 == b'2' {
                    fi += 2;
                } else {
                    is_64 = true;
                }
            }
            b'z' | b'j' | b't' => {
                is_64 = true;
                fi += 1;
            }
            _ => {}
        }
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let spec = unsafe { format.add(fi).read() };
        if spec == 0 {
            break;
        }
        fi += 1;
        let pad_ch = if zero_pad && !left_align && precision.is_none() { b'0' } else { b' ' };
        match spec {
            b's' | b'S' => {
                let ptr_raw = next_arg(&mut ai);
                let use_wide = (spec == b'S' && !is_narrow_override) || (spec == b's' && is_wide_override);
                let max_len = precision.unwrap_or(usize::MAX);
                if use_wide {
                    let wptr = core::ptr::with_exposed_provenance::<u16>(usize::try_from(ptr_raw).unwrap_or(0));
                    if wptr.is_null() {
                        let nul = b"(null)";
                        let slen = nul.len().min(max_len);
                        if !left_align { for _ in slen..width { out.push(b' '); } }
                        out.push_slice(&nul[..slen]);
                        if left_align { for _ in slen..width { out.push(b' '); } }
                    } else {
                        let mut slen = 0usize;
                        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
                        while slen < max_len && unsafe { wptr.add(slen).read_unaligned() } != 0 {
                            slen += 1;
                        }
                        if !left_align { for _ in slen..width { out.push(b' '); } }
                        for i in 0..slen {
                            // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
                            let c = unsafe { wptr.add(i).read_unaligned() };
                            out.push(u8::try_from(c).unwrap_or(b'?'));
                        }
                        if left_align { for _ in slen..width { out.push(b' '); } }
                    }
                } else {
                    let sptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(ptr_raw).unwrap_or(0));
                    if sptr.is_null() {
                        let nul = b"(null)";
                        let slen = nul.len().min(max_len);
                        if !left_align { for _ in slen..width { out.push(b' '); } }
                        out.push_slice(&nul[..slen]);
                        if left_align { for _ in slen..width { out.push(b' '); } }
                    } else {
                        let mut slen = 0usize;
                        // SAFETY: Pointer was validated non-null and readable for the accessed element.
                        while slen < max_len && unsafe { sptr.add(slen).read() } != 0 {
                            slen += 1;
                        }
                        if !left_align { for _ in slen..width { out.push(b' '); } }
                        for i in 0..slen {
                            // SAFETY: Pointer was validated non-null and readable for the accessed element.
                            out.push(unsafe { sptr.add(i).read() });
                        }
                        if left_align { for _ in slen..width { out.push(b' '); } }
                    }
                }
            }
            b'c' | b'C' => {
                let cv = (next_arg(&mut ai) & 0xFF) as u8;
                if !left_align { for _ in 1..width { out.push(b' '); } }
                out.push(cv);
                if left_align { for _ in 1..width { out.push(b' '); } }
            }
            b'd' | b'i' => {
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
                let sign_ch = if neg { Some(b'-') } else if plus_sign { Some(b'+') } else if space_sign { Some(b' ') } else { None };
                let total_len = dlen + prec_zeros + usize::from(sign_ch.is_some());
                if !left_align && pad_ch == b' ' { for _ in total_len..width { out.push(b' '); } }
                if let Some(sc) = sign_ch { out.push(sc); }
                if !left_align && pad_ch != b' ' { for _ in total_len..width { out.push(pad_ch); } }
                for _ in 0..prec_zeros { out.push(b'0'); }
                out.push_slice(&dbuf[..dlen]);
                if left_align { for _ in total_len..width { out.push(b' '); } }
            }
            b'u' | b'x' | b'X' | b'o' | b'p' => {
                let raw = next_arg(&mut ai);
                let val = if is_64 || spec == b'p' { raw } else { u64::from(raw as u32) };
                let (base, upper) = match spec {
                    b'u' => (10, false),
                    b'o' => (8, false),
                    b'x' => (16, false),
                    _ => (16, true),
                };
                let mut dbuf = [0u8; 32];
                let dlen = if precision == Some(0) && val == 0 && spec != b'p' {
                    0
                } else {
                    format_u64_digits(val, base, upper, &mut dbuf)
                };
                let prec_zeros = precision.unwrap_or(0).saturating_sub(dlen);
                let eff_width = if spec == b'p' && width == 0 { 16 } else { width };
                let eff_pad = if spec == b'p' { b'0' } else { pad_ch };
                let prefix: &[u8] = if alt_form && val != 0 {
                    match spec {
                        b'x' => b"0x",
                        b'X' => b"0X",
                        b'o' => b"0",
                        _ => b"",
                    }
                } else {
                    b""
                };
                let total_len = prefix.len() + prec_zeros + dlen;
                if !left_align && eff_pad == b' ' { for _ in total_len..eff_width { out.push(b' '); } }
                out.push_slice(prefix);
                if !left_align && eff_pad != b' ' { for _ in total_len..eff_width { out.push(eff_pad); } }
                for _ in 0..prec_zeros { out.push(b'0'); }
                out.push_slice(&dbuf[..dlen]);
                if left_align { for _ in total_len..eff_width { out.push(b' '); } }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                let fval = f64::from_bits(next_arg(&mut ai));
                let mut fbuf = [0u8; 96];
                let flen = format_f64_basic(fval, precision.unwrap_or(6), &mut fbuf);
                if !left_align { for _ in flen..width { out.push(pad_ch); } }
                out.push_slice(&fbuf[..flen]);
                if left_align { for _ in flen..width { out.push(b' '); } }
            }
            b'n' => {
                let ptr_raw = next_arg(&mut ai);
                let ptr = core::ptr::with_exposed_provenance_mut::<i32>(usize::try_from(ptr_raw).unwrap_or(0));
                if !ptr.is_null() {
                    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
                    unsafe { ptr.write_unaligned(i32::try_from(out.total).unwrap_or(0)) };
                }
            }
            _ => {
                out.push(b'%');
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

pub(super) struct WideFmtOut {
    pub(super) buf: *mut u16,
    pub(super) cap: usize,
    pub(super) total: usize,
}

impl WideFmtOut {
    pub(super) fn push(&mut self, ch: u16) {
        if !self.buf.is_null() && self.cap > 0 && self.total + 1 < self.cap {
            // SAFETY: `self.total + 1 < self.cap` dan `self.buf` writable sepanjang `self.cap` `u16`.
            unsafe { self.buf.add(self.total).write_unaligned(ch) };
        }
        self.total += 1;
    }

    pub(super) fn push_ascii(&mut self, s: &[u8]) {
        for &b in s {
            self.push(u16::from(b));
        }
    }

    pub(super) fn finish(&self) {
        if !self.buf.is_null() && self.cap > 0 {
            let term = self.total.min(self.cap - 1);
            // SAFETY: `term < self.cap`.
            unsafe { self.buf.add(term).write_unaligned(0) };
        }
    }
}

pub(super) fn format_u64_digits(mut v: u64, base: u64, upper: bool, out: &mut [u8; 32]) -> usize {
    if v == 0 {
        out[0] = b'0';
        return 1;
    }
    let digits = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    let mut tmp = [0u8; 32];
    let mut len = 0usize;
    while v > 0 && len < 32 {
        tmp[len] = digits[(v % base) as usize];
        v /= base;
        len += 1;
    }
    for i in 0..len {
        out[i] = tmp[len - 1 - i];
    }
    len
}

pub(super) fn format_f64_basic(val: f64, prec: usize, out: &mut [u8; 96]) -> usize {
    if val.is_nan() {
        out[..3].copy_from_slice(b"nan");
        return 3;
    }
    if val.is_infinite() {
        if val.is_sign_negative() {
            out[..4].copy_from_slice(b"-inf");
            return 4;
        }
        out[..3].copy_from_slice(b"inf");
        return 3;
    }
    let mut pos = 0usize;
    let abs = if val.is_sign_negative() {
        out[pos] = b'-';
        pos += 1;
        -val
    } else {
        val
    };
    let p = prec.min(9);
    let mut scale = 1.0f64;
    for _ in 0..p {
        scale *= 10.0;
    }
    let scaled = (abs * scale + 0.5) as u64;
    let scale_u64 = scale as u64;
    let int_part = scaled.checked_div(scale_u64).unwrap_or(abs as u64);
    let frac_part = scaled.checked_rem(scale_u64).unwrap_or(0);
    let mut ibuf = [0u8; 32];
    let ilen = format_u64_digits(int_part, 10, false, &mut ibuf);
    let copy_i = ilen.min(out.len().saturating_sub(pos));
    out[pos..pos + copy_i].copy_from_slice(&ibuf[..copy_i]);
    pos += copy_i;
    if p > 0 && pos < out.len() {
        out[pos] = b'.';
        pos += 1;
        let mut fbuf = [0u8; 32];
        let flen = format_u64_digits(frac_part, 10, false, &mut fbuf);
        for _ in flen..p {
            if pos < out.len() {
                out[pos] = b'0';
                pos += 1;
            }
        }
        let copy_f = flen.min(out.len().saturating_sub(pos));
        out[pos..pos + copy_f].copy_from_slice(&fbuf[..copy_f]);
        pos += copy_f;
    }
    pos
}


pub(crate) use super::ucrt_ext_io::ext_stdio_common_vswprintf_s;
pub(super) use super::ucrt_ext_io::{ext_exp, ext_log, ext_strcspn};
pub(super) fn resolve_ucrt_ext_symbol(name: &str) -> Option<VirtualAddress> {
    super::ucrt_ext_io::resolve_ucrt_ext_io_symbol(name)
}
