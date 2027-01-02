// Copyright (c) budicuy by dolphin developer 2026
//! Parser `vsscanf`/`vswscanf` dan helper path/env/math UCRT SDK.

use portable_executable::VirtualAddress;

use super::ucrt_sdk_ext::*;
use crate::win32::guest_mem;

extern "win64" fn sdk_stdio_common_vsscanf(
    options: u64,
    buffer: *const u8,
    buffer_count: usize,
    format: *const u8,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    if buffer.is_null() || format.is_null() {
        return -1;
    }
    let secure = (options & 1) != 0;
    let max_in = if buffer_count == usize::MAX { 1 << 20 } else { buffer_count };
    let mut in_len = 0usize;
    // SAFETY: `buffer` non-null readable hingga terminator NUL atau `max_in`.
    while in_len < max_in && unsafe { guest_mem::read_opt(buffer.add(in_len)) }.unwrap_or(0) != 0 {
        in_len += 1;
    }
    // SAFETY: Seluruh rentang `[buffer, buffer + in_len)` telah diverifikasi readable.
    let Some(input) = (unsafe { guest_mem::guest_bytes(buffer, in_len) }) else {
        return -1;
    };
    let mut fmt_len = 0usize;
    // SAFETY: `format` non-null readable hingga terminator NUL atau 4096 byte.
    while fmt_len < 4096 && unsafe { guest_mem::read_opt(format.add(fmt_len)) }.unwrap_or(0) != 0 {
        fmt_len += 1;
    }
    // SAFETY: Seluruh rentang `[format, format + fmt_len)` telah diverifikasi readable.
    let Some(fmt) = (unsafe { guest_mem::guest_bytes(format, fmt_len) }) else {
        return -1;
    };

    let mut ii = 0usize;
    let mut fi = 0usize;
    let mut ai = 0usize;
    let mut assigned = 0i32;

    let next_ptr = |idx: &mut usize| -> usize {
        if arg_list.is_null() { return 0; }
        // SAFETY: `arg_list` adalah Win64 `va_list` (array slot 8-byte).
        let v = unsafe { guest_mem::read_opt(arg_list.add(*idx)) }.unwrap_or(0);
        *idx += 1;
        usize::try_from(v).unwrap_or(0)
    };

    while fi < fmt.len() {
        let fc = fmt[fi];
        if fc.is_ascii_whitespace() {
            fi += 1;
            while ii < input.len() && input[ii].is_ascii_whitespace() { ii += 1; }
            continue;
        }
        if fc != b'%' {
            if ii >= input.len() || input[ii] != fc { break; }
            ii += 1;
            fi += 1;
            continue;
        }
        fi += 1;
        if fi >= fmt.len() { break; }
        if fmt[fi] == b'%' {
            if ii >= input.len() || input[ii] != b'%' { break; }
            ii += 1;
            fi += 1;
            continue;
        }
        let mut suppress = false;
        if fmt[fi] == b'*' {
            suppress = true;
            fi += 1;
        }
        let mut width: Option<usize> = None;
        while fi < fmt.len() && fmt[fi].is_ascii_digit() {
            width = Some(width.unwrap_or(0).saturating_mul(10).saturating_add(usize::from(fmt[fi] - b'0')));
            fi += 1;
        }
        let mut len_mod = 0u8; // 0=default, 1=h, 2=hh, 3=l, 4=ll/I64/z
        if fi < fmt.len() {
            match fmt[fi] {
                b'h' => {
                    fi += 1;
                    if fi < fmt.len() && fmt[fi] == b'h' { len_mod = 2; fi += 1; } else { len_mod = 1; }
                }
                b'l' => {
                    fi += 1;
                    if fi < fmt.len() && fmt[fi] == b'l' { len_mod = 4; fi += 1; } else { len_mod = 3; }
                }
                b'I' => {
                    fi += 1;
                    if fi + 1 < fmt.len() && fmt[fi] == b'6' && fmt[fi + 1] == b'4' {
                        len_mod = 4; fi += 2;
                    } else if fi + 1 < fmt.len() && fmt[fi] == b'3' && fmt[fi + 1] == b'2' {
                        len_mod = 0; fi += 2;
                    } else {
                        len_mod = 4;
                    }
                }
                b'z' | b'j' | b't' | b'L' => { len_mod = 4; fi += 1; }
                _ => {}
            }
        }
        if fi >= fmt.len() { break; }
        let spec = fmt[fi];
        fi += 1;
        if spec == b'n' {
            if !suppress {
                let p = next_ptr(&mut ai);
                if p != 0 {
                    let dst = core::ptr::with_exposed_provenance_mut::<i32>(p);
                    // SAFETY: Out-pointer `va_list` non-null dan writable 4 byte.
                    unsafe { guest_mem::write_opt(dst, i32::try_from(ii).unwrap_or(0)) };
                }
            }
            continue;
        }
        if spec != b'c' && spec != b'[' {
            while ii < input.len() && input[ii].is_ascii_whitespace() { ii += 1; }
        }
        if ii >= input.len() {
            return if assigned == 0 { -1 } else { assigned };
        }
        let max_w = width.unwrap_or(usize::MAX);
        match spec {
            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b'p' => {
                let start = ii;
                let end_lim = ii.saturating_add(max_w).min(input.len());
                let mut neg = false;
                if ii < end_lim && (input[ii] == b'-' || input[ii] == b'+') {
                    neg = input[ii] == b'-';
                    ii += 1;
                }
                let base: u64 = match spec {
                    b'o' => 8,
                    b'x' | b'X' | b'p' => {
                        if ii + 1 < end_lim && input[ii] == b'0' && matches!(input[ii + 1], b'x' | b'X') {
                            ii += 2;
                        }
                        16
                    }
                    b'i' => {
                        if ii + 1 < end_lim && input[ii] == b'0' && matches!(input[ii + 1], b'x' | b'X') {
                            ii += 2;
                            16
                        } else if ii < end_lim && input[ii] == b'0' {
                            8
                        } else {
                            10
                        }
                    }
                    _ => 10,
                };
                let dstart = ii;
                let mut val: u64 = 0;
                while ii < end_lim {
                    let b = input[ii];
                    let dig = match b {
                        b'0'..=b'9' => u64::from(b - b'0'),
                        b'a'..=b'f' => u64::from(b - b'a') + 10,
                        b'A'..=b'F' => u64::from(b - b'A') + 10,
                        _ => break,
                    };
                    if dig >= base { break; }
                    val = val.wrapping_mul(base).wrapping_add(dig);
                    ii += 1;
                }
                if ii == dstart {
                    let _ = start;
                    break;
                }
                let final_u = if neg { val.wrapping_neg() } else { val };
                if !suppress {
                    let p = next_ptr(&mut ai);
                    if p != 0 {
                        if spec == b'p' || len_mod == 4 {
                            // SAFETY: Out-pointer `va_list` non-null dan writable 8 byte.
                            unsafe { guest_mem::write_opt(core::ptr::with_exposed_provenance_mut::<u64>(p), final_u) };
                        } else if len_mod == 2 {
                            // SAFETY: Out-pointer `va_list` non-null dan writable 1 byte.
                            unsafe { guest_mem::write_opt(core::ptr::with_exposed_provenance_mut::<u8>(p), final_u as u8) };
                        } else if len_mod == 1 {
                            // SAFETY: Out-pointer `va_list` non-null dan writable 2 byte.
                            unsafe { guest_mem::write_opt(core::ptr::with_exposed_provenance_mut::<u16>(p), final_u as u16) };
                        } else {
                            // SAFETY: Out-pointer `va_list` non-null dan writable 4 byte.
                            unsafe { guest_mem::write_opt(core::ptr::with_exposed_provenance_mut::<u32>(p), final_u as u32) };
                        }
                    }
                    assigned += 1;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                let start = ii;
                let end_lim = ii.saturating_add(max_w).min(input.len());
                let mut neg = false;
                if ii < end_lim && (input[ii] == b'-' || input[ii] == b'+') {
                    neg = input[ii] == b'-';
                    ii += 1;
                }
                let mut int_part = 0.0f64;
                let mut got_digit = false;
                while ii < end_lim && input[ii].is_ascii_digit() {
                    int_part = int_part * 10.0 + f64::from(input[ii] - b'0');
                    got_digit = true;
                    ii += 1;
                }
                let mut frac_part = 0.0f64;
                let mut frac_scale = 0.1f64;
                if ii < end_lim && input[ii] == b'.' {
                    ii += 1;
                    while ii < end_lim && input[ii].is_ascii_digit() {
                        frac_part += f64::from(input[ii] - b'0') * frac_scale;
                        frac_scale *= 0.1;
                        got_digit = true;
                        ii += 1;
                    }
                }
                if !got_digit {
                    let _ = start;
                    break;
                }
                let mut exp_val: i32 = 0;
                if ii < end_lim && matches!(input[ii], b'e' | b'E') {
                    let save = ii;
                    ii += 1;
                    let mut exp_neg = false;
                    if ii < end_lim && (input[ii] == b'-' || input[ii] == b'+') {
                        exp_neg = input[ii] == b'-';
                        ii += 1;
                    }
                    let mut exp_digits = false;
                    while ii < end_lim && input[ii].is_ascii_digit() {
                        exp_val = exp_val.saturating_mul(10).saturating_add(i32::from(input[ii] - b'0')).min(308);
                        exp_digits = true;
                        ii += 1;
                    }
                    if !exp_digits {
                        ii = save;
                        exp_val = 0;
                    } else if exp_neg {
                        exp_val = -exp_val;
                    }
                }
                let mut val = int_part + frac_part;
                if exp_val > 0 {
                    for _ in 0..exp_val { val *= 10.0; }
                } else if exp_val < 0 {
                    for _ in 0..(-exp_val) { val /= 10.0; }
                }
                if neg { val = -val; }
                if !suppress {
                    let p = next_ptr(&mut ai);
                    if p != 0 {
                        if len_mod == 3 || len_mod == 4 {
                            // SAFETY: Out-pointer `va_list` non-null dan writable 8 byte.
                            unsafe { guest_mem::write_opt(core::ptr::with_exposed_provenance_mut::<f64>(p), val) };
                        } else {
                            // SAFETY: Out-pointer `va_list` non-null dan writable 4 byte.
                            unsafe { guest_mem::write_opt(core::ptr::with_exposed_provenance_mut::<f32>(p), val as f32) };
                        }
                    }
                    assigned += 1;
                }
            }
            b's' => {
                let end_lim = ii.saturating_add(max_w).min(input.len());
                let start = ii;
                while ii < end_lim && !input[ii].is_ascii_whitespace() { ii += 1; }
                if ii == start { break; }
                if !suppress {
                    let p = next_ptr(&mut ai);
                    let cap = if secure { next_ptr(&mut ai) } else { usize::MAX };
                    if p != 0 && cap > 0 {
                        let dst = core::ptr::with_exposed_provenance_mut::<u8>(p);
                        let n = (ii - start).min(cap.saturating_sub(1));
                        // SAFETY: `dst` non-null writable sepanjang `n + 1 <= cap` byte.
                        unsafe {
                            let written = guest_mem::copy_to_guest(dst, n, &input[start..start + n]);
                            guest_mem::write_opt(dst.add(written), 0u8);
                        }
                    }
                    assigned += 1;
                }
            }
            b'c' => {
                let cnt = width.unwrap_or(1);
                if ii + cnt > input.len() { break; }
                if !suppress {
                    let p = next_ptr(&mut ai);
                    let cap = if secure { next_ptr(&mut ai) } else { usize::MAX };
                    if p != 0 && cnt <= cap {
                        let dst = core::ptr::with_exposed_provenance_mut::<u8>(p);
                        // SAFETY: `dst` non-null writable sepanjang `cnt <= cap` byte.
                        unsafe { guest_mem::copy_to_guest(dst, cnt, &input[ii..ii + cnt]) };
                    }
                    assigned += 1;
                }
                ii += cnt;
            }
            b'[' => {
                let mut invert = false;
                if fi < fmt.len() && fmt[fi] == b'^' {
                    invert = true;
                    fi += 1;
                }
                let mut set = [false; 256];
                let mut first = true;
                let mut closed = false;
                while fi < fmt.len() {
                    let c = fmt[fi];
                    if c == b']' && !first {
                        fi += 1;
                        closed = true;
                        break;
                    }
                    first = false;
                    if fi + 2 < fmt.len() && fmt[fi + 1] == b'-' && fmt[fi + 2] != b']' {
                        let lo = c.min(fmt[fi + 2]);
                        let hi = c.max(fmt[fi + 2]);
                        for b in lo..=hi {
                            set[usize::from(b)] = true;
                        }
                        fi += 3;
                    } else {
                        set[usize::from(c)] = true;
                        fi += 1;
                    }
                }
                if !closed {
                    break;
                }
                let end_lim = ii.saturating_add(max_w).min(input.len());
                let start = ii;
                while ii < end_lim {
                    let in_set = set[usize::from(input[ii])];
                    if in_set == invert {
                        break;
                    }
                    ii += 1;
                }
                if ii == start {
                    break;
                }
                if !suppress {
                    let p = next_ptr(&mut ai);
                    let cap = if secure { next_ptr(&mut ai) } else { usize::MAX };
                    if p != 0 && cap > 0 {
                        let dst = core::ptr::with_exposed_provenance_mut::<u8>(p);
                        let n = (ii - start).min(cap.saturating_sub(1));
                        // SAFETY: `dst` non-null writable sepanjang `n + 1 <= cap` byte.
                        unsafe {
                            let written = guest_mem::copy_to_guest(dst, n, &input[start..start + n]);
                            guest_mem::write_opt(dst.add(written), 0u8);
                        }
                    }
                    assigned += 1;
                }
            }
            _ => break,
        }
    }
    assigned
}

extern "win64" fn sdk_stdio_common_vswscanf(
    options: u64,
    buffer: *const u16,
    buffer_count: usize,
    format: *const u16,
    locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    if buffer.is_null() || format.is_null() {
        return -1;
    }
    let mut in_a = [0u8; 512];
    let mut n = 0usize;
    let lim = buffer_count.min(511);
    while n < lim {
        // SAFETY: `buffer` non-null UTF-16 readable hingga terminator NUL atau `lim`.
        let c = unsafe { guest_mem::read_opt(buffer.add(n)) }.unwrap_or(0);
        if c == 0 { break; }
        in_a[n] = u8::try_from(c).unwrap_or(b'?');
        n += 1;
    }
    in_a[n] = 0;
    let mut fmt_a = [0u8; 256];
    let mut fn_len = 0usize;
    while fn_len < 255 {
        // SAFETY: `format` non-null UTF-16 readable hingga terminator NUL atau 255 unit.
        let c = unsafe { guest_mem::read_opt(format.add(fn_len)) }.unwrap_or(0);
        if c == 0 { break; }
        fmt_a[fn_len] = u8::try_from(c).unwrap_or(b'?');
        fn_len += 1;
    }
    fmt_a[fn_len] = 0;
    sdk_stdio_common_vsscanf(options, in_a.as_ptr(), n, fmt_a.as_ptr(), locale, arg_list)
}

extern "win64" fn sdk_ret_zero() -> i32 { 0 }
extern "win64" fn sdk_ret_neg1() -> i32 { -1 }
extern "win64" fn sdk_wfullpath(abs_path: *mut u16, rel_path: *const u16, max_len: usize) -> *mut u16 {
    if rel_path.is_null() { return core::ptr::null_mut(); }
    let mut len = 0usize;
    // SAFETY: `rel_path` non-null UTF-16 NUL-terminated.
    while unsafe { guest_mem::read_opt(rel_path.add(len)) }.unwrap_or(0) != 0 { len += 1; }
    let count = len + 1;
    let Some(bytes) = count.checked_mul(2) else { return core::ptr::null_mut(); };
    let dst = if abs_path.is_null() {
        msvcrt_malloc(u64::try_from(bytes).unwrap_or(2)).cast::<u16>()
    } else {
        if count > max_len { return core::ptr::null_mut(); }
        abs_path
    };
    if !dst.is_null() {
        // SAFETY: `rel_path` readable sepanjang `bytes` byte.
        if let Some(src_bytes) = unsafe { guest_mem::guest_bytes(rel_path.cast::<u8>(), bytes) } {
            // SAFETY: `dst` non-null writable sepanjang `bytes` byte.
            unsafe { guest_mem::copy_to_guest(dst.cast::<u8>(), bytes, src_bytes) };
        }
    }
    dst
}
extern "win64" fn sdk_wsplitpath_s(
    path: *const u16,
    drive: *mut u16, drive_sz: usize,
    dir: *mut u16, dir_sz: usize,
    fname: *mut u16, fname_sz: usize,
    ext: *mut u16, ext_sz: usize,
) -> i32 {
    let zero = |p: *mut u16, sz: usize| {
        // SAFETY: `p` dicek null oleh `guest_mem::write_opt` dan `sz > 0`.
        if sz > 0 { unsafe { guest_mem::write_opt(p, 0u16) }; }
    };
    zero(drive, drive_sz);
    zero(dir, dir_sz);
    zero(fname, fname_sz);
    zero(ext, ext_sz);
    if path.is_null() { return 22; }
    let mut len = 0usize;
    // SAFETY: `path` non-null UTF-16 NUL-terminated.
    while unsafe { guest_mem::read_opt(path.add(len)) }.unwrap_or(0) != 0 { len += 1; }
    let mut start = 0usize;
    // SAFETY: `len >= 2`, offset 0 dan 1 berada dalam `path`.
    if len >= 2 && unsafe { guest_mem::read_opt(path.add(1)) }.unwrap_or(0) == u16::from(b':') {
        if !drive.is_null() && drive_sz >= 3 {
            // SAFETY: `drive_sz >= 3` dan `len >= 2`.
            unsafe {
                let d0 = guest_mem::read_opt(path).unwrap_or(0);
                guest_mem::write_opt(drive, d0);
                guest_mem::write_opt(drive.add(1), u16::from(b':'));
                guest_mem::write_opt(drive.add(2), 0u16);
            }
        }
        start = 2;
    }
    let mut last_sep: Option<usize> = None;
    for i in start..len {
        // SAFETY: `i < len` berada dalam `path`.
        let c = unsafe { guest_mem::read_opt(path.add(i)) }.unwrap_or(0);
        if c == u16::from(b'\\') || c == u16::from(b'/') { last_sep = Some(i); }
    }
    let name_start = match last_sep {
        Some(sep) => {
            let dlen = sep - start + 1;
            if !dir.is_null() && dir_sz > dlen && let Some(bytes) = dlen.checked_mul(2) {
                // SAFETY: `path[start..start+dlen]` readable dan `dir` writable `dlen + 1` unit.
                unsafe {
                    if let Some(src_bytes) = guest_mem::guest_bytes(path.add(start).cast::<u8>(), bytes) {
                        guest_mem::copy_to_guest(dir.cast::<u8>(), bytes, src_bytes);
                    }
                    guest_mem::write_opt(dir.add(dlen), 0u16);
                }
            }
            sep + 1
        }
        None => start,
    };
    let mut last_dot: Option<usize> = None;
    for i in name_start..len {
        // SAFETY: `i < len` berada dalam `path`.
        if unsafe { guest_mem::read_opt(path.add(i)) }.unwrap_or(0) == u16::from(b'.') { last_dot = Some(i); }
    }
    let name_end = last_dot.unwrap_or(len);
    let flen = name_end - name_start;
    if !fname.is_null() && fname_sz > flen && let Some(bytes) = flen.checked_mul(2) {
        // SAFETY: `path[name_start..name_start+flen]` readable dan `fname` writable `flen + 1` unit.
        unsafe {
            if let Some(src_bytes) = guest_mem::guest_bytes(path.add(name_start).cast::<u8>(), bytes) {
                guest_mem::copy_to_guest(fname.cast::<u8>(), bytes, src_bytes);
            }
            guest_mem::write_opt(fname.add(flen), 0u16);
        }
    }
    if let Some(dot) = last_dot {
        let elen = len - dot;
        if !ext.is_null() && ext_sz > elen && let Some(bytes) = elen.checked_mul(2) {
            // SAFETY: `path[dot..dot+elen]` readable dan `ext` writable `elen + 1` unit.
            unsafe {
                if let Some(src_bytes) = guest_mem::guest_bytes(path.add(dot).cast::<u8>(), bytes) {
                    guest_mem::copy_to_guest(ext.cast::<u8>(), bytes, src_bytes);
                }
                guest_mem::write_opt(ext.add(elen), 0u16);
            }
        }
    }
    0
}
extern "win64" fn sdk_wmakepath_s(
    dst: *mut u16, dst_sz: usize,
    drive: *const u16, dir: *const u16, fname: *const u16, ext: *const u16,
) -> i32 {
    if dst.is_null() || dst_sz == 0 { return 22; }
    let mut pos = 0usize;
    let mut push_w = |p: *const u16| {
        if p.is_null() { return; }
        let mut i = 0usize;
        loop {
            // SAFETY: `p` non-null UTF-16 NUL-terminated.
            let c = unsafe { guest_mem::read_opt(p.add(i)) }.unwrap_or(0);
            if c == 0 { break; }
            if pos + 1 < dst_sz {
                // SAFETY: `pos + 1 < dst_sz` pada `dst` writable.
                unsafe { guest_mem::write_opt(dst.add(pos), c) };
                pos += 1;
            }
            i += 1;
        }
    };
    push_w(drive);
    push_w(dir);
    push_w(fname);
    push_w(ext);
    // SAFETY: `pos < dst_sz`, ruang terminator NUL tersedia.
    unsafe { guest_mem::write_opt(dst.add(pos), 0u16) };
    0
}
extern "win64" fn sdk_fgetws(buf: *mut u16, _n: i32, _f: *mut CrtFile) -> *mut u16 {
    // SAFETY: `buf` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(buf, 0u16) };
    core::ptr::null_mut()
}
extern "win64" fn sdk_fputws(_s: *const u16, _f: *mut CrtFile) -> i32 { 0 }

extern "win64" fn sdk_fopen_s(
    pfile: *mut *mut CrtFile,
    filename: *const u8,
    mode: *const u8,
) -> i32 {
    if pfile.is_null() {
        return 22; // EINVAL
    }
    // SAFETY: `pfile` non-null writable 8 byte.
    unsafe { guest_mem::write_opt(pfile, core::ptr::null_mut()) };
    if filename.is_null() || mode.is_null() {
        return 22;
    }
    let f = super::memory_io::msvcrt_fopen(filename, mode);
    if f.is_null() {
        return 2; // ENOENT
    }
    // SAFETY: `pfile` non-null writable 8 byte.
    unsafe { guest_mem::write_opt(pfile, f) };
    0
}

extern "win64" fn sdk_strcat(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let mut end = 0usize;
    // SAFETY: `dst` adalah C-string null-terminated dengan kapasitas cukup sesuai kontrak C `strcat`.
    unsafe {
        while guest_mem::read_opt(dst.add(end)).unwrap_or(0) != 0 {
            end += 1;
        }
        let mut i = 0usize;
        loop {
            let b = guest_mem::read_opt(src.add(i)).unwrap_or(0);
            guest_mem::write_opt(dst.add(end + i), b);
            if b == 0 {
                break;
            }
            i += 1;
        }
    }
    dst
}

extern "win64" fn sdk_strncat(dst: *mut u8, src: *const u8, max_count: usize) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    // SAFETY: Kontrak C `strncat` menjamin `dst` memiliki ruang untuk hingga `max_count + 1` byte.
    unsafe {
        let mut end = 0usize;
        while guest_mem::read_opt(dst.add(end)).unwrap_or(0) != 0 {
            end += 1;
        }
        let mut i = 0usize;
        while i < max_count {
            let b = guest_mem::read_opt(src.add(i)).unwrap_or(0);
            if b == 0 {
                break;
            }
            guest_mem::write_opt(dst.add(end + i), b);
            i += 1;
        }
        guest_mem::write_opt(dst.add(end + i), 0u8);
    }
    dst
}

extern "win64" fn sdk_wcscat(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    // SAFETY: Kontrak C `wcscat` menjamin `dst` memiliki kapasitas cukup.
    unsafe {
        let mut end = 0usize;
        while guest_mem::read_opt(dst.add(end)).unwrap_or(0) != 0 {
            end += 1;
        }
        let mut i = 0usize;
        loop {
            let c = guest_mem::read_opt(src.add(i)).unwrap_or(0);
            guest_mem::write_opt(dst.add(end + i), c);
            if c == 0 {
                break;
            }
            i += 1;
        }
    }
    dst
}

extern "win64" fn sdk_wcsncat(dst: *mut u16, src: *const u16, max_count: usize) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    // SAFETY: Kontrak C `wcsncat` menjamin `dst` memiliki kapasitas cukup.
    unsafe {
        let mut end = 0usize;
        while guest_mem::read_opt(dst.add(end)).unwrap_or(0) != 0 {
            end += 1;
        }
        let mut i = 0usize;
        while i < max_count {
            let c = guest_mem::read_opt(src.add(i)).unwrap_or(0);
            if c == 0 {
                break;
            }
            guest_mem::write_opt(dst.add(end + i), c);
            i += 1;
        }
        guest_mem::write_opt(dst.add(end + i), 0u16);
    }
    dst
}

extern "win64" fn sdk_bsearch(
    key: *const u8,
    base: *const u8,
    num: usize,
    size: usize,
    compar: Option<extern "win64" fn(*const u8, *const u8) -> i32>,
) -> *mut u8 {
    let Some(cmp) = compar else {
        return core::ptr::null_mut();
    };
    if base.is_null() || num == 0 || size == 0 {
        return core::ptr::null_mut();
    }
    let mut lo = 0usize;
    let mut hi = num;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: `mid < num`, sehingga `base.add(mid * size)` berada dalam array `num * size`.
        let elem = unsafe { base.add(mid.saturating_mul(size)) };
        let ord = cmp(key, elem);
        if ord == 0 {
            return elem.cast_mut();
        } else if ord < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    core::ptr::null_mut()
}

extern "win64" fn sdk_vsnprintf(
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    arg_list: *const u64,
) -> i32 {
    super::ucrt::ucrt_stdio_common_vsprintf(
        0,
        buffer,
        u64::try_from(count).unwrap_or(0),
        format,
        core::ptr::null(),
        arg_list,
    )
}

extern "win64" fn sdk_vsnwprintf(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    arg_list: *const u64,
) -> i32 {
    super::ucrt_ext::ext_stdio_common_vswprintf_s(
        0,
        buffer,
        u64::try_from(count).unwrap_or(0),
        format,
        core::ptr::null(),
        arg_list,
    )
}

/// resolve_ucrt_sdk_ext_symbol - Resolver simbol UCRT tambahan untuk DLL SDK native.
pub(super) fn resolve_ucrt_sdk_scanf_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "abs" | "labs" => (sdk_abs as *const ()).addr(),
        "fabs" => (sdk_fabs as *const ()).addr(),
        "atoll" => (sdk_atoll as *const ()).addr(),
        "_strtoi64" => (ucrt_strtoll as *const ()).addr(),
        "_wtoi" | "_wtol" => (sdk_wtoi as *const ()).addr(),
        "_wtoi64" | "_wtoi64_l" => (sdk_wtoi64 as *const ()).addr(),
        "_wtof" | "_wtof_l" => (sdk_wtof as *const ()).addr(),
        "_wcstoui64" => (ucrt_wcstoull as *const ()).addr(),
        "_wcstoui64_l" => (sdk_wcstoui64_l as *const ()).addr(),
        "_get_heap_handle" => (sdk_get_heap_handle as *const ()).addr(),
        "_getpid" => (sdk_getpid as *const ()).addr(),
        "clock" => (sdk_clock as *const ()).addr(),
        "srand" => (sdk_srand as *const ()).addr(),
        "rand" => (sdk_rand as *const ()).addr(),
        "signal" => (sdk_signal as *const ()).addr(),
        "raise" => (sdk_raise as *const ()).addr(),
        "perror" => (sdk_perror as *const ()).addr(),
        "clearerr" => (sdk_clearerr as *const ()).addr(),
        "clearerr_s" => (sdk_clearerr_s as *const ()).addr(),
        "feof" => (sdk_feof as *const ()).addr(),
        "ferror" => (sdk_ferror as *const ()).addr(),
        "_resetstkoflw" => (sdk_resetstkoflw as *const ()).addr(),
        "_invalid_parameter_noinfo" => (sdk_invalid_param_noinfo as *const ()).addr(),
        "iswalpha" => (sdk_iswalpha as *const ()).addr(),
        "iswprint" => (sdk_iswprint as *const ()).addr(),
        "iswlower" => (super::ctype_mb::ucrt_iswlower_l as *const ()).addr(),
        "iswupper" => (super::ctype_mb::ucrt_iswupper_l as *const ()).addr(),
        "_ismbcspace" => (sdk_ismbcspace as *const ()).addr(),
        "ldiv" => (sdk_ldiv as *const ()).addr(),
        "wmemcpy_s" => (sdk_wmemcpy_s as *const ()).addr(),
        "strcat" => (sdk_strcat as *const ()).addr(),
        "strncat" => (sdk_strncat as *const ()).addr(),
        "wcscat" => (sdk_wcscat as *const ()).addr(),
        "wcsncat" => (sdk_wcsncat as *const ()).addr(),
        "strcat_s" => (sdk_strcat_s as *const ()).addr(),
        "fopen_s" | "_o_fopen_s" => (sdk_fopen_s as *const ()).addr(),
        "bsearch" | "_o_bsearch" => (sdk_bsearch as *const ()).addr(),
        "_vsnprintf" | "vsnprintf" => (sdk_vsnprintf as *const ()).addr(),
        "_vsnwprintf" | "vsnwprintf" => (sdk_vsnwprintf as *const ()).addr(),
        "wcscat_s" => (sdk_wcscat_s as *const ()).addr(),
        "wcsncat_s" => (sdk_wcsncat_s as *const ()).addr(),
        "strtok_s" => (sdk_strtok_s as *const ()).addr(),
        "wcstombs" => (sdk_wcstombs as *const ()).addr(),
        "_itow_s" | "_ltow_s" => (sdk_itow_s as *const ()).addr(),
        "_ultow_s" => (sdk_ultow_s as *const ()).addr(),
        "wcscspn" => (sdk_wcscspn as *const ()).addr(),
        "wcsspn" => (sdk_wcsspn as *const ()).addr(),
        "wcspbrk" => (sdk_wcspbrk as *const ()).addr(),
        "_wcslwr_s" => (sdk_wcslwr_s as *const ()).addr(),
        "_wcsupr_s" => (sdk_wcsupr_s as *const ()).addr(),
        "_wcsrev" => (sdk_wcsrev as *const ()).addr(),
        "_wcsicoll" => (sdk_wcsicoll as *const ()).addr(),
        "_mbschr" => (super::string_math::msvcrt_strchr as *const ()).addr(),
        "_mbscmp" | "_mbscoll" => (super::string_math::msvcrt_strcmp as *const ()).addr(),
        "_mbscspn" => (super::ucrt_ext::ext_strcspn as *const ()).addr(),
        "_mbsicmp" | "_mbsicoll" => (crt_stricmp as *const ()).addr(),
        "_mbsinc" => (sdk_mbsinc as *const ()).addr(),
        "_mbslwr_s" => (sdk_mbslwr_s as *const ()).addr(),
        "_mbsupr_s" => (sdk_mbsupr_s as *const ()).addr(),
        "_mbsrev" => (sdk_mbsrev as *const ()).addr(),
        "_mbspbrk" => (super::ucrt_startup_math::crt_strpbrk as *const ()).addr(),
        "_mbsspn" => (super::ucrt_startup_math::crt_strspn as *const ()).addr(),
        "_mbsrchr" => (sdk_mbsrchr as *const ()).addr(),
        "_mbsstr" => (sdk_mbsstr as *const ()).addr(),
        "_msize" | "_aligned_msize" => (sdk_msize as *const ()).addr(),
        "_fpclass" | "_o__fpclass" => (sdk_fpclass as *const ()).addr(),
        "_fpclassf" | "_o__fpclassf" => (sdk_fpclassf as *const ()).addr(),
        "exp2" | "_o_exp2" => (sdk_exp2 as *const ()).addr(),
        "exp2f" | "_o_exp2f" => (sdk_exp2f as *const ()).addr(),
        "_expand" => (sdk_expand as *const ()).addr(),
        "_beginthread" => (sdk_beginthread as *const ()).addr(),
        "_endthread" => (sdk_endthread as *const ()).addr(),
        "_wfullpath" => (sdk_wfullpath as *const ()).addr(),
        "_wsplitpath_s" => (sdk_wsplitpath_s as *const ()).addr(),
        "_wmakepath_s" => (sdk_wmakepath_s as *const ()).addr(),
        "fgetws" => (sdk_fgetws as *const ()).addr(),
        "fputws" => (sdk_fputws as *const ()).addr(),
        "__stdio_common_vsscanf" => (sdk_stdio_common_vsscanf as *const ()).addr(),
        "__stdio_common_vswscanf" => (sdk_stdio_common_vswscanf as *const ()).addr(),
        "_access" | "_access_s" | "_waccess" | "_chmod" | "_unlink" => {
            (sdk_ret_zero as *const ()).addr()
        }
        "_fstat64i32" | "_stat64" | "_stat64i32" | "_wopen" => (sdk_ret_neg1 as *const ()).addr(),
        _ => return None,
    };
    let _ = (msvcrt_free as *const (), msvcrt_realloc as *const ());
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
