// Copyright (c) budicuy by dolphin developer 2026
//! Pemformatan `printf`/`fwprintf`, konversi string/wide-char, locale, dan helper matematika CRT.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::*;

pub(super) struct FmtBytes(SmallVec<[u8; 256]>);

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

pub(crate) extern "win64" fn msvcrt_fwprintf(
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

type EnvCacheList = Vec<(Vec<u8>, Box<[u8]>)>;

static GETENV_CACHE: crate::runtime::sync_primitives::FutexLock<EnvCacheList> =
    crate::runtime::sync_primitives::FutexLock::new(Vec::new());

pub(crate) extern "win64" fn msvcrt_getenv(name: *const u8) -> *const u8 {
    if name.is_null() {
        trace_named_call("msvcrt.dll", "getenv", 0);
        return core::ptr::null();
    }
    let Some(key) = read_c_str(name).map(str::as_bytes) else {
        trace_named_call("msvcrt.dll", "getenv", 0);
        return core::ptr::null();
    };
    let Some(val) = crate::win32::kernel32::lookup_env_value(key) else {
        trace_named_call("msvcrt.dll", "getenv", 0);
        return core::ptr::null();
    };
    let mut cache = GETENV_CACHE.lock();
    if let Some((_, existing)) = cache
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
    {
        if existing.len() == val.len() + 1 && &existing[..val.len()] == val.as_slice() {
            let ptr = existing.as_ptr();
            trace_named_call("msvcrt.dll", "getenv", ptr.addr() as u64);
            return ptr;
        }
        // Perbarui slot dengan alokasi `Box<[u8]>` NUL-terminated baru.
        let mut owned = Vec::with_capacity(val.len() + 1);
        owned.extend_from_slice(&val);
        owned.push(0);
        let boxed = owned.into_boxed_slice();
        let ptr = boxed.as_ptr();
        *existing = boxed;
        trace_named_call("msvcrt.dll", "getenv", ptr.addr() as u64);
        return ptr;
    }
    let mut owned = Vec::with_capacity(val.len() + 1);
    owned.extend_from_slice(&val);
    owned.push(0);
    let boxed = owned.into_boxed_slice();
    let ptr = boxed.as_ptr();
    cache.push((key.to_vec(), boxed));
    trace_named_call("msvcrt.dll", "getenv", ptr.addr() as u64);
    ptr
}

pub(crate) extern "win64" fn msvcrt_iswctype(ch: u16, desc: u16) -> i32 {
    i32::from(is_wctype_match(ch, desc))
}

pub(crate) extern "win64" fn msvcrt_ldexp(value: f64, exp: i32) -> f64 {
    ldexp_f64(value, exp)
}

pub(crate) extern "win64" fn msvcrt_localeconv() -> *const CrtLconv {
    core::ptr::addr_of!(C_LOCALE_LCONV)
}

pub(crate) extern "win64" fn msvcrt_setlocale(_category: i32, _locale: *const u8) -> *const u8 {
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

pub(crate) extern "win64" fn msvcrt_strchr(text: *const u8, ch: i32) -> *const u8 {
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

pub(crate) extern "win64" fn msvcrt_strcmp(left: *const u8, right: *const u8) -> i32 {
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

pub(crate) extern "win64" fn msvcrt_strcoll(left: *const u8, right: *const u8) -> i32 {
    msvcrt_strcmp(left, right)
}

pub(crate) extern "win64" fn msvcrt_strerror(errnum: i32) -> *const u8 {
    match errnum {
        0 => c"No error".as_ptr().cast::<u8>(),
        CRT_ENOENT => c"No such file or directory".as_ptr().cast::<u8>(),
        CRT_EBADF => c"Bad file descriptor".as_ptr().cast::<u8>(),
        CRT_ENOMEM => c"Not enough memory".as_ptr().cast::<u8>(),
        CRT_EINVAL => c"Invalid argument".as_ptr().cast::<u8>(),
        _ => c"Unknown error".as_ptr().cast::<u8>(),
    }
}

pub(crate) extern "win64" fn msvcrt_strftime(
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

pub(crate) extern "win64" fn msvcrt_strlen(text: *const u8) -> u64 {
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

pub(crate) extern "win64" fn msvcrt_strncmp(left: *const u8, right: *const u8, count: u64) -> i32 {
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

pub(crate) extern "win64" fn msvcrt_strncpy(dst: *mut u8, src: *const u8, count: u64) -> *mut u8 {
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

pub(crate) extern "win64" fn msvcrt_strxfrm(dst: *mut u8, src: *const u8, count: u64) -> u64 {
    let len = msvcrt_strlen(src);
    if !dst.is_null() && count > 0 {
        let copy = count.min(len.saturating_add(1));
        msvcrt_strncpy(dst, src, copy);
    }
    len
}

pub(crate) extern "win64" fn msvcrt_towlower(ch: u16) -> u16 {
    ascii_to_lower_u16(ch)
}

pub(crate) extern "win64" fn msvcrt_towupper(ch: u16) -> u16 {
    ascii_to_upper_u16(ch)
}

pub(crate) extern "win64" fn msvcrt_wcscmp(left: *const u16, right: *const u16) -> i32 {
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

pub(crate) extern "win64" fn msvcrt_wcscoll(left: *const u16, right: *const u16) -> i32 {
    msvcrt_wcscmp(left, right)
}

pub(crate) extern "win64" fn msvcrt_wcsftime(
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

pub(crate) extern "win64" fn msvcrt_wcslen(text: *const u16) -> u64 {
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

pub(crate) extern "win64" fn msvcrt_wcsxfrm(dst: *mut u16, src: *const u16, count: u64) -> u64 {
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


pub(crate) extern "win64" fn msvcrt_strtoui64(nptr: *const u8, endptr: *mut *const u8, base: i32) -> u64 {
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

pub(crate) extern "win64" fn msvcrt_strtoul(nptr: *const u8, endptr: *mut *const u8, base: i32) -> u32 {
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

