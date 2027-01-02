// Copyright (c) budicuy by dolphin developer 2026
//! Fungsi UCRT tambahan yang diimpor DLL SDK native pihak ketiga (curl, sqlite3, MFC, dll.).

pub(super) use portable_executable::VirtualAddress;
use core::sync::atomic::{AtomicU64, Ordering};

pub(super) use super::convert_locale::{ucrt_strtoll, ucrt_wcstod, ucrt_wcstol, ucrt_wcstoll, ucrt_wcstoull};
pub(super) use super::memory_io::{msvcrt_free, msvcrt_malloc, msvcrt_realloc};
pub(super) use super::stdio_str_ext::ucrt_beginthreadex;
pub(super) use super::ucrt_startup_math::{crt_stricmp, crt_wcsnicmp};
pub(super) use super::CrtFile;
use crate::win32::guest_mem;

pub(super) static RAND_SEED: AtomicU64 = AtomicU64::new(1);

pub(super) extern "win64" fn sdk_abs(x: i32) -> i32 { x.wrapping_abs() }
pub(super) extern "win64" fn sdk_fabs(x: f64) -> f64 { x.abs() }
pub(super) extern "win64" fn sdk_atoll(s: *const u8) -> i64 { ucrt_strtoll(s, core::ptr::null_mut(), 10) }
pub(super) extern "win64" fn sdk_wtoi(s: *const u16) -> i32 { ucrt_wcstol(s, core::ptr::null_mut(), 10) }
pub(super) extern "win64" fn sdk_wtoi64(s: *const u16) -> i64 { ucrt_wcstoll(s, core::ptr::null_mut(), 10) }
pub(super) extern "win64" fn sdk_wtof(s: *const u16) -> f64 { ucrt_wcstod(s, core::ptr::null_mut()) }
pub(super) extern "win64" fn sdk_wcstoui64_l(
    s: *const u16,
    endptr: *mut *const u16,
    base: i32,
    _locale: *const u8,
) -> u64 {
    ucrt_wcstoull(s, endptr, base)
}
pub(super) extern "win64" fn sdk_get_heap_handle() -> usize {
    usize::try_from(windows_runtime::Handle::PROCESS_HEAP_HANDLE.0).unwrap_or(1)
}
pub(super) extern "win64" fn sdk_getpid() -> i32 {
    i32::try_from(crate::platform::syscall::sys_getpid()).unwrap_or(1)
}
pub(super) extern "win64" fn sdk_clock() -> i32 {
    let ns = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
    i32::try_from((ns / 1_000_000) & 0x7FFF_FFFF).unwrap_or(0)
}
pub(super) extern "win64" fn sdk_srand(seed: u32) {
    RAND_SEED.store(u64::from(seed), Ordering::Release);
}
pub(super) extern "win64" fn sdk_rand() -> i32 {
    let mut s = RAND_SEED.load(Ordering::Acquire);
    s = s.wrapping_mul(214013).wrapping_add(2531011);
    RAND_SEED.store(s, Ordering::Release);
    i32::try_from((s >> 16) & 0x7FFF).unwrap_or(0)
}
pub(super) extern "win64" fn sdk_signal(_sig: i32, _handler: usize) -> usize { 0 }
pub(super) extern "win64" fn sdk_raise(_sig: i32) -> i32 { 0 }
pub(super) extern "win64" fn sdk_perror(_s: *const u8) {}
pub(super) extern "win64" fn sdk_clearerr(f: *mut CrtFile) {
    super::crt_file_clear_flags(f, super::CRT_FLAG_EOF | super::CRT_FLAG_ERR);
}
pub(super) extern "win64" fn sdk_clearerr_s(f: *mut CrtFile) -> i32 {
    if f.is_null() {
        super::set_crt_errno(super::CRT_EINVAL);
        return super::CRT_EINVAL;
    }
    super::crt_file_clear_flags(f, super::CRT_FLAG_EOF | super::CRT_FLAG_ERR);
    0
}
pub(super) extern "win64" fn sdk_feof(f: *mut CrtFile) -> i32 {
    i32::from(super::crt_file_has_flag(f, super::CRT_FLAG_EOF))
}
pub(super) extern "win64" fn sdk_ferror(f: *mut CrtFile) -> i32 {
    i32::from(super::crt_file_has_flag(f, super::CRT_FLAG_ERR))
}
pub(super) extern "win64" fn sdk_resetstkoflw() -> i32 { 1 }
pub(super) extern "win64" fn sdk_invalid_param_noinfo() {}
pub(super) extern "win64" fn sdk_iswalpha(c: u16) -> i32 {
    i32::from(u8::try_from(c).is_ok_and(|b| b.is_ascii_alphabetic()))
}
pub(super) extern "win64" fn sdk_iswprint(c: u16) -> i32 {
    i32::from((0x20..=0x7E).contains(&c) || c >= 0xA0)
}
pub(super) extern "win64" fn sdk_ismbcspace(c: u32) -> i32 {
    i32::from(matches!(c, 0x09..=0x0D | 0x20))
}
pub(super) extern "win64" fn sdk_ldiv(num: i32, denom: i32) -> u64 {
    if denom == 0 { return 0; }
    let q = (num / denom) as u32;
    let r = (num % denom) as u32;
    u64::from(q) | (u64::from(r) << 32)
}
pub(super) extern "win64" fn sdk_wmemcpy_s(dst: *mut u16, dst_cnt: usize, src: *const u16, cnt: usize) -> i32 {
    if cnt == 0 { return 0; }
    if dst.is_null() || src.is_null() || cnt > dst_cnt { return 22; }
    let Some(byte_len) = cnt.checked_mul(2) else { return 22; };
    // SAFETY: Pemanggil ABI CRT menjamin `src` readable dan `dst` writable sepanjang `byte_len` byte.
    let Some(src_bytes) = (unsafe { guest_mem::guest_bytes(src.cast::<u8>(), byte_len) }) else {
        return 22;
    };
    // SAFETY: `dst` non-null writable `byte_len` byte dan tidak bertumpuk dengan `src`.
    if unsafe { guest_mem::copy_to_guest(dst.cast::<u8>(), byte_len, src_bytes) } != byte_len {
        return 22;
    }
    0
}
pub(super) extern "win64" fn sdk_strcat_s(dst: *mut u8, dst_sz: usize, src: *const u8) -> i32 {
    if dst.is_null() || src.is_null() || dst_sz == 0 { return 22; }
    let mut end = 0usize;
    // SAFETY: `dst` non-null readable hingga terminator NUL atau `dst_sz`.
    while end < dst_sz && unsafe { guest_mem::read_opt(dst.add(end)) } != Some(0) {
        end += 1;
    }
    if end == dst_sz { return 22; }
    let mut i = 0usize;
    while end + i < dst_sz {
        // SAFETY: `src` non-null readable hingga terminator NUL.
        let b = unsafe { guest_mem::read_opt(src.add(i)) }.unwrap_or(0);
        // SAFETY: `dst` non-null writable pada indeks `< dst_sz`.
        unsafe { guest_mem::write_opt(dst.add(end + i), b) };
        if b == 0 { return 0; }
        i += 1;
    }
    // SAFETY: `dst` non-null writable pada offset 0.
    unsafe { guest_mem::write_opt(dst, 0u8) };
    34
}
pub(super) extern "win64" fn sdk_wcscat_s(dst: *mut u16, dst_sz: usize, src: *const u16) -> i32 {
    if dst.is_null() || src.is_null() || dst_sz == 0 { return 22; }
    let mut end = 0usize;
    // SAFETY: `dst` non-null readable hingga terminator NUL atau `dst_sz` unit.
    while end < dst_sz && unsafe { guest_mem::read_opt(dst.add(end)) } != Some(0) {
        end += 1;
    }
    if end == dst_sz { return 22; }
    let mut i = 0usize;
    while end + i < dst_sz {
        // SAFETY: `src` non-null readable hingga terminator NUL.
        let c = unsafe { guest_mem::read_opt(src.add(i)) }.unwrap_or(0);
        // SAFETY: `dst` non-null writable pada indeks `< dst_sz`.
        unsafe { guest_mem::write_opt(dst.add(end + i), c) };
        if c == 0 { return 0; }
        i += 1;
    }
    // SAFETY: `dst` non-null writable pada offset 0.
    unsafe { guest_mem::write_opt(dst, 0u16) };
    34
}
pub(super) extern "win64" fn sdk_strtok_s(s: *mut u8, delim: *const u8, ctx: *mut *mut u8) -> *mut u8 {
    if delim.is_null() || ctx.is_null() { return core::ptr::null_mut(); }
    // SAFETY: `ctx` non-null readable/writable 8 byte.
    let mut cur = if !s.is_null() { s } else { unsafe { guest_mem::read_opt(ctx) }.unwrap_or(core::ptr::null_mut()) };
    if cur.is_null() { return core::ptr::null_mut(); }
    let is_delim = |ch: u8| -> bool {
        let mut j = 0usize;
        loop {
            // SAFETY: `delim` non-null NUL-terminated.
            let d = unsafe { guest_mem::read_opt(delim.add(j)) }.unwrap_or(0);
            if d == 0 { return false; }
            if d == ch { return true; }
            j += 1;
        }
    };
    // SAFETY: `cur` berada dalam C-string mutable milik pemanggil.
    while let Some(b) = unsafe { guest_mem::read_opt(cur) } && b != 0 && is_delim(b) {
        // SAFETY: `cur` belum mencapai terminator NUL.
        cur = unsafe { cur.add(1) };
    }
    // SAFETY: `cur` berada dalam C-string mutable milik pemanggil.
    if unsafe { guest_mem::read_opt(cur) }.unwrap_or(0) == 0 {
        // SAFETY: `ctx` non-null writable 8 byte.
        unsafe { guest_mem::write_opt(ctx, cur) };
        return core::ptr::null_mut();
    }
    let tok = cur;
    // SAFETY: `cur` berada dalam C-string mutable milik pemanggil.
    while let Some(b) = unsafe { guest_mem::read_opt(cur) } && b != 0 && !is_delim(b) {
        // SAFETY: `cur` belum mencapai terminator NUL.
        cur = unsafe { cur.add(1) };
    }
    // SAFETY: `cur` berada dalam C-string mutable milik pemanggil.
    if unsafe { guest_mem::read_opt(cur) }.unwrap_or(0) != 0 {
        // SAFETY: `cur` writable dan belum mencapai terminator NUL.
        unsafe {
            guest_mem::write_opt(cur, 0u8);
            cur = cur.add(1);
        }
    }
    // SAFETY: `ctx` non-null writable 8 byte.
    unsafe { guest_mem::write_opt(ctx, cur) };
    tok
}
pub(super) extern "win64" fn sdk_wcstombs(dst: *mut u8, src: *const u16, max_bytes: usize) -> usize {
    if src.is_null() { return usize::MAX; }
    let mut i = 0usize;
    loop {
        // SAFETY: `src` non-null UTF-16 NUL-terminated.
        let c = unsafe { guest_mem::read_opt(src.add(i)) }.unwrap_or(0);
        if c == 0 {
            if !dst.is_null() && i < max_bytes {
                // SAFETY: `dst` non-null writable pada indeks `< max_bytes`.
                unsafe { guest_mem::write_opt(dst.add(i), 0u8) };
            }
            return i;
        }
        if !dst.is_null() {
            if i >= max_bytes { return i; }
            // SAFETY: `dst` non-null writable pada indeks `< max_bytes`.
            unsafe { guest_mem::write_opt(dst.add(i), u8::try_from(c).unwrap_or(b'?')) };
        }
        i += 1;
    }
}
pub(super) extern "win64" fn sdk_itow_s(val: i32, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 || !(2..=36).contains(&radix) { return 22; }
    let r = u32::try_from(radix).unwrap_or(10);
    let mut tmp = [0u16; 40];
    let mut len = 0usize;
    let neg = radix == 10 && val < 0;
    let mut u = if neg { val.unsigned_abs() } else { val as u32 };
    if u == 0 {
        tmp[0] = u16::from(b'0');
        len = 1;
    } else {
        while u > 0 && len < 38 {
            let d = (u % r) as u8;
            tmp[len] = u16::from(if d < 10 { b'0' + d } else { b'a' + (d - 10) });
            u /= r;
            len += 1;
        }
    }
    if neg { tmp[len] = u16::from(b'-'); len += 1; }
    if len + 1 > sz { return 34; }
    for i in 0..len {
        // SAFETY: `dst` non-null writable sepanjang `sz` unit.
        unsafe { guest_mem::write_opt(dst.add(i), tmp[len - 1 - i]) };
    }
    // SAFETY: `len < sz`, ruang terminator NUL tersedia.
    unsafe { guest_mem::write_opt(dst.add(len), 0u16) };
    0
}
pub(super) extern "win64" fn sdk_ultow_s(mut u: u32, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 || !(2..=36).contains(&radix) { return 22; }
    let r = u32::try_from(radix).unwrap_or(10);
    let mut tmp = [0u16; 40];
    let mut len = 0usize;
    if u == 0 {
        tmp[0] = u16::from(b'0');
        len = 1;
    } else {
        while u > 0 && len < 38 {
            let d = (u % r) as u8;
            tmp[len] = u16::from(if d < 10 { b'0' + d } else { b'a' + (d - 10) });
            u /= r;
            len += 1;
        }
    }
    if len + 1 > sz { return 34; }
    for i in 0..len {
        // SAFETY: `dst` non-null writable sepanjang `sz` unit.
        unsafe { guest_mem::write_opt(dst.add(i), tmp[len - 1 - i]) };
    }
    // SAFETY: `len < sz`, ruang terminator NUL tersedia.
    unsafe { guest_mem::write_opt(dst.add(len), 0u16) };
    0
}
pub(super) extern "win64" fn sdk_wcscspn(s: *const u16, rej: *const u16) -> usize {
    if s.is_null() { return 0; }
    let mut i = 0usize;
    loop {
        // SAFETY: `s` non-null UTF-16 NUL-terminated.
        let c = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        if c == 0 { return i; }
        if !rej.is_null() {
            let mut j = 0usize;
            loop {
                // SAFETY: `rej` non-null UTF-16 NUL-terminated.
                let r = unsafe { guest_mem::read_opt(rej.add(j)) }.unwrap_or(0);
                if r == 0 { break; }
                if r == c { return i; }
                j += 1;
            }
        }
        i += 1;
    }
}
pub(super) extern "win64" fn sdk_wcsspn(s: *const u16, acc: *const u16) -> usize {
    if s.is_null() || acc.is_null() { return 0; }
    let mut i = 0usize;
    loop {
        // SAFETY: `s` non-null UTF-16 NUL-terminated.
        let c = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        if c == 0 { return i; }
        let mut ok = false;
        let mut j = 0usize;
        loop {
            // SAFETY: `acc` non-null UTF-16 NUL-terminated.
            let a = unsafe { guest_mem::read_opt(acc.add(j)) }.unwrap_or(0);
            if a == 0 { break; }
            if a == c { ok = true; break; }
            j += 1;
        }
        if !ok { return i; }
        i += 1;
    }
}
pub(super) extern "win64" fn sdk_wcspbrk(s: *const u16, acc: *const u16) -> *const u16 {
    if s.is_null() || acc.is_null() { return core::ptr::null(); }
    let idx = sdk_wcscspn(s, acc);
    // SAFETY: `idx` berada dalam string `s` NUL-terminated.
    if unsafe { guest_mem::read_opt(s.add(idx)) }.unwrap_or(0) == 0 {
        core::ptr::null()
    } else {
        // SAFETY: `idx` menunjuk unit non-NUL di dalam `s`.
        unsafe { s.add(idx) }
    }
}
pub(super) extern "win64" fn sdk_wcslwr_s(s: *mut u16, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: `s` non-null readable/writable hingga terminator NUL atau `sz`.
        let c = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        if c == 0 { return 0; }
        if (0x41..=0x5A).contains(&c) {
            // SAFETY: `i < sz` dan `s` writable.
            unsafe { guest_mem::write_opt(s.add(i), c + 32) };
        }
    }
    0
}
pub(super) extern "win64" fn sdk_wcsupr_s(s: *mut u16, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: `s` non-null readable/writable hingga terminator NUL atau `sz`.
        let c = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        if c == 0 { return 0; }
        if (0x61..=0x7A).contains(&c) {
            // SAFETY: `i < sz` dan `s` writable.
            unsafe { guest_mem::write_opt(s.add(i), c - 32) };
        }
    }
    0
}
pub(super) extern "win64" fn sdk_wcsrev(s: *mut u16) -> *mut u16 {
    if s.is_null() { return s; }
    let mut len = 0usize;
    // SAFETY: `s` non-null UTF-16 NUL-terminated.
    while unsafe { guest_mem::read_opt(s.add(len)) }.unwrap_or(0) != 0 { len += 1; }
    for i in 0..(len / 2) {
        // SAFETY: `i < len` dan `len - 1 - i < len`.
        let a = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        // SAFETY: `i < len` dan `len - 1 - i < len`.
        let b = unsafe { guest_mem::read_opt(s.add(len - 1 - i)) }.unwrap_or(0);
        // SAFETY: `i < len` dan `len - 1 - i < len` pada buffer writable.
        unsafe {
            guest_mem::write_opt(s.add(i), b);
            guest_mem::write_opt(s.add(len - 1 - i), a);
        }
    }
    s
}
pub(super) extern "win64" fn sdk_wcsicoll(a: *const u16, b: *const u16) -> i32 { crt_wcsnicmp(a, b, usize::MAX) }
pub(super) extern "win64" fn sdk_mbsinc(s: *const u8) -> *const u8 {
    if s.is_null() {
        s
    } else {
        // SAFETY: Pemanggil ABI CRT menjamin `s` menunjuk dalam C-string NUL-terminated.
        unsafe { s.add(1) }
    }
}
pub(super) extern "win64" fn sdk_mbslwr_s(s: *mut u8, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: `s` non-null readable/writable hingga terminator NUL atau `sz`.
        let c = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        if c == 0 { return 0; }
        if c.is_ascii_uppercase() {
            // SAFETY: `i < sz` dan `s` writable.
            unsafe { guest_mem::write_opt(s.add(i), c + 32) };
        }
    }
    0
}
pub(super) extern "win64" fn sdk_mbsupr_s(s: *mut u8, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: `s` non-null readable/writable hingga terminator NUL atau `sz`.
        let c = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        if c == 0 { return 0; }
        if c.is_ascii_lowercase() {
            // SAFETY: `i < sz` dan `s` writable.
            unsafe { guest_mem::write_opt(s.add(i), c - 32) };
        }
    }
    0
}
pub(super) extern "win64" fn sdk_mbsrev(s: *mut u8) -> *mut u8 {
    if s.is_null() { return s; }
    let mut len = 0usize;
    // SAFETY: `s` non-null C-string NUL-terminated.
    while unsafe { guest_mem::read_opt(s.add(len)) }.unwrap_or(0) != 0 { len += 1; }
    for i in 0..(len / 2) {
        // SAFETY: `i < len` dan `len - 1 - i < len`.
        let a = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        // SAFETY: `i < len` dan `len - 1 - i < len`.
        let b = unsafe { guest_mem::read_opt(s.add(len - 1 - i)) }.unwrap_or(0);
        // SAFETY: `i < len` dan `len - 1 - i < len` pada buffer writable.
        unsafe {
            guest_mem::write_opt(s.add(i), b);
            guest_mem::write_opt(s.add(len - 1 - i), a);
        }
    }
    s
}
pub(super) extern "win64" fn sdk_mbsrchr(s: *const u8, c: u32) -> *const u8 {
    if s.is_null() { return core::ptr::null(); }
    let target = (c & 0xFF) as u8;
    let mut last: *const u8 = core::ptr::null();
    let mut i = 0usize;
    loop {
        // SAFETY: `s` non-null C-string NUL-terminated.
        let b = unsafe { guest_mem::read_opt(s.add(i)) }.unwrap_or(0);
        // SAFETY: `i` berada di dalam C-string `s`.
        if b == target { last = unsafe { s.add(i) }; }
        if b == 0 { return last; }
        i += 1;
    }
}
pub(super) extern "win64" fn sdk_mbsstr(haystack: *const u8, needle: *const u8) -> *const u8 {
    if haystack.is_null() || needle.is_null() { return core::ptr::null(); }
    // SAFETY: `needle` non-null C-string NUL-terminated.
    if unsafe { guest_mem::read_opt(needle) }.unwrap_or(0) == 0 { return haystack; }
    let mut i = 0usize;
    loop {
        // SAFETY: `haystack` non-null C-string NUL-terminated.
        let hb = unsafe { guest_mem::read_opt(haystack.add(i)) }.unwrap_or(0);
        if hb == 0 { return core::ptr::null(); }
        let mut j = 0usize;
        loop {
            // SAFETY: `needle` non-null C-string NUL-terminated.
            let nb = unsafe { guest_mem::read_opt(needle.add(j)) }.unwrap_or(0);
            // SAFETY: `i` berada di dalam `haystack`.
            if nb == 0 { return unsafe { haystack.add(i) }; }
            // SAFETY: `haystack` belum mencapai NUL karena `nb != 0` dan karakter sebelumnya cocok.
            let h2 = unsafe { guest_mem::read_opt(haystack.add(i + j)) }.unwrap_or(0);
            if h2 != nb { break; }
            j += 1;
        }
        i += 1;
    }
}
pub(super) extern "win64" fn sdk_msize(p: *mut u8) -> usize {
    if p.is_null() {
        return usize::MAX;
    }
    if let Some(orig_ptr) = super::read_aligned_crt_base(p) {
        let orig_addr = orig_ptr.addr();
        let total = crate::win32::kernel32::win64_heap_size(
            windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
            0,
            orig_ptr,
        );
        if total == u64::MAX {
            return usize::MAX;
        }
        let off = p.addr().saturating_sub(orig_addr);
        return usize::try_from(total).unwrap_or(0).saturating_sub(off);
    }
    let sz = crate::win32::kernel32::win64_heap_size(
        windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
        0,
        p,
    );
    if sz == u64::MAX {
        usize::MAX
    } else {
        usize::try_from(sz).unwrap_or(0)
    }
}
pub(super) extern "win64" fn sdk_wcsncat_s(
    dst: *mut u16,
    dst_sz: usize,
    src: *const u16,
    max_count: usize,
) -> i32 {
    if dst.is_null() || dst_sz == 0 {
        return 22;
    }
    if src.is_null() {
        if max_count == 0 {
            return 0;
        }
        // SAFETY: `dst` non-null writable pada offset 0.
        unsafe { guest_mem::write_opt(dst, 0u16) };
        return 22;
    }
    let mut end = 0usize;
    // SAFETY: `dst` non-null readable hingga terminator NUL atau `dst_sz`.
    while end < dst_sz && unsafe { guest_mem::read_opt(dst.add(end)) }.unwrap_or(0) != 0 {
        end += 1;
    }
    if end == dst_sz {
        // SAFETY: `dst` non-null writable pada offset 0.
        unsafe { guest_mem::write_opt(dst, 0u16) };
        return 22;
    }
    let truncate = max_count == usize::MAX;
    let limit = if truncate { dst_sz - end - 1 } else { max_count };
    let mut i = 0usize;
    while i < limit {
        // SAFETY: `src` non-null UTF-16 NUL-terminated.
        let c = unsafe { guest_mem::read_opt(src.add(i)) }.unwrap_or(0);
        if c == 0 {
            // SAFETY: `end + i < dst_sz` pada buffer writable.
            unsafe { guest_mem::write_opt(dst.add(end + i), 0u16) };
            return 0;
        }
        if end + i + 1 >= dst_sz {
            if truncate {
                // SAFETY: `dst_sz >= 1`, menulis NUL di slot terakhir.
                unsafe { guest_mem::write_opt(dst.add(dst_sz - 1), 0u16) };
                return 80; // STRUNCATE
            }
            // SAFETY: `dst` non-null writable pada offset 0.
            unsafe { guest_mem::write_opt(dst, 0u16) };
            return 34; // ERANGE
        }
        // SAFETY: `end + i + 1 < dst_sz` pada buffer writable.
        unsafe { guest_mem::write_opt(dst.add(end + i), c) };
        i += 1;
    }
    // SAFETY: `end + i < dst_sz`, ruang terminator NUL tersedia.
    unsafe { guest_mem::write_opt(dst.add(end + i), 0u16) };
    0
}
pub(super) extern "win64" fn sdk_fpclass(x: f64) -> i32 {
    let bits = x.to_bits();
    let sign = (bits >> 63) != 0;
    let exp = (bits >> 52) & 0x7FF;
    let frac = bits & ((1u64 << 52) - 1);
    if exp == 0x7FF {
        if frac == 0 {
            return if sign { 0x0004 } else { 0x0200 }; // _FPCLASS_NINF / _FPCLASS_PINF
        }
        return if (frac & (1u64 << 51)) != 0 { 0x0002 } else { 0x0001 }; // QNAN / SNAN
    }
    if exp == 0 {
        if frac == 0 {
            return if sign { 0x0020 } else { 0x0040 }; // _FPCLASS_NZ / _FPCLASS_PZ
        }
        return if sign { 0x0010 } else { 0x0080 }; // _FPCLASS_ND / _FPCLASS_PD
    }
    if sign { 0x0008 } else { 0x0100 } // _FPCLASS_NN / _FPCLASS_PN
}

pub(super) extern "win64" fn sdk_fpclassf(x: f32) -> i32 {
    sdk_fpclass(f64::from(x))
}

pub(super) extern "win64" fn sdk_exp2(x: f64) -> f64 {
    super::ucrt_startup_math::crt_pow(2.0, x)
}

pub(super) extern "win64" fn sdk_exp2f(x: f32) -> f32 {
    super::ucrt_startup_math::crt_pow(2.0, f64::from(x)) as f32
}

pub(super) extern "win64" fn sdk_expand(_p: *mut u8, _sz: usize) -> *mut u8 { core::ptr::null_mut() }
pub(super) extern "win64" fn sdk_beginthread(
    start: Option<crate::runtime::thread::GuestThreadStart>,
    stack: u32,
    arg: *mut u8,
) -> u64 {
    ucrt_beginthreadex(core::ptr::null_mut(), stack, start, arg, 0, core::ptr::null_mut())
}
pub(super) extern "win64" fn sdk_endthread() -> ! {
    crate::win32::msvcrt::setjmp_math_ext::crt_endthreadex(0)
}

pub(super) fn resolve_ucrt_sdk_ext_symbol(name: &str) -> Option<VirtualAddress> {
    super::ucrt_sdk_scanf::resolve_ucrt_sdk_scanf_symbol(name)
}
