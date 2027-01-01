// Copyright (c) budicuy by dolphin developer 2026
//! Fungsi UCRT tambahan yang diimpor DLL SDK native pihak ketiga (curl, sqlite3, MFC, dll.).

pub(super) use portable_executable::VirtualAddress;
use core::sync::atomic::{AtomicU64, Ordering};

pub(super) use super::convert_locale::{ucrt_strtoll, ucrt_wcstod, ucrt_wcstol, ucrt_wcstoll, ucrt_wcstoull};
pub(super) use super::memory_io::{msvcrt_free, msvcrt_malloc, msvcrt_realloc};
pub(super) use super::stdio_str_ext::ucrt_beginthreadex;
pub(super) use super::ucrt_startup_math::{crt_stricmp, crt_wcsnicmp};
pub(super) use super::CrtFile;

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
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, cnt) };
    0
}
pub(super) extern "win64" fn sdk_strcat_s(dst: *mut u8, dst_sz: usize, src: *const u8) -> i32 {
    if dst.is_null() || src.is_null() || dst_sz == 0 { return 22; }
    let mut end = 0usize;
    // SAFETY: Pointer was validated non-null and readable for the accessed element.
    while end < dst_sz && unsafe { dst.add(end).read() } != 0 {
        end += 1;
    }
    if end == dst_sz { return 22; }
    let mut i = 0usize;
    while end + i < dst_sz {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let b = unsafe { src.add(i).read() };
        // SAFETY: Pointer was validated non-null and writable for the accessed element.
        unsafe { dst.add(end + i).write(b) };
        if b == 0 { return 0; }
        i += 1;
    }
    // SAFETY: Pointer was validated non-null and writable for the accessed element.
    unsafe { dst.write(0) };
    34
}
pub(super) extern "win64" fn sdk_wcscat_s(dst: *mut u16, dst_sz: usize, src: *const u16) -> i32 {
    if dst.is_null() || src.is_null() || dst_sz == 0 { return 22; }
    let mut end = 0usize;
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    while end < dst_sz && unsafe { dst.add(end).read_unaligned() } != 0 {
        end += 1;
    }
    if end == dst_sz { return 22; }
    let mut i = 0usize;
    while end + i < dst_sz {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { src.add(i).read_unaligned() };
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(end + i).write_unaligned(c) };
        if c == 0 { return 0; }
        i += 1;
    }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { dst.write_unaligned(0) };
    34
}
pub(super) extern "win64" fn sdk_strtok_s(s: *mut u8, delim: *const u8, ctx: *mut *mut u8) -> *mut u8 {
    if delim.is_null() || ctx.is_null() { return core::ptr::null_mut(); }
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    let mut cur = if !s.is_null() { s } else { unsafe { *ctx } };
    if cur.is_null() { return core::ptr::null_mut(); }
    let is_delim = |ch: u8| -> bool {
        let mut j = 0usize;
        loop {
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            let d = unsafe { delim.add(j).read() };
            if d == 0 { return false; }
            if d == ch { return true; }
            j += 1;
        }
    };
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    while unsafe { *cur } != 0 && is_delim(unsafe { *cur }) {
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        cur = unsafe { cur.add(1) };
    }
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    if unsafe { *cur } == 0 {
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        unsafe { *ctx = cur };
        return core::ptr::null_mut();
    }
    let tok = cur;
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    while unsafe { *cur } != 0 && !is_delim(unsafe { *cur }) {
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        cur = unsafe { cur.add(1) };
    }
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    if unsafe { *cur } != 0 {
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        unsafe { *cur = 0 };
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        cur = unsafe { cur.add(1) };
    }
    // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
    unsafe { *ctx = cur };
    tok
}
pub(super) extern "win64" fn sdk_wcstombs(dst: *mut u8, src: *const u16, max_bytes: usize) -> usize {
    if src.is_null() { return usize::MAX; }
    let mut i = 0usize;
    loop {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { src.add(i).read_unaligned() };
        if c == 0 {
            if !dst.is_null() && i < max_bytes {
                // SAFETY: Pointer was validated non-null and writable for the accessed element.
                unsafe { dst.add(i).write(0) };
            }
            return i;
        }
        if !dst.is_null() {
            if i >= max_bytes { return i; }
            // SAFETY: Pointer was validated non-null and writable for the accessed element.
            unsafe { dst.add(i).write(u8::try_from(c).unwrap_or(b'?')) };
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
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(i).write_unaligned(tmp[len - 1 - i]) };
    }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { dst.add(len).write_unaligned(0) };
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
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(i).write_unaligned(tmp[len - 1 - i]) };
    }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { dst.add(len).write_unaligned(0) };
    0
}
pub(super) extern "win64" fn sdk_wcscspn(s: *const u16, rej: *const u16) -> usize {
    if s.is_null() { return 0; }
    let mut i = 0usize;
    loop {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { s.add(i).read_unaligned() };
        if c == 0 { return i; }
        if !rej.is_null() {
            let mut j = 0usize;
            loop {
                // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
                let r = unsafe { rej.add(j).read_unaligned() };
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
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { s.add(i).read_unaligned() };
        if c == 0 { return i; }
        let mut ok = false;
        let mut j = 0usize;
        loop {
            // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
            let a = unsafe { acc.add(j).read_unaligned() };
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
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    if unsafe { s.add(idx).read_unaligned() } == 0 { core::ptr::null() } else { unsafe { s.add(idx) } }
}
pub(super) extern "win64" fn sdk_wcslwr_s(s: *mut u16, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { s.add(i).read_unaligned() };
        if c == 0 { return 0; }
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        if (0x41..=0x5A).contains(&c) { unsafe { s.add(i).write_unaligned(c + 32) }; }
    }
    0
}
pub(super) extern "win64" fn sdk_wcsupr_s(s: *mut u16, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { s.add(i).read_unaligned() };
        if c == 0 { return 0; }
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        if (0x61..=0x7A).contains(&c) { unsafe { s.add(i).write_unaligned(c - 32) }; }
    }
    0
}
pub(super) extern "win64" fn sdk_wcsrev(s: *mut u16) -> *mut u16 {
    if s.is_null() { return s; }
    let mut len = 0usize;
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    while unsafe { s.add(len).read_unaligned() } != 0 { len += 1; }
    for i in 0..(len / 2) {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let a = unsafe { s.add(i).read_unaligned() };
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let b = unsafe { s.add(len - 1 - i).read_unaligned() };
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { s.add(i).write_unaligned(b); s.add(len - 1 - i).write_unaligned(a); }
    }
    s
}
pub(super) extern "win64" fn sdk_wcsicoll(a: *const u16, b: *const u16) -> i32 { crt_wcsnicmp(a, b, usize::MAX) }
pub(super) extern "win64" fn sdk_mbsinc(s: *const u8) -> *const u8 {
    if s.is_null() {
        s
    } else {
        // SAFETY: CRT ABI caller guarantees `s` points within a valid NUL-terminated byte string.
        unsafe { s.add(1) }
    }
}
pub(super) extern "win64" fn sdk_mbslwr_s(s: *mut u8, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let c = unsafe { s.add(i).read() };
        if c == 0 { return 0; }
        // SAFETY: Pointer was validated non-null and writable for the accessed element.
        if c.is_ascii_uppercase() { unsafe { s.add(i).write(c + 32) }; }
    }
    0
}
pub(super) extern "win64" fn sdk_mbsupr_s(s: *mut u8, sz: usize) -> i32 {
    if s.is_null() { return 22; }
    for i in 0..sz {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let c = unsafe { s.add(i).read() };
        if c == 0 { return 0; }
        // SAFETY: Pointer was validated non-null and writable for the accessed element.
        if c.is_ascii_lowercase() { unsafe { s.add(i).write(c - 32) }; }
    }
    0
}
pub(super) extern "win64" fn sdk_mbsrev(s: *mut u8) -> *mut u8 {
    if s.is_null() { return s; }
    let mut len = 0usize;
    // SAFETY: Pointer was validated non-null and readable for the accessed element.
    while unsafe { s.add(len).read() } != 0 { len += 1; }
    for i in 0..(len / 2) {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let a = unsafe { s.add(i).read() };
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let b = unsafe { s.add(len - 1 - i).read() };
        // SAFETY: Pointer was validated non-null and writable for the accessed element.
        unsafe { s.add(i).write(b); s.add(len - 1 - i).write(a); }
    }
    s
}
pub(super) extern "win64" fn sdk_mbsrchr(s: *const u8, c: u32) -> *const u8 {
    if s.is_null() { return core::ptr::null(); }
    let target = (c & 0xFF) as u8;
    let mut last: *const u8 = core::ptr::null();
    let mut i = 0usize;
    loop {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let b = unsafe { s.add(i).read() };
        // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
        if b == target { last = unsafe { s.add(i) }; }
        if b == 0 { return last; }
        i += 1;
    }
}
pub(super) extern "win64" fn sdk_mbsstr(haystack: *const u8, needle: *const u8) -> *const u8 {
    if haystack.is_null() || needle.is_null() { return core::ptr::null(); }
    // SAFETY: Pointer was validated non-null and readable for the accessed element.
    if unsafe { needle.read() } == 0 { return haystack; }
    let mut i = 0usize;
    loop {
        // SAFETY: Pointer was validated non-null and readable for the accessed element.
        let hb = unsafe { haystack.add(i).read() };
        if hb == 0 { return core::ptr::null(); }
        let mut j = 0usize;
        loop {
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            let nb = unsafe { needle.add(j).read() };
            // SAFETY: CRT ABI caller guarantees passed pointer/buffer validity and bounds.
            if nb == 0 { return unsafe { haystack.add(i) }; }
            // SAFETY: Pointer was validated non-null and readable for the accessed element.
            let h2 = unsafe { haystack.add(i + j).read() };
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
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.write_unaligned(0) };
        return 22;
    }
    let mut end = 0usize;
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    while end < dst_sz && unsafe { dst.add(end).read_unaligned() } != 0 {
        end += 1;
    }
    if end == dst_sz {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.write_unaligned(0) };
        return 22;
    }
    let truncate = max_count == usize::MAX;
    let limit = if truncate { dst_sz - end - 1 } else { max_count };
    let mut i = 0usize;
    while i < limit {
        // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
        let c = unsafe { src.add(i).read_unaligned() };
        if c == 0 {
            // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
            unsafe { dst.add(end + i).write_unaligned(0) };
            return 0;
        }
        if end + i + 1 >= dst_sz {
            if truncate {
                // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
                unsafe { dst.add(dst_sz - 1).write_unaligned(0) };
                return 80; // STRUNCATE
            }
            // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
            unsafe { dst.write_unaligned(0) };
            return 34; // ERANGE
        }
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { dst.add(end + i).write_unaligned(c) };
        i += 1;
    }
    // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
    unsafe { dst.add(end + i).write_unaligned(0) };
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
