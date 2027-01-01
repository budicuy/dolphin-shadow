// Copyright (c) budicuy by dolphin developer 2026
//! Konversi waktu, `GetVersionEx`, alokasi global/local, codepage, locale, dan string `kernel32.dll`.

use core::sync::atomic::Ordering;
use smallvec::SmallVec;
use windows_runtime::core::nt_types::Handle;
use super::*;

/// filetime_to_system_time_fields - Mengonversi `FILETIME` (100ns sejak 1601) ke `[year, month, day_of_week, day, hour, minute, second, ms]`.
///
/// # Returns
/// Array `[year, month, day_of_week, day, hour, minute, second, millisecond]` fixed-width.
///
/// # Context
/// Memakai algoritma sipil-dari-hari murni integer bebas `std` dengan dukungan tahun kabisat Gregorian.
pub(crate) fn filetime_to_system_time_fields(ft_100ns: u64) -> [u16; 8] {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_ms = ft_100ns / 10_000;
    let ms = u16::try_from(total_ms % 1000).unwrap_or(0);
    let total_secs = i64::try_from(total_ms / 1000).unwrap_or(0);
    let unix_secs = total_secs.saturating_sub(EPOCH_DIFF_SECS);
    let days = unix_secs.div_euclid(86_400);
    let sec_of_day = unix_secs.rem_euclid(86_400);
    let hour = u16::try_from(sec_of_day / 3600).unwrap_or(0);
    let minute = u16::try_from((sec_of_day % 3600) / 60).unwrap_or(0);
    let second = u16::try_from(sec_of_day % 60).unwrap_or(0);
    // 1970-01-01 adalah Kamis (4; Minggu = 0 .. Sabtu = 6).
    let dow = u16::try_from((days + 4).rem_euclid(7)).unwrap_or(0);
    // Algoritma Howard Hinnant `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    [
        u16::try_from(year.clamp(1601, 30827)).unwrap_or(1970),
        u16::try_from(m).unwrap_or(1),
        dow,
        u16::try_from(d).unwrap_or(1),
        hour,
        minute,
        second,
        ms,
    ]
}

/// system_time_fields_to_filetime - Mengonversi 8 field `SYSTEMTIME` ke `FILETIME` (100ns sejak 1601-01-01).
///
/// # Parameters
/// - `st`: Array `[year, month, day_of_week, day, hour, minute, second, milliseconds]`.
///
/// # Returns
/// `Some(ft_100ns)` bila tanggal dan waktu kalender valid, atau `None` bila di luar rentang.
pub(crate) fn system_time_fields_to_filetime(st: [u16; 8]) -> Option<u64> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let year = i64::from(st[0]);
    let month = i64::from(st[1]);
    let day = i64::from(st[3]);
    let hour = i64::from(st[4]);
    let minute = i64::from(st[5]);
    let second = i64::from(st[6]);
    let ms = u64::from(st[7]);
    if !(1601..=30827).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
        || ms >= 1000
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return None;
    }
    // Algoritma Howard Hinnant `days_from_civil` (invers tepat `civil_from_days`).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let unix_days = era * 146_097 + doe - 719_468;
    let total_secs = unix_days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_add(EPOCH_DIFF_SECS)?;
    let secs_u64 = u64::try_from(total_secs).ok()?;
    secs_u64.checked_mul(10_000_000)?.checked_add(ms.checked_mul(10_000)?)
}

pub(super) extern "win64" fn k32_get_system_time(out: *mut [u16; 8]) {
    if !out.is_null() {
        const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
        let unix_ns = crate::platform::syscall::sys_clock_gettime_realtime_ns().unwrap_or(0);
        let unix_100ns = u128::try_from(unix_ns.max(0)).unwrap_or(0) / 100;
        let ft = u64::try_from(unix_100ns.saturating_add(EPOCH_DIFF_100NS)).unwrap_or(0);
        let fields = filetime_to_system_time_fields(ft);
        // SAFETY: `SYSTEMTIME` = 16 byte dan `out` diverifikasi non-null.
        unsafe { out.write(fields) };
    }
}

pub(super) extern "win64" fn k32_compare_file_time(a: *const [u32; 2], b: *const [u32; 2]) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `FILETIME` 8 byte.
    let (av, bv) = unsafe { (a.read(), b.read()) };
    let au = (u64::from(av[1]) << 32) | u64::from(av[0]);
    let bu = (u64::from(bv[1]) << 32) | u64::from(bv[0]);
    if au < bu {
        -1
    } else if au > bu {
        1
    } else {
        0
    }
}

pub(super) extern "win64" fn k32_get_version_ex_w(info: *mut OsVersionInfoWLayout) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: `info` writable 276 byte.
    unsafe {
        (*info).dw_major_version = 10;
        (*info).dw_minor_version = 0;
        (*info).dw_build_number = 19045;
        (*info).dw_platform_id = 2;
        (*info).sz_csd_version = [0; 128];
    }
    1
}

pub(super) extern "win64" fn k32_get_version_ex_a(info: *mut u32) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: `OSVERSIONINFOA` diawali 5 `u32` (20 byte).
    unsafe {
        info.add(1).write(10);
        info.add(2).write(0);
        info.add(3).write(19045);
        info.add(4).write(2);
    }
    1
}

pub(super) extern "win64" fn k32_global_alloc(_flags: u32, bytes: u64) -> *mut u8 {
    win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, bytes.max(1))
}

pub(super) extern "win64" fn k32_global_free(mem: *mut u8) -> *mut u8 {
    // SAFETY: Kontrak `GlobalFree` Win32 mewajibkan `mem` null atau berasal dari `GlobalAlloc`/`HeapAlloc`.
    let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, mem) };
    core::ptr::null_mut()
}

pub(super) extern "win64" fn k32_global_lock(mem: *mut u8) -> *mut u8 {
    mem
}

pub(super) extern "win64" fn k32_global_unlock(_mem: *mut u8) -> i32 {
    1
}

pub(super) extern "win64" fn k32_local_alloc(_flags: u32, bytes: u64) -> *mut u8 {
    win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, 8, bytes.max(1))
}

pub(super) unsafe extern "win64" fn k32_local_realloc(
    mem: *mut u8,
    bytes: u64,
    flags: u32,
) -> *mut u8 {
    let heap_flags = if (flags & 0x40) != 0 { 8 } else { 0 };
    if mem.is_null() {
        return win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, heap_flags, bytes.max(1));
    }
    // SAFETY: Pemanggil `LocalReAlloc` menjamin `mem` berasal dari alokasi heap proses aktif.
    unsafe { win64_heap_realloc(Handle::PROCESS_HEAP_HANDLE.0, heap_flags, mem, bytes.max(1)) }
}

pub(super) extern "win64" fn k32_local_size(mem: *const u8) -> u64 {
    if mem.is_null() {
        return 0;
    }
    let sz = win64_heap_size(Handle::PROCESS_HEAP_HANDLE.0, 0, mem);
    if sz == u64::MAX { 0 } else { sz }
}

pub(super) extern "win64" fn k32_local_flags(_mem: *const u8) -> u32 {
    0
}

pub(super) extern "win64" fn k32_heap_create(opts: u32, _init: u64, _max: u64) -> u64 {
    if (opts & 0x0004_0000) != 0 {
        super::memory::EXEC_HEAP_HANDLE.0
    } else {
        Handle::PROCESS_HEAP_HANDLE.0
    }
}

pub(super) extern "win64" fn k32_global_memory_status_ex(out: *mut MemoryStatusExLayout) -> i32 {
    if out.is_null() {
        return 0;
    }
    let mem = crate::platform::hw_info::query_memory_info();
    let load = windows_runtime::core::hw_topology::compute_memory_load_percent(
        mem.total_ram_bytes,
        mem.avail_ram_bytes,
    );
    // SAFETY: `out` writable 64 byte.
    unsafe {
        out.write(MemoryStatusExLayout {
            dw_length: 64,
            dw_memory_load: load,
            ull_total_phys: mem.total_ram_bytes,
            ull_avail_phys: mem.avail_ram_bytes,
            ull_total_page_file: mem.total_ram_bytes.saturating_add(mem.total_swap_bytes),
            ull_avail_page_file: mem.avail_ram_bytes.saturating_add(mem.free_swap_bytes),
            ull_total_virtual: 128u64 * 1024 * 1024 * 1024 * 1024,
            ull_avail_virtual: 120u64 * 1024 * 1024 * 1024 * 1024,
            ull_avail_extended_virtual: 0,
        });
    }
    1
}

pub(super) extern "win64" fn k32_get_acp() -> u32 {
    65001
}

pub(super) extern "win64" fn k32_get_oem_cp() -> u32 {
    65001
}

pub(super) extern "win64" fn k32_is_valid_code_page(_cp: u32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_cp_info(_cp: u32, out: *mut [u8; 20]) -> i32 {
    if out.is_null() {
        return 0;
    }
    let mut info = [0u8; 20];
    info[0] = 1; // MaxCharSize = 1
    info[4] = b'?';
    // SAFETY: `CPINFO` = 20 byte.
    unsafe { out.write(info) };
    1
}

pub(super) extern "win64" fn k32_get_user_default_lcid() -> u32 {
    0x0409
}

pub(super) extern "win64" fn k32_get_user_default_locale_name(buf: *mut u16, cap: i32) -> i32 {
    let cap_u = u32::try_from(cap.max(0)).unwrap_or(0);
    i32::try_from(write_wide_cstr(buf, cap_u, "en-US").saturating_add(1)).unwrap_or(0)
}

pub(super) extern "win64" fn k32_lstrlen_w(s: *const u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 65536 {
        // SAFETY: String UTF-16LE null-terminated.
        if unsafe { s.add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    i32::try_from(len).unwrap_or(0)
}

pub(super) extern "win64" fn k32_lstrcpy_w(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    for i in 0..65536usize {
        // SAFETY: Buffer `dst` cukup menampung `src`.
        let unit = unsafe { src.add(i).read_unaligned() };
        // SAFETY: `dst` writable pada indeks `i`.
        unsafe { dst.add(i).write_unaligned(unit) };
        if unit == 0 {
            break;
        }
    }
    dst
}

pub(super) extern "win64" fn k32_lstrcpyn_w(dst: *mut u16, src: *const u16, max: i32) -> *mut u16 {
    if dst.is_null() || src.is_null() || max <= 0 {
        return dst;
    }
    let limit = usize::try_from(max - 1).unwrap_or(0);
    let mut i = 0usize;
    while i < limit {
        // SAFETY: `i < limit < max`.
        let unit = unsafe { src.add(i).read_unaligned() };
        // SAFETY: `dst` writable pada indeks `i < limit < max`.
        unsafe { dst.add(i).write_unaligned(unit) };
        if unit == 0 {
            return dst;
        }
        i += 1;
    }
    // SAFETY: Null terminator di indeks `limit`.
    unsafe { dst.add(i).write_unaligned(0) };
    dst
}

pub(super) extern "win64" fn k32_lstrcat_w(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let start = usize::try_from(k32_lstrlen_w(dst).max(0)).unwrap_or(0);
    // SAFETY: Melanjutkan penulisan tepat di akhir string `dst`.
    let _ = k32_lstrcpy_w(unsafe { dst.add(start) }, src);
    dst
}

pub(super) extern "win64" fn k32_lstrcmp_a(a: *const u8, b: *const u8) -> i32 {
    let sa = read_ansi_string(a).unwrap_or_default();
    let sb = read_ansi_string(b).unwrap_or_default();
    match sa.as_slice().cmp(sb.as_slice()) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

pub(super) extern "win64" fn k32_lstrcmpi_w(a: *const u16, b: *const u16) -> i32 {
    let sa = read_wide_string(a).unwrap_or_default();
    let sb = read_wide_string(b).unwrap_or_default();
    for (&ca, &cb) in sa.iter().zip(sb.iter()) {
        let la = ca.to_ascii_lowercase();
        let lb = cb.to_ascii_lowercase();
        if la < lb {
            return -1;
        }
        if la > lb {
            return 1;
        }
    }
    match sa.len().cmp(&sb.len()) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

pub(crate) extern "win64" fn k32_compare_string_w(
    _locale: u32,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
) -> i32 {
    let mut a = SmallVec::<[u16; 64]>::new();
    let mut b = SmallVec::<[u16; 64]>::new();
    if !s1.is_null() {
        let n = if c1 < 0 {
            usize::try_from(k32_lstrlen_w(s1).max(0)).unwrap_or(0)
        } else {
            usize::try_from(c1).unwrap_or(0)
        };
        for i in 0..n {
            // SAFETY: `i < n`.
            a.push(unsafe { s1.add(i).read_unaligned() });
        }
    }
    if !s2.is_null() {
        let n = if c2 < 0 {
            usize::try_from(k32_lstrlen_w(s2).max(0)).unwrap_or(0)
        } else {
            usize::try_from(c2).unwrap_or(0)
        };
        for i in 0..n {
            // SAFETY: `i < n`.
            b.push(unsafe { s2.add(i).read_unaligned() });
        }
    }
    let ci = (flags & 1) != 0;
    for (&ua, &ub) in a.iter().zip(b.iter()) {
        let (xa, xb) = if ci {
            (
                windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(ua),
                windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(ub),
            )
        } else {
            (ua, ub)
        };
        if xa < xb {
            return 1; // CSTR_LESS_THAN
        }
        if xa > xb {
            return 3; // CSTR_GREATER_THAN
        }
    }
    match a.len().cmp(&b.len()) {
        core::cmp::Ordering::Less => 1,
        core::cmp::Ordering::Equal => 2, // CSTR_EQUAL
        core::cmp::Ordering::Greater => 3,
    }
}

pub(crate) extern "win64" fn k32_compare_string_a(
    locale: u32,
    flags: u32,
    s1: *const u8,
    c1: i32,
    s2: *const u8,
    c2: i32,
) -> i32 {
    let mut w1 = SmallVec::<[u16; 64]>::new();
    let mut w2 = SmallVec::<[u16; 64]>::new();
    if !s1.is_null() {
        let mut i = 0usize;
        let max_len = if c1 < 0 { 65_536 } else { usize::try_from(c1).unwrap_or(0) };
        while i < max_len {
            // SAFETY: Pemanggil menjamin `s1` readable hingga `c1` atau NUL.
            let b = unsafe { s1.add(i).read() };
            if c1 < 0 && b == 0 {
                break;
            }
            w1.push(u16::from(b));
            i += 1;
        }
    }
    if !s2.is_null() {
        let mut i = 0usize;
        let max_len = if c2 < 0 { 65_536 } else { usize::try_from(c2).unwrap_or(0) };
        while i < max_len {
            // SAFETY: Pemanggil menjamin `s2` readable hingga `c2` atau NUL.
            let b = unsafe { s2.add(i).read() };
            if c2 < 0 && b == 0 {
                break;
            }
            w2.push(u16::from(b));
            i += 1;
        }
    }
    k32_compare_string_w(
        locale,
        flags,
        w1.as_ptr(),
        i32::try_from(w1.len()).unwrap_or(0),
        w2.as_ptr(),
        i32::try_from(w2.len()).unwrap_or(0),
    )
}

pub(super) extern "win64" fn k32_compare_string_ex(
    _locale_name: *const u16,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
    _ver: u64,
    _res: u64,
    _lparam: u64,
) -> i32 {
    k32_compare_string_w(0, flags, s1, c1, s2, c2)
}

pub(crate) extern "win64" fn k32_lc_map_string_w(
    _locale: u32,
    flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
) -> i32 {
    if src.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        usize::try_from(k32_lstrlen_w(src).max(0)).unwrap_or(0) + 1
    } else {
        usize::try_from(cch_src).unwrap_or(0)
    };
    let n_i32 = i32::try_from(n).unwrap_or(0);
    if dst.is_null() || cch_dst == 0 {
        return n_i32;
    }
    let out_len = n.min(usize::try_from(cch_dst.max(0)).unwrap_or(0));
    let to_lower = (flags & 0x100) != 0;
    let to_upper = (flags & 0x200) != 0;
    for i in 0..out_len {
        // SAFETY: `i < out_len`.
        let unit = unsafe { src.add(i).read_unaligned() };
        let mapped = if to_lower {
            windows_runtime::net_crypto::crt_helpers::ascii_to_lower_u16(unit)
        } else if to_upper {
            windows_runtime::net_crypto::crt_helpers::ascii_to_upper_u16(unit)
        } else {
            unit
        };
        // SAFETY: `i < out_len <= cch_dst`.
        unsafe { dst.add(i).write_unaligned(mapped) };
    }
    i32::try_from(out_len).unwrap_or(0)
}

pub(super) extern "win64" fn k32_lc_map_string_ex(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    cch_src: i32,
    dst: *mut u16,
    cch_dst: i32,
    _ver: u64,
    _res: u64,
    _sort: u64,
) -> i32 {
    k32_lc_map_string_w(0, flags, src, cch_src, dst, cch_dst)
}

pub(super) extern "win64" fn k32_get_string_type_w(
    _info_type: u32,
    src: *const u16,
    cch_src: i32,
    char_type: *mut u16,
) -> i32 {
    if src.is_null() || char_type.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        usize::try_from(k32_lstrlen_w(src).max(0)).unwrap_or(0) + 1
    } else {
        usize::try_from(cch_src).unwrap_or(0)
    };
    for i in 0..n {
        // SAFETY: `i < n`.
        let ch = unsafe { src.add(i).read_unaligned() };
        let mut bits = 0u16;
        if ch.is_multiple_of(1) && ch < 128 {
            let b = u8::try_from(ch).unwrap_or(0);
            if b.is_ascii_uppercase() {
                bits |= 0x0001;
            }
            if b.is_ascii_lowercase() {
                bits |= 0x0002;
            }
            if b.is_ascii_digit() {
                bits |= 0x0004;
            }
            if b.is_ascii_whitespace() {
                bits |= 0x0008;
            }
            if b.is_ascii_punctuation() {
                bits |= 0x0010;
            }
            if b.is_ascii_control() {
                bits |= 0x0020;
            }
            if b == b' ' || b == b'\t' {
                bits |= 0x0040;
            }
            if b.is_ascii_hexdigit() {
                bits |= 0x0080;
            }
            if b.is_ascii_alphabetic() {
                bits |= 0x0100;
            }
        }
        // SAFETY: `char_type` writable `n` elemen.
        unsafe { char_type.add(i).write_unaligned(bits) };
    }
    1
}

pub(super) extern "win64" fn k32_get_error_mode() -> u32 {
    ERROR_MODE.load(Ordering::Relaxed)
}

pub(super) extern "win64" fn k32_set_error_mode(mode: u32) -> u32 {
    ERROR_MODE.swap(mode, Ordering::Relaxed)
}

pub(super) extern "win64" fn k32_get_console_mode(_h: u64, mode_out: *mut u32) -> i32 {
    if !mode_out.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { mode_out.write(CONSOLE_MODE.load(Ordering::Relaxed)) };
    }
    1
}

pub(super) extern "win64" fn k32_set_console_mode(_h: u64, mode: u32) -> i32 {
    CONSOLE_MODE.store(mode, Ordering::Relaxed);
    1
}

pub(super) extern "win64" fn k32_get_console_cp() -> u32 {
    65001
}

pub(super) extern "win64" fn k32_get_process_id(handle: u64) -> u32 {
    if handle == Handle::CURRENT_PROCESS.0 {
        set_current_last_error(0);
        return crate::platform::syscall::sys_getpid();
    }
    let pid = with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::ChildProcess(id)) => {
            state.process_manager.pid_for(id)
        }
        Some(windows_runtime::core::handle_table::HandleEntry::RemoteProcess(pid)) => Some(pid.0),
        _ => None,
    })
    .flatten();
    match pid {
        Some(p) => {
            set_current_last_error(0);
            p
        }
        None => {
            set_current_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }
}

