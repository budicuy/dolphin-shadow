// Copyright (c) budicuy by dolphin developer 2026
//! `OpenProcess`, `VerifyVersionInfo*`, `GetFullPathNameW`, file info ex, locale, dan resolver ekstensi `kernel32.dll`.


pub(super) use portable_executable::VirtualAddress;
pub(super) use windows_runtime::core::nt_types::Handle;

use super::*;
pub(super) use crate::platform::syscall::{
    FileDescriptor,
    sys_clock_gettime_realtime_ns,
};

pub(crate) extern "win64" fn k32_open_process(_access: u32, inherit: i32, pid: u32) -> u64 {
    if pid == 0 {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let inserted = with_active_runtime(|state| {
        let entry = if let Some(cid) = state.process_manager.find_id_by_pid(pid)
            && state.process_manager.retain_handle(cid)
        {
            windows_runtime::core::handle_table::HandleEntry::ChildProcess(cid)
        } else {
            windows_runtime::core::handle_table::HandleEntry::RemoteProcess(
                windows_runtime::core::nt_types::ProcessId(pid),
            )
        };
        let handle = state.handles.insert_with_inherit(entry, inherit != 0);
        if handle.is_none()
            && let windows_runtime::core::handle_table::HandleEntry::ChildProcess(cid) = entry
        {
            state.process_manager.release_handle(cid, &mut state.ntsync);
        }
        handle
    })
    .flatten()
    .map(|h| h.0);
    match inserted {
        Some(h) => {
            set_current_last_error(0);
            trace_named_call("kernel32.dll", "OpenProcess", h);
            h
        }
        None => {
            set_current_last_error(ERROR_INVALID_PARAMETER);
            trace_named_call("kernel32.dll", "OpenProcess", 0);
            0
        }
    }
}

pub(super) extern "win64" fn k32_output_debug_string_a(msg: *const u8) {
    if !crate::debug::is_enabled() {
        return;
    }
    if let Some(bytes) = read_ansi_string(msg) {
        crate::debug::emit_bytes(&bytes);
    }
}

pub(super) extern "win64" fn k32_output_debug_string_w(msg: *const u16) {
    if !crate::debug::is_enabled() {
        return;
    }
    if let Some(bytes) = read_wide_string(msg) {
        crate::debug::emit_bytes(&bytes);
    }
}

pub(super) extern "win64" fn k32_get_process_affinity_mask(_proc: u64, proc_mask: *mut u64, sys_mask: *mut u64) -> i32 {
    let mask = crate::platform::hw_info::active_processor_mask();
    if !proc_mask.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { proc_mask.write(mask) };
    }
    if !sys_mask.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { sys_mask.write(mask) };
    }
    1
}

pub(super) extern "win64" fn k32_get_large_page_minimum() -> u64 {
    2 * 1024 * 1024
}

pub(super) extern "win64" fn k32_get_native_system_info(out: *mut u8) {
    super::win64_get_system_info(out.cast::<super::SystemInfoLayout>());
}

pub(super) const VER_MINORVERSION: u32 = 0x0000_0001;
pub(super) const VER_MAJORVERSION: u32 = 0x0000_0002;
pub(super) const VER_BUILDNUMBER: u32 = 0x0000_0004;
pub(super) const VER_PLATFORMID: u32 = 0x0000_0008;
pub(super) const VER_SERVICEPACKMINOR: u32 = 0x0000_0010;
pub(super) const VER_SERVICEPACKMAJOR: u32 = 0x0000_0020;
pub(super) const VER_SUITENAME: u32 = 0x0000_0040;
pub(super) const VER_PRODUCT_TYPE: u32 = 0x0000_0080;

pub(super) const VER_EQUAL: u8 = 1;
pub(super) const VER_GREATER: u8 = 2;
pub(super) const VER_GREATER_EQUAL: u8 = 3;
pub(super) const VER_LESS: u8 = 4;
pub(super) const VER_LESS_EQUAL: u8 = 5;
pub(super) const VER_AND: u8 = 6;
pub(super) const VER_OR: u8 = 7;

pub(super) const ERROR_OLD_WIN_VERSION: u32 = 1150;

pub(super) fn extract_ver_cond(cond_mask: u64, bit_index: u32) -> u8 {
    u8::try_from((cond_mask >> (bit_index * 3)) & 0x7).unwrap_or(0)
}

pub(super) fn eval_u32_ver_cond(actual: u32, required: u32, cond: u8) -> bool {
    match cond {
        VER_EQUAL => actual == required,
        VER_GREATER => actual > required,
        VER_GREATER_EQUAL => actual >= required,
        VER_LESS => actual < required,
        VER_LESS_EQUAL => actual <= required,
        _ => false,
    }
}

/// verify_windows_version_info - Membandingkan `OSVERSIONINFOEX{A,W}` terhadap Windows 10.0.19045.
///
/// # Parameters
/// - `info_ptr`: Pointer ke struktur `OSVERSIONINFOEXA` (156B) atau `OSVERSIONINFOEXW` (284B).
/// - `type_mask`: Bitmask `VER_*` komponen yang diminta.
/// - `cond_mask`: Masker kondisi 3-bit per flag dari `VerSetConditionMask`.
///
/// # Returns
/// `true` bila versi sintetis Windows 10.0.19045 memenuhi seluruh kondisi, `false` bila tidak.
///
/// # Context
/// Dipakai bersama oleh `kernel32.dll!VerifyVersionInfo{A,W}` dan `ntdll.dll!RtlVerifyVersionInfo`.
pub(crate) fn verify_windows_version_info(
    info_ptr: *const u8,
    type_mask: u32,
    cond_mask: u64,
) -> bool {
    if info_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win32 menjamin `info_ptr` readable minimal 20 byte (`OSVERSIONINFO` header).
    let (dw_size, req_major, req_minor, req_build, req_platform) = unsafe {
        (
            info_ptr.cast::<u32>().read_unaligned(),
            info_ptr.add(4).cast::<u32>().read_unaligned(),
            info_ptr.add(8).cast::<u32>().read_unaligned(),
            info_ptr.add(12).cast::<u32>().read_unaligned(),
            info_ptr.add(16).cast::<u32>().read_unaligned(),
        )
    };
    let (req_sp_major, req_sp_minor, req_suite, req_product) = if dw_size >= 284 {
        // OSVERSIONINFOEXW: szCSDVersion[128] u16 berakhir di +0x114.
        // SAFETY: `dw_size >= 284` menandakan buffer `OSVERSIONINFOEXW` lengkap.
        unsafe {
            (
                u32::from(info_ptr.add(0x114).cast::<u16>().read_unaligned()),
                u32::from(info_ptr.add(0x116).cast::<u16>().read_unaligned()),
                info_ptr.add(0x118).cast::<u16>().read_unaligned(),
                u32::from(info_ptr.add(0x11A).read()),
            )
        }
    } else if dw_size >= 156 {
        // OSVERSIONINFOEXA: szCSDVersion[128] u8 berakhir di +0x94.
        // SAFETY: `dw_size >= 156` menandakan buffer `OSVERSIONINFOEXA` lengkap.
        unsafe {
            (
                u32::from(info_ptr.add(0x94).cast::<u16>().read_unaligned()),
                u32::from(info_ptr.add(0x96).cast::<u16>().read_unaligned()),
                info_ptr.add(0x98).cast::<u16>().read_unaligned(),
                u32::from(info_ptr.add(0x9A).read()),
            )
        }
    } else {
        (0, 0, 0, 1)
    };

    const HOST_MAJOR: u32 = 10;
    const HOST_MINOR: u32 = 0;
    const HOST_BUILD: u32 = 19045;
    const HOST_PLATFORM: u32 = 2; // VER_PLATFORM_WIN32_NT
    const HOST_SP_MAJOR: u32 = 0;
    const HOST_SP_MINOR: u32 = 0;
    const HOST_SUITE: u16 = 0x0100; // VER_SUITE_SINGLEUSERTS
    const HOST_PRODUCT: u32 = 1; // VER_NT_WORKSTATION

    // Perbandingan hierarkis tuple (major, minor, sp_major, sp_minor) sesuai semantik `RtlVerifyVersionInfo`.
    let tuple_fields: [(u32, u32, u32, u32); 4] = [
        (VER_MAJORVERSION, 1, HOST_MAJOR, req_major),
        (VER_MINORVERSION, 0, HOST_MINOR, req_minor),
        (VER_SERVICEPACKMAJOR, 5, HOST_SP_MAJOR, req_sp_major),
        (VER_SERVICEPACKMINOR, 4, HOST_SP_MINOR, req_sp_minor),
    ];
    let mut primary_cond = 0u8;
    for &(flag, bit, _, _) in &tuple_fields {
        if (type_mask & flag) != 0 {
            primary_cond = extract_ver_cond(cond_mask, bit);
            break;
        }
    }
    if primary_cond != 0 {
        let mut decided = false;
        let mut ok = true;
        for &(flag, bit, actual, req) in &tuple_fields {
            if (type_mask & flag) == 0 {
                continue;
            }
            let cond = extract_ver_cond(cond_mask, bit);
            match cond {
                VER_GREATER | VER_GREATER_EQUAL => {
                    if actual > req {
                        decided = true;
                        ok = true;
                        break;
                    }
                    if actual < req {
                        decided = true;
                        ok = false;
                        break;
                    }
                }
                VER_LESS | VER_LESS_EQUAL => {
                    if actual < req {
                        decided = true;
                        ok = true;
                        break;
                    }
                    if actual > req {
                        decided = true;
                        ok = false;
                        break;
                    }
                }
                _ => {
                    if !eval_u32_ver_cond(actual, req, cond) {
                        return false;
                    }
                    decided = true;
                }
            }
        }
        if !decided {
            ok = !matches!(primary_cond, VER_GREATER | VER_LESS);
        }
        if !ok {
            return false;
        }
    }

    if (type_mask & VER_BUILDNUMBER) != 0 {
        let cond = extract_ver_cond(cond_mask, 2);
        if !eval_u32_ver_cond(HOST_BUILD, req_build, cond) {
            return false;
        }
    }
    if (type_mask & VER_PLATFORMID) != 0 {
        let cond = extract_ver_cond(cond_mask, 3);
        if !eval_u32_ver_cond(HOST_PLATFORM, req_platform, cond) {
            return false;
        }
    }
    if (type_mask & VER_PRODUCT_TYPE) != 0 {
        let cond = extract_ver_cond(cond_mask, 7);
        if !eval_u32_ver_cond(HOST_PRODUCT, req_product, cond) {
            return false;
        }
    }
    if (type_mask & VER_SUITENAME) != 0 {
        let cond = extract_ver_cond(cond_mask, 6);
        let suite_ok = match cond {
            VER_AND => (HOST_SUITE & req_suite) == req_suite,
            VER_OR => (HOST_SUITE & req_suite) != 0,
            _ => false,
        };
        if !suite_ok {
            return false;
        }
    }
    true
}

pub(super) extern "win64" fn k32_verify_version_info(info: u64, mask: u32, cond: u64) -> i32 {
    let ptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(info).unwrap_or(0));
    if verify_windows_version_info(ptr, mask, cond) {
        1
    } else {
        set_last_error_code(ERROR_OLD_WIN_VERSION);
        0
    }
}

pub(super) extern "win64" fn k32_ver_set_condition_mask(mut mask: u64, type_mask: u32, cond: u8) -> u64 {
    let cond_bits = u64::from(cond & 0x7);
    let mut bit = 0u32;
    while bit < 8 {
        if (type_mask & (1u32 << bit)) != 0 {
            let shift = bit * 3;
            mask = (mask & !(0x7u64 << shift)) | (cond_bits << shift);
        }
        bit += 1;
    }
    mask
}

pub(super) extern "win64" fn k32_write_console_a(
    _handle: u64,
    buf: *const u8,
    count: u32,
    written: *mut u32,
    _reserved: u64,
) -> i32 {
    if buf.is_null() {
        return 0;
    }
    let len = usize::try_from(count).unwrap_or(0);
    // SAFETY: `buf` readable sepanjang `len`.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let ok = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_OUTPUT, slice).unwrap_or(0);
    if !written.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { written.write(u32::try_from(ok).unwrap_or(0)) };
    }
    1
}

pub(super) extern "win64" fn k32_are_file_apis_ansi() -> i32 {
    1
}

pub(super) extern "win64" fn k32_flush_instruction_cache(_proc: u64, _base: u64, _size: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_handle_information(h: u64, flags_out: *mut u32) -> i32 {
    if flags_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let inheritable = with_active_runtime(|state| state.handles.is_inheritable(Handle(h))).flatten();
    if let Some(inh) = inheritable {
        // SAFETY: Pemanggil Win64 menjamin `flags_out` writable 4 byte.
        unsafe { flags_out.write(u32::from(inh)) };
        return 1;
    }
    if h != 0 && h != u64::MAX && (h >= 0xFFFF_FFFF_FFFF_FFF0 || h == Handle::PROCESS_HEAP_HANDLE.0)
    {
        // SAFETY: Pemanggil Win64 menjamin `flags_out` writable 4 byte.
        unsafe { flags_out.write(0) };
        return 1;
    }
    set_current_last_error(ERROR_INVALID_HANDLE);
    0
}

pub(super) extern "win64" fn k32_set_handle_information(h: u64, mask: u32, flags: u32) -> i32 {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    let ok = with_active_runtime(|state| {
        if (mask & HANDLE_FLAG_INHERIT) != 0 {
            state
                .handles
                .set_inheritable(Handle(h), (flags & HANDLE_FLAG_INHERIT) != 0)
        } else {
            state.handles.get(Handle(h)).is_some()
        }
    })
    .unwrap_or(false);
    if ok {
        1
    } else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        0
    }
}

pub(super) extern "win64" fn k32_set_console_ctrl_handler(_handler: u64, _add: i32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_std_handle(_kind: u32, _handle: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_file_attributes_w(_path: *const u16, _attrs: u32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_file_time(_h: u64, _c: u64, _a: u64, _w: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_file_time(_h: u64, c: *mut [u32; 2], a: *mut [u32; 2], w: *mut [u32; 2]) -> i32 {
    let sec = i64::try_from(sys_clock_gettime_realtime_ns().unwrap_or(0) / 1_000_000_000).unwrap_or(0);
    let ft = unix_sec_to_filetime(sec);
    for ptr in [c, a, w] {
        if !ptr.is_null() {
            // SAFETY: writable 8 byte.
            unsafe { ptr.write(ft) };
        }
    }
    1
}

pub(super) extern "win64" fn k32_compare_string_ordinal(
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
    ignore_case: i32,
) -> i32 {
    if s1.is_null() || s2.is_null() {
        set_current_last_error(87);
        return 0;
    }
    let len1 = if c1 < 0 {
        let mut n = 0usize;
        // SAFETY: `s1` non-null dan null-terminated bila `c1 < 0`.
        while n < 65536 && unsafe { s1.add(n).read_unaligned() } != 0 {
            n += 1;
        }
        n
    } else {
        usize::try_from(c1).unwrap_or(0)
    };
    let len2 = if c2 < 0 {
        let mut n = 0usize;
        // SAFETY: `s2` non-null dan null-terminated bila `c2 < 0`.
        while n < 65536 && unsafe { s2.add(n).read_unaligned() } != 0 {
            n += 1;
        }
        n
    } else {
        usize::try_from(c2).unwrap_or(0)
    };
    let common = len1.min(len2);
    for i in 0..common {
        // SAFETY: `i < len1` dan `i < len2`.
        let mut a = unsafe { s1.add(i).read_unaligned() };
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let mut b = unsafe { s2.add(i).read_unaligned() };
        if ignore_case != 0 {
            if (b'a' as u16..=b'z' as u16).contains(&a) {
                a -= 32;
            }
            if (b'a' as u16..=b'z' as u16).contains(&b) {
                b -= 32;
            }
        }
        if a < b {
            return 1; // CSTR_LESS_THAN
        }
        if a > b {
            return 3; // CSTR_GREATER_THAN
        }
    }
    if len1 < len2 {
        1
    } else if len1 > len2 {
        3
    } else {
        2 // CSTR_EQUAL
    }
}

pub(super) fn measure_utf16_len(ptr: *const u16, raw_len: i32) -> Option<usize> {
    if raw_len < -1 {
        return None;
    }
    if raw_len == -1 {
        let mut n = 0usize;
        // SAFETY: Pemanggil Win32 menjamin string NUL-terminated saat panjang `-1`.
        while n < 0x10_0000 && unsafe { ptr.add(n).read_unaligned() } != 0 {
            n += 1;
        }
        Some(n)
    } else {
        usize::try_from(raw_len).ok()
    }
}

pub(super) fn fold_utf16_case(u: u16, ignore_case: bool) -> u16 {
    if ignore_case && (b'a' as u16..=b'z' as u16).contains(&u) {
        u - 32
    } else {
        u
    }
}

pub(super) fn utf16_slice_eq(a: *const u16, b: *const u16, len: usize, ignore_case: bool) -> bool {
    for i in 0..len {
        // SAFETY: Pemanggil sudah memvalidasi `i < len` untuk kedua pointer.
        let ca = fold_utf16_case(unsafe { a.add(i).read_unaligned() }, ignore_case);
        // SAFETY: Pointer offset stays within the validated guest buffer/instruction/string bounds.
        let cb = fold_utf16_case(unsafe { b.add(i).read_unaligned() }, ignore_case);
        if ca != cb {
            return false;
        }
    }
    true
}

pub(super) extern "win64" fn k32_find_nls_string_ex(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    src_len_raw: i32,
    value: *const u16,
    val_len_raw: i32,
    found_out: *mut i32,
    _version: *const u8,
    _reserved: *const u8,
    _sort_handle: i64,
) -> i32 {
    const FIND_STARTSWITH: u32 = 0x0010_0000;
    const FIND_ENDSWITH: u32 = 0x0020_0000;
    const FIND_FROMSTART: u32 = 0x0040_0000;
    const FIND_FROMEND: u32 = 0x0080_0000;
    const NORM_IGNORECASE: u32 = 0x0000_0001;
    const LINGUISTIC_IGNORECASE: u32 = 0x0000_0010;

    if src.is_null() || value.is_null() || src_len_raw == 0 || val_len_raw == 0 {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        return -1;
    }
    let (Some(src_len), Some(val_len)) =
        (measure_utf16_len(src, src_len_raw), measure_utf16_len(value, val_len_raw))
    else {
        set_current_last_error(87);
        return -1;
    };
    set_current_last_error(0);
    if val_len == 0 || src_len < val_len {
        return -1;
    }
    let ignore_case = (flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE)) != 0;
    let mode = flags & (FIND_STARTSWITH | FIND_ENDSWITH | FIND_FROMSTART | FIND_FROMEND);
    let max_off = src_len - val_len;
    let matched: Option<usize> = match mode {
        FIND_STARTSWITH => utf16_slice_eq(src, value, val_len, ignore_case).then_some(0),
        FIND_ENDSWITH => {
            // SAFETY: `max_off + val_len == src_len`.
            let tail = unsafe { src.add(max_off) };
            utf16_slice_eq(tail, value, val_len, ignore_case).then_some(max_off)
        }
        FIND_FROMEND => {
            let mut res = None;
            let mut off = max_off;
            loop {
                // SAFETY: `off + val_len <= src_len`.
                if utf16_slice_eq(unsafe { src.add(off) }, value, val_len, ignore_case) {
                    res = Some(off);
                    break;
                }
                if off == 0 {
                    break;
                }
                off -= 1;
            }
            res
        }
        _ => {
            let mut res = None;
            for off in 0..=max_off {
                // SAFETY: `off + val_len <= src_len`.
                if utf16_slice_eq(unsafe { src.add(off) }, value, val_len, ignore_case) {
                    res = Some(off);
                    break;
                }
            }
            res
        }
    };
    if let Some(pos) = matched {
        if !found_out.is_null() {
            // SAFETY: Pemanggil `FindNLSStringEx` menjamin `found_out` writable 4 byte bila non-null.
            unsafe { found_out.write_unaligned(i32::try_from(val_len).unwrap_or(0)) };
        }
        i32::try_from(pos).unwrap_or(-1)
    } else {
        -1
    }
}

pub(super) extern "win64" fn k32_find_nls_string(
    _lcid: u32,
    flags: u32,
    src: *const u16,
    src_len: i32,
    value: *const u16,
    val_len: i32,
    found_out: *mut i32,
) -> i32 {
    k32_find_nls_string_ex(
        core::ptr::null(),
        flags,
        src,
        src_len,
        value,
        val_len,
        found_out,
        core::ptr::null(),
        core::ptr::null(),
        0,
    )
}

pub(super) extern "win64" fn k32_find_string_ordinal(
    flag: u32,
    src: *const u16,
    src_len_raw: i32,
    value: *const u16,
    val_len_raw: i32,
    ignore_case: i32,
) -> i32 {
    const FIND_STARTSWITH: u32 = 0x0010_0000;
    const FIND_ENDSWITH: u32 = 0x0020_0000;
    const FIND_FROMSTART: u32 = 0x0040_0000;
    const FIND_FROMEND: u32 = 0x0080_0000;
    if src.is_null() || value.is_null() {
        set_current_last_error(87);
        return -1;
    }
    if !matches!(flag, FIND_STARTSWITH | FIND_ENDSWITH | FIND_FROMSTART | FIND_FROMEND) {
        set_current_last_error(1004); // ERROR_INVALID_FLAGS
        return -1;
    }
    let (Some(src_len), Some(val_len)) =
        (measure_utf16_len(src, src_len_raw), measure_utf16_len(value, val_len_raw))
    else {
        set_current_last_error(87);
        return -1;
    };
    set_current_last_error(0);
    if src_len < val_len {
        return -1;
    }
    let ic = ignore_case != 0;
    let max_off = src_len - val_len;
    match flag {
        FIND_STARTSWITH => {
            if utf16_slice_eq(src, value, val_len, ic) { 0 } else { -1 }
        }
        FIND_ENDSWITH => {
            // SAFETY: `max_off + val_len == src_len`.
            if utf16_slice_eq(unsafe { src.add(max_off) }, value, val_len, ic) {
                i32::try_from(max_off).unwrap_or(-1)
            } else {
                -1
            }
        }
        FIND_FROMSTART => {
            for off in 0..=max_off {
                // SAFETY: `off + val_len <= src_len`.
                if utf16_slice_eq(unsafe { src.add(off) }, value, val_len, ic) {
                    return i32::try_from(off).unwrap_or(-1);
                }
            }
            -1
        }
        FIND_FROMEND => {
            let mut off = max_off;
            loop {
                // SAFETY: `off + val_len <= src_len`.
                if utf16_slice_eq(unsafe { src.add(off) }, value, val_len, ic) {
                    return i32::try_from(off).unwrap_or(-1);
                }
                if off == 0 {
                    break;
                }
                off -= 1;
            }
            -1
        }
        _ => -1,
    }
}

