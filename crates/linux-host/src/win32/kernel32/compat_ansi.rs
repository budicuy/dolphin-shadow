// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi kompatibilitas ANSI & enumerasi resource `kernel32.dll` untuk CRT/loader PE x64.

use windows_runtime::core::nt_types::Handle;

use super::{set_current_last_error, trace_named_call, win64_heap_alloc, win64_heap_free};

const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
const ERROR_INVALID_PARAMETER: u32 = 87;
const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;

fn cstr_len(ptr: *const u8) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < 4096 {
        // SAFETY: Pemanggil menyediakan string ANSI null-terminated.
        if unsafe { ptr.add(n).read_unaligned() } == 0 {
            break;
        }
        n += 1;
    }
    n
}

pub(super) extern "win64" fn k32_find_resource_ex_a(
    _module: u64,
    _res_type: *const u8,
    _res_name: *const u8,
    _lang: u16,
) -> u64 {
    set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
    trace_named_call("kernel32.dll", "FindResourceExA", 0);
    0
}

pub(super) extern "win64" fn k32_enum_resource_names_a(
    _module: u64,
    _res_type: *const u8,
    _enum_func: u64,
    _lparam: u64,
) -> i32 {
    set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
    trace_named_call("kernel32.dll", "EnumResourceNamesA", 0);
    0
}

pub(super) extern "win64" fn k32_enum_resource_languages_a(
    _module: u64,
    _res_type: *const u8,
    _res_name: *const u8,
    _enum_func: u64,
    _lparam: u64,
) -> i32 {
    set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
    trace_named_call("kernel32.dll", "EnumResourceLanguagesA", 0);
    0
}

pub(super) extern "win64" fn k32_enum_resource_languages_w(
    _module: u64,
    _res_type: *const u16,
    _res_name: *const u16,
    _enum_func: u64,
    _lparam: u64,
) -> i32 {
    set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
    trace_named_call("kernel32.dll", "EnumResourceLanguagesW", 0);
    0
}

pub(super) extern "win64" fn k32_enum_resource_types_a(
    _module: u64,
    _enum_func: u64,
    _lparam: u64,
) -> i32 {
    set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
    trace_named_call("kernel32.dll", "EnumResourceTypesA", 0);
    0
}

pub(super) extern "win64" fn k32_enum_resource_types_w(
    _module: u64,
    _enum_func: u64,
    _lparam: u64,
) -> i32 {
    set_current_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND);
    trace_named_call("kernel32.dll", "EnumResourceTypesW", 0);
    0
}

pub(crate) extern "win64" fn k32_lc_map_string_a(
    _locale: u32,
    flags: u32,
    src: *const u8,
    cch_src: i32,
    dst: *mut u8,
    cch_dst: i32,
) -> i32 {
    if src.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let n = if cch_src < 0 {
        cstr_len(src).saturating_add(1)
    } else {
        usize::try_from(cch_src).unwrap_or(0)
    };
    if dst.is_null() || cch_dst == 0 {
        return i32::try_from(n).unwrap_or(0);
    }
    let out_len = n.min(usize::try_from(cch_dst.max(0)).unwrap_or(0));
    let to_lower = (flags & 0x100) != 0;
    let to_upper = (flags & 0x200) != 0;
    for i in 0..out_len {
        // SAFETY: `i < out_len`.
        let b = unsafe { src.add(i).read_unaligned() };
        let mapped = if to_lower {
            b.to_ascii_lowercase()
        } else if to_upper {
            b.to_ascii_uppercase()
        } else {
            b
        };
        // SAFETY: `i < out_len <= cch_dst`.
        unsafe { dst.add(i).write_unaligned(mapped) };
    }
    i32::try_from(out_len).unwrap_or(0)
}

pub(super) extern "win64" fn k32_get_environment_strings_a() -> *mut u8 {
    let raw = win64_heap_alloc(Handle::PROCESS_HEAP_HANDLE.0, HEAP_ZERO_MEMORY, 2);
    if !raw.is_null() {
        // SAFETY: Dialokasikan 2 byte nol (`\0\0`).
        unsafe {
            raw.write_unaligned(0);
            raw.add(1).write_unaligned(0);
        }
    }
    raw
}

pub(super) extern "win64" fn k32_free_environment_strings_a(ptr: *mut u8) -> i32 {
    if !ptr.is_null() {
        // SAFETY: `ptr` berasal dari `GetEnvironmentStrings` (`win64_heap_alloc`).
        let _ = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr) };
    }
    1
}

pub(super) extern "win64" fn k32_get_string_type_a(
    _locale: u32,
    _info_type: u32,
    src: *const u8,
    cch_src: i32,
    char_type: *mut u16,
) -> i32 {
    if src.is_null() || char_type.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let n = if cch_src < 0 {
        cstr_len(src).saturating_add(1)
    } else {
        usize::try_from(cch_src).unwrap_or(0)
    };
    for i in 0..n {
        // SAFETY: `i < n`.
        let b = unsafe { src.add(i).read_unaligned() };
        let mut bits = 0u16;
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
        if b == b' ' {
            bits |= 0x0040;
        }
        if b.is_ascii_hexdigit() {
            bits |= 0x0080;
        }
        if b.is_ascii_alphabetic() {
            bits |= 0x0100;
        }
        // SAFETY: `char_type` memiliki minimal `n` elemen `u16`.
        unsafe { char_type.add(i).write_unaligned(bits) };
    }
    1
}

pub(super) extern "win64" fn k32_get_locale_info_a(
    _locale: u32,
    lc_type: u32,
    lp_lc_data: *mut u8,
    cch_data: i32,
) -> i32 {
    let val: &[u8] = match lc_type & 0x0000_FFFF {
        0x0001 => b"0409\0",      // LOCALE_ILANGUAGE
        0x0002 => b"English\0",   // LOCALE_SLANGUAGE
        0x000B => b"437\0",       // LOCALE_IDEFAULTCODEPAGE
        0x1004 => b"1252\0",      // LOCALE_IDEFAULTANSICODEPAGE
        0x000D => b"0\0",         // LOCALE_IMEASURE
        0x000E => b".\0",         // LOCALE_SDECIMAL
        0x000F => b",\0",         // LOCALE_STHOUSAND
        0x005C => b"en-US\0",     // LOCALE_SNAME
        0x0059 => b"en\0",        // LOCALE_SISO639LANGNAME
        0x005A => b"US\0",        // LOCALE_SISO3166CTRYNAME
        _ => b"en-US\0",
    };
    let needed = i32::try_from(val.len()).unwrap_or(0);
    if lp_lc_data.is_null() || cch_data == 0 {
        return needed;
    }
    if cch_data < needed {
        set_current_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    // SAFETY: `lp_lc_data` non-null dengan kapasitas >= `val.len()`.
    unsafe { core::ptr::copy_nonoverlapping(val.as_ptr(), lp_lc_data, val.len()) };
    needed
}

/// resolve_kernel32_compat_ansi_symbol - Resolver 11 simbol ANSI & resource `kernel32.dll`.
pub(super) fn resolve_kernel32_compat_ansi_symbol(name: &str) -> Option<usize> {
    let addr = match name {
        "FindResourceExA" => (k32_find_resource_ex_a as *const ()).addr(),
        "EnumResourceNamesA" => (k32_enum_resource_names_a as *const ()).addr(),
        "EnumResourceLanguagesA" => (k32_enum_resource_languages_a as *const ()).addr(),
        "EnumResourceLanguagesW" => (k32_enum_resource_languages_w as *const ()).addr(),
        "EnumResourceTypesA" => (k32_enum_resource_types_a as *const ()).addr(),
        "EnumResourceTypesW" => (k32_enum_resource_types_w as *const ()).addr(),
        "LCMapStringA" => (k32_lc_map_string_a as *const ()).addr(),
        "GetEnvironmentStrings" => (k32_get_environment_strings_a as *const ()).addr(),
        "FreeEnvironmentStringsA" => (k32_free_environment_strings_a as *const ()).addr(),
        "GetStringTypeA" => (k32_get_string_type_a as *const ()).addr(),
        "GetLocaleInfoA" => (k32_get_locale_info_a as *const ()).addr(),
        _ => return None,
    };
    Some(addr)
}
