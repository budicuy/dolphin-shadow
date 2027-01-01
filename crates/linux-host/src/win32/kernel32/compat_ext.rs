// Copyright (c) budicuy by dolphin developer 2026
//! Tambahan simbol `kernel32.dll` untuk kompatibilitas CRT Wine 10.0, audio, dan gamepad.

extern crate alloc;

use alloc::vec::Vec;
use portable_executable::VirtualAddress;

use super::stubs::k32_get_overlapped_result;
use super::{
    OverlappedLayout, k32_copy_file_w, k32_create_waitable_timer_w, k32_get_drive_type_w,
    k32_set_current_dir_w, set_last_error_code, win64_create_directory_w, win64_create_mutex_w,
    win64_get_module_file_name_a, win64_get_module_file_name_w, win64_write_file,
};

pub const KERNEL32_COMPAT_EXT_EXPORTS: &[&str] = &[
    "CancelWaitableTimer",
    "CompareStringOrdinal",
    "CopyFileA",
    "CreateDirectoryExW",
    "CreateHardLinkA",
    "CreateMutexExW",
    "CreateSymbolicLinkA",
    "CreateWaitableTimerExW",
    "DisableThreadProfiling",
    "EnableThreadProfiling",
    "GetDllDirectoryW",
    "GetDriveTypeA",
    "GetOverlappedResultEx",
    "GetPrivateProfileIntW",
    "GetProcessIoCounters",
    "GetProcessWorkingSetSizeEx",
    "GetStringTypeExA",
    "GetSystemTimeAdjustment",
    "GetSystemTimePreciseAsFileTime",
    "GetThreadErrorMode",
    "GetTimeZoneInformationForYear",
    "GetUserPreferredUILanguages",
    "GetWriteWatch",
    "IdnToAscii",
    "IdnToUnicode",
    "IsApiSetImplemented",
    "K32GetModuleBaseNameA",
    "K32GetModuleBaseNameW",
    "QueryMemoryResourceNotification",
    "QueryThreadProfiling",
    "QuirkIsEnabled",
    "ReadThreadProfilingData",
    "SetConsoleScreenBufferSize",
    "SetConsoleWindowInfo",
    "SetCriticalSectionSpinCount",
    "SetCurrentDirectoryA",
    "SetSystemTime",
    "SetThreadErrorMode",
    "VirtualLock",
    "VirtualUnlock",
    "WaitForThreadpoolWaitCallbacks",
    "WaitOnAddress",
    "WakeByAddressAll",
    "WakeByAddressSingle",
    "WerRegisterCustomMetadata",
    "WerUnregisterCustomMetadata",
    "WriteFileEx",
];

fn ansi_to_wide_nul(ptr: *const u8) -> Vec<u16> {
    if ptr.is_null() {
        return alloc::vec![0u16];
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < 4096 {
        // SAFETY: Buffer ANSI readable hingga NUL atau batas 4096.
        let b = unsafe { ptr.add(i).read() };
        out.push(u16::from(b));
        if b == 0 {
            return out;
        }
        i += 1;
    }
    out.push(0);
    out
}

extern "win64" fn k32_copy_file_a(src: *const u8, dst: *const u8, fail_if_exists: i32) -> i32 {
    if src.is_null() || dst.is_null() {
        set_last_error_code(87);
        return 0;
    }
    let s = ansi_to_wide_nul(src);
    let d = ansi_to_wide_nul(dst);
    k32_copy_file_w(s.as_ptr(), d.as_ptr(), fail_if_exists)
}

extern "win64" fn k32_set_current_directory_a(path: *const u8) -> i32 {
    if path.is_null() {
        set_last_error_code(87);
        return 0;
    }
    let w = ansi_to_wide_nul(path);
    k32_set_current_dir_w(w.as_ptr())
}

extern "win64" fn k32_create_directory_ex_w(
    _template: *const u16,
    new_dir: *const u16,
    sec: *mut u8,
) -> i32 {
    win64_create_directory_w(new_dir, sec)
}

extern "win64" fn k32_get_drive_type_a(root: *const u8) -> u32 {
    if root.is_null() {
        return k32_get_drive_type_w(core::ptr::null());
    }
    let w = ansi_to_wide_nul(root);
    k32_get_drive_type_w(w.as_ptr())
}

extern "win64" fn k32_create_mutex_ex_w(
    sec: *mut u8,
    name: *const u16,
    flags: u32,
    _access: u32,
) -> u64 {
    win64_create_mutex_w(sec, i32::from((flags & 1) != 0), name)
}

extern "win64" fn k32_create_waitable_timer_ex_w(
    sec: *mut u8,
    name: *const u16,
    flags: u32,
    _access: u32,
) -> u64 {
    k32_create_waitable_timer_w(sec, i32::from((flags & 1) != 0), name)
}

extern "win64" fn k32_cancel_waitable_timer(_handle: u64) -> i32 {
    1
}

extern "win64" fn k32_get_overlapped_result_ex(
    file: u64,
    overlapped: *const OverlappedLayout,
    transferred: *mut u32,
    timeout_ms: u32,
    _alertable: i32,
) -> i32 {
    k32_get_overlapped_result(file, overlapped, transferred, i32::from(timeout_ms != 0))
}

extern "win64" fn k32_write_file_ex(
    file: u64,
    buf: *const u8,
    n_bytes: u32,
    overlapped: *mut u8,
    completion: u64,
) -> i32 {
    let mut written = 0u32;
    let ok = win64_write_file(file, buf, n_bytes, &mut written, overlapped);
    if ok != 0 && completion != 0 && let Ok(addr) = usize::try_from(completion) {
        // SAFETY: Kontrak `LPOVERLAPPED_COMPLETION_ROUTINE` Win64: `(err, bytes, overlapped)`.
        let cb: extern "win64" fn(u32, u32, *mut u8) =
            unsafe { core::mem::transmute(core::ptr::with_exposed_provenance::<()>(addr)) };
        cb(0, written, overlapped);
    }
    ok
}

pub(crate) extern "win64" fn k32_get_module_base_name_a(
    _proc: u64,
    hmod: u64,
    out: *mut u8,
    cap: u32,
) -> u32 {
    if out.is_null() || cap == 0 {
        return 0;
    }
    let mut full = [0u8; 512];
    let n = usize::try_from(win64_get_module_file_name_a(hmod, full.as_mut_ptr(), 512)).unwrap_or(0);
    if n == 0 {
        return 0;
    }
    let slice = &full[..n.min(512)];
    let base = slice
        .iter()
        .rposition(|&b| b == b'\\' || b == b'/')
        .map_or(slice, |p| &slice[p + 1..]);
    let max_copy = usize::try_from(cap).unwrap_or(1).saturating_sub(1);
    let copy_len = base.len().min(max_copy);
    // SAFETY: `copy_len < cap` berada dalam buffer `out`.
    unsafe {
        core::ptr::copy_nonoverlapping(base.as_ptr(), out, copy_len);
        out.add(copy_len).write(0);
    }
    u32::try_from(copy_len).unwrap_or(0)
}

pub(crate) extern "win64" fn k32_get_module_base_name_w(
    _proc: u64,
    hmod: u64,
    out: *mut u16,
    cap: u32,
) -> u32 {
    if out.is_null() || cap == 0 {
        return 0;
    }
    let mut full = [0u16; 512];
    let n = usize::try_from(win64_get_module_file_name_w(hmod, full.as_mut_ptr(), 512)).unwrap_or(0);
    if n == 0 {
        return 0;
    }
    let slice = &full[..n.min(512)];
    let base = slice
        .iter()
        .rposition(|&u| u == u16::from(b'\\') || u == u16::from(b'/'))
        .map_or(slice, |p| &slice[p + 1..]);
    let max_copy = usize::try_from(cap).unwrap_or(1).saturating_sub(1);
    let copy_len = base.len().min(max_copy);
    // SAFETY: `copy_len < cap` berada dalam buffer `out`.
    unsafe {
        core::ptr::copy_nonoverlapping(base.as_ptr(), out, copy_len);
        out.add(copy_len).write_unaligned(0);
    }
    u32::try_from(copy_len).unwrap_or(0)
}

extern "win64" fn k32_get_system_time_adjustment(
    adj: *mut u32,
    inc: *mut u32,
    disabled: *mut i32,
) -> i32 {
    if !adj.is_null() {
        // SAFETY: `adj` non-null.
        unsafe { adj.write_unaligned(156_250) };
    }
    if !inc.is_null() {
        // SAFETY: `inc` non-null.
        unsafe { inc.write_unaligned(156_250) };
    }
    if !disabled.is_null() {
        // SAFETY: `disabled` non-null.
        unsafe { disabled.write_unaligned(1) };
    }
    1
}

extern "win64" fn k32_get_process_io_counters(_proc: u64, counters: *mut u8) -> i32 {
    if counters.is_null() {
        return 0;
    }
    // SAFETY: `IO_COUNTERS` berukuran 48 byte.
    unsafe { core::ptr::write_bytes(counters, 0, 48) };
    1
}

extern "win64" fn k32_get_private_profile_int_w(
    _app: *const u16,
    _key: *const u16,
    default: i32,
    _file: *const u16,
) -> u32 {
    default.cast_unsigned()
}

extern "win64" fn k32_get_string_type_ex_a(
    locale: u32,
    info_type: u32,
    src: *const u8,
    count: i32,
    char_type: *mut u16,
) -> i32 {
    super::compat_ansi::k32_get_string_type_a(locale, info_type, src, count, char_type)
}

extern "win64" fn k32_ret_one() -> i32 {
    1
}

extern "win64" fn k32_ret_zero() -> u32 {
    0
}

extern "win64" fn k32_ret_void() {}

extern "win64" fn k32_fail_not_supported() -> i32 {
    set_last_error_code(50);
    0
}

extern "win64" fn k32_ret_err_not_supported() -> u32 {
    50 // ERROR_NOT_SUPPORTED
}

extern "win64" fn k32_get_dll_directory_w(buf_len: u32, buf: *mut u16) -> u32 {
    if !buf.is_null() && buf_len > 0 {
        // SAFETY: `buf` non-null berkapasitas minimal 1 unit UTF-16.
        unsafe { buf.write_unaligned(0) };
    }
    0
}

extern "win64" fn k32_get_process_working_set_size_ex(
    _hproc: u64,
    min_ws: *mut usize,
    max_ws: *mut usize,
    flags: *mut u32,
) -> i32 {
    if !min_ws.is_null() {
        // SAFETY: `min_ws` non-null.
        unsafe { min_ws.write_unaligned(4 * 1024 * 1024) };
    }
    if !max_ws.is_null() {
        // SAFETY: `max_ws` non-null.
        unsafe { max_ws.write_unaligned(1024 * 1024 * 1024) };
    }
    if !flags.is_null() {
        // SAFETY: `flags` non-null.
        unsafe { flags.write_unaligned(0) };
    }
    1
}

extern "win64" fn k32_get_time_zone_info_for_year(
    _year: u16,
    _dtzi: *const u8,
    tzi: *mut u8,
) -> i32 {
    if tzi.is_null() {
        return 0;
    }
    // SAFETY: `TIME_ZONE_INFORMATION` berukuran 172 byte (UTC default).
    unsafe { core::ptr::write_bytes(tzi, 0, 172) };
    1
}

extern "win64" fn k32_query_memory_resource_notification(_handle: u64, state: *mut i32) -> i32 {
    if !state.is_null() {
        // SAFETY: `state` non-null.
        unsafe { state.write_unaligned(0) };
    }
    1
}

pub(crate) fn resolve_kernel32_compat_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CopyFileA" => (k32_copy_file_a as *const ()).addr(),
        "SetCurrentDirectoryA" => (k32_set_current_directory_a as *const ()).addr(),
        "CreateDirectoryExW" => (k32_create_directory_ex_w as *const ()).addr(),
        "CreateHardLinkA" | "CreateSymbolicLinkA" => (k32_fail_not_supported as *const ()).addr(),
        "GetDriveTypeA" => (k32_get_drive_type_a as *const ()).addr(),
        "CreateMutexExW" => (k32_create_mutex_ex_w as *const ()).addr(),
        "CreateWaitableTimerExW" => (k32_create_waitable_timer_ex_w as *const ()).addr(),
        "CancelWaitableTimer" => (k32_cancel_waitable_timer as *const ()).addr(),
        "GetOverlappedResultEx" => (k32_get_overlapped_result_ex as *const ()).addr(),
        "WriteFileEx" => (k32_write_file_ex as *const ()).addr(),
        "K32GetModuleBaseNameA" => (k32_get_module_base_name_a as *const ()).addr(),
        "K32GetModuleBaseNameW" => (k32_get_module_base_name_w as *const ()).addr(),
        "IdnToAscii" | "IdnToUnicode" => {
            (crate::win32::misc::os_support::normaliz_idn_copy as *const ()).addr()
        }
        "GetSystemTimeAdjustment" => (k32_get_system_time_adjustment as *const ()).addr(),
        "GetProcessIoCounters" => (k32_get_process_io_counters as *const ()).addr(),
        "GetProcessWorkingSetSizeEx" => (k32_get_process_working_set_size_ex as *const ()).addr(),
        "GetDllDirectoryW" => (k32_get_dll_directory_w as *const ()).addr(),
        "GetTimeZoneInformationForYear" => (k32_get_time_zone_info_for_year as *const ()).addr(),
        "QueryMemoryResourceNotification" => (k32_query_memory_resource_notification as *const ()).addr(),
        "GetPrivateProfileIntW" => (k32_get_private_profile_int_w as *const ()).addr(),
        "GetStringTypeExA" => (k32_get_string_type_ex_a as *const ()).addr(),
        "EnableThreadProfiling"
        | "DisableThreadProfiling"
        | "QueryThreadProfiling"
        | "ReadThreadProfilingData" => (k32_ret_err_not_supported as *const ()).addr(),
        "VirtualLock"
        | "SetSystemTime"
        | "IsApiSetImplemented"
        | "SetConsoleScreenBufferSize"
        | "SetConsoleWindowInfo" => (k32_ret_one as *const ()).addr(),
        "GetThreadErrorMode" | "QuirkIsEnabled" | "GetWriteWatch" | "WerRegisterCustomMetadata"
        | "WerUnregisterCustomMetadata" => (k32_ret_zero as *const ()).addr(),
        "WaitForThreadpoolWaitCallbacks" => (k32_ret_void as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
