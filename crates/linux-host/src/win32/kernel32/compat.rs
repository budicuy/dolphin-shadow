// Copyright (c) budicuy by dolphin developer 2026
//! Kompatibilitas tambahan `kernel32.dll` untuk runtime browser dan aplikasi multi-proses.

use super::*;
use portable_executable::VirtualAddress;
use crate::platform::syscall::sys_clock_gettime_monotonic_ns;
use crate::define_traced_stub;
use crate::win32::msvcrt::msvcrt_abort;
use crate::runtime::traced_stub::{StubReturnKind, log_traced_stub_once};

pub(super) const CURRENT_PROCESS_PSEUDO_HANDLE: u64 = u64::MAX;

// --- Implementasi hot-path `kernel32.dll` ---

pub(super) extern "win64" fn k32_lstrcmp_w(lhs: *const u16, rhs: *const u16) -> i32 {
    if lhs == rhs {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    let mut idx = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE dijamin berakhir `0u16`.
        let (a, b) = unsafe { (lhs.add(idx).read_unaligned(), rhs.add(idx).read_unaligned()) };
        if a != b || a == 0 {
            return i32::from(a) - i32::from(b);
        }
        idx = idx.saturating_add(1);
    }
}

pub(super) extern "win64" fn k32_check_remote_debugger_present(_process: u64, present: *mut i32) -> i32 {
    if present.is_null() {
        return 0;
    }
    // SAFETY: `present` non-null dan writable 4 byte.
    unsafe { present.write(0) };
    1
}

pub(super) extern "win64" fn k32_global_size(hmem: u64) -> u64 {
    if hmem == 0 {
        return 0;
    }
    let sz = crate::win32::kernel32::win64_heap_size(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0,
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(hmem).unwrap_or(0)),
    );
    if sz == u64::MAX { 0 } else { sz }
}

pub(super) extern "win64" fn k32_heap_lock(_heap: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_heap_unlock(_heap: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_system_default_lcid() -> u32 {
    0x0409
}

pub(super) extern "win64" fn k32_get_user_default_lang_id() -> u16 {
    0x0409
}

pub(super) extern "win64" fn k32_get_user_default_ui_language() -> u16 {
    0x0409
}

pub(super) extern "win64" fn k32_locale_name_to_lcid(_name: *const u16, _flags: u32) -> u32 {
    0x0409
}

pub(super) fn write_en_us_w(out: *mut u16, cap: i32) -> i32 {
    let text: [u16; 6] = [b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into(), 0];
    if out.is_null() || cap == 0 {
        return 6;
    }
    if cap < 6 {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `out` non-null dan writable minimal 6 unit `u16`.
    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), out, 6) };
    6
}

pub(super) extern "win64" fn k32_lcid_to_locale_name(_lcid: u32, out: *mut u16, cap: i32, _flags: u32) -> i32 {
    write_en_us_w(out, cap)
}

pub(super) extern "win64" fn k32_resolve_locale_name(_src: *const u16, out: *mut u16, cap: i32) -> i32 {
    write_en_us_w(out, cap)
}

pub(super) extern "win64" fn k32_query_unbiased_interrupt_time(out: *mut u64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let ns = sys_clock_gettime_monotonic_ns().unwrap_or(100);
    // 1 tick = 100 ns sesuai kontrak Windows `QueryUnbiasedInterruptTime`.
    let ticks = (ns / 100).max(1);
    // SAFETY: `out` non-null dan writable 8 byte.
    unsafe { out.write(ticks) };
    1
}

pub(super) extern "win64" fn k32_local_file_time_to_file_time(local_ft: *const u64, utc_ft: *mut u64) -> i32 {
    if local_ft.is_null() || utc_ft.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `FILETIME` non-null dan valid 8 byte.
    unsafe { utc_ft.write(local_ft.read_unaligned()) };
    1
}

pub(super) extern "win64" fn k32_get_priority_class(_process: u64) -> u32 {
    0x0000_0020 // NORMAL_PRIORITY_CLASS
}

pub(super) extern "win64" fn k32_set_priority_class(_process: u64, _priority: u32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_process_handle_count(_process: u64, count_out: *mut u32) -> i32 {
    if count_out.is_null() {
        return 0;
    }
    // SAFETY: `count_out` non-null dan writable 4 byte.
    unsafe { count_out.write(16) };
    1
}

pub(super) extern "win64" fn k32_get_process_heaps(num_heaps: u32, heaps_out: *mut u64) -> u32 {
    if num_heaps > 0 && !heaps_out.is_null() {
        // SAFETY: `heaps_out` writable minimal 1 elemen `u64`.
        unsafe { heaps_out.write(windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0) };
    }
    1
}

pub(super) extern "win64" fn k32_get_thread_priority_boost(_thread: u64, disable_out: *mut i32) -> i32 {
    if disable_out.is_null() {
        return 0;
    }
    // SAFETY: `disable_out` non-null dan writable 4 byte.
    unsafe { disable_out.write(0) };
    1
}

pub(super) extern "win64" fn k32_set_thread_priority_boost(_thread: u64, _disable: i32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_thread_group_affinity(_thread: u64, affinity_out: *mut u8) -> i32 {
    if affinity_out.is_null() {
        return 0;
    }
    // SAFETY: `GROUP_AFFINITY` berukuran 16 byte (`Mask` 8 byte, `Group` 2 byte, `Reserved` 6 byte).
    unsafe {
        core::ptr::write_bytes(affinity_out, 0, 16);
        core::ptr::write_unaligned(affinity_out.cast::<u64>(), 1);
    }
    1
}

pub(super) extern "win64" fn k32_free_console() -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_computer_name_ex_a(_kind: u32, buf: *mut u8, size_ptr: *mut u32) -> i32 {
    let name = b"WORKSTATION";
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` non-null dan valid 4 byte.
    let cap = unsafe { size_ptr.read() };
    let needed = u32::try_from(name.len()).unwrap_or(0);
    if buf.is_null() || cap <= needed {
        // SAFETY: Menulis kapasitas dibutuhkan termasuk NUL.
        unsafe { size_ptr.write(needed.saturating_add(1)) };
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `buf` writable minimal `name.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), buf, name.len());
        buf.add(name.len()).write(0);
        size_ptr.write(needed);
    }
    1
}

pub(super) extern "win64" fn k32_remove_directory_a(_path: *const u8) -> i32 {
    set_last_error_code(ERROR_CALL_NOT_IMPLEMENTED);
    0
}

pub(super) extern "win64" fn k32_virtual_alloc_ex(
    process: u64,
    address: *mut u8,
    size: u64,
    alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    if process != CURRENT_PROCESS_PSEUDO_HANDLE {
        set_last_error_code(ERROR_ACCESS_DENIED);
        return core::ptr::null_mut();
    }
    win64_virtual_alloc(address, size, alloc_type, protect)
}

pub(super) extern "win64" fn k32_virtual_free_ex(
    process: u64,
    address: *mut u8,
    size: u64,
    free_type: u32,
) -> i32 {
    if process != CURRENT_PROCESS_PSEUDO_HANDLE {
        set_last_error_code(ERROR_ACCESS_DENIED);
        return 0;
    }
    win64_virtual_free(address, size, free_type)
}

pub(super) extern "win64" fn k32_write_process_memory(
    process: u64,
    base_address: *mut u8,
    buffer: *const u8,
    size: u64,
    written_out: *mut u64,
) -> i32 {
    if process != CURRENT_PROCESS_PSEUDO_HANDLE {
        set_last_error_code(ERROR_ACCESS_DENIED);
        return 0;
    }
    if base_address.is_null() || buffer.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Ok(len_i) = isize::try_from(size) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Ok(len) = usize::try_from(len_i) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if len > 0 {
        // SAFETY: Pemanggil `WriteProcessMemory` pada pseudo-handle aktif menjamin rentang valid.
        unsafe { core::ptr::copy(buffer, base_address, len) };
    }
    if !written_out.is_null() {
        // SAFETY: `written_out` non-null dan writable 8 byte.
        unsafe { written_out.write(size) };
    }
    1
}

pub(super) extern "win64" fn k32_raise_fail_fast_exception(
    _record: *const u8,
    _context: *const u8,
    _flags: u32,
) -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("kernel32.dll", "RaiseFailFastException", 0, &SEEN);
    msvcrt_abort()
}


use crate::ipc::named_pipe::{
    k32_cancel_io_ex, k32_connect_named_pipe, k32_create_named_pipe_a,
    k32_create_named_pipe_w, k32_disconnect_named_pipe, k32_set_named_pipe_handle_state,
};


// --- `kernel32.dll` (+78 bernama, +0 ordinal) ---
define_traced_stub!(k32_compat_002, "kernel32.dll", "ClearCommError", StubReturnKind::Zero);
define_traced_stub!(k32_compat_004, "kernel32.dll", "CreateHardLinkW", StubReturnKind::Zero);
define_traced_stub!(k32_compat_006, "kernel32.dll", "CreateMemoryResourceNotification", StubReturnKind::Zero);
define_traced_stub!(k32_compat_009, "kernel32.dll", "CreateRemoteThread", StubReturnKind::Zero);
define_traced_stub!(k32_compat_011, "kernel32.dll", "EnumSystemLocalesEx", StubReturnKind::Zero);
define_traced_stub!(k32_compat_012, "kernel32.dll", "EscapeCommFunction", StubReturnKind::Zero);
define_traced_stub!(k32_compat_013, "kernel32.dll", "FindCloseChangeNotification", StubReturnKind::Zero);
define_traced_stub!(k32_compat_014, "kernel32.dll", "FindFirstChangeNotificationW", StubReturnKind::Raw(INVALID_HANDLE_VALUE));
define_traced_stub!(k32_compat_015, "kernel32.dll", "FindFirstVolumeW", StubReturnKind::Zero);
define_traced_stub!(k32_compat_016, "kernel32.dll", "FindNextVolumeW", StubReturnKind::Zero);
define_traced_stub!(k32_compat_017, "kernel32.dll", "FindVolumeClose", StubReturnKind::Zero);
define_traced_stub!(k32_compat_018, "kernel32.dll", "FoldStringW", StubReturnKind::Zero);
define_traced_stub!(k32_compat_019, "kernel32.dll", "GetCommModemStatus", StubReturnKind::Zero);
define_traced_stub!(k32_compat_020, "kernel32.dll", "GetCommState", StubReturnKind::Zero);
define_traced_stub!(k32_compat_021, "kernel32.dll", "GetConsoleDisplayMode", StubReturnKind::Zero);
define_traced_stub!(k32_compat_022, "kernel32.dll", "GetCurrencyFormatEx", StubReturnKind::Zero);
define_traced_stub!(k32_compat_023, "kernel32.dll", "GetDateFormatEx", StubReturnKind::Zero);
extern "win64" fn k32_get_user_geo_id(geo_class: u32) -> i32 {
    let id = if geo_class == 16 { 244 } else { -1 }; // GEOCLASS_NATION -> US (244)
    trace_named_call("kernel32.dll", "GetUserGeoID", u64::try_from(id).unwrap_or(0));
    id
}

extern "win64" fn k32_get_geo_info_w(
    _location: i32,
    geo_type: u32,
    lp_geo_data: *mut u16,
    cch_data: i32,
    _lang_id: u16,
) -> i32 {
    let val = match geo_type {
        1 => "244",            // GEO_NATION
        4 => "US",             // GEO_ISO2
        5 => "USA",            // GEO_ISO3
        6 => "en-US",          // GEO_RFC1766
        7 => "0409",           // GEO_LCID
        8 | 9 => "United States", // GEO_FRIENDLYNAME | GEO_OFFICIALNAME
        12 => "840",           // GEO_ISO_UN_NUMBER
        _ => "US",
    };
    let needed = i32::try_from(val.len() + 1).unwrap_or(0);
    if cch_data == 0 || lp_geo_data.is_null() {
        trace_named_call("kernel32.dll", "GetGeoInfoW", u64::try_from(needed).unwrap_or(0));
        return needed;
    }
    if cch_data < needed {
        set_current_last_error(windows_runtime::Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        trace_named_call("kernel32.dll", "GetGeoInfoW", 0);
        return 0;
    }
    for (i, b) in val.bytes().enumerate() {
        // SAFETY: `lp_geo_data` writable sepanjang `cch_data >= needed`.
        unsafe { lp_geo_data.add(i).write_unaligned(u16::from(b)) };
    }
    // SAFETY: NUL terminator berada di dalam `needed`.
    unsafe { lp_geo_data.add(val.len()).write_unaligned(0) };
    trace_named_call("kernel32.dll", "GetGeoInfoW", u64::try_from(needed).unwrap_or(0));
    needed
}
define_traced_stub!(k32_compat_025, "kernel32.dll", "GetNumberFormatEx", StubReturnKind::Zero);
define_traced_stub!(k32_compat_026, "kernel32.dll", "GetShortPathNameW", StubReturnKind::Zero);
extern "win64" fn k32_get_preferred_ui_languages(
    flags: u32,
    pul_num_languages: *mut u32,
    pwsz_languages_buffer: *mut u16,
    pcch_languages_buffer: *mut u32,
) -> i32 {
    if pul_num_languages.is_null() || pcch_languages_buffer.is_null() {
        return 0;
    }
    // MUI_LANGUAGE_ID (0x4) -> "0409\0\0", default MUI_LANGUAGE_NAME (0x8) -> "en-US\0\0"
    let val: &[u8] = if (flags & 0x4) != 0 { b"0409" } else { b"en-US" };
    let needed = u32::try_from(val.len() + 2).unwrap_or(7);
    // SAFETY: Input pointer was null-checked and must be readable per Win32/CRT ABI contract.
    let cap = unsafe { pcch_languages_buffer.read_unaligned() };
    // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
    unsafe {
        pul_num_languages.write_unaligned(1);
        pcch_languages_buffer.write_unaligned(needed);
    }
    if pwsz_languages_buffer.is_null() || cap == 0 {
        return 1;
    }
    if cap < needed {
        set_current_last_error(windows_runtime::Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        return 0;
    }
    for (i, &b) in val.iter().enumerate() {
        // SAFETY: Output pointer was null-checked and must be writable per Win32/CRT ABI contract.
        unsafe { pwsz_languages_buffer.add(i).write_unaligned(u16::from(b)) };
    }
    // SAFETY: Caller guarantees pointer validity, alignment, and lifetime per Win32 ABI contract.
    unsafe {
        pwsz_languages_buffer.add(val.len()).write_unaligned(0);
        pwsz_languages_buffer.add(val.len() + 1).write_unaligned(0);
    }
    1
}
define_traced_stub!(k32_compat_028, "kernel32.dll", "GetTimeFormatEx", StubReturnKind::Zero);
// GetUserGeoID implemented above as k32_get_user_geo_id
define_traced_stub!(k32_compat_030, "kernel32.dll", "GetVolumeNameForVolumeMountPointW", StubReturnKind::Zero);
define_traced_stub!(k32_compat_031, "kernel32.dll", "GetVolumePathNamesForVolumeNameW", StubReturnKind::Zero);
define_traced_stub!(k32_compat_032, "kernel32.dll", "HeapWalk", StubReturnKind::Zero);
define_traced_stub!(k32_compat_033, "kernel32.dll", "K32EmptyWorkingSet", StubReturnKind::Zero);
define_traced_stub!(k32_compat_034, "kernel32.dll", "K32GetPerformanceInfo", StubReturnKind::Zero);
define_traced_stub!(k32_compat_035, "kernel32.dll", "K32QueryWorkingSetEx", StubReturnKind::Zero);
define_traced_stub!(k32_compat_037, "kernel32.dll", "PowerClearRequest", StubReturnKind::Zero);
define_traced_stub!(k32_compat_038, "kernel32.dll", "PowerCreateRequest", StubReturnKind::Zero);
define_traced_stub!(k32_compat_039, "kernel32.dll", "PowerSetRequest", StubReturnKind::Zero);
define_traced_stub!(k32_compat_040, "kernel32.dll", "PurgeComm", StubReturnKind::Zero);
define_traced_stub!(k32_compat_042, "kernel32.dll", "SetCommState", StubReturnKind::Zero);
define_traced_stub!(k32_compat_043, "kernel32.dll", "SetCommTimeouts", StubReturnKind::Zero);
define_traced_stub!(k32_compat_046, "kernel32.dll", "SetProcessShutdownParameters", StubReturnKind::Zero);
define_traced_stub!(k32_compat_048, "kernel32.dll", "TransactNamedPipe", StubReturnKind::Zero);
define_traced_stub!(k32_compat_049, "kernel32.dll", "Wow64GetThreadContext", StubReturnKind::Zero);

/// resolve_kernel32_compat_symbol - Resolver perluasan `kernel32.dll` kompatibilitas.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan kompatibilitas.
///
/// # Context
/// Dipanggil dari fallback resolver `kernel32.dll`.
/// k32_get_current_package_id - Melaporkan bahwa proses berjalan sebagai desktop Win32 non-MSIX.
///
/// # Parameters
/// - `buffer_len`: Pointer ukuran buffer keluaran (diisi `0` bila non-null).
/// - `_buffer`: Buffer keluaran yang tidak ditulis karena tidak ada paket MSIX.
///
/// # Returns
/// `APPMODEL_ERROR_NO_PACKAGE` (`15700`).
pub(super) extern "win64" fn k32_get_current_package_id(buffer_len: *mut u32, _buffer: *mut u8) -> i32 {
    const APPMODEL_ERROR_NO_PACKAGE: i32 = 15_700;
    if !buffer_len.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `buffer_len` writable 4 byte bila non-null.
        unsafe { buffer_len.write(0) };
    }
    trace_named_call(
        "kernel32.dll",
        "GetCurrentPackageId",
        u64::try_from(APPMODEL_ERROR_NO_PACKAGE).unwrap_or(0),
    );
    APPMODEL_ERROR_NO_PACKAGE
}

/// k32_is_valid_locale_name - Memvalidasi string nama lokal UTF-16LE berformat BCP-47 dasar.
///
/// # Parameters
/// - `locale_name`: Pointer string UTF-16LE berakhiran NUL.
///
/// # Returns
/// `1` jika non-kosong, panjang <= 85 karakter, dan hanya berisi `[A-Za-z0-9-]`; selain itu `0`.
pub(super) extern "win64" fn k32_is_valid_locale_name(locale_name: *const u16) -> i32 {
    const LOCALE_NAME_MAX_LENGTH: usize = 85;
    if locale_name.is_null() {
        trace_named_call("kernel32.dll", "IsValidLocaleName", 0);
        return 0;
    }
    let mut len = 0usize;
    let mut valid = true;
    loop {
        if len > LOCALE_NAME_MAX_LENGTH {
            valid = false;
            break;
        }
        // SAFETY: String UTF-16LE dibatasi NUL atau maksimum `LOCALE_NAME_MAX_LENGTH + 1` unit.
        let unit = unsafe { locale_name.add(len).read() };
        if unit == 0 {
            break;
        }
        let is_ascii_bcp47 = unit <= 0x7F
            && (u8::try_from(unit).is_ok_and(|b| b.is_ascii_alphanumeric() || b == b'-'));
        if !is_ascii_bcp47 {
            valid = false;
            break;
        }
        len = len.saturating_add(1);
    }
    let ret = i32::from(valid && len > 0);
    trace_named_call("kernel32.dll", "IsValidLocaleName", u64::from(valid && len > 0));
    ret
}

/// k32_is_wow64_process2 - Melaporkan arsitektur proses native AMD64 (bukan WOW64).
///
/// # Parameters
/// - `_process`: Handle proses target.
/// - `process_machine`: Pointer keluaran `IMAGE_FILE_MACHINE_*` (`0` = `UNKNOWN`/native).
/// - `native_machine`: Pointer keluaran arsitektur host (`0x8664` = `AMD64`).
///
/// # Returns
/// `1` bila kedua pointer valid, selain itu `0` dengan `ERROR_INVALID_PARAMETER`.
pub(super) extern "win64" fn k32_is_wow64_process2(
    _process: u64,
    process_machine: *mut u16,
    native_machine: *mut u16,
) -> i32 {
    const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0;
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    if process_machine.is_null() || native_machine.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "IsWow64Process2", 0);
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin kedua pointer non-null writable 2 byte.
    unsafe {
        process_machine.write(IMAGE_FILE_MACHINE_UNKNOWN);
        native_machine.write(IMAGE_FILE_MACHINE_AMD64);
    }
    trace_named_call("kernel32.dll", "IsWow64Process2", 1);
    1
}

/// k32_get_process_mitigation_policy - Mengembalikan struct policy mitigasi ter-nol (non-aktif).
///
/// # Parameters
/// - `_process`: Handle proses target.
/// - `policy`: ID `PROCESS_MITIGATION_POLICY` (`0..=15`).
/// - `buffer`: Buffer keluaran struct policy.
/// - `length`: Panjang buffer dalam byte (`1..=64`).
///
/// # Returns
/// `1` saat parameter valid dan buffer di-nolkan; selain itu `0` dengan `ERROR_INVALID_PARAMETER`.
pub(super) extern "win64" fn k32_get_process_mitigation_policy(
    _process: u64,
    policy: i32,
    buffer: *mut u8,
    length: usize,
) -> i32 {
    if buffer.is_null() || length == 0 || length > 64 || !(0..=15).contains(&policy) {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "GetProcessMitigationPolicy", 0);
        return 0;
    }
    // SAFETY: `buffer` non-null dan pemanggil menjamin ruang tulis `length` byte (<= 64).
    unsafe { core::ptr::write_bytes(buffer, 0, length) };
    trace_named_call("kernel32.dll", "GetProcessMitigationPolicy", 1);
    1
}

/// k32_rtl_capture_stack_back_trace - Mengembalikan `0` frame secara aman tanpa unwinding tak tervalidasi.
pub(super) extern "win64" fn k32_rtl_capture_stack_back_trace(
    _frames_to_skip: u32,
    _frames_to_capture: u32,
    _back_trace: *mut u64,
    back_trace_hash: *mut u32,
) -> u16 {
    if !back_trace_hash.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `back_trace_hash` writable 4 byte bila non-null.
        unsafe { back_trace_hash.write(0) };
    }
    trace_named_call("kernel32.dll", "RtlCaptureStackBackTrace", 0);
    0
}

/// k32_app_policy_get_process_termination_method - Mengembalikan kebijakan terminasi `ExitProcess`.
pub(super) extern "win64" fn k32_app_policy_get_process_termination_method(
    _token: u64,
    policy_out: *mut u32,
) -> i32 {
    if policy_out.is_null() {
        trace_named_call(
            "kernel32.dll",
            "AppPolicyGetProcessTerminationMethod",
            u64::from(ERROR_INVALID_PARAMETER),
        );
        return i32::try_from(ERROR_INVALID_PARAMETER).unwrap_or(87);
    }
    // SAFETY: Pemanggil Win64 menjamin `policy_out` non-null writable 4 byte.
    unsafe { policy_out.write(0) };
    trace_named_call("kernel32.dll", "AppPolicyGetProcessTerminationMethod", 0);
    0
}

/// k32_app_policy_get_thread_initialization_type - Mengembalikan `AppPolicyThreadInitializationType_None` (`0`).
pub(super) extern "win64" fn k32_app_policy_get_thread_initialization_type(
    _token: u64,
    policy_out: *mut u32,
) -> i32 {
    if policy_out.is_null() {
        trace_named_call(
            "kernel32.dll",
            "AppPolicyGetThreadInitializationType",
            u64::from(ERROR_INVALID_PARAMETER),
        );
        return i32::try_from(ERROR_INVALID_PARAMETER).unwrap_or(87);
    }
    // SAFETY: Pemanggil Win64 menjamin `policy_out` non-null writable 4 byte.
    unsafe { policy_out.write(0) };
    trace_named_call("kernel32.dll", "AppPolicyGetThreadInitializationType", 0);
    0
}

pub fn resolve_kernel32_compat_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AppPolicyGetProcessTerminationMethod" => {
            (k32_app_policy_get_process_termination_method as *const ()).addr()
        }
        "AppPolicyGetThreadInitializationType" => {
            (k32_app_policy_get_thread_initialization_type as *const ()).addr()
        }
        "AssignProcessToJobObject" => (crate::runtime::job_object::k32_assign_process_to_job_object as *const ()).addr(),
        "CancelIoEx" => (k32_cancel_io_ex as *const ()).addr(),
        "CheckRemoteDebuggerPresent" => (k32_check_remote_debugger_present as *const ()).addr(),
        "ClearCommError" => (k32_compat_002 as *const ()).addr(),
        "ConnectNamedPipe" => (k32_connect_named_pipe as *const ()).addr(),
        "CreateHardLinkW" => (k32_compat_004 as *const ()).addr(),
        "CreateJobObjectW" => (crate::runtime::job_object::k32_create_job_object_w as *const ()).addr(),
        "CreateMemoryResourceNotification" => (k32_compat_006 as *const ()).addr(),
        "CreateNamedPipeA" => (k32_create_named_pipe_a as *const ()).addr(),
        "CreateNamedPipeW" => (k32_create_named_pipe_w as *const ()).addr(),
        "CreateRemoteThread" => (k32_compat_009 as *const ()).addr(),
        "DisconnectNamedPipe" => (k32_disconnect_named_pipe as *const ()).addr(),
        "EnumSystemLocalesEx" => (k32_compat_011 as *const ()).addr(),
        "EscapeCommFunction" => (k32_compat_012 as *const ()).addr(),
        "FindCloseChangeNotification" => (k32_compat_013 as *const ()).addr(),
        "FindFirstChangeNotificationW" => (k32_compat_014 as *const ()).addr(),
        "FindFirstVolumeW" => (k32_compat_015 as *const ()).addr(),
        "FindNextVolumeW" => (k32_compat_016 as *const ()).addr(),
        "FindVolumeClose" => (k32_compat_017 as *const ()).addr(),
        "FoldStringW" => (k32_compat_018 as *const ()).addr(),
        "FreeConsole" => (k32_free_console as *const ()).addr(),
        "GetCommModemStatus" => (k32_compat_019 as *const ()).addr(),
        "GetCommState" => (k32_compat_020 as *const ()).addr(),
        "GetComputerNameExA" => (k32_get_computer_name_ex_a as *const ()).addr(),
        "GetConsoleDisplayMode" => (k32_compat_021 as *const ()).addr(),
        "GetCurrencyFormatEx" => (k32_compat_022 as *const ()).addr(),
        "GetCurrentPackageId" => (k32_get_current_package_id as *const ()).addr(),
        "GetDateFormatEx" => (k32_compat_023 as *const ()).addr(),
        "GetGeoInfoW" => (k32_get_geo_info_w as *const ()).addr(),
        "GetNumberFormatEx" => (k32_compat_025 as *const ()).addr(),
        "GetPriorityClass" => (k32_get_priority_class as *const ()).addr(),
        "GetProcessHandleCount" => (k32_get_process_handle_count as *const ()).addr(),
        "GetProcessHeaps" => (k32_get_process_heaps as *const ()).addr(),
        "GetProcessMitigationPolicy" => (k32_get_process_mitigation_policy as *const ()).addr(),
        "GetShortPathNameW" => (k32_compat_026 as *const ()).addr(),
        "GetSystemDefaultLCID" => (k32_get_system_default_lcid as *const ()).addr(),
        "GetThreadGroupAffinity" => (k32_get_thread_group_affinity as *const ()).addr(),
        "GetThreadPreferredUILanguages" | "GetUserPreferredUILanguages" | "GetSystemPreferredUILanguages" => {
            (k32_get_preferred_ui_languages as *const ()).addr()
        }
        "GetThreadPriorityBoost" => (k32_get_thread_priority_boost as *const ()).addr(),
        "GetTimeFormatEx" => (k32_compat_028 as *const ()).addr(),
        "GetUserDefaultLangID" => (k32_get_user_default_lang_id as *const ()).addr(),
        "GetUserDefaultUILanguage" => (k32_get_user_default_ui_language as *const ()).addr(),
        "GetUserGeoID" => (k32_get_user_geo_id as *const ()).addr(),
        "GetVolumeNameForVolumeMountPointW" => (k32_compat_030 as *const ()).addr(),
        "GetVolumePathNamesForVolumeNameW" => (k32_compat_031 as *const ()).addr(),
        "GlobalSize" => (k32_global_size as *const ()).addr(),
        "HeapLock" => (k32_heap_lock as *const ()).addr(),
        "HeapUnlock" => (k32_heap_unlock as *const ()).addr(),
        "HeapWalk" => (k32_compat_032 as *const ()).addr(),
        "IsProcessInJob" => (crate::runtime::job_object::k32_is_process_in_job as *const ()).addr(),
        "IsValidLocaleName" => (k32_is_valid_locale_name as *const ()).addr(),
        "IsWow64Process2" => (k32_is_wow64_process2 as *const ()).addr(),
        "K32EmptyWorkingSet" => (k32_compat_033 as *const ()).addr(),
        "K32GetPerformanceInfo" => (k32_compat_034 as *const ()).addr(),
        "K32QueryWorkingSetEx" => (k32_compat_035 as *const ()).addr(),
        "LCIDToLocaleName" => (k32_lcid_to_locale_name as *const ()).addr(),
        "LocalFileTimeToFileTime" => (k32_local_file_time_to_file_time as *const ()).addr(),
        "LocaleNameToLCID" => (k32_locale_name_to_lcid as *const ()).addr(),
        "OpenFileMappingA" => (crate::win32::kernel32::k32_open_file_mapping_a as *const ()).addr(),
        "PowerClearRequest" => (k32_compat_037 as *const ()).addr(),
        "PowerCreateRequest" => (k32_compat_038 as *const ()).addr(),
        "PowerSetRequest" => (k32_compat_039 as *const ()).addr(),
        "PurgeComm" => (k32_compat_040 as *const ()).addr(),
        "QueryInformationJobObject" => (crate::runtime::job_object::k32_query_information_job_object as *const ()).addr(),
        "QueryUnbiasedInterruptTime" => (k32_query_unbiased_interrupt_time as *const ()).addr(),
        "RaiseFailFastException" => (k32_raise_fail_fast_exception as *const ()).addr(),
        "RemoveDirectoryA" => (k32_remove_directory_a as *const ()).addr(),
        "ResolveLocaleName" => (k32_resolve_locale_name as *const ()).addr(),
        "RtlCaptureStackBackTrace" => (k32_rtl_capture_stack_back_trace as *const ()).addr(),
        "SetCommState" => (k32_compat_042 as *const ()).addr(),
        "SetCommTimeouts" => (k32_compat_043 as *const ()).addr(),
        "SetInformationJobObject" => (crate::runtime::job_object::k32_set_information_job_object as *const ()).addr(),
        "SetNamedPipeHandleState" => (k32_set_named_pipe_handle_state as *const ()).addr(),
        "SetPriorityClass" => (k32_set_priority_class as *const ()).addr(),
        "SetProcessShutdownParameters" => (k32_compat_046 as *const ()).addr(),
        "SetThreadPriorityBoost" => (k32_set_thread_priority_boost as *const ()).addr(),
        "TerminateJobObject" => (crate::runtime::job_object::k32_terminate_job_object as *const ()).addr(),
        "TransactNamedPipe" => (k32_compat_048 as *const ()).addr(),
        "VirtualAllocEx" => (k32_virtual_alloc_ex as *const ()).addr(),
        "VirtualFreeEx" => (k32_virtual_free_ex as *const ()).addr(),
        "Wow64GetThreadContext" => (k32_compat_049 as *const ()).addr(),
        "WriteProcessMemory" => (k32_write_process_memory as *const ()).addr(),
        "lstrcmpW" => (k32_lstrcmp_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
