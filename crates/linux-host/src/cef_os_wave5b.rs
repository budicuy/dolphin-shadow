// Copyright (c) budicuy by dolphin developer 2026
//! Perluasan 14 modul OS non-grafis Wave 5B kelompok Chromium/CEF (170 bernama + 5 ordinal).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::nt_types::Win32Error;
use windows_runtime::ntsync::{
    EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId, NtSyncWaitOutcome,
};

use crate::define_traced_stub;
use crate::msvcrt_api::msvcrt_abort;
use crate::ntsync_device::LinuxNtSyncDevice;
use crate::sync_primitives::FutexLock;
use crate::syscall::{FileDescriptor, sys_clock_gettime_monotonic_ns, sys_close};
use crate::traced_stub::{StubReturnKind, log_traced_stub_once};
use crate::win64_api::{
    OverlappedLayout, set_last_error_code, trace_named_call, win64_set_event, win64_virtual_alloc,
    win64_virtual_free, with_runtime,
};

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MMSYSERR_NOTSUPPORTED: u64 = 8;
const E_NOTIMPL: u32 = 0x8000_4001;
const SEC_E_UNSUPPORTED_FUNCTION: u32 = 0x8009_0302;
const HIDP_STATUS_NOT_IMPLEMENTED: u32 = 0xC011_0001;
const CURRENT_PROCESS_PSEUDO_HANDLE: u64 = u64::MAX;

// --- Implementasi hot-path `kernel32.dll` ---

extern "win64" fn k32_lstrcmp_w(lhs: *const u16, rhs: *const u16) -> i32 {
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

extern "win64" fn k32_check_remote_debugger_present(_process: u64, present: *mut i32) -> i32 {
    if present.is_null() {
        return 0;
    }
    // SAFETY: `present` non-null dan writable 4 byte.
    unsafe { present.write(0) };
    1
}

extern "win64" fn k32_is_process_in_job(_process: u64, _job: u64, result: *mut i32) -> i32 {
    if result.is_null() {
        return 0;
    }
    // SAFETY: `result` non-null dan writable 4 byte.
    unsafe { result.write(0) };
    1
}

extern "win64" fn k32_global_size(hmem: u64) -> u64 {
    if hmem == 0 {
        return 0;
    }
    let sz = crate::win64_api::win64_heap_size(
        windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0,
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(hmem).unwrap_or(0)),
    );
    if sz == u64::MAX { 0 } else { sz }
}

extern "win64" fn k32_heap_lock(_heap: u64) -> i32 {
    1
}

extern "win64" fn k32_heap_unlock(_heap: u64) -> i32 {
    1
}

extern "win64" fn k32_get_system_default_lcid() -> u32 {
    0x0409
}

extern "win64" fn k32_get_user_default_lang_id() -> u16 {
    0x0409
}

extern "win64" fn k32_get_user_default_ui_language() -> u16 {
    0x0409
}

extern "win64" fn k32_locale_name_to_lcid(_name: *const u16, _flags: u32) -> u32 {
    0x0409
}

fn write_en_us_w(out: *mut u16, cap: i32) -> i32 {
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

extern "win64" fn k32_lcid_to_locale_name(_lcid: u32, out: *mut u16, cap: i32, _flags: u32) -> i32 {
    write_en_us_w(out, cap)
}

extern "win64" fn k32_resolve_locale_name(_src: *const u16, out: *mut u16, cap: i32) -> i32 {
    write_en_us_w(out, cap)
}

extern "win64" fn k32_query_unbiased_interrupt_time(out: *mut u64) -> i32 {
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

extern "win64" fn k32_local_file_time_to_file_time(local_ft: *const u64, utc_ft: *mut u64) -> i32 {
    if local_ft.is_null() || utc_ft.is_null() {
        return 0;
    }
    // SAFETY: Kedua pointer `FILETIME` non-null dan valid 8 byte.
    unsafe { utc_ft.write(local_ft.read_unaligned()) };
    1
}

extern "win64" fn k32_get_priority_class(_process: u64) -> u32 {
    0x0000_0020 // NORMAL_PRIORITY_CLASS
}

extern "win64" fn k32_set_priority_class(_process: u64, _priority: u32) -> i32 {
    1
}

extern "win64" fn k32_get_process_handle_count(_process: u64, count_out: *mut u32) -> i32 {
    if count_out.is_null() {
        return 0;
    }
    // SAFETY: `count_out` non-null dan writable 4 byte.
    unsafe { count_out.write(16) };
    1
}

extern "win64" fn k32_get_process_heaps(num_heaps: u32, heaps_out: *mut u64) -> u32 {
    if num_heaps > 0 && !heaps_out.is_null() {
        // SAFETY: `heaps_out` writable minimal 1 elemen `u64`.
        unsafe { heaps_out.write(windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0) };
    }
    1
}

extern "win64" fn k32_get_thread_priority_boost(_thread: u64, disable_out: *mut i32) -> i32 {
    if disable_out.is_null() {
        return 0;
    }
    // SAFETY: `disable_out` non-null dan writable 4 byte.
    unsafe { disable_out.write(0) };
    1
}

extern "win64" fn k32_set_thread_priority_boost(_thread: u64, _disable: i32) -> i32 {
    1
}

extern "win64" fn k32_get_thread_group_affinity(_thread: u64, affinity_out: *mut u8) -> i32 {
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

extern "win64" fn k32_free_console() -> i32 {
    1
}

extern "win64" fn k32_get_computer_name_ex_a(_kind: u32, buf: *mut u8, size_ptr: *mut u32) -> i32 {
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

extern "win64" fn k32_remove_directory_a(_path: *const u8) -> i32 {
    set_last_error_code(ERROR_CALL_NOT_IMPLEMENTED);
    0
}

extern "win64" fn k32_virtual_alloc_ex(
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

extern "win64" fn k32_virtual_free_ex(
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

extern "win64" fn k32_write_process_memory(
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

extern "win64" fn k32_raise_fail_fast_exception(
    _record: *const u8,
    _context: *const u8,
    _flags: u32,
) -> ! {
    static SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let _ = log_traced_stub_once("kernel32.dll", "RaiseFailFastException", 0, &SEEN);
    msvcrt_abort()
}

// --- Implementasi hot-path `shlwapi.dll`, `shell32.dll`, `ws2_32.dll` ---

extern "win64" fn shlwapi_path_find_extension_w(path: *const u16) -> *const u16 {
    if path.is_null() {
        return core::ptr::null();
    }
    let mut last_dot: Option<usize> = None;
    let mut end = 4096usize;
    for i in 0..4096usize {
        // SAFETY: String UTF-16LE dijamin berakhir `0u16`.
        let ch = unsafe { path.add(i).read_unaligned() };
        if ch == 0 {
            end = i;
            break;
        }
        if ch == u16::from(b'.') {
            last_dot = Some(i);
        } else if ch == u16::from(b'\\') || ch == u16::from(b'/') || ch == u16::from(b':') {
            last_dot = None;
        }
    }
    let off = last_dot.unwrap_or(end);
    // SAFETY: `off <= end` berada di dalam batas pencarian `path`.
    unsafe { path.add(off) }
}

extern "win64" fn shlwapi_path_remove_extension_w(path: *mut u16) {
    if path.is_null() {
        return;
    }
    let ext = shlwapi_path_find_extension_w(path);
    if !ext.is_null() {
        let off = ext.addr().saturating_sub(path.addr()) / 2;
        if off < 4096 {
            // SAFETY: `off` menunjuk titik ekstensi di dalam `path` yang writable.
            unsafe { path.add(off).write_unaligned(0) };
        }
    }
}

extern "win64" fn shell32_sh_get_special_folder_path_w(
    _hwnd: u64,
    out_buf: *mut u16,
    _csidl: i32,
    _create: i32,
) -> i32 {
    if out_buf.is_null() {
        return 0;
    }
    let fallback = windows_runtime::unicode::utf8_to_utf16le(r"C:\users\player\AppData\Local");
    // SAFETY: Kontrak `SHGetSpecialFolderPathW` menjamin buffer `MAX_PATH` (260 unit UTF-16).
    unsafe {
        core::ptr::copy_nonoverlapping(fallback.as_ptr(), out_buf, fallback.len());
        out_buf.add(fallback.len()).write(0);
    }
    1
}

extern "win64" fn sh32_ord_680() -> i32 {
    0 // IsUserAnAdmin -> FALSE
}

extern "win64" fn ws2_wsa_set_event(event: u64) -> i32 {
    win64_set_event(event)
}

const NAMED_PIPE_HANDLE_TAG: u64 = 0x5049_5045_0000_0000;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const STATUS_PENDING: u64 = 0x0000_0103;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_IO_PENDING: u32 = 997;

struct NamedPipeRecord {
    handle: u64,
    wake_event: NtSyncObjectId,
    owner_device_fd: i32,
    default_timeout_ms: u32,
    closed: AtomicBool,
}

impl Drop for NamedPipeRecord {
    fn drop(&mut self) {
        if let Ok(raw) = i32::try_from(self.wake_event.0) {
            let _ = sys_close(FileDescriptor::from_raw(raw));
        }
    }
}

static NEXT_NAMED_PIPE_ID: AtomicU64 = AtomicU64::new(1);
static NAMED_PIPES: FutexLock<Vec<Arc<NamedPipeRecord>>> = FutexLock::new(Vec::new());

fn create_named_pipe_inner(non_null_name: bool, default_timeout_ms: u32, api_name: &str) -> u64 {
    if !non_null_name {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    }
    let Some((wake_event, owner_device_fd)) = with_runtime(|state| {
        let ev = state
            .ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .ok()?;
        Some((ev, state.ntsync.device_fd().as_raw()))
    })
    .flatten() else {
        set_last_error_code(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        trace_named_call("kernel32.dll", api_name, INVALID_HANDLE_VALUE);
        return INVALID_HANDLE_VALUE;
    };
    let handle = NAMED_PIPE_HANDLE_TAG | NEXT_NAMED_PIPE_ID.fetch_add(1, Ordering::Relaxed);
    NAMED_PIPES.lock().push(Arc::new(NamedPipeRecord {
        handle,
        wake_event,
        owner_device_fd,
        default_timeout_ms,
        closed: AtomicBool::new(false),
    }));
    trace_named_call("kernel32.dll", api_name, handle);
    handle
}

extern "win64" fn k32_create_named_pipe_a(
    name: *const u8,
    _open_mode: u32,
    _pipe_mode: u32,
    _max_instances: u32,
    _out_buf_size: u32,
    _in_buf_size: u32,
    default_timeout: u32,
    _sec_attr: *const u8,
) -> u64 {
    create_named_pipe_inner(!name.is_null(), default_timeout, "CreateNamedPipeA")
}

extern "win64" fn k32_create_named_pipe_w(
    name: *const u16,
    _open_mode: u32,
    _pipe_mode: u32,
    _max_instances: u32,
    _out_buf_size: u32,
    _in_buf_size: u32,
    default_timeout: u32,
    _sec_attr: *const u8,
) -> u64 {
    create_named_pipe_inner(!name.is_null(), default_timeout, "CreateNamedPipeW")
}

extern "win64" fn k32_connect_named_pipe(h_pipe: u64, lp_overlapped: *mut OverlappedLayout) -> i32 {
    let rec = {
        let guard = NAMED_PIPES.lock();
        guard.iter().find(|r| r.handle == h_pipe).cloned()
    };
    let Some(pipe) = rec else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    };
    if !lp_overlapped.is_null() {
        // SAFETY: `lp_overlapped` diverifikasi non-null writable 32 byte.
        unsafe {
            (*lp_overlapped).internal = STATUS_PENDING;
            (*lp_overlapped).internal_high = 0;
        }
        set_last_error_code(ERROR_IO_PENDING);
        trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
        return 0;
    }
    let wait_ms = if pipe.default_timeout_ms == 0 {
        200
    } else {
        pipe.default_timeout_ms.clamp(50, 200)
    };
    if !pipe.closed.load(Ordering::Acquire)
        && let Some(device_fd) = with_runtime(|state| state.ntsync.device_fd())
    {
        let outcome = LinuxNtSyncDevice::wait_single_raw(device_fd, pipe.wake_event, wait_ms);
        if matches!(outcome, Ok(NtSyncWaitOutcome::TimedOut))
            && !pipe.closed.load(Ordering::Acquire)
        {
            trace_named_call("kernel32.dll", "ConnectNamedPipe", 1);
            return 1;
        }
    }
    set_last_error_code(ERROR_OPERATION_ABORTED);
    trace_named_call("kernel32.dll", "ConnectNamedPipe", 0);
    0
}

/// is_named_pipe_handle - Memeriksa apakah handle Win32 adalah handle named pipe aktif.
///
/// # Parameters
/// - `handle`: Handle Win32 yang diuji oleh `ReadFile`, `WriteFile`, atau `GetFileType`.
///
/// # Returns
/// `true` bila `handle` terdaftar di tabel named pipe aktif dan belum ditutup.
pub(crate) fn is_named_pipe_handle(handle: u64) -> bool {
    if (handle & 0xFFFF_FFFF_0000_0000) != NAMED_PIPE_HANDLE_TAG {
        return false;
    }
    NAMED_PIPES.lock().iter().any(|r| r.handle == handle)
}

extern "win64" fn k32_disconnect_named_pipe(h_pipe: u64) -> i32 {
    let rec = {
        let guard = NAMED_PIPES.lock();
        guard.iter().find(|r| r.handle == h_pipe).cloned()
    };
    let Some(pipe) = rec else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        return 0;
    };
    pipe.closed.store(true, Ordering::Release);
    let _ = LinuxNtSyncDevice::set_event_raw(pipe.wake_event);
    1
}

/// close_named_pipe_handle - Menutup handle named pipe server dan membangunkan `ConnectNamedPipe`.
///
/// # Parameters
/// - `handle`: Handle Win32 yang diuji oleh `CloseHandle`.
///
/// # Returns
/// `true` bila `handle` merupakan handle named pipe yang berhasil ditutup.
///
/// # Context
/// Dipanggil dari `win64_close_handle` sebelum pencarian tabel handle umum.
pub(crate) fn close_named_pipe_handle(handle: u64) -> bool {
    if (handle & 0xFFFF_FFFF_0000_0000) != NAMED_PIPE_HANDLE_TAG {
        return false;
    }
    let removed = {
        let mut guard = NAMED_PIPES.lock();
        guard
            .iter()
            .position(|r| r.handle == handle)
            .map(|pos| guard.swap_remove(pos))
    };
    if let Some(pipe) = removed {
        pipe.closed.store(true, Ordering::Release);
        let _ = LinuxNtSyncDevice::set_event_raw(pipe.wake_event);
        true
    } else {
        false
    }
}

/// cancel_named_pipes_for_device - Membangunkan thread `ConnectNamedPipe` milik runtime tertentu.
///
/// # Parameters
/// - `device_fd`: File descriptor `/dev/ntsync` milik `SharedRuntimeState` yang sedang shutdown.
///
/// # Context
/// Dipanggil sebelum `reap_all()` agar shutdown satu runtime tidak mengganggu runtime lain pada test paralel.
pub(crate) fn cancel_named_pipes_for_device(device_fd: FileDescriptor) {
    let target_fd = device_fd.as_raw();
    let mut cancelled: Vec<Arc<NamedPipeRecord>> = Vec::new();
    {
        let mut guard = NAMED_PIPES.lock();
        let mut idx = 0usize;
        while idx < guard.len() {
            if guard[idx].owner_device_fd == target_fd {
                cancelled.push(guard.swap_remove(idx));
            } else {
                idx = idx.saturating_add(1);
            }
        }
    }
    for pipe in cancelled {
        pipe.closed.store(true, Ordering::Release);
        let _ = LinuxNtSyncDevice::set_event_raw(pipe.wake_event);
    }
}

// --- `kernel32.dll` (+78 bernama, +0 ordinal) ---
define_traced_stub!(os5b_kernel32_000, "kernel32.dll", "AssignProcessToJobObject", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_001, "kernel32.dll", "CancelIoEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_002, "kernel32.dll", "ClearCommError", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_004, "kernel32.dll", "CreateHardLinkW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_005, "kernel32.dll", "CreateJobObjectW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_006, "kernel32.dll", "CreateMemoryResourceNotification", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_009, "kernel32.dll", "CreateRemoteThread", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_011, "kernel32.dll", "EnumSystemLocalesEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_012, "kernel32.dll", "EscapeCommFunction", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_013, "kernel32.dll", "FindCloseChangeNotification", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_014, "kernel32.dll", "FindFirstChangeNotificationW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_015, "kernel32.dll", "FindFirstVolumeW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_016, "kernel32.dll", "FindNextVolumeW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_017, "kernel32.dll", "FindVolumeClose", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_018, "kernel32.dll", "FoldStringW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_019, "kernel32.dll", "GetCommModemStatus", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_020, "kernel32.dll", "GetCommState", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_021, "kernel32.dll", "GetConsoleDisplayMode", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_022, "kernel32.dll", "GetCurrencyFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_023, "kernel32.dll", "GetDateFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_024, "kernel32.dll", "GetGeoInfoW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_025, "kernel32.dll", "GetNumberFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_026, "kernel32.dll", "GetShortPathNameW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_027, "kernel32.dll", "GetThreadPreferredUILanguages", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_028, "kernel32.dll", "GetTimeFormatEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_029, "kernel32.dll", "GetUserGeoID", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_030, "kernel32.dll", "GetVolumeNameForVolumeMountPointW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_031, "kernel32.dll", "GetVolumePathNamesForVolumeNameW", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_032, "kernel32.dll", "HeapWalk", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_033, "kernel32.dll", "K32EmptyWorkingSet", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_034, "kernel32.dll", "K32GetPerformanceInfo", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_035, "kernel32.dll", "K32QueryWorkingSetEx", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_036, "kernel32.dll", "OpenFileMappingA", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_037, "kernel32.dll", "PowerClearRequest", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_038, "kernel32.dll", "PowerCreateRequest", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_039, "kernel32.dll", "PowerSetRequest", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_040, "kernel32.dll", "PurgeComm", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_041, "kernel32.dll", "QueryInformationJobObject", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_042, "kernel32.dll", "SetCommState", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_043, "kernel32.dll", "SetCommTimeouts", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_044, "kernel32.dll", "SetInformationJobObject", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_045, "kernel32.dll", "SetNamedPipeHandleState", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_046, "kernel32.dll", "SetProcessShutdownParameters", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_047, "kernel32.dll", "TerminateJobObject", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_048, "kernel32.dll", "TransactNamedPipe", StubReturnKind::Zero);
define_traced_stub!(os5b_kernel32_049, "kernel32.dll", "Wow64GetThreadContext", StubReturnKind::Zero);

/// resolve_kernel32_wave5b_symbol - Resolver perluasan `kernel32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `kernel32.dll`.
pub fn resolve_kernel32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AssignProcessToJobObject" => (os5b_kernel32_000 as *const ()).addr(),
        "CancelIoEx" => (os5b_kernel32_001 as *const ()).addr(),
        "CheckRemoteDebuggerPresent" => (k32_check_remote_debugger_present as *const ()).addr(),
        "ClearCommError" => (os5b_kernel32_002 as *const ()).addr(),
        "ConnectNamedPipe" => (k32_connect_named_pipe as *const ()).addr(),
        "CreateHardLinkW" => (os5b_kernel32_004 as *const ()).addr(),
        "CreateJobObjectW" => (os5b_kernel32_005 as *const ()).addr(),
        "CreateMemoryResourceNotification" => (os5b_kernel32_006 as *const ()).addr(),
        "CreateNamedPipeA" => (k32_create_named_pipe_a as *const ()).addr(),
        "CreateNamedPipeW" => (k32_create_named_pipe_w as *const ()).addr(),
        "CreateRemoteThread" => (os5b_kernel32_009 as *const ()).addr(),
        "DisconnectNamedPipe" => (k32_disconnect_named_pipe as *const ()).addr(),
        "EnumSystemLocalesEx" => (os5b_kernel32_011 as *const ()).addr(),
        "EscapeCommFunction" => (os5b_kernel32_012 as *const ()).addr(),
        "FindCloseChangeNotification" => (os5b_kernel32_013 as *const ()).addr(),
        "FindFirstChangeNotificationW" => (os5b_kernel32_014 as *const ()).addr(),
        "FindFirstVolumeW" => (os5b_kernel32_015 as *const ()).addr(),
        "FindNextVolumeW" => (os5b_kernel32_016 as *const ()).addr(),
        "FindVolumeClose" => (os5b_kernel32_017 as *const ()).addr(),
        "FoldStringW" => (os5b_kernel32_018 as *const ()).addr(),
        "FreeConsole" => (k32_free_console as *const ()).addr(),
        "GetCommModemStatus" => (os5b_kernel32_019 as *const ()).addr(),
        "GetCommState" => (os5b_kernel32_020 as *const ()).addr(),
        "GetComputerNameExA" => (k32_get_computer_name_ex_a as *const ()).addr(),
        "GetConsoleDisplayMode" => (os5b_kernel32_021 as *const ()).addr(),
        "GetCurrencyFormatEx" => (os5b_kernel32_022 as *const ()).addr(),
        "GetDateFormatEx" => (os5b_kernel32_023 as *const ()).addr(),
        "GetGeoInfoW" => (os5b_kernel32_024 as *const ()).addr(),
        "GetNumberFormatEx" => (os5b_kernel32_025 as *const ()).addr(),
        "GetPriorityClass" => (k32_get_priority_class as *const ()).addr(),
        "GetProcessHandleCount" => (k32_get_process_handle_count as *const ()).addr(),
        "GetProcessHeaps" => (k32_get_process_heaps as *const ()).addr(),
        "GetShortPathNameW" => (os5b_kernel32_026 as *const ()).addr(),
        "GetSystemDefaultLCID" => (k32_get_system_default_lcid as *const ()).addr(),
        "GetThreadGroupAffinity" => (k32_get_thread_group_affinity as *const ()).addr(),
        "GetThreadPreferredUILanguages" => (os5b_kernel32_027 as *const ()).addr(),
        "GetThreadPriorityBoost" => (k32_get_thread_priority_boost as *const ()).addr(),
        "GetTimeFormatEx" => (os5b_kernel32_028 as *const ()).addr(),
        "GetUserDefaultLangID" => (k32_get_user_default_lang_id as *const ()).addr(),
        "GetUserDefaultUILanguage" => (k32_get_user_default_ui_language as *const ()).addr(),
        "GetUserGeoID" => (os5b_kernel32_029 as *const ()).addr(),
        "GetVolumeNameForVolumeMountPointW" => (os5b_kernel32_030 as *const ()).addr(),
        "GetVolumePathNamesForVolumeNameW" => (os5b_kernel32_031 as *const ()).addr(),
        "GlobalSize" => (k32_global_size as *const ()).addr(),
        "HeapLock" => (k32_heap_lock as *const ()).addr(),
        "HeapUnlock" => (k32_heap_unlock as *const ()).addr(),
        "HeapWalk" => (os5b_kernel32_032 as *const ()).addr(),
        "IsProcessInJob" => (k32_is_process_in_job as *const ()).addr(),
        "K32EmptyWorkingSet" => (os5b_kernel32_033 as *const ()).addr(),
        "K32GetPerformanceInfo" => (os5b_kernel32_034 as *const ()).addr(),
        "K32QueryWorkingSetEx" => (os5b_kernel32_035 as *const ()).addr(),
        "LCIDToLocaleName" => (k32_lcid_to_locale_name as *const ()).addr(),
        "LocalFileTimeToFileTime" => (k32_local_file_time_to_file_time as *const ()).addr(),
        "LocaleNameToLCID" => (k32_locale_name_to_lcid as *const ()).addr(),
        "OpenFileMappingA" => (os5b_kernel32_036 as *const ()).addr(),
        "PowerClearRequest" => (os5b_kernel32_037 as *const ()).addr(),
        "PowerCreateRequest" => (os5b_kernel32_038 as *const ()).addr(),
        "PowerSetRequest" => (os5b_kernel32_039 as *const ()).addr(),
        "PurgeComm" => (os5b_kernel32_040 as *const ()).addr(),
        "QueryInformationJobObject" => (os5b_kernel32_041 as *const ()).addr(),
        "QueryUnbiasedInterruptTime" => (k32_query_unbiased_interrupt_time as *const ()).addr(),
        "RaiseFailFastException" => (k32_raise_fail_fast_exception as *const ()).addr(),
        "RemoveDirectoryA" => (k32_remove_directory_a as *const ()).addr(),
        "ResolveLocaleName" => (k32_resolve_locale_name as *const ()).addr(),
        "SetCommState" => (os5b_kernel32_042 as *const ()).addr(),
        "SetCommTimeouts" => (os5b_kernel32_043 as *const ()).addr(),
        "SetInformationJobObject" => (os5b_kernel32_044 as *const ()).addr(),
        "SetNamedPipeHandleState" => (os5b_kernel32_045 as *const ()).addr(),
        "SetPriorityClass" => (k32_set_priority_class as *const ()).addr(),
        "SetProcessShutdownParameters" => (os5b_kernel32_046 as *const ()).addr(),
        "SetThreadPriorityBoost" => (k32_set_thread_priority_boost as *const ()).addr(),
        "TerminateJobObject" => (os5b_kernel32_047 as *const ()).addr(),
        "TransactNamedPipe" => (os5b_kernel32_048 as *const ()).addr(),
        "VirtualAllocEx" => (k32_virtual_alloc_ex as *const ()).addr(),
        "VirtualFreeEx" => (k32_virtual_free_ex as *const ()).addr(),
        "Wow64GetThreadContext" => (os5b_kernel32_049 as *const ()).addr(),
        "WriteProcessMemory" => (k32_write_process_memory as *const ()).addr(),
        "lstrcmpW" => (k32_lstrcmp_w as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `winmm.dll` (+20 bernama, +0 ordinal) ---
define_traced_stub!(os5b_winmm_050, "winmm.dll", "midiInAddBuffer", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_051, "winmm.dll", "midiInClose", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_052, "winmm.dll", "midiInGetDevCapsW", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_053, "winmm.dll", "midiInGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(os5b_winmm_054, "winmm.dll", "midiInOpen", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_055, "winmm.dll", "midiInPrepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_056, "winmm.dll", "midiInReset", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_057, "winmm.dll", "midiInStart", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_058, "winmm.dll", "midiInUnprepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_059, "winmm.dll", "midiOutClose", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_060, "winmm.dll", "midiOutGetDevCapsW", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_061, "winmm.dll", "midiOutGetNumDevs", StubReturnKind::Zero);
define_traced_stub!(os5b_winmm_062, "winmm.dll", "midiOutLongMsg", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_063, "winmm.dll", "midiOutOpen", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_064, "winmm.dll", "midiOutPrepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_065, "winmm.dll", "midiOutReset", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_066, "winmm.dll", "midiOutShortMsg", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_067, "winmm.dll", "midiOutUnprepareHeader", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_068, "winmm.dll", "waveOutPause", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));
define_traced_stub!(os5b_winmm_069, "winmm.dll", "waveOutRestart", StubReturnKind::Raw(MMSYSERR_NOTSUPPORTED));

/// resolve_winmm_wave5b_symbol - Resolver perluasan `winmm.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `winmm.dll`.
pub fn resolve_winmm_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "midiInAddBuffer" => (os5b_winmm_050 as *const ()).addr(),
        "midiInClose" => (os5b_winmm_051 as *const ()).addr(),
        "midiInGetDevCapsW" => (os5b_winmm_052 as *const ()).addr(),
        "midiInGetNumDevs" => (os5b_winmm_053 as *const ()).addr(),
        "midiInOpen" => (os5b_winmm_054 as *const ()).addr(),
        "midiInPrepareHeader" => (os5b_winmm_055 as *const ()).addr(),
        "midiInReset" => (os5b_winmm_056 as *const ()).addr(),
        "midiInStart" => (os5b_winmm_057 as *const ()).addr(),
        "midiInUnprepareHeader" => (os5b_winmm_058 as *const ()).addr(),
        "midiOutClose" => (os5b_winmm_059 as *const ()).addr(),
        "midiOutGetDevCapsW" => (os5b_winmm_060 as *const ()).addr(),
        "midiOutGetNumDevs" => (os5b_winmm_061 as *const ()).addr(),
        "midiOutLongMsg" => (os5b_winmm_062 as *const ()).addr(),
        "midiOutOpen" => (os5b_winmm_063 as *const ()).addr(),
        "midiOutPrepareHeader" => (os5b_winmm_064 as *const ()).addr(),
        "midiOutReset" => (os5b_winmm_065 as *const ()).addr(),
        "midiOutShortMsg" => (os5b_winmm_066 as *const ()).addr(),
        "midiOutUnprepareHeader" => (os5b_winmm_067 as *const ()).addr(),
        "waveOutPause" => (os5b_winmm_068 as *const ()).addr(),
        "waveOutRestart" => (os5b_winmm_069 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `shell32.dll` (+19 bernama, +3 ordinal) ---
define_traced_stub!(os5b_shell32_070, "shell32.dll", "DragQueryFileW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_071, "shell32.dll", "SHAppBarMessage", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_072, "shell32.dll", "SHBrowseForFolderW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_073, "shell32.dll", "SHChangeNotify", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_074, "shell32.dll", "SHCreateItemFromParsingName", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_075, "shell32.dll", "SHGetDesktopFolder", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_076, "shell32.dll", "SHGetFileInfoW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_077, "shell32.dll", "SHGetMalloc", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_078, "shell32.dll", "SHGetPathFromIDListW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_079, "shell32.dll", "SHGetPropertyStoreForWindow", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_080, "shell32.dll", "SHGetSpecialFolderLocation", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_081, "shell32.dll", "SHGetStockIconInfo", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_082, "shell32.dll", "SHOpenFolderAndSelectItems", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_083, "shell32.dll", "SHOpenWithDialog", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_084, "shell32.dll", "SHQueryUserNotificationState", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shell32_085, "shell32.dll", "ShellExecuteA", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_086, "shell32.dll", "ShellExecuteExW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_087, "shell32.dll", "Shell_NotifyIconW", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_ord_2, "shell32.dll", "#2", StubReturnKind::Zero);
define_traced_stub!(os5b_shell32_ord_4, "shell32.dll", "#4", StubReturnKind::Zero);

/// resolve_shell32_wave5b_symbol - Resolver perluasan `shell32.dll` Wave 5B (nama & ordinal).
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `shell32.dll`.
pub fn resolve_shell32_wave5b_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("DragQueryFileW") => (os5b_shell32_070 as *const ()).addr(),
        SymbolLookup::Name("SHAppBarMessage") => (os5b_shell32_071 as *const ()).addr(),
        SymbolLookup::Name("SHBrowseForFolderW") => (os5b_shell32_072 as *const ()).addr(),
        SymbolLookup::Name("SHChangeNotify") => (os5b_shell32_073 as *const ()).addr(),
        SymbolLookup::Name("SHCreateItemFromParsingName") => (os5b_shell32_074 as *const ()).addr(),
        SymbolLookup::Name("SHGetDesktopFolder") => (os5b_shell32_075 as *const ()).addr(),
        SymbolLookup::Name("SHGetFileInfoW") => (os5b_shell32_076 as *const ()).addr(),
        SymbolLookup::Name("SHGetMalloc") => (os5b_shell32_077 as *const ()).addr(),
        SymbolLookup::Name("SHGetPathFromIDListW") => (os5b_shell32_078 as *const ()).addr(),
        SymbolLookup::Name("SHGetPropertyStoreForWindow") => (os5b_shell32_079 as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderLocation") => (os5b_shell32_080 as *const ()).addr(),
        SymbolLookup::Name("SHGetSpecialFolderPathW") => (shell32_sh_get_special_folder_path_w as *const ()).addr(),
        SymbolLookup::Name("SHGetStockIconInfo") => (os5b_shell32_081 as *const ()).addr(),
        SymbolLookup::Name("SHOpenFolderAndSelectItems") => (os5b_shell32_082 as *const ()).addr(),
        SymbolLookup::Name("SHOpenWithDialog") => (os5b_shell32_083 as *const ()).addr(),
        SymbolLookup::Name("SHQueryUserNotificationState") => (os5b_shell32_084 as *const ()).addr(),
        SymbolLookup::Name("ShellExecuteA") => (os5b_shell32_085 as *const ()).addr(),
        SymbolLookup::Name("ShellExecuteExW") => (os5b_shell32_086 as *const ()).addr(),
        SymbolLookup::Name("Shell_NotifyIconW") => (os5b_shell32_087 as *const ()).addr(),
        SymbolLookup::Ordinal(2) => (os5b_shell32_ord_2 as *const ()).addr(),
        SymbolLookup::Ordinal(4) => (os5b_shell32_ord_4 as *const ()).addr(),
        SymbolLookup::Ordinal(680) => (sh32_ord_680 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `ws2_32.dll` (+9 bernama, +0 ordinal) ---
define_traced_stub!(os5b_ws2_32_088, "ws2_32.dll", "WSADuplicateSocketW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_089, "ws2_32.dll", "WSAEnumNameSpaceProvidersW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_090, "ws2_32.dll", "WSALookupServiceBeginW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_091, "ws2_32.dll", "WSALookupServiceEnd", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_092, "ws2_32.dll", "WSALookupServiceNextW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_093, "ws2_32.dll", "WSASetServiceW", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_094, "ws2_32.dll", "WSCEnumProtocols", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_ws2_32_095, "ws2_32.dll", "WSCGetProviderPath", StubReturnKind::SocketError(ERROR_CALL_NOT_IMPLEMENTED));

/// resolve_ws2_32_wave5b_symbol - Resolver perluasan `ws2_32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `ws2_32.dll`.
pub fn resolve_ws2_32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "WSADuplicateSocketW" => (os5b_ws2_32_088 as *const ()).addr(),
        "WSAEnumNameSpaceProvidersW" => (os5b_ws2_32_089 as *const ()).addr(),
        "WSALookupServiceBeginW" => (os5b_ws2_32_090 as *const ()).addr(),
        "WSALookupServiceEnd" => (os5b_ws2_32_091 as *const ()).addr(),
        "WSALookupServiceNextW" => (os5b_ws2_32_092 as *const ()).addr(),
        "WSASetEvent" => (ws2_wsa_set_event as *const ()).addr(),
        "WSASetServiceW" => (os5b_ws2_32_093 as *const ()).addr(),
        "WSCEnumProtocols" => (os5b_ws2_32_094 as *const ()).addr(),
        "WSCGetProviderPath" => (os5b_ws2_32_095 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `secur32.dll` (+8 bernama, +0 ordinal) ---
define_traced_stub!(os5b_secur32_096, "secur32.dll", "AcquireCredentialsHandleA", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_097, "secur32.dll", "CompleteAuthToken", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_098, "secur32.dll", "GetUserNameExW", StubReturnKind::Win32Error(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_secur32_099, "secur32.dll", "InitializeSecurityContextA", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_100, "secur32.dll", "LsaConnectUntrusted", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_101, "secur32.dll", "LsaDeregisterLogonProcess", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));
define_traced_stub!(os5b_secur32_102, "secur32.dll", "LsaFreeReturnBuffer", StubReturnKind::Zero);
define_traced_stub!(os5b_secur32_103, "secur32.dll", "LsaLogonUser", StubReturnKind::Hresult(SEC_E_UNSUPPORTED_FUNCTION));

/// resolve_secur32_wave5b_symbol - Resolver perluasan `secur32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `secur32.dll`.
pub fn resolve_secur32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AcquireCredentialsHandleA" => (os5b_secur32_096 as *const ()).addr(),
        "CompleteAuthToken" => (os5b_secur32_097 as *const ()).addr(),
        "GetUserNameExW" => (os5b_secur32_098 as *const ()).addr(),
        "InitializeSecurityContextA" => (os5b_secur32_099 as *const ()).addr(),
        "LsaConnectUntrusted" => (os5b_secur32_100 as *const ()).addr(),
        "LsaDeregisterLogonProcess" => (os5b_secur32_101 as *const ()).addr(),
        "LsaFreeReturnBuffer" => (os5b_secur32_102 as *const ()).addr(),
        "LsaLogonUser" => (os5b_secur32_103 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `crypt32.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(os5b_crypt32_104, "crypt32.dll", "CertAddCertificateContextToStore", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_105, "crypt32.dll", "CertFindChainInStore", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_106, "crypt32.dll", "CertVerifyTimeValidity", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_107, "crypt32.dll", "CryptAcquireCertificatePrivateKey", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_108, "crypt32.dll", "CryptProtectData", StubReturnKind::Zero);
define_traced_stub!(os5b_crypt32_109, "crypt32.dll", "CryptUnprotectData", StubReturnKind::Zero);

/// resolve_crypt32_wave5b_symbol - Resolver perluasan `crypt32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `crypt32.dll`.
pub fn resolve_crypt32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CertAddCertificateContextToStore" => (os5b_crypt32_104 as *const ()).addr(),
        "CertFindChainInStore" => (os5b_crypt32_105 as *const ()).addr(),
        "CertVerifyTimeValidity" => (os5b_crypt32_106 as *const ()).addr(),
        "CryptAcquireCertificatePrivateKey" => (os5b_crypt32_107 as *const ()).addr(),
        "CryptProtectData" => (os5b_crypt32_108 as *const ()).addr(),
        "CryptUnprotectData" => (os5b_crypt32_109 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `iphlpapi.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(os5b_iphlpapi_110, "iphlpapi.dll", "CancelIPChangeNotify", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_111, "iphlpapi.dll", "FreeMibTable", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_112, "iphlpapi.dll", "GetIfTable2", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_113, "iphlpapi.dll", "IpReleaseAddress", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_114, "iphlpapi.dll", "IpRenewAddress", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));
define_traced_stub!(os5b_iphlpapi_115, "iphlpapi.dll", "NotifyAddrChange", StubReturnKind::Hresult(ERROR_CALL_NOT_IMPLEMENTED));

/// resolve_iphlpapi_wave5b_symbol - Resolver perluasan `iphlpapi.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `iphlpapi.dll`.
pub fn resolve_iphlpapi_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CancelIPChangeNotify" => (os5b_iphlpapi_110 as *const ()).addr(),
        "FreeMibTable" => (os5b_iphlpapi_111 as *const ()).addr(),
        "GetIfTable2" => (os5b_iphlpapi_112 as *const ()).addr(),
        "IpReleaseAddress" => (os5b_iphlpapi_113 as *const ()).addr(),
        "IpRenewAddress" => (os5b_iphlpapi_114 as *const ()).addr(),
        "NotifyAddrChange" => (os5b_iphlpapi_115 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `userenv.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(os5b_userenv_116, "userenv.dll", "CreateEnvironmentBlock", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_117, "userenv.dll", "DestroyEnvironmentBlock", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_118, "userenv.dll", "EnterCriticalPolicySection", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_119, "userenv.dll", "LeaveCriticalPolicySection", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_120, "userenv.dll", "RegisterGPNotification", StubReturnKind::Zero);
define_traced_stub!(os5b_userenv_121, "userenv.dll", "UnregisterGPNotification", StubReturnKind::Zero);

/// resolve_userenv_wave5b_symbol - Resolver perluasan `userenv.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `userenv.dll`.
pub fn resolve_userenv_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CreateEnvironmentBlock" => (os5b_userenv_116 as *const ()).addr(),
        "DestroyEnvironmentBlock" => (os5b_userenv_117 as *const ()).addr(),
        "EnterCriticalPolicySection" => (os5b_userenv_118 as *const ()).addr(),
        "LeaveCriticalPolicySection" => (os5b_userenv_119 as *const ()).addr(),
        "RegisterGPNotification" => (os5b_userenv_120 as *const ()).addr(),
        "UnregisterGPNotification" => (os5b_userenv_121 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `imm32.dll` (+4 bernama, +0 ordinal) ---
define_traced_stub!(os5b_imm32_122, "imm32.dll", "ImmGetIMEFileNameW", StubReturnKind::Zero);
define_traced_stub!(os5b_imm32_123, "imm32.dll", "ImmSetCandidateWindow", StubReturnKind::Zero);
define_traced_stub!(os5b_imm32_124, "imm32.dll", "ImmSetCompositionWindow", StubReturnKind::Zero);
define_traced_stub!(os5b_imm32_125, "imm32.dll", "ImmSetOpenStatus", StubReturnKind::Zero);

/// resolve_imm32_wave5b_symbol - Resolver perluasan `imm32.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `imm32.dll`.
pub fn resolve_imm32_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ImmGetIMEFileNameW" => (os5b_imm32_122 as *const ()).addr(),
        "ImmSetCandidateWindow" => (os5b_imm32_123 as *const ()).addr(),
        "ImmSetCompositionWindow" => (os5b_imm32_124 as *const ()).addr(),
        "ImmSetOpenStatus" => (os5b_imm32_125 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `propsys.dll` (+4 bernama, +0 ordinal) ---
define_traced_stub!(os5b_propsys_126, "propsys.dll", "InitPropVariantFromCLSID", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_propsys_127, "propsys.dll", "PSCreateMemoryPropertyStore", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_propsys_128, "propsys.dll", "PSGetPropertyKeyFromName", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_propsys_129, "propsys.dll", "VariantCompare", StubReturnKind::Hresult(E_NOTIMPL));

/// resolve_propsys_wave5b_symbol - Resolver perluasan `propsys.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `propsys.dll`.
pub fn resolve_propsys_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "InitPropVariantFromCLSID" => (os5b_propsys_126 as *const ()).addr(),
        "PSCreateMemoryPropertyStore" => (os5b_propsys_127 as *const ()).addr(),
        "PSGetPropertyKeyFromName" => (os5b_propsys_128 as *const ()).addr(),
        "VariantCompare" => (os5b_propsys_129 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `dbghelp.dll` (+3 bernama, +0 ordinal) ---
define_traced_stub!(os5b_dbghelp_130, "dbghelp.dll", "StackWalk64", StubReturnKind::Zero);
define_traced_stub!(os5b_dbghelp_131, "dbghelp.dll", "SymFunctionTableAccess64", StubReturnKind::Zero);
define_traced_stub!(os5b_dbghelp_132, "dbghelp.dll", "SymGetModuleBase64", StubReturnKind::Zero);

/// resolve_dbghelp_wave5b_symbol - Resolver perluasan `dbghelp.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `dbghelp.dll`.
pub fn resolve_dbghelp_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "StackWalk64" => (os5b_dbghelp_130 as *const ()).addr(),
        "SymFunctionTableAccess64" => (os5b_dbghelp_131 as *const ()).addr(),
        "SymGetModuleBase64" => (os5b_dbghelp_132 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `hid.dll` (+3 bernama, +0 ordinal) ---
define_traced_stub!(os5b_hid_133, "hid.dll", "HidP_GetScaledUsageValue", StubReturnKind::NtStatus(HIDP_STATUS_NOT_IMPLEMENTED));
define_traced_stub!(os5b_hid_134, "hid.dll", "HidP_GetUsageValue", StubReturnKind::NtStatus(HIDP_STATUS_NOT_IMPLEMENTED));
define_traced_stub!(os5b_hid_135, "hid.dll", "HidP_GetUsagesEx", StubReturnKind::NtStatus(HIDP_STATUS_NOT_IMPLEMENTED));

/// resolve_hid_wave5b_symbol - Resolver perluasan `hid.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `hid.dll`.
pub fn resolve_hid_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "HidP_GetScaledUsageValue" => (os5b_hid_133 as *const ()).addr(),
        "HidP_GetUsageValue" => (os5b_hid_134 as *const ()).addr(),
        "HidP_GetUsagesEx" => (os5b_hid_135 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `shlwapi.dll` (+3 bernama, +2 ordinal) ---
define_traced_stub!(os5b_shlwapi_136, "shlwapi.dll", "AssocQueryStringW", StubReturnKind::Hresult(E_NOTIMPL));
define_traced_stub!(os5b_shlwapi_ord_12, "shlwapi.dll", "#12", StubReturnKind::Zero);
define_traced_stub!(os5b_shlwapi_ord_437, "shlwapi.dll", "#437", StubReturnKind::Zero);

/// resolve_shlwapi_wave5b_symbol - Resolver perluasan `shlwapi.dll` Wave 5B (nama & ordinal).
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `shlwapi.dll`.
pub fn resolve_shlwapi_wave5b_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let addr = match lookup {
        SymbolLookup::Name("AssocQueryStringW") => (os5b_shlwapi_136 as *const ()).addr(),
        SymbolLookup::Name("PathFindExtensionW") => (shlwapi_path_find_extension_w as *const ()).addr(),
        SymbolLookup::Name("PathRemoveExtensionW") => (shlwapi_path_remove_extension_w as *const ()).addr(),
        SymbolLookup::Ordinal(12) => (os5b_shlwapi_ord_12 as *const ()).addr(),
        SymbolLookup::Ordinal(437) => (os5b_shlwapi_ord_437 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wininet.dll` (+1 bernama, +0 ordinal) ---
define_traced_stub!(os5b_wininet_137, "wininet.dll", "GetUrlCacheEntryInfoExW", StubReturnKind::Zero);

/// resolve_wininet_wave5b_symbol - Resolver perluasan `wininet.dll` Wave 5B.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan Wave 5B.
///
/// # Context
/// Dipanggil dari fallback resolver `wininet.dll`.
pub fn resolve_wininet_wave5b_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "GetUrlCacheEntryInfoExW" => (os5b_wininet_137 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;

    use super::*;

    #[test]
    fn cef_os_wave5b_resolves_all_170_named_and_5_ordinals_and_enforces_hot_contracts() {
        let a: [u16; 4] = [b'A'.into(), b'b'.into(), b'c'.into(), 0];
        let b: [u16; 4] = [b'a'.into(), b'b'.into(), b'c'.into(), 0];
        assert_eq!(k32_lstrcmp_w(a.as_ptr(), a.as_ptr()), 0);
        assert!(k32_lstrcmp_w(a.as_ptr(), b.as_ptr()) < 0);

        let mut dbg = 1i32;
        assert_eq!(k32_check_remote_debugger_present(u64::MAX, &mut dbg), 1);
        assert_eq!(dbg, 0);

        let mut in_job = 1i32;
        assert_eq!(k32_is_process_in_job(u64::MAX, 0, &mut in_job), 1);
        assert_eq!(in_job, 0);

        let mut loc_buf = [0u16; 16];
        let loc_len = k32_lcid_to_locale_name(0x0409, loc_buf.as_mut_ptr(), 16, 0);
        assert_eq!(loc_len, 6);
        assert_eq!(
            &loc_buf[..5],
            &[b'e'.into(), b'n'.into(), b'-'.into(), b'U'.into(), b'S'.into()]
        );

        let mut unbiased = 0u64;
        assert_eq!(k32_query_unbiased_interrupt_time(&mut unbiased), 1);
        assert!(unbiased > 0);

        let src = [1u8, 2, 3, 4];
        let mut dst = [0u8; 4];
        let mut written = 0u64;
        assert_eq!(
            k32_write_process_memory(0x1234, dst.as_mut_ptr(), src.as_ptr(), 4, &mut written),
            0
        );
        assert_eq!(
            k32_write_process_memory(u64::MAX, dst.as_mut_ptr(), src.as_ptr(), 4, &mut written),
            1
        );
        assert_eq!(dst, src);
        assert_eq!(written, 4);
        assert!(k32_virtual_alloc_ex(0x1234, core::ptr::null_mut(), 4096, 0x3000, 4).is_null());
        assert_eq!(k32_virtual_free_ex(0x1234, dst.as_mut_ptr(), 0, 0x8000), 0);

        let mut path: [u16; 8] = [
            b'f'.into(),
            b'o'.into(),
            b'o'.into(),
            b'.'.into(),
            b'd'.into(),
            b'l'.into(),
            b'l'.into(),
            0,
        ];
        let ext = shlwapi_path_find_extension_w(path.as_ptr());
        // SAFETY: `path` memiliki panjang 8 unit UTF-16LE dengan titik di indeks 3.
        assert_eq!(ext, unsafe { path.as_ptr().add(3) });
        shlwapi_path_remove_extension_w(path.as_mut_ptr());
        assert_eq!(&path[..4], &[b'f'.into(), b'o'.into(), b'o'.into(), 0]);

        assert_eq!(sh32_ord_680(), 0);

        let reg = SymbolRegistry::wave_five_b();
        let mut named_ok = 0usize;
        for entry in reg.entries() {
            let va = match entry.library {
                "kernel32.dll" => resolve_kernel32_wave5b_symbol(entry.name),
                "winmm.dll" => resolve_winmm_wave5b_symbol(entry.name),
                "shell32.dll" => resolve_shell32_wave5b_symbol(SymbolLookup::Name(entry.name)),
                "ws2_32.dll" => resolve_ws2_32_wave5b_symbol(entry.name),
                "secur32.dll" => resolve_secur32_wave5b_symbol(entry.name),
                "crypt32.dll" => resolve_crypt32_wave5b_symbol(entry.name),
                "iphlpapi.dll" => resolve_iphlpapi_wave5b_symbol(entry.name),
                "userenv.dll" => resolve_userenv_wave5b_symbol(entry.name),
                "imm32.dll" => resolve_imm32_wave5b_symbol(entry.name),
                "propsys.dll" => resolve_propsys_wave5b_symbol(entry.name),
                "dbghelp.dll" => resolve_dbghelp_wave5b_symbol(entry.name),
                "hid.dll" => resolve_hid_wave5b_symbol(entry.name),
                "shlwapi.dll" => resolve_shlwapi_wave5b_symbol(SymbolLookup::Name(entry.name)),
                "wininet.dll" => resolve_wininet_wave5b_symbol(entry.name),
                _ => continue,
            };
            if let Some(addr) = va {
                assert_ne!(addr.as_u64(), 0, "null handler for {}!{}", entry.library, entry.name);
                named_ok += 1;
            }
        }
        assert_eq!(named_ok, 170);

        for (dll, ord) in [
            ("shell32.dll", 2u16),
            ("shell32.dll", 4),
            ("shell32.dll", 680),
            ("shlwapi.dll", 12),
            ("shlwapi.dll", 437),
        ] {
            let va = match dll {
                "shell32.dll" => crate::os_builtins_wave3a::resolve_shell32_symbol(SymbolLookup::Ordinal(ord)),
                "shlwapi.dll" => crate::os_builtins_wave3a::resolve_shlwapi_symbol(SymbolLookup::Ordinal(ord)),
                _ => None,
            };
            assert!(va.is_some(), "missing ordinal {dll}!#{ord}");
        }
    }

    #[test]
    fn cef_os_wave5b_review_fixes_global_size_heaps_write_pm_path_ext_and_stub_returns() {
        // Critical #1: GlobalSize(0) & invalid pointer return 0 (never u64::MAX).
        assert_eq!(k32_global_size(0), 0);
        let ntsync = match crate::ntsync_device::LinuxNtSyncDevice::open() {
            Ok(dev) => dev,
            Err(err) => panic!("expected /dev/ntsync: {err:?}"),
        };
        let trap = match crate::trap_thunk::TrapTable::build(
            smallvec::SmallVec::new(),
            crate::win64_api::common_trap_stub_address(),
        ) {
            Ok(t) => t,
            Err(err) => panic!("expected TrapTable: {err:?}"),
        };
        let loader = crate::module_loader::ModuleLoader::new(
            crate::filesystem::HostFilesystem::new(b"/tmp"),
            crate::win64_api::common_trap_stub_address(),
        );
        let state = crate::win64_api::RuntimeState::new(
            ntsync,
            trap,
            loader,
            crate::image_loader::SymbolTraceMode::Disabled,
            0x1_4000_0000,
        );
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let ptr = crate::win64_api::win64_heap_alloc(
            windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
            0,
            64,
        );
        assert!(!ptr.is_null());
        assert_eq!(k32_global_size(u64::try_from(ptr.addr()).unwrap_or(0)), 64);
        assert_eq!(k32_global_size(0x1234), 0);
        // SAFETY: `ptr` dialokasikan langsung oleh `win64_heap_alloc` pada `PROCESS_HEAP_HANDLE`.
        let _ = unsafe {
            crate::win64_api::win64_heap_free(
                windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
                0,
                ptr,
            )
        };

        // Important #1: GetProcessHeaps returns PROCESS_HEAP_HANDLE (0x10_0000).
        let mut heap_out = 0u64;
        assert_eq!(k32_get_process_heaps(1, &mut heap_out), 1);
        assert_eq!(heap_out, windows_runtime::nt_types::Handle::PROCESS_HEAP_HANDLE.0);

        // Important #2: WriteProcessMemory rejects size > isize::MAX.
        let mut dst = [0u8; 4];
        let src = [1u8; 4];
        assert_eq!(
            k32_write_process_memory(
                u64::MAX,
                dst.as_mut_ptr(),
                src.as_ptr(),
                u64::try_from(isize::MAX).unwrap_or(0).saturating_add(1),
                core::ptr::null_mut(),
            ),
            0
        );

        // Important #3: PathRemoveExtensionW on >=4096-unit string without dot must not wipe index 0.
        let mut long_buf = [b'a' as u16; 4100];
        long_buf[4099] = 0;
        shlwapi_path_remove_extension_w(long_buf.as_mut_ptr());
        assert_eq!(long_buf[0], b'a' as u16);

        // Critical #2 & Important #4: stub return values must signify failure (non-zero for winmm/ws2_32, E_NOTIMPL for shell32/shlwapi, 0 for GetUserNameExW).
        assert_ne!(os5b_winmm_054(), 0); // midiInOpen -> MMSYSERR_NOTSUPPORTED
        assert_eq!(os5b_ws2_32_090(), u64::from(u32::MAX)); // WSALookupServiceBeginW -> SOCKET_ERROR
        assert_eq!(os5b_shell32_074(), u64::from(E_NOTIMPL)); // SHCreateItemFromParsingName
        assert_eq!(os5b_secur32_098(), 0); // GetUserNameExW -> FALSE
        assert_eq!(os5b_shlwapi_136(), u64::from(E_NOTIMPL)); // AssocQueryStringW
    }

    #[test]
    fn cef_os_wave5b_named_pipe_blocks_on_ntsync_and_wakes_on_close() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let Some(create_va) = resolve_kernel32_wave5b_symbol("CreateNamedPipeA") else {
            panic!("missing CreateNamedPipeA");
        };
        let Some(connect_va) = resolve_kernel32_wave5b_symbol("ConnectNamedPipe") else {
            panic!("missing ConnectNamedPipe");
        };

        // SAFETY: Memanggil fungsi `extern "win64"` yang baru diresolusi.
        unsafe {
            let create_pipe: extern "win64" fn(
                *const u8,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                *const u8,
            ) -> u64 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(create_va.as_u64()).unwrap_or(0),
            ));
            let connect_pipe: extern "win64" fn(
                u64,
                *mut crate::win64_api::OverlappedLayout,
            ) -> i32 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(connect_va.as_u64()).unwrap_or(0),
            ));

            // Nama NULL wajib gagal dengan INVALID_HANDLE_VALUE (bukan 0).
            assert_eq!(
                create_pipe(core::ptr::null(), 3, 0, 1, 4096, 4096, 0, core::ptr::null()),
                u64::MAX
            );

            let h = create_pipe(
                c"\\\\.\\pipe\\test_ipc_pipe".as_ptr().cast::<u8>(),
                3,
                0,
                1,
                4096,
                4096,
                0,
                core::ptr::null(),
            );
            assert_ne!(h, 0);
            assert_ne!(h, u64::MAX);

            // ConnectNamedPipe overlapped menandai STATUS_PENDING (0x103) dan mengembalikan 0.
            let mut ov = crate::win64_api::OverlappedLayout::default();
            assert_eq!(connect_pipe(h, &mut ov), 0);
            assert_eq!(ov.internal, 0x0000_0103);

            // ConnectNamedPipe sinkron memblokir pada /dev/ntsync hingga CloseHandle membangunkannya.
            static WAITER_DONE: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            static PIPE_ARG: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
            WAITER_DONE.store(0, core::sync::atomic::Ordering::Release);
            PIPE_ARG.store(h, core::sync::atomic::Ordering::Release);
            extern "win64" fn pipe_waiter(fn_raw: *mut u8) -> u32 {
                // SAFETY: `fn_raw` adalah alamat fungsi `ConnectNamedPipe`.
                let f: extern "win64" fn(u64, *mut crate::win64_api::OverlappedLayout) -> i32 =
                    unsafe { core::mem::transmute(fn_raw) };
                let _ = f(
                    PIPE_ARG.load(core::sync::atomic::Ordering::Acquire),
                    core::ptr::null_mut(),
                );
                WAITER_DONE.store(1, core::sync::atomic::Ordering::Release);
                0
            }
            let th = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(pipe_waiter),
                core::ptr::with_exposed_provenance_mut::<u8>(
                    usize::try_from(connect_va.as_u64()).unwrap_or(0),
                ),
                0,
                core::ptr::null_mut(),
            );
            assert_ne!(th, 0);
            let _ = crate::syscall::sys_nanosleep(15_000_000);
            assert_eq!(
                WAITER_DONE.load(core::sync::atomic::Ordering::Acquire),
                0,
                "synchronous ConnectNamedPipe must block instead of failing immediately"
            );
            assert_eq!(crate::win64_api::win64_close_handle(h), 1);
            assert_eq!(crate::win64_api::win64_wait_for_single_object(th, 5000), 0);
            assert_eq!(WAITER_DONE.load(core::sync::atomic::Ordering::Acquire), 1);
            let _ = crate::win64_api::win64_close_handle(th);
        }
    }

    #[test]
    fn cef_os_wave5b_named_pipe_timeout_returns_true_and_io_reports_broken_pipe() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win64_api::tests::make_test_state_for_sibling();
        let lock = crate::sync_primitives::FutexLock::new(state);
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let Some(create_va) = resolve_kernel32_wave5b_symbol("CreateNamedPipeA") else {
            panic!("missing CreateNamedPipeA");
        };
        let Some(connect_va) = resolve_kernel32_wave5b_symbol("ConnectNamedPipe") else {
            panic!("missing ConnectNamedPipe");
        };
        let Some(read_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("ReadFile")) else {
            panic!("missing ReadFile");
        };
        let Some(write_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("WriteFile")) else {
            panic!("missing WriteFile");
        };
        let Some(ftype_va) = crate::win64_api::resolve_kernel32_symbol(SymbolLookup::Name("GetFileType")) else {
            panic!("missing GetFileType");
        };

        // SAFETY: Memanggil fungsi `extern "win64"` yang diresolusi dari tabel kernel32.
        unsafe {
            let create_pipe: extern "win64" fn(
                *const u8,
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
                *const u8,
            ) -> u64 = core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(create_va.as_u64()).unwrap_or(0),
            ));
            let get_file_type: extern "win64" fn(u64) -> u32 = core::mem::transmute(
                core::ptr::with_exposed_provenance::<()>(usize::try_from(ftype_va.as_u64()).unwrap_or(0)),
            );

            let h = create_pipe(
                c"\\\\.\\pipe\\test_timeout_eof_pipe".as_ptr().cast::<u8>(),
                3,
                0,
                1,
                4096,
                4096,
                50,
                core::ptr::null(),
            );
            assert_ne!(h, 0);
            assert_ne!(h, u64::MAX);
            assert_eq!(get_file_type(h), 3, "named pipe must report FILE_TYPE_PIPE (3)");

            static CONNECT_RC: core::sync::atomic::AtomicI32 =
                core::sync::atomic::AtomicI32::new(-1);
            static READ_ERR: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            static WRITE_ERR: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            static CLOSED_READ_ERR: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            static IO_OK_MASK: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            static TIMEOUT_PIPE: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);
            static READ_FN_ADDR: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);
            static WRITE_FN_ADDR: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);

            CONNECT_RC.store(-1, core::sync::atomic::Ordering::Release);
            READ_ERR.store(0, core::sync::atomic::Ordering::Release);
            WRITE_ERR.store(0, core::sync::atomic::Ordering::Release);
            CLOSED_READ_ERR.store(0, core::sync::atomic::Ordering::Release);
            IO_OK_MASK.store(0, core::sync::atomic::Ordering::Release);
            TIMEOUT_PIPE.store(h, core::sync::atomic::Ordering::Release);
            READ_FN_ADDR.store(read_va.as_u64(), core::sync::atomic::Ordering::Release);
            WRITE_FN_ADDR.store(write_va.as_u64(), core::sync::atomic::Ordering::Release);

            extern "win64" fn timeout_waiter(fn_raw: *mut u8) -> u32 {
                // SAFETY: `fn_raw` dan alamat fungsi di static adalah simbol kernel32 valid.
                unsafe {
                    let connect_f: extern "win64" fn(
                        u64,
                        *mut crate::win64_api::OverlappedLayout,
                    ) -> i32 = core::mem::transmute(fn_raw);
                    let read_f: extern "win64" fn(u64, *mut u8, u32, *mut u32, *mut u8) -> i32 =
                        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                            usize::try_from(READ_FN_ADDR.load(core::sync::atomic::Ordering::Acquire))
                                .unwrap_or(0),
                        ));
                    let write_f: extern "win64" fn(u64, *const u8, u32, *mut u32, *mut u8) -> i32 =
                        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                            usize::try_from(WRITE_FN_ADDR.load(core::sync::atomic::Ordering::Acquire))
                                .unwrap_or(0),
                        ));

                    let pipe_h = TIMEOUT_PIPE.load(core::sync::atomic::Ordering::Acquire);
                    let rc = connect_f(pipe_h, core::ptr::null_mut());
                    CONNECT_RC.store(rc, core::sync::atomic::Ordering::Release);

                    let mut mask = 0u32;
                    let mut buf = [0u8; 8];
                    let mut n_read = 99u32;
                    if read_f(pipe_h, buf.as_mut_ptr(), 4, &mut n_read, core::ptr::null_mut()) == 0
                        && n_read == 0
                    {
                        mask |= 1;
                    }
                    READ_ERR.store(
                        crate::win64_api::win64_get_last_error(),
                        core::sync::atomic::Ordering::Release,
                    );

                    let mut n_written = 99u32;
                    if write_f(pipe_h, buf.as_ptr(), 4, &mut n_written, core::ptr::null_mut()) == 0
                        && n_written == 0
                    {
                        mask |= 2;
                    }
                    WRITE_ERR.store(
                        crate::win64_api::win64_get_last_error(),
                        core::sync::atomic::Ordering::Release,
                    );

                    if crate::win64_api::win64_close_handle(pipe_h) == 1 {
                        mask |= 4;
                    }
                    if read_f(pipe_h, buf.as_mut_ptr(), 4, &mut n_read, core::ptr::null_mut()) == 0
                    {
                        mask |= 8;
                    }
                    CLOSED_READ_ERR.store(
                        crate::win64_api::win64_get_last_error(),
                        core::sync::atomic::Ordering::Release,
                    );
                    IO_OK_MASK.store(mask, core::sync::atomic::Ordering::Release);
                }
                0
            }

            let th = crate::win64_api::win64_create_thread(
                core::ptr::null_mut(),
                0,
                Some(timeout_waiter),
                core::ptr::with_exposed_provenance_mut::<u8>(
                    usize::try_from(connect_va.as_u64()).unwrap_or(0),
                ),
                0,
                core::ptr::null_mut(),
            );
            assert_ne!(th, 0);
            let wait_rc = crate::win64_api::win64_wait_for_single_object(th, 500);
            if wait_rc != 0 {
                let _ = crate::win64_api::win64_close_handle(h);
                let _ = crate::win64_api::win64_wait_for_single_object(th, 2000);
                let _ = crate::win64_api::win64_close_handle(th);
                panic!("ConnectNamedPipe deadlocked past bounded timeout (wait_rc={wait_rc})");
            }
            let _ = crate::win64_api::win64_close_handle(th);
            assert_eq!(
                CONNECT_RC.load(core::sync::atomic::Ordering::Acquire),
                1,
                "ConnectNamedPipe must return TRUE after bounded wait when no client connects"
            );
            assert_eq!(IO_OK_MASK.load(core::sync::atomic::Ordering::Acquire), 0b1111);
            assert_eq!(READ_ERR.load(core::sync::atomic::Ordering::Acquire), 109);
            assert_eq!(WRITE_ERR.load(core::sync::atomic::Ordering::Acquire), 109);
            assert_eq!(CLOSED_READ_ERR.load(core::sync::atomic::Ordering::Acquire), 6);
        }
    }
}
