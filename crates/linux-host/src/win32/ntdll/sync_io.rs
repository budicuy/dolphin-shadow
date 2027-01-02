// Copyright (c) budicuy by dolphin developer 2026
//! Handler `ntdll.dll` untuk sinkronisasi event, `NtDeviceIoControlFile`, pemetaan `NTSTATUS`->Win32, dan info kompatibilitas.

use super::{STATUS_INVALID_HANDLE, STATUS_SUCCESS, trace_named_call};

/// ntdll_rtl_set_last_win32_error - Menyetel kode error Win32 terakhir pada TEB aktif.
pub(crate) extern "win64" fn ntdll_rtl_set_last_win32_error(err: u32) {
    crate::win32::kernel32::set_last_error_code_inner(err);
}

/// ntdll_wine_get_version - Mengembalikan string versi ABI kompatibilitas.
pub(crate) extern "win64" fn ntdll_wine_get_version() -> *const u8 {
    c"11.0".as_ptr().cast::<u8>()
}

/// ntdll_wine_get_build_id - Mengembalikan pengenal build kompatibilitas.
pub(crate) extern "win64" fn ntdll_wine_get_build_id() -> *const u8 {
    c"wine-11.0".as_ptr().cast::<u8>()
}

/// ntdll_wine_get_host_version - Mengisi pointer nama dan rilis kernel OS host.
pub(crate) extern "win64" fn ntdll_wine_get_host_version(
    sysname: *mut *const u8,
    release: *mut *const u8,
) {
    if !sysname.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `sysname` writable 8 byte bila non-null.
        unsafe { sysname.write_unaligned(c"Linux".as_ptr().cast::<u8>()) };
    }
    if !release.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `release` writable 8 byte bila non-null.
        unsafe { release.write_unaligned(c"6.12.0".as_ptr().cast::<u8>()) };
    }
}

/// ntdll_wine_dbg_output - Sink output diagnostik kompatibilitas Wine (`__wine_dbg_output`).
///
/// Menulis ke `stderr` hanya apabila `DEBUG_INFO=1` aktif atau user menyetel override eksplisit
/// non-`none` pada `DXVK_LOG_LEVEL`/`VKD3D_DEBUG`/`VKD3D_SHADER_DEBUG`.
pub(crate) extern "win64" fn ntdll_wine_dbg_output(msg: *const u8) -> i32 {
    if !crate::debug::is_wine_dbg_enabled() || msg.is_null() {
        return 0;
    }
    let mut len = 0usize;
    // SAFETY: Pemanggil Wine/DXVK menjamin string C berakhir `\0`.
    while len < 4096 && unsafe { msg.add(len).read() } != 0 {
        len += 1;
    }
    if len == 0 {
        return 0;
    }
    // SAFETY: Rentang `[msg, msg + len)` valid selama panggilan.
    let bytes = unsafe { core::slice::from_raw_parts(msg, len) };
    crate::debug::emit_wine_dbg_bytes(bytes);
    i32::try_from(len).unwrap_or(i32::MAX)
}

/// ntdll_nt_set_event - Mensinyalkan objek event Win32 dan mengembalikan `NTSTATUS`.
pub(crate) extern "win64" fn ntdll_nt_set_event(event_handle: u64, prev_state: *mut i32) -> u32 {
    let ok = crate::win32::kernel32::signal_win32_event(event_handle);
    if !prev_state.is_null() {
        // SAFETY: `prev_state` non-null writable 4 byte.
        unsafe { prev_state.write_unaligned(0) };
    }
    let status = if ok != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    };
    trace_named_call("ntdll.dll", "NtSetEvent", u64::from(status));
    status
}

/// ntdll_nt_wait_for_single_object - Menunggu satu objek sinkronisasi NT dengan timeout 100ns.
pub(crate) extern "win64" fn ntdll_nt_wait_for_single_object(
    handle: u64,
    _alertable: u8,
    timeout: *const i64,
) -> u32 {
    let ms = if timeout.is_null() {
        u32::MAX
    } else {
        // SAFETY: `timeout` non-null readable 8 byte.
        let v = unsafe { timeout.read_unaligned() };
        if v == 0 {
            0
        } else if v < 0 {
            u32::try_from(v.unsigned_abs() / 10_000).unwrap_or(u32::MAX - 1)
        } else {
            1
        }
    };
    let rc = crate::win32::kernel32::win64_wait_for_single_object(handle, ms);
    let status = match rc {
        0 => STATUS_SUCCESS,
        0x102 => 0x0000_0102, // STATUS_TIMEOUT
        _ => STATUS_INVALID_HANDLE,
    };
    trace_named_call("ntdll.dll", "NtWaitForSingleObject", u64::from(status));
    status
}

/// ntdll_nt_clear_event - Mengatur ulang objek event Win32 ke nonsignaled.
pub(crate) extern "win64" fn ntdll_nt_clear_event(event_handle: u64) -> u32 {
    let ok = crate::win32::kernel32::win64_reset_event(event_handle);
    let status = if ok != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    };
    trace_named_call("ntdll.dll", "NtClearEvent", u64::from(status));
    status
}

/// ntdll_nt_device_io_control_file - Menyalurkan IOCTL NT ke `DeviceIoControl` dan mengisi `IO_STATUS_BLOCK`.
pub(crate) extern "win64" fn ntdll_nt_device_io_control_file(
    file_handle: u64,
    event_handle: u64,
    _apc_routine: u64,
    _apc_context: u64,
    io_status_block: *mut u8,
    io_control_code: u32,
    input_buffer: *const u8,
    input_buffer_len: u32,
    output_buffer: *mut u8,
    output_buffer_len: u32,
) -> u32 {
    let mut bytes_returned: u32 = 0;
    let ok = crate::win32::kernel32::win64_device_io_control(
        file_handle,
        io_control_code,
        input_buffer,
        input_buffer_len,
        output_buffer,
        output_buffer_len,
        &mut bytes_returned,
        core::ptr::null_mut(),
    );
    let status = if ok != 0 {
        STATUS_SUCCESS
    } else {
        0xC000_0010 // STATUS_INVALID_DEVICE_REQUEST
    };
    if !io_status_block.is_null() {
        // SAFETY: `IO_STATUS_BLOCK` pada x64 berukuran 16 byte (`status: u32`, pad, `information: u64`).
        unsafe {
            io_status_block.cast::<u32>().write_unaligned(status);
            io_status_block
                .add(8)
                .cast::<u64>()
                .write_unaligned(u64::from(bytes_returned));
        }
    }
    if status == STATUS_SUCCESS && event_handle != 0 {
        let _ = crate::win32::kernel32::signal_win32_event(event_handle);
    }
    trace_named_call("ntdll.dll", "NtDeviceIoControlFile", u64::from(status));
    status
}

/// ntdll_rtl_nt_status_to_dos_error - Konversi standar `NTSTATUS` ke kode error Win32.
pub(crate) extern "win64" fn ntdll_rtl_nt_status_to_dos_error(status: u32) -> u32 {
    match status {
        0 => 0,
        0x0000_0102 => 258, // STATUS_TIMEOUT -> WAIT_TIMEOUT
        0x0000_0103 => 997, // STATUS_PENDING -> ERROR_IO_PENDING
        0x8000_0005 => 234, // STATUS_BUFFER_OVERFLOW -> ERROR_MORE_DATA
        0x8000_001A => 259, // STATUS_NO_MORE_ENTRIES -> ERROR_NO_MORE_ITEMS
        0xC000_0001 => 31,  // STATUS_UNSUCCESSFUL -> ERROR_GEN_FAILURE
        0xC000_0002 => 1,   // STATUS_NOT_IMPLEMENTED -> ERROR_INVALID_FUNCTION
        0xC000_0003 => 87,  // STATUS_INVALID_INFO_CLASS -> ERROR_INVALID_PARAMETER
        0xC000_0004 => 24,  // STATUS_INFO_LENGTH_MISMATCH -> ERROR_BAD_LENGTH
        0xC000_0005 => 998, // STATUS_ACCESS_VIOLATION -> ERROR_NOACCESS
        0xC000_0008 => 6,   // STATUS_INVALID_HANDLE -> ERROR_INVALID_HANDLE
        0xC000_000D => 87,  // STATUS_INVALID_PARAMETER -> ERROR_INVALID_PARAMETER
        0xC000_000E => 2,   // STATUS_NO_SUCH_DEVICE -> ERROR_FILE_NOT_FOUND
        0xC000_000F => 2,   // STATUS_NO_SUCH_FILE -> ERROR_FILE_NOT_FOUND
        0xC000_0010 => 1,   // STATUS_INVALID_DEVICE_REQUEST -> ERROR_INVALID_FUNCTION
        0xC000_0011 => 38,  // STATUS_END_OF_FILE -> ERROR_HANDLE_EOF
        0xC000_0017 => 14,  // STATUS_NO_MEMORY -> ERROR_OUTOFMEMORY
        0xC000_0022 => 5,   // STATUS_ACCESS_DENIED -> ERROR_ACCESS_DENIED
        0xC000_0023 => 122, // STATUS_BUFFER_TOO_SMALL -> ERROR_INSUFFICIENT_BUFFER
        0xC000_0024 => 6,   // STATUS_OBJECT_TYPE_MISMATCH -> ERROR_INVALID_HANDLE
        0xC000_0033 => 123, // STATUS_OBJECT_NAME_INVALID -> ERROR_INVALID_NAME
        0xC000_0034 => 2,   // STATUS_OBJECT_NAME_NOT_FOUND -> ERROR_FILE_NOT_FOUND
        0xC000_0035 => 183, // STATUS_OBJECT_NAME_COLLISION -> ERROR_ALREADY_EXISTS
        0xC000_003A => 3,   // STATUS_OBJECT_PATH_NOT_FOUND -> ERROR_PATH_NOT_FOUND
        0xC000_0043 => 32,  // STATUS_SHARING_VIOLATION -> ERROR_SHARING_VIOLATION
        0xC000_00BA => 5,   // STATUS_FILE_IS_A_DIRECTORY -> ERROR_ACCESS_DENIED
        0xC000_00BB => 50,  // STATUS_NOT_SUPPORTED -> ERROR_NOT_SUPPORTED
        _ => 317,
    }
}

/// resolve_ntdll_rtl_forward - Memetakan ekspor `Rtl*`/`VerSetConditionMask` `ntdll.dll` ke handler `kernel32`.
pub(crate) fn resolve_ntdll_rtl_forward(name: &str) -> Option<portable_executable::VirtualAddress> {
    let k32_name = match name {
        "RtlAcquireSRWLockExclusive" => "AcquireSRWLockExclusive",
        "RtlAcquireSRWLockShared" => "AcquireSRWLockShared",
        "RtlReleaseSRWLockExclusive" => "ReleaseSRWLockExclusive",
        "RtlReleaseSRWLockShared" => "ReleaseSRWLockShared",
        "RtlInitializeSRWLock" => "InitializeSRWLock",
        "RtlTryAcquireSRWLockExclusive" => "TryAcquireSRWLockExclusive",
        "RtlInitializeCriticalSection" => "InitializeCriticalSection",
        "RtlEnterCriticalSection" => "EnterCriticalSection",
        "RtlLeaveCriticalSection" => "LeaveCriticalSection",
        "RtlDeleteCriticalSection" => "DeleteCriticalSection",
        "RtlTryEnterCriticalSection" => "TryEnterCriticalSection",
        "RtlAllocateHeap" => "HeapAlloc",
        "RtlReAllocateHeap" => "HeapReAlloc",
        "RtlSizeHeap" => "HeapSize",
        "RtlEncodePointer" => "EncodePointer",
        "RtlExitUserThread" => "ExitThread",
        "RtlInitializeSListHead" => "InitializeSListHead",
        "RtlInterlockedPushEntrySList" => "InterlockedPushEntrySList",
        "RtlInterlockedPopEntrySList" => "InterlockedPopEntrySList",
        "RtlInterlockedFlushSList" => "InterlockedFlushSList",
        "RtlQueryDepthSList" => "QueryDepthSList",
        "RtlUnwindEx" => "RtlUnwindEx",
        "RtlVirtualUnwind" => "RtlVirtualUnwind",
        "RtlFreeHeap" => "HeapFree",
        "RtlLookupFunctionEntry" => "RtlLookupFunctionEntry",
        "RtlCaptureContext" => "RtlCaptureContext",
        "RtlRestoreContext" => "RtlRestoreContext",
        "RtlInitializeCriticalSectionEx" => "InitializeCriticalSectionEx",
        "RtlInitializeCriticalSectionAndSpinCount" => "InitializeCriticalSectionAndSpinCount",
        "RtlInitializeConditionVariable" => "InitializeConditionVariable",
        "RtlWakeConditionVariable" => "WakeConditionVariable",
        "RtlWakeAllConditionVariable" => "WakeAllConditionVariable",
        "RtlRestoreLastWin32Error" => "SetLastError",
        "RtlRaiseException" => "RaiseException",
        "RtlUnwind" => "RtlUnwind",
        "RtlRunOnceExecuteOnce" => "InitOnceExecuteOnce",
        "RtlQueryPerformanceCounter" => "QueryPerformanceCounter",
        "RtlQueryPerformanceFrequency" => "QueryPerformanceFrequency",
        "RtlExitUserProcess" => "ExitProcess",
        "VerSetConditionMask" => "VerSetConditionMask",
        _ => return None,
    };
    crate::win32::kernel32::resolve_kernel32_symbol(portable_executable::SymbolLookup::Name(
        k32_name,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_wine_dbg_output_gates_strictly_on_debug_info_flag() {
        crate::debug::with_debug_flag_for_test(false, || {
            assert_eq!(ntdll_wine_dbg_output(c"hello\n".as_ptr().cast()), 0);
        });
        crate::debug::with_debug_flag_for_test(true, || {
            assert_eq!(ntdll_wine_dbg_output(c"hello\n".as_ptr().cast()), 6);
        });
    }

    #[test]
    fn debug_wine_dbg_output_honors_explicit_override_when_debug_disabled() {
        crate::debug::with_debug_flag_for_test(false, || {
            crate::debug::set_wine_dbg_override(false);
            assert_eq!(ntdll_wine_dbg_output(c"hello\n".as_ptr().cast()), 0);
            crate::debug::set_wine_dbg_override(true);
            assert_eq!(ntdll_wine_dbg_output(c"hello\n".as_ptr().cast()), 6);
            crate::debug::set_wine_dbg_override(false);
        });
    }
}
