// Copyright (c) budicuy by dolphin developer 2026
//! Stub terinstrumentasi `define_traced_stub!` untuk sisa simbol dingin `kernel32.dll` Wave 3A.

use portable_executable::VirtualAddress;

use crate::define_traced_stub;
use crate::traced_stub::StubReturnKind;

define_traced_stub!(stub_attach_console, "kernel32.dll", "AttachConsole", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_cancel_io, "kernel32.dll", "CancelIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_close_threadpool, "kernel32.dll", "CloseThreadpool", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_cleanup_group, "kernel32.dll", "CloseThreadpoolCleanupGroup", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_cleanup_group_members, "kernel32.dll", "CloseThreadpoolCleanupGroupMembers", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_io, "kernel32.dll", "CloseThreadpoolIo", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_timer, "kernel32.dll", "CloseThreadpoolTimer", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_wait, "kernel32.dll", "CloseThreadpoolWait", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_work, "kernel32.dll", "CloseThreadpoolWork", StubReturnKind::Zero);
define_traced_stub!(stub_convert_fiber_to_thread, "kernel32.dll", "ConvertFiberToThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_convert_thread_to_fiber, "kernel32.dll", "ConvertThreadToFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_copy_file_w, "kernel32.dll", "CopyFileW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_fiber, "kernel32.dll", "CreateFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool, "kernel32.dll", "CreateThreadpool", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_cleanup_group, "kernel32.dll", "CreateThreadpoolCleanupGroup", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_io, "kernel32.dll", "CreateThreadpoolIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_timer, "kernel32.dll", "CreateThreadpoolTimer", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_wait, "kernel32.dll", "CreateThreadpoolWait", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_work, "kernel32.dll", "CreateThreadpoolWork", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_waitable_timer_a, "kernel32.dll", "CreateWaitableTimerA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_debug_break, "kernel32.dll", "DebugBreak", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_delete_fiber, "kernel32.dll", "DeleteFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_resource_names_w, "kernel32.dll", "EnumResourceNamesW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_system_firmware_tables, "kernel32.dll", "EnumSystemFirmwareTables", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_system_locales_w, "kernel32.dll", "EnumSystemLocalesW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_file_time_to_local_file_time, "kernel32.dll", "FileTimeToLocalFileTime", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_file_time_to_system_time, "kernel32.dll", "FileTimeToSystemTime", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_find_resource_w, "kernel32.dll", "FindResourceW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_flush_console_input_buffer, "kernel32.dll", "FlushConsoleInputBuffer", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_format_message_w, "kernel32.dll", "FormatMessageW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_console_screen_buffer_info, "kernel32.dll", "GetConsoleScreenBufferInfo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_date_format_w, "kernel32.dll", "GetDateFormatW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_dynamic_time_zone_information, "kernel32.dll", "GetDynamicTimeZoneInformation", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_file_information_by_handle, "kernel32.dll", "GetFileInformationByHandle", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_final_path_name_by_handle_a, "kernel32.dll", "GetFinalPathNameByHandleA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_final_path_name_by_handle_w, "kernel32.dll", "GetFinalPathNameByHandleW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_locale_info_w, "kernel32.dll", "GetLocaleInfoW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_logical_processor_information, "kernel32.dll", "GetLogicalProcessorInformation", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_logical_processor_information_ex, "kernel32.dll", "GetLogicalProcessorInformationEx", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_overlapped_result, "kernel32.dll", "GetOverlappedResult", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_system_firmware_table, "kernel32.dll", "GetSystemFirmwareTable", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_system_power_status, "kernel32.dll", "GetSystemPowerStatus", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_system_times, "kernel32.dll", "GetSystemTimes", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_time_format_w, "kernel32.dll", "GetTimeFormatW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_global_memory_status, "kernel32.dll", "GlobalMemoryStatus", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_heap_query_information, "kernel32.dll", "HeapQueryInformation", StubReturnKind::Win32Error(120));
extern "win64" fn k32_enum_process_modules(
    _process: u64,
    lph_module: *mut u64,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    if lpcb_needed.is_null() {
        return 0;
    }
    let handles = crate::win64_api::with_active_runtime(|state| {
        let mut out = smallvec::SmallVec::<[u64; 64]>::new();
        for m in state.module_loader.modules().entries() {
            if !out.contains(&m.handle.0) {
                out.push(m.handle.0);
            }
        }
        for b in state.module_loader.builtins().entries() {
            if !out.contains(&b.handle.0) {
                out.push(b.handle.0);
            }
        }
        out
    })
    .unwrap_or_default();
    let total_bytes = u32::try_from(handles.len().saturating_mul(8)).unwrap_or(u32::MAX);
    // SAFETY: `lpcb_needed` diverifikasi non-null dan writable 4 byte.
    unsafe { lpcb_needed.write_unaligned(total_bytes) };
    if !lph_module.is_null() && cb >= 8 {
        let max_slots = usize::try_from(cb / 8).unwrap_or(0);
        for (idx, &h) in handles.iter().take(max_slots).enumerate() {
            // SAFETY: `idx < max_slots <= cb / 8` berada di dalam buffer `lph_module`.
            unsafe { lph_module.add(idx).write_unaligned(h) };
        }
    }
    1
}

extern "win64" fn k32_enum_process_modules_ex(
    process: u64,
    lph_module: *mut u64,
    cb: u32,
    lpcb_needed: *mut u32,
    _filter_flag: u32,
) -> i32 {
    k32_enum_process_modules(process, lph_module, cb, lpcb_needed)
}
define_traced_stub!(stub_k32_get_mapped_file_name_w, "kernel32.dll", "K32GetMappedFileNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_k32_get_process_image_file_name_w, "kernel32.dll", "K32GetProcessImageFileNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_k32_query_working_set, "kernel32.dll", "K32QueryWorkingSet", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_load_resource, "kernel32.dll", "LoadResource", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_lock_resource, "kernel32.dll", "LockResource", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_module32_next_w, "kernel32.dll", "Module32NextW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_move_file_ex_w, "kernel32.dll", "MoveFileExW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_move_file_w, "kernel32.dll", "MoveFileW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_event_a, "kernel32.dll", "OpenEventA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_event_w, "kernel32.dll", "OpenEventW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_file_by_id, "kernel32.dll", "OpenFileById", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_file_mapping_w, "kernel32.dll", "OpenFileMappingW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_thread, "kernel32.dll", "OpenThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_peek_named_pipe, "kernel32.dll", "PeekNamedPipe", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_query_dos_device_w, "kernel32.dll", "QueryDosDeviceW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_queue_user_a_p_c, "kernel32.dll", "QueueUserAPC", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_a, "kernel32.dll", "ReadConsoleA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_input_a, "kernel32.dll", "ReadConsoleInputA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_input_w, "kernel32.dll", "ReadConsoleInputW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_w, "kernel32.dll", "ReadConsoleW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_process_memory, "kernel32.dll", "ReadProcessMemory", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_register_wait_for_single_object, "kernel32.dll", "RegisterWaitForSingleObject", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_replace_file_w, "kernel32.dll", "ReplaceFileW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_add_function_table, "kernel32.dll", "RtlAddFunctionTable", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_capture_stack_back_trace, "kernel32.dll", "RtlCaptureStackBackTrace", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_unwind, "kernel32.dll", "RtlUnwind", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_console_text_attribute, "kernel32.dll", "SetConsoleTextAttribute", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_file_information_by_handle, "kernel32.dll", "SetFileInformationByHandle", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_thread_context, "kernel32.dll", "SetThreadContext", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_thread_stack_guarantee, "kernel32.dll", "SetThreadStackGuarantee", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_threadpool_thread_maximum, "kernel32.dll", "SetThreadpoolThreadMaximum", StubReturnKind::Zero);
define_traced_stub!(stub_set_threadpool_thread_minimum, "kernel32.dll", "SetThreadpoolThreadMinimum", StubReturnKind::Zero);
define_traced_stub!(stub_set_threadpool_timer, "kernel32.dll", "SetThreadpoolTimer", StubReturnKind::Zero);
define_traced_stub!(stub_set_threadpool_wait, "kernel32.dll", "SetThreadpoolWait", StubReturnKind::Zero);
define_traced_stub!(stub_set_waitable_timer, "kernel32.dll", "SetWaitableTimer", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_sizeof_resource, "kernel32.dll", "SizeofResource", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_start_threadpool_io, "kernel32.dll", "StartThreadpoolIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_submit_threadpool_work, "kernel32.dll", "SubmitThreadpoolWork", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_switch_to_fiber, "kernel32.dll", "SwitchToFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_system_time_to_file_time, "kernel32.dll", "SystemTimeToFileTime", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_system_time_to_tz_specific_local_time, "kernel32.dll", "SystemTimeToTzSpecificLocalTime", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_terminate_thread, "kernel32.dll", "TerminateThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_thread32_next, "kernel32.dll", "Thread32Next", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_virtual_protect_ex, "kernel32.dll", "VirtualProtectEx", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_virtual_query_ex, "kernel32.dll", "VirtualQueryEx", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_wow64_disable_wow64_fs_redirection, "kernel32.dll", "Wow64DisableWow64FsRedirection", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_wow64_enable_wow64_fs_redirection, "kernel32.dll", "Wow64EnableWow64FsRedirection", StubReturnKind::One);

/// resolve_kernel32_wave3a_stub - Mengembalikan alamat stub terinstrumentasi untuk simbol dingin `kernel32.dll`.
pub fn resolve_kernel32_wave3a_stub(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AttachConsole" => (stub_attach_console as *const ()).addr(),
        "CancelIo" => (stub_cancel_io as *const ()).addr(),
        "CloseThreadpool" => (stub_close_threadpool as *const ()).addr(),
        "CloseThreadpoolCleanupGroup" => (stub_close_threadpool_cleanup_group as *const ()).addr(),
        "CloseThreadpoolCleanupGroupMembers" => (stub_close_threadpool_cleanup_group_members as *const ()).addr(),
        "CloseThreadpoolIo" => (stub_close_threadpool_io as *const ()).addr(),
        "CloseThreadpoolTimer" => (stub_close_threadpool_timer as *const ()).addr(),
        "CloseThreadpoolWait" => (stub_close_threadpool_wait as *const ()).addr(),
        "CloseThreadpoolWork" => (stub_close_threadpool_work as *const ()).addr(),
        "ConvertFiberToThread" => (stub_convert_fiber_to_thread as *const ()).addr(),
        "ConvertThreadToFiber" => (stub_convert_thread_to_fiber as *const ()).addr(),
        "CopyFileW" => (stub_copy_file_w as *const ()).addr(),
        "CreateFiber" => (stub_create_fiber as *const ()).addr(),
        "CreateThreadpool" => (stub_create_threadpool as *const ()).addr(),
        "CreateThreadpoolCleanupGroup" => (stub_create_threadpool_cleanup_group as *const ()).addr(),
        "CreateThreadpoolIo" => (stub_create_threadpool_io as *const ()).addr(),
        "CreateThreadpoolTimer" => (stub_create_threadpool_timer as *const ()).addr(),
        "CreateThreadpoolWait" => (stub_create_threadpool_wait as *const ()).addr(),
        "CreateThreadpoolWork" => (stub_create_threadpool_work as *const ()).addr(),
        "CreateWaitableTimerA" => (stub_create_waitable_timer_a as *const ()).addr(),
        "DebugBreak" => (stub_debug_break as *const ()).addr(),
        "DeleteFiber" => (stub_delete_fiber as *const ()).addr(),
        "EnumResourceNamesW" => (stub_enum_resource_names_w as *const ()).addr(),
        "EnumSystemFirmwareTables" => (stub_enum_system_firmware_tables as *const ()).addr(),
        "EnumSystemLocalesW" => (stub_enum_system_locales_w as *const ()).addr(),
        "FileTimeToLocalFileTime" => (stub_file_time_to_local_file_time as *const ()).addr(),
        "FileTimeToSystemTime" => (stub_file_time_to_system_time as *const ()).addr(),
        "FindResourceW" => (stub_find_resource_w as *const ()).addr(),
        "FlushConsoleInputBuffer" => (stub_flush_console_input_buffer as *const ()).addr(),
        "FormatMessageW" => (stub_format_message_w as *const ()).addr(),
        "GetConsoleScreenBufferInfo" => (stub_get_console_screen_buffer_info as *const ()).addr(),
        "GetDateFormatW" => (stub_get_date_format_w as *const ()).addr(),
        "GetDynamicTimeZoneInformation" => (stub_get_dynamic_time_zone_information as *const ()).addr(),
        "GetFileInformationByHandle" => (stub_get_file_information_by_handle as *const ()).addr(),
        "GetFinalPathNameByHandleA" => (stub_get_final_path_name_by_handle_a as *const ()).addr(),
        "GetFinalPathNameByHandleW" => (stub_get_final_path_name_by_handle_w as *const ()).addr(),
        "GetLocaleInfoW" => (stub_get_locale_info_w as *const ()).addr(),
        "GetLogicalProcessorInformation" => (stub_get_logical_processor_information as *const ()).addr(),
        "GetLogicalProcessorInformationEx" => (stub_get_logical_processor_information_ex as *const ()).addr(),
        "GetOverlappedResult" => (stub_get_overlapped_result as *const ()).addr(),
        "GetSystemFirmwareTable" => (stub_get_system_firmware_table as *const ()).addr(),
        "GetSystemPowerStatus" => (stub_get_system_power_status as *const ()).addr(),
        "GetSystemTimes" => (stub_get_system_times as *const ()).addr(),
        "GetThreadContext" => (crate::thread_suspend::k32_get_thread_context as *const ()).addr(),
        "GetTimeFormatW" => (stub_get_time_format_w as *const ()).addr(),
        "GlobalMemoryStatus" => (stub_global_memory_status as *const ()).addr(),
        "HeapQueryInformation" => (stub_heap_query_information as *const ()).addr(),
        "K32EnumProcessModules" => (k32_enum_process_modules as *const ()).addr(),
        "K32EnumProcessModulesEx" => (k32_enum_process_modules_ex as *const ()).addr(),
        "K32GetMappedFileNameW" => (stub_k32_get_mapped_file_name_w as *const ()).addr(),
        "K32GetProcessImageFileNameW" => (stub_k32_get_process_image_file_name_w as *const ()).addr(),
        "K32QueryWorkingSet" => (stub_k32_query_working_set as *const ()).addr(),
        "LoadResource" => (stub_load_resource as *const ()).addr(),
        "LockResource" => (stub_lock_resource as *const ()).addr(),
        "Module32NextW" => (stub_module32_next_w as *const ()).addr(),
        "MoveFileExW" => (stub_move_file_ex_w as *const ()).addr(),
        "MoveFileW" => (stub_move_file_w as *const ()).addr(),
        "OpenEventA" => (stub_open_event_a as *const ()).addr(),
        "OpenEventW" => (stub_open_event_w as *const ()).addr(),
        "OpenFileById" => (stub_open_file_by_id as *const ()).addr(),
        "OpenFileMappingW" => (stub_open_file_mapping_w as *const ()).addr(),
        "OpenThread" => (stub_open_thread as *const ()).addr(),
        "PeekNamedPipe" => (stub_peek_named_pipe as *const ()).addr(),
        "QueryDosDeviceW" => (stub_query_dos_device_w as *const ()).addr(),
        "QueueUserAPC" => (stub_queue_user_a_p_c as *const ()).addr(),
        "ReadConsoleA" => (stub_read_console_a as *const ()).addr(),
        "ReadConsoleInputA" => (stub_read_console_input_a as *const ()).addr(),
        "ReadConsoleInputW" => (stub_read_console_input_w as *const ()).addr(),
        "ReadConsoleW" => (stub_read_console_w as *const ()).addr(),
        "ReadProcessMemory" => (stub_read_process_memory as *const ()).addr(),
        "RegisterWaitForSingleObject" => (stub_register_wait_for_single_object as *const ()).addr(),
        "ReplaceFileW" => (stub_replace_file_w as *const ()).addr(),
        "RtlAddFunctionTable" => (stub_rtl_add_function_table as *const ()).addr(),
        "RtlCaptureStackBackTrace" => (stub_rtl_capture_stack_back_trace as *const ()).addr(),
        "RtlUnwind" => (stub_rtl_unwind as *const ()).addr(),
        "SetConsoleTextAttribute" => (stub_set_console_text_attribute as *const ()).addr(),
        "SetFileInformationByHandle" => (stub_set_file_information_by_handle as *const ()).addr(),
        "SetThreadContext" => (stub_set_thread_context as *const ()).addr(),
        "SetThreadStackGuarantee" => (stub_set_thread_stack_guarantee as *const ()).addr(),
        "SetThreadpoolThreadMaximum" => (stub_set_threadpool_thread_maximum as *const ()).addr(),
        "SetThreadpoolThreadMinimum" => (stub_set_threadpool_thread_minimum as *const ()).addr(),
        "SetThreadpoolTimer" => (stub_set_threadpool_timer as *const ()).addr(),
        "SetThreadpoolWait" => (stub_set_threadpool_wait as *const ()).addr(),
        "SetWaitableTimer" => (stub_set_waitable_timer as *const ()).addr(),
        "SizeofResource" => (stub_sizeof_resource as *const ()).addr(),
        "StartThreadpoolIo" => (stub_start_threadpool_io as *const ()).addr(),
        "SubmitThreadpoolWork" => (stub_submit_threadpool_work as *const ()).addr(),
        "SuspendThread" => (crate::thread_suspend::k32_suspend_thread as *const ()).addr(),
        "SwitchToFiber" => (stub_switch_to_fiber as *const ()).addr(),
        "SystemTimeToFileTime" => (stub_system_time_to_file_time as *const ()).addr(),
        "SystemTimeToTzSpecificLocalTime" => (stub_system_time_to_tz_specific_local_time as *const ()).addr(),
        "TerminateThread" => (stub_terminate_thread as *const ()).addr(),
        "Thread32Next" => (stub_thread32_next as *const ()).addr(),
        "VirtualProtectEx" => (stub_virtual_protect_ex as *const ()).addr(),
        "VirtualQueryEx" => (stub_virtual_query_ex as *const ()).addr(),
        "Wow64DisableWow64FsRedirection" => (stub_wow64_disable_wow64_fs_redirection as *const ()).addr(),
        "Wow64EnableWow64FsRedirection" => (stub_wow64_enable_wow64_fs_redirection as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
