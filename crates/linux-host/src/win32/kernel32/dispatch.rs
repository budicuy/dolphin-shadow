// Copyright (c) budicuy by dolphin developer 2026
//! Resolver kanonik `resolve_kernel32_symbol` dan pemetaan `handler_address` untuk `SymbolId`.

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::symbols::{SymbolId, SymbolRegistry};

use super::*;

/// resolve_kernel32_symbol - Callback `BuiltinModuleRegistry` untuk `kernel32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada tabel `kernel32.dll`.
///
/// # Context
/// Dipakai oleh `ModuleLoader` saat resolusi impor maupun `GetProcAddress`.
pub fn resolve_kernel32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("kernel32.dll", name) {
        return Some(handler_address(id));
    }
    super::resolve_kernel32_ext_symbol(name)
        .or_else(|| super::compat_ext::resolve_kernel32_compat_ext_symbol(name))
}

/// handler_address - Mengembalikan `VirtualAddress` handler `extern "win64"` untuk `id`.
///
/// # Parameters
/// - `id`: Varian `SymbolId` (Milestone 0 + Wave 1A).
///
/// # Returns
/// `VirtualAddress` alamat fungsi handler di binary host.
///
/// # Context
/// Melayani seluruh simbol `kernel32.dll` dan `msvcrt.dll` yang terdaftar.
pub fn handler_address(id: SymbolId) -> VirtualAddress {
    if let Some(addr) = crate::win32::msvcrt::handler_address(id) {
        return addr;
    }
    if let Some(addr) = crate::win32::advapi32::dxvk_base::handler_address(id) {
        return addr;
    }
    let raw = match id {
        SymbolId::GetStdHandle => (win64_get_std_handle as *const ()).addr(),
        SymbolId::WriteFile => (win64_write_file as *const ()).addr(),
        SymbolId::WriteConsoleW => (win64_write_console_w as *const ()).addr(),
        SymbolId::GetFileType => (win64_get_file_type as *const ()).addr(),
        SymbolId::ExitProcess => (win64_exit_process as *const ()).addr(),
        SymbolId::GetCurrentProcessId => (win64_get_current_process_id as *const ()).addr(),
        SymbolId::GetCurrentThreadId => (win64_get_current_thread_id as *const ()).addr(),
        SymbolId::GetLastError => (win64_get_last_error as *const ()).addr(),
        SymbolId::SetLastError => (win64_set_last_error as *const ()).addr(),
        SymbolId::GetProcessHeap => (win64_get_process_heap as *const ()).addr(),
        SymbolId::HeapAlloc => (win64_heap_alloc as *const ()).addr(),
        SymbolId::HeapReAlloc => (win64_heap_realloc as *const ()).addr(),
        SymbolId::HeapFree => (win64_heap_free as *const ()).addr(),
        SymbolId::VirtualAlloc => (win64_virtual_alloc as *const ()).addr(),
        SymbolId::VirtualFree => (win64_virtual_free as *const ()).addr(),
        SymbolId::TlsAlloc => (win64_tls_alloc as *const ()).addr(),
        SymbolId::TlsGetValue => (win64_tls_get_value as *const ()).addr(),
        SymbolId::TlsSetValue => (win64_tls_set_value as *const ()).addr(),
        SymbolId::TlsFree => (win64_tls_free as *const ()).addr(),
        SymbolId::CreateEventW => (win64_create_event_w as *const ()).addr(),
        SymbolId::SetEvent => (win64_set_event as *const ()).addr(),
        SymbolId::ResetEvent => (win64_reset_event as *const ()).addr(),
        SymbolId::WaitForSingleObject => (win64_wait_for_single_object as *const ()).addr(),
        SymbolId::CloseHandle => (win64_close_handle as *const ()).addr(),
        SymbolId::LoadLibraryA => (win64_load_library_a as *const ()).addr(),
        SymbolId::LoadLibraryW => (win64_load_library_w as *const ()).addr(),
        SymbolId::FreeLibrary => (win64_free_library as *const ()).addr(),
        SymbolId::GetModuleHandleA => (win64_get_module_handle_a as *const ()).addr(),
        SymbolId::GetModuleHandleW => (win64_get_module_handle_w as *const ()).addr(),
        SymbolId::GetModuleHandleExA => (win64_get_module_handle_ex_a as *const ()).addr(),
        SymbolId::GetModuleHandleExW => (win64_get_module_handle_ex_w as *const ()).addr(),
        SymbolId::GetProcAddress => (win64_get_proc_address as *const ()).addr(),
        SymbolId::GetModuleFileNameW => (win64_get_module_file_name_w as *const ()).addr(),
        SymbolId::FlsAlloc => (win64_fls_alloc as *const ()).addr(),
        SymbolId::FlsGetValue => (win64_fls_get_value as *const ()).addr(),
        SymbolId::FlsSetValue => (win64_fls_set_value as *const ()).addr(),
        SymbolId::FlsFree => (win64_fls_free as *const ()).addr(),
        SymbolId::QueryPerformanceCounter => (win64_query_performance_counter as *const ()).addr(),
        SymbolId::QueryPerformanceFrequency => {
            (win64_query_performance_frequency as *const ()).addr()
        }
        SymbolId::Sleep => (win64_sleep as *const ()).addr(),
        SymbolId::GetTickCount64 => (win64_get_tick_count_64 as *const ()).addr(),
        SymbolId::GetEnvironmentVariableW => (win64_get_environment_variable_w as *const ()).addr(),
        SymbolId::MultiByteToWideChar => (win64_multi_byte_to_wide_char as *const ()).addr(),
        SymbolId::CreateFileA => (win64_create_file_a as *const ()).addr(),
        SymbolId::CreateFileW => (win64_create_file_w as *const ()).addr(),
        SymbolId::ReadFile => (win64_read_file as *const ()).addr(),
        SymbolId::SetFilePointerEx => (win64_set_file_pointer_ex as *const ()).addr(),
        SymbolId::GetFileSizeEx => (win64_get_file_size_ex as *const ()).addr(),
        SymbolId::CreateDirectoryW => (win64_create_directory_w as *const ()).addr(),
        SymbolId::FlushFileBuffers => (win64_flush_file_buffers as *const ()).addr(),
        SymbolId::CreateThread => (win64_create_thread as *const ()).addr(),
        SymbolId::ExitThread => (win64_exit_thread as *const ()).addr(),
        SymbolId::GetExitCodeThread => (win64_get_exit_code_thread as *const ()).addr(),
        SymbolId::GetThreadId => (win64_get_thread_id as *const ()).addr(),
        SymbolId::GetCurrentThread => (win64_get_current_thread as *const ()).addr(),
        SymbolId::GetCurrentProcess => (win64_get_current_process as *const ()).addr(),
        SymbolId::DuplicateHandle => (win64_duplicate_handle as *const ()).addr(),
        SymbolId::CreateEventA => (win64_create_event_a as *const ()).addr(),
        SymbolId::CreateMutexW => (win64_create_mutex_w as *const ()).addr(),
        SymbolId::ReleaseMutex => (win64_release_mutex as *const ()).addr(),
        SymbolId::CreateSemaphoreA => (win64_create_semaphore_a as *const ()).addr(),
        SymbolId::CreateSemaphoreW => (win64_create_semaphore_w as *const ()).addr(),
        SymbolId::ReleaseSemaphore => (win64_release_semaphore as *const ()).addr(),
        SymbolId::WaitForMultipleObjects => (win64_wait_for_multiple_objects as *const ()).addr(),
        SymbolId::InitializeCriticalSection => {
            (win64_initialize_critical_section as *const ()).addr()
        }
        SymbolId::EnterCriticalSection => (win64_enter_critical_section as *const ()).addr(),
        SymbolId::LeaveCriticalSection => (win64_leave_critical_section as *const ()).addr(),
        SymbolId::DeleteCriticalSection => (win64_delete_critical_section as *const ()).addr(),
        SymbolId::InitializeSRWLock => (win64_initialize_srw_lock as *const ()).addr(),
        SymbolId::AcquireSRWLockExclusive => (win64_acquire_srw_lock_exclusive as *const ()).addr(),
        SymbolId::ReleaseSRWLockExclusive => (win64_release_srw_lock_exclusive as *const ()).addr(),
        SymbolId::AcquireSRWLockShared => (win64_acquire_srw_lock_shared as *const ()).addr(),
        SymbolId::ReleaseSRWLockShared => (win64_release_srw_lock_shared as *const ()).addr(),
        SymbolId::InitializeConditionVariable => {
            (win64_initialize_condition_variable as *const ()).addr()
        }
        SymbolId::SleepConditionVariableSRW => {
            (win64_sleep_condition_variable_srw as *const ()).addr()
        }
        SymbolId::WakeConditionVariable => (win64_wake_condition_variable as *const ()).addr(),
        SymbolId::WakeAllConditionVariable => {
            (win64_wake_all_condition_variable as *const ()).addr()
        }
        SymbolId::VirtualProtect => (win64_virtual_protect as *const ()).addr(),
        SymbolId::VirtualQuery => (win64_virtual_query as *const ()).addr(),
        SymbolId::RtlLookupFunctionEntry => (win64_rtl_lookup_function_entry as *const ()).addr(),
        SymbolId::RtlVirtualUnwind => (win64_rtl_virtual_unwind as *const ()).addr(),
        SymbolId::RtlCaptureContext => (win64_rtl_capture_context as *const ()).addr(),
        SymbolId::AddVectoredExceptionHandler => {
            (win64_add_vectored_exception_handler as *const ()).addr()
        }
        SymbolId::RemoveVectoredExceptionHandler => {
            (win64_remove_vectored_exception_handler as *const ()).addr()
        }
        SymbolId::RaiseException => (win64_raise_exception as *const ()).addr(),
        SymbolId::DeleteFileW => (win64_delete_file_w as *const ()).addr(),
        SymbolId::DeviceIoControl => (win64_device_io_control as *const ()).addr(),
        SymbolId::FormatMessageA => (win64_format_message_a as *const ()).addr(),
        SymbolId::GetModuleFileNameA => (win64_get_module_file_name_a as *const ()).addr(),
        SymbolId::GetSystemDirectoryA => (win64_get_system_directory_a as *const ()).addr(),
        SymbolId::GetSystemInfo => (win64_get_system_info as *const ()).addr(),
        SymbolId::GetSystemTimeAsFileTime => (win64_get_system_time_as_file_time as *const ()).addr(),
        SymbolId::GetTempFileNameW => (win64_get_temp_file_name_w as *const ()).addr(),
        SymbolId::GetTempPathW => (win64_get_temp_path_w as *const ()).addr(),
        SymbolId::GetTimeZoneInformation => (win64_get_time_zone_information as *const ()).addr(),
        SymbolId::IsDBCSLeadByteEx => (win64_is_dbcs_lead_byte_ex as *const ()).addr(),
        SymbolId::LocalFree => (win64_local_free as *const ()).addr(),
        SymbolId::ProcessIdToSessionId => (win64_process_id_to_session_id as *const ()).addr(),
        SymbolId::ResumeThread => (crate::runtime::thread::suspend::k32_resume_thread as *const ()).addr(),
        SymbolId::RtlUnwindEx => (win64_rtl_unwind_ex as *const ()).addr(),
        SymbolId::SetThreadPriority => (win64_set_thread_priority as *const ()).addr(),
        SymbolId::SleepConditionVariableCS => {
            (win64_sleep_condition_variable_cs as *const ()).addr()
        }
        SymbolId::SwitchToThread => (win64_switch_to_thread as *const ()).addr(),
        SymbolId::TryEnterCriticalSection => (win64_try_enter_critical_section as *const ()).addr(),
        SymbolId::WaitForSingleObjectEx => (win64_wait_for_single_object_ex as *const ()).addr(),
        SymbolId::WideCharToMultiByte => (win64_wide_char_to_multi_byte as *const ()).addr(),
        _ => 0,
    };
    VirtualAddress::new(u64::try_from(raw).unwrap_or(0))
}

