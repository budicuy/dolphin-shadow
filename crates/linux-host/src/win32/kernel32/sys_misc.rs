// Copyright (c) budicuy by dolphin developer 2026
//! Helper sistem, proses, heap, string ANSI, unwind, dan resolver kelompok IOCP/threadpool `kernel32.dll`.

use core::sync::atomic::{Ordering, fence};
use portable_executable::VirtualAddress;

use super::*;
use super::stubs::GroupAffinityLayout;
use crate::platform::syscall::sys_clock_gettime_monotonic_ns;

// --- System, Heap, Process, String, Unwind, Misc (17 simbol) ---

pub(super) extern "win64" fn k32_create_process_a(
    app_name: *const u8,
    cmd_line: *mut u8,
    proc_attrs: *mut u8,
    thread_attrs: *mut u8,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *mut u8,
    current_dir: *const u8,
    startup_info: *const u8,
    process_info: *mut u8,
) -> i32 {
    let app_w = read_ansi_bytes(app_name).map(|b| ansi_to_wide_nul(&b));
    let mut cmd_w = read_ansi_bytes(cmd_line).map(|b| ansi_to_wide_nul(&b));
    let cwd_w = read_ansi_bytes(current_dir).map(|b| ansi_to_wide_nul(&b));
    let ret = k32_create_process_w(
        app_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        cmd_w.as_mut().map_or(core::ptr::null_mut(), |v| v.as_mut_ptr()),
        u64::try_from(proc_attrs.addr()).unwrap_or(0),
        u64::try_from(thread_attrs.addr()).unwrap_or(0),
        inherit_handles,
        creation_flags,
        u64::try_from(environment.addr()).unwrap_or(0),
        cwd_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        startup_info.cast(),
        process_info.cast(),
    );
    trace_named_call("kernel32.dll", "CreateProcessA", u64::try_from(ret).unwrap_or(0));
    ret
}

pub(super) extern "win64" fn k32_disable_thread_library_calls(_module: u64) -> i32 {
    trace_named_call("kernel32.dll", "DisableThreadLibraryCalls", 1);
    1
}

pub(super) extern "win64" fn k32_flush_process_write_buffers() {
    fence(Ordering::SeqCst);
    trace_named_call("kernel32.dll", "FlushProcessWriteBuffers", 0);
}

pub(super) extern "win64" fn k32_free_library_when_callback_returns(pci: u64, module: u64) {
    if pci != 0
        && let Ok(addr) = usize::try_from(pci)
    {
        let ptr = core::ptr::with_exposed_provenance_mut::<TpCallbackInstance>(addr);
        // SAFETY: `pci` adalah pointer stack-local `TpCallbackInstance` milik worker threadpool saat ini;
        // verifikasi `magic` memastikan instance valid sebelum mencatat `deferred_free_library`.
        unsafe {
            if (*ptr).magic == TP_CALLBACK_INSTANCE_MAGIC {
                (*ptr).deferred_free_library = module;
                trace_named_call("kernel32.dll", "FreeLibraryWhenCallbackReturns", 0);
                return;
            }
        }
    }
    let _ = win64_free_library(module);
    trace_named_call("kernel32.dll", "FreeLibraryWhenCallbackReturns", 0);
}

pub(super) extern "win64" fn k32_free_resource(_res_data: u64) -> i32 {
    trace_named_call("kernel32.dll", "FreeResource", 0);
    0
}

pub(super) extern "win64" fn k32_get_computer_name_ex_w(
    _name_type: u32,
    buffer: *mut u16,
    size_ptr: *mut u32,
) -> i32 {
    const NAME: &[u16] = &[b'H' as u16, b'O' as u16, b'S' as u16, b'T' as u16, 0];
    if size_ptr.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `size_ptr` telah diverifikasi non-null.
    let cap = unsafe { *size_ptr };
    let needed = u32::try_from(NAME.len() - 1).unwrap_or(4);
    if buffer.is_null() || cap <= needed {
        // SAFETY: `size_ptr` valid dan writable.
        unsafe { *size_ptr = needed + 1 };
        set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `buffer` memiliki kapasitas minimal `NAME.len()` unit UTF-16.
    unsafe {
        core::ptr::copy_nonoverlapping(NAME.as_ptr(), buffer, NAME.len());
        *size_ptr = needed;
    }
    trace_named_call("kernel32.dll", "GetComputerNameExW", 1);
    1
}

pub(super) extern "win64" fn k32_get_current_processor_number() -> u32 {
    0
}

pub(super) extern "win64" fn k32_get_numa_highest_node_number(node_out: *mut u32) -> i32 {
    if node_out.is_null() {
        return 0;
    }
    // SAFETY: `node_out` telah diverifikasi non-null.
    unsafe { *node_out = 0 };
    trace_named_call("kernel32.dll", "GetNumaHighestNodeNumber", 1);
    1
}

pub(super) extern "win64" fn k32_get_private_profile_string_w(
    _app_name: *const u16,
    _key_name: *const u16,
    default_ptr: *const u16,
    out_buf: *mut u16,
    out_size: u32,
    _file_name: *const u16,
) -> u32 {
    if out_buf.is_null() || out_size == 0 {
        return 0;
    }
    let cap = usize::try_from(out_size).unwrap_or(1);
    let mut copied = 0usize;
    if !default_ptr.is_null() {
        while copied + 1 < cap {
            // SAFETY: Membaca string UTF-16LE hingga terminator `\0` atau `cap - 1`.
            let ch = unsafe { *default_ptr.add(copied) };
            if ch == 0 {
                break;
            }
            // SAFETY: `copied < cap` menjamin berada di dalam batas `out_buf`.
            unsafe { *out_buf.add(copied) = ch };
            copied += 1;
        }
    }
    // SAFETY: `cap >= 1` dan `copied < cap`.
    unsafe { *out_buf.add(copied) = 0 };
    u32::try_from(copied).unwrap_or(0)
}

pub(super) extern "win64" fn k32_get_thread_times(
    _thread: u64,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> i32 {
    let now_100ns = sys_clock_gettime_monotonic_ns().unwrap_or(0) / 100;
    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !creation.is_null() {
            *creation = 0;
        }
        if !exit.is_null() {
            *exit = 0;
        }
        if !kernel.is_null() {
            *kernel = now_100ns / 4;
        }
        if !user.is_null() {
            *user = now_100ns;
        }
    }
    1
}

pub(super) extern "win64" fn k32_heap_compact(_heap: u64, _flags: u32) -> u64 {
    0
}

pub(super) extern "win64" fn k32_heap_validate(_heap: u64, _flags: u32, _mem: *const u8) -> i32 {
    1
}

pub(super) extern "win64" fn k32_is_wow64_process(_process: u64, wow64_out: *mut i32) -> i32 {
    if wow64_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `wow64_out` telah diverifikasi non-null; runtime ini native 64-bit.
    unsafe { *wow64_out = 0 };
    trace_named_call("kernel32.dll", "IsWow64Process", 1);
    1
}

pub(super) extern "win64" fn k32_query_depth_slist(list_head: *const SListHeaderLayout) -> u16 {
    if list_head.is_null() {
        return 0;
    }
    // SAFETY: `list_head` telah diverifikasi non-null.
    let depth_seq = unsafe { (*list_head).depth_seq };
    u16::try_from(depth_seq & 0xFFFF).unwrap_or(0)
}

pub(super) extern "win64" fn k32_rtl_delete_function_table(_table: u64) -> u8 {
    trace_named_call("kernel32.dll", "RtlDeleteFunctionTable", 1);
    1
}

pub(super) extern "win64" fn k32_lstrcmpi_a(lhs: *const u8, rhs: *const u8) -> i32 {
    if lhs.is_null() && rhs.is_null() {
        return 0;
    }
    if lhs.is_null() {
        return -1;
    }
    if rhs.is_null() {
        return 1;
    }
    for offset in 0..MAX_ANSI_PATH_BYTES {
        // SAFETY: Pembacaan berhenti pada byte terminator `\0` atau ketidakcocokan pertama.
        let (a, b) = unsafe { (*lhs.add(offset), *rhs.add(offset)) };
        let al = a.to_ascii_lowercase();
        let bl = b.to_ascii_lowercase();
        if al != bl {
            return i32::from(al) - i32::from(bl);
        }
        if a == 0 {
            return 0;
        }
    }
    0
}

/// k32_query_full_process_image_name_a - Mengembalikan path citra proses dalam ANSI null-terminated.
pub(crate) extern "win64" fn k32_query_full_process_image_name_a(
    process: u64,
    flags: u32,
    exe_name: *mut u8,
    size_in_out: *mut u32,
) -> i32 {
    if exe_name.is_null() || size_in_out.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "QueryFullProcessImageNameA", 0);
        return 0;
    }
    // SAFETY: `size_in_out` sudah diverifikasi non-null dan writable 4 byte.
    let cap = unsafe { size_in_out.read_unaligned() };
    let mut wide = [0u16; 1024];
    let mut wide_len = u32::try_from(wide.len()).unwrap_or(1024);
    let ok = k32_query_full_process_image_name_w(process, flags, wide.as_mut_ptr(), &mut wide_len);
    if ok == 0 || wide_len == 0 {
        // SAFETY: `size_in_out` sudah diverifikasi non-null.
        unsafe { size_in_out.write_unaligned(0) };
        trace_named_call("kernel32.dll", "QueryFullProcessImageNameA", 0);
        return 0;
    }
    let src_len = usize::try_from(wide_len).unwrap_or(0).min(wide.len());
    let needed_with_nul = src_len.saturating_add(1);
    let cap_usize = usize::try_from(cap).unwrap_or(0);
    if cap_usize < needed_with_nul {
        set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        trace_named_call("kernel32.dll", "QueryFullProcessImageNameA", 0);
        return 0;
    }
    for (idx, &ch) in wide[..src_len].iter().enumerate() {
        let byte = u8::try_from(ch).unwrap_or(b'?');
        // SAFETY: `exe_name` memiliki kapasitas >= `src_len + 1` byte.
        unsafe { exe_name.add(idx).write_unaligned(byte) };
    }
    // SAFETY: Slot null terminator berada di `src_len < cap_usize`.
    unsafe {
        exe_name.add(src_len).write_unaligned(0);
        size_in_out.write_unaligned(u32::try_from(src_len).unwrap_or(0));
    }
    trace_named_call("kernel32.dll", "QueryFullProcessImageNameA", 1);
    1
}

/// k32_get_numa_node_processor_mask - Mengembalikan mask 8 CPU logis (`0x00FF`) untuk node 0.
pub(super) extern "win64" fn k32_get_numa_node_processor_mask(
    node: u8,
    processor_mask: *mut u64,
) -> i32 {
    if processor_mask.is_null() || node != 0 {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "GetNumaNodeProcessorMask", 0);
        return 0;
    }
    // SAFETY: `processor_mask` sudah diverifikasi non-null dan writable 8 byte.
    unsafe { processor_mask.write_unaligned(0x00FF) };
    trace_named_call("kernel32.dll", "GetNumaNodeProcessorMask", 1);
    1
}

/// k32_get_active_processor_group_count - Mengembalikan jumlah grup prosesor aktif (`1`).
pub(super) extern "win64" fn k32_get_active_processor_group_count() -> u16 {
    trace_named_call("kernel32.dll", "GetActiveProcessorGroupCount", 1);
    1
}

/// k32_set_thread_group_affinity - Memvalidasi grup `0` dan mengisi `previous` dengan mask aktif `0x00FF`.
pub(super) extern "win64" fn k32_set_thread_group_affinity(
    _thread: u64,
    group_affinity: *const GroupAffinityLayout,
    previous: *mut GroupAffinityLayout,
) -> i32 {
    if group_affinity.is_null() {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "SetThreadGroupAffinity", 0);
        return 0;
    }
    // SAFETY: `group_affinity` sudah diverifikasi non-null dan berukuran 16 byte.
    let req = unsafe { group_affinity.read_unaligned() };
    if req.group != 0 {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "SetThreadGroupAffinity", 0);
        return 0;
    }
    if !previous.is_null() {
        // SAFETY: `previous` sudah diverifikasi non-null dan writable 16 byte.
        unsafe {
            previous.write_unaligned(GroupAffinityLayout {
                mask: 0x00FF,
                group: 0,
                reserved: [0; 3],
            });
        }
    }
    trace_named_call("kernel32.dll", "SetThreadGroupAffinity", 1);
    1
}

pub(super) extern "win64" fn k32_lstrcpy_a(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    for offset in 0..MAX_ANSI_PATH_BYTES {
        // SAFETY: Menyalin string null-terminated ANSI ke buffer pemanggil.
        let b = unsafe { *src.add(offset) };
        // SAFETY: `dst` menunjuk buffer output valid milik pemanggil.
        unsafe { *dst.add(offset) = b };
        if b == 0 {
            break;
        }
    }
    dst
}

/// resolve_kernel32_iocp_symbol - Meresolusi 45 simbol tambahan `kernel32.dll` Wave 4C.
///
/// # Parameters
/// - `name`: Nama ekspor `kernel32.dll`.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan salah satu dari 45 simbol Wave 4C.
///
/// # Context
/// Dipanggil dari fallback `kernel32_wave3a::resolve_kernel32_ext_symbol`.
/// resolve_kernel32_iocp_symbol - Resolver modul perluasan IOCP dan timer.
pub fn resolve_kernel32_iocp_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "ChangeTimerQueueTimer" => (k32_change_timer_queue_timer as *const ()).addr(),
        "CreateIoCompletionPort" => (k32_create_io_completion_port as *const ()).addr(),
        "CreateProcessA" => (k32_create_process_a as *const ()).addr(),
        "CreateSymbolicLinkW" => (k32_create_symbolic_link_w as *const ()).addr(),
        "CreateTimerQueue" => (k32_create_timer_queue as *const ()).addr(),
        "CreateTimerQueueTimer" => (k32_create_timer_queue_timer as *const ()).addr(),
        "CreateWaitableTimerW" => (k32_create_waitable_timer_w as *const ()).addr(),
        "DeleteFileA" => (k32_delete_file_a as *const ()).addr(),
        "DeleteTimerQueueTimer" => (k32_delete_timer_queue_timer as *const ()).addr(),
        "DisableThreadLibraryCalls" => (k32_disable_thread_library_calls as *const ()).addr(),
        "FlushProcessWriteBuffers" => (k32_flush_process_write_buffers as *const ()).addr(),
        "FreeLibraryWhenCallbackReturns" => {
            (k32_free_library_when_callback_returns as *const ()).addr()
        }
        "FreeResource" => (k32_free_resource as *const ()).addr(),
        "GetComputerNameExW" => (k32_get_computer_name_ex_w as *const ()).addr(),
        "GetCurrentProcessorNumber" => (k32_get_current_processor_number as *const ()).addr(),
        "GetDiskFreeSpaceA" => (k32_get_disk_free_space_a as *const ()).addr(),
        "GetDiskFreeSpaceW" => (k32_get_disk_free_space_w as *const ()).addr(),
        "GetFullPathNameA" => (k32_get_full_path_name_a as *const ()).addr(),
        "GetNumaHighestNodeNumber" => (k32_get_numa_highest_node_number as *const ()).addr(),
        "GetNumaNodeProcessorMask" => (k32_get_numa_node_processor_mask as *const ()).addr(),
        "GetActiveProcessorGroupCount" => {
            (k32_get_active_processor_group_count as *const ()).addr()
        }
        "SetThreadGroupAffinity" => (k32_set_thread_group_affinity as *const ()).addr(),
        "QueryFullProcessImageNameA" => (k32_query_full_process_image_name_a as *const ()).addr(),
        "GetPrivateProfileStringW" => (k32_get_private_profile_string_w as *const ()).addr(),
        "GetQueuedCompletionStatus" => (k32_get_queued_completion_status as *const ()).addr(),
        "GetTempPathA" => (k32_get_temp_path_a as *const ()).addr(),
        "GetThreadTimes" => (k32_get_thread_times as *const ()).addr(),
        "HeapCompact" => (k32_heap_compact as *const ()).addr(),
        "HeapValidate" => (k32_heap_validate as *const ()).addr(),
        "InitOnceExecuteOnce" => (k32_init_once_execute_once as *const ()).addr(),
        "IsWow64Process" => (k32_is_wow64_process as *const ()).addr(),
        "LockFile" => (k32_lock_file as *const ()).addr(),
        "LockFileEx" => (k32_lock_file_ex as *const ()).addr(),
        "lstrcmpiA" => (k32_lstrcmpi_a as *const ()).addr(),
        "lstrcpyA" => (k32_lstrcpy_a as *const ()).addr(),
        "MapViewOfFileEx" => (k32_map_view_of_file_ex as *const ()).addr(),
        "MoveFileA" => (k32_move_file_a as *const ()).addr(),
        "MoveFileExA" => (k32_move_file_ex_a as *const ()).addr(),
        "PostQueuedCompletionStatus" => (k32_post_queued_completion_status as *const ()).addr(),
        "QueryDepthSList" => (k32_query_depth_slist as *const ()).addr(),
        "QueueUserWorkItem" => (k32_queue_user_work_item as *const ()).addr(),
        "RtlDeleteFunctionTable" => (k32_rtl_delete_function_table as *const ()).addr(),
        "FindResourceExW" => (super::resources::k32_find_resource_ex_w as *const ()).addr(),
        "SearchPathW" => (k32_search_path_w as *const ()).addr(),
        "SignalObjectAndWait" => (k32_signal_object_and_wait as *const ()).addr(),
        "UnlockFile" => (k32_unlock_file as *const ()).addr(),
        "UnlockFileEx" => (k32_unlock_file_ex as *const ()).addr(),
        "UnregisterWait" => (k32_unregister_wait as *const ()).addr(),
        "UnregisterWaitEx" => (k32_unregister_wait_ex as *const ()).addr(),
        "WaitForThreadpoolTimerCallbacks" => {
            (k32_wait_for_threadpool_timer_callbacks as *const ()).addr()
        }
        "WaitOnAddress" => (super::sync::k32_wait_on_address as *const ()).addr(),
        "WakeByAddressSingle" => (super::sync::k32_wake_by_address_single as *const ()).addr(),
        "WakeByAddressAll" => (super::sync::k32_wake_by_address_all as *const ()).addr(),
        _ => return super::compat_ansi::resolve_kernel32_compat_ansi_symbol(name).map(|a| VirtualAddress::new(u64::try_from(a).unwrap_or(0))),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

