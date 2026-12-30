// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host minimal Wave 2A untuk `ADVAPI32.dll` (6), `SETUPAPI.dll` (4), dan `VERSION.dll` (3).

extern crate alloc;

pub(crate) mod zw_stubs;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;

use crate::runtime::sync_primitives::FutexLock;
pub(crate) use crate::win32::kernel32::trace_named_call;

/// Handle sintetis modul builtin `advapi32.dll`.
pub use crate::win32::handles::BUILTIN_ADVAPI32_HANDLE;
/// Handle sintetis modul builtin `setupapi.dll`.
pub use crate::win32::handles::BUILTIN_SETUPAPI_HANDLE;
/// Handle sintetis modul builtin `version.dll`.
pub use crate::win32::handles::BUILTIN_VERSION_HANDLE;
/// Handle sintetis modul builtin `ntdll.dll` (lookup dinamis DXVK).
pub use crate::win32::handles::BUILTIN_NTDLL_HANDLE;

static PROCESS_SHUTDOWN_IN_PROGRESS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static HIDDEN_DEBUGGER_TIDS: [core::sync::atomic::AtomicU32; 64] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 64];
static NEXT_LDR_COOKIE: AtomicU64 = AtomicU64::new(0x4C44_5200_0000_0001);
static NEXT_GROWABLE_FT_HANDLE: AtomicU64 = AtomicU64::new(0x4746_5400_0000_0001);

struct GrowableFunctionTableRecord {
    handle: u64,
    entry_count: u32,
    max_entry_count: u32,
}

static GROWABLE_FUNCTION_TABLES: FutexLock<Vec<GrowableFunctionTableRecord>> =
    FutexLock::new(Vec::new());

pub(crate) fn mark_current_thread_hidden_from_debugger() {
    let tid = crate::platform::syscall::sys_gettid();
    if tid == 0 {
        return;
    }
    for slot in &HIDDEN_DEBUGGER_TIDS {
        if slot.load(Ordering::Acquire) == tid {
            return;
        }
    }
    for slot in &HIDDEN_DEBUGGER_TIDS {
        if slot
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
    }
}

pub(crate) fn is_current_thread_hidden_from_debugger() -> bool {
    let tid = crate::platform::syscall::sys_gettid();
    tid != 0
        && HIDDEN_DEBUGGER_TIDS
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == tid)
}

/// set_process_shutdown_in_progress - Menandai fase pelepasan modul saat proses keluar.
pub fn set_process_shutdown_in_progress(active: bool) {
    PROCESS_SHUTDOWN_IN_PROGRESS.store(active, Ordering::Release);
}

pub(crate) extern "win64" fn ntdll_rtl_dll_shutdown_in_progress() -> u8 {
    let active = u8::from(PROCESS_SHUTDOWN_IN_PROGRESS.load(Ordering::Acquire));
    trace_named_call("ntdll.dll", "RtlDllShutdownInProgress", u64::from(active));
    active
}

pub(crate) extern "win64" fn ntdll_rtl_init_unicode_string(
    dest: *mut crate::runtime::process_manager::UnicodeStringLayout,
    src: *const u16,
) {
    if dest.is_null() {
        return;
    }
    let mut len_units = 0usize;
    if !src.is_null() {
        while len_units < 32766 {
            // SAFETY: Pemanggil menjamin `src` adalah string UTF-16LE null-terminated.
            let unit = unsafe { src.add(len_units).read_unaligned() };
            if unit == 0 {
                break;
            }
            len_units += 1;
        }
    }
    let byte_len = u16::try_from(len_units.saturating_mul(2)).unwrap_or(u16::MAX - 1);
    let max_len = if src.is_null() {
        0
    } else {
        byte_len.saturating_add(2)
    };
    // SAFETY: `dest` non-null dan writable 16 byte.
    unsafe {
        dest.write(crate::runtime::process_manager::UnicodeStringLayout {
            length: byte_len,
            maximum_length: max_len,
            padding0: 0,
            buffer: u64::try_from(src.addr()).unwrap_or(0),
        });
    }
    trace_named_call("ntdll.dll", "RtlInitUnicodeString", u64::from(byte_len));
}

pub(crate) extern "win64" fn ntdll_rtl_pc_to_file_header(pc: u64, base_out: *mut u64) -> u64 {
    let base = crate::win32::kernel32::with_active_runtime(|state| {
        state
            .module_loader
            .get_module_handle_by_address(VirtualAddress::new(pc))
            .map(|h| h.0)
            .unwrap_or(0)
    })
    .unwrap_or(0);
    if !base_out.is_null() {
        // SAFETY: `base_out` non-null dan writable 8 byte.
        unsafe { base_out.write(base) };
    }
    trace_named_call("ntdll.dll", "RtlPcToFileHeader", base);
    base
}

pub(crate) extern "win64" fn ntdll_nt_query_information_thread(
    _thread_handle: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    if info_class == 17 {
        // ThreadHideFromDebugger (17): wajib menolak `info_len != 1` (termasuk `> 1`)
        // dengan `STATUS_INFO_LENGTH_MISMATCH` sesuai perilaku kernel Windows NT.
        if !ret_len.is_null() {
            // SAFETY: `ret_len` non-null writable 4 byte.
            unsafe { ret_len.write_unaligned(1) };
        }
        if info_buf.is_null() || info_len != 1 {
            let status = 0xC000_0004u32; // STATUS_INFO_LENGTH_MISMATCH
            trace_named_call("ntdll.dll", "NtQueryInformationThread", u64::from(status));
            return status;
        }
        let hidden = u8::from(is_current_thread_hidden_from_debugger());
        // SAFETY: `info_buf` non-null dan `info_len == 1`.
        unsafe { info_buf.write(hidden) };
        trace_named_call("ntdll.dll", "NtQueryInformationThread", 0);
        return 0;
    }
    let needed: Option<u32> = match info_class {
        // ThreadBasicInformation (0)
        0 => Some(48),
        // ThreadQuerySetWin32StartAddress (9)
        9 => Some(8),
        // ThreadAmILastThread (12), ThreadIsIoPending (16), ThreadPriority/Legacy (20),
        // ThreadBreakOnTermination (22), ThreadSuspendCount (35/40)
        12 | 16 | 20 | 22 | 35 | 40 => Some(4),
        _ => None,
    };
    if let Some(req) = needed {
        if !ret_len.is_null() {
            // SAFETY: `ret_len` non-null writable 4 byte.
            unsafe { ret_len.write_unaligned(req) };
        }
        if info_buf.is_null() || info_len < req {
            let status = 0xC000_0004u32; // STATUS_INFO_LENGTH_MISMATCH
            trace_named_call("ntdll.dll", "NtQueryInformationThread", u64::from(status));
            return status;
        }
        // SAFETY: `info_buf` writable sepanjang `info_len >= req`.
        unsafe { core::ptr::write_bytes(info_buf, 0, usize::try_from(req).unwrap_or(0)) };
        trace_named_call("ntdll.dll", "NtQueryInformationThread", 0);
        return 0;
    }
    if !ret_len.is_null() {
        // SAFETY: `ret_len` non-null writable 4 byte.
        unsafe { ret_len.write_unaligned(0) };
    }
    let status = 0xC000_0003u32; // STATUS_INVALID_INFO_CLASS
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let mut line = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut line),
            format_args!("[NTQIT] unsupported class={info_class} len={info_len}\n"),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::from_raw(2), &line);
    }
    trace_named_call("ntdll.dll", "NtQueryInformationThread", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_set_information_thread(
    _thread_handle: u64,
    info_class: u32,
    info_buf: *const u8,
    info_len: u32,
) -> u32 {
    if info_class == 17 {
        // ThreadHideFromDebugger wajib menerima buffer null dan panjang tepat 0.
        if info_len != 0 || !info_buf.is_null() {
            let status = 0xC000_0004u32; // STATUS_INFO_LENGTH_MISMATCH
            trace_named_call("ntdll.dll", "NtSetInformationThread", u64::from(status));
            return status;
        }
        mark_current_thread_hidden_from_debugger();
    }
    trace_named_call("ntdll.dll", "NtSetInformationThread", 0);
    0
}

pub(crate) extern "win64" fn ntdll_rtl_get_version(ver_info: *mut u8) -> u32 {
    if ver_info.is_null() {
        return 0xC000_000D; // STATUS_INVALID_PARAMETER
    }
    // SAFETY: `RTL_OSVERSIONINFOW` minimal 276 byte; field versi berada di offset 4..20.
    unsafe {
        ver_info.add(4).cast::<u32>().write_unaligned(10); // dwMajorVersion
        ver_info.add(8).cast::<u32>().write_unaligned(0); // dwMinorVersion
        ver_info.add(12).cast::<u32>().write_unaligned(19045); // dwBuildNumber
        ver_info.add(16).cast::<u32>().write_unaligned(2); // VER_PLATFORM_WIN32_NT
        ver_info.add(20).cast::<u16>().write_unaligned(0); // szCSDVersion[0]
    }
    trace_named_call("ntdll.dll", "RtlGetVersion", 0);
    0
}

pub(crate) extern "win64" fn ntdll_rtl_get_nt_version_numbers(
    major_out: *mut u32,
    minor_out: *mut u32,
    build_out: *mut u32,
) {
    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !major_out.is_null() {
            major_out.write_unaligned(10);
        }
        if !minor_out.is_null() {
            minor_out.write_unaligned(0);
        }
        if !build_out.is_null() {
            // Bit 28..31 = 0xF menandakan build rilis free/retail pada Windows NT.
            build_out.write_unaligned(0xF000_0000 | 19045);
        }
    }
    trace_named_call("ntdll.dll", "RtlGetNtVersionNumbers", 0);
}

pub(crate) extern "win64" fn ntdll_rtl_verify_version_info(
    ver_info: *const u8,
    type_mask: u32,
    condition_mask: u64,
) -> u32 {
    let status = if crate::win32::kernel32::verify_windows_version_info(
        ver_info,
        type_mask,
        condition_mask,
    ) {
        0 // STATUS_SUCCESS
    } else {
        0xC000_0059 // STATUS_REVISION_MISMATCH
    };
    trace_named_call("ntdll.dll", "RtlVerifyVersionInfo", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_delay_execution(_alertable: u8, delay_interval: *const i64) -> u32 {
    if !delay_interval.is_null() {
        // SAFETY: `delay_interval` non-null menunjuk `LARGE_INTEGER` 8 byte.
        let interval = unsafe { delay_interval.read_unaligned() };
        if interval < 0 {
            let rel_ns = interval.unsigned_abs().saturating_mul(100);
            if rel_ns > 0 {
                let _ = crate::platform::syscall::sys_nanosleep(rel_ns);
            }
        }
    }
    trace_named_call("ntdll.dll", "NtDelayExecution", 0);
    0
}

pub(crate) extern "win64" fn ntdll_ldr_register_dll_notification(
    _flags: u32,
    _callback: u64,
    _context: u64,
    cookie_out: *mut u64,
) -> u32 {
    if cookie_out.is_null() {
        return 0xC000_000D;
    }
    let cookie = NEXT_LDR_COOKIE.fetch_add(1, Ordering::Relaxed);
    // SAFETY: `cookie_out` diverifikasi non-null dan writable 8 byte.
    unsafe { cookie_out.write_unaligned(cookie) };
    trace_named_call("ntdll.dll", "LdrRegisterDllNotification", cookie);
    0
}

pub(crate) extern "win64" fn ntdll_ldr_unregister_dll_notification(_cookie: u64) -> u32 {
    trace_named_call("ntdll.dll", "LdrUnregisterDllNotification", 0);
    0
}

pub(crate) extern "win64" fn ntdll_dbg_break_point() {
    trace_named_call("ntdll.dll", "DbgBreakPoint", 0);
}

pub(crate) extern "win64" fn ntdll_nt_query_system_information(
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    // SystemProcessInformation (5)
    if info_class == 5 {
        let len_usize = usize::try_from(info_len).unwrap_or(0);
        let pid = crate::platform::syscall::sys_getpid();
        let res = crate::win32::kernel32::with_active_runtime(|state| {
            let mut slice_buf: &mut [u8] = if info_buf.is_null() || len_usize == 0 {
                &mut []
            } else {
                // SAFETY: `info_buf` writable sepanjang `len_usize`.
                unsafe { core::slice::from_raw_parts_mut(info_buf, len_usize) }
            };
            let exe_name = "app.exe";
            let out = state
                .process_manager
                .write_system_process_information(pid, exe_name, slice_buf);
            let _ = &mut slice_buf;
            out
        });
        return match res {
            Some(Ok(written)) => {
                if !ret_len.is_null() {
                    let w32 = u32::try_from(written).unwrap_or(u32::MAX);
                    // SAFETY: `ret_len` writable 4 byte.
                    unsafe { ret_len.write(w32) };
                }
                trace_named_call("ntdll.dll", "NtQuerySystemInformation", 0);
                0
            }
            Some(Err(needed)) => {
                if !ret_len.is_null() {
                    let n32 = u32::try_from(needed).unwrap_or(u32::MAX);
                    // SAFETY: `ret_len` writable 4 byte.
                    unsafe { ret_len.write(n32) };
                }
                let status = 0xC000_0004u32; // STATUS_INFO_LENGTH_MISMATCH
                trace_named_call("ntdll.dll", "NtQuerySystemInformation", u64::from(status));
                status
            }
            None => 0xC000_0001u32,
        };
    }
    if !ret_len.is_null() {
        // SAFETY: `ret_len` writable 4 byte.
        unsafe { ret_len.write(0) };
    }
    let status = 0xC000_0003u32;
    trace_named_call("ntdll.dll", "NtQuerySystemInformation", u64::from(status));
    status
}

pub(crate) const STATUS_SUCCESS: u32 = 0;
pub(crate) const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;

pub(crate) extern "win64" fn ntdll_rtl_capture_stack_back_trace(
    _frames_to_skip: u32,
    _frames_to_capture: u32,
    _back_trace: *mut u64,
    back_trace_hash: *mut u32,
) -> u16 {
    if !back_trace_hash.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `back_trace_hash` writable 4 byte bila non-null.
        unsafe { back_trace_hash.write(0) };
    }
    trace_named_call("ntdll.dll", "RtlCaptureStackBackTrace", 0);
    0
}

pub(crate) extern "win64" fn ntdll_nt_create_key(
    key_handle: *mut u64,
    _desired_access: u32,
    _object_attributes: *const u8,
    _title_index: u32,
    _class: *const u8,
    _create_options: u32,
    _disposition: *mut u32,
) -> u32 {
    if !key_handle.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `key_handle` writable 8 byte bila non-null.
        unsafe { key_handle.write(0) };
    }
    trace_named_call("ntdll.dll", "NtCreateKey", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

pub(crate) extern "win64" fn ntdll_nt_open_key_ex(
    key_handle: *mut u64,
    _desired_access: u32,
    _object_attributes: *const u8,
    _open_options: u32,
) -> u32 {
    if !key_handle.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `key_handle` writable 8 byte bila non-null.
        unsafe { key_handle.write(0) };
    }
    trace_named_call("ntdll.dll", "NtOpenKeyEx", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

pub(crate) extern "win64" fn ntdll_nt_delete_key(_key_handle: u64) -> u32 {
    trace_named_call("ntdll.dll", "NtDeleteKey", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

pub(crate) extern "win64" fn ntdll_nt_query_key(
    _key_handle: u64,
    _info_class: u32,
    _info: *mut u8,
    _length: u32,
    result_length: *mut u32,
) -> u32 {
    if !result_length.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `result_length` writable 4 byte bila non-null.
        unsafe { result_length.write(0) };
    }
    trace_named_call("ntdll.dll", "NtQueryKey", u64::from(STATUS_INVALID_HANDLE));
    STATUS_INVALID_HANDLE
}

pub(crate) extern "win64" fn ntdll_nt_enumerate_key(
    _key_handle: u64,
    _index: u32,
    _info_class: u32,
    _info: *mut u8,
    _length: u32,
    result_length: *mut u32,
) -> u32 {
    if !result_length.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `result_length` writable 4 byte bila non-null.
        unsafe { result_length.write(0) };
    }
    trace_named_call("ntdll.dll", "NtEnumerateKey", u64::from(STATUS_INVALID_HANDLE));
    STATUS_INVALID_HANDLE
}

pub(crate) extern "win64" fn ntdll_nt_query_value_key(
    _key_handle: u64,
    _value_name: *const u8,
    _info_class: u32,
    _info: *mut u8,
    _length: u32,
    result_length: *mut u32,
) -> u32 {
    if !result_length.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `result_length` writable 4 byte bila non-null.
        unsafe { result_length.write(0) };
    }
    trace_named_call("ntdll.dll", "NtQueryValueKey", u64::from(STATUS_INVALID_HANDLE));
    STATUS_INVALID_HANDLE
}

pub(crate) extern "win64" fn ntdll_nt_set_value_key(
    _key_handle: u64,
    _value_name: *const u8,
    _title_index: u32,
    _value_type: u32,
    _data: *const u8,
    _data_size: u32,
) -> u32 {
    trace_named_call("ntdll.dll", "NtSetValueKey", u64::from(STATUS_INVALID_HANDLE));
    STATUS_INVALID_HANDLE
}

/// SectionBasicInformationLayout - Struktur ABI `SECTION_BASIC_INFORMATION` Windows (24 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SectionBasicInformationLayout {
    base_address: u64,
    allocation_attributes: u32,
    padding0: u32,
    maximum_size: i64,
}

const _: () = assert!(core::mem::size_of::<SectionBasicInformationLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(SectionBasicInformationLayout, maximum_size) == 16);

pub(crate) extern "win64" fn ntdll_nt_query_section(
    section_handle: u64,
    info_class: u32,
    info_out: *mut u8,
    info_len: usize,
    return_len: *mut usize,
) -> u32 {
    const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
    const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
    const SEC_COMMIT: u32 = 0x0800_0000;
    if info_class != 0 {
        if !return_len.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `return_len` writable bila non-null.
            unsafe { return_len.write(0) };
        }
        trace_named_call("ntdll.dll", "NtQuerySection", u64::from(STATUS_INVALID_INFO_CLASS));
        return STATUS_INVALID_INFO_CLASS;
    }
    if info_out.is_null() || info_len < core::mem::size_of::<SectionBasicInformationLayout>() {
        if !return_len.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `return_len` writable bila non-null.
            unsafe { return_len.write(core::mem::size_of::<SectionBasicInformationLayout>()) };
        }
        trace_named_call("ntdll.dll", "NtQuerySection", u64::from(STATUS_INFO_LENGTH_MISMATCH));
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let mid_opt = crate::win32::kernel32::with_active_runtime(|state| {
        match state.handles.get(windows_runtime::core::nt_types::Handle(section_handle)) {
            Some(windows_runtime::core::handle_table::HandleEntry::FileMapping(mid)) => Some(mid.0),
            _ => None,
        }
    })
    .flatten();
    let Some(size) = mid_opt.and_then(crate::win32::kernel32::file_mapping_size_for_id) else {
        trace_named_call("ntdll.dll", "NtQuerySection", u64::from(STATUS_INVALID_HANDLE));
        return STATUS_INVALID_HANDLE;
    };
    let basic = SectionBasicInformationLayout {
        base_address: 0,
        allocation_attributes: SEC_COMMIT,
        padding0: 0,
        maximum_size: i64::try_from(size).unwrap_or(i64::MAX),
    };
    // SAFETY: `info_out` non-null dan `info_len >= 24`.
    unsafe {
        info_out
            .cast::<SectionBasicInformationLayout>()
            .write_unaligned(basic);
    }
    if !return_len.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `return_len` writable bila non-null.
        unsafe { return_len.write(core::mem::size_of::<SectionBasicInformationLayout>()) };
    }
    trace_named_call("ntdll.dll", "NtQuerySection", u64::from(STATUS_SUCCESS));
    STATUS_SUCCESS
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PublicObjectBasicInformationLayout {
    attributes: u32,
    granted_access: u32,
    handle_count: u32,
    pointer_count: u32,
    reserved: [u32; 10],
}
const _: () = assert!(core::mem::size_of::<PublicObjectBasicInformationLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(PublicObjectBasicInformationLayout, granted_access) == 4);

pub(crate) extern "win64" fn ntdll_nt_query_object(
    handle: u64,
    info_class: u32,
    info_out: *mut u8,
    info_len: u32,
    return_len: *mut u32,
) -> u32 {
    const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
    const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
    const OBJECT_BASIC_INFORMATION: u32 = 0;
    const F_GETFL: i32 = 3;
    const O_ACCMODE: i32 = 3;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const SECTION_ALL_ACCESS: u32 = 0x000F_001F;
    const GENERIC_OBJECT_ACCESS: u32 = 0x001F_0003;

    if info_class != OBJECT_BASIC_INFORMATION {
        trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_INVALID_INFO_CLASS));
        return STATUS_INVALID_INFO_CLASS;
    }
    let needed = u32::try_from(core::mem::size_of::<PublicObjectBasicInformationLayout>()).unwrap_or(56);
    if !return_len.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `return_len` writable 4 byte bila non-null.
        unsafe { return_len.write(needed) };
    }
    if info_out.is_null() || info_len < needed {
        trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_INFO_LENGTH_MISMATCH));
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if handle == 0 || handle == u64::MAX {
        trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_INVALID_HANDLE));
        return STATUS_INVALID_HANDLE;
    }
    let granted_opt = crate::win32::kernel32::with_runtime(|state| {
        let entry = state.handles.get(windows_runtime::Handle(handle))?;
        let access = match entry {
            windows_runtime::core::handle_table::HandleEntry::File(raw_fd) => {
                let fd = crate::platform::syscall::FileDescriptor::from_raw(raw_fd.0);
                match crate::platform::syscall::sys_fcntl(fd, F_GETFL, 0) {
                    Ok(flags) => match flags & O_ACCMODE {
                        crate::platform::syscall::O_RDONLY => FILE_GENERIC_READ,
                        crate::platform::syscall::O_WRONLY => FILE_GENERIC_WRITE,
                        _ => FILE_ALL_ACCESS,
                    },
                    Err(_) => FILE_GENERIC_READ,
                }
            }
            windows_runtime::core::handle_table::HandleEntry::FileMapping(_) => SECTION_ALL_ACCESS,
            _ => GENERIC_OBJECT_ACCESS,
        };
        Some(access)
    })
    .flatten();
    let Some(granted_access) = granted_opt else {
        trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_INVALID_HANDLE));
        return STATUS_INVALID_HANDLE;
    };
    let basic = PublicObjectBasicInformationLayout {
        attributes: 0,
        granted_access,
        handle_count: 1,
        pointer_count: 1,
        reserved: [0u32; 10],
    };
    // SAFETY: `info_out` non-null dan `info_len >= 56` byte telah diverifikasi.
    unsafe {
        info_out.cast::<PublicObjectBasicInformationLayout>().write_unaligned(basic);
    }
    trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_SUCCESS));
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_close(handle: u64) -> u32 {
    let status = if crate::win32::kernel32::win64_close_handle(handle) == 1 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    };
    trace_named_call("ntdll.dll", "NtClose", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_rtl_format_current_user_key_path(path_out: *mut u8) -> u32 {
    const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
    if !path_out.is_null() {
        // SAFETY: `UNICODE_STRING` Windows x64 berukuran 16 byte dan writable bila non-null.
        unsafe { core::ptr::write_bytes(path_out, 0, 16) };
    }
    trace_named_call(
        "ntdll.dll",
        "RtlFormatCurrentUserKeyPath",
        u64::from(STATUS_NOT_IMPLEMENTED),
    );
    STATUS_NOT_IMPLEMENTED
}

pub(crate) extern "win64" fn ntdll_rtl_free_unicode_string(unicode_string: *mut u8) {
    if !unicode_string.is_null() {
        // SAFETY: Nol-kan `Length` + `MaximumLength` (4 byte) tanpa memanggil allocator asing.
        unsafe { core::ptr::write_bytes(unicode_string, 0, 4) };
    }
    trace_named_call("ntdll.dll", "RtlFreeUnicodeString", 0);
}

pub(crate) extern "win64" fn ntdll_rtl_add_growable_function_table(
    dynamic_table_out: *mut u64,
    function_table: *const u8,
    entry_count: u32,
    max_entry_count: u32,
    range_base: u64,
    range_end: u64,
) -> u32 {
    const STATUS_SUCCESS: u32 = 0;
    const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    if dynamic_table_out.is_null()
        || function_table.is_null()
        || max_entry_count == 0
        || entry_count > max_entry_count
        || range_end <= range_base
    {
        trace_named_call(
            "ntdll.dll",
            "RtlAddGrowableFunctionTable",
            u64::from(STATUS_INVALID_PARAMETER),
        );
        return STATUS_INVALID_PARAMETER;
    }
    let handle = NEXT_GROWABLE_FT_HANDLE.fetch_add(1, Ordering::Relaxed);
    GROWABLE_FUNCTION_TABLES
        .lock()
        .push(GrowableFunctionTableRecord {
            handle,
            entry_count,
            max_entry_count,
        });
    // SAFETY: `dynamic_table_out` telah diverifikasi non-null 8 byte writable.
    unsafe { dynamic_table_out.write(handle) };
    trace_named_call(
        "ntdll.dll",
        "RtlAddGrowableFunctionTable",
        u64::from(STATUS_SUCCESS),
    );
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_rtl_grow_function_table(dynamic_table: u64, new_entry_count: u32) {
    let mut guard = GROWABLE_FUNCTION_TABLES.lock();
    if let Some(rec) = guard.iter_mut().find(|r| r.handle == dynamic_table) {
        let clamped = new_entry_count.min(rec.max_entry_count);
        if clamped > rec.entry_count {
            rec.entry_count = clamped;
        }
    }
    trace_named_call("ntdll.dll", "RtlGrowFunctionTable", 0);
}

pub(crate) extern "win64" fn ntdll_rtl_delete_growable_function_table(dynamic_table: u64) {
    GROWABLE_FUNCTION_TABLES
        .lock()
        .retain(|r| r.handle != dynamic_table);
    trace_named_call("ntdll.dll", "RtlDeleteGrowableFunctionTable", 0);
}

pub(crate) extern "win64" fn ntdll_rtl_get_last_nt_status() -> u32 {
    let status = crate::win32::kernel32::get_current_last_nt_status();
    trace_named_call("ntdll.dll", "RtlGetLastNtStatus", u64::from(status));
    status
}

/// resolve_ntdll_symbol - Resolver modul builtin `ntdll.dll` (DXVK + Wave 3A).
pub fn resolve_ntdll_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    // CATATAN KRITIS: Jangan mengekspor `RtlDecodePointer` di `ntdll.dll` agar modul tamu
    // tidak mencoba memindai header PE (`e_lfanew`) dari handle sintetis `BUILTIN_NTDLL_HANDLE`.
    let addr = match name {
        "DbgBreakPoint" => (ntdll_dbg_break_point as *const ()).addr(),
        "LdrRegisterDllNotification" => (ntdll_ldr_register_dll_notification as *const ()).addr(),
        "LdrUnregisterDllNotification" => {
            (ntdll_ldr_unregister_dll_notification as *const ()).addr()
        }
        "NtClose" => (ntdll_nt_close as *const ()).addr(),
        "NtCreateKey" => (ntdll_nt_create_key as *const ()).addr(),
        "NtDelayExecution" => (ntdll_nt_delay_execution as *const ()).addr(),
        "NtDeleteKey" => (ntdll_nt_delete_key as *const ()).addr(),
        "NtEnumerateKey" => (ntdll_nt_enumerate_key as *const ()).addr(),
        "NtOpenKeyEx" => (ntdll_nt_open_key_ex as *const ()).addr(),
        "NtQueryInformationThread" => (ntdll_nt_query_information_thread as *const ()).addr(),
        "NtQueryKey" => (ntdll_nt_query_key as *const ()).addr(),
        "NtQueryObject" => (ntdll_nt_query_object as *const ()).addr(),
        "NtQuerySection" => (ntdll_nt_query_section as *const ()).addr(),
        "NtQuerySystemInformation" => (ntdll_nt_query_system_information as *const ()).addr(),
        "NtQueryValueKey" => (ntdll_nt_query_value_key as *const ()).addr(),
        "NtSetInformationThread" => (ntdll_nt_set_information_thread as *const ()).addr(),
        "NtSetValueKey" => (ntdll_nt_set_value_key as *const ()).addr(),
        "RtlAddGrowableFunctionTable" => {
            (ntdll_rtl_add_growable_function_table as *const ()).addr()
        }
        "RtlAddVectoredExceptionHandler" => {
            (crate::win32::kernel32::win64_add_vectored_exception_handler as *const ()).addr()
        }
        "RtlCaptureStackBackTrace" => (ntdll_rtl_capture_stack_back_trace as *const ()).addr(),
        "RtlDeleteGrowableFunctionTable" => {
            (ntdll_rtl_delete_growable_function_table as *const ()).addr()
        }
        "RtlFormatCurrentUserKeyPath" => {
            (ntdll_rtl_format_current_user_key_path as *const ()).addr()
        }
        "RtlFreeUnicodeString" => (ntdll_rtl_free_unicode_string as *const ()).addr(),
        "RtlDllShutdownInProgress" => (ntdll_rtl_dll_shutdown_in_progress as *const ()).addr(),
        "RtlGetLastNtStatus" => (ntdll_rtl_get_last_nt_status as *const ()).addr(),
        "RtlGetNtVersionNumbers" => (ntdll_rtl_get_nt_version_numbers as *const ()).addr(),
        "RtlGetVersion" => (ntdll_rtl_get_version as *const ()).addr(),
        "RtlGrowFunctionTable" => (ntdll_rtl_grow_function_table as *const ()).addr(),
        "RtlInitUnicodeString" => (ntdll_rtl_init_unicode_string as *const ()).addr(),
        "RtlPcToFileHeader" => (ntdll_rtl_pc_to_file_header as *const ()).addr(),
        "RtlRemoveVectoredExceptionHandler" => {
            (crate::win32::kernel32::win64_remove_vectored_exception_handler as *const ()).addr()
        }
        "RtlVerifyVersionInfo" => (ntdll_rtl_verify_version_info as *const ()).addr(),
        "__C_specific_handler" => (crate::win32::msvcrt::vcr_c_specific_handler as *const ()).addr(),
        _ => return zw_stubs::resolve_zw_symbol(name),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

