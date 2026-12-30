// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin host minimal Wave 2A untuk `ADVAPI32.dll` (6), `SETUPAPI.dll` (4), dan `VERSION.dll` (3).

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::symbols::{SymbolId, SymbolRegistry};

use crate::runtime::sync_primitives::FutexLock;
use crate::win64_api::trace_named_call;

/// Handle sintetis modul builtin `advapi32.dll`.
pub const BUILTIN_ADVAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0003);
/// Handle sintetis modul builtin `setupapi.dll`.
pub const BUILTIN_SETUPAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0004);
/// Handle sintetis modul builtin `version.dll`.
pub const BUILTIN_VERSION_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0005);
/// Handle sintetis modul builtin `ntdll.dll` (lookup dinamis DXVK).
pub const BUILTIN_NTDLL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0009);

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

fn mark_current_thread_hidden_from_debugger() {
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

fn is_current_thread_hidden_from_debugger() -> bool {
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

extern "win64" fn ntdll_rtl_dll_shutdown_in_progress() -> u8 {
    let active = u8::from(PROCESS_SHUTDOWN_IN_PROGRESS.load(Ordering::Acquire));
    trace_named_call("ntdll.dll", "RtlDllShutdownInProgress", u64::from(active));
    active
}

extern "win64" fn ntdll_rtl_init_unicode_string(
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

extern "win64" fn ntdll_rtl_pc_to_file_header(pc: u64, base_out: *mut u64) -> u64 {
    let base = crate::win64_api::with_active_runtime(|state| {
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

extern "win64" fn ntdll_nt_query_information_thread(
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
    if crate::win64_api::is_loader_trace_enabled() {
        let mut line = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win64_api::StackFmtBuf(&mut line),
            format_args!("[NTQIT] unsupported class={info_class} len={info_len}\n"),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::from_raw(2), &line);
    }
    trace_named_call("ntdll.dll", "NtQueryInformationThread", u64::from(status));
    status
}

extern "win64" fn ntdll_nt_set_information_thread(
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

extern "win64" fn ntdll_rtl_get_version(ver_info: *mut u8) -> u32 {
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

extern "win64" fn ntdll_rtl_get_nt_version_numbers(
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

extern "win64" fn ntdll_rtl_verify_version_info(
    ver_info: *const u8,
    type_mask: u32,
    condition_mask: u64,
) -> u32 {
    let status = if crate::kernel32_wave3a::verify_windows_version_info(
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

extern "win64" fn ntdll_nt_delay_execution(_alertable: u8, delay_interval: *const i64) -> u32 {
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

extern "win64" fn ntdll_ldr_register_dll_notification(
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

extern "win64" fn ntdll_ldr_unregister_dll_notification(_cookie: u64) -> u32 {
    trace_named_call("ntdll.dll", "LdrUnregisterDllNotification", 0);
    0
}

extern "win64" fn ntdll_dbg_break_point() {
    trace_named_call("ntdll.dll", "DbgBreakPoint", 0);
}

extern "win64" fn ntdll_nt_query_system_information(
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    // SystemProcessInformation (5)
    if info_class == 5 {
        let len_usize = usize::try_from(info_len).unwrap_or(0);
        let pid = crate::platform::syscall::sys_getpid();
        let res = crate::win64_api::with_active_runtime(|state| {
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

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;

extern "win64" fn ntdll_rtl_capture_stack_back_trace(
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

extern "win64" fn ntdll_nt_create_key(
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

extern "win64" fn ntdll_nt_open_key_ex(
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

extern "win64" fn ntdll_nt_delete_key(_key_handle: u64) -> u32 {
    trace_named_call("ntdll.dll", "NtDeleteKey", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

extern "win64" fn ntdll_nt_query_key(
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

extern "win64" fn ntdll_nt_enumerate_key(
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

extern "win64" fn ntdll_nt_query_value_key(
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

extern "win64" fn ntdll_nt_set_value_key(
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

extern "win64" fn ntdll_nt_query_section(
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
    let mid_opt = crate::win64_api::with_active_runtime(|state| {
        match state.handles.get(windows_runtime::core::nt_types::Handle(section_handle)) {
            Some(windows_runtime::core::handle_table::HandleEntry::FileMapping(mid)) => Some(mid.0),
            _ => None,
        }
    })
    .flatten();
    let Some(size) = mid_opt.and_then(crate::kernel32_wave3a::file_mapping_size_for_id) else {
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

extern "win64" fn ntdll_nt_query_object(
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
    let granted_opt = crate::win64_api::with_runtime(|state| {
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

extern "win64" fn ntdll_nt_close(handle: u64) -> u32 {
    let status = if crate::win64_api::win64_close_handle(handle) == 1 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    };
    trace_named_call("ntdll.dll", "NtClose", u64::from(status));
    status
}

extern "win64" fn ntdll_rtl_format_current_user_key_path(path_out: *mut u8) -> u32 {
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

extern "win64" fn ntdll_rtl_free_unicode_string(unicode_string: *mut u8) {
    if !unicode_string.is_null() {
        // SAFETY: Nol-kan `Length` + `MaximumLength` (4 byte) tanpa memanggil allocator asing.
        unsafe { core::ptr::write_bytes(unicode_string, 0, 4) };
    }
    trace_named_call("ntdll.dll", "RtlFreeUnicodeString", 0);
}

extern "win64" fn ntdll_rtl_add_growable_function_table(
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

extern "win64" fn ntdll_rtl_grow_function_table(dynamic_table: u64, new_entry_count: u32) {
    let mut guard = GROWABLE_FUNCTION_TABLES.lock();
    if let Some(rec) = guard.iter_mut().find(|r| r.handle == dynamic_table) {
        let clamped = new_entry_count.min(rec.max_entry_count);
        if clamped > rec.entry_count {
            rec.entry_count = clamped;
        }
    }
    trace_named_call("ntdll.dll", "RtlGrowFunctionTable", 0);
}

extern "win64" fn ntdll_rtl_delete_growable_function_table(dynamic_table: u64) {
    GROWABLE_FUNCTION_TABLES
        .lock()
        .retain(|r| r.handle != dynamic_table);
    trace_named_call("ntdll.dll", "RtlDeleteGrowableFunctionTable", 0);
}

extern "win64" fn ntdll_rtl_get_last_nt_status() -> u32 {
    let status = crate::win64_api::get_current_last_nt_status();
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
            (crate::win64_api::win64_add_vectored_exception_handler as *const ()).addr()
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
            (crate::win64_api::win64_remove_vectored_exception_handler as *const ()).addr()
        }
        "RtlVerifyVersionInfo" => (ntdll_rtl_verify_version_info as *const ()).addr(),
        "__C_specific_handler" => (crate::crt_wave5a::vcr_c_specific_handler as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const INVALID_HANDLE_VALUE: u64 = 0xFFFF_FFFF_FFFF_FFFF;

static NEXT_LUID: AtomicU64 = AtomicU64::new(0x0001_0000);

/// LuidLayout - Struktur ABI `LUID` Windows (8 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LuidLayout {
    /// Bagian rendah 32-bit `LUID`.
    pub low_part: u32,
    /// Bagian tinggi 32-bit bertanda `LUID`.
    pub high_part: i32,
}

const _: () = assert!(core::mem::size_of::<LuidLayout>() == 8);
const _: () = assert!(core::mem::offset_of!(LuidLayout, high_part) == 4);

extern "win64" fn advapi32_allocate_locally_unique_id(luid_out: *mut LuidLayout) -> i32 {
    if luid_out.is_null() {
        trace_named_call("advapi32.dll", "AllocateLocallyUniqueId", 0);
        return 0;
    }
    let val = NEXT_LUID.fetch_add(1, Ordering::Relaxed);
    let low_part = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(1);
    let high_bits = u32::try_from(val >> 32).unwrap_or(0);
    let high_part = i32::from_ne_bytes(high_bits.to_ne_bytes());
    // SAFETY: Pemanggil Win64 menjamin `luid_out` non-null dan writable 8 byte.
    unsafe {
        luid_out.write(LuidLayout {
            low_part,
            high_part,
        });
    }
    trace_named_call("advapi32.dll", "AllocateLocallyUniqueId", 1);
    1
}

extern "win64" fn advapi32_reg_close_key(_hkey: u64) -> u32 {
    trace_named_call("advapi32.dll", "RegCloseKey", u64::from(ERROR_SUCCESS));
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_notify_change_key_value(
    _hkey: u64,
    _watch_subtree: i32,
    _notify_filter: u32,
    _event: u64,
    _asynchronous: i32,
) -> u32 {
    trace_named_call(
        "advapi32.dll",
        "RegNotifyChangeKeyValue",
        u64::from(ERROR_SUCCESS),
    );
    ERROR_SUCCESS
}

extern "win64" fn advapi32_reg_open_key_ex_a(
    _hkey: u64,
    _sub_key: *const u8,
    _options: u32,
    _sam_desired: u32,
    result_out: *mut u64,
) -> u32 {
    if !result_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `result_out` writable 8 byte bila non-null.
        unsafe { result_out.write(0) };
    }
    trace_named_call(
        "advapi32.dll",
        "RegOpenKeyExA",
        u64::from(ERROR_FILE_NOT_FOUND),
    );
    ERROR_FILE_NOT_FOUND
}

extern "win64" fn advapi32_reg_query_value_ex_a(
    _hkey: u64,
    _value_name: *const u8,
    _reserved: *mut u32,
    _type_out: *mut u32,
    _data: *mut u8,
    _data_len: *mut u32,
) -> u32 {
    trace_named_call(
        "advapi32.dll",
        "RegQueryValueExA",
        u64::from(ERROR_FILE_NOT_FOUND),
    );
    ERROR_FILE_NOT_FOUND
}

extern "win64" fn advapi32_reg_query_value_ex_w(
    _hkey: u64,
    _value_name: *const u16,
    _reserved: *mut u32,
    _type_out: *mut u32,
    _data: *mut u8,
    _data_len: *mut u32,
) -> u32 {
    trace_named_call(
        "advapi32.dll",
        "RegQueryValueExW",
        u64::from(ERROR_FILE_NOT_FOUND),
    );
    ERROR_FILE_NOT_FOUND
}

extern "win64" fn setupapi_get_class_devs_w(
    _class_guid: *const u8,
    _enumerator: *const u16,
    _hwnd_parent: u64,
    _flags: u32,
) -> u64 {
    trace_named_call("setupapi.dll", "SetupDiGetClassDevsW", INVALID_HANDLE_VALUE);
    INVALID_HANDLE_VALUE
}

extern "win64" fn setupapi_enum_device_interfaces(
    _dev_info_set: u64,
    _dev_info_data: *mut u8,
    _interface_class_guid: *const u8,
    _member_index: u32,
    _device_interface_data: *mut u8,
) -> i32 {
    crate::win64_api::set_current_last_error(ERROR_NO_MORE_ITEMS);
    trace_named_call("setupapi.dll", "SetupDiEnumDeviceInterfaces", 0);
    0
}

extern "win64" fn setupapi_get_device_interface_detail_w(
    _dev_info_set: u64,
    _device_interface_data: *mut u8,
    _device_interface_detail_data: *mut u8,
    _detail_size: u32,
    _required_size: *mut u32,
    _dev_info_data: *mut u8,
) -> i32 {
    crate::win64_api::set_current_last_error(ERROR_INVALID_PARAMETER);
    trace_named_call("setupapi.dll", "SetupDiGetDeviceInterfaceDetailW", 0);
    0
}

extern "win64" fn setupapi_open_dev_reg_key(
    _dev_info_set: u64,
    _dev_info_data: *mut u8,
    _scope: u32,
    _hw_profile: u32,
    _key_type: u32,
    _sam_desired: u32,
) -> u64 {
    crate::win64_api::set_current_last_error(ERROR_FILE_NOT_FOUND);
    trace_named_call("setupapi.dll", "SetupDiOpenDevRegKey", INVALID_HANDLE_VALUE);
    INVALID_HANDLE_VALUE
}

extern "win64" fn version_get_file_version_info_size_a(
    _filename: *const u8,
    handle_out: *mut u32,
) -> u32 {
    if !handle_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `handle_out` writable 4 byte bila non-null.
        unsafe { handle_out.write(0) };
    }
    trace_named_call("version.dll", "GetFileVersionInfoSizeA", 0);
    0
}

extern "win64" fn version_get_file_version_info_a(
    _filename: *const u8,
    _handle: u32,
    _len: u32,
    _data: *mut u8,
) -> i32 {
    trace_named_call("version.dll", "GetFileVersionInfoA", 0);
    0
}

extern "win64" fn version_ver_query_value_a(
    _block: *const u8,
    _sub_block: *const u8,
    buf_out: *mut *mut u8,
    len_out: *mut u32,
) -> i32 {
    if !buf_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `buf_out` writable bila non-null.
        unsafe { buf_out.write(core::ptr::null_mut()) };
    }
    if !len_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `len_out` writable bila non-null.
        unsafe { len_out.write(0) };
    }
    trace_named_call("version.dll", "VerQueryValueA", 0);
    0
}

/// handler_address - Mengembalikan `VirtualAddress` handler `ADVAPI32`/`SETUPAPI`/`VERSION` untuk `id`.
///
/// # Parameters
/// - `id`: Varian `SymbolId`.
///
/// # Returns
/// `Some(VirtualAddress)` bila `id` termasuk dalam 13 simbol Wave 2A ketiga DLL tersebut.
///
/// # Context
/// Dipakai oleh `resolve_*_symbol` dan `win64_api::handler_address`.
pub fn handler_address(id: SymbolId) -> Option<VirtualAddress> {
    let raw = match id {
        SymbolId::AllocateLocallyUniqueId => (advapi32_allocate_locally_unique_id as *const ()).addr(),
        SymbolId::RegCloseKey => (advapi32_reg_close_key as *const ()).addr(),
        SymbolId::RegNotifyChangeKeyValue => (advapi32_reg_notify_change_key_value as *const ()).addr(),
        SymbolId::RegOpenKeyExA => (advapi32_reg_open_key_ex_a as *const ()).addr(),
        SymbolId::RegQueryValueExA => (advapi32_reg_query_value_ex_a as *const ()).addr(),
        SymbolId::RegQueryValueExW => (advapi32_reg_query_value_ex_w as *const ()).addr(),
        SymbolId::SetupDiEnumDeviceInterfaces => (setupapi_enum_device_interfaces as *const ()).addr(),
        SymbolId::SetupDiGetClassDevsW => (setupapi_get_class_devs_w as *const ()).addr(),
        SymbolId::SetupDiGetDeviceInterfaceDetailW => {
            (setupapi_get_device_interface_detail_w as *const ()).addr()
        }
        SymbolId::SetupDiOpenDevRegKey => (setupapi_open_dev_reg_key as *const ()).addr(),
        SymbolId::GetFileVersionInfoA => (version_get_file_version_info_a as *const ()).addr(),
        SymbolId::GetFileVersionInfoSizeA => (version_get_file_version_info_size_a as *const ()).addr(),
        SymbolId::VerQueryValueA => (version_ver_query_value_a as *const ()).addr(),
        _ => return None,
    };
    u64::try_from(raw).ok().map(VirtualAddress::new)
}

extern "win64" fn advapi32_initialize_acl(acl: *mut u8, acl_length: u32, revision: u32) -> i32 {
    if acl.is_null() || acl_length < 8 {
        trace_named_call("advapi32.dll", "InitializeAcl", 0);
        return 0;
    }
    let rev_byte = u8::try_from(revision & 0xFF).unwrap_or(2);
    let size_u16 = u16::try_from(acl_length.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
    // SAFETY: `acl` non-null dan `acl_length >= 8` menjamin 8 byte header `ACL` writable.
    unsafe {
        core::ptr::write_bytes(acl, 0, 8);
        acl.write(rev_byte);
        acl.add(2).cast::<u16>().write_unaligned(size_u16);
    }
    trace_named_call("advapi32.dll", "InitializeAcl", 1);
    1
}

extern "win64" fn advapi32_initialize_security_descriptor(sd: *mut u8, revision: u32) -> i32 {
    if sd.is_null() || revision != 1 {
        trace_named_call("advapi32.dll", "InitializeSecurityDescriptor", 0);
        return 0;
    }
    // SAFETY: `SECURITY_DESCRIPTOR` x64 berukuran 40 byte dan writable bila non-null.
    unsafe {
        core::ptr::write_bytes(sd, 0, 40);
        sd.write(1);
    }
    trace_named_call("advapi32.dll", "InitializeSecurityDescriptor", 1);
    1
}

extern "win64" fn advapi32_set_security_descriptor_dacl(
    sd: *mut u8,
    dacl_present: i32,
    _dacl: *const u8,
    dacl_defaulted: i32,
) -> i32 {
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_DEFAULTED: u16 = 0x0008;
    if sd.is_null() {
        trace_named_call("advapi32.dll", "SetSecurityDescriptorDacl", 0);
        return 0;
    }
    // SAFETY: `sd` non-null dan `Control` berada di offset 2..4 `SECURITY_DESCRIPTOR`.
    unsafe {
        let mut ctrl = sd.add(2).cast::<u16>().read_unaligned();
        ctrl &= !(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
        if dacl_present != 0 {
            ctrl |= SE_DACL_PRESENT;
        }
        if dacl_defaulted != 0 {
            ctrl |= SE_DACL_DEFAULTED;
        }
        sd.add(2).cast::<u16>().write_unaligned(ctrl);
    }
    trace_named_call("advapi32.dll", "SetSecurityDescriptorDacl", 1);
    1
}

extern "win64" fn advapi32_add_access_allowed_ace(
    acl: *mut u8,
    _revision: u32,
    _access_mask: u32,
    _sid: *const u8,
) -> i32 {
    let ok = i32::from(!acl.is_null());
    trace_named_call("advapi32.dll", "AddAccessAllowedAce", u64::try_from(ok).unwrap_or(0));
    ok
}

extern "win64" fn advapi32_add_access_allowed_ace_ex(
    acl: *mut u8,
    _revision: u32,
    _ace_flags: u32,
    _access_mask: u32,
    _sid: *const u8,
) -> i32 {
    let ok = i32::from(!acl.is_null());
    trace_named_call("advapi32.dll", "AddAccessAllowedAceEx", u64::try_from(ok).unwrap_or(0));
    ok
}

extern "win64" fn advapi32_get_length_sid(sid: *const u8) -> u32 {
    if sid.is_null() {
        return 0;
    }
    // SAFETY: Offset 1 pada `SID` Windows menyimpan `SubAuthorityCount`.
    let count = unsafe { sid.add(1).read() };
    let clamped = u32::from(count.min(15));
    8u32.saturating_add(clamped.saturating_mul(4))
}

extern "win64" fn advapi32_is_valid_sid(sid: *const u8) -> i32 {
    if sid.is_null() {
        return 0;
    }
    // SAFETY: Offset 0 menyimpan `Revision` (1), offset 1 menyimpan `SubAuthorityCount` (<= 15).
    let (rev, count) = unsafe { (sid.read(), sid.add(1).read()) };
    i32::from(rev == 1 && count <= 15)
}

extern "win64" fn advapi32_equal_sid(sid1: *const u8, sid2: *const u8) -> i32 {
    if advapi32_is_valid_sid(sid1) == 0 || advapi32_is_valid_sid(sid2) == 0 {
        return 0;
    }
    let len1 = advapi32_get_length_sid(sid1);
    let len2 = advapi32_get_length_sid(sid2);
    if len1 != len2 {
        return 0;
    }
    let n = usize::try_from(len1).unwrap_or(0);
    // SAFETY: Kedua SID tervalidasi dengan panjang `n` byte.
    let (s1, s2) = unsafe { (core::slice::from_raw_parts(sid1, n), core::slice::from_raw_parts(sid2, n)) };
    i32::from(s1 == s2)
}

extern "win64" fn advapi32_copy_sid(dst_len: u32, dst: *mut u8, src: *const u8) -> i32 {
    if dst.is_null() || advapi32_is_valid_sid(src) == 0 {
        return 0;
    }
    let needed = advapi32_get_length_sid(src);
    if dst_len < needed {
        return 0;
    }
    let n = usize::try_from(needed).unwrap_or(0);
    // SAFETY: `dst_len >= needed` dan `src` adalah SID valid sepanjang `n` byte.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, n) };
    1
}

extern "win64" fn advapi32_get_sid_sub_authority_count(sid: *const u8) -> *const u8 {
    if sid.is_null() {
        return core::ptr::null();
    }
    // SAFETY: Offset 1 pada `SID` menyimpan `SubAuthorityCount`.
    unsafe { sid.add(1) }
}

extern "win64" fn advapi32_get_sid_sub_authority(sid: *const u8, index: u32) -> *const u32 {
    if advapi32_is_valid_sid(sid) == 0 {
        return core::ptr::null();
    }
    // SAFETY: Offset 1 tervalidasi `<= 15`.
    let count = u32::from(unsafe { sid.add(1).read() });
    if index >= count {
        return core::ptr::null();
    }
    let off = 8usize.saturating_add(usize::try_from(index).unwrap_or(0).saturating_mul(4));
    // SAFETY: `index < count <= 15` menjamin `SID` memiliki elemen `SubAuthority[index]`.
    unsafe { sid.add(off).cast::<u32>() }
}

extern "win64" fn advapi32_get_kernel_object_security(
    _handle: u64,
    _security_info: u32,
    sd_out: *mut u8,
    sd_len: u32,
    len_needed: *mut u32,
) -> i32 {
    const SD_SIZE: u32 = 40;
    if !len_needed.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `len_needed` writable 4 byte bila non-null.
        unsafe { len_needed.write(SD_SIZE) };
    }
    if sd_out.is_null() || sd_len < SD_SIZE {
        crate::win64_api::set_last_error_code(122); // ERROR_INSUFFICIENT_BUFFER
        trace_named_call("advapi32.dll", "GetKernelObjectSecurity", 0);
        return 0;
    }
    // SAFETY: `sd_out` non-null dan `sd_len >= 40`.
    unsafe {
        core::ptr::write_bytes(sd_out, 0, usize::try_from(SD_SIZE).unwrap_or(40));
        sd_out.write(1); // Revision = 1
        // SE_SELF_RELATIVE (0x8000) | SE_SACL_PRESENT (0x0010) | SE_DACL_PRESENT (0x0004)
        sd_out.add(2).cast::<u16>().write_unaligned(0x8014);
        // SECURITY_DESCRIPTOR_RELATIVE.Sacl = 20, .Dacl = 28.
        sd_out.add(12).cast::<u32>().write_unaligned(20);
        sd_out.add(16).cast::<u32>().write_unaligned(28);
        // Empty SACL header at offset 20: ACL_REVISION=2, AclSize=8, AceCount=0.
        sd_out.add(20).write(2);
        sd_out.add(22).cast::<u16>().write_unaligned(8);
        // Empty DACL header at offset 28: ACL_REVISION=2, AclSize=8, AceCount=0.
        sd_out.add(28).write(2);
        sd_out.add(30).cast::<u16>().write_unaligned(8);
    }
    trace_named_call("advapi32.dll", "GetKernelObjectSecurity", 1);
    1
}

extern "win64" fn advapi32_set_kernel_object_security(
    _handle: u64,
    _security_info: u32,
    _sd: *const u8,
) -> i32 {
    trace_named_call("advapi32.dll", "SetKernelObjectSecurity", 1);
    1
}

extern "win64" fn advapi32_get_security_descriptor_sacl(
    sd: *const u8,
    sacl_present: *mut i32,
    sacl_out: *mut *const u8,
    sacl_defaulted: *mut i32,
) -> i32 {
    const SE_SACL_PRESENT: u16 = 0x0010;
    const SE_SACL_DEFAULTED: u16 = 0x0020;
    const SE_SELF_RELATIVE: u16 = 0x8000;
    if sd.is_null() || sacl_present.is_null() {
        return 0;
    }
    // SAFETY: Pemanggil Win64 menjamin header `SECURITY_DESCRIPTOR` minimal 4 byte terbaca.
    let revision = unsafe { sd.read() };
    if revision != 1 {
        return 0;
    }
    // SAFETY: Offset 2..4 adalah field `Control` (`u16`).
    let control = unsafe { sd.add(2).cast::<u16>().read_unaligned() };
    if (control & SE_SACL_PRESENT) == 0 {
        // SAFETY: `sacl_present` telah dipastikan non-null.
        unsafe { sacl_present.write(0) };
        if !sacl_out.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `sacl_out` writable bila non-null.
            unsafe { sacl_out.write(core::ptr::null()) };
        }
        if !sacl_defaulted.is_null() {
            // SAFETY: Pemanggil Win64 menjamin `sacl_defaulted` writable bila non-null.
            unsafe { sacl_defaulted.write(0) };
        }
        return 1;
    }
    // SAFETY: `sacl_present` telah dipastikan non-null.
    unsafe { sacl_present.write(1) };
    if !sacl_defaulted.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `sacl_defaulted` writable bila non-null.
        unsafe { sacl_defaulted.write(i32::from((control & SE_SACL_DEFAULTED) != 0)) };
    }
    if !sacl_out.is_null() {
        let sacl_ptr = if (control & SE_SELF_RELATIVE) != 0 {
            // SAFETY: `SECURITY_DESCRIPTOR_RELATIVE.Sacl` berada di offset 12 (`u32`).
            let off = unsafe { sd.add(12).cast::<u32>().read_unaligned() };
            if off == 0 {
                core::ptr::null()
            } else {
                // SAFETY: Offset relatif pada `SECURITY_DESCRIPTOR_RELATIVE` berasal dari caller.
                unsafe { sd.add(usize::try_from(off).unwrap_or(0)) }
            }
        } else {
            // SAFETY: `SECURITY_DESCRIPTOR.Sacl` pada Win64 berada di offset 24 (`*const ACL`).
            unsafe { sd.add(24).cast::<*const u8>().read_unaligned() }
        };
        // SAFETY: Pemanggil Win64 menjamin `sacl_out` writable bila non-null.
        unsafe { sacl_out.write(sacl_ptr) };
    }
    1
}

/// resolve_advapi32_symbol - Callback `BuiltinModuleRegistry` untuk `advapi32.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada subset `advapi32.dll` Wave 2A.
///
/// # Context
/// Dipakai oleh `ModuleLoader`.
pub fn resolve_advapi32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let acl_addr = match name {
        "AddAccessAllowedAce" => (advapi32_add_access_allowed_ace as *const ()).addr(),
        "AddAccessAllowedAceEx" => (advapi32_add_access_allowed_ace_ex as *const ()).addr(),
        "CopySid" => (advapi32_copy_sid as *const ()).addr(),
        "EqualSid" => (advapi32_equal_sid as *const ()).addr(),
        "GetKernelObjectSecurity" => (advapi32_get_kernel_object_security as *const ()).addr(),
        "GetLengthSid" => (advapi32_get_length_sid as *const ()).addr(),
        "GetSecurityDescriptorSacl" => (advapi32_get_security_descriptor_sacl as *const ()).addr(),
        "GetSidSubAuthority" => (advapi32_get_sid_sub_authority as *const ()).addr(),
        "GetSidSubAuthorityCount" => (advapi32_get_sid_sub_authority_count as *const ()).addr(),
        "InitializeAcl" => (advapi32_initialize_acl as *const ()).addr(),
        "InitializeSecurityDescriptor" => {
            (advapi32_initialize_security_descriptor as *const ()).addr()
        }
        "IsValidSid" => (advapi32_is_valid_sid as *const ()).addr(),
        "SetKernelObjectSecurity" => (advapi32_set_kernel_object_security as *const ()).addr(),
        "SetSecurityDescriptorDacl" => (advapi32_set_security_descriptor_dacl as *const ()).addr(),
        _ => 0,
    };
    if acl_addr != 0 {
        return Some(VirtualAddress::new(u64::try_from(acl_addr).ok()?));
    }
    // Prioritaskan implementasi registry in-memory Wave 3A agar `RegOpenKeyExA`/
    // `RegQueryValueEx*`/`RegCloseKey` melihat kunci yang dibuat via `RegCreateKeyExW`.
    if let Some(addr) = crate::os_builtins_wave3a::resolve_advapi32_wave3a_symbol(name) {
        return Some(addr);
    }
    let id = SymbolRegistry::dxvk_prep().resolve("advapi32.dll", name)?;
    handler_address(id)
}

/// resolve_setupapi_symbol - Callback `BuiltinModuleRegistry` untuk `setupapi.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada subset `setupapi.dll` Wave 2A.
///
/// # Context
/// Dipakai oleh `ModuleLoader`.
pub fn resolve_setupapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("setupapi.dll", name) {
        return handler_address(id);
    }
    crate::os_builtins_wave3a::resolve_setupapi_wave3a_symbol(name)
}

/// resolve_version_symbol - Callback `BuiltinModuleRegistry` untuk `version.dll`.
///
/// # Parameters
/// - `lookup`: Nama atau ordinal simbol yang diminta.
///
/// # Returns
/// `Some(VirtualAddress)` bila simbol terdaftar pada subset `version.dll` Wave 2A.
///
/// # Context
/// Dipakai oleh `ModuleLoader`.
pub fn resolve_version_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if let Some(id) = SymbolRegistry::dxvk_prep().resolve("version.dll", name) {
        return handler_address(id);
    }
    crate::os_builtins_wave3a::resolve_version_wave3a_symbol(name)
}

#[cfg(test)]
mod tests {
    use smallvec::SmallVec;

    use super::*;

    #[test]
    fn dxvk_support_api_covers_all_thirteen_advapi_setupapi_version_symbols_uniquely() {
        let mut seen = SmallVec::<[VirtualAddress; 16]>::new();
        for entry in SymbolRegistry::dxvk_prep().entries() {
            if matches!(entry.library, "advapi32.dll" | "setupapi.dll" | "version.dll") {
                let Some(addr) = handler_address(entry.id) else {
                    panic!("missing handler for {}!{}", entry.library, entry.name);
                };
                assert_ne!(addr.as_u64(), 0);
                assert!(!seen.contains(&addr), "duplicate handler for {}", entry.name);
                seen.push(addr);
            }
        }
        assert_eq!(seen.len(), 13);
    }

    #[test]
    fn dxvk_support_api_luid_monotonic_and_registry_missing_key_returns_not_found() {
        let mut l1 = LuidLayout::default();
        let mut l2 = LuidLayout::default();
        assert_eq!(advapi32_allocate_locally_unique_id(&mut l1), 1);
        assert_eq!(advapi32_allocate_locally_unique_id(&mut l2), 1);
        assert_ne!(l1, l2);

        let mut hkey = 0x1234u64;
        assert_eq!(
            advapi32_reg_open_key_ex_a(
                0,
                c"SOFTWARE\\Test".as_ptr().cast::<u8>(),
                0,
                0,
                &mut hkey
            ),
            ERROR_FILE_NOT_FOUND
        );
        assert_eq!(hkey, 0);
        assert_eq!(
            setupapi_get_class_devs_w(core::ptr::null(), core::ptr::null(), 0, 0),
            INVALID_HANDLE_VALUE
        );
        assert_eq!(
            version_get_file_version_info_size_a(
                c"dxgi.dll".as_ptr().cast::<u8>(),
                core::ptr::null_mut()
            ),
            0
        );
    }

    #[test]
    fn dxvk_support_api_ntdll_rtl_dll_shutdown_in_progress_reflects_flag() {
        set_process_shutdown_in_progress(false);
        let addr = resolve_ntdll_symbol(SymbolLookup::Name("RtlDllShutdownInProgress"));
        assert!(addr.is_some());
        assert!(resolve_ntdll_symbol(SymbolLookup::Name("DoesNotExist")).is_none());
        let ptr = core::ptr::with_exposed_provenance::<()>(
            usize::try_from(addr.map_or(0, |a| a.as_u64())).unwrap_or(0),
        );
        // SAFETY: `resolve_ntdll_symbol` mengembalikan `extern "win64" fn() -> u8`.
        let f: extern "win64" fn() -> u8 = unsafe { core::mem::transmute(ptr) };
        assert_eq!(f(), 0);
        set_process_shutdown_in_progress(true);
        assert_eq!(f(), 1);
        set_process_shutdown_in_progress(false);
    }

    #[test]
    fn dxvk_support_api_nt_query_information_thread_handles_common_classes() {
        let mut buf = [0xAAu8; 64];
        let mut ret_len = 0u32;
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 0, buf.as_mut_ptr(), 48, &mut ret_len),
            0
        );
        assert_eq!(ret_len, 48);
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 9, buf.as_mut_ptr(), 8, &mut ret_len),
            0
        );
        assert_eq!(ret_len, 8);
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 16, buf.as_mut_ptr(), 4, &mut ret_len),
            0
        );
        assert_eq!(ret_len, 4);
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 17, buf.as_mut_ptr(), 1, &mut ret_len),
            0
        );
        assert_eq!(ret_len, 1);
        assert_eq!(buf[0], 0);
        assert_eq!(
            ntdll_nt_query_information_thread(u64::MAX - 1, 999, buf.as_mut_ptr(), 8, &mut ret_len),
            0xC000_0003
        );
    }

    #[test]
    fn dxvk_support_api_ntdll_anti_emulation_version_delay_and_no_rtl_decode_pointer() {
        // KRITIS: `RtlDecodePointer` TIDAK boleh diekspor di `ntdll.dll`.
        assert!(resolve_ntdll_symbol(SymbolLookup::Name("RtlDecodePointer")).is_none());

        let resolve_nt = |name: &str| {
            let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name(name)) else {
                panic!("missing ntdll.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };

        // SAFETY: Memanggil fungsi `extern "win64"` dari `resolve_ntdll_symbol`.
        unsafe {
            let set_qit: extern "win64" fn(u64, u32, *const u8, u32) -> u32 =
                core::mem::transmute(resolve_nt("NtSetInformationThread"));
            // Class 17 menolak panjang non-nol (`STATUS_INFO_LENGTH_MISMATCH`) dan menerima (null, 0).
            assert_eq!(set_qit(u64::MAX - 1, 17, core::ptr::null(), 4), 0xC000_0004);
            assert_eq!(set_qit(u64::MAX - 1, 17, core::ptr::null(), 0), 0);

            let mut buf = [0u8; 8];
            let mut ret_len = 0u32;
            // Class 17 pada NtQueryInformationThread wajib menolak len != 1 (bukan hanya len < 1).
            assert_eq!(
                ntdll_nt_query_information_thread(u64::MAX - 1, 17, buf.as_mut_ptr(), 4, &mut ret_len),
                0xC000_0004
            );
            assert_eq!(
                ntdll_nt_query_information_thread(u64::MAX - 1, 17, buf.as_mut_ptr(), 1, &mut ret_len),
                0
            );
            assert_eq!(buf[0], 1);
            assert_eq!(
                ntdll_nt_query_information_thread(u64::MAX - 1, 20, buf.as_mut_ptr(), 4, &mut ret_len),
                0
            );

            let rtl_get_ver: extern "win64" fn(*mut u8) -> u32 =
                core::mem::transmute(resolve_nt("RtlGetVersion"));
            let mut ver_buf = [0u8; 284];
            ver_buf[0..4].copy_from_slice(&284u32.to_le_bytes());
            assert_eq!(rtl_get_ver(ver_buf.as_mut_ptr()), 0);
            assert_eq!(u32::from_le_bytes([ver_buf[4], ver_buf[5], ver_buf[6], ver_buf[7]]), 10);

            let rtl_nums: extern "win64" fn(*mut u32, *mut u32, *mut u32) =
                core::mem::transmute(resolve_nt("RtlGetNtVersionNumbers"));
            let (mut maj, mut min, mut bld) = (0u32, 0u32, 0u32);
            rtl_nums(&mut maj, &mut min, &mut bld);
            assert_eq!((maj, min, bld & 0xFFFF), (10, 0, 19045));

            let nt_delay: extern "win64" fn(u8, *const i64) -> u32 =
                core::mem::transmute(resolve_nt("NtDelayExecution"));
            let one_ms = -10_000i64;
            assert_eq!(nt_delay(0, &one_ms), 0);

            let ldr_reg: extern "win64" fn(u32, u64, u64, *mut u64) -> u32 =
                core::mem::transmute(resolve_nt("LdrRegisterDllNotification"));
            let ldr_unreg: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(resolve_nt("LdrUnregisterDllNotification"));
            let mut cookie = 0u64;
            assert_eq!(ldr_reg(0, 0, 0, &mut cookie), 0);
            assert_ne!(cookie, 0);
            assert_eq!(ldr_unreg(cookie), 0);

            for sym in [
                "RtlVerifyVersionInfo",
                "DbgBreakPoint",
                "__C_specific_handler",
                "RtlAddVectoredExceptionHandler",
                "RtlRemoveVectoredExceptionHandler",
            ] {
                let _ = resolve_nt(sym);
            }
        }
    }

    #[test]
    fn chromium_wave_c_ntdll_key_and_stack_apis_return_safe_status() {
        let resolve_nt = |name: &str| {
            let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name(name)) else {
                panic!("missing ntdll.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Seluruh alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let rtl_bt: extern "win64" fn(u32, u32, *mut u64, *mut u32) -> u16 =
                core::mem::transmute(resolve_nt("RtlCaptureStackBackTrace"));
            let mut hash = 0xCAFEu32;
            assert_eq!(rtl_bt(0, 8, core::ptr::null_mut(), &mut hash), 0);
            assert_eq!(hash, 0);

            let nt_create_key: extern "win64" fn(*mut u64, u32, *const u8, u32, *const u8, u32, *mut u32) -> u32 =
                core::mem::transmute(resolve_nt("NtCreateKey"));
            let mut hkey = 0x1234u64;
            assert_eq!(
                nt_create_key(&mut hkey, 0, core::ptr::null(), 0, core::ptr::null(), 0, core::ptr::null_mut()),
                0xC000_0034
            );
            assert_eq!(hkey, 0);

            let nt_open_key_ex: extern "win64" fn(*mut u64, u32, *const u8, u32) -> u32 =
                core::mem::transmute(resolve_nt("NtOpenKeyEx"));
            hkey = 0x5678;
            assert_eq!(nt_open_key_ex(&mut hkey, 0, core::ptr::null(), 0), 0xC000_0034);
            assert_eq!(hkey, 0);

            let nt_query_key: extern "win64" fn(u64, u32, *mut u8, u32, *mut u32) -> u32 =
                core::mem::transmute(resolve_nt("NtQueryKey"));
            let mut ret_len = 99u32;
            assert_eq!(nt_query_key(0, 0, core::ptr::null_mut(), 0, &mut ret_len), 0xC000_0008);
            assert_eq!(ret_len, 0);

            let nt_enum_key: extern "win64" fn(u64, u32, u32, *mut u8, u32, *mut u32) -> u32 =
                core::mem::transmute(resolve_nt("NtEnumerateKey"));
            ret_len = 77;
            assert_eq!(nt_enum_key(0, 0, 0, core::ptr::null_mut(), 0, &mut ret_len), 0xC000_0008);
            assert_eq!(ret_len, 0);

            let nt_query_val: extern "win64" fn(u64, *const u8, u32, *mut u8, u32, *mut u32) -> u32 =
                core::mem::transmute(resolve_nt("NtQueryValueKey"));
            ret_len = 66;
            assert_eq!(
                nt_query_val(0, core::ptr::null(), 0, core::ptr::null_mut(), 0, &mut ret_len),
                0xC000_0008
            );
            assert_eq!(ret_len, 0);

            let nt_set_val: extern "win64" fn(u64, *const u8, u32, u32, *const u8, u32) -> u32 =
                core::mem::transmute(resolve_nt("NtSetValueKey"));
            assert_eq!(nt_set_val(0, core::ptr::null(), 0, 1, core::ptr::null(), 0), 0xC000_0008);

            let nt_del_key: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(resolve_nt("NtDeleteKey"));
            assert_eq!(nt_del_key(0), 0xC000_0034);

            let nt_close: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(resolve_nt("NtClose"));
            assert_eq!(nt_close(0), 0xC000_0008);

            let fmt_key: extern "win64" fn(*mut u8) -> u32 =
                core::mem::transmute(resolve_nt("RtlFormatCurrentUserKeyPath"));
            let mut us_buf = [0xAAu8; 16];
            assert_eq!(fmt_key(us_buf.as_mut_ptr()), 0xC000_0002);
            assert_eq!(us_buf, [0u8; 16]);

            let free_us: extern "win64" fn(*mut u8) =
                core::mem::transmute(resolve_nt("RtlFreeUnicodeString"));
            let mut us_buf2 = [0xBBu8; 16];
            free_us(us_buf2.as_mut_ptr());
            assert_eq!(&us_buf2[..4], &[0u8; 4]);
        }
    }

    #[test]
    fn chromium_wave_c_advapi32_acl_helpers_obey_win32_layouts() {
        let resolve = |name: &str| {
            let Some(va) = resolve_advapi32_symbol(SymbolLookup::Name(name)) else {
                panic!("missing advapi32.dll!{name}");
            };
            core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
        };
        // SAFETY: Alamat berasal dari `resolve_advapi32_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let init_acl: extern "win64" fn(*mut u8, u32, u32) -> i32 =
                core::mem::transmute(resolve("InitializeAcl"));
            let mut acl = [0xFFu8; 32];
            assert_eq!(init_acl(core::ptr::null_mut(), 32, 2), 0);
            assert_eq!(init_acl(acl.as_mut_ptr(), 4, 2), 0);
            assert_eq!(init_acl(acl.as_mut_ptr(), 32, 2), 1);
            assert_eq!(acl[0], 2);
            assert_eq!(u16::from_le_bytes([acl[2], acl[3]]), 32);

            let init_sd: extern "win64" fn(*mut u8, u32) -> i32 =
                core::mem::transmute(resolve("InitializeSecurityDescriptor"));
            let mut sd = [0xFFu8; 40];
            assert_eq!(init_sd(sd.as_mut_ptr(), 2), 0);
            assert_eq!(init_sd(sd.as_mut_ptr(), 1), 1);
            assert_eq!(sd[0], 1);

            let set_dacl: extern "win64" fn(*mut u8, i32, *const u8, i32) -> i32 =
                core::mem::transmute(resolve("SetSecurityDescriptorDacl"));
            assert_eq!(set_dacl(sd.as_mut_ptr(), 1, acl.as_ptr(), 0), 1);
            assert_ne!(u16::from_le_bytes([sd[2], sd[3]]) & 0x0004, 0);

            let add_ace: extern "win64" fn(*mut u8, u32, u32, *const u8) -> i32 =
                core::mem::transmute(resolve("AddAccessAllowedAce"));
            assert_eq!(add_ace(acl.as_mut_ptr(), 2, 0x1000_0000, core::ptr::null()), 1);

            let add_ace_ex: extern "win64" fn(*mut u8, u32, u32, u32, *const u8) -> i32 =
                core::mem::transmute(resolve("AddAccessAllowedAceEx"));
            assert_eq!(
                add_ace_ex(acl.as_mut_ptr(), 2, 0, 0x1000_0000, core::ptr::null()),
                1
            );

            let get_sid_len: extern "win64" fn(*const u8) -> u32 =
                core::mem::transmute(resolve("GetLengthSid"));
            let sid = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
            assert_eq!(get_sid_len(core::ptr::null()), 0);
            assert_eq!(get_sid_len(sid.as_ptr()), 16);

            let is_valid_sid: extern "win64" fn(*const u8) -> i32 =
                core::mem::transmute(resolve("IsValidSid"));
            assert_eq!(is_valid_sid(core::ptr::null()), 0);
            assert_eq!(is_valid_sid(sid.as_ptr()), 1);
            let bad_sid = [2u8, 2, 0, 0, 0, 0, 0, 5];
            assert_eq!(is_valid_sid(bad_sid.as_ptr()), 0);

            let get_obj_sec: extern "win64" fn(u64, u32, *mut u8, u32, *mut u32) -> i32 =
                core::mem::transmute(resolve("GetKernelObjectSecurity"));
            let mut needed = 0u32;
            let mut sec_buf = [0xFFu8; 40];
            assert_eq!(get_obj_sec(1, 4, core::ptr::null_mut(), 0, &mut needed), 0);
            assert_eq!(needed, 40);
            assert_eq!(get_obj_sec(1, 4, sec_buf.as_mut_ptr(), 40, &mut needed), 1);
            assert_eq!(sec_buf[0], 1);

            let equal_sid: extern "win64" fn(*const u8, *const u8) -> i32 =
                core::mem::transmute(resolve("EqualSid"));
            assert_eq!(equal_sid(sid.as_ptr(), sid.as_ptr()), 1);
            assert_eq!(equal_sid(sid.as_ptr(), core::ptr::null()), 0);

            let copy_sid: extern "win64" fn(u32, *mut u8, *const u8) -> i32 =
                core::mem::transmute(resolve("CopySid"));
            let mut sid_copy = [0u8; 16];
            assert_eq!(copy_sid(8, sid_copy.as_mut_ptr(), sid.as_ptr()), 0);
            assert_eq!(copy_sid(16, sid_copy.as_mut_ptr(), sid.as_ptr()), 1);
            assert_eq!(sid_copy, sid);

            let sub_cnt: extern "win64" fn(*const u8) -> *const u8 =
                core::mem::transmute(resolve("GetSidSubAuthorityCount"));
            assert_eq!(*sub_cnt(sid.as_ptr()), 2);

            let sub_auth: extern "win64" fn(*const u8, u32) -> *const u32 =
                core::mem::transmute(resolve("GetSidSubAuthority"));
            assert_eq!(*sub_auth(sid.as_ptr(), 0), 32);
            assert_eq!(*sub_auth(sid.as_ptr(), 1), 0x220);

            let get_sacl: extern "win64" fn(*const u8, *mut i32, *mut *const u8, *mut i32) -> i32 =
                core::mem::transmute(resolve("GetSecurityDescriptorSacl"));
            let mut present = -1i32;
            let mut defaulted = -1i32;
            let mut sacl_ptr = core::ptr::null();
            assert_eq!(
                get_sacl(core::ptr::null(), &mut present, &mut sacl_ptr, &mut defaulted),
                0
            );
            assert_eq!(
                get_sacl(sec_buf.as_ptr(), &mut present, &mut sacl_ptr, &mut defaulted),
                1
            );
            assert_eq!(present, 1);
            assert_eq!(defaulted, 0);
            assert_eq!(sacl_ptr, sec_buf.as_ptr().add(20));
            assert_eq!(*sacl_ptr, 2); // ACL_REVISION
            assert_eq!(u16::from_le_bytes([*sacl_ptr.add(4), *sacl_ptr.add(5)]), 0); // AceCount = 0

            // SD without SE_SACL_PRESENT still returns TRUE with present=0 and null SACL.
            let no_sacl_sd = [1u8, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(
                get_sacl(no_sacl_sd.as_ptr(), &mut present, &mut sacl_ptr, &mut defaulted),
                1
            );
            assert_eq!(present, 0);
            assert!(sacl_ptr.is_null());
        }
    }

    #[test]
    fn chromium_wave_c_ntdll_query_section_reports_real_mapping_size() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = crate::runtime::sync_primitives::FutexLock::new(
            crate::win64_api::tests::make_test_state_for_sibling(),
        );
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name("NtQuerySection")) else {
            panic!("missing ntdll.dll!NtQuerySection");
        };
        // SAFETY: Alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let nt_query_section: extern "win64" fn(u64, u32, *mut u8, usize, *mut usize) -> u32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va.as_u64()).unwrap_or(0),
                ));
            let h_shm = crate::kernel32_wave3a::k32_create_file_mapping_w(
                u64::MAX,
                0,
                0x04,
                0,
                8192,
                core::ptr::null(),
            );
            assert_ne!(h_shm, 0);
            let mut buf = [0xFFu8; 24];
            let mut ret_len = 0usize;
            // Buffer too small -> STATUS_INFO_LENGTH_MISMATCH (0xC000_0004).
            assert_eq!(
                nt_query_section(h_shm, 0, buf.as_mut_ptr(), 8, &mut ret_len),
                0xC000_0004
            );
            // Invalid handle -> STATUS_INVALID_HANDLE (0xC000_0008).
            assert_eq!(
                nt_query_section(0, 0, buf.as_mut_ptr(), 24, &mut ret_len),
                0xC000_0008
            );
            // Valid SectionBasicInformation -> BaseAddress=0, Attributes=SEC_COMMIT, MaximumSize=8192.
            assert_eq!(
                nt_query_section(h_shm, 0, buf.as_mut_ptr(), 24, &mut ret_len),
                0
            );
            assert_eq!(ret_len, 24);
            assert_eq!(u64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8])), 0);
            assert_eq!(
                u32::from_le_bytes(buf[8..12].try_into().unwrap_or([0; 4])),
                0x0800_0000
            );
            assert_eq!(
                i64::from_le_bytes(buf[16..24].try_into().unwrap_or([0; 8])),
                8192
            );
            let _ = crate::win64_api::win64_close_handle(h_shm);
        }
    }

    #[test]
    fn ntdll_growable_function_table_lifecycle_succeeds() {
        let Some(add_va) = resolve_ntdll_symbol(SymbolLookup::Name("RtlAddGrowableFunctionTable"))
        else {
            panic!("missing ntdll.dll!RtlAddGrowableFunctionTable");
        };
        let Some(grow_va) = resolve_ntdll_symbol(SymbolLookup::Name("RtlGrowFunctionTable")) else {
            panic!("missing ntdll.dll!RtlGrowFunctionTable");
        };
        let Some(del_va) =
            resolve_ntdll_symbol(SymbolLookup::Name("RtlDeleteGrowableFunctionTable"))
        else {
            panic!("missing ntdll.dll!RtlDeleteGrowableFunctionTable");
        };
        // SAFETY: Ketiga alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let add_fn: extern "win64" fn(*mut u64, *const u8, u32, u32, u64, u64) -> u32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(add_va.as_u64()).unwrap_or(0),
                ));
            let grow_fn: extern "win64" fn(u64, u32) =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(grow_va.as_u64()).unwrap_or(0),
                ));
            let del_fn: extern "win64" fn(u64) =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(del_va.as_u64()).unwrap_or(0),
                ));

            let dummy_rf = [0u8; 24];
            let mut handle = 0u64;
            assert_eq!(
                add_fn(core::ptr::null_mut(), dummy_rf.as_ptr(), 1, 2, 0x1000, 0x2000),
                0xC000_000D
            );
            assert_eq!(
                add_fn(&mut handle, dummy_rf.as_ptr(), 3, 2, 0x1000, 0x2000),
                0xC000_000D
            );
            assert_eq!(
                add_fn(&mut handle, dummy_rf.as_ptr(), 1, 2, 0x2000, 0x1000),
                0xC000_000D
            );
            assert_eq!(
                add_fn(&mut handle, dummy_rf.as_ptr(), 1, 2, 0x1000, 0x2000),
                0
            );
            assert_ne!(handle, 0);
            grow_fn(handle, 2);
            del_fn(handle);
        }
    }

    #[test]
    fn ntdll_query_object_reports_readonly_vs_readwrite_file_access() {
        let _serial = crate::win64_api::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let lock = crate::runtime::sync_primitives::FutexLock::new(
            crate::win64_api::tests::make_test_state_for_sibling(),
        );
        let _guard = crate::win64_api::ActiveRuntimeGuard::install(&lock);

        let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name("NtQueryObject")) else {
            panic!("missing ntdll.dll!NtQueryObject");
        };
        // SAFETY: Alamat berasal dari `resolve_ntdll_symbol` ber-ABI `extern "win64"`.
        unsafe {
            let nt_query_object: extern "win64" fn(u64, u32, *mut u8, u32, *mut u32) -> u32 =
                core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                    usize::try_from(va.as_u64()).unwrap_or(0),
                ));
            let fd_ro = crate::platform::syscall::sys_openat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                b"/dev/null\0",
                crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
                0,
            );
            let Ok(fd_ro) = fd_ro else {
                panic!("gagal membuka /dev/null read-only");
            };
            let h_ro = lock.lock().handles.insert(
                windows_runtime::core::handle_table::HandleEntry::File(
                    windows_runtime::FileDescriptorRaw(fd_ro.as_raw()),
                ),
            );
            let Some(h_ro) = h_ro else {
                panic!("gagal memasukkan handle read-only");
            };

            let mut buf = [0u8; 56];
            let mut ret_len = 0u32;
            // Buffer terlalu kecil -> STATUS_INFO_LENGTH_MISMATCH (0xC000_0004).
            assert_eq!(nt_query_object(h_ro.0, 0, buf.as_mut_ptr(), 16, &mut ret_len), 0xC000_0004);
            assert_eq!(ret_len, 56);
            // Invalid handle -> STATUS_INVALID_HANDLE (0xC000_0008).
            assert_eq!(nt_query_object(0, 0, buf.as_mut_ptr(), 56, &mut ret_len), 0xC000_0008);
            // Read-only file must have zero write/delete/dac bits (0x000D_0116).
            assert_eq!(nt_query_object(h_ro.0, 0, buf.as_mut_ptr(), 56, &mut ret_len), 0);
            assert_eq!(ret_len, 56);
            let granted_ro = u32::from_le_bytes(buf[4..8].try_into().unwrap_or([0; 4]));
            assert_eq!(granted_ro & 0x000D_0116, 0);
            assert_ne!(granted_ro, 0);

            let fd_rw = crate::platform::syscall::sys_openat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                b"/dev/null\0",
                crate::platform::syscall::O_RDWR | crate::platform::syscall::O_CLOEXEC,
                0,
            );
            let Ok(fd_rw) = fd_rw else {
                panic!("gagal membuka /dev/null read-write");
            };
            let Some(h_rw) = lock.lock().handles.insert(
                windows_runtime::core::handle_table::HandleEntry::File(
                    windows_runtime::FileDescriptorRaw(fd_rw.as_raw()),
                ),
            ) else {
                panic!("gagal memasukkan handle read-write");
            };
            assert_eq!(nt_query_object(h_rw.0, 0, buf.as_mut_ptr(), 56, &mut ret_len), 0);
            let granted_rw = u32::from_le_bytes(buf[4..8].try_into().unwrap_or([0; 4]));
            assert_ne!(granted_rw & 0x000D_0116, 0);

            let _ = crate::win64_api::win64_close_handle(h_ro.0);
            let _ = crate::win64_api::win64_close_handle(h_rw.0);
        }
    }
}
