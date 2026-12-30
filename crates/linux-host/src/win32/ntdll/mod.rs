// Copyright (c) budicuy by dolphin developer 2026
//! Subsistem `ntdll.dll`: thread/process/system info, registry NT, file/section NT, dan dispatcher ekspor.

extern crate alloc;

pub(crate) mod file_section;
pub(crate) mod process_info;
pub(crate) mod registry;
pub(crate) mod sync_io;
pub(crate) mod system_info;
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
/// Handle sintetis modul builtin `ntdll.dll`.
pub use crate::win32::handles::BUILTIN_NTDLL_HANDLE;

static PROCESS_SHUTDOWN_IN_PROGRESS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static NEXT_LDR_COOKIE: AtomicU64 = AtomicU64::new(0x4C44_5200_0000_0001);
static NEXT_GROWABLE_FT_HANDLE: AtomicU64 = AtomicU64::new(0x4746_5400_0000_0001);

struct GrowableFunctionTableRecord {
    handle: u64,
    entry_count: u32,
    max_entry_count: u32,
}

static GROWABLE_FUNCTION_TABLES: FutexLock<Vec<GrowableFunctionTableRecord>> =
    FutexLock::new(Vec::new());

fn with_thread_cb<R>(
    thread_handle: u64,
    f: impl FnOnce(&crate::runtime::thread::ThreadControlBlock) -> R,
) -> Option<R> {
    if thread_handle == u64::MAX.wrapping_sub(1) {
        // Pseudo-handle GetCurrentThread() = -2
        // SAFETY: Membaca `gs:[0x30]` untuk mengambil control block thread aktif.
        let ctx_ptr = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }?;
        // SAFETY: `ctx_ptr` berasal dari `current_thread_context()` thread aktif.
        let cb_raw = unsafe { (*ctx_ptr).control_block_ptr() };
        let cb =
            core::ptr::NonNull::new(cb_raw.cast::<crate::runtime::thread::ThreadControlBlock>())?;
        // SAFETY: Control block thread aktif tetap hidup selama thread ini berjalan.
        return Some(f(unsafe { cb.as_ref() }));
    }
    crate::win32::kernel32::with_active_runtime(|state| {
        let cb =
            match state.handles.get(windows_runtime::core::nt_types::Handle(thread_handle))? {
                windows_runtime::core::handle_table::HandleEntry::Thread(obj_id) => {
                    state.thread_manager.get(obj_id)?
                }
                _ => return None,
            };
        // SAFETY: `active_runtime` terkunci sehingga `ThreadManager` tidak melepas `cb` selama `f` berjalan.
        Some(f(unsafe { cb.as_ref() }))
    })
    .flatten()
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
    thread_handle: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    if info_class == 17 {
        if !ret_len.is_null() {
            // SAFETY: `ret_len` non-null writable 4 byte.
            unsafe { ret_len.write_unaligned(1) };
        }
        if info_buf.is_null() || info_len != 1 {
            let status = 0xC000_0004u32; // STATUS_INFO_LENGTH_MISMATCH
            trace_named_call("ntdll.dll", "NtQueryInformationThread", u64::from(status));
            return status;
        }
        let Some(hidden) = with_thread_cb(thread_handle, |cb| u8::from(cb.is_dbg_hidden())) else {
            return STATUS_INVALID_HANDLE;
        };
        // SAFETY: `info_buf` non-null dan `info_len == 1`.
        unsafe { info_buf.write(hidden) };
        trace_named_call("ntdll.dll", "NtQueryInformationThread", 0);
        return 0;
    }
    if info_class == 0 {
        if !ret_len.is_null() {
            // SAFETY: `ret_len` non-null writable 4 byte.
            unsafe { ret_len.write_unaligned(48) };
        }
        if info_buf.is_null() || info_len < 48 {
            return 0xC000_0004u32;
        }
        let Some((exit_st, teb, tid)) = with_thread_cb(thread_handle, |r| {
            let mut t = r.teb_base();
            // SAFETY: Membaca TEB thread aktif bila `teb_base` belum terisi.
            unsafe {
                if t == 0
                    && let Some(ctx_ptr) =
                        crate::runtime::thread::ThreadContext::current_thread_context()
                    && r.thread_id().0 == crate::platform::syscall::sys_gettid()
                {
                    t = (*ctx_ptr).teb().self_pointer;
                }
            }
            (r.exit_code(), t, r.thread_id().0)
        }) else {
            return STATUS_INVALID_HANDLE;
        };
        // SAFETY: `info_buf` writable 48 byte.
        unsafe {
            core::ptr::write_bytes(info_buf, 0, 48);
            info_buf.add(0x00).cast::<u32>().write_unaligned(exit_st);
            info_buf.add(0x08).cast::<u64>().write_unaligned(teb);
            info_buf
                .add(0x10)
                .cast::<u64>()
                .write_unaligned(u64::from(crate::platform::syscall::sys_getpid()));
            info_buf.add(0x18).cast::<u64>().write_unaligned(u64::from(tid));
        }
        trace_named_call("ntdll.dll", "NtQueryInformationThread", 0);
        return 0;
    }
    if info_class == 9 {
        if !ret_len.is_null() {
            // SAFETY: `ret_len` non-null writable 4 byte.
            unsafe { ret_len.write_unaligned(8) };
        }
        if info_buf.is_null() || info_len < 8 {
            return 0xC000_0004u32;
        }
        let Some(start) = with_thread_cb(thread_handle, |cb| cb.win32_start_address()) else {
            return STATUS_INVALID_HANDLE;
        };
        // SAFETY: `info_buf` non-null dan `info_len >= 8`.
        unsafe { info_buf.cast::<u64>().write_unaligned(start) };
        trace_named_call("ntdll.dll", "NtQueryInformationThread", 0);
        return 0;
    }
    let needed: Option<u32> = match info_class {
        0 => Some(48),
        9 => Some(8),
        12 | 16 | 20 | 22 | 35 | 40 => Some(4),
        _ => None,
    };
    if let Some(req) = needed {
        if !ret_len.is_null() {
            // SAFETY: `ret_len` non-null writable 4 byte.
            unsafe { ret_len.write_unaligned(req) };
        }
        if info_buf.is_null() || info_len < req {
            let status = 0xC000_0004u32;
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
    let status = 0xC000_0003u32;
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let mut line = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut line),
            format_args!("[NTQIT] unsupported class={info_class} len={info_len}\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::from_raw(2),
            &line,
        );
    }
    trace_named_call("ntdll.dll", "NtQueryInformationThread", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_set_information_thread(
    thread_handle: u64,
    info_class: u32,
    info_buf: *const u8,
    info_len: u32,
) -> u32 {
    if info_class == 17 {
        if info_len != 0 || !info_buf.is_null() {
            let status = 0xC000_0004u32;
            trace_named_call("ntdll.dll", "NtSetInformationThread", u64::from(status));
            return status;
        }
        if with_thread_cb(thread_handle, |cb| cb.set_dbg_hidden(true)).is_none() {
            return STATUS_INVALID_HANDLE;
        }
    }
    trace_named_call("ntdll.dll", "NtSetInformationThread", 0);
    0
}

pub(crate) extern "win64" fn ntdll_rtl_get_version(ver_info: *mut u8) -> u32 {
    if ver_info.is_null() {
        return 0xC000_000D;
    }
    // SAFETY: `RTL_OSVERSIONINFOW` minimal 276 byte; field versi berada di offset 4..20.
    unsafe {
        ver_info.add(4).cast::<u32>().write_unaligned(10);
        ver_info.add(8).cast::<u32>().write_unaligned(0);
        ver_info.add(12).cast::<u32>().write_unaligned(19045);
        ver_info.add(16).cast::<u32>().write_unaligned(2);
        ver_info.add(20).cast::<u16>().write_unaligned(0);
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
        0
    } else {
        0xC000_0059
    };
    trace_named_call("ntdll.dll", "RtlVerifyVersionInfo", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_delay_execution(
    _alertable: u8,
    delay_interval: *const i64,
) -> u32 {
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
    system_info::ntdll_nt_query_system_information_impl(info_class, info_buf, info_len, ret_len)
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
    desired_access: u32,
    object_attributes: *const u8,
    title_index: u32,
    class: *const u8,
    create_options: u32,
    disposition: *mut u32,
) -> u32 {
    registry::ntdll_nt_create_key_impl(
        key_handle,
        desired_access,
        object_attributes,
        title_index,
        class,
        create_options,
        disposition,
    )
}

pub(crate) extern "win64" fn ntdll_nt_open_key_ex(
    key_handle: *mut u64,
    desired_access: u32,
    object_attributes: *const u8,
    open_options: u32,
) -> u32 {
    registry::ntdll_nt_open_key_ex_impl(key_handle, desired_access, object_attributes, open_options)
}

pub(crate) extern "win64" fn ntdll_nt_delete_key(key_handle: u64) -> u32 {
    registry::ntdll_nt_delete_key_impl(key_handle)
}

pub(crate) extern "win64" fn ntdll_nt_query_key(
    key_handle: u64,
    info_class: u32,
    info: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> u32 {
    registry::ntdll_nt_query_key_impl(key_handle, info_class, info, length, result_length)
}

pub(crate) extern "win64" fn ntdll_nt_enumerate_key(
    key_handle: u64,
    index: u32,
    info_class: u32,
    info: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> u32 {
    registry::ntdll_nt_enumerate_key_impl(
        key_handle,
        index,
        info_class,
        info,
        length,
        result_length,
    )
}

pub(crate) extern "win64" fn ntdll_nt_query_value_key(
    key_handle: u64,
    value_name: *const u8,
    info_class: u32,
    info: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> u32 {
    registry::ntdll_nt_query_value_key_impl(
        key_handle,
        value_name,
        info_class,
        info,
        length,
        result_length,
    )
}

pub(crate) extern "win64" fn ntdll_nt_set_value_key(
    key_handle: u64,
    value_name: *const u8,
    title_index: u32,
    value_type: u32,
    data: *const u8,
    data_size: u32,
) -> u32 {
    registry::ntdll_nt_set_value_key_impl(
        key_handle,
        value_name,
        title_index,
        value_type,
        data,
        data_size,
    )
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
const _: () =
    assert!(core::mem::offset_of!(PublicObjectBasicInformationLayout, granted_access) == 4);

#[repr(C)]
#[derive(Clone, Copy)]
struct PublicObjectTypeInformationLayout {
    type_name: crate::runtime::process_manager::UnicodeStringLayout,
    reserved: [u32; 22],
}
const _: () = assert!(core::mem::size_of::<PublicObjectTypeInformationLayout>() == 104);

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
    const OBJECT_NAME_INFORMATION: u32 = 1;
    const OBJECT_TYPE_INFORMATION: u32 = 2;
    const F_GETFL: i32 = 3;
    const O_ACCMODE: i32 = 3;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const SECTION_ALL_ACCESS: u32 = 0x000F_001F;
    const GENERIC_OBJECT_ACCESS: u32 = 0x001F_0003;

    if info_class == OBJECT_NAME_INFORMATION || info_class == OBJECT_TYPE_INFORMATION {
        if handle == 0 || handle == u64::MAX {
            return STATUS_INVALID_HANDLE;
        }
        let text_opt: Option<alloc::string::String> = crate::win32::kernel32::with_runtime(|state| {
            let entry = state.handles.get(windows_runtime::Handle(handle))?;
            if info_class == OBJECT_TYPE_INFORMATION {
                let name = match entry {
                    windows_runtime::core::handle_table::HandleEntry::File(_) => "File",
                    windows_runtime::core::handle_table::HandleEntry::FileMapping(_) => "Section",
                    windows_runtime::core::handle_table::HandleEntry::RegistryKey(_) => "Key",
                    windows_runtime::core::handle_table::HandleEntry::ChildProcess(_)
                    | windows_runtime::core::handle_table::HandleEntry::RemoteProcess(_) => {
                        "Process"
                    }
                    windows_runtime::core::handle_table::HandleEntry::Thread(_) => "Thread",
                    windows_runtime::core::handle_table::HandleEntry::NtSyncEvent(_) => "Event",
                    windows_runtime::core::handle_table::HandleEntry::NtSyncMutex(_) => "Mutant",
                    windows_runtime::core::handle_table::HandleEntry::NtSyncSemaphore(_) => {
                        "Semaphore"
                    }
                    _ => "Object",
                };
                return Some(alloc::string::String::from(name));
            }
            match entry {
                windows_runtime::core::handle_table::HandleEntry::RegistryKey(key_id) => {
                    registry::format_nt_object_name_for_key_id(key_id)
                }
                windows_runtime::core::handle_table::HandleEntry::File(raw_fd) => {
                    let mut proc_path = SmallVec::<[u8; 96]>::new();
                    let _ = core::fmt::Write::write_fmt(
                        &mut crate::win32::kernel32::StackFmtBuf(&mut proc_path),
                        format_args!("/proc/self/fd/{}", raw_fd.0),
                    );
                    proc_path.push(0);
                    let mut link_buf = [0u8; 512];
                    let n = crate::platform::syscall::sys_readlinkat(
                        crate::platform::syscall::FileDescriptor::AT_FDCWD,
                        &proc_path,
                        &mut link_buf,
                    )
                    .ok()?;
                    let host_target = &link_buf[..n];
                    let win = state
                        .module_loader
                        .filesystem()
                        .host_path_to_windows_path(host_target)?;
                    let mut out = alloc::string::String::from(r"\??\");
                    out.push_str(core::str::from_utf8(&win).ok()?);
                    Some(out)
                }
                _ => Some(alloc::string::String::new()),
            }
        })
        .flatten();
        let Some(text) = text_opt else {
            return STATUS_INVALID_HANDLE;
        };
        let wide = windows_runtime::core::unicode::utf8_to_utf16le(&text);
        let str_bytes = wide.len().saturating_mul(2);
        let hdr = if info_class == OBJECT_TYPE_INFORMATION {
            core::mem::size_of::<PublicObjectTypeInformationLayout>()
        } else {
            core::mem::size_of::<crate::runtime::process_manager::UnicodeStringLayout>()
        };
        let needed = hdr.saturating_add(str_bytes).saturating_add(2);
        let needed_u32 = u32::try_from(needed).unwrap_or(u32::MAX);
        if !return_len.is_null() {
            // SAFETY: `return_len` writable 4 byte.
            unsafe { return_len.write_unaligned(needed_u32) };
        }
        if info_out.is_null() || usize::try_from(info_len).unwrap_or(0) < needed {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: `info_out` writable sepanjang `needed` byte.
        unsafe {
            core::ptr::write_bytes(info_out, 0, hdr);
            let dst = info_out.add(hdr).cast::<u16>();
            for (i, &w) in wide.iter().enumerate() {
                dst.add(i).write_unaligned(w);
            }
            dst.add(wide.len()).write_unaligned(0);
            let len_u16 = u16::try_from(str_bytes).unwrap_or(u16::MAX);
            info_out
                .cast::<crate::runtime::process_manager::UnicodeStringLayout>()
                .write_unaligned(crate::runtime::process_manager::UnicodeStringLayout {
                    length: len_u16,
                    maximum_length: len_u16.saturating_add(2),
                    padding0: 0,
                    buffer: u64::try_from(dst.addr()).unwrap_or(0),
                });
        }
        trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_SUCCESS));
        return STATUS_SUCCESS;
    }

    if info_class != OBJECT_BASIC_INFORMATION {
        trace_named_call("ntdll.dll", "NtQueryObject", u64::from(STATUS_INVALID_INFO_CLASS));
        return STATUS_INVALID_INFO_CLASS;
    }
    let needed =
        u32::try_from(core::mem::size_of::<PublicObjectBasicInformationLayout>()).unwrap_or(56);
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
        info_out
            .cast::<PublicObjectBasicInformationLayout>()
            .write_unaligned(basic);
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

pub(crate) extern "win64" fn ntdll_rtl_grow_function_table(
    dynamic_table: u64,
    new_entry_count: u32,
) {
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

pub(crate) use sync_io::{
    ntdll_nt_clear_event, ntdll_nt_device_io_control_file, ntdll_nt_set_event,
    ntdll_nt_wait_for_single_object, ntdll_rtl_nt_status_to_dos_error,
    ntdll_rtl_set_last_win32_error, ntdll_wine_dbg_output, ntdll_wine_get_build_id,
    ntdll_wine_get_host_version, ntdll_wine_get_version,
};

/// resolve_ntdll_symbol - Resolver modul builtin `ntdll.dll`.
pub fn resolve_ntdll_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "DbgBreakPoint" => (ntdll_dbg_break_point as *const ()).addr(),
        "LdrRegisterDllNotification" => (ntdll_ldr_register_dll_notification as *const ()).addr(),
        "LdrUnregisterDllNotification" => {
            (ntdll_ldr_unregister_dll_notification as *const ()).addr()
        }
        "NtClearEvent" | "ZwClearEvent" => (ntdll_nt_clear_event as *const ()).addr(),
        "NtClose" | "ZwClose" => (ntdll_nt_close as *const ()).addr(),
        "NtDeviceIoControlFile" | "ZwDeviceIoControlFile" => {
            (ntdll_nt_device_io_control_file as *const ()).addr()
        }
        "NtReadFile" | "ZwReadFile" => (file_section::ntdll_nt_read_file as *const ()).addr(),
        "NtWriteFile" | "ZwWriteFile" => (file_section::ntdll_nt_write_file as *const ()).addr(),
        "NtSetEvent" | "ZwSetEvent" => (ntdll_nt_set_event as *const ()).addr(),
        "NtWaitForSingleObject" | "ZwWaitForSingleObject" => {
            (ntdll_nt_wait_for_single_object as *const ()).addr()
        }
        "NtCreateFile" | "ZwCreateFile" => (file_section::ntdll_nt_create_file as *const ()).addr(),
        "NtCreateKey" | "ZwCreateKey" => (ntdll_nt_create_key as *const ()).addr(),
        "NtCreateSection" | "ZwCreateSection" => {
            (file_section::ntdll_nt_create_section as *const ()).addr()
        }
        "NtDelayExecution" | "ZwDelayExecution" => (ntdll_nt_delay_execution as *const ()).addr(),
        "NtDeleteKey" | "ZwDeleteKey" => (ntdll_nt_delete_key as *const ()).addr(),
        "NtEnumerateKey" | "ZwEnumerateKey" => (ntdll_nt_enumerate_key as *const ()).addr(),
        "NtMapViewOfSection" | "ZwMapViewOfSection" => {
            (file_section::ntdll_nt_map_view_of_section as *const ()).addr()
        }
        "NtOpenFile" | "ZwOpenFile" => (file_section::ntdll_nt_open_file as *const ()).addr(),
        "NtOpenKey" | "ZwOpenKey" => (registry::ntdll_nt_open_key as *const ()).addr(),
        "NtOpenKeyEx" | "ZwOpenKeyEx" => (ntdll_nt_open_key_ex as *const ()).addr(),
        "NtOpenSection" | "ZwOpenSection" => {
            (file_section::ntdll_nt_open_section as *const ()).addr()
        }
        "NtQueryAttributesFile" | "ZwQueryAttributesFile" => {
            (file_section::ntdll_nt_query_attributes_file as *const ()).addr()
        }
        "NtProtectVirtualMemory" | "ZwProtectVirtualMemory" => {
            (zw_stubs::ntdll_zw_protect_virtual_memory as *const ()).addr()
        }
        "NtQueryInformationProcess" | "ZwQueryInformationProcess" => {
            (process_info::ntdll_nt_query_information_process_impl as *const ()).addr()
        }
        "NtReadVirtualMemory" | "ZwReadVirtualMemory" => {
            (process_info::ntdll_nt_read_virtual_memory as *const ()).addr()
        }
        "NtWriteVirtualMemory" | "ZwWriteVirtualMemory" => {
            (process_info::ntdll_nt_write_virtual_memory as *const ()).addr()
        }
        "NtQueryInformationThread" | "ZwQueryInformationThread" => {
            (ntdll_nt_query_information_thread as *const ()).addr()
        }
        "NtQueryKey" | "ZwQueryKey" => (ntdll_nt_query_key as *const ()).addr(),
        "NtQueryObject" | "ZwQueryObject" => (ntdll_nt_query_object as *const ()).addr(),
        "NtQuerySection" | "ZwQuerySection" => (ntdll_nt_query_section as *const ()).addr(),
        "NtQuerySystemInformation" | "ZwQuerySystemInformation" => {
            (ntdll_nt_query_system_information as *const ()).addr()
        }
        "NtQueryValueKey" | "ZwQueryValueKey" => (ntdll_nt_query_value_key as *const ()).addr(),
        "NtQueryVirtualMemory" | "ZwQueryVirtualMemory" => {
            (file_section::ntdll_nt_query_virtual_memory_impl as *const ()).addr()
        }
        "NtRaiseHardError" | "ZwRaiseHardError" => {
            (process_info::ntdll_nt_raise_hard_error_impl as *const ()).addr()
        }
        "NtSetInformationProcess" | "ZwSetInformationProcess" => {
            (zw_stubs::ntdll_zw_set_information_process as *const ()).addr()
        }
        "NtSetInformationThread" | "ZwSetInformationThread" => {
            (ntdll_nt_set_information_thread as *const ()).addr()
        }
        "NtSetValueKey" | "ZwSetValueKey" => (ntdll_nt_set_value_key as *const ()).addr(),
        "NtUnmapViewOfSection" | "ZwUnmapViewOfSection" => {
            (file_section::ntdll_nt_unmap_view_of_section as *const ()).addr()
        }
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
        "RtlNtStatusToDosError" => (ntdll_rtl_nt_status_to_dos_error as *const ()).addr(),
        "RtlSetLastWin32Error" => (ntdll_rtl_set_last_win32_error as *const ()).addr(),
        "wine_get_version" => (ntdll_wine_get_version as *const ()).addr(),
        "wine_get_build_id" => (ntdll_wine_get_build_id as *const ()).addr(),
        "wine_get_host_version" => (ntdll_wine_get_host_version as *const ()).addr(),
        "__wine_dbg_output" => (ntdll_wine_dbg_output as *const ()).addr(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nqsi_76_returns_valid_smbios_and_nqsi_5_lists_process() {
        let mut req = [0u8; 256];
        req[0..4].copy_from_slice(&0x5253_4D42u32.to_le_bytes());
        req[4..8].copy_from_slice(&1u32.to_le_bytes());
        req[12..16].copy_from_slice(&240u32.to_le_bytes());
        let mut ret_len = 0u32;
        let st76 = ntdll_nt_query_system_information(76, req.as_mut_ptr(), 256, &mut ret_len);
        assert!(
            st76 == 0 || st76 == 0xC000_0023,
            "NQSI(76) unexpected status {st76:#x}"
        );
        assert!(ret_len >= 16, "NQSI(76) ret_len={ret_len} too small");

        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

        let mut proc_buf = [0u8; 8192];
        let mut proc_ret = 0u32;
        let st5 = ntdll_nt_query_system_information(5, proc_buf.as_mut_ptr(), 8192, &mut proc_ret);
        assert_eq!(st5, 0, "NQSI(5) failed with {st5:#x}");
        assert!(proc_ret >= 256, "NQSI(5) ret_len={proc_ret} too small");
        let num_threads =
            u32::from_le_bytes([proc_buf[4], proc_buf[5], proc_buf[6], proc_buf[7]]);
        assert!(num_threads >= 1, "NQSI(5) NumberOfThreads must be >= 1");
    }

    #[test]
    fn rtl_nt_status_to_dos_error_maps_invalid_device_request_to_invalid_function() {
        let Some(va) = resolve_ntdll_symbol(SymbolLookup::Name("RtlNtStatusToDosError")) else {
            panic!("missing RtlNtStatusToDosError export");
        };
        // SAFETY: Signature fungsi cocok dengan ABI `extern "win64"`.
        let f: extern "win64" fn(u32) -> u32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ))
        };
        assert_eq!(f(0), 0);
        assert_eq!(f(0xC000_0010), 1);
    }

    #[test]
    fn review_fix_nt_query_object_type_uses_104b_layout_and_nt_queries_validate_handles_and_probes() {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

        // 1. NtQueryObject(ObjectTypeInformation = 2) must use 104-byte PUBLIC_OBJECT_TYPE_INFORMATION header.
        let ev_h = crate::win32::kernel32::win64_create_event_w(
            core::ptr::null_mut(),
            1,
            0,
            core::ptr::null(),
        );
        assert_ne!(ev_h, 0);
        let mut obj_buf = [0xAAu8; 256];
        let mut ret_len = 0u32;
        assert_eq!(
            ntdll_nt_query_object(ev_h, 2, obj_buf.as_mut_ptr(), 256, &mut ret_len),
            STATUS_SUCCESS
        );
        // SAFETY: `obj_buf` memuat `UnicodeStringLayout` di offset 0.
        let ty_hdr = unsafe {
            obj_buf
                .as_ptr()
                .cast::<crate::runtime::process_manager::UnicodeStringLayout>()
                .read_unaligned()
        };
        assert_eq!(
            ty_hdr.buffer,
            u64::try_from(obj_buf.as_ptr().addr()).unwrap_or(0) + 104,
            "PUBLIC_OBJECT_TYPE_INFORMATION string must start at offset 104"
        );
        assert!(ret_len >= 104 + 12, "ret_len={ret_len} must include 104B header + UTF-16 string");
        // Reserved bytes 0x10..0x68 must be zeroed.
        assert_eq!(&obj_buf[0x10..0x68], &[0u8; 88]);
        let _ = crate::win32::kernel32::win64_close_handle(ev_h);

        // 2. NtQueryInformationProcess rejects invalid handle across all info classes.
        let mut qip_buf = [0u8; 128];
        let mut qip_ret = 0u32;
        for cls in [0u32, 3, 7, 12, 26, 27, 30, 31, 34, 36, 43] {
            let st = process_info::ntdll_nt_query_information_process_impl(
                0xDEAD_BEEF,
                cls,
                qip_buf.as_mut_ptr(),
                128,
                &mut qip_ret,
            );
            assert_eq!(
                st, STATUS_INVALID_HANDLE,
                "NtQIP(0xDEAD_BEEF, class={cls}) returned {st:#x} instead of STATUS_INVALID_HANDLE"
            );
        }

        // 3. NtQueryVirtualMemory(2) supports (NULL, 0) size probe returning STATUS_INFO_LENGTH_MISMATCH + ret_len.
        let peb = match crate::runtime::thread::ProcessPeb::allocate(0x1_4000_0000, 8) {
            Ok(p) => p,
            Err(err) => panic!("ProcessPeb failed: {err:?}"),
        };
        let _peb_guard = crate::runtime::thread::ActiveProcessPebGuard::install(&peb);
        let base_va = {
            let mut g = lock.lock();
            crate::win32::register_core_builtins(g.module_loader.builtins_mut());
            let mut tctx = match crate::runtime::thread::ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
                Ok(c) => c,
                Err(err) => panic!("tctx failed: {err:?}"),
            };
            let Ok(h) = g.module_loader.load_library("ntdll.dll", &mut tctx) else {
                panic!("load ntdll failed");
            };
            h.0
        };
        let mut vm_ret = 0u64;
        let st_vm = file_section::ntdll_nt_query_virtual_memory_impl(
            u64::MAX,
            base_va,
            2,
            core::ptr::null_mut(),
            0,
            &mut vm_ret,
        );
        assert_eq!(st_vm, 0xC000_0004, "NtQueryVirtualMemory(2, NULL, 0) must return STATUS_INFO_LENGTH_MISMATCH");
        assert!(vm_ret > 16, "NtQueryVirtualMemory(2, NULL, 0) must write required ReturnLength");

        // 4. NtQueryValueKey(2 = KeyValuePartialInformation) returns STATUS_BUFFER_TOO_SMALL / STATUS_BUFFER_OVERFLOW.
        let key_w = windows_runtime::core::unicode::utf8_to_utf16le(r"\Registry\Machine\Software\ReviewFixKey");
        let mut key_wn = alloc::vec::Vec::with_capacity(key_w.len() + 1);
        key_wn.extend_from_slice(&key_w);
        key_wn.push(0);
        let key_u = crate::runtime::process_manager::UnicodeStringLayout {
            length: u16::try_from(key_w.len() * 2).unwrap_or(0),
            maximum_length: u16::try_from((key_w.len() + 1) * 2).unwrap_or(0),
            padding0: 0,
            buffer: u64::try_from(key_wn.as_ptr().addr()).unwrap_or(0),
        };
        #[repr(C)]
        struct OaTest {
            len: u32,
            pad0: u32,
            root: u64,
            name: u64,
            attr: u32,
            pad1: u32,
            sd: u64,
            qos: u64,
        }
        let oa = OaTest {
            len: 48,
            pad0: 0,
            root: 0,
            name: u64::try_from(core::ptr::from_ref(&key_u).addr()).unwrap_or(0),
            attr: 0x40,
            pad1: 0,
            sd: 0,
            qos: 0,
        };
        let mut hkey = 0u64;
        let mut disp = 0u32;
        assert_eq!(
            ntdll_nt_create_key(
                &mut hkey,
                0xF003F,
                core::ptr::from_ref(&oa).cast(),
                0,
                core::ptr::null(),
                0,
                &mut disp
            ),
            STATUS_SUCCESS
        );
        let val_w = windows_runtime::core::unicode::utf8_to_utf16le("Blob");
        let val_u = crate::runtime::process_manager::UnicodeStringLayout {
            length: u16::try_from(val_w.len() * 2).unwrap_or(0),
            maximum_length: u16::try_from(val_w.len() * 2).unwrap_or(0),
            padding0: 0,
            buffer: u64::try_from(val_w.as_ptr().addr()).unwrap_or(0),
        };
        let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(
            ntdll_nt_set_value_key(hkey, core::ptr::from_ref(&val_u).cast(), 0, 3, payload.as_ptr(), 8),
            STATUS_SUCCESS
        );
        let mut tiny = [0u8; 8];
        let mut vret = 0u32;
        assert_eq!(
            ntdll_nt_query_value_key(hkey, core::ptr::from_ref(&val_u).cast(), 2, tiny.as_mut_ptr(), 8, &mut vret),
            0xC000_0023,
            "NtQueryValueKey(2) with len < 12 must return STATUS_BUFFER_TOO_SMALL"
        );
        assert_eq!(vret, 20);
        let mut partial = [0u8; 16];
        assert_eq!(
            ntdll_nt_query_value_key(hkey, core::ptr::from_ref(&val_u).cast(), 2, partial.as_mut_ptr(), 16, &mut vret),
            0x8000_0005,
            "NtQueryValueKey(2) with 12 <= len < needed must return STATUS_BUFFER_OVERFLOW"
        );
        assert_eq!(vret, 20);
        let _ = ntdll_nt_close(hkey);
    }
}
