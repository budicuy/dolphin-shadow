// Copyright (c) budicuy by dolphin developer 2026
//! `OpenProcess`, `VerifyVersionInfo*`, `GetFullPathNameW`, file info ex, locale, dan resolver ekstensi `kernel32.dll`.


use portable_executable::VirtualAddress;
use windows_runtime::core::nt_types::Handle;

use super::*;
use crate::platform::syscall::{
    FileDescriptor,
    sys_clock_gettime_realtime_ns,
};

pub(crate) extern "win64" fn k32_open_process(_access: u32, inherit: i32, pid: u32) -> u64 {
    if pid == 0 {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let inserted = with_active_runtime(|state| {
        let entry = if let Some(cid) = state.process_manager.find_id_by_pid(pid)
            && state.process_manager.retain_handle(cid)
        {
            windows_runtime::core::handle_table::HandleEntry::ChildProcess(cid)
        } else {
            windows_runtime::core::handle_table::HandleEntry::RemoteProcess(
                windows_runtime::core::nt_types::ProcessId(pid),
            )
        };
        let handle = state.handles.insert_with_inherit(entry, inherit != 0);
        if handle.is_none()
            && let windows_runtime::core::handle_table::HandleEntry::ChildProcess(cid) = entry
        {
            state.process_manager.release_handle(cid, &mut state.ntsync);
        }
        handle
    })
    .flatten()
    .map(|h| h.0);
    match inserted {
        Some(h) => {
            set_current_last_error(0);
            h
        }
        None => {
            set_current_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

pub(super) extern "win64" fn k32_output_debug_string_a(msg: *const u8) {
    if let Some(bytes) = read_ansi_string(msg) {
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, &bytes);
    }
}

pub(super) extern "win64" fn k32_output_debug_string_w(msg: *const u16) {
    if let Some(bytes) = read_wide_string(msg) {
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, &bytes);
    }
}

pub(super) extern "win64" fn k32_get_process_affinity_mask(_proc: u64, proc_mask: *mut u64, sys_mask: *mut u64) -> i32 {
    if !proc_mask.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { proc_mask.write(0x00FF) };
    }
    if !sys_mask.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { sys_mask.write(0x00FF) };
    }
    1
}

pub(super) extern "win64" fn k32_k32_get_module_file_name_ex_w(
    _proc: u64,
    module: u64,
    buf: *mut u16,
    cap: u32,
) -> u32 {
    win64_get_module_file_name_w(module, buf, cap)
}

pub(super) extern "win64" fn k32_k32_get_module_file_name_ex_a(
    _proc: u64,
    module: u64,
    buf: *mut u8,
    cap: u32,
) -> u32 {
    win64_get_module_file_name_a(module, buf, cap)
}

pub(super) extern "win64" fn k32_query_full_process_image_name_w(
    _proc: u64,
    _flags: u32,
    buf: *mut u16,
    size_ptr: *mut u32,
) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    // SAFETY: `size_ptr` readable/writable 4 byte.
    let cap = unsafe { size_ptr.read() };
    let written = win64_get_module_file_name_w(0, buf, cap);
    // SAFETY: `size_ptr` telah divalidasi non-null dan writable 4 byte.
    unsafe { size_ptr.write(written) };
    i32::from(written > 0)
}

pub(super) extern "win64" fn k32_get_large_page_minimum() -> u64 {
    2 * 1024 * 1024
}

pub(super) extern "win64" fn k32_get_native_system_info(out: *mut u8) {
    super::win64_get_system_info(out.cast::<super::SystemInfoLayout>());
}

pub(super) const VER_MINORVERSION: u32 = 0x0000_0001;
pub(super) const VER_MAJORVERSION: u32 = 0x0000_0002;
pub(super) const VER_BUILDNUMBER: u32 = 0x0000_0004;
pub(super) const VER_PLATFORMID: u32 = 0x0000_0008;
pub(super) const VER_SERVICEPACKMINOR: u32 = 0x0000_0010;
pub(super) const VER_SERVICEPACKMAJOR: u32 = 0x0000_0020;
pub(super) const VER_SUITENAME: u32 = 0x0000_0040;
pub(super) const VER_PRODUCT_TYPE: u32 = 0x0000_0080;

pub(super) const VER_EQUAL: u8 = 1;
pub(super) const VER_GREATER: u8 = 2;
pub(super) const VER_GREATER_EQUAL: u8 = 3;
pub(super) const VER_LESS: u8 = 4;
pub(super) const VER_LESS_EQUAL: u8 = 5;
pub(super) const VER_AND: u8 = 6;
pub(super) const VER_OR: u8 = 7;

pub(super) const ERROR_OLD_WIN_VERSION: u32 = 1150;

pub(super) fn extract_ver_cond(cond_mask: u64, bit_index: u32) -> u8 {
    u8::try_from((cond_mask >> (bit_index * 3)) & 0x7).unwrap_or(0)
}

pub(super) fn eval_u32_ver_cond(actual: u32, required: u32, cond: u8) -> bool {
    match cond {
        VER_EQUAL => actual == required,
        VER_GREATER => actual > required,
        VER_GREATER_EQUAL => actual >= required,
        VER_LESS => actual < required,
        VER_LESS_EQUAL => actual <= required,
        _ => false,
    }
}

/// verify_windows_version_info - Membandingkan `OSVERSIONINFOEX{A,W}` terhadap Windows 10.0.19045.
///
/// # Parameters
/// - `info_ptr`: Pointer ke struktur `OSVERSIONINFOEXA` (156B) atau `OSVERSIONINFOEXW` (284B).
/// - `type_mask`: Bitmask `VER_*` komponen yang diminta.
/// - `cond_mask`: Masker kondisi 3-bit per flag dari `VerSetConditionMask`.
///
/// # Returns
/// `true` bila versi sintetis Windows 10.0.19045 memenuhi seluruh kondisi, `false` bila tidak.
///
/// # Context
/// Dipakai bersama oleh `kernel32.dll!VerifyVersionInfo{A,W}` dan `ntdll.dll!RtlVerifyVersionInfo`.
pub(crate) fn verify_windows_version_info(
    info_ptr: *const u8,
    type_mask: u32,
    cond_mask: u64,
) -> bool {
    if info_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win32 menjamin `info_ptr` readable minimal 20 byte (`OSVERSIONINFO` header).
    let (dw_size, req_major, req_minor, req_build, req_platform) = unsafe {
        (
            info_ptr.cast::<u32>().read_unaligned(),
            info_ptr.add(4).cast::<u32>().read_unaligned(),
            info_ptr.add(8).cast::<u32>().read_unaligned(),
            info_ptr.add(12).cast::<u32>().read_unaligned(),
            info_ptr.add(16).cast::<u32>().read_unaligned(),
        )
    };
    let (req_sp_major, req_sp_minor, req_suite, req_product) = if dw_size >= 284 {
        // OSVERSIONINFOEXW: szCSDVersion[128] u16 berakhir di +0x114.
        // SAFETY: `dw_size >= 284` menandakan buffer `OSVERSIONINFOEXW` lengkap.
        unsafe {
            (
                u32::from(info_ptr.add(0x114).cast::<u16>().read_unaligned()),
                u32::from(info_ptr.add(0x116).cast::<u16>().read_unaligned()),
                info_ptr.add(0x118).cast::<u16>().read_unaligned(),
                u32::from(info_ptr.add(0x11A).read()),
            )
        }
    } else if dw_size >= 156 {
        // OSVERSIONINFOEXA: szCSDVersion[128] u8 berakhir di +0x94.
        // SAFETY: `dw_size >= 156` menandakan buffer `OSVERSIONINFOEXA` lengkap.
        unsafe {
            (
                u32::from(info_ptr.add(0x94).cast::<u16>().read_unaligned()),
                u32::from(info_ptr.add(0x96).cast::<u16>().read_unaligned()),
                info_ptr.add(0x98).cast::<u16>().read_unaligned(),
                u32::from(info_ptr.add(0x9A).read()),
            )
        }
    } else {
        (0, 0, 0, 1)
    };

    const HOST_MAJOR: u32 = 10;
    const HOST_MINOR: u32 = 0;
    const HOST_BUILD: u32 = 19045;
    const HOST_PLATFORM: u32 = 2; // VER_PLATFORM_WIN32_NT
    const HOST_SP_MAJOR: u32 = 0;
    const HOST_SP_MINOR: u32 = 0;
    const HOST_SUITE: u16 = 0x0100; // VER_SUITE_SINGLEUSERTS
    const HOST_PRODUCT: u32 = 1; // VER_NT_WORKSTATION

    // Perbandingan hierarkis tuple (major, minor, sp_major, sp_minor) sesuai semantik `RtlVerifyVersionInfo`.
    let tuple_fields: [(u32, u32, u32, u32); 4] = [
        (VER_MAJORVERSION, 1, HOST_MAJOR, req_major),
        (VER_MINORVERSION, 0, HOST_MINOR, req_minor),
        (VER_SERVICEPACKMAJOR, 5, HOST_SP_MAJOR, req_sp_major),
        (VER_SERVICEPACKMINOR, 4, HOST_SP_MINOR, req_sp_minor),
    ];
    let mut primary_cond = 0u8;
    for &(flag, bit, _, _) in &tuple_fields {
        if (type_mask & flag) != 0 {
            primary_cond = extract_ver_cond(cond_mask, bit);
            break;
        }
    }
    if primary_cond != 0 {
        let mut decided = false;
        let mut ok = true;
        for &(flag, bit, actual, req) in &tuple_fields {
            if (type_mask & flag) == 0 {
                continue;
            }
            let cond = extract_ver_cond(cond_mask, bit);
            match cond {
                VER_GREATER | VER_GREATER_EQUAL => {
                    if actual > req {
                        decided = true;
                        ok = true;
                        break;
                    }
                    if actual < req {
                        decided = true;
                        ok = false;
                        break;
                    }
                }
                VER_LESS | VER_LESS_EQUAL => {
                    if actual < req {
                        decided = true;
                        ok = true;
                        break;
                    }
                    if actual > req {
                        decided = true;
                        ok = false;
                        break;
                    }
                }
                _ => {
                    if !eval_u32_ver_cond(actual, req, cond) {
                        return false;
                    }
                    decided = true;
                }
            }
        }
        if !decided {
            ok = !matches!(primary_cond, VER_GREATER | VER_LESS);
        }
        if !ok {
            return false;
        }
    }

    if (type_mask & VER_BUILDNUMBER) != 0 {
        let cond = extract_ver_cond(cond_mask, 2);
        if !eval_u32_ver_cond(HOST_BUILD, req_build, cond) {
            return false;
        }
    }
    if (type_mask & VER_PLATFORMID) != 0 {
        let cond = extract_ver_cond(cond_mask, 3);
        if !eval_u32_ver_cond(HOST_PLATFORM, req_platform, cond) {
            return false;
        }
    }
    if (type_mask & VER_PRODUCT_TYPE) != 0 {
        let cond = extract_ver_cond(cond_mask, 7);
        if !eval_u32_ver_cond(HOST_PRODUCT, req_product, cond) {
            return false;
        }
    }
    if (type_mask & VER_SUITENAME) != 0 {
        let cond = extract_ver_cond(cond_mask, 6);
        let suite_ok = match cond {
            VER_AND => (HOST_SUITE & req_suite) == req_suite,
            VER_OR => (HOST_SUITE & req_suite) != 0,
            _ => false,
        };
        if !suite_ok {
            return false;
        }
    }
    true
}

pub(super) extern "win64" fn k32_verify_version_info(info: u64, mask: u32, cond: u64) -> i32 {
    let ptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(info).unwrap_or(0));
    if verify_windows_version_info(ptr, mask, cond) {
        1
    } else {
        set_last_error_code(ERROR_OLD_WIN_VERSION);
        0
    }
}

pub(super) extern "win64" fn k32_ver_set_condition_mask(mut mask: u64, type_mask: u32, cond: u8) -> u64 {
    let cond_bits = u64::from(cond & 0x7);
    let mut bit = 0u32;
    while bit < 8 {
        if (type_mask & (1u32 << bit)) != 0 {
            let shift = bit * 3;
            mask = (mask & !(0x7u64 << shift)) | (cond_bits << shift);
        }
        bit += 1;
    }
    mask
}

pub(super) extern "win64" fn k32_write_console_a(
    _handle: u64,
    buf: *const u8,
    count: u32,
    written: *mut u32,
    _reserved: u64,
) -> i32 {
    if buf.is_null() {
        return 0;
    }
    let len = usize::try_from(count).unwrap_or(0);
    // SAFETY: `buf` readable sepanjang `len`.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let ok = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_OUTPUT, slice).unwrap_or(0);
    if !written.is_null() {
        // SAFETY: writable 4 byte.
        unsafe { written.write(u32::try_from(ok).unwrap_or(0)) };
    }
    1
}

pub(super) extern "win64" fn k32_are_file_apis_ansi() -> i32 {
    1
}

pub(super) extern "win64" fn k32_flush_instruction_cache(_proc: u64, _base: u64, _size: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_handle_information(h: u64, mask: u32, flags: u32) -> i32 {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    let ok = with_active_runtime(|state| {
        if (mask & HANDLE_FLAG_INHERIT) != 0 {
            state
                .handles
                .set_inheritable(Handle(h), (flags & HANDLE_FLAG_INHERIT) != 0)
        } else {
            state.handles.get(Handle(h)).is_some()
        }
    })
    .unwrap_or(false);
    if ok {
        1
    } else {
        set_current_last_error(ERROR_INVALID_HANDLE);
        0
    }
}

pub(super) extern "win64" fn k32_set_console_ctrl_handler(_handler: u64, _add: i32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_std_handle(_kind: u32, _handle: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_file_attributes_w(_path: *const u16, _attrs: u32) -> i32 {
    1
}

pub(super) extern "win64" fn k32_set_file_time(_h: u64, _c: u64, _a: u64, _w: u64) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_file_time(_h: u64, c: *mut [u32; 2], a: *mut [u32; 2], w: *mut [u32; 2]) -> i32 {
    let sec = i64::try_from(sys_clock_gettime_realtime_ns().unwrap_or(0) / 1_000_000_000).unwrap_or(0);
    let ft = unix_sec_to_filetime(sec);
    for ptr in [c, a, w] {
        if !ptr.is_null() {
            // SAFETY: writable 8 byte.
            unsafe { ptr.write(ft) };
        }
    }
    1
}

pub(super) extern "win64" fn k32_get_thread_priority(_h: u64) -> i32 {
    0 // THREAD_PRIORITY_NORMAL
}

pub(super) extern "win64" fn k32_is_bad_read_ptr(ptr: *const u8, _len: u64) -> i32 {
    i32::from(ptr.is_null())
}

pub(super) extern "win64" fn k32_is_bad_write_ptr(ptr: *mut u8, _len: u64) -> i32 {
    i32::from(ptr.is_null())
}

pub(super) extern "win64" fn k32_is_valid_locale(_locale: u32, _flags: u32) -> i32 {
    1
}

pub(crate) extern "win64" fn k32_get_full_path_name_w(
    src: *const u16,
    cap: u32,
    dst: *mut u16,
    _file_part: *mut *mut u16,
) -> u32 {
    let Some(bytes) = read_wide_string(src) else {
        return 0;
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    write_wide_cstr(dst, cap, s)
}

pub(super) extern "win64" fn k32_get_long_path_name_w(src: *const u16, dst: *mut u16, cap: u32) -> u32 {
    k32_get_full_path_name_w(src, cap, dst, core::ptr::null_mut())
}

pub(super) extern "win64" fn k32_flush_view_of_file(_addr: *const u8, _bytes: u64) -> i32 {
    1
}

/// k32_set_thread_affinity_mask - Mengembalikan affinity mask sebelumnya (`1`) bila mask non-nol.
pub(super) extern "win64" fn k32_set_thread_affinity_mask(_thread: u64, mask: u64) -> u64 {
    if mask == 0 {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        0
    } else {
        1
    }
}

/// k32_set_handle_count - No-op Win32 modern yang mengembalikan jumlah handle permintaan.
pub(super) extern "win64" fn k32_set_handle_count(number: u32) -> u32 {
    number
}

/// k32_heap_set_information - Menerima konfigurasi heap (LFH/termination) tanpa kegagalan.
pub(super) extern "win64" fn k32_heap_set_information(
    _heap: u64,
    _info_class: u32,
    _info: *const u8,
    _len: u64,
) -> i32 {
    1
}

/// k32_get_version - Mengembalikan versi Windows 10 build 19045 (`0x4A65_000A`).
pub(super) extern "win64" fn k32_get_version() -> u32 {
    0x4A65_000A
}

/// k32_heap_destroy - Menolak penghancuran heap proses default, selain itu sukses.
pub(super) extern "win64" fn k32_heap_destroy(heap: u64) -> i32 {
    if heap == 0 || heap == Handle::PROCESS_HEAP_HANDLE.0 {
        set_current_last_error(87); // ERROR_INVALID_PARAMETER
        0
    } else {
        1
    }
}

use crate::set_last_error_code;
use windows_runtime::Win32Error;

/// FileBasicInfoLayout - Layout ABI `FILE_BASIC_INFO` Windows (`40` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FileBasicInfoLayout {
    pub(super) creation_time: i64,
    pub(super) last_access_time: i64,
    pub(super) last_write_time: i64,
    pub(super) change_time: i64,
    pub(super) file_attributes: u32,
    pub(super) padding0: u32,
}

const _: () = assert!(core::mem::size_of::<FileBasicInfoLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(FileBasicInfoLayout, file_attributes) == 32);

/// FileStandardInfoLayout - Layout ABI `FILE_STANDARD_INFO` Windows (`24` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FileStandardInfoLayout {
    pub(super) allocation_size: i64,
    pub(super) end_of_file: i64,
    pub(super) number_of_links: u32,
    pub(super) delete_pending: u8,
    pub(super) directory: u8,
    pub(super) padding0: u16,
}

const _: () = assert!(core::mem::size_of::<FileStandardInfoLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(FileStandardInfoLayout, end_of_file) == 8);
const _: () = assert!(core::mem::offset_of!(FileStandardInfoLayout, directory) == 21);

/// FileAttributeTagInfoLayout - Layout ABI `FILE_ATTRIBUTE_TAG_INFO` Windows (`8` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FileAttributeTagInfoLayout {
    pub(super) file_attributes: u32,
    pub(super) reparse_tag: u32,
}

const _: () = assert!(core::mem::size_of::<FileAttributeTagInfoLayout>() == 8);

/// ModuleInfoLayout - Layout ABI `MODULEINFO` Windows x64 (`24` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ModuleInfoLayout {
    pub(super) lp_base_of_dll: u64,
    pub(super) size_of_image: u32,
    pub(super) padding0: u32,
    pub(super) entry_point: u64,
}

const _: () = assert!(core::mem::size_of::<ModuleInfoLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(ModuleInfoLayout, size_of_image) == 8);
const _: () = assert!(core::mem::offset_of!(ModuleInfoLayout, entry_point) == 16);

pub(super) fn unix_to_filetime_i64(sec: i64, nsec: i64) -> i64 {
    const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
    sec.saturating_mul(10_000_000)
        .saturating_add(nsec / 100)
        .saturating_add(EPOCH_DIFF_100NS)
}

pub(super) extern "win64" fn k32_get_file_information_by_handle_ex(
    file: u64,
    info_class: u32,
    info_ptr: *mut u8,
    buffer_size: u32,
) -> i32 {
    const ERROR_BAD_LENGTH: u32 = 24;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const S_IFMT: u32 = 0o170000;
    const S_IFDIR: u32 = 0o040000;

    if info_ptr.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "GetFileInformationByHandleEx", 0);
        return 0;
    }
    let Some(fd) = super::file_fd_for_handle(Handle(file)) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetFileInformationByHandleEx", 0);
        return 0;
    };
    let Ok(stat) = crate::platform::syscall::sys_fstat_info(fd) else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetFileInformationByHandleEx", 0);
        return 0;
    };
    let is_dir = (stat.st_mode & S_IFMT) == S_IFDIR;
    let attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let ok = match info_class {
        0 => {
            if buffer_size < 40 {
                set_last_error_code(ERROR_BAD_LENGTH);
                0
            } else {
                let out = FileBasicInfoLayout {
                    creation_time: unix_to_filetime_i64(stat.st_ctime_sec, stat.st_ctime_nsec),
                    last_access_time: unix_to_filetime_i64(stat.st_atime_sec, stat.st_atime_nsec),
                    last_write_time: unix_to_filetime_i64(stat.st_mtime_sec, stat.st_mtime_nsec),
                    change_time: unix_to_filetime_i64(stat.st_ctime_sec, stat.st_ctime_nsec),
                    file_attributes: attrs,
                    padding0: 0,
                };
                // SAFETY: `info_ptr` non-null dan `buffer_size >= 40`.
                unsafe { core::ptr::write_unaligned(info_ptr.cast::<FileBasicInfoLayout>(), out) };
                1
            }
        }
        1 => {
            if buffer_size < 24 {
                set_last_error_code(ERROR_BAD_LENGTH);
                0
            } else {
                let alloc = stat.st_blocks.saturating_mul(512).max(stat.st_size);
                let out = FileStandardInfoLayout {
                    allocation_size: alloc,
                    end_of_file: stat.st_size.max(0),
                    number_of_links: u32::try_from(stat.st_nlink).unwrap_or(1).max(1),
                    delete_pending: 0,
                    directory: u8::from(is_dir),
                    padding0: 0,
                };
                // SAFETY: `info_ptr` non-null dan `buffer_size >= 24`.
                unsafe { core::ptr::write_unaligned(info_ptr.cast::<FileStandardInfoLayout>(), out) };
                1
            }
        }
        9 => {
            if buffer_size < 8 {
                set_last_error_code(ERROR_BAD_LENGTH);
                0
            } else {
                let out = FileAttributeTagInfoLayout {
                    file_attributes: attrs,
                    reparse_tag: 0,
                };
                // SAFETY: `info_ptr` non-null dan `buffer_size >= 8`.
                unsafe {
                    core::ptr::write_unaligned(info_ptr.cast::<FileAttributeTagInfoLayout>(), out)
                };
                1
            }
        }
        _ => {
            set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    trace_named_call(
        "kernel32.dll",
        "GetFileInformationByHandleEx",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn k32_get_locale_info_ex(
    _locale_name: *const u16,
    lc_type: u32,
    lc_data: *mut u16,
    cch_data: i32,
) -> i32 {
    let base_type = lc_type & 0x0FFF_FFFF;
    let value = match base_type {
        0x59 => "en",    // LOCALE_SISO639LANGNAME
        0x5A => "US",    // LOCALE_SISO3166CTRYNAME
        0x5C => "en-US", // LOCALE_SNAME
        0x0B | 0x1004 => "0",
        _ => "en-US",
    };
    let mut wide = [0u16; 16];
    let mut len = 0usize;
    for b in value.bytes() {
        if len + 1 >= wide.len() {
            break;
        }
        wide[len] = u16::from(b);
        len += 1;
    }
    wide[len] = 0;
    let needed = i32::try_from(len + 1).unwrap_or(0);
    if cch_data == 0 || lc_data.is_null() {
        trace_named_call("kernel32.dll", "GetLocaleInfoEx", u64::try_from(needed).unwrap_or(0));
        return needed;
    }
    if cch_data < needed {
        set_last_error_code(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        trace_named_call("kernel32.dll", "GetLocaleInfoEx", 0);
        return 0;
    }
    // SAFETY: `lc_data` non-null dan memiliki kapasitas `>= needed` elemen `u16`.
    unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), lc_data, len + 1) };
    trace_named_call("kernel32.dll", "GetLocaleInfoEx", u64::try_from(needed).unwrap_or(0));
    needed
}

pub(super) extern "win64" fn k32_get_module_information(
    _process: u64,
    module: u64,
    modinfo: *mut u8,
    cb: u32,
) -> i32 {
    if modinfo.is_null() {
        set_last_error_code(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "K32GetModuleInformation", 0);
        return 0;
    }
    if cb < 24 {
        set_last_error_code(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        trace_named_call("kernel32.dll", "K32GetModuleInformation", 0);
        return 0;
    }
    let Some((base, size_of_image, entry_point)) =
        super::module_info_for_handle_active(windows_runtime::core::nt_types::ModuleHandle(module))
    else {
        set_last_error_code(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "K32GetModuleInformation", 0);
        return 0;
    };
    let out = ModuleInfoLayout {
        lp_base_of_dll: base,
        size_of_image,
        padding0: 0,
        entry_point,
    };
    // SAFETY: `modinfo` non-null dan `cb >= 24`.
    unsafe { core::ptr::write_unaligned(modinfo.cast::<ModuleInfoLayout>(), out) };
    trace_named_call("kernel32.dll", "K32GetModuleInformation", 1);
    1
}

/// resolve_kernel32_ext_symbol - Meresolusi 247 simbol tambahan `kernel32.dll` Wave 3A.
pub fn resolve_kernel32_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "InitializeSListHead" => (k32_initialize_slist_head as *const ()).addr(),
        "InterlockedPushEntrySList" => (k32_interlocked_push_entry_slist as *const ()).addr(),
        "InterlockedPopEntrySList" => (k32_interlocked_pop_entry_slist as *const ()).addr(),
        "InterlockedFlushSList" => (k32_interlocked_flush_slist as *const ()).addr(),
        "EncodePointer" => (k32_encode_pointer as *const ()).addr(),
        "DecodePointer" => (k32_decode_pointer as *const ()).addr(),
        "InitOnceBeginInitialize" => (k32_init_once_begin_initialize as *const ()).addr(),
        "InitOnceComplete" => (k32_init_once_complete as *const ()).addr(),
        "InitializeCriticalSectionAndSpinCount" => (k32_init_cs_spin_count as *const ()).addr(),
        "InitializeCriticalSectionEx" => (k32_init_cs_ex as *const ()).addr(),
        "TryAcquireSRWLockExclusive" => (k32_try_acquire_srw_exclusive as *const ()).addr(),
        "IsDebuggerPresent" => (k32_is_debugger_present as *const ()).addr(),
        "IsProcessorFeaturePresent" => (k32_is_processor_feature_present as *const ()).addr(),
        "SetUnhandledExceptionFilter" => (k32_set_unhandled_exception_filter as *const ()).addr(),
        "UnhandledExceptionFilter" => (k32_unhandled_exception_filter as *const ()).addr(),
        "RtlPcToFileHeader" => (k32_rtl_pc_to_file_header as *const ()).addr(),
        "LoadLibraryExA" => (k32_load_library_ex_a as *const ()).addr(),
        "LoadLibraryExW" => (k32_load_library_ex_w as *const ()).addr(),
        "TerminateProcess" => (k32_terminate_process as *const ()).addr(),
        "GetCommandLineW" => (k32_get_command_line_w as *const ()).addr(),
        "GetCommandLineA" => (k32_get_command_line_a as *const ()).addr(),
        "GetStartupInfoW" => (k32_get_startup_info_w as *const ()).addr(),
        "GetStartupInfoA" => (k32_get_startup_info_a as *const ()).addr(),
        "GetEnvironmentStringsW" => (k32_get_environment_strings_w as *const ()).addr(),
        "FreeEnvironmentStringsW" => (k32_free_environment_strings_w as *const ()).addr(),
        "SetEnvironmentVariableA" => (k32_set_env_a as *const ()).addr(),
        "SetEnvironmentVariableW" => (k32_set_env_w as *const ()).addr(),
        "GetEnvironmentVariableA" => (k32_get_env_a as *const ()).addr(),
        "ExpandEnvironmentStringsA" => (k32_expand_env_a as *const ()).addr(),
        "ExpandEnvironmentStringsW" => (k32_expand_env_w as *const ()).addr(),
        "GetWindowsDirectoryW" => (k32_get_windows_dir_w as *const ()).addr(),
        "GetWindowsDirectoryA" => (k32_get_windows_dir_a as *const ()).addr(),
        "GetSystemDirectoryW" => (k32_get_system_dir_w as *const ()).addr(),
        "GetComputerNameW" => (k32_get_computer_name_w as *const ()).addr(),
        "GetComputerNameA" => (k32_get_computer_name_a as *const ()).addr(),
        "GetCurrentDirectoryW" => (k32_get_current_dir_w as *const ()).addr(),
        "GetCurrentDirectoryA" => (k32_get_current_dir_a as *const ()).addr(),
        "SetCurrentDirectoryW" => (k32_set_current_dir_w as *const ()).addr(),
        "SetDllDirectoryW" => (k32_set_dll_dir_w as *const ()).addr(),
        "GetLogicalDrives" => (k32_get_logical_drives as *const ()).addr(),
        "GetLogicalDriveStringsW" => (k32_get_logical_drive_strings_w as *const ()).addr(),
        "GetLogicalDriveStringsA" => (k32_get_logical_drive_strings_a as *const ()).addr(),
        "GetDriveTypeW" => (k32_get_drive_type_w as *const ()).addr(),
        "GetVolumeInformationW" => (k32_get_volume_info_w as *const ()).addr(),
        "GetVolumePathNameW" => (k32_get_volume_path_name_w as *const ()).addr(),
        "GetDiskFreeSpaceExW" => (k32_get_disk_free_space_ex_w as *const ()).addr(),
        "GetDiskFreeSpaceExA" => (k32_get_disk_free_space_ex_a as *const ()).addr(),
        "FindFirstFileW" => (k32_find_first_file_w as *const ()).addr(),
        "FindFirstFileExW" => (k32_find_first_file_ex_w as *const ()).addr(),
        "FindFirstFileA" => (k32_find_first_file_a as *const ()).addr(),
        "FindFirstFileExA" => (k32_find_first_file_ex_a as *const ()).addr(),
        "FindNextFileW" => (k32_find_next_file_w as *const ()).addr(),
        "FindNextFileA" => (k32_find_next_file_a as *const ()).addr(),
        "FindClose" => (k32_find_close as *const ()).addr(),
        "GetFileAttributesW" => (k32_get_file_attributes_w as *const ()).addr(),
        "GetFileAttributesA" => (k32_get_file_attributes_a as *const ()).addr(),
        "GetFileAttributesExW" => (k32_get_file_attributes_ex_w as *const ()).addr(),
        "GetFileAttributesExA" => (k32_get_file_attributes_ex_a as *const ()).addr(),
        "GetFileSize" => (k32_get_file_size as *const ()).addr(),
        "SetFilePointer" => (k32_set_file_pointer as *const ()).addr(),
        "SetEndOfFile" => (k32_set_end_of_file as *const ()).addr(),
        "RemoveDirectoryW" => (k32_remove_directory_w as *const ()).addr(),
        "CreateDirectoryA" => (k32_create_directory_a as *const ()).addr(),
        "CreateFileMappingW" => (k32_create_file_mapping_w as *const ()).addr(),
        "CreateFileMappingA" => (k32_create_file_mapping_a as *const ()).addr(),
        "MapViewOfFile" => (k32_map_view_of_file as *const ()).addr(),
        "UnmapViewOfFile" => (k32_unmap_view_of_file as *const ()).addr(),
        "CreatePipe" => (k32_create_pipe as *const ()).addr(),
        "CreateProcessW" => (k32_create_process_w as *const ()).addr(),
        "GetExitCodeProcess" => (k32_get_exit_code_process as *const ()).addr(),
        "CreateToolhelp32Snapshot" => (k32_create_toolhelp32_snapshot as *const ()).addr(),
        "Process32FirstW" => (k32_process32_first_w as *const ()).addr(),
        "Process32NextW" => (k32_process32_next_w as *const ()).addr(),
        "Module32FirstW" => (k32_module32_first_w as *const ()).addr(),
        "Thread32First" => (k32_thread32_first as *const ()).addr(),
        "CreateEventExW" => (k32_create_event_ex_w as *const ()).addr(),
        "CreateSemaphoreExW" => (k32_create_semaphore_ex_w as *const ()).addr(),
        "CreateMutexA" => (k32_create_mutex_a as *const ()).addr(),
        "SleepEx" => (k32_sleep_ex as *const ()).addr(),
        "WaitForMultipleObjectsEx" => (k32_wait_multiple_ex as *const ()).addr(),
        "FreeLibraryAndExitThread" => (k32_free_library_and_exit_thread as *const ()).addr(),
        "GetTickCount" => (k32_get_tick_count as *const ()).addr(),
        "GetSystemTime" | "GetLocalTime" => (k32_get_system_time as *const ()).addr(),
        "CompareFileTime" => (k32_compare_file_time as *const ()).addr(),
        "GetVersionExW" => (k32_get_version_ex_w as *const ()).addr(),
        "GetVersionExA" => (k32_get_version_ex_a as *const ()).addr(),
        "GlobalAlloc" => (k32_global_alloc as *const ()).addr(),
        "GlobalFree" => (k32_global_free as *const ()).addr(),
        "GlobalLock" => (k32_global_lock as *const ()).addr(),
        "GlobalUnlock" => (k32_global_unlock as *const ()).addr(),
        "LocalAlloc" => (k32_local_alloc as *const ()).addr(),
        "HeapCreate" => (k32_heap_create as *const ()).addr(),
        "GlobalMemoryStatusEx" => (k32_global_memory_status_ex as *const ()).addr(),
        "GetACP" => (k32_get_acp as *const ()).addr(),
        "GetOEMCP" => (k32_get_oem_cp as *const ()).addr(),
        "IsValidCodePage" => (k32_is_valid_code_page as *const ()).addr(),
        "GetCPInfo" => (k32_get_cp_info as *const ()).addr(),
        "GetUserDefaultLCID" | "GetThreadLocale" => (k32_get_user_default_lcid as *const ()).addr(),
        "GetUserDefaultLocaleName" => (k32_get_user_default_locale_name as *const ()).addr(),
        "lstrlenW" => (k32_lstrlen_w as *const ()).addr(),
        "lstrcpyW" => (k32_lstrcpy_w as *const ()).addr(),
        "lstrcpynW" => (k32_lstrcpyn_w as *const ()).addr(),
        "lstrcatW" => (k32_lstrcat_w as *const ()).addr(),
        "lstrcmpA" => (k32_lstrcmp_a as *const ()).addr(),
        "lstrcmpiW" => (k32_lstrcmpi_w as *const ()).addr(),
        "CompareStringW" => (k32_compare_string_w as *const ()).addr(),
        "CompareStringEx" => (k32_compare_string_ex as *const ()).addr(),
        "LCMapStringW" => (k32_lc_map_string_w as *const ()).addr(),
        "LCMapStringEx" => (k32_lc_map_string_ex as *const ()).addr(),
        "GetStringTypeW" => (k32_get_string_type_w as *const ()).addr(),
        "GetErrorMode" => (k32_get_error_mode as *const ()).addr(),
        "SetErrorMode" => (k32_set_error_mode as *const ()).addr(),
        "GetConsoleMode" => (k32_get_console_mode as *const ()).addr(),
        "SetConsoleMode" => (k32_set_console_mode as *const ()).addr(),
        "GetConsoleCP" | "GetConsoleOutputCP" => (k32_get_console_cp as *const ()).addr(),
        "GetProcessId" => (k32_get_process_id as *const ()).addr(),
        "OpenProcess" => (k32_open_process as *const ()).addr(),
        "OutputDebugStringA" => (k32_output_debug_string_a as *const ()).addr(),
        "OutputDebugStringW" => (k32_output_debug_string_w as *const ()).addr(),
        "GetProcessAffinityMask" => (k32_get_process_affinity_mask as *const ()).addr(),
        "K32GetModuleFileNameExW" => (k32_k32_get_module_file_name_ex_w as *const ()).addr(),
        "K32GetModuleFileNameExA" => (k32_k32_get_module_file_name_ex_a as *const ()).addr(),
        "QueryFullProcessImageNameW" => (k32_query_full_process_image_name_w as *const ()).addr(),
        "GetLargePageMinimum" => (k32_get_large_page_minimum as *const ()).addr(),
        "GetNativeSystemInfo" => (k32_get_native_system_info as *const ()).addr(),
        "VerifyVersionInfoA" | "VerifyVersionInfoW" => (k32_verify_version_info as *const ()).addr(),
        "VerSetConditionMask" => (k32_ver_set_condition_mask as *const ()).addr(),
        "WriteConsoleA" => (k32_write_console_a as *const ()).addr(),
        "AreFileApisANSI" => (k32_are_file_apis_ansi as *const ()).addr(),
        "FlushInstructionCache" => (k32_flush_instruction_cache as *const ()).addr(),
        "SetHandleInformation" => (k32_set_handle_information as *const ()).addr(),
        "SetConsoleCtrlHandler" => (k32_set_console_ctrl_handler as *const ()).addr(),
        "SetStdHandle" => (k32_set_std_handle as *const ()).addr(),
        "SetFileAttributesW" => (k32_set_file_attributes_w as *const ()).addr(),
        "SetFileTime" => (k32_set_file_time as *const ()).addr(),
        "GetFileTime" => (k32_get_file_time as *const ()).addr(),
        "GetThreadPriority" => (k32_get_thread_priority as *const ()).addr(),
        "IsBadReadPtr" => (k32_is_bad_read_ptr as *const ()).addr(),
        "IsBadWritePtr" => (k32_is_bad_write_ptr as *const ()).addr(),
        "IsValidLocale" => (k32_is_valid_locale as *const ()).addr(),
        "GetFullPathNameW" => (k32_get_full_path_name_w as *const ()).addr(),
        "GetLongPathNameW" => (k32_get_long_path_name_w as *const ()).addr(),
        "FlushViewOfFile" => (k32_flush_view_of_file as *const ()).addr(),
        "SetThreadAffinityMask" => (k32_set_thread_affinity_mask as *const ()).addr(),
        "SetHandleCount" => (k32_set_handle_count as *const ()).addr(),
        "HeapSetInformation" => (k32_heap_set_information as *const ()).addr(),
        "GetVersion" => (k32_get_version as *const ()).addr(),
        "HeapDestroy" => (k32_heap_destroy as *const ()).addr(),
        "HeapSize" => (super::win64_heap_size as *const ()).addr(),
        "GetFileInformationByHandleEx" => (k32_get_file_information_by_handle_ex as *const ()).addr(),
        "GetLocaleInfoEx" => (k32_get_locale_info_ex as *const ()).addr(),
        "K32GetModuleInformation" => (k32_get_module_information as *const ()).addr(),
        _ => {
            if let Some(va) = super::resolve_kernel32_iocp_symbol(name) {
                return Some(va);
            }
            if let Some(va) = crate::win32::kernel32::ext_a::resolve_kernel32_ext_a_symbol(name) {
                return Some(va);
            }
            if let Some(va) = super::compat::resolve_kernel32_compat_symbol(name) {
                return Some(va);
            }
            return super::stubs::resolve_kernel32_stub(name);
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

