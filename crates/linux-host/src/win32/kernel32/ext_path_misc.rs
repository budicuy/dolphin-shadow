// Copyright (c) budicuy by dolphin developer 2026
//! Helper path, locale, WinRT HSTRING, dan resolver ekstensi `kernel32.dll`.

use super::*;
use super::ext_path::*;

pub(super) extern "win64" fn k32_is_valid_locale_name(locale_name: *const u16) -> i32 {
    i32::from(!locale_name.is_null())
}

pub(super) extern "win64" fn k32_is_bad_string_ptr_a(ptr: *const u8, _max: usize) -> i32 {
    i32::from(ptr.is_null())
}

pub(super) extern "win64" fn k32_get_current_processor_number_ex(proc_num: *mut u8) {
    if !proc_num.is_null() {
        // `PROCESSOR_NUMBER`: { Group: u16 = 0, Number: u8 = 0, Reserved: u8 = 0 }.
        // SAFETY: Pemanggil `GetCurrentProcessorNumberEx` menjamin 4 byte writable.
        unsafe { proc_num.cast::<u32>().write_unaligned(0) };
    }
}

pub(super) extern "win64" fn k32_get_thread_priority(_h: u64) -> i32 {
    0 // THREAD_PRIORITY_NORMAL
}

pub(crate) extern "win64" fn k32_is_bad_read_ptr(ptr: *const u8, _len: u64) -> i32 {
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

pub(crate) extern "win64" fn k32_get_locale_info_ex(
    _locale_name: *const u16,
    lc_type: u32,
    lc_data: *mut u16,
    cch_data: i32,
) -> i32 {
    let return_number = (lc_type & 0x2000_0000) != 0;
    let base_type = lc_type & 0x0FFF_FFFF;
    if return_number {
        let num: u32 = match base_type {
            0x01 => 0x0409, // LOCALE_ILANGUAGE
            0x05 => 1,      // LOCALE_ICOUNTRY
            0x0B => 437,    // LOCALE_IDEFAULTCODEPAGE
            0x1004 => 1252, // LOCALE_IDEFAULTANSICODEPAGE
            0x1011 => 10000,// LOCALE_IDEFAULTMACCODEPAGE
            0x0013 => 2,    // LOCALE_IDIGITS
            0x0012 => 1,    // LOCALE_ILZERO
            0x0023 => 0,    // LOCALE_ITIME
            _ => 0,
        };
        if cch_data == 0 || lc_data.is_null() {
            return 2;
        }
        if cch_data < 2 {
            set_last_error_code(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
            return 0;
        }
        // SAFETY: `lc_data` memiliki kapasitas >= 2 `u16` (4 byte).
        unsafe { lc_data.cast::<u32>().write_unaligned(num) };
        return 2;
    }
    let value = match base_type {
        0x01 => "0409",                     // LOCALE_ILANGUAGE
        0x02 => "English (United States)",  // LOCALE_SLANGUAGE
        0x03 => "ENU",                      // LOCALE_SABBREVLANGNAME
        0x04 => "English",                  // LOCALE_SNATIVELANGNAME
        0x05 => "1",                        // LOCALE_ICOUNTRY
        0x06 => "United States",            // LOCALE_SCOUNTRY
        0x07 => "USA",                      // LOCALE_SABBREVCTRYNAME
        0x08 => "United States",            // LOCALE_SNATIVECTRYNAME
        0x0B => "437",                      // LOCALE_IDEFAULTCODEPAGE
        0x0D => ",",                        // LOCALE_SLIST
        0x0E => ".",                        // LOCALE_SDECIMAL
        0x0F => ",",                        // LOCALE_STHOUSAND
        0x10 => "3;0",                      // LOCALE_SGROUPING
        0x14 => "$",                        // LOCALE_SCURRENCY
        0x15 => "USD",                      // LOCALE_SINTLSYMBOL
        0x16 => ".",                        // LOCALE_SMONDECIMALSEP
        0x17 => ",",                        // LOCALE_SMONTHOUSANDSEP
        0x1D => "/",                        // LOCALE_SDATE
        0x1E => ":",                        // LOCALE_STIME
        0x1F => "M/d/yyyy",                 // LOCALE_SSHORTDATE
        0x20 => "dddd, MMMM d, yyyy",       // LOCALE_SLONGDATE
        0x59 => "en",                       // LOCALE_SISO639LANGNAME
        0x5A => "US",                       // LOCALE_SISO3166CTRYNAME
        0x5C => "en-US",                    // LOCALE_SNAME
        0x1001 => "English",                // LOCALE_SENGLANGUAGE
        0x1002 => "United States",          // LOCALE_SENGCOUNTRY
        0x1004 => "1252",                   // LOCALE_IDEFAULTANSICODEPAGE
        _ => "en-US",
    };
    let mut wide = [0u16; 64];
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

pub(crate) extern "win64" fn k32_get_module_information(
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
pub(crate) extern "win64" fn k32_set_process_affinity_mask(_process: u64, mask: u64) -> i32 {
    if mask == 0 {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        trace_named_call("kernel32.dll", "SetProcessAffinityMask", 0);
        return 0;
    }
    trace_named_call("kernel32.dll", "SetProcessAffinityMask", 1);
    1
}

extern "win64" fn k32_set_critical_section_spin_count(_cs: *mut u8, _spin: u32) -> u32 {
    0
}

extern "win64" fn k32_set_thread_error_mode(new_mode: u32, old_mode: *mut u32) -> i32 {
    let prev = k32_set_error_mode(new_mode);
    if !old_mode.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `old_mode` writable 4 byte bila non-null.
        unsafe { old_mode.write(prev) };
    }
    1
}

extern "win64" fn k32_get_profile_int_w(
    _app: *const u16,
    _key: *const u16,
    default_val: i32,
) -> u32 {
    u32::from_ne_bytes(default_val.to_ne_bytes())
}

extern "win64" fn k32_query_unbiased_interrupt_time_precise(out: *mut u64) {
    if out.is_null() {
        return;
    }
    let ns = crate::platform::syscall::sys_clock_gettime_monotonic_ns().unwrap_or(0);
    // SAFETY: `out` diverifikasi non-null dan writable 8 byte.
    unsafe { out.write_unaligned(ns / 100) };
}

extern "win64" fn k32_compare_object_handles(h1: u64, h2: u64) -> i32 {
    i32::from(h1 != 0 && h1 == h2)
}

extern "win64" fn k32_is_bad_string_ptr_w(lpsz: *const u16, ucch_max: usize) -> i32 {
    if ucch_max == 0 {
        return 0;
    }
    i32::from(lpsz.is_null())
}

/// k32_mul_div - Implementasi `MulDiv(nNumber, nNumerator, nDenominator)` selaras Wine `kernelbase/misc.c`.
extern "win64" fn k32_mul_div(number: i32, numerator: i32, denominator: i32) -> i32 {
    if denominator == 0 {
        return -1;
    }
    let mut num = i64::from(number) * i64::from(numerator);
    let mut den = i64::from(denominator);
    if den < 0 {
        num = -num;
        den = -den;
    }
    let rounded = if num >= 0 {
        num.saturating_add(den / 2)
    } else {
        num.saturating_sub(den / 2)
    };
    let q = rounded / den;
    i32::try_from(q).unwrap_or(-1)
}

extern "win64" fn k32_delay_load_failure_hook(_dll: *const u8, _proc: *const u8) -> u64 {
    0
}

extern "win64" fn k32_ro_initialize(init_type: u32) -> u32 {
    crate::win32::ole_tls::ro_initialize(init_type)
}

extern "win64" fn k32_ro_uninitialize() {
    crate::win32::ole_tls::co_uninitialize();
}

extern "win64" fn k32_ro_get_activation_factory(
    _activatable_class_id: u64,
    _iid: *const u8,
    factory_out: *mut u64,
) -> i32 {
    if !factory_out.is_null() {
        // SAFETY: `factory_out` writable 8 byte.
        unsafe { factory_out.write_unaligned(0) };
    }
    i32::from_ne_bytes(0x8004_0154u32.to_ne_bytes()) // REGDB_E_CLASSNOTREG
}

extern "win64" fn k32_ro_activate_instance(
    _activatable_class_id: u64,
    instance_out: *mut u64,
) -> i32 {
    if !instance_out.is_null() {
        // SAFETY: `instance_out` writable 8 byte.
        unsafe { instance_out.write_unaligned(0) };
    }
    i32::from_ne_bytes(0x8004_0154u32.to_ne_bytes()) // REGDB_E_CLASSNOTREG
}

#[repr(C)]
struct HStringHeaderBuf {
    flags: u32,
    length: u32,
    data_ptr: *const u16,
    _pad: u64,
}
const _: () = assert!(core::mem::size_of::<HStringHeaderBuf>() == 24);

extern "win64" fn k32_windows_create_string(
    src: *const u16,
    len: u32,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return i32::from_ne_bytes(0x8007_0057u32.to_ne_bytes());
    }
    if len == 0 || src.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write_unaligned(0) };
        return 0;
    }
    let char_count = usize::try_from(len).unwrap_or(0);
    let total = core::mem::size_of::<HStringHeaderBuf>()
        .saturating_add(char_count.saturating_add(1).saturating_mul(2));
    let mem = super::win64_heap_alloc(
        windows_runtime::Handle::PROCESS_HEAP_HANDLE.0,
        8,
        u64::try_from(total).unwrap_or(32),
    );
    if mem.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write_unaligned(0) };
        return i32::from_ne_bytes(0x8007_000Eu32.to_ne_bytes());
    }
    // SAFETY: `mem` dialokasikan sepanjang `total` byte.
    unsafe {
        let str_dst = mem.add(core::mem::size_of::<HStringHeaderBuf>()).cast::<u16>();
        core::ptr::copy_nonoverlapping(src, str_dst, char_count);
        str_dst.add(char_count).write_unaligned(0);
        mem.cast::<HStringHeaderBuf>().write_unaligned(HStringHeaderBuf {
            flags: 1,
            length: len,
            data_ptr: str_dst.cast_const(),
            _pad: 0,
        });
        out.write_unaligned(u64::try_from(mem.addr()).unwrap_or(0));
    }
    0
}

extern "win64" fn k32_windows_create_string_reference(
    src: *const u16,
    len: u32,
    header: *mut u8,
    out: *mut u64,
) -> i32 {
    if header.is_null() || out.is_null() {
        return i32::from_ne_bytes(0x8007_0057u32.to_ne_bytes());
    }
    // SAFETY: `header` writable 24 byte (`HSTRING_HEADER`), `out` writable 8 byte.
    unsafe {
        header.cast::<HStringHeaderBuf>().write_unaligned(HStringHeaderBuf {
            flags: 0,
            length: len,
            data_ptr: src,
            _pad: 0,
        });
        out.write_unaligned(if len == 0 || src.is_null() {
            0
        } else {
            u64::try_from(header.addr()).unwrap_or(0)
        });
    }
    0
}

extern "win64" fn k32_windows_delete_string(hstr: u64) -> i32 {
    if hstr == 0 {
        return 0;
    }
    if let Ok(addr) = usize::try_from(hstr) {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(addr);
        // SAFETY: `hstr` menunjuk `HStringHeaderBuf` yang dibuat oleh `WindowsCreateString*`.
        let flags = unsafe { ptr.cast::<HStringHeaderBuf>().read_unaligned().flags };
        if flags == 1 {
            // SAFETY: Dialokasikan lewat `win64_heap_alloc(PROCESS_HEAP_HANDLE, ...)`.
            let _ = unsafe {
                super::win64_heap_free(windows_runtime::Handle::PROCESS_HEAP_HANDLE.0, 0, ptr)
            };
        }
    }
    0
}

extern "win64" fn k32_windows_get_string_raw_buffer(hstr: u64, len_out: *mut u32) -> *const u16 {
    static EMPTY_W: [u16; 1] = [0];
    if hstr == 0 {
        if !len_out.is_null() {
            // SAFETY: `len_out` writable 4 byte.
            unsafe { len_out.write_unaligned(0) };
        }
        return EMPTY_W.as_ptr();
    }
    if let Ok(addr) = usize::try_from(hstr) {
        let ptr = core::ptr::with_exposed_provenance::<HStringHeaderBuf>(addr);
        // SAFETY: `hstr` valid `HStringHeaderBuf`.
        let hdr = unsafe { ptr.read_unaligned() };
        if !len_out.is_null() {
            // SAFETY: `len_out` writable 4 byte.
            unsafe { len_out.write_unaligned(hdr.length) };
        }
        if !hdr.data_ptr.is_null() {
            return hdr.data_ptr;
        }
    }
    if !len_out.is_null() {
        // SAFETY: `len_out` writable 4 byte.
        unsafe { len_out.write_unaligned(0) };
    }
    EMPTY_W.as_ptr()
}

extern "win64" fn k32_discard_virtual_memory(_addr: *mut u8, _size: usize) -> u32 {
    0 // ERROR_SUCCESS
}
extern "win64" fn k32_prefetch_virtual_memory(
    _hproc: u64,
    _count: usize,
    _entries: *const u8,
    _flags: u32,
) -> i32 {
    1 // TRUE
}
extern "win64" fn k32_get_firmware_type(out: *mut u32) -> i32 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: `out` diverifikasi non-null; `FirmwareTypeUefi = 2`.
    unsafe { out.write_unaligned(2) };
    1
}
extern "win64" fn k32_get_max_processor_count(group: u16) -> u32 {
    if group == 0 || group == 0xFFFF {
        let mut info = [0u8; 48];
        k32_get_native_system_info(info.as_mut_ptr());
        u32::from_le_bytes([info[32], info[33], info[34], info[35]]).max(1)
    } else {
        0
    }
}
extern "win64" fn k32_get_max_processor_group_count() -> u16 {
    1
}
extern "win64" fn k32_get_named_pipe_peer_pid(_pipe: u64, out: *mut u32) -> i32 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: `out` diverifikasi non-null.
    unsafe { out.write_unaligned(crate::platform::syscall::sys_getpid()) };
    1
}
extern "win64" fn k32_query_process_cycle_time(_hproc: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let ticks = u64::from(k32_get_tick_count()).wrapping_mul(2_500_000);
    // SAFETY: `out` diverifikasi non-null.
    unsafe { out.write_unaligned(ticks) };
    1
}
extern "win64" fn k32_set_default_dll_directories(_flags: u32) -> i32 {
    1
}
extern "win64" fn k32_set_process_mitigation_policy(
    _policy: u32,
    _buf: *const u8,
    _len: usize,
) -> i32 {
    1
}
extern "win64" fn k32_wts_get_active_console_session_id() -> u32 {
    1
}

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
        "Process32First" => (k32_process32_first as *const ()).addr(),
        "Process32Next" => (k32_process32_next as *const ()).addr(),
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
        "GlobalHandle" => (k32_global_lock as *const ()).addr(),
        "GlobalLock" => (k32_global_lock as *const ()).addr(),
        "GlobalUnlock" => (k32_global_unlock as *const ()).addr(),
        "LocalAlloc" => (k32_local_alloc as *const ()).addr(),
        "LocalReAlloc" | "GlobalReAlloc" => (k32_local_realloc as *const ()).addr(),
        "LocalSize" | "GlobalSize" => (k32_local_size as *const ()).addr(),
        "LocalLock" => (k32_global_lock as *const ()).addr(),
        "LocalUnlock" => (k32_global_unlock as *const ()).addr(),
        "LocalFlags" | "GlobalFlags" => (k32_local_flags as *const ()).addr(),
        "HeapCreate" => (k32_heap_create as *const ()).addr(),
        "GlobalMemoryStatusEx" => (k32_global_memory_status_ex as *const ()).addr(),
        "GetACP" => (k32_get_acp as *const ()).addr(),
        "GetOEMCP" => (k32_get_oem_cp as *const ()).addr(),
        "IsValidCodePage" => (k32_is_valid_code_page as *const ()).addr(),
        "GetCPInfo" => (k32_get_cp_info as *const ()).addr(),
        "GetUserDefaultLCID" | "GetThreadLocale" => (k32_get_user_default_lcid as *const ()).addr(),
        "GetUserDefaultLocaleName" | "GetSystemDefaultLocaleName" => {
            (k32_get_user_default_locale_name as *const ()).addr()
        }
        "lstrlenW" => (k32_lstrlen_w as *const ()).addr(),
        "lstrcpyW" => (k32_lstrcpy_w as *const ()).addr(),
        "lstrcpynW" => (k32_lstrcpyn_w as *const ()).addr(),
        "lstrcatW" => (k32_lstrcat_w as *const ()).addr(),
        "lstrcmpA" => (k32_lstrcmp_a as *const ()).addr(),
        "lstrcmpiW" => (k32_lstrcmpi_w as *const ()).addr(),
        "CompareStringA" => (k32_compare_string_a as *const ()).addr(),
        "CompareStringW" => (k32_compare_string_w as *const ()).addr(),
        "CompareStringEx" => (k32_compare_string_ex as *const ()).addr(),
        "FindNLSString" => (k32_find_nls_string as *const ()).addr(),
        "FindNLSStringEx" => (k32_find_nls_string_ex as *const ()).addr(),
        "FindStringOrdinal" => (k32_find_string_ordinal as *const ()).addr(),
        "IsValidLocaleName" => (k32_is_valid_locale_name as *const ()).addr(),
        "IsBadStringPtrA" => (k32_is_bad_string_ptr_a as *const ()).addr(),
        "IsBadStringPtrW" => (k32_is_bad_string_ptr_w as *const ()).addr(),
        "MulDiv" => (k32_mul_div as *const ()).addr(),
        "GlobalDeleteAtom" => (super::k32_global_delete_atom as *const ()).addr(),
        "GlobalAddAtomA" => (super::k32_global_add_atom_a as *const ()).addr(),
        "GlobalFindAtomA" => (super::k32_global_find_atom_a as *const ()).addr(),
        "GlobalGetAtomNameW" => (super::k32_global_get_atom_name_w as *const ()).addr(),
        "GlobalGetAtomNameA" => (super::k32_global_get_atom_name_a as *const ()).addr(),
        "ResolveDelayLoadedAPI" => {
            (crate::win32::ntdll::compat_exports::ntdll_ldr_resolve_delay_loaded_api as *const ())
                .addr()
        }
        "DelayLoadFailureHook" => (k32_delay_load_failure_hook as *const ()).addr(),
        "StrCmpW" => (crate::win32::kernel32::ext_a::shlwapi_str_cmp_w as *const ()).addr(),
        "StrCmpIW" => (crate::win32::kernel32::ext_a::shlwapi_str_cmp_iw as *const ()).addr(),
        "StrCmpNW" => (crate::win32::kernel32::ext_a::shlwapi_str_cmp_nw as *const ()).addr(),
        "StrCmpNIW" => (crate::win32::kernel32::ext_a::shlwapi_str_cmp_niw as *const ()).addr(),
        "GetCurrentProcessorNumberEx" => (k32_get_current_processor_number_ex as *const ()).addr(),
        "LCMapStringW" => (k32_lc_map_string_w as *const ()).addr(),
        "LCMapStringEx" => (k32_lc_map_string_ex as *const ()).addr(),
        "GetStringTypeW" => (k32_get_string_type_w as *const ()).addr(),
        "GetErrorMode" => (k32_get_error_mode as *const ()).addr(),
        "SetCriticalSectionSpinCount" => (k32_set_critical_section_spin_count as *const ()).addr(),
        "SetThreadErrorMode" => (k32_set_thread_error_mode as *const ()).addr(),
        "GetProfileIntW" => (k32_get_profile_int_w as *const ()).addr(),
        "SetErrorMode" => (k32_set_error_mode as *const ()).addr(),
        "GetConsoleMode" => (k32_get_console_mode as *const ()).addr(),
        "SetConsoleMode" => (k32_set_console_mode as *const ()).addr(),
        "GetConsoleCP" | "GetConsoleOutputCP" => (k32_get_console_cp as *const ()).addr(),
        "GetProcessId" => (k32_get_process_id as *const ()).addr(),
        "OpenProcess" => (k32_open_process as *const ()).addr(),
        "OutputDebugStringA" => (k32_output_debug_string_a as *const ()).addr(),
        "OutputDebugStringW" => (k32_output_debug_string_w as *const ()).addr(),
        "GetProcessAffinityMask" => (k32_get_process_affinity_mask as *const ()).addr(),
        "SetProcessAffinityMask" => (k32_set_process_affinity_mask as *const ()).addr(),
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
        "GetHandleInformation" => (k32_get_handle_information as *const ()).addr(),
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
        "CompareStringOrdinal" => (k32_compare_string_ordinal as *const ()).addr(),
        "CompareObjectHandles" => (k32_compare_object_handles as *const ()).addr(),
        "QueryUnbiasedInterruptTimePrecise" => {
            (k32_query_unbiased_interrupt_time_precise as *const ()).addr()
        }
        "RoInitialize" => (k32_ro_initialize as *const ()).addr(),
        "RoUninitialize" => (k32_ro_uninitialize as *const ()).addr(),
        "RoGetActivationFactory" => (k32_ro_get_activation_factory as *const ()).addr(),
        "RoActivateInstance" => (k32_ro_activate_instance as *const ()).addr(),
        "WindowsCreateString" => (k32_windows_create_string as *const ()).addr(),
        "WindowsCreateStringReference" => {
            (k32_windows_create_string_reference as *const ()).addr()
        }
        "WindowsDeleteString" => (k32_windows_delete_string as *const ()).addr(),
        "WindowsGetStringRawBuffer" => (k32_windows_get_string_raw_buffer as *const ()).addr(),
        "DiscardVirtualMemory" => (k32_discard_virtual_memory as *const ()).addr(),
        "PrefetchVirtualMemory" => (k32_prefetch_virtual_memory as *const ()).addr(),
        "GetFirmwareType" => (k32_get_firmware_type as *const ()).addr(),
        "GetMaximumProcessorCount" => (k32_get_max_processor_count as *const ()).addr(),
        "GetMaximumProcessorGroupCount" => (k32_get_max_processor_group_count as *const ()).addr(),
        "GetNamedPipeClientProcessId" | "GetNamedPipeServerProcessId" => {
            (k32_get_named_pipe_peer_pid as *const ()).addr()
        }
        "QueryProcessCycleTime" => (k32_query_process_cycle_time as *const ()).addr(),
        "SetDefaultDllDirectories" => (k32_set_default_dll_directories as *const ()).addr(),
        "SetProcessMitigationPolicy" => (k32_set_process_mitigation_policy as *const ()).addr(),
        "WTSGetActiveConsoleSessionId" => (k32_wts_get_active_console_session_id as *const ()).addr(),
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

