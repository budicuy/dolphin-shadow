// Copyright (c) budicuy by dolphin developer 2026
//! `SystemInfo`, `FileTime`, `TimeZone`, `FormatMessageA`, `WideCharToMultiByte`, `LocalFree`, dan helper sistem.

use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{
    Handle,
    ModuleHandle,
    Win32Error,
};
use windows_runtime::core::unicode::{utf8_to_utf16le, utf16le_to_utf8};

use super::*;
use crate::runtime::sync_primitives::{
    ConditionVariableLayout, CriticalSectionLayout,
};
use crate::platform::syscall::{
    FileDescriptor,
    sys_clock_gettime_realtime_ns, sys_sched_yield, sys_unlinkat,
};

// --- DXVK Support Handlers: 20 Simbol KERNEL32.dll Baru untuk DXVK ---

/// SystemInfoLayout - Layout ABI `SYSTEM_INFO` Windows x64 (`48` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemInfoLayout {
    /// Arsitektur prosesor (`9` = AMD64).
    pub processor_architecture: u16,
    /// Field reserved.
    pub reserved: u16,
    /// Ukuran halaman memori (`4096`).
    pub page_size: u32,
    /// Alamat minimum ruang user.
    pub minimum_application_address: u64,
    /// Alamat maksimum ruang user.
    pub maximum_application_address: u64,
    /// Mask prosesor aktif.
    pub active_processor_mask: u64,
    /// Jumlah prosesor logis.
    pub number_of_processors: u32,
    /// Jenis prosesor (`8664`).
    pub processor_type: u32,
    /// Granularitas alokasi virtual (`65536`).
    pub allocation_granularity: u32,
    /// Level prosesor.
    pub processor_level: u16,
    /// Revisi prosesor.
    pub processor_revision: u16,
}

const _: () = assert!(core::mem::size_of::<SystemInfoLayout>() == 48);

/// FileTimeLayout - Layout ABI `FILETIME` Windows (8 byte, interval 100ns sejak 1601).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileTimeLayout {
    /// Bagian rendah 32-bit.
    pub low_date_time: u32,
    /// Bagian tinggi 32-bit.
    pub high_date_time: u32,
}

const _: () = assert!(core::mem::size_of::<FileTimeLayout>() == 8);

/// TimeZoneInformationLayout - Layout ABI `TIME_ZONE_INFORMATION` Windows (`172` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TimeZoneInformationLayout {
    /// Bias UTC dalam menit.
    pub bias: i32,
    /// Nama zona waktu standar UTF-16LE.
    pub standard_name: [u16; 32],
    /// Tanggal standar `SYSTEMTIME` (16 byte).
    pub standard_date: [u16; 8],
    /// Bias standar.
    pub standard_bias: i32,
    /// Nama daylight saving UTF-16LE.
    pub daylight_name: [u16; 32],
    /// Tanggal daylight `SYSTEMTIME` (16 byte).
    pub daylight_date: [u16; 8],
    /// Bias daylight.
    pub daylight_bias: i32,
}

const _: () = assert!(core::mem::size_of::<TimeZoneInformationLayout>() == 172);

pub(crate) extern "win64" fn win64_delete_file_w(path_ptr: *const u16) -> i32 {
    let Some(utf8_bytes) = read_wide_c_str(path_ptr) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    };
    let Ok(win_path) = core::str::from_utf8(&utf8_bytes) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    };
    let resolved =
        with_runtime(|state| state.module_loader.filesystem().resolve_existing_path(win_path));
    let ok = match resolved {
        Some(Ok(path_nul)) => {
            i32::from(sys_unlinkat(FileDescriptor::AT_FDCWD, &path_nul, 0).is_ok())
        }
        _ => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            0
        }
    };
    trace_named_call("kernel32.dll", "DeleteFileW", u64::try_from(ok).unwrap_or(0));
    ok
}

/// with_resolved_guest_path - Meresolusi path Windows guest dan meneruskan slice NUL-terminated host ke `f`.
///
/// # Parameters
/// - `win_path`: Path Windows UTF-8 (mis. `C:\windows\Fonts\DejaVuSans.ttf`).
/// - `f`: Callback yang menerima slice path host NUL-terminated tanpa alokasi tambahan.
///
/// # Returns
/// `Some(R)` bila runtime aktif dan berkas ditemukan, `None` selain itu.
pub(crate) fn with_resolved_guest_path<R>(win_path: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    match with_runtime(|state| state.module_loader.filesystem().resolve_existing_path(win_path)) {
        Some(Ok(path_nul)) => Some(f(&path_nul)),
        _ => None,
    }
}

pub(crate) extern "win64" fn win64_device_io_control(
    device: u64,
    io_control_code: u32,
    in_buffer: *const u8,
    in_size: u32,
    out_buffer: *mut u8,
    out_size: u32,
    bytes_returned: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    if let Some(dev_id) = with_runtime(|state| match state.handles.get(Handle(device)) {
        Some(HandleEntry::VirtualDevice(id)) => Some(id),
        _ => None,
    })
    .flatten()
    {
        return crate::win32::advapi32::scm::handle_virtual_device_ioctl(
            dev_id,
            device,
            io_control_code,
            in_buffer,
            in_size,
            out_buffer,
            out_size,
            bytes_returned,
        );
    }
    if !bytes_returned.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `bytes_returned` writable bila non-null.
        unsafe { bytes_returned.write(0) };
    }
    set_current_last_error(1); // ERROR_INVALID_FUNCTION
    trace_named_call("kernel32.dll", "DeviceIoControl", 0);
    0
}

pub(super) extern "win64" fn win64_format_message_a(
    _flags: u32,
    _source: *const u8,
    _message_id: u32,
    _language_id: u32,
    buffer: *mut u8,
    size: u32,
    _args: *const u8,
) -> u32 {
    if !buffer.is_null() && size > 0 {
        // SAFETY: `buffer` writable minimal 1 byte.
        unsafe { buffer.write(0) };
    }
    trace_named_call("kernel32.dll", "FormatMessageA", 0);
    0
}

pub(crate) extern "win64" fn win64_get_module_file_name_a(
    module: u64,
    buffer: *mut u8,
    buffer_len: u32,
) -> u32 {
    if buffer.is_null() || buffer_len == 0 {
        return 0;
    }
    let target = if module == 0 {
        with_runtime(|state| state.main_module).unwrap_or(ModuleHandle(0))
    } else {
        ModuleHandle(module)
    };
    let Some(wide_path) = with_runtime(|state| {
        state
            .module_loader
            .get_module_file_name_w(target)
            .map(|slice| {
                let mut v = SmallVec::<[u16; 128]>::new();
                v.extend_from_slice(slice);
                v
            })
    })
    .flatten() else {
        set_current_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    };
    let utf8 = utf16le_to_utf8(&wide_path);
    let max_copy = usize::try_from(buffer_len.saturating_sub(1)).unwrap_or(0);
    let copy_len = utf8.len().min(max_copy);
    // SAFETY: `buffer` writable sepanjang `buffer_len` byte.
    unsafe {
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(utf8.as_ptr(), buffer, copy_len);
        }
        buffer.add(copy_len).write(0);
    }
    let written = u32::try_from(copy_len).unwrap_or(0);
    trace_named_call("kernel32.dll", "GetModuleFileNameA", u64::from(written));
    written
}

pub(super) extern "win64" fn win64_get_system_directory_a(buffer: *mut u8, size: u32) -> u32 {
    const SYS_DIR: &[u8] = b"C:\\Windows\\System32";
    if buffer.is_null() || usize::try_from(size).unwrap_or(0) <= SYS_DIR.len() {
        return u32::try_from(SYS_DIR.len() + 1).unwrap_or(20);
    }
    // SAFETY: `buffer` writable minimal `SYS_DIR.len() + 1` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(SYS_DIR.as_ptr(), buffer, SYS_DIR.len());
        buffer.add(SYS_DIR.len()).write(0);
    }
    let len = u32::try_from(SYS_DIR.len()).unwrap_or(19);
    trace_named_call("kernel32.dll", "GetSystemDirectoryA", u64::from(len));
    len
}

pub(crate) extern "win64" fn win64_get_system_info(out: *mut SystemInfoLayout) {
    if out.is_null() {
        return;
    }
    let cpus = crate::platform::hw_info::logical_cpu_count();
    let mask = crate::platform::hw_info::active_processor_mask();
    // SAFETY: Pemanggil Win64 menjamin `out` valid 48 byte.
    unsafe {
        out.write(SystemInfoLayout {
            processor_architecture: 9, // PROCESSOR_ARCHITECTURE_AMD64
            reserved: 0,
            page_size: 4096,
            minimum_application_address: 0x0001_0000,
            maximum_application_address: 0x0000_7FFF_FFFE_FFFF,
            active_processor_mask: mask,
            number_of_processors: cpus,
            processor_type: 8664,
            allocation_granularity: 65536,
            processor_level: 6,
            processor_revision: 0,
        });
    }
    trace_named_call("kernel32.dll", "GetSystemInfo", 0);
}

pub(crate) extern "win64" fn win64_get_system_time_as_file_time(out: *mut FileTimeLayout) {
    if out.is_null() {
        return;
    }
    const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
    let unix_ns = sys_clock_gettime_realtime_ns().unwrap_or(0);
    let unix_100ns = u128::try_from(unix_ns.max(0)).unwrap_or(0) / 100;
    let ticks = unix_100ns.saturating_add(EPOCH_DIFF_100NS);
    let low = u32::try_from(ticks & 0xFFFF_FFFF).unwrap_or(0);
    let high = u32::try_from((ticks >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    // SAFETY: Pemanggil Win64 menjamin `out` valid 8 byte.
    unsafe {
        out.write(FileTimeLayout {
            low_date_time: low,
            high_date_time: high,
        });
    }
    crate::runtime::state::trace_hot_call("kernel32.dll", "GetSystemTimeAsFileTime", 0);
}

pub(crate) extern "win64" fn win64_get_temp_path_w(buffer_len: u32, buffer: *mut u16) -> u32 {
    let temp = utf8_to_utf16le("C:\\Windows\\Temp\\");
    if buffer.is_null() || usize::try_from(buffer_len).unwrap_or(0) <= temp.len() {
        return u32::try_from(temp.len() + 1).unwrap_or(17);
    }
    // SAFETY: `buffer` writable minimal `temp.len() + 1` code unit.
    unsafe {
        core::ptr::copy_nonoverlapping(temp.as_ptr(), buffer, temp.len());
        buffer.add(temp.len()).write(0);
    }
    let len = u32::try_from(temp.len()).unwrap_or(16);
    trace_named_call("kernel32.dll", "GetTempPathW", u64::from(len));
    len
}

pub(super) extern "win64" fn win64_get_temp_file_name_w(
    _path: *const u16,
    _prefix: *const u16,
    unique: u32,
    out_buf: *mut u16,
) -> u32 {
    let id = if unique == 0 { 1 } else { unique };
    if !out_buf.is_null() {
        let name = utf8_to_utf16le("C:\\Windows\\Temp\\tmp1.tmp");
        // SAFETY: Kontrak Win32 menjamin `out_buf` minimal `MAX_PATH` (260) code unit.
        unsafe {
            core::ptr::copy_nonoverlapping(name.as_ptr(), out_buf, name.len());
            out_buf.add(name.len()).write(0);
        }
    }
    trace_named_call("kernel32.dll", "GetTempFileNameW", u64::from(id));
    id
}

pub(super) extern "win64" fn win64_get_time_zone_information(out: *mut TimeZoneInformationLayout) -> u32 {
    if out.is_null() {
        return 0xFFFF_FFFF;
    }
    let mut name = [0u16; 32];
    name[0] = u16::from(b'U');
    name[1] = u16::from(b'T');
    name[2] = u16::from(b'C');
    // SAFETY: Pemanggil Win64 menjamin `out` valid 172 byte.
    unsafe {
        out.write(TimeZoneInformationLayout {
            bias: 0,
            standard_name: name,
            standard_date: [0; 8],
            standard_bias: 0,
            daylight_name: name,
            daylight_date: [0; 8],
            daylight_bias: 0,
        });
    }
    trace_named_call("kernel32.dll", "GetTimeZoneInformation", 0);
    0 // TIME_ZONE_ID_UNKNOWN (UTC)
}

pub(super) extern "win64" fn win64_is_dbcs_lead_byte_ex(_code_page: u32, _test_char: u8) -> i32 {
    0
}

pub(super) extern "win64" fn win64_local_free(ptr: *mut u8) -> *mut u8 {
    if ptr.is_null() {
        trace_named_call("kernel32.dll", "LocalFree", 0);
        return core::ptr::null_mut();
    }
    // SAFETY: Kontrak `LocalFree` Win32 mewajibkan `ptr` berasal dari `LocalAlloc`/`HeapAlloc`.
    let ok = unsafe { win64_heap_free(Handle::PROCESS_HEAP_HANDLE.0, 0, ptr) };
    let ret = if ok != 0 {
        core::ptr::null_mut()
    } else {
        ptr
    };
    trace_named_call(
        "kernel32.dll",
        "LocalFree",
        u64::try_from(ret.addr()).unwrap_or(0),
    );
    ret
}

pub(super) extern "win64" fn win64_process_id_to_session_id(_pid: u32, session_id_out: *mut u32) -> i32 {
    if session_id_out.is_null() {
        return 0;
    }
    // SAFETY: `session_id_out` non-null dan writable 4 byte.
    unsafe { session_id_out.write(1) };
    trace_named_call("kernel32.dll", "ProcessIdToSessionId", 1);
    1
}

pub(super) extern "win64" fn win64_set_thread_priority(_thread: u64, _priority: i32) -> i32 {
    trace_named_call("kernel32.dll", "SetThreadPriority", 1);
    1
}

pub(super) extern "win64" fn win64_sleep_condition_variable_cs(
    cv: *mut ConditionVariableLayout,
    cs: *mut CriticalSectionLayout,
    timeout_ms: u32,
) -> i32 {
    // SAFETY: Pemanggil Win64 menjamin `cv` dan `cs` aktif serta `cs` sedang dipegang.
    let woken = unsafe { ConditionVariableLayout::sleep_cs(cv, cs, timeout_ms) };
    if !woken {
        set_current_last_error(ERROR_TIMEOUT);
    }
    i32::from(woken)
}

pub(super) extern "win64" fn win64_switch_to_thread() -> i32 {
    let ok = i32::from(sys_sched_yield().is_ok());
    crate::runtime::state::trace_hot_call("kernel32.dll", "SwitchToThread", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn win64_try_enter_critical_section(cs: *mut CriticalSectionLayout) -> i32 {
    // SAFETY: Pemanggil Win64 menjamin `cs` valid 40 byte.
    let ok = i32::from(unsafe { CriticalSectionLayout::try_enter(cs) });
    crate::runtime::state::trace_hot_call(
        "kernel32.dll",
        "TryEnterCriticalSection",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_wait_for_single_object_ex(
    handle: u64,
    timeout_ms: u32,
    _alertable: i32,
) -> u32 {
    win64_wait_for_single_object(handle, timeout_ms)
}

pub(super) extern "win64" fn win64_wide_char_to_multi_byte(
    _code_page: u32,
    _flags: u32,
    wide_ptr: *const u16,
    wide_len: i32,
    mb_ptr: *mut u8,
    mb_len: i32,
    _default_char: *const u8,
    _used_default: *mut i32,
) -> i32 {
    if wide_ptr.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let src_len = if wide_len < 0 {
        let mut n = 0usize;
        // SAFETY: String UTF-16LE berakhir nol bila `wide_len == -1`.
        while unsafe { wide_ptr.add(n).read() } != 0 {
            n = n.saturating_add(1);
        }
        n.saturating_add(1)
    } else {
        usize::try_from(wide_len).unwrap_or(0)
    };
    // SAFETY: `wide_ptr` valid sepanjang `src_len` code unit.
    let units = unsafe { core::slice::from_raw_parts(wide_ptr, src_len) };
    let utf8 = utf16le_to_utf8(units);
    if mb_ptr.is_null() || mb_len <= 0 {
        return i32::try_from(utf8.len()).unwrap_or(0);
    }
    let cap = usize::try_from(mb_len).unwrap_or(0);
    if utf8.len() > cap {
        if cap > 0 {
            // SAFETY: `mb_ptr` writable sepanjang `cap` byte, dan `cap < utf8.len()`.
            unsafe { core::ptr::copy_nonoverlapping(utf8.as_ptr(), mb_ptr, cap) };
        }
        set_current_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    // SAFETY: `mb_ptr` writable sepanjang `cap >= utf8.len()` byte.
    unsafe { core::ptr::copy_nonoverlapping(utf8.as_ptr(), mb_ptr, utf8.len()) };
    let written = i32::try_from(utf8.len()).unwrap_or(0);
    trace_named_call(
        "kernel32.dll",
        "WideCharToMultiByte",
        u64::from_ne_bytes(i64::from(written).to_ne_bytes()),
    );
    written
}

