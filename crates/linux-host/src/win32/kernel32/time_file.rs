// Copyright (c) budicuy by dolphin developer 2026
//! `KUSER_SHARED_DATA`, waktu/sleep, konversi ANSI/env dasar, dan I/O berkas Win32.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows_runtime::core::handle_table::{HandleEntry, HandleTable};
use windows_runtime::core::nt_types::{
    FileDescriptorRaw, Handle,
    Win32Error,
};
use windows_runtime::core::unicode::utf8_to_utf16le;

use super::*;
use crate::platform::syscall::{
    Errno, FileDescriptor, SEEK_CUR, SEEK_END, SEEK_SET, sys_clock_gettime_monotonic_ns,
    sys_clock_gettime_realtime_ns, sys_close, sys_fstat_size, sys_fsync, sys_lseek,
    sys_nanosleep, sys_read,
};

static KUSER_MAPPED: AtomicBool = AtomicBool::new(false);

/// mark_kuser_shared_data_mapped - Menandai halaman `0x7FFE_0000` aman diperbarui berkala.
///
/// # Context
/// Dipanggil oleh `map_kuser_shared_data` segera setelah `mmap(MAP_FIXED_NOREPLACE)` berhasil.
pub fn mark_kuser_shared_data_mapped() {
    KUSER_MAPPED.store(true, Ordering::Release);
}

/// refresh_kuser_shared_data - Memperbarui field waktu `KUSER_SHARED_DATA` secara tersinkronisasi.
///
/// # Context
/// Diserialisasi dengan `KUSER_UPDATE_LOCK` dan memakai store atomik `Ordering::Release` untuk
/// `InterruptTime` (`+0x008`), `SystemTime` (`+0x014`), dan `TickCountQuad` (`+0x320`) dengan urutan
/// `High2Time -> LowPart -> High1Time` agar bebas data race lintas thread.
pub(super) static LAST_KUSER_REFRESH_NS: AtomicU64 = AtomicU64::new(0);

pub(super) fn refresh_kuser_shared_data_with_mono(mono_ns: u64, force: bool) {
    if !KUSER_MAPPED.load(Ordering::Acquire) {
        return;
    }
    if !force {
        let prev = LAST_KUSER_REFRESH_NS.load(Ordering::Relaxed);
        if mono_ns.saturating_sub(prev) < 1_000_000 {
            return;
        }
        if LAST_KUSER_REFRESH_NS
            .compare_exchange(prev, mono_ns, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
    } else {
        LAST_KUSER_REFRESH_NS.store(mono_ns, Ordering::Release);
    }
    const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
    let mono_100ns = mono_ns / 100;
    let real_ns = sys_clock_gettime_realtime_ns().unwrap_or(0);
    let sys_100ns = (u128::try_from(real_ns.max(0)).unwrap_or(0) / 100)
        .saturating_add(EPOCH_DIFF_100NS);
    let m_lo = u32::try_from(mono_100ns & 0xFFFF_FFFF).unwrap_or(0);
    let m_hi = u32::try_from((mono_100ns >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    let s_lo = u32::try_from(sys_100ns & 0xFFFF_FFFF).unwrap_or(0);
    let s_hi = u32::try_from((sys_100ns >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    let tick_ms = mono_100ns / 10_000;
    let t_lo = u32::try_from(tick_ms & 0xFFFF_FFFF).unwrap_or(0);
    let t_hi = u32::try_from((tick_ms >> 32) & 0xFFFF_FFFF).unwrap_or(0);
    let base = core::ptr::with_exposed_provenance_mut::<u8>(0x7FFE_0000);
    // SAFETY: `KUSER_MAPPED` menjamin halaman `0x7FFE_0000` dipetakan RW 4096 byte dan seluruh offset
    // `0x000/0x008/0x00C/0x010/0x014/0x018/0x01C/0x320/0x324/0x328` ter-align 4 byte.
    unsafe {
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x010).cast::<u32>())
            .store(m_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x008).cast::<u32>())
            .store(m_lo, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x00C).cast::<u32>())
            .store(m_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x01C).cast::<u32>())
            .store(s_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x014).cast::<u32>())
            .store(s_lo, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x018).cast::<u32>())
            .store(s_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x328).cast::<u32>())
            .store(t_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x320).cast::<u32>())
            .store(t_lo, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x324).cast::<u32>())
            .store(t_hi, Ordering::Release);
        core::sync::atomic::AtomicU32::from_ptr(base.add(0x000).cast::<u32>())
            .store(t_lo, Ordering::Release);
    }
}

pub fn refresh_kuser_shared_data() {
    if !KUSER_MAPPED.load(Ordering::Acquire) {
        return;
    }
    let mono_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    refresh_kuser_shared_data_with_mono(mono_ns, true);
}

pub(super) extern "win64" fn win64_query_performance_counter(out: *mut i64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let Ok(ns) = sys_clock_gettime_monotonic_ns() else {
        return 0;
    };
    refresh_kuser_shared_data_with_mono(ns, false);
    // Selaras Wine/Windows: frekuensi QPC 10 MHz (satuan 100ns).
    let ticks = ns / 100;
    let val = i64::try_from(ticks).unwrap_or(i64::MAX);
    // SAFETY: `out` sudah dicek non-null dan writable sepanjang 8 byte.
    unsafe { out.write(val) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "QueryPerformanceCounter", ticks);
    1
}

pub(super) extern "win64" fn win64_query_performance_frequency(out: *mut i64) -> i32 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: `out` sudah dicek non-null dan writable sepanjang 8 byte.
    unsafe { out.write(10_000_000) };
    crate::runtime::state::trace_hot_call("kernel32.dll", "QueryPerformanceFrequency", 10_000_000);
    1
}

pub(crate) extern "win64" fn win64_sleep(milliseconds: u32) {
    let ns = u64::from(milliseconds).saturating_mul(1_000_000);
    let _ = sys_nanosleep(ns);
    crate::runtime::state::trace_hot_call("kernel32.dll", "Sleep", u64::from(milliseconds));
}

pub(super) extern "win64" fn win64_get_tick_count_64() -> u64 {
    let mono_ns = sys_clock_gettime_monotonic_ns().unwrap_or(0);
    refresh_kuser_shared_data_with_mono(mono_ns, false);
    let ms = mono_ns / 1_000_000;
    crate::runtime::state::trace_hot_call("kernel32.dll", "GetTickCount64", ms);
    ms
}

pub(crate) extern "win64" fn win64_get_environment_variable_w(
    name: *const u16,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    let Some(key) = read_wide_c_str(name) else {
        set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
        trace_named_call("kernel32.dll", "GetEnvironmentVariableW", 0);
        return 0;
    };
    if let Some(val) = super::lookup_env_value(&key)
        && let Ok(val_str) = core::str::from_utf8(&val)
    {
        let units = utf8_to_utf16le(val_str);
        let needed = u32::try_from(units.len().saturating_add(1)).unwrap_or(0);
        if buffer.is_null() || size < needed {
            set_current_last_error(Win32Error::ERROR_SUCCESS.0);
            trace_named_call("kernel32.dll", "GetEnvironmentVariableW", u64::from(needed));
            return needed;
        }
        // SAFETY: `buffer` writable sepanjang `size >= units.len() + 1` unit UTF-16LE.
        unsafe {
            if !units.is_empty() {
                core::ptr::copy_nonoverlapping(units.as_ptr(), buffer, units.len());
            }
            buffer.add(units.len()).write(0);
        }
        let written = u32::try_from(units.len()).unwrap_or(0);
        set_current_last_error(Win32Error::ERROR_SUCCESS.0);
        trace_named_call("kernel32.dll", "GetEnvironmentVariableW", u64::from(written));
        return written;
    }
    set_current_last_error(ERROR_ENVVAR_NOT_FOUND);
    trace_named_call("kernel32.dll", "GetEnvironmentVariableW", 0);
    0
}

pub(super) extern "win64" fn win64_multi_byte_to_wide_char(
    _code_page: u32,
    _flags: u32,
    input: *const u8,
    input_len: i32,
    output: *mut u16,
    output_cap: i32,
) -> i32 {
    if input.is_null() {
        return 0;
    }
    let slice = if input_len < 0 {
        let mut len = 0usize;
        // SAFETY: `input_len == -1` berarti input diakhiri byte null.
        while unsafe { input.add(len).read() } != 0 {
            len = len.saturating_add(1);
        }
        // SAFETY: Termasuk byte null terminator.
        unsafe { core::slice::from_raw_parts(input, len.saturating_add(1)) }
    } else {
        let Ok(len) = usize::try_from(input_len) else {
            return 0;
        };
        // SAFETY: Pemanggil menjamin `input` valid sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts(input, len) }
    };
    let wide: smallvec::SmallVec<[u16; 128]> = if let Ok(text) = core::str::from_utf8(slice) {
        utf8_to_utf16le(text)
    } else {
        slice.iter().map(|&b| u16::from(b)).collect()
    };
    let needed = i32::try_from(wide.len()).unwrap_or(0);
    if output_cap == 0 || output.is_null() {
        trace_named_call(
            "kernel32.dll",
            "MultiByteToWideChar",
            u64::try_from(needed).unwrap_or(0),
        );
        return needed;
    }
    let Ok(cap) = usize::try_from(output_cap) else {
        return 0;
    };
    if wide.len() > cap {
        // Sesuai kontrak Windows/Wine (dimanfaatkan MFC `CStringW(const char*)`):
        // tetap salin `cap` unit pertama sebelum mengembalikan `0` + `ERROR_INSUFFICIENT_BUFFER`.
        if cap > 0 {
            // SAFETY: `output` writable sepanjang `cap` elemen `u16`, dan `cap < wide.len()`.
            unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), output, cap) };
        }
        set_current_last_error(Win32Error::ERROR_INSUFFICIENT_BUFFER.0);
        return 0;
    }
    // SAFETY: `output` writable sepanjang `cap >= wide.len()` elemen `u16`.
    unsafe {
        if !wide.is_empty() {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), output, wide.len());
        }
    }
    trace_named_call(
        "kernel32.dll",
        "MultiByteToWideChar",
        u64::try_from(needed).unwrap_or(0),
    );
    needed
}

// --- Wave 1A Handlers: Filesystem Minimal ---

pub(super) fn create_file_common(
    path: &str,
    desired_access: u32,
    security_attrs: *mut u8,
    creation_disposition: u32,
    flags: u32,
    api_name: &str,
) -> u64 {
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    if let Some(hid_handle) =
        crate::runtime::hid_hook::open_hid_if_matching(path.as_bytes(), (flags & FILE_FLAG_OVERLAPPED) != 0)
    {
        set_current_last_error(Win32Error::ERROR_SUCCESS.0);
        trace_named_call("kernel32.dll", api_name, hid_handle);
        return hid_handle;
    }
    let inheritable = security_attributes_inheritable(security_attrs.cast_const());
    if let Some(pipe_handle) = crate::ipc::named_pipe::open_named_pipe_client_with_inherit(
        path,
        (flags & FILE_FLAG_OVERLAPPED) != 0,
        inheritable,
    ) {
        trace_named_call("kernel32.dll", api_name, pipe_handle);
        return pipe_handle;
    }
    if let Some(dev_name) = windows_runtime::sync::device_namespace::parse_device_path(path) {
        let shared = crate::ipc::shared_sync::is_shared_device_published(dev_name);
        let dev_res = with_runtime(|state| {
            let dev_id = state
                .device_namespace
                .open(dev_name)
                .or_else(|| {
                    if shared {
                        let _ = state.device_namespace.register(dev_name, Some(dev_name));
                        state.device_namespace.open(dev_name)
                    } else {
                        None
                    }
                })
                .ok_or(ERROR_FILE_NOT_FOUND)?;
            state
                .handles
                .insert(HandleEntry::VirtualDevice(dev_id))
                .ok_or_else(|| {
                    state.device_namespace.close(dev_id);
                    Win32Error::ERROR_NOT_ENOUGH_MEMORY.0
                })
        });
        let raw = match dev_res {
            Some(Ok(h)) => {
                super::sync::track_open_virtual_device(h.0, dev_name);
                let file_key = (u64::from(crate::platform::syscall::sys_getpid()) << 32)
                    | (h.0 & 0xFFFF_FFFF);
                let _ = crate::ipc::driver_ipc::send_driver_irp(
                    dev_name,
                    crate::ipc::driver_ipc::IRP_MJ_CREATE,
                    0,
                    file_key,
                    &[],
                    &mut [],
                );
                set_current_last_error(Win32Error::ERROR_SUCCESS.0);
                h.0
            }
            Some(Err(err)) => {
                set_current_last_error(err);
                Handle::INVALID_HANDLE_VALUE.0
            }
            None => Handle::INVALID_HANDLE_VALUE.0,
        };
        if super::is_loader_trace_enabled() {
            let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut super::StackFmtBuf(&mut msg),
                format_args!("[DEV pid={}] open(\"{dev_name}\") -> 0x{raw:x}\n", crate::platform::syscall::sys_getpid()),
            );
            let _ = crate::platform::syscall::sys_write(
                crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
                msg.as_slice(),
            );
        }
        trace_named_call("kernel32.dll", api_name, raw);
        return raw;
    }
    let Some(disposition) = parse_win32_disposition(creation_disposition) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", api_name, Handle::INVALID_HANDLE_VALUE.0);
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let access = parse_win32_access(desired_access);
    // Lepas kunci global `ACTIVE_RUNTIME` sebelum syscall disk `open_file` agar streaming aset tidak memblokir thread lain.
    let fs_snapshot = with_runtime(|state| state.module_loader.filesystem().clone());
    let raw = match fs_snapshot {
        Some(fs) => match fs.open_file(path, access, disposition) {
            Ok(fd) => {
                let inserted = with_runtime(|state| {
                    state.handles.insert_with_inherit(
                        HandleEntry::File(FileDescriptorRaw(fd.as_raw())),
                        inheritable,
                    )
                })
                .flatten();
                match inserted {
                    Some(h) => h.0,
                    None => {
                        let _ = sys_close(fd);
                        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
                        Handle::INVALID_HANDLE_VALUE.0
                    }
                }
            }
            Err(_) => {
                set_current_last_error(ERROR_FILE_NOT_FOUND);
                Handle::INVALID_HANDLE_VALUE.0
            }
        },
        None => Handle::INVALID_HANDLE_VALUE.0,
    };
    trace_named_call("kernel32.dll", api_name, raw);
    raw
}

pub(super) extern "win64" fn win64_create_file_a(
    file_name: *const u8,
    desired_access: u32,
    _share_mode: u32,
    security_attrs: *mut u8,
    creation_disposition: u32,
    flags: u32,
    _template: u64,
) -> u64 {
    let Some(path) = read_ansi_c_str(file_name) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let h = create_file_common(
        path,
        desired_access,
        security_attrs,
        creation_disposition,
        flags,
        "CreateFileA",
    );
    if path.to_ascii_lowercase().contains("ntdll")
        || path.to_ascii_lowercase().contains("ace-base")
        || path.to_ascii_lowercase().contains("kernel32")
    {
        let mut msg = StackWriter::new();
        let _ = core::fmt::Write::write_fmt(
            &mut msg,
            format_args!("[CF-A] CreateFileA(\"{path}\", acc=0x{desired_access:x}) -> 0x{h:x}\n"),
        );
        let _ = crate::platform::syscall::sys_write(FileDescriptor::STANDARD_ERROR, msg.as_bytes());
    }
    h
}

pub(crate) extern "win64" fn win64_create_file_w(
    file_name: *const u16,
    desired_access: u32,
    _share_mode: u32,
    security_attrs: *mut u8,
    creation_disposition: u32,
    flags: u32,
    _template: u64,
) -> u64 {
    let Some(bytes) = read_wide_c_str(file_name) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    let Ok(path) = core::str::from_utf8(&bytes) else {
        return Handle::INVALID_HANDLE_VALUE.0;
    };
    create_file_common(
        path,
        desired_access,
        security_attrs,
        creation_disposition,
        flags,
        "CreateFileW",
    )
}

pub(super) extern "win64" fn win64_read_file(
    handle: u64,
    buffer: *mut u8,
    bytes_to_read: u32,
    bytes_read: *mut u32,
    overlapped: *mut u8,
) -> i32 {
    if buffer.is_null() && bytes_to_read > 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "ReadFile", 0);
        return 0;
    }
    if crate::runtime::hid_hook::is_hid_handle(handle) {
        // SAFETY: `ReadFile` menerima pointer buffer, `bytes_read`, dan `overlapped` valid dari pemanggil Win64.
        let ok = unsafe {
            crate::runtime::hid_hook::handle_hid_read_file(
                handle,
                buffer,
                bytes_to_read,
                bytes_read,
                overlapped.cast::<OverlappedLayout>(),
            )
        };
        trace_named_call("kernel32.dll", "ReadFile", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let pipe_id = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::NamedPipe(id)) => Some(id),
        _ => None,
    })
    .flatten();
    if let Some(id) = pipe_id {
        let mut read_local = 0u32;
        let out_ptr = if bytes_read.is_null() {
            &mut read_local
        } else {
            bytes_read
        };
        let ok = crate::ipc::named_pipe::read_named_pipe(
            handle,
            id,
            buffer,
            bytes_to_read,
            out_ptr,
            overlapped.cast::<OverlappedLayout>(),
        );
        trace_named_call("kernel32.dll", "ReadFile", u64::try_from(ok).unwrap_or(0));
        return ok;
    }
    let Some(fd) = with_runtime(|state| readable_fd(state, Handle(handle))).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "ReadFile", 0);
        return 0;
    };
    let len = usize::try_from(bytes_to_read).unwrap_or(0);
    let slice = if len == 0 {
        &mut []
    } else {
        // SAFETY: Pemanggil Win64 menjamin `buffer` writable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts_mut(buffer, len) }
    };
    // Lock sudah dilepas sebelum syscall blocking `sys_pread64`/`sys_read`.
    let read_res = if !overlapped.is_null() {
        let ov = overlapped.cast::<OverlappedLayout>();
        // SAFETY: `overlapped` non-null dan menunjuk `OVERLAPPED` 32 byte valid.
        let (off_lo, off_hi) = unsafe { ((*ov).offset_low, (*ov).offset_high) };
        let offset_u64 = (u64::from(off_hi) << 32) | u64::from(off_lo);
        match i64::try_from(offset_u64) {
            Ok(off_i64) => crate::platform::syscall::sys_pread64(fd, slice, off_i64).map_err(|_| ()),
            Err(_) => Err(()),
        }
    } else {
        sys_read(fd, slice).map_err(|_| ())
    };
    let ok = match read_res {
        Ok(read_count) => {
            let count_u32 = u32::try_from(read_count).unwrap_or(0);
            if !bytes_read.is_null() {
                // SAFETY: Pemanggil Win64 menjamin `bytes_read` writable bila non-null.
                unsafe { bytes_read.write(count_u32) };
            }
            if !overlapped.is_null() {
                complete_overlapped_io(handle, overlapped.cast::<OverlappedLayout>(), count_u32);
            }
            1
        }
        Err(()) => 0,
    };
    trace_named_call("kernel32.dll", "ReadFile", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn win64_set_file_pointer_ex(
    handle: u64,
    distance_to_move: i64,
    new_file_pointer: *mut i64,
    move_method: u32,
) -> i32 {
    let whence = match move_method {
        0 => SEEK_SET,
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => return 0,
    };
    let Some(raw_fd) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::File(fd)) => Some(fd),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "SetFilePointerEx", 0);
        return 0;
    };
    let ok = match sys_lseek(FileDescriptor::from_raw(raw_fd.0), distance_to_move, whence) {
        Ok(pos) => {
            if !new_file_pointer.is_null() {
                let pos_i64 = i64::try_from(pos).unwrap_or(0);
                // SAFETY: `new_file_pointer` dicek non-null dan writable 8 byte.
                unsafe { new_file_pointer.write(pos_i64) };
            }
            1
        }
        Err(_) => 0,
    };
    trace_named_call(
        "kernel32.dll",
        "SetFilePointerEx",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_get_file_size_ex(handle: u64, out_size: *mut i64) -> i32 {
    if out_size.is_null() {
        return 0;
    }
    let Some(raw_fd) = with_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::File(fd)) => Some(fd),
        _ => None,
    })
    .flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "GetFileSizeEx", 0);
        return 0;
    };
    let ok = match sys_fstat_size(FileDescriptor::from_raw(raw_fd.0)) {
        Ok(size) => {
            let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
            // SAFETY: `out_size` sudah dicek non-null dan writable 8 byte.
            unsafe { out_size.write(size_i64) };
            1
        }
        Err(_) => 0,
    };
    trace_named_call(
        "kernel32.dll",
        "GetFileSizeEx",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(crate) extern "win64" fn win64_create_directory_w(path_ptr: *const u16, _attrs: *mut u8) -> i32 {
    let Some(bytes) = read_wide_c_str(path_ptr) else {
        return 0;
    };
    let Ok(path) = core::str::from_utf8(&bytes) else {
        return 0;
    };
    let res = with_runtime(|state| state.module_loader.filesystem().create_directory(path));
    let ok = match res {
        Some(Ok(())) => 1,
        Some(Err(crate::HostError::SyscallFailed(Errno::EEXIST))) => {
            set_current_last_error(ERROR_ALREADY_EXISTS);
            0
        }
        _ => {
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            0
        }
    };
    trace_named_call(
        "kernel32.dll",
        "CreateDirectoryW",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) extern "win64" fn win64_flush_file_buffers(handle: u64) -> i32 {
    let is_console = HandleTable::is_pseudo_console_handle(Handle(handle)).is_some();
    if is_console {
        let ok = if console_output_fd(Handle(handle)).is_some() {
            1
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
            0
        };
        trace_named_call(
            "kernel32.dll",
            "FlushFileBuffers",
            u64::try_from(ok).unwrap_or(0),
        );
        return ok;
    }
    let Some(fd) = with_runtime(|state| writable_fd(state, Handle(handle))).flatten() else {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        trace_named_call("kernel32.dll", "FlushFileBuffers", 0);
        return 0;
    };
    // Lock sudah dilepas sebelum syscall blocking `sys_fsync`.
    let ok = i32::from(sys_fsync(fd).is_ok());
    trace_named_call(
        "kernel32.dll",
        "FlushFileBuffers",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}
