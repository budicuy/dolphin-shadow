// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `NtQueryInformationProcess` (`0/7/26/27/30/31/34/36/43`), `NtRead/WriteVirtualMemory` self-process, dan `NtRaiseHardError`.

use smallvec::SmallVec;
use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::Handle;
use windows_runtime::core::unicode::utf8_to_utf16le;

use crate::platform::syscall::{FileDescriptor, sys_getpid, sys_write};
use crate::runtime::process_manager::UnicodeStringLayout;
use crate::runtime::thread::{active_peb_addr, active_peb_image_path_utf16};
use crate::win32::ntdll::{STATUS_SUCCESS, trace_named_call};

const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_PORT_NOT_SET: u32 = 0xC000_0353;

unsafe fn write_ret_len(ret_len: *mut u32, val: u32) {
    if !ret_len.is_null() {
        // SAFETY: Pemanggil menjamin `ret_len` writable 4 byte bila non-null.
        unsafe { ret_len.write_unaligned(val) };
    }
}

fn is_self_process_handle(handle: u64) -> bool {
    if handle == u64::MAX {
        return true;
    }
    let self_pid = sys_getpid();
    crate::win32::kernel32::with_active_runtime(|state| match state.handles.get(Handle(handle)) {
        Some(HandleEntry::RemoteProcess(pid)) => pid.0 == self_pid,
        Some(HandleEntry::ChildProcess(cid)) => state.process_manager.pid_for(cid) == Some(self_pid),
        _ => false,
    })
    .unwrap_or(false)
}

const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_PARTIAL_COPY: u32 = 0x8000_000D;

fn resolve_target_pid_and_parent(process_handle: u64) -> Option<(u32, u32)> {
    let self_pid = sys_getpid();
    if is_self_process_handle(process_handle) {
        let ppid = crate::win32::kernel32::with_active_runtime(|state| {
            state.process_manager.effective_parent_pid()
        })
        .unwrap_or(0);
        return Some((self_pid, ppid));
    }
    let remote = crate::win32::kernel32::with_active_runtime(|state| {
        match state.handles.get(Handle(process_handle)) {
            Some(HandleEntry::RemoteProcess(pid)) => Some(pid.0),
            Some(HandleEntry::ChildProcess(cid)) => state.process_manager.pid_for(cid),
            _ => None,
        }
    })
    .flatten()?;
    let ipc_root = crate::ipc::namespace::active_ipc_root();
    let rppid = crate::ipc::process_registry::lookup_live_process(&ipc_root, remote)
        .map_or(0, |r| r.ppid);
    Some((remote, rppid))
}

fn write_unicode_image_name(
    process_handle: u64,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
    nt_prefix: bool,
) -> u32 {
    let mut words: SmallVec<[u16; 256]> = SmallVec::new();
    if nt_prefix {
        for &b in br"\??\" {
            words.push(u16::from(b));
        }
    }
    if !is_self_process_handle(process_handle) {
        let Some((rpid, _)) = resolve_target_pid_and_parent(process_handle) else {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 0) };
            return STATUS_INVALID_HANDLE;
        };
        let ipc_root = crate::ipc::namespace::active_ipc_root();
        if let Some(rec) = crate::ipc::process_registry::lookup_live_process(&ipc_root, rpid)
            .or_else(|| {
                if rpid == 0x20 {
                    crate::ipc::process_registry::list_live_processes(&ipc_root)
                        .into_iter()
                        .find(|r| r.ppid == 0)
                } else {
                    None
                }
            })
            && let Ok(path_s) = core::str::from_utf8(&rec.windows_image_path)
        {
            words.extend_from_slice(&utf8_to_utf16le(path_s));
        } else if rpid == crate::runtime::process_manager::SYNTHETIC_PARENT_PID {
            let mut full = SmallVec::<[u8; 256]>::new();
            let got = crate::win32::kernel32::with_active_runtime(|state| {
                let parent = state.process_manager.compat_options().parent_process_str()?;
                full.extend_from_slice(br"C:\windows\system32\");
                full.extend_from_slice(parent.as_bytes());
                Some(())
            })
            .flatten()
            .is_some();
            if got && let Ok(s) = core::str::from_utf8(&full) {
                words.extend_from_slice(&utf8_to_utf16le(s));
            } else {
                words.extend_from_slice(&utf8_to_utf16le(r"C:\app.exe"));
            }
        } else {
            words.extend_from_slice(&utf8_to_utf16le(r"C:\app.exe"));
        }
    } else if let Some(img) = active_peb_image_path_utf16() {
        words.extend_from_slice(&img);
    } else {
        let fallback = utf8_to_utf16le(r"C:\app.exe");
        words.extend_from_slice(&fallback);
    }
    let str_bytes = words.len().saturating_mul(2);
    let hdr_bytes = core::mem::size_of::<UnicodeStringLayout>();
    let total = hdr_bytes.saturating_add(str_bytes).saturating_add(2);
    let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
    // SAFETY: `ret_len` null atau valid writable 4 byte.
    unsafe { write_ret_len(ret_len, total_u32) };
    if info_buf.is_null() || usize::try_from(info_len).unwrap_or(0) < total {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: `info_buf` writable sepanjang `info_len >= total`.
    unsafe {
        let dst_str = info_buf.add(hdr_bytes).cast::<u16>();
        for (i, &w) in words.iter().enumerate() {
            dst_str.add(i).write_unaligned(w);
        }
        dst_str.add(words.len()).write_unaligned(0);
        let len_u16 = u16::try_from(str_bytes).unwrap_or(u16::MAX);
        info_buf
            .cast::<UnicodeStringLayout>()
            .write_unaligned(UnicodeStringLayout {
                length: len_u16,
                maximum_length: len_u16.saturating_add(2),
                padding0: 0,
                buffer: u64::try_from(dst_str.addr()).unwrap_or(0),
            });
    }
    STATUS_SUCCESS
}

/// ntdll_nt_query_information_process_impl - Implementasi `NtQueryInformationProcess` (`0/7/26/27/30/31/34/36/43`).
pub(crate) extern "win64" fn ntdll_nt_query_information_process_impl(
    process_handle: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    let Some((target_pid, target_ppid)) = resolve_target_pid_and_parent(process_handle) else {
        // SAFETY: `ret_len` null atau valid writable 4 byte.
        unsafe { write_ret_len(ret_len, 0) };
        trace_named_call(
            "ntdll.dll",
            "NtQueryInformationProcess",
            u64::from(STATUS_INVALID_HANDLE),
        );
        return STATUS_INVALID_HANDLE;
    };
    let status = match info_class {
        // ProcessBasicInformation (0): 48 bytes
        0 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 48) };
            if info_buf.is_null() || info_len < 48 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                let peb = if is_self_process_handle(process_handle) {
                    active_peb_addr()
                } else {
                    0
                };
                // SAFETY: `info_buf` writable minimal 48 byte.
                unsafe {
                    core::ptr::write_bytes(info_buf, 0, 48);
                    info_buf.add(0x00).cast::<u32>().write_unaligned(259); // ExitStatus = STILL_ACTIVE
                    info_buf.add(0x08).cast::<u64>().write_unaligned(peb); // PebBaseAddress
                    info_buf.add(0x10).cast::<u64>().write_unaligned(0xFF); // AffinityMask
                    info_buf.add(0x18).cast::<i32>().write_unaligned(8); // BasePriority
                    info_buf.add(0x20).cast::<u64>().write_unaligned(u64::from(target_pid)); // UniqueProcessId
                    info_buf.add(0x28).cast::<u64>().write_unaligned(u64::from(target_ppid)); // InheritedFromUniqueProcessId
                }
                STATUS_SUCCESS
            }
        }
        // ProcessVmCounters (3): 88 or 96 bytes zeroed/minimal
        3 => {
            let needed = if info_len >= 96 { 96 } else { 88 };
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, needed) };
            if info_buf.is_null() || info_len < 88 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` writable minimal `needed` byte.
                unsafe { core::ptr::write_bytes(info_buf, 0, needed as usize) };
                STATUS_SUCCESS
            }
        }
        // ProcessDebugPort (7) & ProcessWow64Information (26): 8-byte zero
        7 | 26 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 8) };
            if info_buf.is_null() || info_len < 8 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 8`.
                unsafe { info_buf.cast::<u64>().write_unaligned(0) };
                STATUS_SUCCESS
            }
        }
        // ProcessDefaultHardErrorMode (12): 4-byte mode (0)
        12 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 4) };
            if info_buf.is_null() || info_len < 4 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 4`.
                unsafe { info_buf.cast::<u32>().write_unaligned(0) };
                STATUS_SUCCESS
            }
        }
        // ProcessSessionInformation (24): 4-byte session id = 1
        24 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 4) };
            if info_buf.is_null() || info_len < 4 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 4`.
                unsafe { info_buf.cast::<u32>().write_unaligned(1) };
                STATUS_SUCCESS
            }
        }
        // ProcessImageFileName (27): `\??\D:\...`
        27 => write_unicode_image_name(process_handle, info_buf, info_len, ret_len, true),
        // ProcessDebugObjectHandle (30) - selaras Wine `process.c:1420-1434,1675`:
        // validasi misalignment, `ret_len`, ukuran, tulis HANDLE 0 lalu `*ret_len = 8`.
        30 => {
            if info_len != 0 && (info_buf.addr() & 3) != 0 {
                0x8000_0002 // STATUS_DATATYPE_MISALIGNMENT
            } else if !ret_len.is_null() && ret_len.addr() >= 0x0000_8000_0000_0000 {
                0xC000_0005 // STATUS_ACCESS_VIOLATION
            } else if info_len != 8 {
                STATUS_INFO_LENGTH_MISMATCH
            } else if info_buf.is_null() {
                0xC000_0005 // STATUS_ACCESS_VIOLATION
            } else {
                // SAFETY: `info_buf` non-null dan `info_len == 8`; `ret_len` ditulis SETELAH `info_buf`
                // sesuai `wine-cachyos/dlls/ntdll/unix/process.c:1431,1675` (penting saat `ret_len == info_buf`).
                unsafe {
                    info_buf.cast::<u64>().write_unaligned(0);
                    write_ret_len(ret_len, 8);
                }
                STATUS_PORT_NOT_SET
            }
        }
        // ProcessDebugFlags (31): 1 (no debug inherit)
        31 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 4) };
            if info_buf.is_null() || info_len < 4 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 4`.
                unsafe { info_buf.cast::<u32>().write_unaligned(1) };
                STATUS_SUCCESS
            }
        }
        // ProcessExecuteFlags (34)
        34 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 4) };
            if info_buf.is_null() || info_len < 4 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 4`.
                unsafe { info_buf.cast::<u32>().write_unaligned(0x0D) };
                STATUS_SUCCESS
            }
        }
        // ProcessCookie (36)
        36 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 4) };
            if info_buf.is_null() || info_len < 4 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` non-null dan `info_len >= 4`.
                unsafe { info_buf.cast::<u32>().write_unaligned(0x5A3C_91E7) };
                STATUS_SUCCESS
            }
        }
        // ProcessImageFileNameWin32 (43): `D:\...`
        43 => write_unicode_image_name(process_handle, info_buf, info_len, ret_len, false),
        _ => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 0) };
            STATUS_INVALID_INFO_CLASS
        }
    };
    trace_named_call("ntdll.dll", "NtQueryInformationProcess", u64::from(status));
    status
}

/// ntdll_nt_read_virtual_memory - Membaca memori virtual proses sendiri (menolak PID remote dengan `STATUS_ACCESS_DENIED`).
pub(crate) extern "win64" fn ntdll_nt_read_virtual_memory(
    process_handle: u64,
    base_address: u64,
    buffer: *mut u8,
    number_of_bytes_to_read: u64,
    number_of_bytes_read: *mut u64,
) -> u32 {
    if !is_self_process_handle(process_handle) {
        return STATUS_ACCESS_DENIED;
    }
    if buffer.is_null() || base_address == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(len) = usize::try_from(number_of_bytes_to_read) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(src_addr) = usize::try_from(base_address) else {
        return STATUS_INVALID_PARAMETER;
    };
    if base_address.checked_add(number_of_bytes_to_read).is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        if !number_of_bytes_read.is_null() {
            // SAFETY: `number_of_bytes_read` non-null writable 8 byte.
            unsafe { number_of_bytes_read.write_unaligned(0) };
        }
        return STATUS_SUCCESS;
    }
    // SAFETY: Pemanggil menjamin `buffer` writable sepanjang `len` byte.
    let dst_slice = unsafe { core::slice::from_raw_parts_mut(buffer, len) };
    match crate::platform::syscall::sys_process_vm_readv_self(src_addr, dst_slice) {
        Ok(got) => {
            if !number_of_bytes_read.is_null() {
                // SAFETY: `number_of_bytes_read` non-null writable 8 byte.
                unsafe { number_of_bytes_read.write_unaligned(u64::try_from(got).unwrap_or(0)) };
            }
            if got == len {
                STATUS_SUCCESS
            } else {
                STATUS_PARTIAL_COPY
            }
        }
        Err(_) => {
            if !number_of_bytes_read.is_null() {
                // SAFETY: `number_of_bytes_read` non-null writable 8 byte.
                unsafe { number_of_bytes_read.write_unaligned(0) };
            }
            STATUS_PARTIAL_COPY
        }
    }
}

/// ntdll_nt_write_virtual_memory - Menulis memori virtual proses sendiri (menolak PID remote dengan `STATUS_ACCESS_DENIED`).
pub(crate) extern "win64" fn ntdll_nt_write_virtual_memory(
    process_handle: u64,
    base_address: u64,
    buffer: *const u8,
    number_of_bytes_to_write: u64,
    number_of_bytes_written: *mut u64,
) -> u32 {
    if !is_self_process_handle(process_handle) {
        return STATUS_ACCESS_DENIED;
    }
    if buffer.is_null() || base_address == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(len) = usize::try_from(number_of_bytes_to_write) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(dst_addr) = usize::try_from(base_address) else {
        return STATUS_INVALID_PARAMETER;
    };
    if base_address.checked_add(number_of_bytes_to_write).is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        if !number_of_bytes_written.is_null() {
            // SAFETY: `number_of_bytes_written` non-null writable 8 byte.
            unsafe { number_of_bytes_written.write_unaligned(0) };
        }
        return STATUS_SUCCESS;
    }
    // SAFETY: Pemanggil menjamin `buffer` readable sepanjang `len` byte.
    let src_slice = unsafe { core::slice::from_raw_parts(buffer, len) };
    match crate::platform::syscall::sys_process_vm_writev_self(dst_addr, src_slice) {
        Ok(put) => {
            if !number_of_bytes_written.is_null() {
                // SAFETY: `number_of_bytes_written` non-null writable 8 byte.
                unsafe { number_of_bytes_written.write_unaligned(u64::try_from(put).unwrap_or(0)) };
            }
            if put == len {
                STATUS_SUCCESS
            } else {
                STATUS_PARTIAL_COPY
            }
        }
        Err(_) => {
            if !number_of_bytes_written.is_null() {
                // SAFETY: `number_of_bytes_written` non-null writable 8 byte.
                unsafe { number_of_bytes_written.write_unaligned(0) };
            }
            STATUS_PARTIAL_COPY
        }
    }
}

/// ntdll_nt_raise_hard_error_impl - Mencatat pesan error `[HARDERR]` ke `stderr` lalu mengembalikan `STATUS_SUCCESS`.
pub(crate) extern "win64" fn ntdll_nt_raise_hard_error_impl(
    _error_status: u32,
    num_params: u32,
    unicode_mask: u32,
    params: *const u64,
    _response_option: u32,
    response_out: *mut u32,
) -> u32 {
    if !params.is_null() {
        let mut msg = SmallVec::<[u8; 256]>::new();
        msg.extend_from_slice(b"[HARDERR] ");
        let count = usize::try_from(num_params.min(4)).unwrap_or(0);
        for i in 0..count {
            if (unicode_mask & (1u32 << i)) == 0 {
                continue;
            }
            // SAFETY: `params` valid sebanyak `num_params` pointer `UNICODE_STRING`.
            let ustr_addr = unsafe { params.add(i).read_unaligned() };
            if ustr_addr == 0 {
                continue;
            }
            let uptr = core::ptr::with_exposed_provenance::<UnicodeStringLayout>(
                usize::try_from(ustr_addr).unwrap_or(0),
            );
            // SAFETY: Parameter bertanda bit `unicode_mask` menunjuk `UNICODE_STRING`.
            let ustr = unsafe { uptr.read_unaligned() };
            if ustr.buffer != 0 && ustr.length >= 2 {
                let words = usize::from(ustr.length) / 2;
                let wptr = core::ptr::with_exposed_provenance::<u16>(
                    usize::try_from(ustr.buffer).unwrap_or(0),
                );
                // SAFETY: `ustr.buffer` valid sepanjang `ustr.length` byte.
                let slice = unsafe { core::slice::from_raw_parts(wptr, words) };
                for &w in slice {
                    if let Ok(b) = u8::try_from(w) {
                        msg.push(b);
                    }
                }
                msg.push(b' ');
            }
        }
        msg.push(b'\n');
        let _ = sys_write(FileDescriptor::STANDARD_ERROR, &msg);
    }
    if !response_out.is_null() {
        // SAFETY: `response_out` non-null writable 4 byte.
        unsafe { response_out.write_unaligned(0) };
    }
    trace_named_call("ntdll.dll", "NtRaiseHardError", 0);
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use crate::runtime::thread::{ActiveProcessPebGuard, ProcessPeb};

    #[test]
    fn ntdll_query_info_process_supports_0_27_43_and_returns_invalid_info_class_for_unknown() {
        let peb = match ProcessPeb::allocate(0x1_4000_0000, 8) {
            Ok(p) => p,
            Err(err) => panic!("ProcessPeb alloc failed: {err:?}"),
        };
        let env = [0u16, 0u16];
        peb.populate_process_parameters(
            r"D:\Sample.exe",
            r#""D:\Sample.exe""#,
            r"D:\",
            r"D:\Sample.exe",
            &env,
            [0, 0, 0],
        );
        let _guard = ActiveProcessPebGuard::install(&peb);

        let mut buf = [0u8; 512];
        let mut ret: u32 = 0;

        // Class 0: ProcessBasicInformation
        assert_eq!(
            ntdll_nt_query_information_process_impl(u64::MAX, 0, buf.as_mut_ptr(), 48, &mut ret),
            STATUS_SUCCESS
        );
        assert_eq!(ret, 48);
        let peb_out = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let pid_out = u64::from_le_bytes([
            buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
        ]);
        assert_eq!(peb_out, peb.peb_addr());
        assert_eq!(pid_out, u64::from(sys_getpid()));

        // Class 27: \??\D:\Sample.exe
        assert_eq!(
            ntdll_nt_query_information_process_impl(u64::MAX, 27, buf.as_mut_ptr(), 512, &mut ret),
            STATUS_SUCCESS
        );
        // SAFETY: `buf` berisi `UnicodeStringLayout` hasil `NtQueryInformationProcess(27)`.
        let hdr27 = unsafe { buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
        // SAFETY: Buffer string berada di dalam `buf` selama panggilan test.
        let s27 = unsafe {
            let slice = core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u16>(usize::try_from(hdr27.buffer).unwrap_or(0)),
                usize::from(hdr27.length) / 2,
            );
            alloc::string::String::from_utf16_lossy(slice)
        };
        assert_eq!(s27, r"\??\D:\Sample.exe");

        // Class 43: D:\Sample.exe
        assert_eq!(
            ntdll_nt_query_information_process_impl(u64::MAX, 43, buf.as_mut_ptr(), 512, &mut ret),
            STATUS_SUCCESS
        );
        // SAFETY: `buf` berisi `UnicodeStringLayout` hasil `NtQueryInformationProcess(43)`.
        let hdr43 = unsafe { buf.as_ptr().cast::<UnicodeStringLayout>().read_unaligned() };
        // SAFETY: Buffer string berada di dalam `buf` selama panggilan test.
        let s43 = unsafe {
            let slice = core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u16>(usize::try_from(hdr43.buffer).unwrap_or(0)),
                usize::from(hdr43.length) / 2,
            );
            alloc::string::String::from_utf16_lossy(slice)
        };
        assert_eq!(s43, r"D:\Sample.exe");

        // Unknown class -> STATUS_INVALID_INFO_CLASS (0xC000_0003)
        assert_eq!(
            ntdll_nt_query_information_process_impl(u64::MAX, 999, buf.as_mut_ptr(), 512, &mut ret),
            STATUS_INVALID_INFO_CLASS
        );
    }

    #[test]
    fn ntdll_read_write_virtual_memory_succeeds_for_self_and_denies_remote() {
        let mut src = [0x11u8, 0x22, 0x33, 0x44];
        let mut dst = [0u8; 4];
        let mut transferred = 0u64;
        assert_eq!(
            ntdll_nt_read_virtual_memory(
                u64::MAX,
                u64::try_from(src.as_ptr().addr()).unwrap_or(0),
                dst.as_mut_ptr(),
                4,
                &mut transferred,
            ),
            STATUS_SUCCESS
        );
        assert_eq!(dst, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(transferred, 4);

        let payload = [0xAAu8, 0xBB, 0xCC, 0xDD];
        assert_eq!(
            ntdll_nt_write_virtual_memory(
                u64::MAX,
                u64::try_from(src.as_mut_ptr().addr()).unwrap_or(0),
                payload.as_ptr(),
                4,
                &mut transferred,
            ),
            STATUS_SUCCESS
        );
        assert_eq!(src, payload);

        // Remote handle denied
        assert_eq!(
            ntdll_nt_read_virtual_memory(0x1234, u64::try_from(src.as_ptr().addr()).unwrap_or(0), dst.as_mut_ptr(), 4, &mut transferred),
            STATUS_ACCESS_DENIED
        );
    }

    #[test]
    fn ntdll_read_write_vm_handles_unmapped_and_overflow_and_qip_rejects_invalid_handle() {
        let mut dst = [0u8; 8];
        let mut xfer = 99u64;
        assert_eq!(
            ntdll_nt_read_virtual_memory(u64::MAX, 0x1000, dst.as_mut_ptr(), 8, &mut xfer),
            0x8000_000D // STATUS_PARTIAL_COPY
        );
        assert_eq!(xfer, 0);
        assert_eq!(
            ntdll_nt_read_virtual_memory(u64::MAX, u64::MAX - 4, dst.as_mut_ptr(), 8, &mut xfer),
            STATUS_INVALID_PARAMETER
        );
        assert_eq!(
            ntdll_nt_write_virtual_memory(u64::MAX, 0x1000, dst.as_ptr(), 8, &mut xfer),
            0x8000_000D
        );
        let mut buf = [0u8; 128];
        let mut ret = 0u32;
        for cls in [0u32, 27, 43] {
            assert_eq!(
                ntdll_nt_query_information_process_impl(0xDEAD_BEEF, cls, buf.as_mut_ptr(), 128, &mut ret),
                0xC000_0008, // STATUS_INVALID_HANDLE
                "class {cls} must reject invalid process handle"
            );
        }
    }
}
