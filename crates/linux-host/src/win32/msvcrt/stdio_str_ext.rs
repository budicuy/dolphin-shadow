// Copyright (c) budicuy by dolphin developer 2026
//! Handler UCRT stdio tambahan, `_open`, `_assert`, `_beginthreadex`, `strerror_s`, dan `__sys_nerr`.

use core::sync::atomic::Ordering;
use portable_executable::VirtualAddress;
use smallvec::SmallVec;

use crate::platform::syscall::{
    FileDescriptor, O_APPEND, O_CLOEXEC, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
    SEEK_CUR, SEEK_SET, sys_lseek, sys_openat,
};
use crate::GuestThreadStart;
use crate::win32::kernel32::{trace_named_call, win64_create_thread, with_active_runtime};
use super::*;

static CRT_SYS_NERR_VAL: i32 = 43;
const CRT_O_WRONLY: i32 = 0x0001;
const CRT_O_RDWR: i32 = 0x0002;
const CRT_O_APPEND: i32 = 0x0008;
const CRT_O_CREAT: i32 = 0x0100;
const CRT_O_TRUNC: i32 = 0x0200;
const CRT_O_EXCL: i32 = 0x0400;

pub(crate) extern "win64" fn ucrt_fgets(buf: *mut u8, num: i32, stream: *mut CrtFile) -> *mut u8 {
    if buf.is_null() || num <= 0 || stream.is_null() {
        return core::ptr::null_mut();
    }
    let max_read = usize::try_from(num - 1).unwrap_or(0);
    let mut written = 0usize;
    while written < max_read {
        let ch = msvcrt_getc(stream);
        if ch < 0 {
            break;
        }
        let byte = u8::try_from(ch & 0xFF).unwrap_or(0);
        // SAFETY: `written < max_read < num`.
        unsafe { buf.add(written).write(byte) };
        written += 1;
        if byte == b'\n' {
            break;
        }
    }
    if written == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `written <= num - 1` sehingga null-terminator selalu dalam batas `buf`.
    unsafe { buf.add(written).write(0) };
    buf
}

pub(crate) extern "win64" fn ucrt_fgetwc(stream: *mut CrtFile) -> u16 {
    let ch = msvcrt_getwc(stream);
    if ch < 0 {
        u16::MAX
    } else {
        u16::try_from(ch & 0xFFFF).unwrap_or(u16::MAX)
    }
}

pub(crate) extern "win64" fn ucrt_ftelli64(stream: *mut CrtFile) -> i64 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EINVAL);
        return -1;
    };
    match sys_lseek(fd, 0, SEEK_CUR) {
        Ok(pos) => i64::try_from(pos).unwrap_or(-1),
        Err(_) => {
            set_crt_errno(CRT_EINVAL);
            -1
        }
    }
}

pub(crate) extern "win64" fn ucrt_open(filename: *const u8, oflag: i32, _pmode: i32) -> i32 {
    let Some(raw) = c_str_bytes(filename) else {
        set_crt_errno(CRT_EINVAL);
        return -1;
    };
    let Ok(win_path) = core::str::from_utf8(raw) else {
        set_crt_errno(CRT_EINVAL);
        return -1;
    };
    let want_create = (oflag & CRT_O_CREAT) != 0;
    let host_nul = with_active_runtime(|state| {
        let fs = state.module_loader.filesystem();
        if want_create {
            fs.resolve_path_for_create(win_path)
                .or_else(|_| fs.resolve_existing_path(win_path))
                .ok()
        } else {
            fs.resolve_existing_path(win_path).ok()
        }
    })
    .flatten();
    let mut nul_buf = SmallVec::<[u8; 256]>::new();
    match host_nul {
        Some(resolved) => nul_buf.extend_from_slice(&resolved),
        None => nul_buf.extend_from_slice(raw),
    }
    if nul_buf.last() != Some(&0) {
        nul_buf.push(0);
    }

    let mut linux_flags = O_CLOEXEC;
    if (oflag & CRT_O_RDWR) != 0 {
        linux_flags |= O_RDWR;
    } else if (oflag & CRT_O_WRONLY) != 0 {
        linux_flags |= O_WRONLY;
    } else {
        linux_flags |= O_RDONLY;
    }
    if (oflag & CRT_O_APPEND) != 0 {
        linux_flags |= O_APPEND;
    }
    if want_create {
        linux_flags |= O_CREAT;
    }
    if (oflag & CRT_O_TRUNC) != 0 {
        linux_flags |= O_TRUNC;
    }
    if (oflag & CRT_O_EXCL) != 0 {
        linux_flags |= O_EXCL;
    }
    let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &nul_buf, linux_flags, 0o644) else {
        set_crt_errno(CRT_ENOENT);
        return -1;
    };
    let crt_fd = super::ucrt::NEXT_CRT_FD.fetch_add(1, Ordering::Relaxed);
    if crt_fd < 3 {
        let _ = sys_close(fd);
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let mut guard = super::ucrt::CRT_OWNED_FDS.lock();
    guard.get_or_insert_with(SmallVec::new).push((crt_fd, fd));
    crt_fd
}

pub(crate) extern "win64" fn ucrt_rewind(stream: *mut CrtFile) {
    if let Some(fd) = lookup_open_crt_fd_any(stream) {
        let _ = sys_lseek(fd, 0, SEEK_SET);
        let _ = with_active_runtime(|state| {
            if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
                // SAFETY: `entry` dikelola eksklusif oleh `state.crt_files`.
                unsafe {
                    entry.as_mut().pushback = -1;
                    entry.as_mut().pushback_w = -1;
                }
            }
        });
    }
}

pub(crate) extern "win64" fn ucrt_setbuf(_stream: *mut CrtFile, _buf: *mut u8) {}

fn format_wide_bytes(fmt: &[u8], args: &[u64]) -> SmallVec<[u8; 256]> {
    // Pada UCRT `vfwprintf`: `%s` adalah `const wchar_t*`, sedangkan `%S` adalah `const char*`.
    let mut swapped = SmallVec::<[u8; 256]>::new();
    let mut i = 0usize;
    while i < fmt.len() {
        swapped.push(fmt[i]);
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            i += 1;
            if fmt[i] == b'%' {
                swapped.push(b'%');
                i += 1;
                continue;
            }
            while i < fmt.len() && fmt[i] == b'l' {
                swapped.push(fmt[i]);
                i += 1;
            }
            if i >= fmt.len() {
                break;
            }
            let spec = fmt[i];
            swapped.push(match spec {
                b's' => b'S',
                b'S' => b's',
                other => other,
            });
        }
        i += 1;
    }
    format_minimal_bytes(&swapped, args)
}

pub(crate) extern "win64" fn ucrt_stdio_common_vfwprintf(
    _options: u64,
    stream: *mut CrtFile,
    format: *const u16,
    _locale: *const u8,
    arg_list: *const u64,
) -> i32 {
    if format.is_null() {
        return -1;
    }
    let Some(fmt_utf8) = read_wide_c_str(format) else {
        return -1;
    };
    let needed = count_format_args(&fmt_utf8);
    let mut args = [0u64; 16];
    if !arg_list.is_null() {
        for (idx, dst) in args.iter_mut().take(needed).enumerate() {
            // SAFETY: Pemanggil Win64 menyediakan minimal `needed` argumen variadik 8-byte.
            *dst = unsafe { arg_list.add(idx).read() };
        }
    }
    let formatted = format_wide_bytes(&fmt_utf8, &args[..needed]);
    if let Some(fd) = lookup_open_crt_fd_any(stream) {
        let _ = write_all_fd(fd, &formatted);
    }
    i32::try_from(formatted.len()).unwrap_or(0)
}

pub(crate) extern "win64" fn ucrt_assert(
    message: *const u16,
    file: *const u16,
    line: u32,
) {
    if crate::debug::is_enabled() {
        let mut out = SmallVec::<[u8; 256]>::new();
        out.extend_from_slice(b"[CRT ASSERT] ");
        if let Some(f) = read_wide_c_str(file) {
            out.extend_from_slice(&f);
        }
        let mut num = [0u8; 16];
        let mut val = line;
        let mut pos = num.len();
        if val == 0 {
            pos -= 1;
            num[pos] = b'0';
        } else {
            while val > 0 && pos > 0 {
                pos -= 1;
                num[pos] = b'0' + u8::try_from(val % 10).unwrap_or(0);
                val /= 10;
            }
        }
        out.push(b':');
        out.extend_from_slice(&num[pos..]);
        if let Some(msg) = read_wide_c_str(message) {
            out.extend_from_slice(b": ");
            out.extend_from_slice(&msg);
        }
        out.push(b'\n');
        crate::debug::emit_bytes(&out);
    }
    trace_named_call("msvcrt.dll", "_assert", u64::from(line));
}

pub(crate) extern "win64" fn ucrt_beginthreadex(
    security: *mut u8,
    stack_size: u32,
    start_address: Option<GuestThreadStart>,
    arglist: *mut u8,
    initflag: u32,
    thrdaddr: *mut u32,
) -> u64 {
    let handle = win64_create_thread(
        security,
        u64::from(stack_size),
        start_address,
        arglist,
        initflag,
        thrdaddr,
    );
    trace_named_call("msvcrt.dll", "_beginthreadex", handle);
    handle
}

pub(crate) extern "win64" fn ucrt_strerror_s(buf: *mut u8, size_in_bytes: u64, errnum: i32) -> i32 {
    if buf.is_null() || size_in_bytes == 0 {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let msg_ptr = msvcrt_strerror(errnum);
    let msg = c_str_bytes(msg_ptr).unwrap_or(b"Unknown error");
    let cap = usize::try_from(size_in_bytes).unwrap_or(0);
    let copy_len = msg.len().min(cap.saturating_sub(1));
    // SAFETY: `buf` non-null dan writable minimal `cap` byte.
    unsafe {
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(msg.as_ptr(), buf, copy_len);
        }
        buf.add(copy_len).write(0);
    }
    0
}

pub(crate) extern "win64" fn ucrt_sys_nerr() -> *const i32 {
    core::ptr::addr_of!(CRT_SYS_NERR_VAL)
}

/// resolve_stdio_str_ext_symbol - Resolver 11 simbol stdio dan runtime UCRT.
pub(super) fn resolve_stdio_str_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "fgets" => (ucrt_fgets as *const ()).addr(),
        "fgetwc" => (ucrt_fgetwc as *const ()).addr(),
        "_ftelli64" => (ucrt_ftelli64 as *const ()).addr(),
        "_open" => (ucrt_open as *const ()).addr(),
        "rewind" => (ucrt_rewind as *const ()).addr(),
        "setbuf" => (ucrt_setbuf as *const ()).addr(),
        "__stdio_common_vfwprintf" => (ucrt_stdio_common_vfwprintf as *const ()).addr(),
        "_assert" => (ucrt_assert as *const ()).addr(),
        "_beginthreadex" => (ucrt_beginthreadex as *const ()).addr(),
        "strerror_s" => (ucrt_strerror_s as *const ()).addr(),
        "__sys_nerr" => (ucrt_sys_nerr as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
