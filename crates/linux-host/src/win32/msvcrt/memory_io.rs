// Copyright (c) budicuy by dolphin developer 2026
//! Alokator heap CRT (`malloc`/`calloc`/`realloc`/`free`), stdio `FILE*`, dan descriptor I/O.

use super::*;

pub(crate) extern "win64" fn msvcrt_malloc(size: u64) -> *mut u8 {
    let Ok(bytes) = usize::try_from(size) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_bytes(bytes, 16, false);
    trace_named_call(
        "msvcrt.dll",
        "malloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn msvcrt_calloc(count: u64, size: u64) -> *mut u8 {
    let Some(total_u64) = count.checked_mul(size) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let Ok(total) = usize::try_from(total_u64) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_bytes(total, 16, true);
    trace_named_call(
        "msvcrt.dll",
        "calloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn msvcrt_realloc(mem: *mut u8, size: u64) -> *mut u8 {
    let Ok(new_size) = usize::try_from(size) else {
        set_crt_errno(CRT_ENOMEM);
        return core::ptr::null_mut();
    };
    if mem.is_null() {
        let ptr = alloc_crt_bytes(new_size, 16, false);
        trace_named_call(
            "msvcrt.dll",
            "realloc",
            u64::try_from(ptr.addr()).unwrap_or(0),
        );
        return ptr;
    }
    if new_size == 0 {
        free_crt_bytes(mem);
        trace_named_call("msvcrt.dll", "realloc", 0);
        return core::ptr::null_mut();
    }
    // SAFETY: `mem` non-null dan berasal dari `malloc`/`calloc`/`realloc` (`active_heap_alloc`).
    let ptr = unsafe { crate::win32::kernel32::active_heap_realloc(mem, new_size, false) };
    if ptr.is_null() {
        set_crt_errno(CRT_ENOMEM);
    }
    trace_named_call(
        "msvcrt.dll",
        "realloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn msvcrt_free(mem: *mut u8) {
    free_crt_bytes(mem);
    trace_named_call("msvcrt.dll", "free", 0);
}

pub(crate) extern "win64" fn msvcrt_aligned_malloc(size: u64, alignment: u64) -> *mut u8 {
    let (Ok(bytes), Ok(align)) = (usize::try_from(size), usize::try_from(alignment)) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_bytes(bytes, align, false);
    trace_named_call(
        "msvcrt.dll",
        "_aligned_malloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn msvcrt_aligned_free(mem: *mut u8) {
    free_crt_bytes(mem);
    trace_named_call("msvcrt.dll", "_aligned_free", 0);
}

pub(crate) extern "win64" fn msvcrt_fopen(path: *const u8, mode: *const u8) -> *mut CrtFile {
    let (Some(path_str), Some(mode_str)) = (read_c_str(path), read_c_str(mode)) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let stream = open_crt_stream(path_str, mode_str);
    trace_named_call(
        "msvcrt.dll",
        "fopen",
        u64::try_from(stream.addr()).unwrap_or(0),
    );
    stream
}

pub(crate) extern "win64" fn msvcrt_wfopen(path: *const u16, mode: *const u16) -> *mut CrtFile {
    let (Some(path_bytes), Some(mode_bytes)) = (read_wide_c_str(path), read_wide_c_str(mode)) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let (Ok(path_str), Ok(mode_str)) = (
        core::str::from_utf8(&path_bytes),
        core::str::from_utf8(&mode_bytes),
    ) else {
        set_crt_errno(CRT_EINVAL);
        return core::ptr::null_mut();
    };
    let stream = open_crt_stream(path_str, mode_str);
    trace_named_call(
        "msvcrt.dll",
        "_wfopen",
        u64::try_from(stream.addr()).unwrap_or(0),
    );
    stream
}

pub(crate) extern "win64" fn msvcrt_fread(
    buffer: *mut u8,
    elem_size: u64,
    elem_count: u64,
    stream: *mut CrtFile,
) -> u64 {
    if buffer.is_null() || elem_size == 0 || elem_count == 0 {
        return 0;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return 0;
    };
    let Some(total_u64) = elem_size.checked_mul(elem_count) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    let Ok(total) = usize::try_from(total_u64) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    // SAFETY: Pemanggil Win64 menjamin `buffer` writable sepanjang `total` byte.
    let slice = unsafe { core::slice::from_raw_parts_mut(buffer, total) };
    let mut read_total = 0usize;
    let pushed = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if file.pushback >= 0 {
            let b = file.pushback;
            file.pushback = -1;
            Some(b)
        } else {
            None
        }
    })
    .flatten();
    if let Some(b) = pushed {
        slice[0] = u8::try_from(b & 0xFF).unwrap_or(0);
        read_total = 1;
    }
    while read_total < total {
        match sys_read(fd, &mut slice[read_total..]) {
            Ok(0) => {
                crt_file_set_flag(stream, CRT_FLAG_EOF);
                break;
            }
            Ok(n) => read_total = read_total.saturating_add(n),
            Err(err) => {
                crt_file_set_flag(stream, CRT_FLAG_ERR);
                set_crt_errno(err.0);
                break;
            }
        }
    }
    let items = u64::try_from(read_total).unwrap_or(0) / elem_size;
    trace_named_call("msvcrt.dll", "fread", items);
    items
}

pub(crate) extern "win64" fn msvcrt_fwrite(
    buffer: *const u8,
    elem_size: u64,
    elem_count: u64,
    stream: *mut CrtFile,
) -> u64 {
    if buffer.is_null() || elem_size == 0 || elem_count == 0 {
        return 0;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return 0;
    };
    let Some(total_u64) = elem_size.checked_mul(elem_count) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    let Ok(total) = usize::try_from(total_u64) else {
        set_crt_errno(CRT_EINVAL);
        return 0;
    };
    // SAFETY: Pemanggil Win64 menjamin `buffer` readable sepanjang `total` byte.
    let slice = unsafe { core::slice::from_raw_parts(buffer, total) };
    let mut written_total = 0usize;
    while written_total < total {
        match sys_write(fd, &slice[written_total..]) {
            Ok(0) => break,
            Ok(n) => written_total = written_total.saturating_add(n),
            Err(err) => {
                crt_file_set_flag(stream, CRT_FLAG_ERR);
                set_crt_errno(err.0);
                break;
            }
        }
    }
    let items = u64::try_from(written_total).unwrap_or(0) / elem_size;
    trace_named_call("msvcrt.dll", "fwrite", items);
    items
}

pub(crate) extern "win64" fn msvcrt_fflush(stream: *mut CrtFile) -> i32 {
    if stream.is_null() {
        trace_named_call("msvcrt.dll", "fflush", 0);
        return 0;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    if is_standard_iob(stream).is_some() {
        trace_named_call("msvcrt.dll", "fflush", 0);
        return 0;
    }
    let rc = if sys_fsync(fd).is_ok() {
        0
    } else {
        set_crt_errno(CRT_EINVAL);
        -1
    };
    trace_named_call(
        "msvcrt.dll",
        "fflush",
        u64::from_ne_bytes(i64::from(rc).to_ne_bytes()),
    );
    rc
}

pub(crate) extern "win64" fn msvcrt_fclose(stream: *mut CrtFile) -> i32 {
    if stream.is_null() {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let closed_fd = with_active_runtime(|state| {
        let entry = state
            .crt_files
            .iter_mut()
            .find(|ptr| ptr.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki dan dikelola oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if !file.open {
            return None;
        }
        file.open = false;
        Some(file.fd)
    })
    .flatten();
    let Some(fd) = closed_fd else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let rc = if sys_close(fd).is_ok() { 0 } else { -1 };
    trace_named_call(
        "msvcrt.dll",
        "fclose",
        u64::from_ne_bytes(i64::from(rc).to_ne_bytes()),
    );
    rc
}

pub(crate) extern "win64" fn msvcrt_fstat64(fd_raw: i32, out: *mut MsvcrtStat64) -> i32 {
    if out.is_null() || fd_raw < 0 {
        set_crt_errno(CRT_EBADF);
        return -1;
    }
    let fd = FileDescriptor::from_raw(fd_raw);
    let size_u64 = match sys_fstat_size(fd) {
        Ok(sz) => sz,
        Err(err) => {
            set_crt_errno(err.0);
            return -1;
        }
    };
    let Ok(size_i64) = i64::try_from(size_u64) else {
        set_crt_errno(CRT_EINVAL);
        return -1;
    };
    // SAFETY: Pemanggil menjamin `out` valid dan writable sepanjang 56 byte.
    unsafe {
        out.write(MsvcrtStat64 {
            st_mode: S_IFREG,
            st_size: size_i64,
            ..MsvcrtStat64::default()
        });
    }
    trace_named_call("msvcrt.dll", "_fstat64", 0);
    0
}

pub(crate) extern "win64" fn msvcrt_initterm(start: *const u64, end: *const u64) {
    if start.is_null() || end.is_null() || start.addr() >= end.addr() {
        trace_named_call("msvcrt.dll", "_initterm", 0);
        return;
    }
    let mut cursor = start;
    while cursor.addr() < end.addr() {
        // SAFETY: Array pointer fungsi CRT dijamin valid antara `start` dan `end`.
        let fn_va = unsafe { cursor.read() };
        if fn_va != 0 {
            let addr = usize::try_from(fn_va).unwrap_or(0);
            if addr != 0 {
                let ptr = core::ptr::with_exposed_provenance::<()>(addr);
                // SAFETY: Setiap entri non-null di `.CRT$XCU` adalah initializer `extern "win64" fn()`.
                let func: extern "win64" fn() = unsafe { core::mem::transmute(ptr) };
                func();
            }
        }
        // SAFETY: Maju satu slot `u64` (8 byte) menuju `end`.
        cursor = unsafe { cursor.add(1) };
    }
    trace_named_call("msvcrt.dll", "_initterm", 0);
}

pub(crate) extern "win64" fn msvcrt_lock(_lock_id: i32) {
    trace_named_call("msvcrt.dll", "_lock", 0);
}

pub(crate) extern "win64" fn msvcrt_unlock(_lock_id: i32) {
    trace_named_call("msvcrt.dll", "_unlock", 0);
}

pub(crate) extern "win64" fn msvcrt_errno() -> *mut i32 {
    CRT_ERRNO.as_ptr()
}

pub(super) fn compare_wcsicmp(left: *const u16, right: *const u16) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    let mut index = 0usize;
    loop {
        // SAFETY: Kedua string UTF-16LE diakhiri `0u16`.
        let (a, b) = unsafe { (left.add(index).read(), right.add(index).read()) };
        let la = if (0x0041..=0x005A).contains(&a) {
            a + 0x20
        } else {
            a
        };
        let lb = if (0x0041..=0x005A).contains(&b) {
            b + 0x20
        } else {
            b
        };
        if la != lb || a == 0 || b == 0 {
            return i32::from(la) - i32::from(lb);
        }
        index = index.saturating_add(1);
    }
}

pub(crate) extern "win64" fn msvcrt_wcsicmp(left: *const u16, right: *const u16) -> i32 {
    let result = compare_wcsicmp(left, right);
    trace_named_call(
        "msvcrt.dll",
        "_wcsicmp",
        u64::from_ne_bytes(i64::from(result).to_ne_bytes()),
    );
    result
}

pub(crate) extern "win64" fn msvcrt_abort() -> ! {
    trace_named_call("msvcrt.dll", "abort", 134);
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!("[ABORT pid={pid}] msvcrt!abort() (134)\n"),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, &msg);
        // SAFETY: Membaca `ThreadContext` thread aktif hanya untuk dump diagnostik sebelum `exit_group`.
        if let Some(ctx) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
        {
            // SAFETY: Eksklusif pada thread yang sedang abort.
            unsafe { (*ctx).dump_call_ring_to_stderr() };
        }
    }
    crate::platform::syscall::sys_exit_group(134)
}

/// # Safety
/// `stream` tidak boleh null dan tidak boleh digunakan bersamaan dari luar kontrak CRT.
pub(super) fn is_standard_iob(stream: *mut CrtFile) -> Option<usize> {
    let base = core::ptr::addr_of!(STANDARD_IOB).addr();
    let target = stream.addr();
    let stride = core::mem::size_of::<CrtFile>();
    let delta = target.checked_sub(base)?;
    if delta.is_multiple_of(stride) {
        let idx = delta / stride;
        if idx < 3 {
            return Some(idx);
        }
    }
    None
}

pub(super) fn alloc_crt_file_for_fd(fd: FileDescriptor) -> *mut CrtFile {
    with_active_runtime(|state| {
        let layout = Layout::new::<CrtFile>();
        // SAFETY: `MmapAllocator` mengembalikan blok valid untuk `Layout::new::<CrtFile>()`.
        let raw = unsafe { state.allocator.alloc(layout) };
        let nn = NonNull::new(raw)?;
        let typed = nn.cast::<CrtFile>();
        // SAFETY: `typed` unik dan berukuran tepat `size_of::<CrtFile>()`.
        unsafe {
            typed.as_ptr().write(CrtFile {
                fd,
                open: true,
                pushback: -1,
                pushback_w: -1,
                buf_ptr: core::ptr::null_mut(),
                buf_base: core::ptr::null_mut(),
                buf_cnt: 0,
                reserved: [0; 12],
            });
        }
        state.crt_files.push(typed);
        Some(typed.as_ptr())
    })
    .flatten()
    .unwrap_or(core::ptr::null_mut())
}

pub(crate) fn lookup_open_crt_fd_any(stream: *mut CrtFile) -> Option<FileDescriptor> {
    if let Some(idx) = is_standard_iob(stream) {
        return match idx {
            0 => Some(FileDescriptor::STANDARD_INPUT),
            1 => Some(FileDescriptor::STANDARD_OUTPUT),
            _ => Some(FileDescriptor::STANDARD_ERROR),
        };
    }
    lookup_open_crt_fd(stream)
}

pub(crate) extern "win64" fn msvcrt_lc_codepage_func() -> u32 {
    trace_named_call("msvcrt.dll", "___lc_codepage_func", 65001);
    65001
}

pub(crate) extern "win64" fn msvcrt_mb_cur_max_func() -> i32 {
    trace_named_call("msvcrt.dll", "___mb_cur_max_func", 4);
    4
}

pub(crate) extern "win64" fn msvcrt_iob_func() -> *mut CrtFile {
    let ptr = core::ptr::addr_of_mut!(STANDARD_IOB).cast::<CrtFile>();
    trace_named_call(
        "msvcrt.dll",
        "__iob_func",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn msvcrt_setusermatherr(_handler: *const u8) {
    trace_named_call("msvcrt.dll", "__setusermatherr", 0);
}

pub(crate) extern "win64" fn msvcrt_amsg_exit(code: i32) -> ! {
    trace_named_call(
        "msvcrt.dll",
        "_amsg_exit",
        u64::from_ne_bytes(i64::from(code).to_ne_bytes()),
    );
    if crate::win32::kernel32::is_loader_trace_enabled() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut msg = SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!("[ABORT pid={pid}] msvcrt!_amsg_exit({code})\n"),
        );
        let _ = crate::platform::syscall::sys_write(crate::platform::syscall::FileDescriptor::STANDARD_ERROR, &msg);
        // SAFETY: Membaca `ThreadContext` thread aktif hanya untuk dump diagnostik sebelum `exit_group`.
        if let Some(ctx) = unsafe { crate::runtime::thread::ThreadContext::current_thread_context() }
        {
            // SAFETY: Eksklusif pada thread yang sedang abort.
            unsafe { (*ctx).dump_call_ring_to_stderr() };
        }
    }
    crate::platform::syscall::sys_exit_group(if code == 0 { 3 } else { code })
}

pub(crate) extern "win64" fn msvcrt_fdopen(fd_raw: i32, _mode: *const u8) -> *mut CrtFile {
    let Some(real_fd) = super::ucrt::resolve_crt_fd(fd_raw) else {
        set_crt_errno(CRT_EBADF);
        return core::ptr::null_mut();
    };
    let ptr = alloc_crt_file_for_fd(real_fd);
    trace_named_call(
        "msvcrt.dll",
        "_fdopen",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn msvcrt_filelengthi64(fd_raw: i32) -> i64 {
    let Some(real_fd) = super::ucrt::resolve_crt_fd(fd_raw) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let result = match sys_fstat_size(real_fd) {
        Ok(sz) => i64::try_from(sz).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_filelengthi64",
        u64::from_ne_bytes(result.to_ne_bytes()),
    );
    result
}

pub(crate) extern "win64" fn msvcrt_fileno(stream: *mut CrtFile) -> i32 {
    if stream.is_null() {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let fd_val = lookup_open_crt_fd_any(stream)
        .map(FileDescriptor::as_raw)
        .unwrap_or(-1);
    if fd_val < 0 {
        set_crt_errno(CRT_EBADF);
    }
    trace_named_call(
        "msvcrt.dll",
        "_fileno",
        u64::from_ne_bytes(i64::from(fd_val).to_ne_bytes()),
    );
    fd_val
}

pub(crate) extern "win64" fn msvcrt_get_osfhandle(fd_raw: i32) -> i64 {
    let val = match super::ucrt::resolve_crt_fd(fd_raw) {
        Some(real_fd) => i64::from(real_fd.as_raw()),
        None => {
            set_crt_errno(CRT_EBADF);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_get_osfhandle",
        u64::from_ne_bytes(val.to_ne_bytes()),
    );
    val
}

pub(crate) extern "win64" fn msvcrt_lseeki64(fd_raw: i32, offset: i64, origin: i32) -> i64 {
    let Some(real_fd) = super::ucrt::resolve_crt_fd(fd_raw) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let whence = match origin {
        0 => SEEK_SET,
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => {
            set_crt_errno(CRT_EINVAL);
            return -1;
        }
    };
    let pos = match sys_lseek(real_fd, offset, whence) {
        Ok(p) => i64::try_from(p).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_lseeki64",
        u64::from_ne_bytes(pos.to_ne_bytes()),
    );
    pos
}

pub(crate) extern "win64" fn msvcrt_read(fd_raw: i32, buf: *mut u8, count: u32) -> i32 {
    if buf.is_null() && count > 0 {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let Some(real_fd) = super::ucrt::resolve_crt_fd(fd_raw) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    if count == 0 {
        return 0;
    }
    let Ok(len) = usize::try_from(count) else {
        return -1;
    };
    // SAFETY: Pemanggil Win64 menjamin `buf` writable sepanjang `count` byte.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let res = match sys_read(real_fd, slice) {
        Ok(n) => i32::try_from(n).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_read",
        u64::from_ne_bytes(i64::from(res).to_ne_bytes()),
    );
    res
}

pub(crate) extern "win64" fn msvcrt_write(fd_raw: i32, buf: *const u8, count: u32) -> i32 {
    if buf.is_null() && count > 0 {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let Some(real_fd) = super::ucrt::resolve_crt_fd(fd_raw) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    if count == 0 {
        return 0;
    }
    let Ok(len) = usize::try_from(count) else {
        return -1;
    };
    // SAFETY: Pemanggil Win64 menjamin `buf` readable sepanjang `count` byte.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    let res = match sys_write(real_fd, slice) {
        Ok(n) => i32::try_from(n).unwrap_or(-1),
        Err(err) => {
            set_crt_errno(err.0);
            -1
        }
    };
    trace_named_call(
        "msvcrt.dll",
        "_write",
        u64::from_ne_bytes(i64::from(res).to_ne_bytes()),
    );
    res
}

pub(crate) extern "win64" fn msvcrt_wfopen_s(
    out_file: *mut *mut CrtFile,
    path: *const u16,
    mode: *const u16,
) -> i32 {
    if out_file.is_null() || path.is_null() || mode.is_null() {
        set_crt_errno(CRT_EINVAL);
        return CRT_EINVAL;
    }
    let opened = msvcrt_wfopen(path, mode);
    // SAFETY: `out_file` sudah dicek non-null.
    unsafe { out_file.write(opened) };
    if opened.is_null() { CRT_ENOENT } else { 0 }
}

pub(crate) fn c_str_bytes<'a>(ptr: *const u8) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Pemanggil Win64 menjamin C-string null-terminated.
    while unsafe { ptr.add(len).read() } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: Rentang `len` byte valid dan immutable.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

pub(crate) extern "win64" fn msvcrt_fputc(ch: i32, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let byte = [u8::try_from(ch & 0xFF).unwrap_or(0)];
    let rc = match sys_write(fd, &byte) {
        Ok(1) => i32::from(byte[0]),
        _ => -1,
    };
    trace_named_call(
        "msvcrt.dll",
        "fputc",
        u64::from_ne_bytes(i64::from(rc).to_ne_bytes()),
    );
    rc
}

pub(crate) extern "win64" fn msvcrt_putc(ch: i32, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let byte = [u8::try_from(ch & 0xFF).unwrap_or(0)];
    match sys_write(fd, &byte) {
        Ok(1) => i32::from(byte[0]),
        _ => -1,
    }
}

pub(crate) extern "win64" fn msvcrt_fputs(text: *const u8, stream: *mut CrtFile) -> i32 {
    let Some(bytes) = c_str_bytes(text) else {
        return -1;
    };
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let mut off = 0usize;
    while off < bytes.len() {
        match sys_write(fd, &bytes[off..]) {
            Ok(0) | Err(_) => return -1,
            Ok(n) => off = off.saturating_add(n),
        }
    }
    0
}

pub(crate) extern "win64" fn msvcrt_fputwc(ch: u16, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let units = [ch];
    let utf8 = utf16le_to_utf8(&units);
    if sys_write(fd, &utf8).is_ok() {
        i32::from(ch)
    } else {
        -1
    }
}

pub(crate) extern "win64" fn msvcrt_putwc(ch: u16, stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let utf8 = utf16le_to_utf8(&[ch]);
    if sys_write(fd, &utf8).is_ok() {
        i32::from(ch)
    } else {
        -1
    }
}

pub(crate) extern "win64" fn msvcrt_fseek(stream: *mut CrtFile, offset: i32, origin: i32) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let whence = match origin {
        0 => SEEK_SET,
        1 => SEEK_CUR,
        2 => SEEK_END,
        _ => {
            set_crt_errno(CRT_EINVAL);
            return -1;
        }
    };
    let clear_pushback = with_active_runtime(|state| {
        if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
            // SAFETY: `entry` dimiliki oleh `state.crt_files`.
            unsafe {
                let f = entry.as_mut();
                f.pushback = -1;
                f.pushback_w = -1;
                f.reserved[0] &= !CRT_FLAG_EOF;
            }
        }
    });
    let _ = clear_pushback;
    if sys_lseek(fd, i64::from(offset), whence).is_ok() {
        0
    } else {
        -1
    }
}

pub(crate) extern "win64" fn msvcrt_ftell(stream: *mut CrtFile) -> i32 {
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    let pos = match sys_lseek(fd, 0, SEEK_CUR) {
        Ok(p) => i32::try_from(p).unwrap_or(-1),
        Err(_) => -1,
    };
    trace_named_call(
        "msvcrt.dll",
        "ftell",
        u64::from_ne_bytes(i64::from(pos).to_ne_bytes()),
    );
    pos
}

pub(crate) extern "win64" fn msvcrt_fgetpos(stream: *mut CrtFile, pos_out: *mut i64) -> i32 {
    if pos_out.is_null() {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    match sys_lseek(fd, 0, SEEK_CUR) {
        Ok(p) => {
            // SAFETY: `pos_out` non-null dan writable 8 byte.
            unsafe { pos_out.write(i64::try_from(p).unwrap_or(0)) };
            0
        }
        Err(_) => -1,
    }
}

pub(crate) extern "win64" fn msvcrt_fsetpos(stream: *mut CrtFile, pos_in: *const i64) -> i32 {
    if pos_in.is_null() {
        set_crt_errno(CRT_EINVAL);
        return -1;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        set_crt_errno(CRT_EBADF);
        return -1;
    };
    // SAFETY: `pos_in` non-null dan readable 8 byte.
    let target = unsafe { pos_in.read() };
    let _ = with_active_runtime(|state| {
        if let Some(entry) = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream) {
            // SAFETY: `entry` dimiliki oleh `state.crt_files`.
            unsafe {
                let f = entry.as_mut();
                f.pushback = -1;
                f.pushback_w = -1;
                f.reserved[0] &= !CRT_FLAG_EOF;
            }
        }
    });
    if sys_lseek(fd, target, SEEK_SET).is_ok() {
        0
    } else {
        -1
    }
}

pub(crate) extern "win64" fn msvcrt_getc(stream: *mut CrtFile) -> i32 {
    let state_info = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if !file.open {
            return Some((false, -1, false));
        }
        if file.pushback >= 0 {
            let b = file.pushback;
            file.pushback = -1;
            return Some((true, b, false));
        }
        let is_eof = (file.reserved[0] & CRT_FLAG_EOF) != 0;
        Some((true, -1, is_eof))
    })
    .flatten();
    if let Some((true, b, _)) = state_info
        && b >= 0
    {
        return b;
    }
    if let Some((_, _, true)) = state_info {
        return -1;
    }
    let Some(fd) = lookup_open_crt_fd_any(stream) else {
        return -1;
    };
    let mut byte = [0u8; 1];
    match sys_read(fd, &mut byte) {
        Ok(1) => i32::from(byte[0]),
        Ok(0) => {
            crt_file_set_flag(stream, CRT_FLAG_EOF);
            -1
        }
        _ => {
            crt_file_set_flag(stream, CRT_FLAG_ERR);
            -1
        }
    }
}

pub(crate) extern "win64" fn msvcrt_getwc(stream: *mut CrtFile) -> i32 {
    let pushed = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        let file = unsafe { entry.as_mut() };
        if file.pushback_w >= 0 {
            let w = file.pushback_w;
            file.pushback_w = -1;
            Some(w)
        } else {
            None
        }
    })
    .flatten();
    if let Some(w) = pushed {
        return w;
    }
    msvcrt_getc(stream)
}

pub(crate) extern "win64" fn msvcrt_ungetc(ch: i32, stream: *mut CrtFile) -> i32 {
    if ch < 0 || stream.is_null() {
        return -1;
    }
    let byte = ch & 0xFF;
    let stored = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        unsafe {
            let f = entry.as_mut();
            f.pushback = byte;
            f.reserved[0] &= !CRT_FLAG_EOF;
        }
        Some(byte)
    })
    .flatten();
    stored.unwrap_or(-1)
}

pub(crate) extern "win64" fn msvcrt_ungetwc(ch: i32, stream: *mut CrtFile) -> i32 {
    if ch < 0 || stream.is_null() {
        return -1;
    }
    let val = ch & 0xFFFF;
    let stored = with_active_runtime(|state| {
        let entry = state.crt_files.iter_mut().find(|p| p.as_ptr() == stream)?;
        // SAFETY: `entry` dimiliki oleh `state.crt_files`.
        unsafe {
            let f = entry.as_mut();
            f.pushback_w = val;
            f.reserved[0] &= !CRT_FLAG_EOF;
        }
        Some(val)
    })
    .flatten();
    stored.unwrap_or(-1)
}

pub(crate) extern "win64" fn msvcrt_setvbuf(
    _stream: *mut CrtFile,
    _buf: *mut u8,
    _mode: i32,
    _size: u64,
) -> i32 {
    0
}

pub(super) fn write_all_fd(fd: FileDescriptor, bytes: &[u8]) -> bool {
    let mut off = 0usize;
    while off < bytes.len() {
        match sys_write(fd, &bytes[off..]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => off = off.saturating_add(n),
        }
    }
    true
}

