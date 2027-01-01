// Copyright (c) budicuy by dolphin developer 2026
//! `CreateFileMapping*`, `OpenFileMapping*`, `MapViewOfFile`, `UnmapViewOfFile`, dan manajemen SHM.


use core::sync::atomic::Ordering;
use smallvec::SmallVec;
use windows_runtime::core::nt_types::{FileDescriptorRaw, Handle};

use super::*;
use crate::platform::syscall::{
    Errno, FileDescriptor, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MFD_CLOEXEC, O_CLOEXEC,
    O_CREAT, O_DIRECTORY, O_EXCL, O_PATH, O_RDONLY, O_RDWR, PROT_EXEC, PROT_NONE, PROT_READ,
    PROT_WRITE, sys_close, sys_fstat_size, sys_ftruncate, sys_getpid, sys_memfd_create, sys_mmap,
    sys_munmap, sys_openat, sys_pipe2,
};

const VIEW_ALLOC_GRANULARITY: usize = 0x10000;
const ERROR_INVALID_ADDRESS: u32 = 487;

fn mmap_aligned_64k(
    len: core::num::NonZeroUsize,
    prot: i32,
    flags: i32,
    fd_opt: Option<FileDescriptor>,
    off: i64,
) -> Option<core::ptr::NonNull<u8>> {
    let view_len = len.get();
    let reserve_len = core::num::NonZeroUsize::new(view_len.checked_add(VIEW_ALLOC_GRANULARITY)?)?;
    let reserve = sys_mmap(
        None,
        reserve_len,
        PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    )
    .ok()?;
    let reserve_addr = reserve.as_ptr().addr();
    let aligned_addr = (reserve_addr.checked_add(VIEW_ALLOC_GRANULARITY - 1)?)
        & !(VIEW_ALLOC_GRANULARITY - 1);
    let lead = aligned_addr - reserve_addr;
    let tail_addr = aligned_addr.checked_add(view_len)?;
    let reserve_end = reserve_addr.checked_add(reserve_len.get())?;
    let tail = reserve_end - tail_addr;

    let mapped = sys_mmap(
        Some(portable_executable::VirtualAddress::new(
            u64::try_from(aligned_addr).ok()?,
        )),
        len,
        prot,
        flags | MAP_FIXED,
        fd_opt,
        off,
    );
    let Ok(ptr) = mapped else {
        let _ = sys_munmap(reserve, reserve_len);
        return None;
    };
    if let Some(lead_len) = core::num::NonZeroUsize::new(lead) {
        let _ = sys_munmap(reserve, lead_len);
    }
    if let Some(tail_len) = core::num::NonZeroUsize::new(tail)
        && let Some(tail_ptr) =
            core::ptr::NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(tail_addr))
    {
        let _ = sys_munmap(tail_ptr, tail_len);
    }
    Some(ptr)
}

pub(super) fn resolve_shm_dir_nul() -> SmallVec<[u8; 256]> {
    let mut root = crate::ipc::namespace::active_ipc_root();
    if root.is_empty() {
        root.extend_from_slice(b"/tmp/win64-ipc-");
        let mut digits = [0u8; 12];
        let mut n = sys_getpid();
        let mut pos = 0usize;
        if n == 0 {
            digits[0] = b'0';
            pos = 1;
        } else {
            while n > 0 {
                let d = (n % 10) as u8;
                digits[pos] = b'0'.saturating_add(d);
                n /= 10;
                pos += 1;
            }
        }
        while pos > 0 {
            pos -= 1;
            root.push(digits[pos]);
        }
    }
    let _ = crate::ipc::namespace::ensure_ipc_subdirs(&root);
    root.extend_from_slice(b"/shm\0");
    root
}

pub(super) fn wait_for_nonzero_shm_size(fd: FileDescriptor) -> u64 {
    for _ in 0..50u32 {
        let cur = sys_fstat_size(fd).unwrap_or(0);
        if cur > 0 {
            return cur;
        }
        let _ = crate::platform::syscall::sys_poll(&mut [], 1);
    }
    0
}

pub(super) fn is_writable_page_protect(protect: u32) -> bool {
    let base = protect & 0xFF;
    matches!(base, 0x04 | 0x08 | 0x40 | 0x80)
}

pub(super) fn create_file_mapping_inner(
    file_handle: u64,
    size: u64,
    name_utf8: Option<&str>,
    inheritable: bool,
    writable: bool,
) -> u64 {
    let (fd_opt, effective_size, already_exists) =
        if file_handle == INVALID_HANDLE_VALUE || file_handle == 0 {
            if let Some(name) = name_utf8.filter(|s| !s.is_empty()) {
                let shm_dir = resolve_shm_dir_nul();
                let Ok(dir_fd) = sys_openat(
                    FileDescriptor::AT_FDCWD,
                    &shm_dir,
                    O_DIRECTORY | O_PATH | O_CLOEXEC,
                    0,
                ) else {
                    set_current_last_error(ERROR_FILE_NOT_FOUND);
                    return 0;
                };
                let shm_file = crate::ipc::namespace::format_shm_filename(name);
                let open_res = sys_openat(
                    dir_fd,
                    &shm_file,
                    O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
                    0o600,
                );
                let (fd, exists) = match open_res {
                    Ok(fd) => (fd, false),
                    Err(Errno::EEXIST) => match sys_openat(dir_fd, &shm_file, O_RDWR | O_CLOEXEC, 0)
                    {
                        Ok(fd) => (fd, true),
                        Err(_) => {
                            let _ = sys_close(dir_fd);
                            set_current_last_error(ERROR_FILE_NOT_FOUND);
                            return 0;
                        }
                    },
                    Err(_) => {
                        let _ = sys_close(dir_fd);
                        set_current_last_error(ERROR_FILE_NOT_FOUND);
                        return 0;
                    }
                };
                let _ = sys_close(dir_fd);
                let eff = if exists {
                    let cur = wait_for_nonzero_shm_size(fd);
                    let chosen = if cur > 0 { cur } else { size };
                    usize::try_from(chosen).unwrap_or(0)
                } else {
                    if size == 0 {
                        let _ = sys_close(fd);
                        set_current_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    }
                    let Ok(size_i64) = i64::try_from(size) else {
                        let _ = sys_close(fd);
                        set_current_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    };
                    if sys_ftruncate(fd, size_i64).is_err() {
                        let _ = sys_close(fd);
                        set_current_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    }
                    usize::try_from(size).unwrap_or(0)
                };
                if eff == 0 {
                    let _ = sys_close(fd);
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                (Some(fd), eff, exists)
            } else {
                if size == 0 {
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                let Ok(size_i64) = i64::try_from(size) else {
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                };
                let Ok(fd) = sys_memfd_create(b"win64-shm\0", MFD_CLOEXEC) else {
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                };
                if sys_ftruncate(fd, size_i64).is_err() {
                    let _ = sys_close(fd);
                    set_current_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                (Some(fd), usize::try_from(size).unwrap_or(0), false)
            }
        } else {
            let orig_fd = with_active_runtime(|state| match state.handles.get(Handle(file_handle)) {
                Some(windows_runtime::core::handle_table::HandleEntry::File(fd)) => {
                    Some(FileDescriptor::from_raw(fd.0))
                }
                _ => None,
            })
            .flatten();
            let fd = match orig_fd {
                Some(fd) => match crate::platform::syscall::sys_dup(fd) {
                    Ok(dup_fd) => dup_fd,
                    Err(_) => {
                        set_current_last_error(ERROR_INVALID_HANDLE);
                        return 0;
                    }
                },
                None => {
                    set_current_last_error(ERROR_INVALID_HANDLE);
                    return 0;
                }
            };
            let cur_size = sys_fstat_size(fd).unwrap_or(0);
            let eff = if size > 0 {
                if writable && size > cur_size
                    && let Ok(target_len) = i64::try_from(size)
                {
                    let _ = sys_ftruncate(fd, target_len);
                }
                usize::try_from(size).unwrap_or(0)
            } else {
                usize::try_from(if cur_size > 0 { cur_size } else { 4096 }).unwrap_or(4096)
            };
            (Some(fd), eff, false)
        };
    let id = NEXT_MAP_ID.fetch_add(1, Ordering::Relaxed).max(1);
    FILE_MAPPINGS.lock().insert(
        id,
        FileMappingRecord {
            fd: fd_opt,
            size: effective_size,
            writable,
        },
    );
    let inserted = with_active_runtime(|state| {
        state
            .handles
            .insert_with_inherit(
                windows_runtime::core::handle_table::HandleEntry::FileMapping(
                    windows_runtime::core::nt_types::FileMappingId(id),
                ),
                inheritable,
            )
            .map(|h| h.0)
    })
    .flatten();
    let h = match inserted {
        Some(h) => {
            set_current_last_error(if already_exists {
                ERROR_ALREADY_EXISTS
            } else {
                0
            });
            h
        }
        None => {
            release_file_mapping(id);
            0
        }
    };
    if file_handle != u64::MAX && file_handle != 0 {
        let mut msg = StackWriter::new();
        let _ = core::fmt::Write::write_fmt(
            &mut msg,
            format_args!("[MAP] CreateFileMapping(fh=0x{file_handle:x}, sz={effective_size}) -> 0x{h:x}\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_bytes(),
        );
    }
    h
}

pub extern "win64" fn k32_create_file_mapping_w(
    file_handle: u64,
    sec: u64,
    protect: u32,
    max_size_high: u32,
    max_size_low: u32,
    name: *const u16,
) -> u64 {
    let size = (u64::from(max_size_high) << 32) | u64::from(max_size_low);
    let name_bytes = read_wide_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let inheritable = super::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    create_file_mapping_inner(
        file_handle,
        size,
        name_str,
        inheritable,
        is_writable_page_protect(protect),
    )
}

pub(super) extern "win64" fn k32_create_file_mapping_a(
    file_handle: u64,
    sec: u64,
    protect: u32,
    max_size_high: u32,
    max_size_low: u32,
    name: *const u8,
) -> u64 {
    let size = (u64::from(max_size_high) << 32) | u64::from(max_size_low);
    let name_bytes = read_ansi_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let inheritable = super::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    create_file_mapping_inner(
        file_handle,
        size,
        name_str,
        inheritable,
        is_writable_page_protect(protect),
    )
}

pub(super) fn open_file_mapping_inner(desired_access: u32, name_utf8: Option<&str>, inheritable: bool) -> u64 {
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    let Some(name) = name_utf8.filter(|s| !s.is_empty()) else {
        set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let shm_dir = resolve_shm_dir_nul();
    let Ok(dir_fd) = sys_openat(
        FileDescriptor::AT_FDCWD,
        &shm_dir,
        O_DIRECTORY | O_PATH | O_CLOEXEC,
        0,
    ) else {
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let shm_file = crate::ipc::namespace::format_shm_filename(name);
    let needs_write =
        (desired_access & (FILE_MAP_COPY | FILE_MAP_WRITE)) != 0 || desired_access == FILE_MAP_ALL_ACCESS;
    let open_flags = if needs_write {
        O_RDWR | O_CLOEXEC
    } else {
        O_RDONLY | O_CLOEXEC
    };
    let fd = match sys_openat(dir_fd, &shm_file, open_flags, 0) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = sys_close(dir_fd);
            set_current_last_error(ERROR_FILE_NOT_FOUND);
            return 0;
        }
    };
    let _ = sys_close(dir_fd);
    let size = usize::try_from(wait_for_nonzero_shm_size(fd)).unwrap_or(0);
    if size == 0 {
        let _ = sys_close(fd);
        set_current_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    let id = NEXT_MAP_ID.fetch_add(1, Ordering::Relaxed).max(1);
    FILE_MAPPINGS.lock().insert(
        id,
        FileMappingRecord {
            fd: Some(fd),
            size,
            writable: needs_write,
        },
    );
    let inserted = with_active_runtime(|state| {
        state
            .handles
            .insert_with_inherit(
                windows_runtime::core::handle_table::HandleEntry::FileMapping(
                    windows_runtime::core::nt_types::FileMappingId(id),
                ),
                inheritable,
            )
            .map(|h| h.0)
    })
    .flatten();
    match inserted {
        Some(h) => {
            set_current_last_error(0);
            h
        }
        None => {
            release_file_mapping(id);
            0
        }
    }
}

/// k32_open_file_mapping_w - Membuka objek pemetaan memori bernama lintas proses (UTF-16).
///
/// # Parameters
/// - `desired_access`: Bitmask akses `FILE_MAP_*`.
/// - `_inherit_handle`: Flag pewarisan (ditangani pada Wave B).
/// - `name`: Nama objek UTF-16 berakhiran NUL.
///
/// # Returns
/// Handle `FileMapping` valid bila ditemukan, atau `0` dengan `GetLastError()` disetel.
///
/// # Context
/// Membuka berkas backing `<ipc>/shm/s_<16hex>` dengan hash case-insensitive yang sama dengan `CreateFileMapping*`.
pub(crate) extern "win64" fn k32_open_file_mapping_w(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u16,
) -> u64 {
    let name_bytes = read_wide_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let h = open_file_mapping_inner(desired_access, name_str, inherit_handle != 0);
    trace_named_call("kernel32.dll", "OpenFileMappingW", h);
    h
}

/// k32_open_file_mapping_a - Membuka objek pemetaan memori bernama lintas proses (ANSI/UTF-8).
///
/// # Parameters
/// - `desired_access`: Bitmask akses `FILE_MAP_*`.
/// - `inherit_handle`: Flag pewarisan (`bInheritHandle`).
/// - `name`: Nama objek ANSI/UTF-8 berakhiran NUL.
///
/// # Returns
/// Handle `FileMapping` valid bila ditemukan, atau `0` dengan `GetLastError()` disetel.
///
/// # Context
/// Membuka berkas backing `<ipc>/shm/s_<16hex>` dengan hash case-insensitive yang sama dengan `CreateFileMapping*`.
pub(crate) extern "win64" fn k32_open_file_mapping_a(
    desired_access: u32,
    inherit_handle: i32,
    name: *const u8,
) -> u64 {
    let name_bytes = read_ansi_string(name);
    let name_str = name_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());
    let h = open_file_mapping_inner(desired_access, name_str, inherit_handle != 0);
    trace_named_call("kernel32.dll", "OpenFileMappingA", h);
    h
}

pub extern "win64" fn k32_map_view_of_file(
    mapping_handle: u64,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes_to_map: u64,
) -> *mut u8 {
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_EXECUTE: u32 = 0x0020;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    let map_id = with_active_runtime(|state| match state.handles.get(Handle(mapping_handle)) {
        Some(windows_runtime::core::handle_table::HandleEntry::FileMapping(mid)) => Some(mid.0),
        _ => None,
    })
    .flatten();
    let Some(id) = map_id else {
        return core::ptr::null_mut();
    };
    let (fd_opt, total_size) = {
        let guard = FILE_MAPPINGS.lock();
        let Some(rec) = guard.get(&id) else {
            return core::ptr::null_mut();
        };
        (rec.fd, rec.size)
    };
    let offset_u64 = (u64::from(offset_high) << 32) | u64::from(offset_low);
    let off = i64::from_ne_bytes(offset_u64.to_ne_bytes());
    let off_usize = usize::try_from(offset_u64).unwrap_or(0);
    let default_len = total_size.saturating_sub(off_usize);
    let req_len = if bytes_to_map == 0 {
        default_len
    } else {
        usize::try_from(bytes_to_map).unwrap_or(default_len)
    };
    let page_len = ((req_len.max(1) + 4095) & !4095).max(4096);
    let Some(nz) = core::num::NonZeroUsize::new(page_len) else {
        return core::ptr::null_mut();
    };
    // `FILE_MAP_ALL_ACCESS` (0x000F_001F) mengandung bit 0 (`SECTION_QUERY`), sehingga
    // copy-on-write (`MAP_PRIVATE`) hanya aktif jika `FILE_MAP_COPY` diminta tanpa `FILE_MAP_WRITE`.
    let is_write = (desired_access & FILE_MAP_WRITE) != 0 || desired_access == FILE_MAP_ALL_ACCESS;
    let is_copy = (desired_access & FILE_MAP_COPY) != 0 && !is_write;
    let is_exec = (desired_access & FILE_MAP_EXECUTE) != 0;
    let mut prot = if is_copy || is_write || fd_opt.is_none() {
        PROT_READ | PROT_WRITE
    } else {
        PROT_READ
    };
    if is_exec {
        prot |= PROT_EXEC;
    }
    let flags = match (fd_opt.is_some(), is_copy) {
        (true, true) => MAP_PRIVATE,
        (true, false) => MAP_SHARED,
        (false, _) => MAP_PRIVATE | MAP_ANONYMOUS,
    };
    let Some(ptr) = mmap_aligned_64k(nz, prot, flags, fd_opt, off) else {
        return core::ptr::null_mut();
    };
    MAPPED_VIEWS.lock().insert(ptr.as_ptr().addr(), page_len);
    ptr.as_ptr()
}

pub extern "win64" fn k32_unmap_view_of_file(addr: *const u8) -> i32 {
    if addr.is_null() {
        set_current_last_error(ERROR_INVALID_ADDRESS);
        return 0;
    }
    let key = addr.addr();
    let Some(len) = MAPPED_VIEWS.lock().remove(&key) else {
        set_current_last_error(ERROR_INVALID_ADDRESS);
        return 0;
    };
    if let Some(nn) = core::ptr::NonNull::new(addr.cast_mut())
        && let Some(nz) = core::num::NonZeroUsize::new(len)
    {
        let _ = sys_munmap(nn, nz);
    }
    1
}

pub(super) extern "win64" fn k32_create_pipe(
    read_out: *mut u64,
    write_out: *mut u64,
    sec: u64,
    _size: u32,
) -> i32 {
    if read_out.is_null() || write_out.is_null() {
        return 0;
    }
    let inheritable = super::security_attributes_inheritable(
        core::ptr::with_exposed_provenance::<u8>(usize::try_from(sec).unwrap_or(0)),
    );
    let Ok((r_fd, w_fd)) = sys_pipe2(O_CLOEXEC) else {
        return 0;
    };
    let handles = with_active_runtime(|state| {
        let r = state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::File(FileDescriptorRaw(r_fd.as_raw())),
            inheritable,
        )?;
        let Some(w) = state.handles.insert_with_inherit(
            windows_runtime::core::handle_table::HandleEntry::File(FileDescriptorRaw(w_fd.as_raw())),
            inheritable,
        ) else {
            let _ = state.handles.remove(r);
            return None;
        };
        Some((r.0, w.0))
    })
    .flatten();
    match handles {
        Some((rh, wh)) => {
            // SAFETY: Kedua pointer non-null writable 8 byte.
            unsafe {
                read_out.write(rh);
                write_out.write(wh);
            }
            1
        }
        None => {
            let _ = sys_close(r_fd);
            let _ = sys_close(w_fd);
            0
        }
    }
}

pub(super) fn export_entry_as_inherited_spec(
    win32_handle: u64,
    entry: windows_runtime::core::handle_table::HandleEntry,
) -> Option<crate::ipc::handle_passing::InheritedHandleSpec> {
    use crate::ipc::handle_passing::{InheritedHandleKind, InheritedHandleSpec};
    use windows_runtime::core::handle_table::HandleEntry;
    match entry {
        HandleEntry::File(raw_fd) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::File,
            fd: FileDescriptor::from_raw(raw_fd.0),
            meta: 0,
        }),
        HandleEntry::NamedPipe(pipe_id) => {
            let (fd, is_msg) = crate::ipc::named_pipe::named_pipe_export_info(pipe_id)?;
            Some(InheritedHandleSpec {
                win32_handle,
                kind: InheritedHandleKind::NamedPipe,
                fd,
                meta: u64::from(is_msg),
            })
        }
        HandleEntry::FileMapping(mid) => {
            let (fd, size, writable) = file_mapping_export_info(mid.0)?;
            let mut meta = u64::try_from(size).unwrap_or(0)
                & !crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
            if !writable {
                meta |= crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
            }
            Some(InheritedHandleSpec {
                win32_handle,
                kind: InheritedHandleKind::FileMapping,
                fd,
                meta,
            })
        }
        HandleEntry::NtSyncEvent(id) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::NtSyncEvent,
            fd: FileDescriptor::from_raw(i32::try_from(id.0).ok()?),
            meta: 0,
        }),
        HandleEntry::NtSyncMutex(id) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::NtSyncMutex,
            fd: FileDescriptor::from_raw(i32::try_from(id.0).ok()?),
            meta: 0,
        }),
        HandleEntry::NtSyncSemaphore(id) => Some(InheritedHandleSpec {
            win32_handle,
            kind: InheritedHandleKind::NtSyncSemaphore,
            fd: FileDescriptor::from_raw(i32::try_from(id.0).ok()?),
            meta: 0,
        }),
        _ => None,
    }
}
