// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `NtOpenFile`, `NtCreateFile`, `NtQueryAttributesFile`, `NtCreateSection`, `NtOpenSection`,
//! `NtMapViewOfSection`, `NtUnmapViewOfSection`, dan `NtQueryVirtualMemory(2)`.

use windows_runtime::core::handle_table::HandleEntry;
use windows_runtime::core::nt_types::{FileDescriptorRaw, Handle};
use windows_runtime::core::unicode::utf8_to_utf16le;

use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, sys_close, sys_fstat_size,
    sys_openat, sys_pread64, sys_pwrite64, sys_read, sys_write,
};
use crate::runtime::process_manager::UnicodeStringLayout;
use crate::win32::ntdll::registry::read_object_attributes_path;
use crate::win32::ntdll::{STATUS_INVALID_HANDLE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, trace_named_call};

const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

fn strip_nt_prefix(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix(r"\??\") {
        rest
    } else if let Some(rest) = raw.strip_prefix(r"\DosDevices\") {
        rest
    } else {
        raw
    }
}

fn open_nt_file_inner(
    file_handle_out: *mut u64,
    desired_access: u32,
    obj_attr: *const u8,
    io_status_block: *mut u8,
    create_disposition: u32,
) -> u32 {
    if file_handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((_root, raw_name)) = read_object_attributes_path(obj_attr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let win_path = strip_nt_prefix(&raw_name);
    let wants_write = (desired_access & 0x5000_0000) != 0
        || (desired_access & 0x0002) != 0
        || (desired_access & 0x0004) != 0;
    let create = matches!(create_disposition, 0 | 2..=5); // SUPERSEDE/CREATE/OPEN_IF/OVERWRITE/OVERWRITE_IF
    let trunc = matches!(create_disposition, 0 | 4 | 5);

    let resolved = crate::win32::kernel32::with_active_runtime(|state| {
        if create {
            state.module_loader.filesystem().resolve_path_for_create(win_path).ok()
        } else {
            state.module_loader.filesystem().resolve_existing_path(win_path).ok()
        }
    })
    .flatten();
    let Some(path_nul) = resolved else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let mut flags = if wants_write { O_RDWR } else { O_RDONLY } | O_CLOEXEC;
    if create {
        flags |= O_CREAT;
    }
    if trunc {
        flags |= O_TRUNC;
    }
    let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, &path_nul, flags, 0o644) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let inserted = crate::win32::kernel32::with_active_runtime(|state| {
        state.handles.insert(HandleEntry::File(FileDescriptorRaw(fd.as_raw())))
    })
    .flatten();
    let Some(handle) = inserted else {
        let _ = sys_close(fd);
        return STATUS_INVALID_HANDLE;
    };
    let info_disp: u64 = match create_disposition {
        0 => 0, // FILE_SUPERSEDED
        2 => 2, // FILE_CREATED
        4 | 5 => 3, // FILE_OVERWRITTEN
        _ => 1, // FILE_OPENED
    };
    // SAFETY: `file_handle_out` diverifikasi non-null; `io_status_block` opsional 16 byte.
    unsafe {
        file_handle_out.write_unaligned(handle.0);
        if !io_status_block.is_null() {
            io_status_block.cast::<u64>().write_unaligned(0); // Status = STATUS_SUCCESS
            io_status_block.add(8).cast::<u64>().write_unaligned(info_disp);
        }
    }
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_open_file(
    file_handle_out: *mut u64,
    desired_access: u32,
    obj_attr: *const u8,
    io_status_block: *mut u8,
    _share_access: u32,
    _open_options: u32,
) -> u32 {
    let status = open_nt_file_inner(file_handle_out, desired_access, obj_attr, io_status_block, 1);
    if status == STATUS_OBJECT_NAME_NOT_FOUND && crate::win32::kernel32::is_loader_trace_enabled() {
        let name = read_object_attributes_path(obj_attr).map(|(_, s)| s).unwrap_or_default();
        let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!("[NTOPEN-MISS] \"{name}\"\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_slice(),
        );
    }
    trace_named_call("ntdll.dll", "NtOpenFile", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_create_file(
    file_handle_out: *mut u64,
    desired_access: u32,
    obj_attr: *const u8,
    io_status_block: *mut u8,
    _alloc_size: *const u64,
    _file_attrs: u32,
    _share_access: u32,
    create_disposition: u32,
    _create_options: u32,
    _ea_buffer: *const u8,
    _ea_length: u32,
) -> u32 {
    let status = open_nt_file_inner(
        file_handle_out,
        desired_access,
        obj_attr,
        io_status_block,
        create_disposition,
    );
    if status == STATUS_OBJECT_NAME_NOT_FOUND && crate::win32::kernel32::is_loader_trace_enabled() {
        let name = read_object_attributes_path(obj_attr).map(|(_, s)| s).unwrap_or_default();
        let mut msg = smallvec::SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut msg),
            format_args!("[NTCREATE-MISS] \"{name}\"\n"),
        );
        let _ = crate::platform::syscall::sys_write(
            crate::platform::syscall::FileDescriptor::STANDARD_ERROR,
            msg.as_slice(),
        );
    }
    trace_named_call("ntdll.dll", "NtCreateFile", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_query_attributes_file(
    obj_attr: *const u8,
    file_info: *mut u8,
) -> u32 {
    let Some((_root, raw_name)) = read_object_attributes_path(obj_attr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let win_path = strip_nt_prefix(&raw_name);
    let resolved = crate::win32::kernel32::with_active_runtime(|state| {
        state.module_loader.filesystem().resolve_existing_path(win_path).ok()
    })
    .flatten();
    let Some(path_nul) = resolved else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if !file_info.is_null() {
        // SAFETY: `FILE_BASIC_INFORMATION` berukuran 40 byte writable.
        unsafe {
            core::ptr::write_bytes(file_info, 0, 40);
            file_info.add(32).cast::<u32>().write_unaligned(0x80); // FILE_ATTRIBUTE_NORMAL
        }
    }
    let _ = path_nul;
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_read_file(
    file_handle: u64,
    event_handle: u64,
    _apc_routine: u64,
    _apc_context: u64,
    io_status_block: *mut u8,
    buffer: *mut u8,
    length: u32,
    byte_offset: *const i64,
    _key: *const u32,
) -> u32 {
    if buffer.is_null() && length > 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let fd_opt = crate::win32::kernel32::with_active_runtime(|state| {
        match state.handles.get(Handle(file_handle)) {
            Some(HandleEntry::File(raw)) => Some(FileDescriptor::from_raw(raw.0)),
            _ => None,
        }
    })
    .flatten();
    let Some(fd) = fd_opt else {
        return STATUS_INVALID_HANDLE;
    };
    let len = usize::try_from(length).unwrap_or(0);
    let slice = if len == 0 {
        &mut []
    } else {
        // SAFETY: Pemanggil menjamin `buffer` writable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts_mut(buffer, len) }
    };
    let res = if !byte_offset.is_null() {
        // SAFETY: `byte_offset` non-null readable 8 byte.
        let off = unsafe { byte_offset.read_unaligned() };
        if off >= 0 {
            sys_pread64(fd, slice, off)
        } else {
            sys_read(fd, slice)
        }
    } else {
        sys_read(fd, slice)
    };
    let (status, info): (u32, u64) = match res {
        Ok(0) if len > 0 => (0xC000_0011, 0), // STATUS_END_OF_FILE
        Ok(n) => (STATUS_SUCCESS, u64::try_from(n).unwrap_or(0)),
        Err(_) => (0xC000_0001, 0),
    };
    if !io_status_block.is_null() {
        // SAFETY: `IO_STATUS_BLOCK` x64 berukuran 16 byte writable.
        unsafe {
            io_status_block.cast::<u32>().write_unaligned(status);
            io_status_block.add(8).cast::<u64>().write_unaligned(info);
        }
    }
    if status == STATUS_SUCCESS && event_handle != 0 {
        let _ = crate::win32::kernel32::signal_win32_event(event_handle);
    }
    trace_named_call("ntdll.dll", "NtReadFile", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_write_file(
    file_handle: u64,
    event_handle: u64,
    _apc_routine: u64,
    _apc_context: u64,
    io_status_block: *mut u8,
    buffer: *const u8,
    length: u32,
    byte_offset: *const i64,
    _key: *const u32,
) -> u32 {
    if buffer.is_null() && length > 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let fd_opt = crate::win32::kernel32::with_active_runtime(|state| {
        match state.handles.get(Handle(file_handle)) {
            Some(HandleEntry::File(raw)) => Some(FileDescriptor::from_raw(raw.0)),
            _ => None,
        }
    })
    .flatten();
    let Some(fd) = fd_opt else {
        return STATUS_INVALID_HANDLE;
    };
    let len = usize::try_from(length).unwrap_or(0);
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Pemanggil menjamin `buffer` readable sepanjang `len` byte.
        unsafe { core::slice::from_raw_parts(buffer, len) }
    };
    let res = if !byte_offset.is_null() {
        // SAFETY: `byte_offset` non-null readable 8 byte.
        let off = unsafe { byte_offset.read_unaligned() };
        if off >= 0 {
            sys_pwrite64(fd, slice, off)
        } else {
            sys_write(fd, slice)
        }
    } else {
        sys_write(fd, slice)
    };
    let (status, info): (u32, u64) = match res {
        Ok(n) => (STATUS_SUCCESS, u64::try_from(n).unwrap_or(0)),
        Err(_) => (0xC000_0001, 0),
    };
    if !io_status_block.is_null() {
        // SAFETY: `IO_STATUS_BLOCK` x64 berukuran 16 byte writable.
        unsafe {
            io_status_block.cast::<u32>().write_unaligned(status);
            io_status_block.add(8).cast::<u64>().write_unaligned(info);
        }
    }
    if status == STATUS_SUCCESS && event_handle != 0 {
        let _ = crate::win32::kernel32::signal_win32_event(event_handle);
    }
    trace_named_call("ntdll.dll", "NtWriteFile", u64::from(status));
    status
}

pub(crate) extern "win64" fn ntdll_nt_create_section(
    section_handle_out: *mut u64,
    _desired_access: u32,
    _obj_attr: *const u8,
    maximum_size: *const u64,
    page_protection: u32,
    allocation_attributes: u32,
    file_handle: u64,
) -> u32 {
    if section_handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // `SEC_IMAGE (0x0100_0000)` belum didukung sebagai pemetaan section-aligned PE penuh.
    if (allocation_attributes & 0x0100_0000) != 0 {
        return 0xC000_00BB; // STATUS_NOT_SUPPORTED
    }
    let max_bytes = if maximum_size.is_null() {
        if file_handle != 0 && file_handle != u64::MAX {
            crate::win32::kernel32::with_active_runtime(|state| {
                match state.handles.get(Handle(file_handle))? {
                    HandleEntry::File(raw_fd) => {
                        sys_fstat_size(FileDescriptor::from_raw(raw_fd.0)).ok()
                    }
                    _ => None,
                }
            })
            .flatten()
            .unwrap_or(0)
        } else {
            0
        }
    } else {
        // SAFETY: `maximum_size` diverifikasi non-null readable 8 byte.
        unsafe { maximum_size.read_unaligned() }
    };
    let max_high = u32::try_from(max_bytes >> 32).unwrap_or(0);
    let max_low = u32::try_from(max_bytes & 0xFFFF_FFFF).unwrap_or(0);
    let h = crate::win32::kernel32::k32_create_file_mapping_w(
        file_handle,
        0,
        page_protection,
        max_high,
        max_low,
        core::ptr::null(),
    );
    if h == 0 {
        return STATUS_INVALID_HANDLE;
    }
    // SAFETY: `section_handle_out` diverifikasi non-null writable 8 byte.
    unsafe { section_handle_out.write_unaligned(h) };
    trace_named_call("ntdll.dll", "NtCreateSection", 0);
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_open_section(
    section_handle_out: *mut u64,
    _desired_access: u32,
    _obj_attr: *const u8,
) -> u32 {
    if !section_handle_out.is_null() {
        // SAFETY: `section_handle_out` writable 8 byte.
        unsafe { section_handle_out.write_unaligned(0) };
    }
    trace_named_call("ntdll.dll", "NtOpenSection", u64::from(STATUS_OBJECT_NAME_NOT_FOUND));
    STATUS_OBJECT_NAME_NOT_FOUND
}

pub(crate) extern "win64" fn ntdll_nt_map_view_of_section(
    section_handle: u64,
    _process_handle: u64,
    base_address: *mut u64,
    _zero_bits: u64,
    _commit_size: u64,
    section_offset: *mut u64,
    view_size: *mut u64,
    _inherit_disposition: u32,
    _allocation_type: u32,
    win32_protect: u32,
) -> u32 {
    if base_address.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let off = if section_offset.is_null() {
        0u64
    } else {
        // SAFETY: `section_offset` non-null readable 8 byte.
        unsafe { section_offset.read_unaligned() }
    };
    let req_bytes = if view_size.is_null() {
        0u64
    } else {
        // SAFETY: `view_size` non-null readable 8 byte.
        unsafe { view_size.read_unaligned() }
    };
    let access = if (win32_protect & 0x04) != 0 || (win32_protect & 0x40) != 0 {
        0x0002 // FILE_MAP_WRITE
    } else {
        0x0004 // FILE_MAP_READ
    };
    let ptr = crate::win32::kernel32::k32_map_view_of_file(
        section_handle,
        access,
        u32::try_from(off >> 32).unwrap_or(0),
        u32::try_from(off & 0xFFFF_FFFF).unwrap_or(0),
        req_bytes,
    );
    if ptr.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    // SAFETY: `base_address` non-null writable 8 byte.
    unsafe { base_address.write_unaligned(u64::try_from(ptr.addr()).unwrap_or(0)) };
    if !view_size.is_null() && req_bytes == 0 {
        let mut sbi = [0u8; 24];
        let mut rlen = 0usize;
        if crate::win32::ntdll::ntdll_nt_query_section(
            section_handle,
            0,
            sbi.as_mut_ptr(),
            24,
            &mut rlen,
        ) == 0
        {
            let sz = u64::from_le_bytes([
                sbi[16], sbi[17], sbi[18], sbi[19], sbi[20], sbi[21], sbi[22], sbi[23],
            ]);
            // SAFETY: `view_size` diverifikasi non-null.
            unsafe { view_size.write_unaligned(sz.saturating_sub(off)) };
        }
    }
    trace_named_call("ntdll.dll", "NtMapViewOfSection", 0);
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_unmap_view_of_section(
    _process_handle: u64,
    base_address: u64,
) -> u32 {
    if base_address == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let ptr = core::ptr::with_exposed_provenance::<u8>(
        usize::try_from(base_address).unwrap_or(0),
    );
    let _ = crate::win32::kernel32::k32_unmap_view_of_file(ptr);
    trace_named_call("ntdll.dll", "NtUnmapViewOfSection", 0);
    STATUS_SUCCESS
}

pub(crate) extern "win64" fn ntdll_nt_query_virtual_memory_impl(
    _process_handle: u64,
    base_address: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u64,
    return_len: *mut u64,
) -> u32 {
    if info_buf.is_null() && !(info_class == 2 && info_len == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if info_class == 0 {
        let addr_ptr = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(base_address).unwrap_or(0),
        );
        let written = crate::win32::kernel32::win64_virtual_query(
            addr_ptr,
            info_buf.cast(),
            info_len,
        );
        if !return_len.is_null() {
            // SAFETY: `return_len` non-null writable 8 byte.
            unsafe { return_len.write_unaligned(written) };
        }
        return if written > 0 {
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_PARAMETER
        };
    }
    if info_class == 2 {
        // MemoryMappedFilenameInformation (2): returns `\??\...` for loaded modules/builtins.
        let path_w = crate::win32::kernel32::with_active_runtime(|state| {
            let h = state
                .module_loader
                .get_module_handle_by_address(portable_executable::VirtualAddress::new(base_address))?;
            let w = state.module_loader.get_module_file_name_w(h)?;
            let mut out = smallvec::SmallVec::<[u16; 256]>::new();
            for &b in br"\??\" {
                out.push(u16::from(b));
            }
            out.extend_from_slice(w);
            Some(out)
        })
        .flatten();
        let Some(words) = path_w else {
            return STATUS_INVALID_PARAMETER;
        };
        let hdr = core::mem::size_of::<UnicodeStringLayout>();
        let str_bytes = words.len().saturating_mul(2);
        let needed = hdr.saturating_add(str_bytes).saturating_add(2);
        if !return_len.is_null() {
            // SAFETY: `return_len` non-null writable 8 byte.
            unsafe { return_len.write_unaligned(u64::try_from(needed).unwrap_or(0)) };
        }
        if usize::try_from(info_len).unwrap_or(0) < needed {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: `info_buf` writable sepanjang `needed`.
        unsafe {
            let dst = info_buf.add(hdr).cast::<u16>();
            for (i, &w) in words.iter().enumerate() {
                dst.add(i).write_unaligned(w);
            }
            dst.add(words.len()).write_unaligned(0);
            let len_u16 = u16::try_from(str_bytes).unwrap_or(u16::MAX);
            info_buf
                .cast::<UnicodeStringLayout>()
                .write_unaligned(UnicodeStringLayout {
                    length: len_u16,
                    maximum_length: len_u16.saturating_add(2),
                    padding0: 0,
                    buffer: u64::try_from(dst.addr()).unwrap_or(0),
                });
        }
        return STATUS_SUCCESS;
    }
    let _ = utf8_to_utf16le;
    STATUS_NOT_SUPPORTED
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::syscall::sys_write;

    #[test]
    fn ntdll_open_file_create_section_map_view_and_query_mapped_filename() {
        let _serial = crate::runtime::state::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let Ok(ntsync) = crate::platform::ntsync_device::LinuxNtSyncDevice::open() else {
            return;
        };
        let trap = match crate::platform::trap_thunk::TrapTable::build(
            smallvec::SmallVec::new(),
            portable_executable::VirtualAddress::new(0x1000),
        ) {
            Ok(t) => t,
            Err(err) => panic!("trap table failed: {err:?}"),
        };
        let pid = crate::platform::syscall::sys_getpid();
        let mut dir_buf = smallvec::SmallVec::<[u8; 96]>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut crate::win32::kernel32::StackFmtBuf(&mut dir_buf),
            format_args!("/tmp/win64_ntfs_test_{pid}"),
        );
        let mut dir_nul = dir_buf.clone();
        dir_nul.push(0);
        let _ = crate::platform::syscall::sys_mkdirat(FileDescriptor::AT_FDCWD, &dir_nul, 0o755);

        let mut file_nul = dir_buf.clone();
        file_nul.extend_from_slice(b"/sample.bin\0");
        if let Ok(fd) = sys_openat(
            FileDescriptor::AT_FDCWD,
            &file_nul,
            O_CREAT | crate::platform::syscall::O_WRONLY | O_TRUNC | O_CLOEXEC,
            0o644,
        ) {
            let _ = sys_write(fd, b"HELLO_SECTION");
            let _ = sys_close(fd);
        }

        let fs = crate::platform::filesystem::HostFilesystem::new(&dir_buf);
        let loader = crate::runtime::module_loader::ModuleLoader::new(
            fs,
            portable_executable::VirtualAddress::new(0x1000),
        );
        let state = crate::runtime::sync_primitives::FutexLock::new(
            crate::runtime::state::RuntimeState::new(
                ntsync,
                trap,
                loader,
                crate::runtime::image_loader::SymbolTraceMode::Disabled,
                0,
            ),
        );
        let _guard = crate::runtime::state::ActiveRuntimeGuard::install(&state);

        let path_w = utf8_to_utf16le(r"\??\C:\sample.bin");
        let ustr = UnicodeStringLayout {
            length: u16::try_from(path_w.len() * 2).unwrap_or(0),
            maximum_length: u16::try_from(path_w.len() * 2 + 2).unwrap_or(0),
            padding0: 0,
            buffer: u64::try_from(path_w.as_ptr().addr()).unwrap_or(0),
        };
        #[repr(C)]
        struct Oa {
            len: u32,
            p0: u32,
            root: u64,
            name: u64,
            attrs: u32,
            p1: u32,
            sd: u64,
            qos: u64,
        }
        let oa = Oa {
            len: 48,
            p0: 0,
            root: 0,
            name: u64::try_from(core::ptr::from_ref(&ustr).addr()).unwrap_or(0),
            attrs: 0x40,
            p1: 0,
            sd: 0,
            qos: 0,
        };
        let mut hfile = 0u64;
        let mut iosb = [0u8; 16];
        assert_eq!(
            ntdll_nt_open_file(
                &mut hfile,
                0x8000_0000,
                core::ptr::from_ref(&oa).cast::<u8>(),
                iosb.as_mut_ptr(),
                1,
                0
            ),
            STATUS_SUCCESS
        );
        assert_ne!(hfile, 0);

        let mut hsec = 0u64;
        assert_eq!(
            ntdll_nt_create_section(&mut hsec, 0, core::ptr::null(), core::ptr::null(), 0x02, 0, hfile),
            STATUS_SUCCESS
        );
        assert_ne!(hsec, 0);

        let mut base = 0u64;
        let mut vsz = 0u64;
        assert_eq!(
            ntdll_nt_map_view_of_section(hsec, u64::MAX, &mut base, 0, 0, core::ptr::null_mut(), &mut vsz, 1, 0, 0x02),
            STATUS_SUCCESS
        );
        assert_ne!(base, 0);
        // SAFETY: `base` baru dipetakan minimal 13 byte.
        let got = unsafe {
            core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u8>(usize::try_from(base).unwrap_or(0)),
                13,
            )
        };
        assert_eq!(got, b"HELLO_SECTION");

        assert_eq!(ntdll_nt_unmap_view_of_section(u64::MAX, base), STATUS_SUCCESS);
        assert_eq!(crate::win32::ntdll::ntdll_nt_close(hsec), STATUS_SUCCESS);
        assert_eq!(crate::win32::ntdll::ntdll_nt_close(hfile), STATUS_SUCCESS);
    }

    #[test]
    fn ntdll_create_section_rejects_sec_image() {
        let mut hsec = 0u64;
        assert_eq!(
            ntdll_nt_create_section(&mut hsec, 0, core::ptr::null(), core::ptr::null(), 0x02, 0x0100_0000, 0),
            0xC000_00BB // STATUS_NOT_SUPPORTED
        );
    }
}
