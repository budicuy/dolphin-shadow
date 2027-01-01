// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen heap proses, `VirtualAlloc`/`Free`/`Protect`/`Query`, `/proc/self/maps`, dan TLS.

use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use portable_executable::VirtualAddress;
use windows_runtime::core::nt_types::{
    Handle, MemoryProtection,
    Win32Error,
};
use windows_runtime::core::virtual_memory::{MemoryBasicInformation, WIN64_MAX_USER_ADDRESS};

use super::*;
use crate::runtime::process_heap::ProcessHeapPool;
use crate::platform::syscall::{
    FileDescriptor, MADV_DONTNEED, PROT_NONE, sys_madvise, sys_mprotect, sys_munmap,
};

/// EXEC_HEAP_HANDLE - Handle heap terpisah dengan `PROT_EXEC` untuk `HeapCreate(HEAP_CREATE_ENABLE_EXECUTE)`.
pub(crate) const EXEC_HEAP_HANDLE: Handle = Handle(0x0000_0000_0010_0001);

pub extern "win64" fn win64_heap_alloc(heap: u64, flags: u32, bytes: u64) -> *mut u8 {
    let h = Handle(heap);
    let ptr = if h != Handle::PROCESS_HEAP_HANDLE && h != EXEC_HEAP_HANDLE {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        core::ptr::null_mut()
    } else if let Ok(size) = usize::try_from(bytes) {
        let zero_init = (flags & HEAP_ZERO_MEMORY) != 0;
        let allocated = if h == EXEC_HEAP_HANDLE {
            active_exec_heap_alloc(size, zero_init)
        } else {
            active_heap_alloc(size, zero_init)
        };
        if allocated.is_null() {
            set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        }
        allocated
    } else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        core::ptr::null_mut()
    };
    crate::runtime::state::trace_hot_call(
        "kernel32.dll",
        "HeapAlloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

/// win64_heap_realloc - Mengubah ukuran blok memori heap proses atau heap executable.
///
/// # Safety
/// Pemanggil wajib meneruskan `mem` null atau pointer dari `win64_heap_alloc`/`win64_heap_realloc`.
pub unsafe extern "win64" fn win64_heap_realloc(
    heap: u64,
    flags: u32,
    mem: *mut u8,
    bytes: u64,
) -> *mut u8 {
    let h = Handle(heap);
    let ptr = if h != Handle::PROCESS_HEAP_HANDLE && h != EXEC_HEAP_HANDLE {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        core::ptr::null_mut()
    } else if let Ok(new_size) = usize::try_from(bytes) {
        let zero_new = (flags & HEAP_ZERO_MEMORY) != 0;
        let reallocated = if h == EXEC_HEAP_HANDLE {
            // SAFETY: Kontrak `HeapReAlloc` Win32 mewajibkan `mem` berasal dari `EXEC_HEAP_HANDLE`.
            unsafe { active_exec_heap_realloc(mem, new_size, zero_new) }
        } else {
            // SAFETY: Kontrak `HeapReAlloc` Win32 mewajibkan `mem` berasal dari `PROCESS_HEAP_HANDLE`.
            unsafe { active_heap_realloc(mem, new_size, zero_new) }
        };
        if reallocated.is_null() {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        }
        reallocated
    } else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        core::ptr::null_mut()
    };
    crate::runtime::state::trace_hot_call(
        "kernel32.dll",
        "HeapReAlloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

/// win64_heap_free - Membebaskan blok memori dari heap proses default atau heap executable.
///
/// # Safety
/// Pemanggil wajib meneruskan `mem` null atau pointer dari `win64_heap_alloc`/`win64_heap_realloc`.
pub unsafe extern "win64" fn win64_heap_free(heap: u64, _flags: u32, mem: *mut u8) -> i32 {
    let h = Handle(heap);
    let ok = if h != Handle::PROCESS_HEAP_HANDLE && h != EXEC_HEAP_HANDLE {
        set_current_last_error(Win32Error::ERROR_INVALID_HANDLE.0);
        0
    } else if mem.is_null() {
        1
    } else {
        let freed = if h == EXEC_HEAP_HANDLE {
            // SAFETY: Kontrak `HeapFree` Win32 mewajibkan `mem` null atau berasal dari `EXEC_HEAP_HANDLE`.
            unsafe { active_exec_heap_free(mem) }
        } else {
            // SAFETY: Kontrak `HeapFree` Win32 mewajibkan `mem` null atau berasal dari `PROCESS_HEAP_HANDLE`.
            unsafe { active_heap_free(mem) }
        };
        if freed {
            1
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    };
    crate::runtime::state::trace_hot_call("kernel32.dll", "HeapFree", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) fn heap_size_inner(pool: &ProcessHeapPool, heap: u64, mem: *const u8) -> Option<usize> {
    let h = Handle(heap);
    if (h != Handle::PROCESS_HEAP_HANDLE && h != EXEC_HEAP_HANDLE) || mem.is_null() {
        return None;
    }
    if !pool.owns_pointer(mem) {
        return None;
    }
    // SAFETY: `owns_pointer` menjamin `mem` berada dalam blok terpetakan milik `pool`.
    unsafe { pool.size(mem) }
}

/// win64_heap_size - Mengembalikan ukuran alokasi blok heap proses (`(SIZE_T)-1` jika tidak valid).
pub extern "win64" fn win64_heap_size(heap: u64, _flags: u32, mem: *const u8) -> u64 {
    let size = if Handle(heap) == EXEC_HEAP_HANDLE {
        with_active_exec_heap(|pool| heap_size_inner(pool, heap, mem)).flatten()
    } else {
        with_active_heap(|pool| heap_size_inner(pool, heap, mem)).flatten()
    };
    let result = match size {
        Some(n) => u64::try_from(n).unwrap_or(u64::MAX),
        None => {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            u64::MAX
        }
    };
    crate::runtime::state::trace_hot_call("kernel32.dll", "HeapSize", result);
    result
}

pub(super) fn virtual_alloc_inner(
    state: &mut RuntimeState,
    address: *mut u8,
    size: u64,
    alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    let Some(prot_enum) = MemoryProtection::from_win32_flags(protect) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    };
    if size == 0 {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }
    let Ok(raw_size) = usize::try_from(size) else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return core::ptr::null_mut();
    };
    let Some(len) = align_up_page(raw_size) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    };
    let len_u64 = u64::try_from(len.get()).unwrap_or(0);
    let wants_reserve = (alloc_type & MEM_RESERVE) != 0;
    let wants_commit = (alloc_type & MEM_COMMIT) != 0;
    const MEM_RESET: u32 = 0x0008_0000;
    const MEM_RESET_UNDO: u32 = 0x0100_0000;
    if !wants_reserve && !wants_commit {
        if (alloc_type & (MEM_RESET | MEM_RESET_UNDO)) != 0 {
            if address.is_null() {
                set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                return core::ptr::null_mut();
            }
            return address;
        }
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }

    if !address.is_null() && wants_commit && !wants_reserve {
        let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
        // Validasi tanpa `clone()`, terapkan syscall, lalu perbarui state in-place.
        let Ok((aligned_base, aligned_size)) = state.virtual_memory.preview_commit(addr_u64, size)
        else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return core::ptr::null_mut();
        };
        let Ok(base_usize) = usize::try_from(aligned_base) else {
            return core::ptr::null_mut();
        };
        let Ok(prot_len_usize) = usize::try_from(aligned_size) else {
            return core::ptr::null_mut();
        };
        let Some(base_ptr) = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize))
        else {
            return core::ptr::null_mut();
        };
        let Some(prot_len) = NonZeroUsize::new(prot_len_usize) else {
            return core::ptr::null_mut();
        };
        if sys_mprotect(base_ptr, prot_len, win32_protect_to_linux(protect)).is_err() {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return core::ptr::null_mut();
        }
        let _ = state.virtual_memory.commit(addr_u64, size, prot_enum);
        return base_ptr.as_ptr();
    }

    let hint = if address.is_null() {
        None
    } else {
        u64::try_from(address.addr()).ok()
    };
    let linux_prot = if wants_commit {
        win32_protect_to_linux(protect)
    } else {
        PROT_NONE
    };
    let mapped_res = if hint.is_none() || hint.is_some_and(|h| !crate::runtime::guest_va::is_in_guest_arena(h, len.get())) {
        crate::runtime::guest_va::mmap_in_guest_arena(None, len, linux_prot, true)
    } else {
        crate::runtime::guest_va::mmap_in_guest_arena(hint, len, linux_prot, false)
    };
    let Ok(base) = mapped_res else {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
        return core::ptr::null_mut();
    };
    let base_u64 = u64::try_from(base.as_ptr().addr()).unwrap_or(0);
    if state.virtual_memory.reserve(base_u64, len_u64, prot_enum).is_err() {
        let _ = sys_munmap(base, len);
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }
    if wants_commit && state.virtual_memory.commit(base_u64, len_u64, prot_enum).is_err() {
        let _ = state.virtual_memory.release(base_u64);
        let _ = sys_munmap(base, len);
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return core::ptr::null_mut();
    }
    base.as_ptr()
}

pub(crate) fn virtual_free_inner(state: &mut RuntimeState, address: *mut u8, size: u64, free_type: u32) -> i32 {
    if address.is_null() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
    if (free_type & MEM_DECOMMIT) != 0 {
        let Ok((aligned_base, aligned_size)) = state.virtual_memory.preview_decommit(addr_u64, size)
        else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return 0;
        };
        let (Ok(base_usize), Ok(len_usize)) =
            (usize::try_from(aligned_base), usize::try_from(aligned_size))
        else {
            return 0;
        };
        let (Some(ptr), Some(len)) = (
            NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize)),
            NonZeroUsize::new(len_usize),
        ) else {
            return 0;
        };
        if sys_mprotect(ptr, len, PROT_NONE).is_err() {
            return 0;
        }
        // Lepas halaman fisik anonim agar re-commit `VirtualAlloc(MEM_COMMIT)` terisi nol seperti Windows.
        let _ = sys_madvise(ptr, len, MADV_DONTNEED);
        let _ = state.virtual_memory.decommit(addr_u64, size);
        return 1;
    }
    if (free_type & MEM_RELEASE) != 0 {
        if size != 0 {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return 0;
        }
        let Ok(total_u64) = state.virtual_memory.preview_release(addr_u64) else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            return 0;
        };
        let Ok(len_usize) = usize::try_from(total_u64) else {
            return 0;
        };
        let (Some(ptr), Some(len)) = (NonNull::new(address), NonZeroUsize::new(len_usize)) else {
            return 0;
        };
        if sys_munmap(ptr, len).is_err() {
            return 0;
        }
        let _ = state.virtual_memory.release(addr_u64);
        return 1;
    }
    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
    0
}

pub(super) fn virtual_protect_inner(
    state: &mut RuntimeState,
    address: *mut u8,
    size: u64,
    new_protect: u32,
    old_protect_out: *mut u32,
) -> i32 {
    let Some(prot_enum) = MemoryProtection::from_win32_flags(new_protect) else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    };
    let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
    enum ProtectTarget {
        TrackedVm,
        Module(windows_runtime::ModuleHandle),
        OtherMapped,
    }
    let (aligned_base, aligned_size, old_prot_flags, target) =
        match state.virtual_memory.preview_protect(addr_u64, size) {
            Ok((base, len, old_prot)) => {
                (base, len, old_prot.to_win32_flags(), ProtectTarget::TrackedVm)
            }
            Err(_) if size > 0 => {
                let Some(end_u64) = addr_u64.checked_add(size) else {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                };
                let aligned_start = addr_u64 & !0xFFF;
                let Some(aligned_end) = end_u64.checked_add(0xFFF).map(|v| v & !0xFFF) else {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                };
                let aligned_len = aligned_end.saturating_sub(aligned_start);
                if aligned_len == 0 {
                    set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                    return 0;
                }
                let start_mod = state
                    .module_loader
                    .get_module_handle_by_address(VirtualAddress::new(aligned_start));
                let end_mod = state
                    .module_loader
                    .get_module_handle_by_address(VirtualAddress::new(
                        aligned_end.saturating_sub(1),
                    ));
                match (start_mod, end_mod) {
                    (Some(start_h), Some(end_h)) if start_h == end_h => {
                        let prior = state
                            .module_loader
                            .lookup_module_page_protect(start_h, aligned_start)
                            .or_else(|| match query_proc_self_maps_region_or_next(aligned_start) {
                                ProcMapsLookup::Hit(mbi) => Some(mbi.protect),
                                ProcMapsLookup::FreeUntil(_) => None,
                            })
                            .unwrap_or(PAGE_READONLY);
                        (
                            aligned_start,
                            aligned_len,
                            prior,
                            ProtectTarget::Module(start_h),
                        )
                    }
                    (Some(_), Some(_)) => {
                        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                        return 0;
                    }
                    _ => {
                        if let ProcMapsLookup::Hit(mbi) =
                            query_proc_self_maps_region_or_next(aligned_start)
                        {
                            (
                                aligned_start,
                                aligned_len,
                                mbi.protect,
                                ProtectTarget::OtherMapped,
                            )
                        } else {
                            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                            return 0;
                        }
                    }
                }
            }
            Err(_) => {
                set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                return 0;
            }
        };
    let (Ok(base_usize), Ok(len_usize)) =
        (usize::try_from(aligned_base), usize::try_from(aligned_size))
    else {
        return 0;
    };
    let (Some(ptr), Some(len)) = (
        NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(base_usize)),
        NonZeroUsize::new(len_usize),
    ) else {
        return 0;
    };
    if sys_mprotect(ptr, len, win32_protect_to_linux(new_protect)).is_err() {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        return 0;
    }
    match target {
        ProtectTarget::TrackedVm => {
            let _ = state.virtual_memory.protect(addr_u64, size, prot_enum);
        }
        ProtectTarget::Module(handle) => state.module_loader.set_module_page_protect(
            handle,
            aligned_base,
            aligned_base.saturating_add(aligned_size),
            new_protect,
        ),
        ProtectTarget::OtherMapped => {}
    }
    if !old_protect_out.is_null() {
        // SAFETY: Pemanggil Win64 menjamin `old_protect_out` writable bila non-null.
        unsafe { old_protect_out.write(old_prot_flags) };
    }
    1
}

pub(crate) extern "win64" fn win64_virtual_alloc(
    address: *mut u8,
    size: u64,
    alloc_type: u32,
    protect: u32,
) -> *mut u8 {
    let ptr = with_runtime(|state| virtual_alloc_inner(state, address, size, alloc_type, protect))
        .unwrap_or(core::ptr::null_mut());
    trace_named_call(
        "kernel32.dll",
        "VirtualAlloc",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(crate) extern "win64" fn win64_virtual_free(address: *mut u8, size: u64, free_type: u32) -> i32 {
    let ok = with_runtime(|state| virtual_free_inner(state, address, size, free_type)).unwrap_or(0);
    trace_named_call("kernel32.dll", "VirtualFree", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(crate) extern "win64" fn win64_virtual_protect(
    address: *mut u8,
    size: u64,
    new_protect: u32,
    old_protect_out: *mut u32,
) -> i32 {
    let ok = with_runtime(|state| {
        virtual_protect_inner(state, address, size, new_protect, old_protect_out)
    })
    .unwrap_or(0);
    trace_named_call(
        "kernel32.dll",
        "VirtualProtect",
        u64::try_from(ok).unwrap_or(0),
    );
    ok
}

pub(super) fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 16 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a') + 10,
            b'A'..=b'F' => u64::from(b - b'A') + 10,
            _ => return None,
        };
        acc = (acc << 4) | digit;
    }
    Some(acc)
}

pub(super) fn parse_proc_maps_line(line: &[u8], page_addr: u64) -> Option<MemoryBasicInformation> {
    const MEM_MAPPED: u32 = 0x0004_0000;
    const MEM_PRIVATE_TYPE: u32 = 0x0002_0000;
    let dash_pos = line.iter().position(|&b| b == b'-')?;
    let start = parse_hex_u64(&line[..dash_pos])?;
    let after_dash = &line[dash_pos + 1..];
    let space_pos = after_dash.iter().position(|&b| b == b' ')?;
    let end = parse_hex_u64(&after_dash[..space_pos])?;
    if page_addr < start || page_addr >= end {
        return None;
    }
    let perms = after_dash.get(space_pos + 1..space_pos + 5)?;
    let readable = perms[0] == b'r';
    let writable = perms[1] == b'w';
    let executable = perms[2] == b'x';
    let shared = perms[3] == b's';
    let protect = match (readable, writable, executable) {
        (_, true, true) => PAGE_EXECUTE_READWRITE,
        (true, false, true) => PAGE_EXECUTE_READ,
        (false, false, true) => PAGE_EXECUTE,
        (_, true, false) => PAGE_READWRITE,
        (true, false, false) => PAGE_READONLY,
        (false, false, false) => PAGE_NOACCESS,
    };
    Some(MemoryBasicInformation {
        base_address: page_addr,
        allocation_base: start,
        allocation_protect: protect,
        partition_id: 0,
        padding0: 0,
        region_size: end.saturating_sub(page_addr),
        state: MEM_COMMIT,
        protect,
        memory_type: if shared { MEM_MAPPED } else { MEM_PRIVATE_TYPE },
        padding1: 0,
    })
}

pub(super) fn parse_proc_maps_line_range(line: &[u8]) -> Option<(u64, u64)> {
    let dash_pos = line.iter().position(|&b| b == b'-')?;
    let start = parse_hex_u64(&line[..dash_pos])?;
    let after_dash = &line[dash_pos + 1..];
    let space_pos = after_dash.iter().position(|&b| b == b' ')?;
    let end = parse_hex_u64(&after_dash[..space_pos])?;
    Some((start, end))
}

pub(super) enum ProcMapsLookup {
    Hit(MemoryBasicInformation),
    FreeUntil(u64),
}

/// query_proc_self_maps_region_or_next - Memindai `/proc/self/maps` untuk VMA yang mencakup
/// `page_addr` atau alamat awal VMA terdekat di atas `page_addr` agar celah `MEM_FREE` akurat.
pub(super) fn query_proc_self_maps_region_or_next(page_addr: u64) -> ProcMapsLookup {
    let Ok(fd) = crate::platform::syscall::sys_openat(
        FileDescriptor::AT_FDCWD,
        b"/proc/self/maps\0",
        crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
        0,
    ) else {
        return ProcMapsLookup::FreeUntil(WIN64_MAX_USER_ADDRESS);
    };
    let mut read_buf = [0u8; 4096];
    let mut line_buf = [0u8; 512];
    let mut line_len = 0usize;
    let mut hit: Option<MemoryBasicInformation> = None;
    let mut next_start = WIN64_MAX_USER_ADDRESS;
    loop {
        let n = match crate::platform::syscall::sys_read(fd, &mut read_buf) {
            Ok(bytes) => bytes,
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => break,
        };
        if n == 0 {
            if line_len > 0 {
                let slice = &line_buf[..line_len];
                if let Some(mbi) = parse_proc_maps_line(slice, page_addr) {
                    hit = Some(mbi);
                } else if let Some((start, _)) = parse_proc_maps_line_range(slice)
                    && start > page_addr
                    && start < next_start
                {
                    next_start = start;
                }
            }
            break;
        }
        for &byte in &read_buf[..n] {
            if byte == b'\n' {
                let slice = &line_buf[..line_len];
                if let Some(mbi) = parse_proc_maps_line(slice, page_addr) {
                    hit = Some(mbi);
                    break;
                }
                if let Some((start, _)) = parse_proc_maps_line_range(slice)
                    && start > page_addr
                {
                    if start < next_start {
                        next_start = start;
                    }
                    // `/proc/self/maps` terurut naik menurut alamat awal VMA.
                    break;
                }
                line_len = 0;
            } else if line_len < line_buf.len() {
                line_buf[line_len] = byte;
                line_len += 1;
            }
        }
        if hit.is_some() || next_start < WIN64_MAX_USER_ADDRESS {
            break;
        }
    }
    let _ = crate::platform::syscall::sys_close(fd);
    match hit {
        Some(mbi) => ProcMapsLookup::Hit(mbi),
        None => ProcMapsLookup::FreeUntil(next_start),
    }
}

pub(crate) extern "win64" fn win64_virtual_query_ex(
    h_process: u64,
    address: *const u8,
    buffer: *mut MemoryBasicInformation,
    length: u64,
) -> u64 {
    if h_process == u64::MAX {
        return win64_virtual_query(address, buffer, length);
    }
    set_current_last_error(6); // ERROR_INVALID_HANDLE
    0
}

pub(crate) extern "win64" fn win64_virtual_query(
    address: *const u8,
    buffer: *mut MemoryBasicInformation,
    length: u64,
) -> u64 {
    let required = u64::try_from(core::mem::size_of::<MemoryBasicInformation>()).unwrap_or(48);
    if buffer.is_null() || length < required {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "VirtualQuery", 0);
        return 0;
    }
    const MEM_FREE_FLAG: u32 = 0x0001_0000;
    let addr_u64 = u64::try_from(address.addr()).unwrap_or(0);
    let page_addr = addr_u64 & !0xFFF;
    if page_addr >= WIN64_MAX_USER_ADDRESS {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        trace_named_call("kernel32.dll", "VirtualQuery", 0);
        return 0;
    }
    let Some(tracked) = with_runtime(|state| {
        let vm = state.virtual_memory.query(addr_u64);
        if vm.state != MEM_FREE_FLAG {
            return (vm, true);
        }
        if let Some(stack_mbi) = state.thread_manager.query_thread_stack_region(page_addr) {
            return (stack_mbi, true);
        }
        if let Some(mod_mbi) = state.module_loader.query_module_region(page_addr) {
            return (mod_mbi, true);
        }
        (vm, false)
    }) else {
        trace_named_call("kernel32.dll", "VirtualQuery", 0);
        return 0;
    };
    let info = if tracked.1 {
        tracked.0
    } else {
        match query_proc_self_maps_region_or_next(page_addr) {
            ProcMapsLookup::Hit(maps_mbi) => maps_mbi,
            ProcMapsLookup::FreeUntil(next_maps_start) => {
                let mut free_mbi = tracked.0;
                let tracked_end = page_addr.saturating_add(free_mbi.region_size);
                let gap_end = tracked_end
                    .min(next_maps_start)
                    .min(WIN64_MAX_USER_ADDRESS);
                free_mbi.base_address = page_addr;
                free_mbi.region_size = gap_end.saturating_sub(page_addr).max(0x1000);
                free_mbi
            }
        }
    };
    // SAFETY: `buffer` sudah dicek non-null dan `length >= size_of::<MemoryBasicInformation>()`.
    unsafe { buffer.write(info) };
    trace_named_call("kernel32.dll", "VirtualQuery", required);
    required
}

pub(super) extern "win64" fn win64_tls_alloc() -> u32 {
    let mut allocated = TLS_OUT_OF_INDEXES;
    'outer: for (word_idx, atomic_word) in PROCESS_TLS_ALLOCATED_MASK.iter().enumerate() {
        loop {
            let mask = atomic_word.load(Ordering::Acquire);
            let Some(bit_idx) = (0u32..64).find(|&b| (mask & (1u64 << b)) == 0) else {
                break;
            };
            if atomic_word
                .compare_exchange_weak(
                    mask,
                    mask | (1u64 << bit_idx),
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                let idx = u32::try_from(word_idx * 64).unwrap_or(0) + bit_idx;
                let slot_gen = PROCESS_TLS_GENERATIONS[usize::try_from(idx).unwrap_or(0)]
                    .fetch_add(1, Ordering::AcqRel)
                    .wrapping_add(1);
                let _ = with_current_thread(|ctx| {
                    ctx.tls_set_ptr_slot_gen(idx, core::ptr::null_mut(), slot_gen)
                });
                allocated = idx;
                break 'outer;
            }
        }
    }
    if allocated == TLS_OUT_OF_INDEXES {
        set_current_last_error(Win32Error::ERROR_NOT_ENOUGH_MEMORY.0);
    }
    trace_named_call("kernel32.dll", "TlsAlloc", u64::from(allocated));
    allocated
}

fn tls_index_allocated(index: u32) -> bool {
    let Ok(idx) = usize::try_from(index) else {
        return false;
    };
    let word = idx / 64;
    let bit = idx % 64;
    let Some(atomic_word) = PROCESS_TLS_ALLOCATED_MASK.get(word) else {
        return false;
    };
    (atomic_word.load(Ordering::Acquire) & (1u64 << bit)) != 0
}

pub(super) extern "win64" fn win64_tls_get_value(index: u32) -> *mut u8 {
    let valid = tls_index_allocated(index);
    let ptr = if valid {
        let slot_gen =
            PROCESS_TLS_GENERATIONS[usize::try_from(index).unwrap_or(0)].load(Ordering::Acquire);
        with_current_thread(|ctx| match ctx.tls_get_ptr_slot_gen(index, slot_gen) {
            Some(p) => {
                ctx.set_last_error(Win32Error::ERROR_SUCCESS.0);
                p
            }
            None => {
                ctx.set_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
                core::ptr::null_mut()
            }
        })
        .unwrap_or(core::ptr::null_mut())
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        core::ptr::null_mut()
    };
    crate::runtime::state::trace_hot_call(
        "kernel32.dll",
        "TlsGetValue",
        u64::try_from(ptr.addr()).unwrap_or(0),
    );
    ptr
}

pub(super) extern "win64" fn win64_tls_set_value(index: u32, value: *mut u8) -> i32 {
    let valid = tls_index_allocated(index);
    let ok = if valid {
        let slot_gen =
            PROCESS_TLS_GENERATIONS[usize::try_from(index).unwrap_or(0)].load(Ordering::Acquire);
        with_current_thread(|ctx| i32::from(ctx.tls_set_ptr_slot_gen(index, value, slot_gen)))
            .unwrap_or(0)
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        0
    };
    crate::runtime::state::trace_hot_call("kernel32.dll", "TlsSetValue", u64::try_from(ok).unwrap_or(0));
    ok
}

pub(super) extern "win64" fn win64_tls_free(index: u32) -> i32 {
    let ok = if let Ok(idx) = usize::try_from(index)
        && let Some(atomic_word) = PROCESS_TLS_ALLOCATED_MASK.get(idx / 64)
    {
        let bit = 1u64 << (idx % 64);
        let prev = atomic_word.fetch_and(!bit, Ordering::AcqRel);
        if (prev & bit) != 0 {
            let slot_gen = PROCESS_TLS_GENERATIONS[idx]
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            let _ = with_current_thread(|ctx| {
                ctx.tls_set_ptr_slot_gen(index, core::ptr::null_mut(), slot_gen)
            });
            1
        } else {
            set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
            0
        }
    } else {
        set_current_last_error(Win32Error::ERROR_INVALID_PARAMETER.0);
        0
    };
    trace_named_call("kernel32.dll", "TlsFree", u64::try_from(ok).unwrap_or(0));
    ok
}

/// security_attributes_inheritable - Membaca `SECURITY_ATTRIBUTES.bInheritHandle` (offset 16 Win64).
pub(crate) fn security_attributes_inheritable(ptr: *const u8) -> bool {
    if ptr.is_null() {
        return false;
    }
    // SAFETY: `SECURITY_ATTRIBUTES` Win64 berukuran 24 byte dengan `bInheritHandle` di offset 16.
    let inherit = unsafe { ptr.byte_add(16).cast::<i32>().read_unaligned() };
    inherit != 0
}

