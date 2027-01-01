// Copyright (c) budicuy by dolphin developer 2026
//! Multi-DLL loader PE32+ dengan `BuiltinModuleRegistry`, forwarder berantai, Static TLS, dan `DllMain`.

mod imports;
mod loader;
#[cfg(test)]
mod tests;
mod tls;

pub use tls::{PendingModuleCallback, execute_pending_callbacks};


extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use portable_executable::{
    BASE_RELOCATION_DIRECTORY_INDEX, ExportTarget,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PortableExecutable,
    RelativeVirtualAddress, SymbolLookup, VirtualAddress, apply_relocations,
};
use smallvec::SmallVec;
use windows_runtime::core::module_table::{
    BuiltinModuleRegistry, ModuleTable, normalize_ascii_lower,
};
use windows_runtime::core::nt_types::ModuleHandle;

use crate::HostError;
use crate::platform::filesystem::HostFilesystem;
use crate::platform::syscall::{
    O_CLOEXEC, O_RDONLY, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE, sys_close, sys_fstat_size,
    sys_mprotect, sys_munmap, sys_openat, sys_read,
};
use crate::platform::trap_thunk::TrapTable;

pub(super) const PAGE_SIZE: usize = 4096;
pub(super) const MAX_FORWARD_DEPTH: usize = 16;

/// DllCallReason - Alasan pemanggilan `DllMain` / TLS callback sesuai ABI Windows.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DllCallReason {
    /// Proses atau DLL sedang dilepas (`DLL_PROCESS_DETACH`).
    ProcessDetach = 0,
    /// Proses atau DLL baru selesai dimuat (`DLL_PROCESS_ATTACH`).
    ProcessAttach = 1,
    /// Thread sekunder baru berjalan (`DLL_THREAD_ATTACH`).
    ThreadAttach = 2,
    /// Thread sekunder akan berakhir (`DLL_THREAD_DETACH`).
    ThreadDetach = 3,
}

#[derive(Clone, Debug)]
pub(super) struct CachedExport {
    pub(super) ordinal: u32,
    pub(super) name: Option<SmallVec<[u8; 64]>>,
    pub(super) rva: Option<RelativeVirtualAddress>,
    pub(super) forwarder: Option<SmallVec<[u8; 96]>>,
}

pub(super) struct LoadedImageData {
    pub(super) handle: ModuleHandle,
    pub(super) base: NonNull<u8>,
    pub(super) mapped_len: NonZeroUsize,
    pub(super) image_size: usize,
    pub(super) entry_point_rva: RelativeVirtualAddress,
    pub(super) is_dll: bool,
    pub(super) exports: SmallVec<[CachedExport; 32]>,
    pub(super) tls_callbacks: SmallVec<[VirtualAddress; 8]>,
    pub(super) tls_slot: Option<u32>,
    pub(super) tls_template: Vec<u8>,
    pub(super) tls_zero_fill: usize,
    pub(super) pdata_dir: Option<(RelativeVirtualAddress, usize)>,
    pub(super) rsrc_dir: Option<(RelativeVirtualAddress, u32)>,
    pub(super) readable_spans: SmallVec<[(u32, u32); 16]>,
}

/// StaticTlsTemplate - Snapshot template Static TLS satu modul untuk diinisialisasi di thread baru.
#[derive(Clone, Debug)]
pub struct StaticTlsTemplate {
    /// Indeks slot `gs:[0x58][slot]`.
    pub slot: u32,
    /// Byte template awal dari berkas PE32+.
    pub data: Vec<u8>,
    /// Jumlah byte nol tambahan setelah `data`.
    pub zero_fill: usize,
}

impl Drop for LoadedImageData {
    fn drop(&mut self) {
        let _ = sys_munmap(self.base, self.mapped_len);
    }
}

pub(super) fn align_up_page(value: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = value.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

pub(super) fn align_down_page(value: usize) -> usize {
    value & !(PAGE_SIZE - 1)
}

pub(super) fn section_characteristics_to_prot(characteristics: u32) -> i32 {
    let mut prot = PROT_NONE;
    if (characteristics & IMAGE_SCN_MEM_READ) != 0 {
        prot |= PROT_READ;
    }
    if (characteristics & IMAGE_SCN_MEM_WRITE) != 0 {
        prot |= PROT_WRITE;
    }
    if (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

pub(super) fn section_characteristics_to_win32_prot(characteristics: u32) -> u32 {
    let r = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    let w = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    let x = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    match (x, w, r) {
        (true, true, _) => 0x40,  // PAGE_EXECUTE_READWRITE
        (true, false, true) => 0x20,  // PAGE_EXECUTE_READ
        (true, false, false) => 0x10, // PAGE_EXECUTE
        (false, true, _) => 0x04, // PAGE_READWRITE
        (false, false, true) => 0x02, // PAGE_READONLY
        (false, false, false) => 0x01, // PAGE_NOACCESS
    }
}

pub(super) fn signed_delta(actual: VirtualAddress, preferred: VirtualAddress) -> i64 {
    let diff = actual.as_u64().wrapping_sub(preferred.as_u64());
    i64::from_ne_bytes(diff.to_ne_bytes())
}

pub(super) fn read_file_bytes(path_nul: &[u8]) -> Result<Vec<u8>, HostError> {
    let fd = sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        path_nul,
        O_RDONLY | O_CLOEXEC,
        0,
    )
    .map_err(HostError::SyscallFailed)?;
    let size_u64 = match sys_fstat_size(fd) {
        Ok(size) => size,
        Err(err) => {
            let _ = sys_close(fd);
            return Err(HostError::SyscallFailed(err));
        }
    };
    let size = match usize::try_from(size_u64) {
        Ok(len) => len,
        Err(_) => {
            let _ = sys_close(fd);
            return Err(HostError::IoError("DLL size exceeds address space"));
        }
    };
    let mut contents = vec![0u8; size];
    let mut offset = 0usize;
    while offset < size {
        let Some(slice) = contents.get_mut(offset..) else {
            let _ = sys_close(fd);
            return Err(HostError::IoError("DLL read slice out of bounds"));
        };
        match sys_read(fd, slice) {
            Ok(0) => {
                contents.truncate(offset);
                break;
            }
            Ok(read_bytes) => {
                offset = offset.saturating_add(read_bytes);
            }
            Err(err) => {
                let _ = sys_close(fd);
                return Err(HostError::SyscallFailed(err));
            }
        }
    }
    let _ = sys_close(fd);
    Ok(contents)
}

pub(super) fn copy_and_relocate(
    executable: &PortableExecutable<'_>,
    base: NonNull<u8>,
    mapped_len: NonZeroUsize,
) -> Result<VirtualAddress, HostError> {
    let image_size = usize::try_from(executable.size_of_image())
        .map_err(|_| HostError::IoError("image size overflow"))?;
    let header_size = usize::try_from(executable.size_of_headers())
        .map_err(|_| HostError::IoError("header size overflow"))?;
    let raw = executable.raw_bytes();
    if header_size > raw.len() || header_size > mapped_len.get() {
        return Err(HostError::IoError("PE header size exceeds buffer"));
    }

    // SAFETY: `base` baru dipetakan `PROT_READ | PROT_WRITE` sepanjang `mapped_len`.
    unsafe {
        core::ptr::copy_nonoverlapping(raw.as_ptr(), base.as_ptr(), header_size);
    }

    for section in executable.sections() {
        if section.size_of_raw_data == 0 {
            continue;
        }
        let src_start = usize::try_from(section.pointer_to_raw_data)
            .map_err(|_| HostError::IoError("section raw offset overflow"))?;
        let copy_len = usize::try_from(section.size_of_raw_data)
            .map_err(|_| HostError::IoError("section raw size overflow"))?;
        let dst_start = usize::try_from(section.virtual_address.as_u32())
            .map_err(|_| HostError::IoError("section virtual offset overflow"))?;
        let src_end = src_start
            .checked_add(copy_len)
            .ok_or(HostError::IoError("section source overflow"))?;
        let dst_end = dst_start
            .checked_add(copy_len)
            .ok_or(HostError::IoError("section destination overflow"))?;
        if src_end > raw.len() || dst_end > image_size {
            return Err(HostError::IoError("section exceeds image bounds"));
        }
        // SAFETY: Rentang sumber dan tujuan sudah divalidasi.
        unsafe {
            core::ptr::copy_nonoverlapping(
                raw.as_ptr().add(src_start),
                base.byte_add(dst_start).as_ptr(),
                copy_len,
            );
        }
    }

    let actual_base = VirtualAddress::new(
        u64::try_from(base.as_ptr().addr())
            .map_err(|_| HostError::IoError("mapped base exceeds 64-bit"))?,
    );
    if actual_base != executable.image_base()
        && let Some(reloc_dir) = executable.data_directory(BASE_RELOCATION_DIRECTORY_INDEX)
    {
        let delta = signed_delta(actual_base, executable.image_base());
        // SAFETY: `base` unik, writable, dan berukuran minimal `image_size` byte.
        let image_slice = unsafe { core::slice::from_raw_parts_mut(base.as_ptr(), image_size) };
        let _ = apply_relocations(image_slice, reloc_dir, delta)?;
    }

    Ok(actual_base)
}

pub(super) fn apply_section_protections(
    executable: &PortableExecutable<'_>,
    base: NonNull<u8>,
    mapped_len: NonZeroUsize,
) -> Result<(), HostError> {
    let header_len = usize::try_from(executable.size_of_headers())
        .ok()
        .and_then(align_up_page)
        .unwrap_or(mapped_len);
    sys_mprotect(base, header_len.min(mapped_len), PROT_READ).map_err(HostError::SyscallFailed)?;

    for section in executable.sections() {
        let span = section.virtual_size.max(section.size_of_raw_data);
        if span == 0 {
            continue;
        }
        let raw_start = usize::try_from(section.virtual_address.as_u32())
            .map_err(|_| HostError::IoError("section VA overflow"))?;
        let raw_span =
            usize::try_from(span).map_err(|_| HostError::IoError("section span overflow"))?;
        let page_start = align_down_page(raw_start);
        let page_end = raw_start
            .checked_add(raw_span)
            .and_then(align_up_page)
            .map(NonZeroUsize::get)
            .ok_or(HostError::IoError("section page end overflow"))?;
        let page_len = page_end
            .checked_sub(page_start)
            .and_then(NonZeroUsize::new)
            .ok_or(HostError::IoError("empty section page span"))?;

        let prot = section_characteristics_to_prot(section.characteristics);

        // SAFETY: Rentang halaman berada di dalam `mapped_len`.
        let section_ptr = unsafe { base.byte_add(page_start) };
        sys_mprotect(section_ptr, page_len, prot).map_err(HostError::SyscallFailed)?;
    }

    Ok(())
}

pub(super) fn cache_exports(executable: &PortableExecutable<'_>) -> Result<SmallVec<[CachedExport; 32]>, HostError> {
    let export_table = executable.parse_exports()?;
    let mut cached = SmallVec::new();
    for symbol in export_table.symbols {
        let name = symbol.name.map(|text| {
            let mut buf = SmallVec::<[u8; 64]>::new();
            buf.extend_from_slice(text.as_bytes());
            buf
        });
        let (rva, forwarder) = match symbol.target {
            ExportTarget::Rva(addr) => (Some(addr), None),
            ExportTarget::Forwarder(text) => {
                let mut fwd = SmallVec::<[u8; 96]>::new();
                fwd.extend_from_slice(text.as_bytes());
                (None, Some(fwd))
            }
        };
        cached.push(CachedExport {
            ordinal: symbol.ordinal,
            name,
            rva,
            forwarder,
        });
    }
    Ok(cached)
}


pub(super) fn split_forwarder(text: &str) -> Option<(&str, SymbolLookup<'_>)> {
    let dot_pos = text.rfind('.')?;
    let dll_stem = text.get(..dot_pos)?;
    let target = text.get(dot_pos + 1..)?;
    if let Some(ord_str) = target.strip_prefix('#') {
        let ordinal = ord_str.parse::<u16>().ok()?;
        Some((dll_stem, SymbolLookup::Ordinal(ordinal)))
    } else {
        Some((dll_stem, SymbolLookup::Name(target)))
    }
}

pub(super) fn ensure_dll_extension(stem: &str) -> SmallVec<[u8; 64]> {
    let mut name = normalize_ascii_lower(stem);
    let has_known_ext = name.ends_with(b".dll")
        || name.ends_with(b".drv")
        || name.ends_with(b".exe")
        || name.ends_with(b".sys")
        || name.ends_with(b".ocx")
        || name.ends_with(b".cpl");
    if !has_known_ext {
        name.extend_from_slice(b".dll");
    }
    name
}


/// ModuleLoader - Pengelola multi-DLL, builtin host hooks, ekspor/forwarder, Static TLS, dan `DllMain`.
pub struct ModuleLoader {
    pub(super) builtins: BuiltinModuleRegistry,
    pub(super) modules: ModuleTable,
    pub(super) images: SmallVec<[LoadedImageData; 16]>,
    pub(super) trap_tables: SmallVec<[TrapTable; 16]>,
    pub(super) next_trap_index: u32,
    pub(super) filesystem: HostFilesystem,
    pub(super) dll_directory: Option<SmallVec<[u8; 256]>>,
    pub(super) exe_directory: Option<SmallVec<[u8; 256]>>,
    pub(super) system32_override_dlls: SmallVec<[SmallVec<[u8; 64]>; 4]>,
    pub(super) module_section_prots: Vec<(ModuleHandle, u32, u32, u32)>,
    pub(super) module_page_prots: Vec<(ModuleHandle, u64, u32)>,
    pub(super) common_trap_handler: VirtualAddress,
    pub(super) next_tls_slot: u32,
    pub(super) pending_tls_templates: SmallVec<[StaticTlsTemplate; 8]>,
}

