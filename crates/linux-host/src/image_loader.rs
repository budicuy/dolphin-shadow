// Copyright (c) budicuy by dolphin developer 2026
//! Pemeta image PE32+, penambalan IAT, proteksi W^X `mprotect`, serta entry `inspect` dan `run`.

use core::arch::asm;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use portable_executable::{
    BASE_RELOCATION_DIRECTORY_INDEX, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE, PortableExecutable, SymbolLookup, VirtualAddress, apply_relocations,
};
use smallvec::SmallVec;
use windows_runtime::diagnostics::format_inspect_report;
use windows_runtime::symbol_registry::{ImportAuditReport, SymbolRegistry, SymbolStatus};

use crate::HostError;
use crate::ntsync_device::LinuxNtSyncDevice;
use crate::syscall::{
    FileDescriptor, MAP_ANONYMOUS, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
    sys_mmap, sys_mprotect, sys_munmap, sys_write,
};
use crate::thread_context::ThreadContext;
use crate::trap_thunk::{MissingSymbolDescriptor, TrapTable};
use crate::win64_api::{
    ActiveRuntimeGuard, RuntimeState, common_trap_stub_address, handler_address,
};

const PAGE_SIZE: usize = 4096;

/// SymbolTraceMode - Pilihan pelacakan panggilan API Win64 (menggantikan parameter `bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolTraceMode {
    /// Tidak mencetak baris `[CALL]` saat API Win64 dipanggil.
    Disabled,
    /// Mencetak `[CALL] <dll>!<simbol> -> 0x<hasil>` ke `stderr`.
    Enabled,
}

struct ReportBuffer {
    bytes: SmallVec<[u8; 1024]>,
}

impl ReportBuffer {
    fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }
}

impl core::fmt::Write for ReportBuffer {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

fn align_up_page(value: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = value.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

fn align_down_page(value: usize) -> usize {
    value & !(PAGE_SIZE - 1)
}

fn section_characteristics_to_prot(characteristics: u32) -> i32 {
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

fn signed_delta(actual: VirtualAddress, preferred: VirtualAddress) -> Result<i64, HostError> {
    let diff = actual.as_u64().wrapping_sub(preferred.as_u64());
    Ok(i64::from_ne_bytes(diff.to_ne_bytes()))
}

struct MappedImage {
    base: NonNull<u8>,
    len: NonZeroUsize,
}

impl Drop for MappedImage {
    fn drop(&mut self) {
        let _ = sys_munmap(self.base, self.len);
    }
}

fn copy_and_relocate_image(
    executable: &PortableExecutable<'_>,
    base: NonNull<u8>,
    mapped_len: NonZeroUsize,
) -> Result<(), HostError> {
    let image_size = usize::try_from(executable.size_of_image())
        .map_err(|_| HostError::IoError("image size overflow"))?;
    let header_size = usize::try_from(executable.size_of_headers())
        .map_err(|_| HostError::IoError("header size overflow"))?;
    let raw = executable.raw_bytes();
    if header_size > raw.len() || header_size > mapped_len.get() {
        return Err(HostError::IoError("PE header size exceeds buffer"));
    }

    // SAFETY: `base` baru dipetakan dengan `PROT_READ | PROT_WRITE` sepanjang `mapped_len`.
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
            .ok_or(HostError::IoError("section source range overflow"))?;
        let dst_end = dst_start
            .checked_add(copy_len)
            .ok_or(HostError::IoError("section destination range overflow"))?;
        if src_end > raw.len() || dst_end > image_size {
            return Err(HostError::IoError("section exceeds image bounds"));
        }
        // SAFETY: Kedua rentang sudah divalidasi dalam batas `raw` dan `base..base + mapped_len`.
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
        let delta = signed_delta(actual_base, executable.image_base())?;
        // SAFETY: `base` unik, writable, dan berukuran minimal `image_size` byte.
        let image_slice = unsafe { core::slice::from_raw_parts_mut(base.as_ptr(), image_size) };
        let _ = apply_relocations(image_slice, reloc_dir, delta)?;
    }

    Ok(())
}

fn build_missing_descriptors(report: &ImportAuditReport<'_>) -> SmallVec<[MissingSymbolDescriptor; 16]> {
    let mut descriptors = SmallVec::<[MissingSymbolDescriptor; 16]>::new();
    for entry in &report.entries {
        if entry.status != SymbolStatus::Missing {
            continue;
        }
        let mut library = SmallVec::<[u8; 32]>::new();
        library.extend_from_slice(entry.library_name.as_bytes());
        let (name, ordinal) = match entry.lookup {
            SymbolLookup::Name(text) => {
                let mut sym = SmallVec::<[u8; 64]>::new();
                sym.extend_from_slice(text.as_bytes());
                (Some(sym), None)
            }
            SymbolLookup::Ordinal(ord) => (None, Some(ord)),
        };
        descriptors.push(MissingSymbolDescriptor {
            library,
            name,
            ordinal,
        });
    }
    descriptors
}

fn patch_iat(
    base: NonNull<u8>,
    image_size: usize,
    report: &ImportAuditReport<'_>,
    trap_table: &TrapTable,
) -> Result<(), HostError> {
    let mut missing_cursor: usize = 0;
    for entry in &report.entries {
        let slot_offset = usize::try_from(entry.iat_slot_rva.as_u32())
            .map_err(|_| HostError::IoError("IAT slot RVA overflow"))?;
        let slot_end = slot_offset
            .checked_add(8)
            .ok_or(HostError::IoError("IAT slot end overflow"))?;
        if slot_end > image_size {
            return Err(HostError::IoError("IAT slot out of bounds"));
        }

        let target = match entry.status {
            SymbolStatus::Ready(id) => handler_address(id),
            SymbolStatus::Missing => {
                let addr = trap_table
                    .entry_address(missing_cursor)
                    .ok_or(HostError::TrapTableOverflow)?;
                missing_cursor = missing_cursor.saturating_add(1);
                addr
            }
        };

        // SAFETY: `slot_offset + 8 <= image_size <= mapped_len`, halaman masih `PROT_READ | PROT_WRITE`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                target.to_le_bytes().as_ptr(),
                base.byte_add(slot_offset).as_ptr(),
                8,
            );
        }
    }
    Ok(())
}

fn apply_section_protections(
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
            .ok_or(HostError::IoError("section empty page span"))?;

        // Hindari izin RWX bila tidak diminta secara eksplisit; untuk section standar gunakan W^X.
        let mut prot = section_characteristics_to_prot(section.characteristics);
        if (prot & PROT_EXEC) != 0 && (prot & PROT_WRITE) != 0 {
            prot &= !PROT_WRITE;
        }

        // SAFETY: `page_start` dan `page_len` selaras halaman dan berada di dalam `mapped_len`.
        let section_ptr = unsafe { base.byte_add(page_start) };
        sys_mprotect(section_ptr, page_len, prot).map_err(HostError::SyscallFailed)?;
    }

    Ok(())
}

/// inspect_executable - Mem-parse PE32+, mengaudit seluruh impor, dan menulis laporan ke `out_fd`.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `out_fd`: File descriptor tujuan laporan (umumnya `FileDescriptor::STANDARD_OUTPUT`).
///
/// # Returns
/// `Ok(())` bila inspeksi dan penulisan laporan berhasil.
///
/// # Errors
/// Mengembalikan `HostError::PortableExecutable` bila berkas bukan PE32+ valid,
/// atau `HostError::SyscallFailed` bila penulisan output gagal.
///
/// # Context
/// Operasi statis murni: tidak memetakan memori eksekusi dan tidak membuka `/dev/ntsync`.
pub fn inspect_executable(pe_bytes: &[u8], out_fd: FileDescriptor) -> Result<(), HostError> {
    let executable = PortableExecutable::parse(pe_bytes)?;
    executable.validate_image_layout()?;
    let imports = executable.parse_imports()?;
    let report = SymbolRegistry::milestone_zero().audit_imports(&imports);

    let mut buffer = ReportBuffer::new();
    format_inspect_report(&mut buffer, &executable, &report)
        .map_err(|_| HostError::IoError("failed to format inspect report"))?;

    let mut offset = 0usize;
    while offset < buffer.bytes.len() {
        let tail = buffer
            .bytes
            .get(offset..)
            .ok_or(HostError::IoError("report buffer slice error"))?;
        let written = sys_write(out_fd, tail).map_err(HostError::SyscallFailed)?;
        if written == 0 {
            return Err(HostError::IoError("short write emitting inspect report"));
        }
        offset = offset
            .checked_add(written)
            .ok_or(HostError::IoError("report write offset overflow"))?;
    }
    Ok(())
}

/// load_and_run_executable - Memetakan, merelokasi, menambal IAT, dan menjalankan PE32+ x86-64.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `trace_mode`: Mengaktifkan atau menonaktifkan jejak `[CALL]` pada `stderr`.
///
/// # Returns
/// Exit code `i32` yang dikembalikan entry point (bila tidak memanggil `ExitProcess`).
///
/// # Errors
/// Mengembalikan `HostError::NtSyncUnavailable` jika `/dev/ntsync` tidak tersedia,
/// atau varian `HostError` lain bila pemetaan/validasi gagal.
///
/// # Context
/// Wajib berjalan pada Linux x86-64 dengan `/dev/ntsync` aktif; tidak ada fallback Fsync/Esync.
pub fn load_and_run_executable(
    pe_bytes: &[u8],
    trace_mode: SymbolTraceMode,
) -> Result<i32, HostError> {
    let executable = PortableExecutable::parse(pe_bytes)?;
    executable.validate_image_layout()?;
    let imports = executable.parse_imports()?;
    let report = SymbolRegistry::milestone_zero().audit_imports(&imports);

    let ntsync = LinuxNtSyncDevice::open()?;
    let image_size = usize::try_from(executable.size_of_image())
        .map_err(|_| HostError::IoError("image size overflow"))?;
    let mapped_len = align_up_page(image_size).ok_or(HostError::IoError("invalid image size"))?;

    let base = sys_mmap(
        Some(executable.image_base()),
        mapped_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    )
    .map_err(HostError::SyscallFailed)?;
    let image = MappedImage {
        base,
        len: mapped_len,
    };

    copy_and_relocate_image(&executable, image.base, image.len)?;

    let missing_descriptors = build_missing_descriptors(&report);
    let trap_table = TrapTable::build(missing_descriptors, common_trap_stub_address())?;
    patch_iat(image.base, image_size, &report, &trap_table)?;
    apply_section_protections(&executable, image.base, image.len)?;

    let current_rsp: u64;
    // SAFETY: Membaca register `rsp` aktif tanpa efek samping untuk menginisialisasi `TEB.StackBase`.
    unsafe {
        asm!("mov {}, rsp", out(reg) current_rsp, options(nomem, nostack, preserves_flags));
    }
    let stack_limit = current_rsp.saturating_sub(0x0010_0000);
    let actual_base = u64::try_from(image.base.as_ptr().addr())
        .map_err(|_| HostError::IoError("image base exceeds 64-bit"))?;
    let mut thread_context = ThreadContext::allocate(actual_base, current_rsp, stack_limit)?;
    thread_context.install_gs()?;

    let mut runtime_state = RuntimeState::new(ntsync, thread_context, trap_table, trace_mode);
    let _runtime_guard = ActiveRuntimeGuard::install(&mut runtime_state);

    let entry_offset = usize::try_from(executable.entry_point_rva().as_u32())
        .map_err(|_| HostError::IoError("entry point offset overflow"))?;
    // SAFETY: `entry_offset` telah divalidasi `< size_of_image`, halaman `.text` berizin `PROT_EXEC`,
    // `GS` sudah menunjuk `TEB`, dan seluruh slot IAT sudah ditambal ke handler valid atau trap thunk.
    let entry_fn: extern "win64" fn() -> u32 =
        unsafe { core::mem::transmute(image.base.byte_add(entry_offset).as_ptr()) };
    let exit_code = entry_fn();
    Ok(i32::from_ne_bytes(exit_code.to_ne_bytes()))
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use portable_executable::{BASE_RELOCATION_DIRECTORY_INDEX, RelativeVirtualAddress};

    use super::*;

    #[test]
    fn image_loader_maps_and_relocates_synthetic_pe_at_non_preferred_base() {
        let preferred_base = 0x1_4000_0000u64;
        let mut pe_bytes = vec![0u8; 0x600];
        pe_bytes[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        pe_bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe_bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe_bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe_bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        pe_bytes[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        pe_bytes[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
        pe_bytes[0x98 + 16..0x98 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        pe_bytes[0x98 + 24..0x98 + 32].copy_from_slice(&preferred_base.to_le_bytes());
        pe_bytes[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe_bytes[0x98 + 56..0x98 + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        pe_bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe_bytes[0x98 + 68..0x98 + 70].copy_from_slice(&3u16.to_le_bytes());
        pe_bytes[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());

        let reloc_dir_off = 0x98 + 112 + BASE_RELOCATION_DIRECTORY_INDEX * 8;
        pe_bytes[reloc_dir_off..reloc_dir_off + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe_bytes[reloc_dir_off + 4..reloc_dir_off + 8].copy_from_slice(&12u32.to_le_bytes());

        let sec0 = 0x98 + 240;
        pe_bytes[sec0..sec0 + 8].copy_from_slice(b".data\0\0\0");
        pe_bytes[sec0 + 8..sec0 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe_bytes[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe_bytes[sec0 + 16..sec0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe_bytes[sec0 + 20..sec0 + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe_bytes[sec0 + 36..sec0 + 40].copy_from_slice(&(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE).to_le_bytes());

        let sec1 = sec0 + 40;
        pe_bytes[sec1..sec1 + 8].copy_from_slice(b".reloc\0\0");
        pe_bytes[sec1 + 8..sec1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe_bytes[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe_bytes[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe_bytes[sec1 + 20..sec1 + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe_bytes[sec1 + 36..sec1 + 40].copy_from_slice(&IMAGE_SCN_MEM_READ.to_le_bytes());

        let original_ptr = preferred_base + 0x1040;
        pe_bytes[0x200..0x208].copy_from_slice(&original_ptr.to_le_bytes());
        pe_bytes[0x400..0x404].copy_from_slice(&0x1000u32.to_le_bytes());
        pe_bytes[0x404..0x408].copy_from_slice(&12u32.to_le_bytes());
        pe_bytes[0x408..0x40A].copy_from_slice(&(10u16 << 12).to_le_bytes());

        let executable = match PortableExecutable::parse(&pe_bytes) {
            Ok(pe) => pe,
            Err(err) => panic!("expected synthetic PE to parse: {err:?}"),
        };
        assert_eq!(executable.entry_point_rva(), RelativeVirtualAddress::new(0x1000));

        let Some(mapped_len) = align_up_page(0x3000) else {
            panic!("invalid mapped len");
        };
        let base = match sys_mmap(
            None,
            mapped_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => panic!("expected mmap success: {err:?}"),
        };
        let mapped = MappedImage {
            base,
            len: mapped_len,
        };
        assert_eq!(
            copy_and_relocate_image(&executable, mapped.base, mapped.len),
            Ok(())
        );

        let mut relocated_bytes = [0u8; 8];
        // SAFETY: `mapped.base` valid dan readable pada offset `0x1000`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                mapped.base.byte_add(0x1000).as_ptr(),
                relocated_bytes.as_mut_ptr(),
                8,
            );
        }
        let actual_base = u64::try_from(mapped.base.as_ptr().addr()).unwrap_or(0);
        let expected_ptr = actual_base + 0x1040;
        assert_eq!(u64::from_le_bytes(relocated_bytes), expected_ptr);
    }
}
