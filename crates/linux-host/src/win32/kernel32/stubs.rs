// Copyright (c) budicuy by dolphin developer 2026
//! Stub terinstrumentasi `define_traced_stub!` untuk sisa simbol dingin `kernel32.dll` Wave 3A.

use super::*;

use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::VirtualAddress;

use crate::define_traced_stub;
use crate::runtime::traced_stub::StubReturnKind;

pub(super) const LOGICAL_CPU_COUNT: usize = 8;

/// GroupAffinityLayout - Layout ABI `GROUP_AFFINITY` Windows x64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct GroupAffinityLayout {
    pub(super) mask: u64,
    pub(super) group: u16,
    pub(super) reserved: [u16; 3],
}

const _: () = assert!(core::mem::size_of::<GroupAffinityLayout>() == 16);

/// ProcessorRelationshipEntry - Layout ABI `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` (Core/Package, 48 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ProcessorRelationshipEntry {
    pub(super) relationship: u32,
    pub(super) size: u32,
    pub(super) flags: u8,
    pub(super) efficiency_class: u8,
    pub(super) reserved: [u8; 20],
    pub(super) group_count: u16,
    pub(super) group_mask: GroupAffinityLayout,
}

const _: () = assert!(core::mem::size_of::<ProcessorRelationshipEntry>() == 48);
const _: () = assert!(core::mem::offset_of!(ProcessorRelationshipEntry, group_count) == 30);
const _: () = assert!(core::mem::offset_of!(ProcessorRelationshipEntry, group_mask) == 32);

/// NumaNodeRelationshipEntry - Layout ABI `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` (NUMA, 48 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct NumaNodeRelationshipEntry {
    pub(super) relationship: u32,
    pub(super) size: u32,
    pub(super) node_number: u32,
    pub(super) reserved: [u8; 18],
    pub(super) group_count: u16,
    pub(super) group_mask: GroupAffinityLayout,
}

const _: () = assert!(core::mem::size_of::<NumaNodeRelationshipEntry>() == 48);
const _: () = assert!(core::mem::offset_of!(NumaNodeRelationshipEntry, group_mask) == 32);

/// ProcessorGroupInfoLayout - Layout ABI `PROCESSOR_GROUP_INFO` Windows x64 (48 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ProcessorGroupInfoLayout {
    pub(super) maximum_processor_count: u8,
    pub(super) active_processor_count: u8,
    pub(super) reserved: [u8; 38],
    pub(super) active_processor_mask: u64,
}

const _: () = assert!(core::mem::size_of::<ProcessorGroupInfoLayout>() == 48);
const _: () = assert!(core::mem::offset_of!(ProcessorGroupInfoLayout, active_processor_mask) == 40);

/// GroupRelationshipEntry - Layout ABI `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` (`RelationGroup`, 80 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct GroupRelationshipEntry {
    pub(super) relationship: u32,
    pub(super) size: u32,
    pub(super) maximum_group_count: u16,
    pub(super) active_group_count: u16,
    pub(super) reserved: [u8; 20],
    pub(super) group_info: ProcessorGroupInfoLayout,
}

const _: () = assert!(core::mem::size_of::<GroupRelationshipEntry>() == 80);
const _: () = assert!(core::mem::offset_of!(GroupRelationshipEntry, group_info) == 32);

/// ByHandleFileInformationLayout - Layout ABI `BY_HANDLE_FILE_INFORMATION` Windows x64 (52 byte).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ByHandleFileInformationLayout {
    pub(super) dw_file_attributes: u32,
    pub(super) ft_creation_low: u32,
    pub(super) ft_creation_high: u32,
    pub(super) ft_last_access_low: u32,
    pub(super) ft_last_access_high: u32,
    pub(super) ft_last_write_low: u32,
    pub(super) ft_last_write_high: u32,
    pub(super) dw_volume_serial_number: u32,
    pub(super) n_file_size_high: u32,
    pub(super) n_file_size_low: u32,
    pub(super) n_number_of_links: u32,
    pub(super) n_file_index_high: u32,
    pub(super) n_file_index_low: u32,
}

const _: () = assert!(core::mem::size_of::<ByHandleFileInformationLayout>() == 52);

/// MemoryStatusLayout - Layout ABI `MEMORYSTATUS` Windows x64 (56 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct MemoryStatusLayout {
    pub(super) dw_length: u32,
    pub(super) dw_memory_load: u32,
    pub(super) dw_total_phys: u64,
    pub(super) dw_avail_phys: u64,
    pub(super) dw_total_page_file: u64,
    pub(super) dw_avail_page_file: u64,
    pub(super) dw_total_virtual: u64,
    pub(super) dw_avail_virtual: u64,
}

const _: () = assert!(core::mem::size_of::<MemoryStatusLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(MemoryStatusLayout, dw_total_phys) == 8);

pub(super) static NEXT_POOL_HANDLE: AtomicU64 = AtomicU64::new(0x5450_5000_0000_0001);
pub(super) static NEXT_CLEANUP_HANDLE: AtomicU64 = AtomicU64::new(0x5450_4300_0000_0001);

pub(super) extern "win64" fn k32_create_threadpool(_reserved: *mut u8) -> u64 {
    let h = NEXT_POOL_HANDLE.fetch_add(1, Ordering::Relaxed);
    super::trace_named_call("kernel32.dll", "CreateThreadpool", h);
    h
}

pub(super) extern "win64" fn k32_create_threadpool_cleanup_group() -> u64 {
    let h = NEXT_CLEANUP_HANDLE.fetch_add(1, Ordering::Relaxed);
    super::trace_named_call("kernel32.dll", "CreateThreadpoolCleanupGroup", h);
    h
}

pub(super) extern "win64" fn k32_set_process_affinity_mask(_process: u64, mask: u64) -> i32 {
    if mask == 0 {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        super::trace_named_call("kernel32.dll", "SetProcessAffinityMask", 0);
        return 0;
    }
    super::trace_named_call("kernel32.dll", "SetProcessAffinityMask", 1);
    1
}

pub(super) extern "win64" fn k32_set_threadpool_thread_minimum(_ptpp: u64, _cthrd_mic: u32) -> i32 {
    super::trace_named_call("kernel32.dll", "SetThreadpoolThreadMinimum", 1);
    1
}

pub(super) extern "win64" fn k32_get_logical_processor_information_ex(
    relationship: u32,
    buffer: *mut u8,
    returned_length: *mut u32,
) -> i32 {
    if returned_length.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let core_sz = u32::try_from(core::mem::size_of::<ProcessorRelationshipEntry>()).unwrap_or(48);
    let numa_sz = u32::try_from(core::mem::size_of::<NumaNodeRelationshipEntry>()).unwrap_or(48);
    let grp_sz = u32::try_from(core::mem::size_of::<GroupRelationshipEntry>()).unwrap_or(80);
    let cores_total = core_sz.saturating_mul(u32::try_from(LOGICAL_CPU_COUNT).unwrap_or(8));

    let needed = match relationship {
        0 => cores_total,
        1 => numa_sz,
        3 => core_sz,
        4 => grp_sz,
        0xFFFF => cores_total
            .saturating_add(numa_sz)
            .saturating_add(core_sz)
            .saturating_add(grp_sz),
        _ => 0,
    };
    // SAFETY: `returned_length` telah diverifikasi non-null.
    let provided = unsafe { returned_length.read_unaligned() };
    // SAFETY: `returned_length` non-null dan writable 4 byte.
    unsafe { returned_length.write_unaligned(needed) };
    if needed == 0 {
        return 1;
    }
    if buffer.is_null() || provided < needed {
        super::set_current_last_error(ERROR_INSUFFICIENT_BUFFER);
        super::trace_named_call(
            "kernel32.dll",
            "GetLogicalProcessorInformationEx",
            0,
        );
        return 0;
    }
    let mut offset = 0usize;
    let include_cores = relationship == 0 || relationship == 0xFFFF;
    let include_numa = relationship == 1 || relationship == 0xFFFF;
    let include_pkg = relationship == 3 || relationship == 0xFFFF;
    let include_group = relationship == 4 || relationship == 0xFFFF;

    if include_cores {
        for idx in 0..LOGICAL_CPU_COUNT {
            let entry = ProcessorRelationshipEntry {
                relationship: 0,
                size: core_sz,
                flags: 0,
                efficiency_class: 0,
                reserved: [0; 20],
                group_count: 1,
                group_mask: GroupAffinityLayout {
                    mask: 1u64 << idx,
                    group: 0,
                    reserved: [0; 3],
                },
            };
            // SAFETY: `provided >= needed` menjamin `offset + size_of::<ProcessorRelationshipEntry>() <= provided`.
            unsafe {
                buffer
                    .add(offset)
                    .cast::<ProcessorRelationshipEntry>()
                    .write_unaligned(entry);
            }
            offset = offset.saturating_add(core::mem::size_of::<ProcessorRelationshipEntry>());
        }
    }
    if include_numa {
        let entry = NumaNodeRelationshipEntry {
            relationship: 1,
            size: numa_sz,
            node_number: 0,
            reserved: [0; 18],
            group_count: 0,
            group_mask: GroupAffinityLayout {
                mask: 0xFF,
                group: 0,
                reserved: [0; 3],
            },
        };
        // SAFETY: `provided >= needed` menjamin kapasitas cukup untuk `NumaNodeRelationshipEntry`.
        unsafe {
            buffer
                .add(offset)
                .cast::<NumaNodeRelationshipEntry>()
                .write_unaligned(entry);
        }
        offset = offset.saturating_add(core::mem::size_of::<NumaNodeRelationshipEntry>());
    }
    if include_pkg {
        let entry = ProcessorRelationshipEntry {
            relationship: 3,
            size: core_sz,
            flags: 0,
            efficiency_class: 0,
            reserved: [0; 20],
            group_count: 1,
            group_mask: GroupAffinityLayout {
                mask: 0xFF,
                group: 0,
                reserved: [0; 3],
            },
        };
        // SAFETY: `provided >= needed` menjamin kapasitas cukup untuk `ProcessorRelationshipEntry`.
        unsafe {
            buffer
                .add(offset)
                .cast::<ProcessorRelationshipEntry>()
                .write_unaligned(entry);
        }
        offset = offset.saturating_add(core::mem::size_of::<ProcessorRelationshipEntry>());
    }
    if include_group {
        let entry = GroupRelationshipEntry {
            relationship: 4,
            size: grp_sz,
            maximum_group_count: 1,
            active_group_count: 1,
            reserved: [0; 20],
            group_info: ProcessorGroupInfoLayout {
                maximum_processor_count: u8::try_from(LOGICAL_CPU_COUNT).unwrap_or(8),
                active_processor_count: u8::try_from(LOGICAL_CPU_COUNT).unwrap_or(8),
                reserved: [0; 38],
                active_processor_mask: 0xFF,
            },
        };
        // SAFETY: `provided >= needed` menjamin kapasitas cukup untuk `GroupRelationshipEntry`.
        unsafe {
            buffer
                .add(offset)
                .cast::<GroupRelationshipEntry>()
                .write_unaligned(entry);
        }
    }
    super::trace_named_call("kernel32.dll", "GetLogicalProcessorInformationEx", 1);
    1
}

pub(super) extern "win64" fn k32_get_overlapped_result(
    h_file: u64,
    lp_overlapped: *const super::OverlappedLayout,
    lp_bytes_transferred: *mut u32,
    b_wait: i32,
) -> i32 {
    const STATUS_PENDING: u64 = 0x0000_0103;
    const STATUS_CANCELLED: u64 = 0xC000_0120;
    const STATUS_PIPE_BROKEN: u64 = 0xC000_014B;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_OPERATION_ABORTED: u32 = 995;
    const ERROR_IO_INCOMPLETE: u32 = 996;
    const ERROR_GEN_FAILURE: u32 = 31;
    if lp_overlapped.is_null() || lp_bytes_transferred.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `lp_overlapped` diverifikasi non-null 32 byte.
    let mut ov = unsafe { lp_overlapped.read_unaligned() };
    if crate::runtime::hid_hook::is_hid_handle(h_file) {
        // SAFETY: `lp_overlapped` telah diverifikasi non-null 32 byte valid.
        let _ = unsafe { crate::runtime::hid_hook::poll_hid_overlapped(h_file, lp_overlapped, b_wait != 0) };
        // SAFETY: Baca ulang `OVERLAPPED` setelah polling backend HID.
        ov = unsafe { lp_overlapped.read_unaligned() };
    } else if ov.internal == STATUS_PENDING && b_wait != 0 {
        let wait_handle = {
            let clean = ov.h_event & !1u64;
            if clean != 0 { clean } else { h_file }
        };
        if wait_handle != 0 {
            let _ = super::win64_wait_for_single_object(wait_handle, u32::MAX);
        }
        // SAFETY: Baca ulang `OVERLAPPED` setelah menunggu event selesai.
        ov = unsafe { lp_overlapped.read_unaligned() };
    }
    if ov.internal == STATUS_PENDING {
        super::set_current_last_error(ERROR_IO_INCOMPLETE);
        super::trace_named_call("kernel32.dll", "GetOverlappedResult", 0);
        return 0;
    }
    let status32 = ov.internal & 0xFFFF_FFFF;
    if status32 >= 0x8000_0000 {
        let err = if status32 == STATUS_PIPE_BROKEN {
            ERROR_BROKEN_PIPE
        } else if status32 == STATUS_CANCELLED {
            ERROR_OPERATION_ABORTED
        } else {
            ERROR_GEN_FAILURE
        };
        super::set_current_last_error(err);
        super::trace_named_call("kernel32.dll", "GetOverlappedResult", 0);
        return 0;
    }
    let transferred = u32::try_from(ov.internal_high).unwrap_or(u32::MAX);
    // SAFETY: `lp_bytes_transferred` diverifikasi non-null writable 4 byte.
    unsafe { lp_bytes_transferred.write_unaligned(transferred) };
    super::trace_named_call("kernel32.dll", "GetOverlappedResult", 1);
    1
}

pub(super) extern "win64" fn k32_get_file_information_by_handle(
    h_file: u64,
    lp_info: *mut ByHandleFileInformationLayout,
) -> i32 {
    if lp_info.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = super::file_fd_for_handle(windows_runtime::core::nt_types::Handle(h_file))
    else {
        super::set_current_last_error(
            windows_runtime::core::nt_types::Win32Error::ERROR_INVALID_HANDLE.0,
        );
        return 0;
    };
    let Ok(st) = crate::platform::syscall::sys_fstat_info(fd) else {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let to_ft = |sec: i64| -> (u32, u32) {
        let ticks = u64::try_from(sec.saturating_add(EPOCH_DIFF_SECS).max(0))
            .unwrap_or(0)
            .saturating_mul(10_000_000);
        (
            u32::try_from(ticks & 0xFFFF_FFFF).unwrap_or(0),
            u32::try_from(ticks >> 32).unwrap_or(0),
        )
    };
    let (c_lo, c_hi) = to_ft(st.st_ctime_sec);
    let (a_lo, a_hi) = to_ft(st.st_atime_sec);
    let (w_lo, w_hi) = to_ft(st.st_mtime_sec);
    let size_u64 = u64::try_from(st.st_size.max(0)).unwrap_or(0);
    let is_dir = (st.st_mode & crate::platform::syscall::S_IFMT) == crate::platform::syscall::S_IFDIR;
    let out = ByHandleFileInformationLayout {
        dw_file_attributes: if is_dir { 0x10 } else { 0x80 },
        ft_creation_low: c_lo,
        ft_creation_high: c_hi,
        ft_last_access_low: a_lo,
        ft_last_access_high: a_hi,
        ft_last_write_low: w_lo,
        ft_last_write_high: w_hi,
        dw_volume_serial_number: u32::try_from(st.st_dev & 0xFFFF_FFFF).unwrap_or(1),
        n_file_size_high: u32::try_from(size_u64 >> 32).unwrap_or(0),
        n_file_size_low: u32::try_from(size_u64 & 0xFFFF_FFFF).unwrap_or(0),
        n_number_of_links: u32::try_from(st.st_nlink.min(u64::from(u32::MAX))).unwrap_or(1),
        n_file_index_high: u32::try_from(st.st_ino >> 32).unwrap_or(0),
        n_file_index_low: u32::try_from(st.st_ino & 0xFFFF_FFFF).unwrap_or(0),
    };
    // SAFETY: `lp_info` non-null dan writable 52 byte.
    unsafe { lp_info.write_unaligned(out) };
    super::trace_named_call("kernel32.dll", "GetFileInformationByHandle", 1);
    1
}

pub(super) extern "win64" fn k32_file_time_to_local_file_time(
    src: *const [u32; 2],
    dst: *mut [u32; 2],
) -> i32 {
    if src.is_null() || dst.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: Kedua pointer `FILETIME` 8 byte diverifikasi non-null.
    unsafe { dst.write_unaligned(src.read_unaligned()) };
    1
}

pub(super) extern "win64" fn k32_file_time_to_system_time(src: *const [u32; 2], dst: *mut [u16; 8]) -> i32 {
    if src.is_null() || dst.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `src` menunjuk 8 byte `FILETIME` dan `dst` menunjuk 16 byte `SYSTEMTIME`.
    unsafe {
        let raw = src.read_unaligned();
        let ft = (u64::from(raw[1]) << 32) | u64::from(raw[0]);
        dst.write_unaligned(super::filetime_to_system_time_fields(ft));
    }
    1
}

pub(super) extern "win64" fn k32_system_time_to_file_time(src: *const [u16; 8], dst: *mut [u32; 2]) -> i32 {
    if src.is_null() || dst.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `src` menunjuk 16 byte `SYSTEMTIME` valid.
    let st = unsafe { src.read_unaligned() };
    let Some(ft) = super::system_time_fields_to_filetime(st) else {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let lo = u32::try_from(ft & 0xFFFF_FFFF).unwrap_or(0);
    let hi = u32::try_from(ft >> 32).unwrap_or(0);
    // SAFETY: `dst` menunjuk 8 byte `FILETIME` writable.
    unsafe { dst.write_unaligned([lo, hi]) };
    1
}

pub(super) extern "win64" fn k32_system_time_to_tz_specific_local_time(
    tz_info: *const i32,
    utc_time: *const [u16; 8],
    local_time: *mut [u16; 8],
) -> i32 {
    if utc_time.is_null() || local_time.is_null() {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `utc_time` menunjuk 16 byte `SYSTEMTIME` valid.
    let st = unsafe { utc_time.read_unaligned() };
    let Some(ft_utc) = super::system_time_fields_to_filetime(st) else {
        super::set_current_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let bias_mins: i64 = if tz_info.is_null() {
        0
    } else {
        // SAFETY: Field pertama `TIME_ZONE_INFORMATION` adalah `Bias: LONG (i32)`.
        i64::from(unsafe { tz_info.read_unaligned() })
    };
    let delta_100ns = bias_mins.saturating_mul(600_000_000);
    let ft_local = if delta_100ns >= 0 {
        ft_utc.saturating_sub(u64::try_from(delta_100ns).unwrap_or(0))
    } else {
        ft_utc.saturating_add(delta_100ns.unsigned_abs())
    };
    // SAFETY: `local_time` menunjuk 16 byte `SYSTEMTIME` writable.
    unsafe { local_time.write_unaligned(super::filetime_to_system_time_fields(ft_local)) };
    1
}

pub(super) extern "win64" fn k32_global_memory_status(lp_buf: *mut MemoryStatusLayout) {
    if lp_buf.is_null() {
        return;
    }
    let total_phys: u64 = 16 * 1024 * 1024 * 1024;
    let avail_phys: u64 = 8 * 1024 * 1024 * 1024;
    let total_virt: u64 = 128 * 1024 * 1024 * 1024;
    // SAFETY: `lp_buf` non-null dan writable 56 byte.
    unsafe {
        lp_buf.write_unaligned(MemoryStatusLayout {
            dw_length: u32::try_from(core::mem::size_of::<MemoryStatusLayout>()).unwrap_or(56),
            dw_memory_load: 50,
            dw_total_phys: total_phys,
            dw_avail_phys: avail_phys,
            dw_total_page_file: total_phys.saturating_mul(2),
            dw_avail_page_file: avail_phys.saturating_mul(2),
            dw_total_virtual: total_virt,
            dw_avail_virtual: total_virt / 2,
        });
    }
}

pub(super) extern "win64" fn k32_get_dynamic_time_zone_information(lp_tz: *mut u8) -> u32 {
    const DTZI_SIZE: usize = 432;
    if lp_tz.is_null() {
        return u32::MAX;
    }
    // SAFETY: `DYNAMIC_TIME_ZONE_INFORMATION` berukuran tepat 432 byte di Windows x64.
    unsafe {
        core::ptr::write_bytes(lp_tz, 0, DTZI_SIZE);
        // StandardName (+4), DaylightName (+88), TimeZoneKeyName (+172) = "UTC\0".
        let utc: [u16; 4] = [u16::from(b'U'), u16::from(b'T'), u16::from(b'C'), 0];
        for off in [4usize, 88, 172] {
            for (i, &ch) in utc.iter().enumerate() {
                lp_tz.add(off + i * 2).cast::<u16>().write_unaligned(ch);
            }
        }
    }
    0 // TIME_ZONE_ID_UNKNOWN (UTC)
}

pub(super) extern "win64" fn k32_set_thread_information(
    _thread: u64,
    _info_class: u32,
    _info: *const u8,
    _size: u32,
) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_thread_information(
    _thread: u64,
    _info_class: u32,
    info: *mut u8,
    size: u32,
) -> i32 {
    if !info.is_null() && size > 0 {
        // SAFETY: `info` non-null dan writable sepanjang `size` byte.
        unsafe { core::ptr::write_bytes(info, 0, usize::try_from(size).unwrap_or(0)) };
    }
    1
}

pub(super) extern "win64" fn k32_set_process_information(
    _process: u64,
    _info_class: u32,
    _info: *const u8,
    _size: u32,
) -> i32 {
    1
}

pub(super) extern "win64" fn k32_get_process_information(
    _process: u64,
    _info_class: u32,
    info: *mut u8,
    size: u32,
) -> i32 {
    if !info.is_null() && size > 0 {
        // SAFETY: `info` non-null dan writable sepanjang `size` byte.
        unsafe { core::ptr::write_bytes(info, 0, usize::try_from(size).unwrap_or(0)) };
    }
    1
}

pub(super) extern "win64" fn k32_set_thread_description(_thread: u64, _desc: *const u16) -> u32 {
    0 // S_OK
}

pub(super) extern "win64" fn k32_get_thread_description(_thread: u64, desc_out: *mut *mut u16) -> u32 {
    if desc_out.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    let buf = super::win64_heap_alloc(
        windows_runtime::core::nt_types::Handle::PROCESS_HEAP_HANDLE.0,
        0x0000_0008, // HEAP_ZERO_MEMORY
        2,
    );
    // SAFETY: `desc_out` diverifikasi non-null dan writable 8 byte.
    unsafe { desc_out.write_unaligned(buf.cast::<u16>()) };
    0 // S_OK
}

pub(super) extern "win64" fn k32_cancel_io(h_file: u64) -> i32 {
    // SAFETY: `lp_overlapped` null berarti membatalkan seluruh I/O tertunda milik `h_file`.
    if unsafe { crate::runtime::hid_hook::cancel_hid_overlapped(h_file, core::ptr::null()) }.is_some() {
        super::set_current_last_error(0);
        super::trace_named_call("kernel32.dll", "CancelIo", 1);
        return 1;
    }
    if crate::ipc::named_pipe::cancel_named_pipe_io(h_file, core::ptr::null()).is_some() {
        super::set_current_last_error(0);
        super::trace_named_call("kernel32.dll", "CancelIo", 1);
        return 1;
    }
    super::set_current_last_error(0);
    super::trace_named_call("kernel32.dll", "CancelIo", 1);
    1
}

define_traced_stub!(stub_attach_console, "kernel32.dll", "AttachConsole", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_close_threadpool, "kernel32.dll", "CloseThreadpool", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_cleanup_group, "kernel32.dll", "CloseThreadpoolCleanupGroup", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_cleanup_group_members, "kernel32.dll", "CloseThreadpoolCleanupGroupMembers", StubReturnKind::Zero);
define_traced_stub!(stub_close_threadpool_io, "kernel32.dll", "CloseThreadpoolIo", StubReturnKind::Zero);
define_traced_stub!(stub_convert_fiber_to_thread, "kernel32.dll", "ConvertFiberToThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_convert_thread_to_fiber, "kernel32.dll", "ConvertThreadToFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_fiber, "kernel32.dll", "CreateFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_threadpool_io, "kernel32.dll", "CreateThreadpoolIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_create_waitable_timer_a, "kernel32.dll", "CreateWaitableTimerA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_debug_break, "kernel32.dll", "DebugBreak", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_delete_fiber, "kernel32.dll", "DeleteFiber", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_resource_names_w, "kernel32.dll", "EnumResourceNamesW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_system_firmware_tables, "kernel32.dll", "EnumSystemFirmwareTables", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_enum_system_locales_w, "kernel32.dll", "EnumSystemLocalesW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_find_resource_w, "kernel32.dll", "FindResourceW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_flush_console_input_buffer, "kernel32.dll", "FlushConsoleInputBuffer", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_format_message_w, "kernel32.dll", "FormatMessageW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_console_screen_buffer_info, "kernel32.dll", "GetConsoleScreenBufferInfo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_date_format_w, "kernel32.dll", "GetDateFormatW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_final_path_name_by_handle_a, "kernel32.dll", "GetFinalPathNameByHandleA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_final_path_name_by_handle_w, "kernel32.dll", "GetFinalPathNameByHandleW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_locale_info_w, "kernel32.dll", "GetLocaleInfoW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_logical_processor_information, "kernel32.dll", "GetLogicalProcessorInformation", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_system_firmware_table, "kernel32.dll", "GetSystemFirmwareTable", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_system_power_status, "kernel32.dll", "GetSystemPowerStatus", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_system_times, "kernel32.dll", "GetSystemTimes", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_get_time_format_w, "kernel32.dll", "GetTimeFormatW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_heap_query_information, "kernel32.dll", "HeapQueryInformation", StubReturnKind::Win32Error(120));
pub(crate) extern "win64" fn k32_enum_process_modules(
    _process: u64,
    lph_module: *mut u64,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    if lpcb_needed.is_null() {
        return 0;
    }
    let handles = crate::runtime::thread::active_peb_enum_ldr_module_bases().unwrap_or_else(|| {
        super::with_active_runtime(|state| {
            let mut out = smallvec::SmallVec::<[u64; 64]>::new();
            for m in state.module_loader.modules().entries() {
                if !out.contains(&m.handle.0) {
                    out.push(m.handle.0);
                }
            }
            out
        })
        .unwrap_or_default()
    });
    let total_bytes = u32::try_from(handles.len().saturating_mul(8)).unwrap_or(u32::MAX);
    // SAFETY: `lpcb_needed` diverifikasi non-null dan writable 4 byte.
    unsafe { lpcb_needed.write_unaligned(total_bytes) };
    if !lph_module.is_null() && cb >= 8 {
        let max_slots = usize::try_from(cb / 8).unwrap_or(0);
        for (idx, &h) in handles.iter().take(max_slots).enumerate() {
            // SAFETY: `idx < max_slots <= cb / 8` berada di dalam buffer `lph_module`.
            unsafe { lph_module.add(idx).write_unaligned(h) };
        }
    }
    1
}

pub(crate) extern "win64" fn k32_enum_process_modules_ex(
    process: u64,
    lph_module: *mut u64,
    cb: u32,
    lpcb_needed: *mut u32,
    _filter_flag: u32,
) -> i32 {
    k32_enum_process_modules(process, lph_module, cb, lpcb_needed)
}
define_traced_stub!(stub_k32_get_mapped_file_name_w, "kernel32.dll", "K32GetMappedFileNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_k32_get_process_image_file_name_w, "kernel32.dll", "K32GetProcessImageFileNameW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_k32_query_working_set, "kernel32.dll", "K32QueryWorkingSet", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_load_resource, "kernel32.dll", "LoadResource", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_lock_resource, "kernel32.dll", "LockResource", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_module32_next_w, "kernel32.dll", "Module32NextW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_event_a, "kernel32.dll", "OpenEventA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_event_w, "kernel32.dll", "OpenEventW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_open_file_by_id, "kernel32.dll", "OpenFileById", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_query_dos_device_w, "kernel32.dll", "QueryDosDeviceW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_queue_user_a_p_c, "kernel32.dll", "QueueUserAPC", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_a, "kernel32.dll", "ReadConsoleA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_input_a, "kernel32.dll", "ReadConsoleInputA", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_input_w, "kernel32.dll", "ReadConsoleInputW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_console_w, "kernel32.dll", "ReadConsoleW", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_read_process_memory, "kernel32.dll", "ReadProcessMemory", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_add_function_table, "kernel32.dll", "RtlAddFunctionTable", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_capture_stack_back_trace, "kernel32.dll", "RtlCaptureStackBackTrace", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_rtl_unwind, "kernel32.dll", "RtlUnwind", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_console_text_attribute, "kernel32.dll", "SetConsoleTextAttribute", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_file_information_by_handle, "kernel32.dll", "SetFileInformationByHandle", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_thread_context, "kernel32.dll", "SetThreadContext", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_thread_stack_guarantee, "kernel32.dll", "SetThreadStackGuarantee", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_set_threadpool_thread_maximum, "kernel32.dll", "SetThreadpoolThreadMaximum", StubReturnKind::Zero);
define_traced_stub!(stub_sizeof_resource, "kernel32.dll", "SizeofResource", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_start_threadpool_io, "kernel32.dll", "StartThreadpoolIo", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_switch_to_fiber, "kernel32.dll", "SwitchToFiber", StubReturnKind::Win32Error(120));

define_traced_stub!(stub_terminate_thread, "kernel32.dll", "TerminateThread", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_thread32_next, "kernel32.dll", "Thread32Next", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_virtual_protect_ex, "kernel32.dll", "VirtualProtectEx", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_virtual_query_ex, "kernel32.dll", "VirtualQueryEx", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_wow64_disable_wow64_fs_redirection, "kernel32.dll", "Wow64DisableWow64FsRedirection", StubReturnKind::Win32Error(120));
define_traced_stub!(stub_wow64_enable_wow64_fs_redirection, "kernel32.dll", "Wow64EnableWow64FsRedirection", StubReturnKind::One);

/// resolve_kernel32_stub - Mengembalikan alamat stub terinstrumentasi untuk simbol dingin `kernel32.dll`.
pub fn resolve_kernel32_stub(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "AttachConsole" => (stub_attach_console as *const ()).addr(),
        "CancelIo" => (k32_cancel_io as *const ()).addr(),
        "CloseThreadpool" => (stub_close_threadpool as *const ()).addr(),
        "CloseThreadpoolCleanupGroup" => (stub_close_threadpool_cleanup_group as *const ()).addr(),
        "CloseThreadpoolCleanupGroupMembers" => (stub_close_threadpool_cleanup_group_members as *const ()).addr(),
        "CloseThreadpoolIo" => (stub_close_threadpool_io as *const ()).addr(),
        "CloseThreadpoolTimer" => (crate::win32::kernel32::k32_close_threadpool_timer as *const ()).addr(),
        "CloseThreadpoolWait" => (crate::win32::kernel32::k32_close_threadpool_wait as *const ()).addr(),
        "CloseThreadpoolWork" => (crate::win32::kernel32::k32_close_threadpool_work as *const ()).addr(),
        "ConvertFiberToThread" => (stub_convert_fiber_to_thread as *const ()).addr(),
        "ConvertThreadToFiber" => (stub_convert_thread_to_fiber as *const ()).addr(),
        "CopyFileW" => (crate::win32::kernel32::k32_copy_file_w as *const ()).addr(),
        "CreateFiber" => (stub_create_fiber as *const ()).addr(),
        "CreateThreadpool" => (k32_create_threadpool as *const ()).addr(),
        "CreateThreadpoolCleanupGroup" => (k32_create_threadpool_cleanup_group as *const ()).addr(),
        "CreateThreadpoolIo" => (stub_create_threadpool_io as *const ()).addr(),
        "CreateThreadpoolTimer" => (crate::win32::kernel32::k32_create_threadpool_timer as *const ()).addr(),
        "CreateThreadpoolWait" => (crate::win32::kernel32::k32_create_threadpool_wait as *const ()).addr(),
        "CreateThreadpoolWork" => (crate::win32::kernel32::k32_create_threadpool_work as *const ()).addr(),
        "CreateWaitableTimerA" => (stub_create_waitable_timer_a as *const ()).addr(),
        "DebugBreak" => (stub_debug_break as *const ()).addr(),
        "DeleteFiber" => (stub_delete_fiber as *const ()).addr(),
        "EnumResourceNamesW" => (stub_enum_resource_names_w as *const ()).addr(),
        "EnumSystemFirmwareTables" => (stub_enum_system_firmware_tables as *const ()).addr(),
        "EnumSystemLocalesW" => (stub_enum_system_locales_w as *const ()).addr(),
        "FileTimeToLocalFileTime" => (k32_file_time_to_local_file_time as *const ()).addr(),
        "FileTimeToSystemTime" => (k32_file_time_to_system_time as *const ()).addr(),
        "FindResourceW" => (stub_find_resource_w as *const ()).addr(),
        "FlsGetValue2" => (super::win64_fls_get_value as *const ()).addr(),
        "FlushConsoleInputBuffer" => (stub_flush_console_input_buffer as *const ()).addr(),
        "FormatMessageW" => (stub_format_message_w as *const ()).addr(),
        "GetConsoleScreenBufferInfo" => (stub_get_console_screen_buffer_info as *const ()).addr(),
        "GetDateFormatW" => (stub_get_date_format_w as *const ()).addr(),
        "GetDynamicTimeZoneInformation" => (k32_get_dynamic_time_zone_information as *const ()).addr(),
        "GetFileInformationByHandle" => (k32_get_file_information_by_handle as *const ()).addr(),
        "GetFinalPathNameByHandleA" => (stub_get_final_path_name_by_handle_a as *const ()).addr(),
        "GetFinalPathNameByHandleW" => (stub_get_final_path_name_by_handle_w as *const ()).addr(),
        "GetLocaleInfoW" => (stub_get_locale_info_w as *const ()).addr(),
        "GetLogicalProcessorInformation" => (stub_get_logical_processor_information as *const ()).addr(),
        "GetLogicalProcessorInformationEx" => (k32_get_logical_processor_information_ex as *const ()).addr(),
        "GetOverlappedResult" => (k32_get_overlapped_result as *const ()).addr(),
        "GetProcessInformation" => (k32_get_process_information as *const ()).addr(),
        "GetSystemFirmwareTable" => (stub_get_system_firmware_table as *const ()).addr(),
        "GetSystemPowerStatus" => (stub_get_system_power_status as *const ()).addr(),
        "GetSystemTimePreciseAsFileTime" => (super::win64_get_system_time_as_file_time as *const ()).addr(),
        "GetSystemTimes" => (stub_get_system_times as *const ()).addr(),
        "GetTempPath2W" => (super::win64_get_temp_path_w as *const ()).addr(),
        "GetThreadContext" => (crate::runtime::thread::suspend::k32_get_thread_context as *const ()).addr(),
        "GetThreadDescription" => (k32_get_thread_description as *const ()).addr(),
        "GetThreadInformation" => (k32_get_thread_information as *const ()).addr(),
        "GetTimeFormatW" => (stub_get_time_format_w as *const ()).addr(),
        "GlobalMemoryStatus" => (k32_global_memory_status as *const ()).addr(),
        "HeapQueryInformation" => (stub_heap_query_information as *const ()).addr(),
        "K32EnumProcessModules" => (k32_enum_process_modules as *const ()).addr(),
        "K32EnumProcessModulesEx" => (k32_enum_process_modules_ex as *const ()).addr(),
        "K32GetMappedFileNameW" => (stub_k32_get_mapped_file_name_w as *const ()).addr(),
        "K32GetProcessImageFileNameW" => (stub_k32_get_process_image_file_name_w as *const ()).addr(),
        "K32QueryWorkingSet" => (stub_k32_query_working_set as *const ()).addr(),
        "LoadResource" => (stub_load_resource as *const ()).addr(),
        "LockResource" => (stub_lock_resource as *const ()).addr(),
        "Module32NextW" => (stub_module32_next_w as *const ()).addr(),
        "MoveFileExW" => (crate::win32::kernel32::k32_move_file_ex_w as *const ()).addr(),
        "MoveFileW" => (crate::win32::kernel32::k32_move_file_w as *const ()).addr(),
        "OpenEventA" => (stub_open_event_a as *const ()).addr(),
        "OpenEventW" => (stub_open_event_w as *const ()).addr(),
        "OpenFileById" => (stub_open_file_by_id as *const ()).addr(),
        "OpenFileMappingW" => (super::k32_open_file_mapping_w as *const ()).addr(),
        "OpenThread" => (super::win64_open_thread as *const ()).addr(),
        "PeekNamedPipe" => (crate::ipc::named_pipe::k32_peek_named_pipe as *const ()).addr(),
        "QueryDosDeviceW" => (stub_query_dos_device_w as *const ()).addr(),
        "QueueUserAPC" => (stub_queue_user_a_p_c as *const ()).addr(),
        "ReadConsoleA" => (stub_read_console_a as *const ()).addr(),
        "ReadConsoleInputA" => (stub_read_console_input_a as *const ()).addr(),
        "ReadConsoleInputW" => (stub_read_console_input_w as *const ()).addr(),
        "ReadConsoleW" => (stub_read_console_w as *const ()).addr(),
        "ReadProcessMemory" => (stub_read_process_memory as *const ()).addr(),
        "RegisterWaitForSingleObject" => (crate::win32::kernel32::k32_register_wait_for_single_object as *const ()).addr(),
        "PathCchCombineEx" => (crate::win32::kernel32::k32_path_cch_combine_ex as *const ()).addr(),
        "PathCchRemoveFileSpec" => (crate::win32::kernel32::k32_path_cch_remove_file_spec as *const ()).addr(),
        "ReplaceFileA" => (crate::win32::kernel32::k32_replace_file_a as *const ()).addr(),
        "ReplaceFileW" => (crate::win32::kernel32::k32_replace_file_w as *const ()).addr(),
        "RtlAddFunctionTable" => (stub_rtl_add_function_table as *const ()).addr(),
        "RtlCaptureStackBackTrace" => (stub_rtl_capture_stack_back_trace as *const ()).addr(),
        "RtlRestoreContext" => (super::win64_rtl_restore_context as *const ()).addr(),
        "RtlUnwind" => (stub_rtl_unwind as *const ()).addr(),
        "SetConsoleTextAttribute" => (stub_set_console_text_attribute as *const ()).addr(),
        "SetFileInformationByHandle" => (stub_set_file_information_by_handle as *const ()).addr(),
        "SetProcessAffinityMask" => (k32_set_process_affinity_mask as *const ()).addr(),
        "SetProcessInformation" => (k32_set_process_information as *const ()).addr(),
        "SetThreadContext" => (stub_set_thread_context as *const ()).addr(),
        "SetThreadDescription" => (k32_set_thread_description as *const ()).addr(),
        "SetThreadInformation" => (k32_set_thread_information as *const ()).addr(),
        "SetThreadStackGuarantee" => (stub_set_thread_stack_guarantee as *const ()).addr(),
        "SetThreadpoolThreadMaximum" => (stub_set_threadpool_thread_maximum as *const ()).addr(),
        "SetThreadpoolThreadMinimum" => (k32_set_threadpool_thread_minimum as *const ()).addr(),
        "SetThreadpoolTimer" => (crate::win32::kernel32::k32_set_threadpool_timer as *const ()).addr(),
        "SetThreadpoolWait" => (crate::win32::kernel32::k32_set_threadpool_wait as *const ()).addr(),
        "SetWaitableTimer" => (crate::win32::kernel32::k32_set_waitable_timer as *const ()).addr(),
        "SizeofResource" => (stub_sizeof_resource as *const ()).addr(),
        "StartThreadpoolIo" => (stub_start_threadpool_io as *const ()).addr(),
        "SubmitThreadpoolWork" => (crate::win32::kernel32::k32_submit_threadpool_work as *const ()).addr(),
        "SuspendThread" => (crate::runtime::thread::suspend::k32_suspend_thread as *const ()).addr(),
        "SwitchToFiber" => (stub_switch_to_fiber as *const ()).addr(),
        "SystemTimeToFileTime" => (k32_system_time_to_file_time as *const ()).addr(),
        "SystemTimeToTzSpecificLocalTime" => {
            (k32_system_time_to_tz_specific_local_time as *const ()).addr()
        }
        "TerminateThread" => (stub_terminate_thread as *const ()).addr(),
        "Thread32Next" => (stub_thread32_next as *const ()).addr(),
        "VirtualProtectEx" => (stub_virtual_protect_ex as *const ()).addr(),
        "VirtualQueryEx" => (stub_virtual_query_ex as *const ()).addr(),
        "Wow64DisableWow64FsRedirection" => (stub_wow64_disable_wow64_fs_redirection as *const ()).addr(),
        "Wow64EnableWow64FsRedirection" => (stub_wow64_enable_wow64_fs_redirection as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
