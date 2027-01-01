// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi kontrak NT virtual memory (`NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtAllocateVirtualMemoryEx`).

use core::num::NonZeroUsize;
use core::ptr::NonNull;
use portable_executable::VirtualAddress;
use windows_runtime::core::nt_types::{Handle, MemoryProtection};

use super::trace_named_call;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_PRIVATE, PROT_NONE, sys_mmap, sys_mprotect, sys_munmap,
};
use crate::runtime::guest_va::{GUEST_VA_MAX, GUEST_VA_MIN, is_in_guest_arena, mmap_in_guest_arena};
use crate::runtime::state::with_active_runtime;
use crate::win32::kernel32::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, virtual_free_inner, win32_protect_to_linux,
};

const STATUS_SUCCESS: u32 = 0;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;
const STATUS_CONFLICTING_ADDRESSES: u32 = 0xC000_0018;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_INVALID_PARAMETER_3: u32 = 0xC000_00F1;

const MEM_RESET: u32 = 0x0008_0000;
const MEM_TOP_DOWN: u32 = 0x0010_0000;
const MEM_WRITE_WATCH: u32 = 0x0020_0000;
const MEM_RESERVE_PLACEHOLDER: u32 = 0x0004_0000;
const MEM_REPLACE_PLACEHOLDER: u32 = 0x0000_4000;

const NT_ALLOC_TYPE_MASK: u32 = MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN | MEM_WRITE_WATCH | MEM_RESET;
const NT_ALLOC_EX_TYPE_MASK: u32 = NT_ALLOC_TYPE_MASK | MEM_RESERVE_PLACEHOLDER | MEM_REPLACE_PLACEHOLDER;

#[repr(C)]
#[derive(Clone, Copy)]
struct MemAddressRequirements {
    lowest_starting_address: u64,
    highest_ending_address: u64,
    alignment: u64,
}

const _: () = assert!(core::mem::size_of::<MemAddressRequirements>() == 24);
const _: () = assert!(core::mem::offset_of!(MemAddressRequirements, highest_ending_address) == 8);
const _: () = assert!(core::mem::offset_of!(MemAddressRequirements, alignment) == 16);

#[repr(C)]
#[derive(Clone, Copy)]
struct MemExtendedParameter {
    param_type: u64,
    value: u64,
}

const _: () = assert!(core::mem::size_of::<MemExtendedParameter>() == 16);

fn is_current_process_handle(process_handle: u64) -> bool {
    process_handle == u64::MAX
        || process_handle == 0xFFFF_FFFF
        || process_handle == u64::from(crate::platform::syscall::sys_getpid())
}

fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    let mask = align.checked_sub(1)?;
    val.checked_add(mask).map(|v| v & !mask)
}

fn zero_bits_upper_limit(zero_bits: u64) -> Result<u64, u32> {
    if zero_bits == 0 {
        return Ok(GUEST_VA_MAX);
    }
    if zero_bits <= 21 {
        let shift = 64u32.saturating_sub(u32::try_from(zero_bits).unwrap_or(0));
        let max_addr = 1u64.checked_shl(shift).unwrap_or(GUEST_VA_MAX);
        return Ok(GUEST_VA_MAX.min(max_addr));
    }
    if zero_bits < 32 {
        return Err(STATUS_INVALID_PARAMETER_3);
    }
    if zero_bits == 32 {
        return Err(STATUS_NO_MEMORY);
    }
    if zero_bits < 0xFFFF {
        return Err(STATUS_INVALID_PARAMETER_3);
    }
    if zero_bits < GUEST_VA_MIN {
        return Err(STATUS_NO_MEMORY);
    }
    Ok(GUEST_VA_MAX.min(zero_bits))
}

fn allocate_virtual_memory_core(
    process_handle: u64,
    base_address_io: *mut u64,
    zero_bits: u64,
    region_size_io: *mut u64,
    allocation_type: u32,
    protect: u32,
    type_mask: u32,
    low_limit: u64,
    high_limit: u64,
    custom_align: u64,
) -> u32 {
    if !is_current_process_handle(process_handle) {
        return STATUS_INVALID_HANDLE;
    }
    if base_address_io.is_null() || region_size_io.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if (allocation_type & !type_mask) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(prot_enum) = MemoryProtection::from_win32_flags(protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: Kedua pointer `in/out` sudah divalidasi non-null.
    let (req_base, req_size) = unsafe {
        (
            base_address_io.read_unaligned(),
            region_size_io.read_unaligned(),
        )
    };
    if req_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let wants_reserve = (allocation_type & MEM_RESERVE) != 0 || (allocation_type & MEM_RESERVE_PLACEHOLDER) != 0;
    let wants_commit = (allocation_type & MEM_COMMIT) != 0;
    if !wants_reserve && !wants_commit {
        if (allocation_type & MEM_RESET) != 0 {
            return if req_base == 0 {
                STATUS_INVALID_PARAMETER
            } else {
                STATUS_SUCCESS
            };
        }
        return STATUS_INVALID_PARAMETER;
    }

    let base_granularity: u64 = if custom_align.is_power_of_two() && custom_align >= 0x1000 {
        custom_align
    } else if wants_reserve {
        0x1_0000
    } else {
        0x1000
    };

    if req_base != 0 {
        let aligned_base = req_base & !(base_granularity - 1);
        let delta = req_base.saturating_sub(aligned_base);
        let Some(total_raw) = req_size.checked_add(delta) else {
            return STATUS_NO_MEMORY;
        };
        let Some(aligned_size) = align_up_u64(total_raw, 0x1000) else {
            return STATUS_NO_MEMORY;
        };
        let Ok(len_usize) = usize::try_from(aligned_size) else {
            return STATUS_NO_MEMORY;
        };
        let Some(len_nz) = NonZeroUsize::new(len_usize) else {
            return STATUS_INVALID_PARAMETER;
        };

        if wants_commit && !wants_reserve {
            let outcome = with_active_runtime(|state| {
                if state
                    .virtual_memory
                    .preview_commit(aligned_base, aligned_size)
                    .is_ok()
                {
                    let Some(ptr) = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(
                        usize::try_from(aligned_base).unwrap_or(0),
                    )) else {
                        return STATUS_INVALID_PARAMETER;
                    };
                    if sys_mprotect(ptr, len_nz, win32_protect_to_linux(protect)).is_err() {
                        return STATUS_INVALID_PARAMETER;
                    }
                    let _ = state
                        .virtual_memory
                        .commit(aligned_base, aligned_size, prot_enum);
                    STATUS_SUCCESS
                } else {
                    // Izinkan commit pada region terpetakan anonim eksternal di dalam arena guest bila bukan overlap reserve.
                    if !is_in_guest_arena(aligned_base, len_usize) {
                        return STATUS_CONFLICTING_ADDRESSES;
                    }
                    STATUS_CONFLICTING_ADDRESSES
                }
            });
            let st = outcome.unwrap_or(STATUS_INVALID_PARAMETER);
            if st == STATUS_SUCCESS {
                // SAFETY: Pointer `in/out` non-null dan writable.
                unsafe {
                    base_address_io.write_unaligned(aligned_base);
                    region_size_io.write_unaligned(aligned_size);
                }
            }
            return st;
        }

        if !is_in_guest_arena(aligned_base, len_usize) {
            return STATUS_CONFLICTING_ADDRESSES;
        }
        let linux_prot = if wants_commit {
            win32_protect_to_linux(protect)
        } else {
            PROT_NONE
        };
        let Ok(mapped) = sys_mmap(
            Some(VirtualAddress::new(aligned_base)),
            len_nz,
            linux_prot,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            None,
            0,
        ) else {
            return STATUS_CONFLICTING_ADDRESSES;
        };
        let mapped_u64 = u64::try_from(mapped.as_ptr().addr()).unwrap_or(0);
        if mapped_u64 != aligned_base {
            let _ = sys_munmap(mapped, len_nz);
            return STATUS_CONFLICTING_ADDRESSES;
        }
        let track = with_active_runtime(|state| {
            if state
                .virtual_memory
                .reserve(mapped_u64, aligned_size, prot_enum)
                .is_err()
            {
                return false;
            }
            if wants_commit
                && state
                    .virtual_memory
                    .commit(mapped_u64, aligned_size, prot_enum)
                    .is_err()
            {
                let _ = state.virtual_memory.release(mapped_u64);
                return false;
            }
            true
        })
        .unwrap_or(false);
        if !track {
            let _ = sys_munmap(mapped, len_nz);
            return STATUS_CONFLICTING_ADDRESSES;
        }
        // SAFETY: Pointer `in/out` non-null dan writable.
        unsafe {
            base_address_io.write_unaligned(mapped_u64);
            region_size_io.write_unaligned(aligned_size);
        }
        return STATUS_SUCCESS;
    }

    let upper_zb = match zero_bits_upper_limit(zero_bits) {
        Ok(u) => u,
        Err(st) => return st,
    };
    let effective_high = if high_limit != 0 {
        upper_zb.min(high_limit)
    } else {
        upper_zb
    };
    let effective_low = GUEST_VA_MIN.max(low_limit);
    if effective_high < effective_low {
        return STATUS_NO_MEMORY;
    }

    let Some(aligned_size) = align_up_u64(req_size, 0x1000) else {
        return STATUS_NO_MEMORY;
    };
    let Ok(len_usize) = usize::try_from(aligned_size) else {
        return STATUS_NO_MEMORY;
    };
    let Some(len_nz) = NonZeroUsize::new(len_usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    let linux_prot = if wants_commit {
        win32_protect_to_linux(protect)
    } else {
        PROT_NONE
    };
    let hint = if low_limit >= GUEST_VA_MIN {
        Some(low_limit)
    } else {
        None
    };
    let Ok(mapped) = mmap_in_guest_arena(hint, len_nz, linux_prot, true) else {
        return STATUS_NO_MEMORY;
    };
    let mapped_u64 = u64::try_from(mapped.as_ptr().addr()).unwrap_or(0);
    let end_u64 = mapped_u64.saturating_add(aligned_size);
    if end_u64 > effective_high {
        let _ = sys_munmap(mapped, len_nz);
        return STATUS_NO_MEMORY;
    }
    let track = with_active_runtime(|state| {
        if state
            .virtual_memory
            .reserve(mapped_u64, aligned_size, prot_enum)
            .is_err()
        {
            return false;
        }
        if wants_commit
            && state
                .virtual_memory
                .commit(mapped_u64, aligned_size, prot_enum)
                .is_err()
        {
            let _ = state.virtual_memory.release(mapped_u64);
            return false;
        }
        true
    })
    .unwrap_or(false);
    if !track {
        let _ = sys_munmap(mapped, len_nz);
        return STATUS_NO_MEMORY;
    }
    // SAFETY: Pointer `in/out` non-null dan writable.
    unsafe {
        base_address_io.write_unaligned(mapped_u64);
        region_size_io.write_unaligned(aligned_size);
    }
    STATUS_SUCCESS
}

/// ntdll_zw_allocate_virtual_memory - Handler `NtAllocateVirtualMemory`/`ZwAllocateVirtualMemory` (SSN `0x18`).
pub(crate) extern "win64" fn ntdll_zw_allocate_virtual_memory(
    process_handle: u64,
    base_address_io: *mut u64,
    zero_bits: u64,
    region_size_io: *mut u64,
    allocation_type: u32,
    protect: u32,
) -> u32 {
    let st = allocate_virtual_memory_core(
        process_handle,
        base_address_io,
        zero_bits,
        region_size_io,
        allocation_type,
        protect,
        NT_ALLOC_TYPE_MASK,
        0,
        0,
        0,
    );
    trace_named_call("ntdll.dll", "NtAllocateVirtualMemory", u64::from(st));
    st
}

/// ntdll_zw_allocate_virtual_memory_ex - Handler `NtAllocateVirtualMemoryEx` 7-argumen (SSN `0x6B`).
pub(crate) extern "win64" fn ntdll_zw_allocate_virtual_memory_ex(
    process_handle: u64,
    base_address_io: *mut u64,
    region_size_io: *mut u64,
    allocation_type: u32,
    page_protection: u32,
    extended_parameters: *const u8,
    extended_parameter_count: u32,
) -> u32 {
    let mut low_limit = 0u64;
    let mut high_limit = 0u64;
    let mut alignment = 0u64;
    if !extended_parameters.is_null() && extended_parameter_count > 0 {
        let count = usize::try_from(extended_parameter_count).unwrap_or(0).min(16);
        for idx in 0..count {
            // SAFETY: Array `MEM_EXTENDED_PARAMETER` berukuran 16 byte per elemen dari pemanggil NT.
            let param = unsafe {
                extended_parameters
                    .cast::<MemExtendedParameter>()
                    .add(idx)
                    .read_unaligned()
            };
            // MemExtendedParameterAddressRequirements == 1
            if (param.param_type & 0xFF) == 1 && param.value != 0 {
                let req_ptr = core::ptr::with_exposed_provenance::<MemAddressRequirements>(
                    usize::try_from(param.value).unwrap_or(0),
                );
                // SAFETY: `MemAddressRequirements` valid 24 byte saat `param_type == 1`.
                let req = unsafe { req_ptr.read_unaligned() };
                low_limit = req.lowest_starting_address;
                high_limit = req.highest_ending_address;
                alignment = req.alignment;
            }
        }
    }
    let st = allocate_virtual_memory_core(
        process_handle,
        base_address_io,
        0,
        region_size_io,
        allocation_type,
        page_protection,
        NT_ALLOC_EX_TYPE_MASK,
        low_limit,
        high_limit,
        alignment,
    );
    trace_named_call("ntdll.dll", "NtAllocateVirtualMemoryEx", u64::from(st));
    st
}

/// ntdll_zw_free_virtual_memory - Handler `NtFreeVirtualMemory`/`ZwFreeVirtualMemory` (SSN `0x1E`).
pub(crate) extern "win64" fn ntdll_zw_free_virtual_memory(
    process_handle: u64,
    base_address_io: *mut u64,
    region_size_io: *mut u64,
    free_type: u32,
) -> u32 {
    if !is_current_process_handle(process_handle) {
        return STATUS_INVALID_HANDLE;
    }
    if base_address_io.is_null() || region_size_io.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let is_release = (free_type & MEM_RELEASE) != 0;
    let is_decommit = (free_type & MEM_DECOMMIT) != 0;
    if is_release == is_decommit || (free_type & !(MEM_RELEASE | MEM_DECOMMIT)) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: Pointer `in/out` non-null.
    let (addr, size) = unsafe {
        (
            base_address_io.read_unaligned(),
            region_size_io.read_unaligned(),
        )
    };
    if is_release && size != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(addr).unwrap_or(0));
    let _ = Handle(process_handle);
    let ok = with_active_runtime(|state| virtual_free_inner(state, ptr, size, free_type)).unwrap_or(0);
    let st = if ok != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    };
    trace_named_call("ntdll.dll", "NtFreeVirtualMemory", u64::from(st));
    st
}

/// resolve_virtual_mem_symbol - Resolver fallback `ntdll` untuk ekspor `Nt*/Zw*Allocate/FreeVirtualMemory*`.
pub(super) fn resolve_virtual_mem_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "NtAllocateVirtualMemory" | "ZwAllocateVirtualMemory" => {
            (ntdll_zw_allocate_virtual_memory as *const ()).addr()
        }
        "NtAllocateVirtualMemoryEx" | "ZwAllocateVirtualMemoryEx" => {
            (ntdll_zw_allocate_virtual_memory_ex as *const ()).addr()
        }
        "NtFreeVirtualMemory" | "ZwFreeVirtualMemory" => {
            (ntdll_zw_free_virtual_memory as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}
