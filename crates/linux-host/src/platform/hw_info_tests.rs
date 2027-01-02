// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `hw_info.rs`.

use super::{
    active_processor_mask, host_fsgsbase_enabled, logical_cpu_count, query_memory_info,
};
use windows_runtime::core::hw_topology::active_processor_mask_for;

#[test]
fn hw_info_reports_real_host_cpus_and_memory_consistently_across_win32_and_nt() {
    let cpus = logical_cpu_count();
    assert!((1..=64).contains(&cpus), "unexpected cpu count: {cpus}");
    assert_eq!(active_processor_mask(), active_processor_mask_for(cpus));

    let mem = query_memory_info();
    assert!(
        mem.total_ram_bytes >= 256 * 1024 * 1024,
        "total RAM too small: {}",
        mem.total_ram_bytes
    );
    assert!(mem.avail_ram_bytes > 0);
    assert!(mem.avail_ram_bytes <= mem.total_ram_bytes);

    let mut sys_info = crate::win32::kernel32::SystemInfoLayout::default();
    crate::win32::kernel32::win64_get_system_info(core::ptr::from_mut(&mut sys_info));
    assert_eq!(sys_info.number_of_processors, cpus);
    assert_eq!(
        sys_info.active_processor_mask,
        active_processor_mask_for(cpus)
    );

    let Some(aff_va) = crate::win32::kernel32::resolve_kernel32_symbol(
        portable_executable::SymbolLookup::Name("GetProcessAffinityMask"),
    ) else {
        panic!("missing kernel32!GetProcessAffinityMask");
    };
    let Some(mem_ex_va) = crate::win32::kernel32::resolve_kernel32_symbol(
        portable_executable::SymbolLookup::Name("GlobalMemoryStatusEx"),
    ) else {
        panic!("missing kernel32!GlobalMemoryStatusEx");
    };
    let Some(mem_va) = crate::win32::kernel32::resolve_kernel32_symbol(
        portable_executable::SymbolLookup::Name("GlobalMemoryStatus"),
    ) else {
        panic!("missing kernel32!GlobalMemoryStatus");
    };

    let mut proc_mask = 0u64;
    let mut sys_mask = 0u64;
    let mut ms_ex = [0u8; 64];
    ms_ex[..4].copy_from_slice(&64u32.to_le_bytes());
    let mut ms = [0u8; 56];

    // SAFETY: Pointer berasal dari tabel simbol resmi `kernel32` dengan ABI `extern "win64"`.
    unsafe {
        let get_aff: extern "win64" fn(u64, *mut u64, *mut u64) -> i32 = core::mem::transmute(
            core::ptr::with_exposed_provenance::<()>(usize::try_from(aff_va.as_u64()).unwrap_or(0)),
        );
        assert_eq!(get_aff(u64::MAX, &mut proc_mask, &mut sys_mask), 1);

        let global_mem_ex: extern "win64" fn(*mut u8) -> i32 = core::mem::transmute(
            core::ptr::with_exposed_provenance::<()>(usize::try_from(mem_ex_va.as_u64()).unwrap_or(0)),
        );
        assert_eq!(global_mem_ex(ms_ex.as_mut_ptr()), 1);

        let global_mem: extern "win64" fn(*mut u8) = core::mem::transmute(
            core::ptr::with_exposed_provenance::<()>(usize::try_from(mem_va.as_u64()).unwrap_or(0)),
        );
        global_mem(ms.as_mut_ptr());
    }
    assert_eq!(proc_mask, active_processor_mask_for(cpus));
    assert_eq!(sys_mask, active_processor_mask_for(cpus));
    let ex_total = u64::from_le_bytes([
        ms_ex[8], ms_ex[9], ms_ex[10], ms_ex[11], ms_ex[12], ms_ex[13], ms_ex[14], ms_ex[15],
    ]);
    let ms_total = u64::from_le_bytes([
        ms[8], ms[9], ms[10], ms[11], ms[12], ms[13], ms[14], ms[15],
    ]);
    // Izinkan perbedaan nol karena RAM total tidak berubah antar panggilan berurutan.
    assert_eq!(ex_total, mem.total_ram_bytes);
    assert_eq!(ms_total, mem.total_ram_bytes);

    let mut nt_basic = [0u8; 64];
    let mut ret_len = 0u32;
    let status = crate::win32::ntdll::ntdll_nt_query_system_information(
        0,
        nt_basic.as_mut_ptr(),
        64,
        &mut ret_len,
    );
    assert_eq!(status, 0);
    assert_eq!(nt_basic[48], u8::try_from(cpus).unwrap_or(64));
    let nt_mask = u64::from_le_bytes([
        nt_basic[40],
        nt_basic[41],
        nt_basic[42],
        nt_basic[43],
        nt_basic[44],
        nt_basic[45],
        nt_basic[46],
        nt_basic[47],
    ]);
    assert_eq!(nt_mask, active_processor_mask_for(cpus));
    let nt_pages = u32::from_le_bytes([nt_basic[8], nt_basic[9], nt_basic[10], nt_basic[11]]);
    let expected_pages = u32::try_from(mem.total_ram_bytes / 4096).unwrap_or(u32::MAX);
    assert_eq!(nt_pages, expected_pages);
}

#[test]
fn hw_info_probes_fsgsbase_from_auxv_deterministically() {
    let first = host_fsgsbase_enabled();
    let second = host_fsgsbase_enabled();
    assert_eq!(first, second);
}
