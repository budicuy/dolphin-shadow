// Copyright (c) budicuy by dolphin developer 2026
//! Deteksi topologi CPU dan memori fisik Linux nyata untuk API Win32/NT/PEB/KUSER.

use core::sync::atomic::{AtomicU32, Ordering};
use windows_runtime::core::hw_topology::{
    HostMemoryInfo, active_processor_mask_for, clamp_logical_cpus, parse_cpu_list_count,
    parse_proc_meminfo,
};

use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_openat, sys_read,
    sys_sched_getaffinity_count, sys_sysinfo,
};

const FALLBACK_CPU_COUNT: u32 = 4;
const FALLBACK_TOTAL_RAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const FALLBACK_AVAIL_RAM_BYTES: u64 = 4 * 1024 * 1024 * 1024;

static CACHED_LOGICAL_CPUS: AtomicU32 = AtomicU32::new(0);

fn read_small_proc_or_sys(path_nul: &[u8], buf: &mut [u8]) -> Option<usize> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut total = 0usize;
    while total < buf.len() {
        match sys_read(fd, &mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        }
    }
    let _ = sys_close(fd);
    if total == 0 { None } else { Some(total) }
}

fn probe_logical_cpu_count() -> u32 {
    if let Ok(count) = sys_sched_getaffinity_count()
        && count > 0
    {
        return clamp_logical_cpus(count);
    }
    let mut buf = [0u8; 256];
    if let Some(n) = read_small_proc_or_sys(b"/sys/devices/system/cpu/online\0", &mut buf)
        && let Ok(text) = core::str::from_utf8(&buf[..n])
        && let Some(count) = parse_cpu_list_count(text)
    {
        return clamp_logical_cpus(count);
    }
    FALLBACK_CPU_COUNT
}

/// logical_cpu_count - Mengembalikan jumlah CPU logis host ter-clamp `1..=64` (di-cache sekali).
///
/// # Returns
/// Jumlah prosesor logis aktif pada processor group 0 Windows x64.
///
/// # Context
/// Prioritas: `sys_sched_getaffinity_count()` -> `/sys/devices/system/cpu/online` -> fallback `4`.
#[must_use]
pub fn logical_cpu_count() -> u32 {
    let cached = CACHED_LOGICAL_CPUS.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let probed = probe_logical_cpu_count();
    CACHED_LOGICAL_CPUS.store(probed, Ordering::Relaxed);
    probed
}

/// active_processor_mask - Mengembalikan bitmask affinity prosesor aktif (`1..=64` bit).
///
/// # Returns
/// Bitmask prosesor group 0 (`u64::MAX` bila 64 core).
///
/// # Context
/// Konsisten terhadap `logical_cpu_count()`.
#[must_use]
pub fn active_processor_mask() -> u64 {
    active_processor_mask_for(logical_cpu_count())
}

/// host_fsgsbase_enabled - Mengembalikan status aktif `FSGSBASE` pada userspace kernel saat ini.
///
/// # Returns
/// `true` bila `AT_HWCAP2 & HWCAP2_FSGSBASE` terdeteksi di `/proc/self/auxv`.
///
/// # Context
/// Berbasis hasil probe kernel Linux (akurat meski boot dengan `nofsgsbase` atau pada AMD Zen 2).
#[must_use]
pub fn host_fsgsbase_enabled() -> bool {
    crate::runtime::thread::teb_peb::fsgsbase_supported()
}

/// query_memory_info - Mengembalikan snapshot memori fisik dan swap host Linux secara segar.
///
/// # Returns
/// `HostMemoryInfo` dengan `avail_ram_bytes` memperhitungkan `MemAvailable` dari `/proc/meminfo`.
///
/// # Context
/// Tidak di-cache karena ketersediaan RAM berubah selama game berjalan.
#[must_use]
pub fn query_memory_info() -> HostMemoryInfo {
    let mut meminfo_buf = [0u8; 4096];
    let parsed_proc = read_small_proc_or_sys(b"/proc/meminfo\0", &mut meminfo_buf)
        .and_then(|n| core::str::from_utf8(&meminfo_buf[..n]).ok())
        .and_then(parse_proc_meminfo);

    if let Ok(sys) = sys_sysinfo() {
        let unit = u64::from(sys.mem_unit.max(1));
        let total_ram = sys.totalram.saturating_mul(unit);
        let free_ram = sys.freeram.saturating_mul(unit);
        let buffer_ram = sys.bufferram.saturating_mul(unit);
        let total_swap = sys.totalswap.saturating_mul(unit);
        let free_swap = sys.freeswap.saturating_mul(unit);

        if total_ram > 0 {
            let avail_ram = parsed_proc
                .map(|p| p.avail_ram_bytes)
                .unwrap_or_else(|| free_ram.saturating_add(buffer_ram))
                .min(total_ram);
            return HostMemoryInfo {
                total_ram_bytes: total_ram,
                avail_ram_bytes: avail_ram,
                total_swap_bytes: total_swap,
                free_swap_bytes: free_swap.min(total_swap),
            };
        }
    }

    if let Some(info) = parsed_proc {
        return info;
    }

    HostMemoryInfo {
        total_ram_bytes: FALLBACK_TOTAL_RAM_BYTES,
        avail_ram_bytes: FALLBACK_AVAIL_RAM_BYTES,
        total_swap_bytes: 0,
        free_swap_bytes: 0,
    }
}

#[cfg(test)]
mod tests {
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
}
