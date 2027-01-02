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
#[path = "hw_info_tests.rs"]
mod tests;
