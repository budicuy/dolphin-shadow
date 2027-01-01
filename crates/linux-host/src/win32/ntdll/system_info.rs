// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `NtQuerySystemInformation` (class `0, 1, 2, 3, 5, 11, 35, 76 RSMB, 103, 149`).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use windows_runtime::core::smbios::{SmbiosDmiInput, build_smbios_rsmb_table};

use crate::platform::syscall::{
    FileDescriptor, O_CLOEXEC, O_RDONLY, sys_clock_gettime_realtime_ns, sys_close, sys_openat,
    sys_read,
};
use crate::runtime::sync_primitives::FutexLock;
use crate::win32::ntdll::{STATUS_SUCCESS, trace_named_call};

const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const RSMB_PROVIDER_SIGNATURE: u32 = 0x5253_4D42; // 'RSMB'

static CACHED_RSMB_TABLE: FutexLock<Option<Vec<u8>>> = FutexLock::new(None);

fn read_small_text_file(path_nul: &[u8]) -> Option<String> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut buf = [0u8; 256];
    let n = sys_read(fd, &mut buf).ok()?;
    let _ = sys_close(fd);
    let text = core::str::from_utf8(&buf[..n]).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(String::from(trimmed))
    }
}

fn parse_uuid_from_machine_id() -> [u8; 16] {
    let text = read_small_text_file(b"/etc/machine-id\0")
        .or_else(|| read_small_text_file(b"/var/lib/dbus/machine-id\0"));
    let mut out = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
    ];
    let Some(hex) = text else {
        return out;
    };
    let bytes = hex.as_bytes();
    if bytes.len() < 32 {
        return out;
    }
    for (idx, dst) in out.iter_mut().enumerate() {
        if let Ok(byte_str) = core::str::from_utf8(&bytes[idx * 2..idx * 2 + 2])
            && let Ok(val) = u8::from_str_radix(byte_str, 16)
        {
            *dst = val;
        }
    }
    out
}

fn get_or_build_rsmb_table() -> Vec<u8> {
    {
        let guard = CACHED_RSMB_TABLE.lock();
        if let Some(ref existing) = *guard {
            return existing.clone();
        }
    }
    let bios_vendor = read_small_text_file(b"/sys/class/dmi/id/bios_vendor\0");
    let bios_version = read_small_text_file(b"/sys/class/dmi/id/bios_version\0");
    let bios_date = read_small_text_file(b"/sys/class/dmi/id/bios_date\0");
    let sys_vendor = read_small_text_file(b"/sys/class/dmi/id/sys_vendor\0");
    let product_name = read_small_text_file(b"/sys/class/dmi/id/product_name\0");
    let product_version = read_small_text_file(b"/sys/class/dmi/id/product_version\0");
    let board_vendor = read_small_text_file(b"/sys/class/dmi/id/board_vendor\0");
    let board_name = read_small_text_file(b"/sys/class/dmi/id/board_name\0");
    let chassis_vendor = read_small_text_file(b"/sys/class/dmi/id/chassis_vendor\0");

    let defaults = SmbiosDmiInput::default();
    let input = SmbiosDmiInput {
        bios_vendor: bios_vendor.as_deref().unwrap_or(defaults.bios_vendor),
        bios_version: bios_version.as_deref().unwrap_or(defaults.bios_version),
        bios_date: bios_date.as_deref().unwrap_or(defaults.bios_date),
        sys_vendor: sys_vendor.as_deref().unwrap_or(defaults.sys_vendor),
        product_name: product_name.as_deref().unwrap_or(defaults.product_name),
        product_version: product_version.as_deref().unwrap_or(defaults.product_version),
        product_serial: defaults.product_serial,
        system_uuid: parse_uuid_from_machine_id(),
        board_vendor: board_vendor.as_deref().unwrap_or(defaults.board_vendor),
        board_name: board_name.as_deref().unwrap_or(defaults.board_name),
        board_serial: defaults.board_serial,
        chassis_vendor: chassis_vendor.as_deref().unwrap_or(defaults.chassis_vendor),
        chassis_serial: defaults.chassis_serial,
        cpu_version: defaults.cpu_version,
        core_count: u8::try_from(crate::platform::hw_info::logical_cpu_count()).unwrap_or(64),
    };
    let built = build_smbios_rsmb_table(&input);
    let mut guard = CACHED_RSMB_TABLE.lock();
    if let Some(ref existing) = *guard {
        existing.clone()
    } else {
        *guard = Some(built.clone());
        built
    }
}

unsafe fn write_ret_len(ret_len: *mut u32, val: u32) {
    if !ret_len.is_null() {
        // SAFETY: Pemanggil menjamin `ret_len` writable 4 byte bila non-null.
        unsafe { ret_len.write_unaligned(val) };
    }
}

fn handle_firmware_table_info(info_buf: *mut u8, info_len: u32, ret_len: *mut u32) -> u32 {
    const HDR_SIZE: usize = 16;
    if info_buf.is_null() || usize::try_from(info_len).unwrap_or(0) < HDR_SIZE {
        // SAFETY: `ret_len` opsional.
        unsafe { write_ret_len(ret_len, u32::try_from(HDR_SIZE).unwrap_or(16)) };
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: `info_buf` minimal 16 byte sesuai pemeriksaan di atas.
    let (sig, action, _table_id) = unsafe {
        (
            info_buf.cast::<u32>().read_unaligned(),
            info_buf.add(4).cast::<u32>().read_unaligned(),
            info_buf.add(8).cast::<u32>().read_unaligned(),
        )
    };
    if sig != RSMB_PROVIDER_SIGNATURE {
        // SAFETY: `ret_len` null atau valid writable 4 byte.
        unsafe { write_ret_len(ret_len, 0) };
        return STATUS_INVALID_INFO_CLASS;
    }
    if action == 0 {
        // EnumerateFirmwareTables: returns a single 4-byte TableID (0).
        let needed = u32::try_from(HDR_SIZE + 4).unwrap_or(20);
        // SAFETY: `info_buf` minimal 16 byte dan `ret_len` null atau writable 4 byte.
        unsafe {
            info_buf.add(12).cast::<u32>().write_unaligned(4);
            write_ret_len(ret_len, needed);
        }
        if info_len < needed {
            return STATUS_BUFFER_TOO_SMALL;
        }
        // SAFETY: `info_len >= HDR_SIZE + 4`.
        unsafe { info_buf.add(HDR_SIZE).cast::<u32>().write_unaligned(0) };
        return STATUS_SUCCESS;
    }
    if action == 1 {
        let table = get_or_build_rsmb_table();
        let table_len = u32::try_from(table.len()).unwrap_or(0);
        let needed = u32::try_from(HDR_SIZE).unwrap_or(16).saturating_add(table_len);
        // SAFETY: `info_buf` minimal 16 byte dan `ret_len` null atau writable 4 byte.
        unsafe {
            info_buf.add(12).cast::<u32>().write_unaligned(table_len);
            write_ret_len(ret_len, needed);
        }
        if info_len < needed {
            return STATUS_BUFFER_TOO_SMALL;
        }
        // SAFETY: `info_len >= HDR_SIZE + table.len()`.
        unsafe {
            core::ptr::copy_nonoverlapping(table.as_ptr(), info_buf.add(HDR_SIZE), table.len());
        }
        return STATUS_SUCCESS;
    }
    STATUS_INVALID_INFO_CLASS
}

fn handle_system_module_info(info_buf: *mut u8, info_len: u32, ret_len: *mut u32) -> u32 {
    const ENTRY_SIZE: usize = 296;
    const MOD_COUNT: usize = 2;
    let needed = 8 + ENTRY_SIZE * MOD_COUNT;
    let needed_u32 = u32::try_from(needed).unwrap_or(0);
    // SAFETY: `ret_len` null atau valid writable 4 byte.
    unsafe { write_ret_len(ret_len, needed_u32) };
    if info_buf.is_null() || usize::try_from(info_len).unwrap_or(0) < needed {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: `info_buf` writable minimal `needed` byte.
    unsafe {
        core::ptr::write_bytes(info_buf, 0, needed);
        info_buf.cast::<u32>().write_unaligned(u32::try_from(MOD_COUNT).unwrap_or(2));
        let write_entry = |idx: usize, base: u64, size: u32, path: &[u8], name_off: u16| {
            let e = info_buf.add(8 + idx * ENTRY_SIZE);
            e.add(16).cast::<u64>().write_unaligned(base); // ImageBase
            e.add(24).cast::<u32>().write_unaligned(size); // ImageSize
            e.add(32).cast::<u16>().write_unaligned(u16::try_from(idx).unwrap_or(0)); // LoadOrderIndex
            e.add(38).cast::<u16>().write_unaligned(name_off); // OffsetToFileName
            let max_copy = path.len().min(255);
            core::ptr::copy_nonoverlapping(path.as_ptr(), e.add(40), max_copy);
        };
        write_entry(0, 0xFFFF_F800_0000_0000, 0x00A0_0000, br"\SystemRoot\system32\ntoskrnl.exe", 21);
        write_entry(1, 0xFFFF_F800_00A0_0000, 0x0008_0000, br"\SystemRoot\system32\hal.dll", 21);
    }
    STATUS_SUCCESS
}

fn handle_system_module_info_ex(info_buf: *mut u8, info_len: u32, ret_len: *mut u32) -> u32 {
    // RTL_PROCESS_MODULE_INFORMATION_EX on x64 = 312 bytes (u32 NextOffset + 296 BaseInfo + 8 DefaultBase + 4 Flags = wait:
    // sizeof(RTL_PROCESS_MODULE_INFORMATION) = 296, sizeof(EX) = 296 + 4 (NextOffset) + 4 (pad) + 8 (DefaultBase)?
    // Check exact layout:
    //   0x000: ULONG NextOffset (4)
    //   0x004: pad (4)
    //   0x008: RTL_PROCESS_MODULE_INFORMATION BaseInfo (296 = 0x128)
    //   0x130: ULONG DefaultBase (4)
    //   0x134: ULONG pad (4)
    // Wait: Wine winternl.h defines NextOffset (4), BaseInfo (296), DefaultBase (4) -> 304?
    // With 8-byte align before BaseInfo (which contains HANDLE/PVOID at +0):
    //   0x000: NextOffset (4)
    //   0x004: pad (4)
    //   0x008: BaseInfo (296) -> ends at 0x130
    //   0x130: DefaultBase (4) -> wait: 0x134, rounded to 8 = 0x138 (312 bytes)
    const BASE_SIZE: usize = 296;
    const EX_SIZE: usize = 312;
    const MODS: [&[u8]; 3] = [
        br"\SystemRoot\system32\ntoskrnl.exe",
        br"\SystemRoot\system32\hal.dll",
        br"\SystemRoot\system32\drivers\mountmgr.sys",
    ];
    let needed = EX_SIZE * MODS.len() + 4;
    // SAFETY: `ret_len` null atau valid writable 4 byte.
    unsafe { write_ret_len(ret_len, u32::try_from(needed).unwrap_or(0)) };
    if info_buf.is_null() || usize::try_from(info_len).unwrap_or(0) < needed {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: `info_buf` writable sepanjang `needed` byte.
    unsafe {
        core::ptr::write_bytes(info_buf, 0, needed);
        for (idx, path) in MODS.iter().enumerate() {
            let entry = info_buf.add(idx * EX_SIZE);
            entry.cast::<u32>().write_unaligned(u32::try_from(EX_SIZE).unwrap_or(312));
            let base = entry.add(8);
            let img_base = 0xFFFF_F800_0000_0000u64 + u64::try_from(idx).unwrap_or(0) * 0x0020_0000;
            base.add(16).cast::<u64>().write_unaligned(img_base);
            base.add(24).cast::<u32>().write_unaligned(0x0020_0000);
            base.add(32).cast::<u16>().write_unaligned(u16::try_from(idx).unwrap_or(0));
            base.add(36).cast::<u16>().write_unaligned(1);
            let name_off = path.iter().rposition(|&b| b == b'\\').map(|p| p + 1).unwrap_or(0);
            base.add(38).cast::<u16>().write_unaligned(u16::try_from(name_off).unwrap_or(0));
            let max_copy = path.len().min(255);
            core::ptr::copy_nonoverlapping(path.as_ptr(), base.add(40), max_copy);
            let _ = BASE_SIZE;
        }
    }
    STATUS_SUCCESS
}

/// ntdll_nt_query_system_information_impl - Handler utama `NtQuerySystemInformation` multi-class.
pub(crate) extern "win64" fn ntdll_nt_query_system_information_impl(
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    ret_len: *mut u32,
) -> u32 {
    let status = match info_class {
        // SystemBasicInformation (0): 64 bytes
        0 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 64) };
            if info_buf.is_null() || info_len < 64 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                let cpus = crate::platform::hw_info::logical_cpu_count();
                let mask = crate::platform::hw_info::active_processor_mask();
                let mem = crate::platform::hw_info::query_memory_info();
                let pages = u32::try_from(mem.total_ram_bytes / 4096).unwrap_or(u32::MAX);
                // SAFETY: `info_buf` writable minimal 64 byte.
                unsafe {
                    core::ptr::write_bytes(info_buf, 0, 64);
                    info_buf.add(4).cast::<u32>().write_unaligned(4096); // PageSize
                    info_buf.add(8).cast::<u32>().write_unaligned(pages); // NumberOfPhysicalPages
                    info_buf.add(12).cast::<u32>().write_unaligned(1); // LowestPhysicalPageNumber
                    info_buf.add(16).cast::<u32>().write_unaligned(pages); // HighestPhysicalPageNumber
                    info_buf.add(20).cast::<u32>().write_unaligned(65536); // AllocationGranularity
                    info_buf.add(24).cast::<u64>().write_unaligned(0x1_0000); // MinimumUserModeAddress
                    info_buf.add(32).cast::<u64>().write_unaligned(0x0000_7FFF_FFFF_0000); // MaximumUserModeAddress
                    info_buf.add(40).cast::<u64>().write_unaligned(mask); // ActiveProcessorsAffinityMask
                    info_buf.add(48).write(u8::try_from(cpus).unwrap_or(64)); // NumberOfProcessors
                }
                STATUS_SUCCESS
            }
        }
        // SystemProcessorInformation (1): 12 bytes
        1 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 12) };
            if info_buf.is_null() || info_len < 12 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                let cpus = u16::try_from(crate::platform::hw_info::logical_cpu_count()).unwrap_or(64);
                // SAFETY: `info_buf` writable minimal 12 byte.
                unsafe {
                    core::ptr::write_bytes(info_buf, 0, 12);
                    info_buf.cast::<u16>().write_unaligned(9); // PROCESSOR_ARCHITECTURE_AMD64
                    info_buf.add(2).cast::<u16>().write_unaligned(6); // Family
                    info_buf.add(4).cast::<u16>().write_unaligned(0x8E0A); // Revision
                    info_buf.add(6).cast::<u16>().write_unaligned(cpus); // MaxProcessors
                }
                STATUS_SUCCESS
            }
        }
        // SystemPerformanceInformation (2): 344 bytes
        2 => {
            const SZ: u32 = 344;
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, SZ) };
            if info_buf.is_null() || info_len < SZ {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` writable minimal 344 byte.
                unsafe { core::ptr::write_bytes(info_buf, 0, usize::try_from(SZ).unwrap_or(344)) };
                STATUS_SUCCESS
            }
        }
        // SystemTimeOfDayInformation (3): 48 bytes
        3 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 48) };
            if info_buf.is_null() || info_len < 48 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                let ns = sys_clock_gettime_realtime_ns().unwrap_or(0);
                let ft = u64::try_from((ns / 100).saturating_add(116_444_736_000_000_000)).unwrap_or(0);
                // SAFETY: `info_buf` writable minimal 48 byte.
                unsafe {
                    core::ptr::write_bytes(info_buf, 0, 48);
                    info_buf.cast::<u64>().write_unaligned(ft.saturating_sub(600_000_000)); // BootTime
                    info_buf.add(8).cast::<u64>().write_unaligned(ft); // CurrentTime
                }
                STATUS_SUCCESS
            }
        }
        // SystemProcessInformation (5)
        5 => {
            let len_usize = usize::try_from(info_len).unwrap_or(0);
            let pid = crate::platform::syscall::sys_getpid();
            let res = crate::win32::kernel32::with_active_runtime(|state| {
                let slice_buf: &mut [u8] = if info_buf.is_null() || len_usize == 0 {
                    &mut []
                } else {
                    // SAFETY: `info_buf` writable sepanjang `len_usize`.
                    unsafe { core::slice::from_raw_parts_mut(info_buf, len_usize) }
                };
                let mut name_buf = [0u8; 260];
                let exe_name = if let Some(units) =
                    state.module_loader.get_module_file_name_w(state.main_module)
                {
                    let mut n = 0usize;
                    let mut start = 0usize;
                    for (i, &u) in units.iter().enumerate() {
                        if u == u16::from(b'\\') || u == u16::from(b'/') {
                            start = i + 1;
                        }
                    }
                    for &u in &units[start..] {
                        if n >= name_buf.len() || u == 0 {
                            break;
                        }
                        name_buf[n] = if u < 128 {
                            u8::try_from(u).unwrap_or(b'?')
                        } else {
                            b'?'
                        };
                        n += 1;
                    }
                    core::str::from_utf8(&name_buf[..n]).unwrap_or("app.exe")
                } else {
                    "app.exe"
                };
                state
                    .process_manager
                    .write_system_process_information(pid, exe_name, slice_buf)
            });
            match res {
                Some(Ok(written)) => {
                    // SAFETY: `ret_len` null atau valid writable 4 byte.
                    unsafe { write_ret_len(ret_len, u32::try_from(written).unwrap_or(u32::MAX)) };
                    STATUS_SUCCESS
                }
                Some(Err(needed)) => {
                    // SAFETY: `ret_len` null atau valid writable 4 byte.
                    unsafe { write_ret_len(ret_len, u32::try_from(needed).unwrap_or(u32::MAX)) };
                    STATUS_INFO_LENGTH_MISMATCH
                }
                None => 0xC000_0001u32,
            }
        }
        // SystemModuleInformation (11)
        11 => handle_system_module_info(info_buf, info_len, ret_len),
        // SystemKernelDebuggerInformation (35) & Ex (149)
        35 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 2) };
            if info_buf.is_null() || info_len < 2 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` writable minimal 2 byte (`Enabled=0, NotPresent=1`).
                unsafe {
                    info_buf.write(0);
                    info_buf.add(1).write(1);
                }
                STATUS_SUCCESS
            }
        }
        149 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 3) };
            if info_buf.is_null() || info_len < 3 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` writable minimal 3 byte (`DebuggerAllowed=0, DebuggerEnabled=0, DebuggerPresent=0`).
                unsafe {
                    info_buf.write(0);
                    info_buf.add(1).write(0);
                    info_buf.add(2).write(0);
                }
                STATUS_SUCCESS
            }
        }
        // SystemFirmwareTableInformation (76)
        76 => handle_firmware_table_info(info_buf, info_len, ret_len),
        // SystemModuleInformationEx (77)
        77 => handle_system_module_info_ex(info_buf, info_len, ret_len),
        // SystemCodeIntegrityInformation (103)
        103 => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 8) };
            if info_buf.is_null() || info_len < 8 {
                STATUS_INFO_LENGTH_MISMATCH
            } else {
                // SAFETY: `info_buf` writable minimal 8 byte (`Length=8, CodeIntegrityOptions=1`).
                unsafe {
                    info_buf.cast::<u32>().write_unaligned(8);
                    info_buf.add(4).cast::<u32>().write_unaligned(1);
                }
                STATUS_SUCCESS
            }
        }
        _ => {
            // SAFETY: `ret_len` null atau valid writable 4 byte.
            unsafe { write_ret_len(ret_len, 0) };
            STATUS_INVALID_INFO_CLASS
        }
    };
    trace_named_call("ntdll.dll", "NtQuerySystemInformation", u64::from(status));
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntdll_query_system_info_76_enumerates_and_gets_rsmb_and_supports_classes_0_1_2_3_11_35_103_149() {
        let mut buf = [0u8; 2048];
        let mut ret: u32 = 0;

        // Action = 0 (EnumerateFirmwareTables)
        buf[0..4].copy_from_slice(&RSMB_PROVIDER_SIGNATURE.to_le_bytes());
        buf[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            ntdll_nt_query_system_information_impl(76, buf.as_mut_ptr(), 20, &mut ret),
            STATUS_SUCCESS
        );
        assert_eq!(u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]), 4);
        assert_eq!(u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]), 0);

        // Action = 1 (GetFirmwareTable) with tiny buffer -> STATUS_BUFFER_TOO_SMALL
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            ntdll_nt_query_system_information_impl(76, buf.as_mut_ptr(), 16, &mut ret),
            STATUS_BUFFER_TOO_SMALL
        );
        assert!(ret > 100);

        // Action = 1 with full buffer -> STATUS_SUCCESS
        assert_eq!(
            ntdll_nt_query_system_information_impl(76, buf.as_mut_ptr(), 2048, &mut ret),
            STATUS_SUCCESS
        );
        assert_eq!(buf[17], 3); // SMBIOS v3

        // Basic classes 0, 1, 2, 3, 11, 35, 103, 149.
        for cls in [0u32, 1, 2, 3, 11, 35, 103, 149] {
            assert_eq!(
                ntdll_nt_query_system_information_impl(cls, buf.as_mut_ptr(), 2048, &mut ret),
                STATUS_SUCCESS,
                "class {cls} failed"
            );
            assert!(ret > 0);
            if cls == 103 {
                assert_eq!(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]), 8);
                assert_eq!(u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]), 1);
            }
        }
    }
}
