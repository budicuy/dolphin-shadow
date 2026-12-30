// Copyright (c) budicuy by dolphin developer 2026
//! Alokator arena ruang alamat virtual (VA) guest `[0x1_0000_0000, 0x5000_0000_0000)` selaras 64 KiB.

use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::VirtualAddress;

use crate::HostError;
use crate::platform::syscall::{
    Errno, MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_PRIVATE, sys_mmap,
};

/// Batas bawah arena VA guest (di atas binary statis `win64-runner` pada `0x400000`).
pub const GUEST_VA_MIN: u64 = 0x0000_0001_0000_0000;
/// Batas atas eksklusif arena VA guest (di bawah binary PIE `win64-wayland-runner` `>= 0x5555...` dan `libc` `0x7f...`).
pub const GUEST_VA_MAX: u64 = 0x0000_5000_0000_0000;
const GUEST_VA_DYNAMIC_START: u64 = 0x0000_0002_0000_0000;
const GUEST_ALLOC_GRANULARITY: u64 = 0x0001_0000;
const MAX_PROBE_ATTEMPTS: usize = 4096;

static NEXT_DYNAMIC_CURSOR: AtomicU64 = AtomicU64::new(GUEST_VA_DYNAMIC_START);

fn align_up_u64(value: u64, align: u64) -> Option<u64> {
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

/// is_in_guest_arena - Mengecek apakah rentang `[addr, addr + len)` berada seluruhnya dalam arena VA guest.
pub fn is_in_guest_arena(addr: u64, len: usize) -> bool {
    let Ok(len_u64) = u64::try_from(len) else {
        return false;
    };
    let Some(end) = addr.checked_add(len_u64) else {
        return false;
    };
    addr >= GUEST_VA_MIN && end <= GUEST_VA_MAX
}

/// mmap_in_guest_arena - Memetakan memori anonim privat yang dijamin berada di `[GUEST_VA_MIN, GUEST_VA_MAX)`.
///
/// # Parameters
/// - `hint`: Alamat preferensi opsional (dicoba terlebih dahulu jika berada di dalam arena VA guest).
/// - `len`: Ukuran pemetaan dalam byte.
/// - `prot`: Bitflag proteksi `PROT_*` Linux.
/// - `align_64k`: Jika `true`, memaksa alamat selaras batas 64 KiB (`MEM_ALLOCATION_GRANULARITY`).
///
/// # Returns
/// Pointer non-null `NonNull<u8>` pada alamat dalam `[GUEST_VA_MIN, GUEST_VA_MAX)`.
///
/// # Errors
/// Mengembalikan `HostError::SyscallFailed` jika tidak ada slot bebas yang ditemukan.
pub fn mmap_in_guest_arena(
    hint: Option<u64>,
    len: NonZeroUsize,
    prot: i32,
    align_64k: bool,
) -> Result<NonNull<u8>, HostError> {
    let granularity = if align_64k {
        GUEST_ALLOC_GRANULARITY
    } else {
        0x1000
    };
    let step = align_up_u64(u64::try_from(len.get()).unwrap_or(0), granularity)
        .unwrap_or(granularity)
        .max(granularity);

    if let Some(pref) = hint {
        let aligned_pref = if align_64k {
            pref & !(GUEST_ALLOC_GRANULARITY - 1)
        } else {
            pref & !0xFFF
        };
        if is_in_guest_arena(aligned_pref, len.get())
            && let Ok(ptr) = sys_mmap(
                Some(VirtualAddress::new(aligned_pref)),
                len,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                None,
                0,
            )
        {
            return Ok(ptr);
        }
    }

    for _ in 0..MAX_PROBE_ATTEMPTS {
        let raw = NEXT_DYNAMIC_CURSOR.fetch_add(step, Ordering::Relaxed);
        let candidate = if raw < GUEST_VA_DYNAMIC_START || !is_in_guest_arena(raw, len.get()) {
            NEXT_DYNAMIC_CURSOR.store(GUEST_VA_DYNAMIC_START.saturating_add(step), Ordering::Relaxed);
            GUEST_VA_DYNAMIC_START
        } else {
            align_up_u64(raw, granularity).unwrap_or(raw)
        };
        if !is_in_guest_arena(candidate, len.get()) {
            continue;
        }
        match sys_mmap(
            Some(VirtualAddress::new(candidate)),
            len,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            None,
            0,
        ) {
            Ok(ptr) => return Ok(ptr),
            Err(Errno::EEXIST) => continue,
            Err(err) => return Err(HostError::SyscallFailed(err)),
        }
    }

    Err(HostError::SyscallFailed(Errno(12)))
}
