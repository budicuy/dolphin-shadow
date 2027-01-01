// Copyright (c) budicuy by dolphin developer 2026
//! Syscall sinkronisasi `futex`, `eventfd2`, `nanosleep`, dan `sched_yield`.

use super::*;

/// sys_nanosleep - Menidurkan thread aktif selama `duration_ns` nanodetik.
///
/// # Parameters
/// - `duration_ns`: Durasi tidur dalam nanodetik.
///
/// # Returns
/// `Ok(())` bila selesai tidur.
///
/// # Errors
/// Mengembalikan `Errno` bila terinterupsi atau nilai tidak valid.
///
/// # Context
/// Syscall Linux x86-64 `nanosleep` (`SYS_NANOSLEEP`).
pub fn sys_nanosleep(duration_ns: u64) -> Result<(), Errno> {
    let secs = i64::try_from(duration_ns / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
    let nsecs = i64::try_from(duration_ns % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
    let req = LinuxTimespec {
        tv_sec: secs,
        tv_nsec: nsecs,
    };
    // SAFETY: `req` valid di stack sepanjang 16 byte dan argumen `rem` adalah null.
    let raw = unsafe { syscall2(SYS_NANOSLEEP, core::ptr::from_ref(&req).addr(), 0) };
    decode_result(raw).map(|_| ())
}

/// sys_futex_wait - Tidur sampai nilai `*addr` berubah dari `expected` atau timeout habis.
///
/// # Parameters
/// - `addr`: Alamat word atomik 32-bit ter-align 4 byte.
/// - `expected`: Nilai yang dibandingkan secara atomik oleh kernel.
/// - `timeout_ns`: Batas waktu relatif dalam nanodetik (`None` = tak terhingga).
///
/// # Returns
/// `Ok(())` bila dibangunkan oleh `futex_wake`.
///
/// # Errors
/// Mengembalikan `Errno::EAGAIN` bila nilai tidak sama, `Errno::ETIMEDOUT` bila timeout, atau `Errno`.
///
/// # Context
/// Syscall Linux x86-64 `futex(FUTEX_WAIT_PRIVATE)`.
pub fn sys_futex_wait(
    addr: *const AtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), Errno> {
    let ts_storage;
    let ts_addr = match timeout_ns {
        Some(ns) => {
            let secs = i64::try_from(ns / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            let nsecs = i64::try_from(ns % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            ts_storage = LinuxTimespec {
                tv_sec: secs,
                tv_nsec: nsecs,
            };
            core::ptr::from_ref(&ts_storage).addr()
        }
        None => 0,
    };
    // SAFETY: `addr` valid & ter-align 4 byte; `ts_storage` hidup selama syscall berlangsung.
    let raw = unsafe {
        syscall4(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAIT_PRIVATE).to_ne_bytes()),
            usize::try_from(expected).unwrap_or(0),
            ts_addr,
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_futex_wait_cleartid - Menunggu word `CLONE_CHILD_CLEARTID` dengan flag non-private `FUTEX_WAIT`.
///
/// # Parameters
/// - `addr`: Pointer word `child_tid` yang di-nol-kan kernel saat thread keluar.
/// - `expected`: Nilai yang dibandingkan secara atomik sebelum tidur.
/// - `timeout_ns`: Batas waktu relatif dalam nanodetik (`None` = tak terhingga).
///
/// # Returns
/// `Ok(())` bila dibangunkan oleh kernel saat `SYS_EXIT`.
///
/// # Errors
/// Mengembalikan `Errno::EAGAIN` bila nilai sudah berubah, `Errno::ETIMEDOUT`, atau `Errno`.
///
/// # Context
/// Kernel Linux `mm_release()` membangunkan `clear_child_tid` tanpa `FUTEX_PRIVATE_FLAG`,
/// sehingga waiter wajib memakai `FUTEX_WAIT` (0), bukan `FUTEX_WAIT_PRIVATE` (128).
pub fn sys_futex_wait_cleartid(
    addr: *const AtomicU32,
    expected: u32,
    timeout_ns: Option<u64>,
) -> Result<(), Errno> {
    let ts_storage;
    let ts_addr = match timeout_ns {
        Some(ns) => {
            let secs = i64::try_from(ns / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            let nsecs = i64::try_from(ns % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
            ts_storage = LinuxTimespec {
                tv_sec: secs,
                tv_nsec: nsecs,
            };
            core::ptr::from_ref(&ts_storage).addr()
        }
        None => 0,
    };
    // SAFETY: `addr` valid & ter-align 4 byte; `ts_storage` hidup selama syscall berlangsung.
    let raw = unsafe {
        syscall4(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAIT).to_ne_bytes()),
            usize::try_from(expected).unwrap_or(0),
            ts_addr,
        )
    };
    decode_result(raw).map(|_| ())
}

/// sys_futex_wake - Membangunkan hingga `count` thread yang menunggu pada `addr`.
///
/// # Parameters
/// - `addr`: Alamat word atomik 32-bit yang sama dengan pemanggil `sys_futex_wait`.
/// - `count`: Jumlah maksimum waiter yang dibangunkan (`i32::MAX` untuk semua).
///
/// # Returns
/// Jumlah thread yang berhasil dibangunkan kernel.
///
/// # Errors
/// Mengembalikan `Errno` bila kernel menolak alamat.
///
/// # Context
/// Syscall Linux x86-64 `futex(FUTEX_WAKE_PRIVATE)`.
pub fn sys_futex_wake(addr: *const AtomicU32, count: i32) -> Result<usize, Errno> {
    // SAFETY: `addr` valid & ter-align 4 byte; `FUTEX_WAKE_PRIVATE` tidak mendereferensi pointer lain.
    let raw = unsafe {
        syscall3(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAKE_PRIVATE).to_ne_bytes()),
            usize::from_ne_bytes(i64::from(count).to_ne_bytes()),
        )
    };
    decode_result(raw)
}

/// sys_futex_wake_shared - Membangunkan hingga `count` thread lintas-proses pada alamat `MAP_SHARED`.
pub fn sys_futex_wake_shared(addr: *const AtomicU32, count: i32) -> Result<usize, Errno> {
    // SAFETY: `addr` valid & ter-align 4 byte pada halaman `MAP_SHARED`.
    let raw = unsafe {
        syscall3(
            SYS_FUTEX,
            addr.addr(),
            usize::from_ne_bytes(i64::from(FUTEX_WAKE).to_ne_bytes()),
            usize::from_ne_bytes(i64::from(count).to_ne_bytes()),
        )
    };
    decode_result(raw)
}

/// sys_sched_yield - Menyerahkan sisa kuantum CPU thread aktif ke scheduler Linux.
///
/// # Returns
/// `Ok(())` bila syscall berhasil.
///
/// # Errors
/// Mengembalikan `Errno` jika syscall gagal.
///
/// # Context
/// Dipakai oleh `SwitchToThread`.
pub fn sys_sched_yield() -> Result<(), Errno> {
    // SAFETY: `SYS_sched_yield` tidak mengambil argumen.
    let raw = unsafe { syscall1(SYS_SCHED_YIELD, 0) };
    decode_result(raw).map(|_| ())
}

/// sys_eventfd2 - Membuat objek `eventfd` kernel Linux untuk pembatalan `poll`.
///
/// # Parameters
/// - `initval`: Nilai counter awal 32-bit.
/// - `flags`: Kombinasi `EFD_NONBLOCK` / `EFD_CLOEXEC`.
///
/// # Returns
/// `Ok(FileDescriptor)` jika berhasil.
///
/// # Errors
/// Mengembalikan `Errno` dari kernel jika pembuatan gagal.
///
/// # Context
/// Dipakai oleh named pipe untuk membangunkan `poll` secara instan saat `CloseHandle`/`DisconnectNamedPipe`.
pub fn sys_eventfd2(initval: u32, flags: i32) -> Result<FileDescriptor, Errno> {
    // SAFETY: Argumen skalar murni mengikuti ABI `eventfd2(initval, flags)`.
    let ret = unsafe {
        syscall2(
            SYS_EVENTFD2,
            usize::try_from(initval).unwrap_or(0),
            i32_as_syscall_arg(flags),
        )
    };
    let raw = decode_result(ret)?;
    i32::try_from(raw)
        .map(FileDescriptor::from_raw)
        .map_err(|_| Errno::EOVERFLOW)
}

